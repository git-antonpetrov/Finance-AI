"""Разрешает инструменты по подписанным снимкам и вызывает коннекторы через локальный транспорт."""

from __future__ import annotations

import base64
from contextlib import closing
import hashlib
import logging
import os
from pathlib import Path
import stat
import time
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import httpx

from src.common.wire.connector import (
    KINDS,
    MAX_WIRE_BYTES,
    ConfirmedAuthorization,
    DelegatedAuthorization,
    DelegationProof,
    DelegationVerifier,
    ExternalTool,
    ExternalToolV2,
    ReadAuthorization,
    StatusAuthorization,
    VerifiedCatalog,
    WireRequest,
    WireRequestV2,
    WireResult,
    canonical_json,
    decode_json,
    validate_result,
    verify_catalog,
    verify_request,
)

from ...api.user_issuer import verifier_from_env
from ...storage import postgres
from ...shared.transport import CONNECTOR_PORTS, HOST, uses_loopback

_LOG = logging.getLogger("agent_runtime.external")


class ExternalDenied(ValueError):
    """Отклоняет запрос, который гарантированно ещё не был отправлен."""


class ExternalUncertain(RuntimeError):
    """Требует сверки при возможной отправке команды, включая конкурентный повтор."""


def _snapshot_tools(snapshot: VerifiedCatalog, owner: str, writes: bool) -> list[ExternalTool]:
    """Предоставляет только подписанные права владельца с учётом локального запрета записи."""
    return [
        snapshot.external_tool(tool)
        for tool in snapshot.catalog.tools
        if tool.enabled and owner in tool.owners and (tool.effect == "read" or writes)
    ]


def _request(
    tool: ExternalTool, client_id: str, arguments: dict[str, Any], operation_id: str,
    method: str, confirmed: bool, proof: DelegationProof | None,
) -> WireRequest | WireRequestV2:
    """Выбирает ровно один способ допуска, оставляя формат подписанного каталога неизменным."""
    context = dict(
        tool_id=tool.tool_id, client_id=client_id, provider_id=tool.provider_id,
        connection_id=tool.connection_id, digest=tool.digest, operation_id=operation_id, arguments=arguments,
    )
    if not isinstance(tool, ExternalToolV2):
        if proof is not None:
            raise ValueError("Делегирование недоступно в протоколе v1.")
        return WireRequest(**context, confirmed=confirmed)
    if type(confirmed) is not bool or (confirmed and proof is not None):
        raise ValueError("Некорректный способ допуска.")
    if proof is not None:
        authorization = DelegatedAuthorization(proof=proof)
    elif confirmed:
        authorization = ConfirmedAuthorization()
    elif method == "get_status":
        authorization = StatusAuthorization()
    else:
        authorization = ReadAuthorization()
    return WireRequestV2(**context, protocol=2, authorization=authorization)


class ExternalGateway:
    """Изолирует обращения к локальным коннекторам от интерфейса модели и адресов из каталога."""

    def __init__(
        self, *, key: str, directory: Path, state: str, writes: bool = False,
        verifier: DelegationVerifier | None = None,
    ) -> None:
        """Проверяет доверенный ключ и создаёт в текущем хранилище защиту версий и отправок."""
        catalog_key = base64.b64decode(key, validate=True)
        Ed25519PublicKey.from_public_bytes(catalog_key)
        if verifier is not None and base64.b64decode(verifier.issuer_key, validate=True) == catalog_key:
            raise ValueError("Для делегирования и каталога необходимы разные ключи.")
        if not directory.is_absolute() or not state or state == ":memory:":
            raise ValueError("Для подключения нужны абсолютный путь UDS и постоянное состояние.")
        self._key = key
        self._directory = directory
        self._writes = writes
        self._verifier = verifier
        self._state = state
        self._loopback = uses_loopback()

    @classmethod
    def from_env(cls) -> ExternalGateway | None:
        """Включает внешний каталог только по наличию отдельного открытого ключа."""
        key = os.getenv("AGENT_RUNTIME_CONNECTOR_KEY", "").strip()
        if not key:
            return None
        issuer = os.getenv("AGENT_RUNTIME_ISSUER_KEY", "").strip()
        if issuer and base64.b64decode(issuer, validate=True) == base64.b64decode(key, validate=True):
            raise ValueError("Для каталога и запросов API необходимы разные ключи.")
        flag = os.getenv("AGENT_RUNTIME_CONNECTOR_WRITES", "false").strip().lower()
        if flag not in ("true", "false"):
            raise ValueError("AGENT_RUNTIME_CONNECTOR_WRITES принимает true или false.")
        return cls(
            key=key,
            directory=Path(os.getenv("AGENT_RUNTIME_CONNECTOR_DIR", "/app/connectors")),
            state=postgres.state_locator(),
            writes=flag == "true",
            verifier=verifier_from_env(),
        )

    def _exchange(self, kind: str, method: str, body: bytes | None = None) -> bytes:
        """Ограничивает размер, маршрут и время ответа, исключает редиректы и внешние прокси."""
        if kind not in KINDS or method not in ("list_tools", "execute", "get_status", "cancel"):
            raise ValueError("Неизвестный маршрут.")
        if self._loopback:
            # Нативный мост проверяет владельца и права UDS перед каждым подключением.
            origin = f"http://{HOST}:{CONNECTOR_PORTS[kind]}"
            transport = httpx.HTTPTransport(retries=0, trust_env=False)
        else:
            origin = "http://connector"
            socket = self._directory / kind / "connector.sock"
            info = socket.lstat()
            if not stat.S_ISSOCK(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.getuid():
                raise ValueError("Небезопасные разрешения сокета коннектора.")
            transport = httpx.HTTPTransport(uds=str(socket), retries=0, trust_env=False)
        timeout = 3.0 if body is None else 15.0
        deadline = time.monotonic() + timeout
        headers = {"Content-Type": "application/json", "Accept-Encoding": "identity"}
        with httpx.Client(transport=transport, trust_env=False, timeout=httpx.Timeout(timeout, connect=0.5)) as client:
            with client.stream(
                "GET" if body is None else "POST", f"{origin}/v1/{method}", headers=headers, content=body
            ) as response:
                if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                    raise ValueError("Коннектор не подтвердил запрос.")
                payload = bytearray()
                for chunk in response.iter_raw():
                    if time.monotonic() >= deadline or len(payload) + len(chunk) > MAX_WIRE_BYTES:
                        raise ValueError("Ответ коннектора превышает лимиты.")
                    payload.extend(chunk)
                return bytes(payload)

    def _load(self, kind: str) -> VerifiedCatalog:
        """Атомарно запрещает откат и подмену принятой ревизии, в том числе после перезапуска."""
        snapshot = verify_catalog(self._exchange(kind, "list_tools"), kind, self._key)
        revision = snapshot.catalog.revision
        with closing(postgres.open_postgres(self._state)) as db:
            db.begin_write("connectors")
            # Отдельная отметка переживает обновление основной строки старым потребителем.
            marker = f"v2:{kind}"
            if snapshot.catalog.protocol == 1 and db.execute(
                "SELECT 1 FROM connector_versions WHERE kind=%s", (marker,),
            ).fetchone():
                raise ValueError("Откат протокола каталога.")
            accepted = db.execute(
                "INSERT INTO connector_versions(kind,revision,digest) VALUES(%s,%s,%s) "
                "ON CONFLICT(kind) DO UPDATE SET revision=excluded.revision,digest=excluded.digest "
                "WHERE excluded.revision>connector_versions.revision "
                "OR (excluded.revision=connector_versions.revision AND excluded.digest=connector_versions.digest)",
                (kind, revision, snapshot.digest),
            )
            if accepted.rowcount != 1:
                raise ValueError("Откат или подмена каталога.")
            if snapshot.catalog.protocol == 2:
                db.execute(
                    "INSERT INTO connector_versions(kind,revision,digest) VALUES(%s,%s,%s) ON CONFLICT DO NOTHING",
                    (marker, revision, snapshot.digest),
                )
            db.commit()
        return snapshot

    def _discover(self, client_id: str) -> dict[str, tuple[ExternalTool, VerifiedCatalog]]:
        """Заново читает каналы и исключает конфликтующие имена без автоматического выбора провайдера."""
        found: dict[str, tuple[ExternalTool, VerifiedCatalog]] = {}
        conflicts: set[str] = set()
        for kind in KINDS:
            try:
                snapshot = self._load(kind)
            except (ValueError, OSError, httpx.HTTPError, postgres.PostgresError):
                _LOG.debug("connector_catalog_unavailable kind=%s", kind)
                continue
            for tool in _snapshot_tools(snapshot, client_id, self._writes):
                if tool.tool_id in found:
                    conflicts.add(tool.tool_id)
                found[tool.tool_id] = (tool, snapshot)
        for tool_id in conflicts:
            del found[tool_id]
        return found

    def available(self, client_id: str) -> dict[str, ExternalTool]:
        """Возвращает видимый владельцу каталог без кеширования между решениями."""
        return {name: pair[0] for name, pair in self._discover(client_id).items()}

    def _admit(self, kind: str, method: str, request: WireRequest | WireRequestV2, write: bool) -> None:
        """Фиксирует одно разрешение отправки или отмены до выхода за границу процесса.

        Повтор после сбоя между резервированием и вызовом допускает только сверку.
        Само содержимое аргументов здесь не сохраняется.
        """
        binding = hashlib.sha256(canonical_json(request.model_dump(
            include={"tool_id", "client_id", "provider_id", "connection_id", "digest"}
        ))).hexdigest()
        with closing(postgres.open_postgres(self._state)) as db:
            db.begin_write("connectors")
            if not db.execute(
                "SELECT 1 FROM connector_versions WHERE kind=%s AND digest=%s FOR SHARE", (kind, request.digest)
            ).fetchone():
                raise ExternalDenied("Версия каталога изменилась.")
            if write:
                row = db.execute(
                    "SELECT binding,cancelled FROM connector_sends WHERE operation_id=%s", (request.operation_id,)
                ).fetchone()
                if row and row[0] != binding:
                    raise ExternalDenied("Привязка операции не совпадает.")
                if method == "execute":
                    if row:
                        raise ExternalUncertain("Отправка ранее зарезервирована.")
                    db.execute(
                        "INSERT INTO connector_sends(operation_id,binding) VALUES(%s,%s)",
                        (request.operation_id, binding),
                    )
                elif not row:
                    raise ExternalDenied("Исходная операция не зарегистрирована.")
                elif method == "cancel":
                    if row[1]:
                        raise ExternalUncertain("Запрос отмены ранее зарезервирован.")
                    db.execute("UPDATE connector_sends SET cancelled=1 WHERE operation_id=%s", (request.operation_id,))
            db.commit()

    @property
    def writes_enabled(self) -> bool:
        """Показывает локальный режим без публикации скрытых инструментов."""
        return self._writes

    def _pending_tool(self, owner: str, state: dict) -> ExternalTool | None:
        """Разрешает скрытую запись только для сверки расшифрованного журнала владельца."""
        if state["status"] not in {"sending", "pending", "uncertain"}:
            return None
        draft = state["draft"]
        try:
            snapshot = self._load(draft["kind"])
            tool = next((
                snapshot.external_tool(entry) for entry in snapshot.catalog.tools
                if entry.tool_id == draft["tool_id"] and entry.effect == "write" and entry.supports_status
                and entry.enabled and owner in entry.owners
            ), None)
            if tool is None or any(
                getattr(tool, field) != draft[field] for field in ("digest", "connection_id", "provider_id")
            ):
                return None
            target = draft.get("cancel_operation_id") or draft["operation_id"]
            request = _request(tool, owner, {}, target, "get_status", False, None)
            verify_request(snapshot, request, "get_status")
            self._admit(tool.kind, "get_status", request, True)
            return tool
        except (ValueError, OSError, httpx.HTTPError, postgres.PostgresError):
            return None

    def call(
        self,
        tool: ExternalTool,
        *,
        client_id: str,
        arguments: dict[str, Any],
        operation_id: str,
        method: str = "execute",
        confirmed: bool = False,
        proof: DelegationProof | None = None,
    ) -> WireResult:
        """Проверяет актуальность решения, допускает единственный вызов и проверяет ответ.

        Вызывает ExternalDenied до отправки и ExternalUncertain при возможном исполнении.
        В журнал попадают только идентификаторы маршрута, код исхода и длительность.
        """
        return self._invoke(tool, client_id, arguments, operation_id, method, confirmed, proof)

    def _recover_status(self, tool: ExternalTool, owner: str, state: dict) -> WireResult:
        """Повторно проверяет журнал и отправляет только пустой запрос статуса исходной операции."""
        if state["status"] not in {"sending", "pending", "uncertain"}:
            raise ExternalDenied("Операция не ожидает сверки.")
        draft = state["draft"]
        if any(getattr(tool, field) != draft[field] for field in (
            "tool_id", "kind", "digest", "provider_id", "connection_id",
        )):
            raise ExternalDenied("Нет действующей привязки для сверки.")
        target = draft.get("cancel_operation_id") or draft["operation_id"]
        return self._invoke(tool, owner, {}, target, "get_status", False, None, recovery=True)

    def _invoke(
        self, tool: ExternalTool, client_id: str, arguments: dict, operation_id: str, method: str,
        confirmed: bool, proof: DelegationProof | None, *, recovery: bool = False,
    ) -> WireResult:
        """Проверяет снимок и резервирует отправку непосредственно перед обменом."""
        started = time.monotonic()
        try:
            if recovery and method == "get_status":
                snapshot = self._load(tool.kind)
                current = next((
                    (snapshot.external_tool(entry), snapshot) for entry in snapshot.catalog.tools
                    if entry.tool_id == tool.tool_id and entry.effect == "write"
                ), None)
            else:
                current = self._discover(client_id).get(tool.tool_id)
            if current is None or current[0] != tool:
                raise ValueError("Каталог изменён.")
            request = _request(tool, client_id, arguments, operation_id, method, confirmed, proof)
            verify_request(current[1], request, method, verifier=self._verifier)
            body = canonical_json(request.model_dump())
            if len(body) > MAX_WIRE_BYTES:
                raise ValueError("Слишком большой запрос.")
            self._admit(tool.kind, method, request, tool.effect == "write")
        except (ValueError, TypeError, OSError, httpx.HTTPError, postgres.PostgresError, RecursionError):
            _LOG.warning("external_call_denied")
            raise ExternalDenied("Вызов внешнего инструмента отклонён.") from None
        outcome = "uncertain"
        try:
            result = WireResult.model_validate(decode_json(self._exchange(tool.kind, method, body)))
            validate_result(tool, request, result)
            outcome = result.status
            return result
        except (ValueError, OSError, httpx.HTTPError):
            raise ExternalUncertain("Не удалось подтвердить результат коннектора.") from None
        finally:
            _LOG.info(
                "external_tool kind=%s tool=%s revision=%d method=%s outcome=%s duration_ms=%d",
                tool.kind, tool.tool_id, current[1].catalog.revision, method, outcome,
                int((time.monotonic() - started) * 1000),
            )
