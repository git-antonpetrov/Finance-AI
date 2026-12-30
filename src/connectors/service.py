"""Запускает отдельный коннектор или драйвер на закрытом сокете."""

from __future__ import annotations

import asyncio
import base64
import os
from pathlib import Path
import socket
import stat
import struct
import time

from fastapi import FastAPI, HTTPException, Request, Response
import httpx
import uvicorn

from src.common.wire.connector import (
    KINDS,
    MAX_WIRE_BYTES,
    PROVIDER_KINDS,
    DelegationClaims,
    DelegationVerifier,
    DriverRequestV2,
    ExternalToolV2,
    VerifiedCatalog,
    WireRequest,
    WireRequestV2,
    WireResult,
    decode_json,
    parse_request,
    provider_action,
    validate_result,
    verify_catalog,
    verify_driver,
    verify_request,
)
from src.common.wire.user_issuer import Check, frame

from .drivers import browser_origins, call_driver


def read_catalog(path: Path, kind: str, key: str) -> tuple[bytes, VerifiedCatalog]:
    """Читает и проверяет один снимок. Замена файла выполняется издателем атомарно."""
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError("Требуется обычный файл.")
        with path.open("rb") as source:
            raw = source.read(MAX_WIRE_BYTES + 1)
        return raw, verify_catalog(raw, kind, key)
    except FileNotFoundError:
        raise HTTPException(404, "catalog_absent") from None
    except (ValueError, OSError):
        raise HTTPException(503, "invalid_catalog") from None


async def read_message(request: Request) -> dict:
    """Ограничивает размер до разбора и не возвращает входные данные при отказе."""
    raw = bytearray()
    async for chunk in request.stream():
        if len(chunk) + len(raw) > MAX_WIRE_BYTES:
            raise HTTPException(413, "payload_too_large")
        raw.extend(chunk)
    try:
        return decode_json(bytes(raw))
    except ValueError:
        raise HTTPException(422, "invalid_request") from None


async def parse_call(request: Request) -> WireRequest | WireRequestV2:
    """Проверяет закрытый формат команды, не раскрывая вход при отказе."""
    try:
        return parse_request(await read_message(request))
    except ValueError:
        raise HTTPException(422, "invalid_request") from None


def authorize_driver_tool(
    command: DriverRequestV2, provider: str, key: str, catalog: Path, method: str,
) -> ExternalToolV2:
    """Повторно сверяет метод, режим и параметры с локальным подписанным каталогом драйвера."""
    if command.provider_id != provider or command.mode == "delegated" or provider not in PROVIDER_KINDS:
        raise ValueError("Команда не разрешена поставщиком.")
    _, verified = read_catalog(catalog, PROVIDER_KINDS[provider], key)
    return verify_driver(verified, command, method)


def authorize_driver(
    command: DriverRequestV2, provider: str, key: str, catalog: Path,
) -> str:
    """Оставляет прежним обработчикам только изначально поддержанные действия чтения."""
    authorize_driver_tool(command, provider, key, catalog, "execute")
    action = provider_action(provider, command.tool_id, command.client_id, command.connection_id)
    if action not in {"accounts", "portfolio", "simulate"}:
        raise ValueError("Драйвер не поддерживает действие.")
    return action


def create_app(
    kind: str, key: str, catalog: Path, drivers: Path, origin_setting: str = "",
    *, verifier: DelegationVerifier | None = None,
) -> FastAPI:
    """Настраивает изолированный сервис одного типа с отдельным ключом доверия к каталогу."""
    catalog_key = base64.b64decode(key, validate=True)
    if kind not in KINDS or len(catalog_key) != 32:
        raise ValueError("Требуются тип коннектора и открытый ключ Ed25519.")
    if verifier is not None and base64.b64decode(verifier.issuer_key, validate=True) == catalog_key:
        raise ValueError("Для каталога и делегирования необходимы разные ключи.")
    origins = browser_origins(origin_setting) if kind == "browser" else {}
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
    accepted: VerifiedCatalog | None = None

    def current_catalog() -> tuple[bytes, VerifiedCatalog]:
        """Исключает откат протокола и ревизии между запросами в одном процессе."""
        nonlocal accepted
        raw, snapshot = read_catalog(catalog, kind, key)
        if accepted is not None:
            try:
                snapshot.check_successor(accepted)
            except ValueError:
                raise HTTPException(503, "invalid_catalog") from None
        accepted = snapshot
        return raw, snapshot

    @app.get("/health")
    async def health() -> dict[str, str]:
        """Проверяет процесс независимо от наличия опубликованных инструментов."""
        return {"kind": kind, "status": "ok"}

    @app.get("/v1/list_tools")
    async def list_tools() -> Response:
        """Возвращает оригинал подписанного снимка, включая пустой каталог отзыва."""
        raw, _ = current_catalog()
        return Response(raw, media_type="application/json")

    @app.get("/v1/describe_tool/{tool_id}")
    async def describe_tool(tool_id: str) -> dict:
        """Показывает описание актуального инструмента и отпечаток опубликованного каталога."""
        _, verified = current_catalog()
        for tool in verified.catalog.tools:
            if tool.tool_id == tool_id and tool.enabled:
                return {"tool": tool.model_dump(), "digest": verified.digest}
        raise HTTPException(404, "tool_not_found")

    @app.post("/v1/{method}")
    async def dispatch(method: str, request: Request) -> WireResult:
        """Повторно проверяет полномочия по свежему каталогу перед единственной попыткой вызова."""
        call = await parse_call(request)
        _, verified = current_catalog()
        try:
            tool = await asyncio.to_thread(verify_request, verified, call, method, verifier=verifier)
            command = call.driver_request() if isinstance(call, WireRequestV2) else call
        except ValueError:
            raise HTTPException(403, "operation_not_allowed") from None
        try:
            async with asyncio.timeout(12):
                if tool.provider_id in PROVIDER_KINDS:
                    result = await call_driver(drivers, kind, method, command, origins, snapshot=verified)
                else:
                    result = await call_driver(drivers, kind, method, command, origins)
            validate_result(tool, call, result)
            return result
        except (httpx.HTTPError, OSError, ValueError):
            # После отправки нельзя утверждать, что операция не исполнилась.
            raise HTTPException(502, "driver_outcome_unknown") from None

    return app


def serve(app: FastAPI, path: Path) -> None:
    """Привязывает UDS в приватном каталоге под блокировкой до завершения процесса."""
    import fcntl

    os.umask(0o077)
    info = path.parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("У сокета должен быть отдельный приватный каталог владельца.")
    with path.with_suffix(".lock").open("a") as lock, socket.socket(socket.AF_UNIX) as sock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if path.is_socket():
            path.unlink()
        sock.bind(str(path))
        try:
            path.chmod(0o600)
            server = uvicorn.Server(uvicorn.Config(
                app, access_log=False, proxy_headers=False, server_header=False, ws="none",
                limit_concurrency=16, timeout_keep_alive=5, timeout_graceful_shutdown=15,
            ))
            server.run(sockets=[sock])
            if not server.started:
                raise SystemExit(1)
        finally:
            path.unlink(missing_ok=True)


_CHECK_SOCKET = Path("/app/user-check/check.sock")


def _active(claims: DelegationClaims) -> bool:
    """Принимает только точный положительный кадр от процесса владельца закрытого сокета."""
    for path, mode in ((_CHECK_SOCKET.parent, stat.S_IFDIR | 0o700), (_CHECK_SOCKET, stat.S_IFSOCK | 0o600)):
        info = path.lstat()
        if (info.st_mode, info.st_uid, info.st_gid) != (mode, os.geteuid(), os.getegid()):
            return False
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(3)
        channel.connect(str(_CHECK_SOCKET))
        peer = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        if struct.unpack("iII", peer)[1] != os.geteuid():
            return False
        channel.sendall(frame(Check(command="active", claims=claims).model_dump()))
        expected = frame({"active": True})
        deadline = time.monotonic() + 3
        received = bytearray()
        while len(received) <= len(expected):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            channel.settimeout(remaining)
            chunk = channel.recv(len(expected) + 1 - len(received))
            if not chunk:
                return received == expected
            received.extend(chunk)
        return False


def _verifier() -> DelegationVerifier | None:
    """Оставляет делегирование закрытым без отдельного открытого ключа издателя."""
    key = os.getenv("AGENT_RUNTIME_PROOF_KEY", "").strip()
    if not key:
        return None
    if len(base64.b64decode(key, validate=True)) != 32:
        raise ValueError("Требуется открытый ключ Ed25519 издателя.")
    return DelegationVerifier(key, _active)


def main() -> None:
    """Инициализирует коннектор без сетевого слушателя и без ключей подписи."""
    app = create_app(
        os.environ["CONNECTOR_KIND"], os.environ["AGENT_RUNTIME_CONNECTOR_KEY"],
        Path(os.environ.get("CONNECTOR_CATALOG", "/app/catalog/catalog.json")),
        Path(os.environ.get("CONNECTOR_DRIVER_DIR", "/app/drivers")),
        os.environ.get("CONNECTOR_BROWSER_ORIGINS", ""), verifier=_verifier(),
    )
    serve(app, Path(os.environ.get("CONNECTOR_SOCKET", "/app/run/connector.sock")))


if __name__ == "__main__":
    main()
