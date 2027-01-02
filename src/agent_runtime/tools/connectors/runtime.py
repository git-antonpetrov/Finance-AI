"""Исполняет одобренные описания внешних инструментов через штатный диалог и очередь."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
import hashlib
import json
import secrets
from typing import Any
from uuid import uuid4

from src.common.wire.connector import (
    DelegationProof, DriverRequestV2, ExternalTool, ExternalToolV2, WireResult, canonical_json, intent_digest,
    BANK_PROVIDERS, provider_action, provider_tool_id, validate_arguments, validate_payload, validate_result,
)

from . import reconciliation, selection
from .gateway import ExternalDenied, ExternalGateway, ExternalUncertain, _request
from ...agents.supervisor.policy import Capability, EvidenceSource, Operation, PolicyEngine
from ...privacy import TOKEN_REGEX, PrivacyEngine, PrivacyError, PrivacyPrincipal, PrivacyScope, TrustZone
from ...privacy.models import SAFE_PLACEHOLDERS, EntityCategory
from ...privacy.policies import permits_tool_token
from ...storage import postgres
from ...storage.authority import AuthorityError, AuthorityStore, Grant
from ...storage.entitlements import current_entitlements, execution_mode

_TABLE = "runtime_connector_operations"
_PENDING = frozenset({"sending", "uncertain", "pending"})
_MESSAGES = {
    "succeeded": ("operation_completed", "Внешний сервис подтвердил выполнение."),
    "pending": ("operation_uncertain", "Операция принята. Ожидается окончательный статус."),
    "uncertain": ("operation_uncertain", "Исход операции уточняется. Повторная отправка запрещена."),
    "rejected": ("operation_rejected", "Операция отклонена."),
    "cancelled": ("operation_cancelled", "Операция отменена."),
}


def _failure() -> dict[str, Any]:
    """Сообщает об отказе без аргументов, адресов и текста внешних ошибок."""
    return {"status": "operation_rejected", "message": "Вызов не разрешён или условия операции изменились."}


def _result(tool_id: str, operation_id: str, status: str, data: dict, *, read: bool = False) -> dict[str, Any]:
    """Отделяет данные коннектора от текста модели и признака исполнения."""
    code, message = _MESSAGES[status]
    if read and status == "succeeded":
        code, message = "external_result", "Получены данные внешнего инструмента."
    return {
        "status": code, "message": message,
        "external_data": {"tool_id": tool_id, "operation_id": operation_id, "status": status, "data": data},
    }


def _owner(principal: PrivacyPrincipal) -> str:
    """Связывает зашифрованную запись с владельцем и диалогом без открытых идентификаторов."""
    scope = {"owner": principal.owner_client_id, "thread": principal.scope_id}
    return hashlib.sha256(canonical_json(scope)).hexdigest()


class _Changed(ValueError):
    """Другая обработка успела изменить состояние операции."""


@dataclass(frozen=True)
class DelegatedCall:
    """Связывает одну независимо сверяемую операцию с точным снимком инструмента."""

    operation: Operation
    tool: ExternalToolV2
    sequence_digest: str | None = None


@dataclass(frozen=True)
class _EvidenceSnapshot:
    """Предоставляет политике локальный ответ только для исходной части операции."""

    owner: str
    operation: Operation
    capability: Capability | None

    def lookup(self, owner: str, operation: Operation, index: int) -> Capability | None:
        """Запрещает повторное использование ответа в другом контексте."""
        if owner != self.owner or operation != self.operation or index != 0:
            return None
        return self.capability


ProofIssuer = Callable[[DriverRequestV2, Grant], DelegationProof]


@dataclass(frozen=True)
class _Prepared:
    """Передаёт проверенный ответ драйвера вне аргументов модели."""

    tool: ExternalToolV2
    principal: PrivacyPrincipal
    arguments: dict


class DynamicRuntime:
    """Использует общий PostgreSQL рантайма и ключ состояния privacy. Каждая отправка однократна."""

    def __init__(self, gateway: ExternalGateway, privacy: PrivacyEngine, path: str) -> None:
        """Создаёт журнал без сохранения открытых реквизитов и моделей провайдера."""
        self.gateway = gateway
        self.privacy = privacy
        self.path = path

    def _draining(self) -> bool:
        """Выбирает внутренний путь сверки при отключении записи в шлюзе."""
        return getattr(self.gateway, "writes_enabled", True) is False

    def available(self, client_id: str) -> dict[str, ExternalTool]:
        """Получает свежий каталог владельца для одного решения Supervisor."""
        try:
            return {name: tool for name, tool in self.gateway.available(client_id).items()
                    if tool.domain != "knowledge"}
        except (ExternalDenied, ExternalUncertain):
            return {}

    def select_delegated_write(self, principal: PrivacyPrincipal, target: ExternalTool) -> ExternalToolV2 | None:
        """Возвращает доступную возможность записи без формирования решения или исполнения."""
        owner = principal.owner_client_id
        return selection.select_delegated_write(self.available(owner), owner, target)

    def read_candidates(
        self, principal: PrivacyPrincipal, target: ExternalTool, alternatives: tuple[ExternalTool, ...] = (),
    ) -> tuple[ExternalTool, ...]:
        """Выбирает доступные источники владельца без автоматического повтора чтения."""
        owner = principal.owner_client_id
        return selection.read_candidates(self.available(owner), owner, target, alternatives)

    def _read(self, operation_id: str, principal: PrivacyPrincipal) -> tuple[dict, bytes] | None:
        """Проверяет владельца и подлинность записи до использования её реквизитов."""
        owner = _owner(principal)
        with closing(postgres.open_postgres(self.path)) as db:
            row = db.execute(
                "SELECT owner, payload FROM runtime_connector_operations WHERE operation_id=%s", (operation_id,),
            ).fetchone()
        if row is None:
            return None
        if row[0] != owner:
            raise PermissionError("Операция недоступна в этом диалоге.")
        value = self.privacy.state_cipher.decrypt_bytes(row[1], table=_TABLE, row_key=operation_id, client_id=owner)
        return json.loads(value), row[1]

    def _write_operation(
        self,
        db: postgres.Connection,
        operation_id: str,
        owner: str,
        payload: bytes,
        previous: bytes | None,
    ) -> None:
        """Записывает новое или обновлённое состояние операции в открытой сессии PostgreSQL."""
        if previous is None:
            db.execute(
                "INSERT INTO runtime_connector_operations VALUES (%s, %s, %s)",
                (operation_id, owner, payload),
            )
            return
        cursor = db.execute(
            "UPDATE runtime_connector_operations SET payload=%s "
            "WHERE operation_id=%s AND owner=%s AND payload=%s",
            (payload, operation_id, owner, previous),
        )
        if cursor.rowcount != 1:
            raise _Changed("Операция уже обработана.")

    def _save(
        self,
        state: dict,
        principal: PrivacyPrincipal,
        previous: bytes | None = None,
        *,
        pre_commit: Callable[[postgres.Connection], None] | None = None,
        transaction: postgres.Connection | None = None,
    ) -> bytes:
        """Атомарно меняет только прочитанную версию. Фиксирует отправку до сетевого запроса."""
        owner = _owner(principal)
        operation_id = state["draft"]["operation_id"]
        payload = self.privacy.state_cipher.encrypt_bytes(
            canonical_json(state), table=_TABLE, row_key=operation_id, client_id=owner,
        )
        if transaction is not None:
            self._write_operation(transaction, operation_id, owner, payload, previous)
            return payload
        with closing(postgres.open_postgres(self.path)) as db:
            if pre_commit is None:
                self._write_operation(db, operation_id, owner, payload, previous)
            else:
                with db:
                    pre_commit(db)
                    self._write_operation(db, operation_id, owner, payload, previous)
        return payload

    def _resolve(
        self, tool: ExternalTool, arguments: dict, principal: PrivacyPrincipal, tokens: tuple[str, ...],
    ) -> dict:
        """Восстанавливает только разрешённые одиночные токены текущего сообщения."""
        resolved = dict(arguments)
        for field, value in arguments.items():
            if field in tool.disclose:
                if (
                    not isinstance(value, str) or value not in tokens or tool.effect != "write"
                    or not permits_tool_token(value, EntityCategory(tool.disclose[field]))
                ):
                    raise ExternalDenied("Нет разрешения на раскрытие реквизитов.")
                resolved[field] = self.privacy.resolve_token(value, principal=principal, strict=True)
            else:
                self._check_plain(value, principal)
        validate_arguments(tool, resolved)
        return resolved

    def _check_plain(self, value: Any, principal: PrivacyPrincipal) -> None:
        """Запрещает секреты, сырые ПДн и токены в произвольных полях модели."""
        if isinstance(value, dict):
            for item in value.values():
                self._check_plain(item, principal)
        elif isinstance(value, list):
            for item in value:
                self._check_plain(item, principal)
        elif isinstance(value, int) and not isinstance(value, bool):
            self.privacy.validate_llm_egress(instruction="", message=str(value), principal=principal)
        elif isinstance(value, str):
            if TOKEN_REGEX.search(value) or any(tag in value for tag in SAFE_PLACEHOLDERS):
                raise ExternalDenied("Не разрешено раскрытие реквизитов.")
            self.privacy.validate_llm_egress(instruction="", message=value, principal=principal)

    def _safe_data(self, reply: WireResult, principal: PrivacyPrincipal) -> dict:
        """Обезличивает недоверенные значения результата в отдельной области."""
        scope = PrivacyPrincipal(principal.owner_client_id, PrivacyScope.TOOL_RESULT, reply.operation_id)
        data = self.privacy.depersonalize_structured(
            reply.data, principal=scope, trust_zone=TrustZone.TRUSTED_TOOL, allow_existing_tokens=False,
        )
        self.privacy.validate_llm_egress(instruction="", message=json.dumps(data, ensure_ascii=False), principal=scope)
        return data

    def prepare_commit(self, tool: ExternalTool, arguments: dict, principal: PrivacyPrincipal) -> _Prepared:
        """Получает условия через подписанную пару инструментов одного снимка."""
        owner = principal.owner_client_id
        provider, connection = tool.provider_id, tool.connection_id
        catalog = self.available(owner)
        sibling_id = provider_tool_id(provider, "prepare", owner, connection)
        sibling = catalog.get(sibling_id)
        if (
            provider not in BANK_PROVIDERS or not isinstance(tool, ExternalToolV2)
            or provider_action(provider, tool.tool_id, owner, connection) != "commit"
            or catalog.get(tool.tool_id) != tool or tool.effect != "write" or tool.delegated_write
            or not tool.supports_status or tool.disclose or not isinstance(sibling, ExternalToolV2)
            or sibling.tool_id != sibling_id or sibling.effect != "read" or sibling.disclose
            or sibling.provider_id != provider or sibling.connection_id != connection
            or sibling.owners != [owner] or tool.owners != [owner] or sibling.digest != tool.digest
            or arguments.keys() != {"snapshot", "ref"}
        ):
            raise ExternalDenied("Нет согласованной пары инструментов.")
        try:
            selection = self._resolve(sibling, arguments, principal, ())
        except PrivacyError:
            raise ExternalDenied("Недопустимые аргументы.") from None
        operation = str(uuid4())
        request = _request(sibling, owner, selection, operation, "execute", False, None)
        try:
            reply = self.gateway.call(sibling, client_id=owner, arguments=selection, operation_id=operation)
        except ExternalUncertain:
            raise ExternalDenied("Нет проверенных условий.") from None
        validate_result(sibling, request, reply)
        if reply.status != "succeeded":
            raise ExternalDenied("Нет проверенных условий.")
        validate_arguments(tool, reply.data)
        return _Prepared(tool, principal, dict(reply.data))

    def run(
        self, tool: ExternalTool, *, principal: PrivacyPrincipal, arguments: dict,
        allowed_tokens: tuple[str, ...], cancel_operation_id: str | None = None,
        authorize: Callable[[str, str, postgres.Connection], None] | None = None,
        prepared: _Prepared | None = None,
    ) -> dict[str, Any]:
        """Выполняет чтение или создаёт проект с точной версией каталога и параметрами."""
        if tool.domain == "knowledge":
            return _failure()
        operation_id = str(uuid4())
        client_id = principal.owner_client_id
        try:
            if tool.effect == "write" and self.available(client_id).get(tool.tool_id) != tool:
                return _failure()
            action = None
            if tool.provider_id in BANK_PROVIDERS:
                action = provider_action(tool.provider_id, tool.tool_id, client_id, tool.connection_id)
                if action in {"prepare", "accounts"}:
                    return _failure()
                if action == "commit" and (
                    not isinstance(prepared, _Prepared) or prepared.tool != tool or prepared.principal != principal
                    or prepared.arguments != arguments or cancel_operation_id
                ):
                    return _failure()
            if prepared is not None and action != "commit":
                return _failure()
            if cancel_operation_id:
                try:
                    original = self._read(cancel_operation_id, principal)
                except PermissionError:
                    return _failure()
                if arguments or not tool.supports_cancel or original is None:
                    return _failure()
                source = original[0]
                if (
                    source.get("delegated")
                    or source["draft"]["tool_id"] != tool.tool_id or source["draft"]["digest"] != tool.digest
                    or source["draft"]["cancel_operation_id"] or source["status"] not in _PENDING
                ):
                    return _failure()
                resolved = {}
            elif prepared is not None:
                validate_arguments(tool, arguments)
                resolved = arguments
            else:
                try:
                    resolved = self._resolve(tool, arguments, principal, allowed_tokens)
                except (ExternalDenied, PrivacyError):
                    if action == "navigate" and arguments.get("action") == "fill":
                        return {
                            "status": "clarify",
                            "message": "Заполни защищённое поле в банке самостоятельно и обнови снимок страницы.",
                        }
                    raise
            if tool.effect == "read":
                reply = self.gateway.call(tool, client_id=client_id, arguments=resolved, operation_id=operation_id)
                return _result(tool.tool_id, operation_id, reply.status, self._safe_data(reply, principal), read=True)

            expiry = (datetime.now(UTC) + timedelta(minutes=5)).isoformat()
            draft = {
                "operation_id": operation_id, "tool_id": tool.tool_id, "version": tool.version, "digest": tool.digest,
                "connection_id": tool.connection_id, "provider_id": tool.provider_id, "kind": tool.kind,
                "domain": tool.domain, "arguments": arguments, "expires_at": expiry,
                "cancel_operation_id": cancel_operation_id,
            }
            if prepared is not None:
                draft["verified_preparation"] = True
            draft_hash = hashlib.sha256(canonical_json(draft)).hexdigest()
            tokens = [arguments[key] for key in tool.disclose if key in arguments]
            self.privacy.create_draft_binding(
                operation_id=operation_id, client_id=client_id, thread_id=principal.scope_id, domain=tool.domain,
                draft_hash=draft_hash, resolved_details=resolved, tokens=tokens, expires_at=expiry,
                allowed_principals=(principal,),
            )
            pre_commit = (lambda db: authorize(tool.tool_id, tool.domain, db)) if authorize is not None else None
            state = {"draft": draft, "status": "draft", "tokens": tokens, "guarded": authorize is not None}
            self._save(state, principal, pre_commit=pre_commit)
            confirmation = {**draft, "draft_hash": draft_hash, "disclose": tool.disclose}
            if prepared is not None:
                # Решение владельца читает условия только из зашифрованного журнала.
                confirmation = {key: confirmation[key] for key in ("operation_id", "draft_hash", "expires_at")}
            return {
                "status": "awaiting_confirmation", "requires_confirmation": True,
                "message": "Подтверди отмену операции." if cancel_operation_id else "Подтверди операцию.",
                "confirmation": confirmation,
            }
        except (ValueError, PrivacyError):
            return _failure()
        except ExternalUncertain:
            return _result(tool.tool_id, operation_id, "uncertain", {})

    def _reject(self, state: dict, principal: PrivacyPrincipal, previous: bytes) -> dict:
        """Закрывает проверенный проект необратимо, не перезаписывая конкурентное решение."""
        draft = state["draft"]
        result = _result(draft["tool_id"], draft["operation_id"], "rejected", {})
        self._save(dict(state, status="rejected", result=result), principal, previous)
        return result

    def resume(
        self, operation_id: str, *, principal: PrivacyPrincipal, draft_hash: str | None, approved: bool,
        authorize: Callable[[str, str, postgres.Connection], None] | None = None,
    ) -> dict[str, Any] | None:
        """Обрабатывает явное решение. Повтор одобрения допускает только сверку статуса."""
        try:
            saved = self._read(operation_id, principal)
            if saved is None:
                return None
            state, previous = saved
            draft = state["draft"]
            if state.get("delegated"):
                return _failure()
            expected_hash = hashlib.sha256(canonical_json(draft)).hexdigest()
            if not draft_hash or not secrets.compare_digest(expected_hash, draft_hash):
                return _failure()
            if state["status"] not in _PENDING and state["status"] != "draft":
                return state["result"]
            tool_id = draft["tool_id"]
            checking = state["status"] in _PENDING
            if type(approved) is not bool:
                return _failure()
            uncertain = _result(tool_id, operation_id, "uncertain", {})
            if not approved:
                return reconciliation.escalate(uncertain) if checking else self._reject(state, principal, previous)
            if state.get("guarded") is not False and authorize is None:
                return reconciliation.escalate(uncertain) if checking else _failure()
            client_id = principal.owner_client_id
            if checking and self._draining():
                tool = self.gateway._pending_tool(client_id, state)
            else:
                tool = self.available(client_id).get(tool_id)
            identity = ("digest", "kind", "version", "provider_id", "connection_id", "domain")
            if tool is None or tool.effect != "write" or any(getattr(tool, key) != draft[key] for key in identity):
                return reconciliation.escalate(uncertain) if checking else self._reject(state, principal, previous)
            target_id = draft["cancel_operation_id"] or operation_id
            # Блокировка сеанса охватывает только поручение и его отмену. Сеть не удерживает транзакцию.
            with closing(postgres.open_postgres(self.path)) as db:
                locked = db.execute(
                    "SELECT pg_try_advisory_lock(hashtextextended(current_schema() || ':operation:' || %s, 0))",
                    (target_id,),
                ).fetchone()[0]
                if not locked:
                    return uncertain
                current = self._read(operation_id, principal)
                if current is None or current[1] != previous:
                    raise _Changed
                return self._dispatch(db, state, previous, principal, tool, authorize, uncertain)
        except _Changed:
            current = self._read(operation_id, principal)
            if current and current[0]["status"] not in _PENDING and current[0]["status"] != "draft":
                return current[0]["result"]
            return _result(tool_id, operation_id, "uncertain", {})
        except (ValueError, PrivacyError):
            return _failure()

    def _dispatch(
        self, db: postgres.Connection, state: dict, previous: bytes, principal: PrivacyPrincipal,
        tool: ExternalTool, authorize: Callable[[str, str, postgres.Connection], None] | None,
        uncertain: dict,
    ) -> dict:
        """Фиксирует допуск до отправки и атомарно сохраняет обе квитанции отмены."""
        draft = state["draft"]
        operation_id = draft["operation_id"]
        target_id = draft["cancel_operation_id"] or operation_id
        tool_id = tool.tool_id
        client_id = principal.owner_client_id
        checking = state["status"] in _PENDING
        consumed = False
        if checking and not tool.supports_status:
            return reconciliation.escalate(uncertain)
        try:
            if checking:
                claimed = reconciliation.claim_check(state)
                if claimed is None:
                    return reconciliation.escalate(uncertain)
                method, arguments = "get_status", {}
            else:
                if authorize is not None:
                    with db:
                        authorize(tool_id, tool.domain, db)
                if draft["cancel_operation_id"]:
                    source = self._read(target_id, principal)
                    if not tool.supports_cancel or source is None or source[0]["status"] not in _PENDING:
                        return self._reject(state, principal, previous)
                    method, arguments = "cancel", {}
                else:
                    method = "execute"
                    if tool.provider_id in BANK_PROVIDERS:
                        if not draft.get("verified_preparation"):
                            return self._reject(state, principal, previous)
                        arguments = draft["arguments"]
                        validate_arguments(tool, arguments)
                    else:
                        arguments = self._resolve(tool, draft["arguments"], principal, tuple(state["tokens"]))
                self.privacy.consume_draft_binding(
                    operation_id=operation_id, client_id=client_id, thread_id=principal.scope_id,
                    domain=tool.domain, draft_hash=hashlib.sha256(canonical_json(draft)).hexdigest(),
                    resolved_details=arguments,
                )
                consumed = True
                claimed = dict(state, status="sending")
            with db:
                if authorize is not None:
                    authorize(tool_id, tool.domain, db)
                previous = self._save(claimed, principal, previous, transaction=db)
        except _Changed:
            raise
        except PermissionError:
            if checking:
                return reconciliation.escalate(uncertain)
            if consumed:
                self._reject(state, principal, previous)
            raise
        except (ValueError, PrivacyError):
            return reconciliation.escalate(uncertain) if checking else self._reject(state, principal, previous)

        try:
            if checking and self._draining():
                reply = self.gateway._recover_status(tool, client_id, claimed)
            else:
                reply = self.gateway.call(
                    tool, client_id=client_id, arguments=arguments, operation_id=target_id,
                    method=method, confirmed=not checking,
                )
            status = reply.status
            data = self._safe_data(reply, principal)
            state = claimed
            if status == "pending":
                state = dict(state, status_checks=0)
            with db:
                if draft["cancel_operation_id"] and status in {"cancelled", "succeeded"}:
                    source = self._read(target_id, principal)
                    if not source:
                        return uncertain
                    if source[0]["status"] in _PENDING:
                        original = _result(tool_id, target_id, status, data)
                        self._save(
                            dict(source[0], status=status, result=original), principal, source[1], transaction=db,
                        )
                    else:
                        status, data = source[0]["status"], {}
                    if status != "cancelled":
                        status, data = "rejected", {}
                result = _result(tool_id, operation_id, status, data)
                self._save(dict(state, status=status, result=result), principal, previous, transaction=db)
            return result
        except ExternalDenied:
            return reconciliation.escalate(uncertain) if checking else self._reject(state, principal, previous)
        except _Changed:
            raise
        except PermissionError:
            if checking:
                return reconciliation.escalate(uncertain)
            raise
        except (ExternalUncertain, PrivacyError, ValueError):
            return uncertain

    def recover_dispatch(self, principal: PrivacyPrincipal, key: str, digest: str) -> dict | None:
        """Сверяет ранее отправленное поручение даже после отзыва полномочия или отключения записи."""
        saved = self._read(key, principal)
        if saved is None:
            return None
        state, _ = saved
        draft = state["draft"]
        if not state.get("delegated") or draft["sequence_digest"] != digest or draft["operation_id"] != key:
            raise AuthorityError()
        if state["status"] not in _PENDING:
            return state["result"]
        tool = self.gateway._pending_tool(principal.owner_client_id, state)
        if not isinstance(tool, ExternalToolV2):
            return reconciliation.escalate(_result(draft["tool_id"], key, "uncertain", {}), retryable=False)
        operation = Operation.model_validate_json(canonical_json(draft["operation"]))
        return self._execute_delegated(DelegatedCall(operation, tool, digest), principal, None, None)

    def execute_delegated(
        self, call: DelegatedCall, *, principal: PrivacyPrincipal, evidence: EvidenceSource,
        issue_proof: ProofIssuer,
    ) -> dict:
        """Отправляет одну часть плана однократно. Повтор читает только статус того же поручения."""
        try:
            return self._execute_delegated(call, principal, evidence, issue_proof)
        except (AuthorityError, PermissionError):
            return _failure()

    def _execute_delegated(
        self, call: DelegatedCall, principal: PrivacyPrincipal, evidence: EvidenceSource | None,
        issue_proof: ProofIssuer | None,
    ) -> dict:
        """Удерживает блокировку операции, освобождая транзакцию до обращения к провайдеру."""
        operation, tool = call.operation, call.tool
        owner, key = principal.owner_client_id, operation.operation_id
        base_uncertain = _result(tool.tool_id, key, "uncertain", {})
        uncertain = reconciliation.escalate(base_uncertain, retryable=False)
        retryable_uncertain = reconciliation.escalate(base_uncertain, retryable=True)
        if len(operation.legs) != 1:
            return _failure()
        leg = operation.legs[0]
        if (leg.source.provider, leg.source.connection) != (tool.provider_id, tool.connection_id):
            return _failure()
        draft = {
            "operation_id": key, "tool_id": tool.tool_id, "digest": tool.digest, "kind": tool.kind,
            "provider_id": tool.provider_id, "connection_id": tool.connection_id,
            "operation": operation.model_dump(mode="json"), "sequence_digest": call.sequence_digest,
        }
        with closing(postgres.open_postgres(self.path)) as db:
            if not db.execute(
                "SELECT pg_try_advisory_lock(hashtextextended(current_schema() || ':operation:' || %s, 0))",
                (key,),
            ).fetchone()[0]:
                return retryable_uncertain if tool.supports_status else uncertain
            saved = self._read(key, principal)
            if saved:
                state, previous = saved
                if not state.get("delegated") or state["draft"] != draft:
                    return uncertain
                if state["status"] not in _PENDING:
                    return state["result"]
            store = AuthorityStore(db, self.privacy.state_cipher, owner)
            available = self.select_delegated_write(principal, tool)
            evidence_expires_at: datetime | None = None
            if saved:
                if self._draining():
                    if self.gateway._pending_tool(owner, state) != tool:
                        return uncertain
                elif available is None:
                    return uncertain
                checking = True
            else:
                if evidence is None or issue_proof is None:
                    return uncertain
                try:
                    capability = evidence.lookup(owner, operation, 0)
                except (OSError, ValueError):
                    capability = None
                snapshot = _EvidenceSnapshot(owner, operation, capability)
                with db:
                    decision = PolicyEngine(store, snapshot).evaluate(operation)
                    if decision.status != "reserved":
                        return _failure()
                    checking = decision.reused
                    evidence_expires_at = decision.evidence_expires_at
                    if available is None and not checking:
                        raise AuthorityError("Инструмент недоступен.")
                    state = {
                        "draft": draft, "delegated": True, "status": "sending",
                        "reservation_keys": list(decision.reservations), "decision_id": decision.decision_id,
                    }
                    previous = self._save(state, principal, transaction=db)
                if available is None:
                    return uncertain
            if checking:
                if not tool.supports_status:
                    return uncertain
                claimed = reconciliation.claim_check(state)
                if claimed is None:
                    return uncertain
                previous = self._save(claimed, principal, previous)
                state = claimed
            return self._send_delegated(
                call, principal, store, state, previous, checking, issue_proof, uncertain,
                evidence_expires_at=evidence_expires_at,
            )

    def _send_delegated(
        self, call: DelegatedCall, principal: PrivacyPrincipal, store: AuthorityStore,
        state: dict, previous: bytes, checking: bool, issue_proof: ProofIssuer | None, uncertain: dict,
        *, evidence_expires_at: datetime | None = None,
    ) -> dict:
        """Сверяет точное намерение и атомарно закрывает резервы только по конечному исходу."""
        tool, operation = call.tool, call.operation
        key, leg = operation.operation_id, operation.legs[0]
        proof = None
        arguments = {}
        if not checking:
            try:
                grant = store.active(leg.grant_id)
                arguments = leg.model_dump(mode="json", exclude_none=True, exclude={
                    "grant_id", "distribution_grant_id", "entitlement_version", "agent_id", "risk",
                })
                validate_payload(tool.input_schema, arguments)
                request = DriverRequestV2(
                    protocol=2, mode="delegated", tool_id=tool.tool_id, client_id=store.owner,
                    provider_id=tool.provider_id, connection_id=tool.connection_id, digest=tool.digest,
                    operation_id=key, arguments=arguments,
                )
                digest = intent_digest(request)
                if not callable(issue_proof):
                    raise AuthorityError()
                proof = issue_proof(request, grant)
                if (
                    not isinstance(proof, DelegationProof) or proof.claims.intent_digest != digest
                    or proof.claims.tool_id != tool.tool_id or proof.claims.grant_id != grant.grant_id
                ):
                    raise AuthorityError()
                with store.atomic():
                    settings = current_entitlements(store.db, store.cipher, store.owner)
                    if (
                        settings.version != leg.entitlement_version or not store.is_active(proof.claims)
                        or execution_mode(settings, leg.action) != "automatic"
                        or execution_mode(settings, operation.action) != "automatic"
                        or evidence_expires_at is None
                        or evidence_expires_at.tzinfo is None
                        or evidence_expires_at.utcoffset() is None
                        or store.now().astimezone(UTC) >= evidence_expires_at.astimezone(UTC)
                    ):
                        raise AuthorityError()
                    if leg.distribution_grant_id:
                        store.active(leg.distribution_grant_id)
            except (ValueError, OSError, PrivacyError, ExternalUncertain):
                return self._settle_delegated(store, principal, state, previous, "rejected", {}, denied=True)
        retryable_uncertain = (
            reconciliation.escalate(_result(tool.tool_id, key, "uncertain", {}), retryable=True)
            if tool.supports_status and reconciliation.has_remaining_checks(state)
            else uncertain
        )
        try:
            if checking and self._draining():
                reply = self.gateway._recover_status(tool, store.owner, state)
            else:
                reply = self.gateway.call(
                    tool, client_id=store.owner, arguments=arguments, operation_id=key,
                    method="get_status" if checking else "execute", proof=proof,
                )
            if reply.operation_id != key:
                return uncertain
            status, data = reply.status, self._safe_data(reply, principal)
        except ExternalDenied:
            if checking:
                return uncertain
            status, data = "rejected", {}
        except (ExternalUncertain, OSError):
            return retryable_uncertain
        except (PrivacyError, ValueError):
            return uncertain
        if status in {"pending", "uncertain"}:
            return retryable_uncertain
        return self._settle_delegated(store, principal, state, previous, status, data)

    def _settle_delegated(
        self, store: AuthorityStore, principal: PrivacyPrincipal, state: dict, previous: bytes,
        status: str, data: dict, *, denied: bool = False,
    ) -> dict:
        """Связывает подтверждённый результат с расходом или освобождением всей суммы."""
        if status not in {"succeeded", "cancelled", "rejected"}:
            raise AuthorityError()
        draft = state["draft"]
        result = _failure() if denied else _result(draft["tool_id"], draft["operation_id"], status, data)
        with store.db:
            for key in state["reservation_keys"]:
                store.finalize(key, committed=status == "succeeded")
            self._save(dict(state, status=status, result=result), principal, previous, transaction=store.db)
        return result
