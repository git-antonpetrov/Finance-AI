"""Предоставляет внутренний HTTP API через Unix-сокет или локальный мост контейнера."""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import asynccontextmanager, closing, contextmanager, nullcontext
from datetime import UTC, datetime
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import socket
from typing import Literal
from uuid import UUID

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
import uvicorn

from ..agents.supervisor.execution import (
    execute,
    install_privacy_log_filter,
    resolve_rag_search,
    validate_configuration,
)
from ..agents.supervisor.policy import EvidenceSource, Leg, Operation
from ..jobs.events import ProviderSignal, publish
from ..jobs.proactive import DelegatedDispatch
from ..jobs.scheduler import Scheduler
from ..jobs.queue import DispatchReconciliationPending, JobError, Jobs
from ..jobs.dialog_history import DialogHistoryStore, DialogNotFound
from ..jobs.worker import GramineWorker
from ..privacy import PrivacyEngine, PrivacyError, PrivacyKeyError, PrivacyPrincipal, PrivacyScope, PrivacyStorageError
from ..agents.knowledge.rag.reporting import RagReportingClient
from .user_issuer import UserIssuer, verifier_from_env
from .auth import Principal, RequestVerifier
from ..storage import activity, authority, goals, memory, postgres
from ..storage.entitlements import EntitlementError, Entitlements, save_trusted_entitlements
from ..shared.models import validate_identifier
from ..agents.supervisor.graph import MAX_MESSAGE_LENGTH
from ..shared.transport import API_PORT, HOST, uses_loopback
from ..tools.connectors.gateway import ExternalGateway
from ..tools.connectors.runtime import DelegatedCall, DynamicRuntime, ProofIssuer
from src.common.wire.connector import ExternalToolV2, canonical_json

_MAX_BODY = 64 * 1024


class Message(BaseModel):
    """Принимает только текст, без указаний владельца и прав доступа."""

    model_config = ConfigDict(extra="forbid", strict=True)
    message: str = Field(min_length=1, max_length=MAX_MESSAGE_LENGTH)


class Decision(BaseModel):
    """Связывает явно выраженное решение с конкретной версией проекта."""

    model_config = ConfigDict(extra="forbid", strict=True)
    operation_id: str
    draft_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    approved: bool


class Receipt(BaseModel):
    """Не раскрывает сохранённый результат повторной отправке без права tasks:read."""

    task_id: str
    thread_id: str
    status: str


class StateRequest(BaseModel):
    """Ограничивает поля подписанного запроса к состоянию владельца."""

    model_config = ConfigDict(extra="forbid", strict=True)

    def execute(self, path: str, owner: str) -> dict:
        """Выполняет операцию в рабочем потоке с отдельным соединением."""
        raise NotImplementedError


class DialogList(StateRequest):
    """Задаёт bounded страницу диалогов владельца."""

    limit: int = Field(default=50, ge=1, le=50)
    cursor: str | None = None

    def execute(self, path: str, owner: str) -> dict:
        """Возвращает список диалогов только после schema 5."""
        with closing(postgres.open_postgres(path)) as db:
            if not db.dialog_history_available:
                raise JobError(404, "disabled")
            return DialogHistoryStore(db, postgres.resolve_state_cipher(path), owner).list_dialogs(limit=self.limit, cursor=self.cursor)


class DialogHistory(StateRequest):
    """Задаёт bounded страницу расшифрованной истории одного диалога."""

    thread_id: str = Field(min_length=1, max_length=128)
    limit: int = Field(default=50, ge=1, le=50)
    cursor: str | None = None

    def execute(self, path: str, owner: str) -> dict:
        """Возвращает историю с owner-scoped проверкой в SQL."""
        with closing(postgres.open_postgres(path)) as db:
            if not db.dialog_history_available:
                raise JobError(404, "disabled")
            return DialogHistoryStore(db, postgres.resolve_state_cipher(path), owner).history(self.thread_id, limit=self.limit, cursor=self.cursor)


class AnalyticsList(StateRequest):
    """Задаёт bounded страницу структурированных аналитических отчётов."""

    limit: int = Field(default=50, ge=1, le=50)
    cursor: str | None = None
    from_at: str | None = None
    to_at: str | None = None
    currency: str | None = Field(default=None, pattern=r"^[A-Z]{3}$")

    def execute(self, path: str, owner: str) -> dict:
        """Возвращает только сохранённые отчёты, без текстового парсинга."""
        with closing(postgres.open_postgres(path)) as db:
            if not db.dialog_history_available:
                raise JobError(404, "disabled")
            return DialogHistoryStore(db, postgres.resolve_state_cipher(path), owner).analytics(
                limit=self.limit, cursor=self.cursor, from_at=self.from_at, to_at=self.to_at, currency=self.currency,
            )


class UnresolvedDecisions(StateRequest):
    """Читает durable записи решений, требующих сверки."""

    limit: int = Field(default=50, ge=1, le=50)
    cursor: str | None = None

    def execute(self, path: str, owner: str) -> dict:
        """Возвращает нерешённые решения владельца без раскрытия чужих записей."""
        with closing(postgres.open_postgres(path)) as db:
            if not db.dialog_history_available:
                raise JobError(404, "disabled")
            return DialogHistoryStore(db, postgres.resolve_state_cipher(path), owner).unresolved_decisions(limit=self.limit, cursor=self.cursor)


class IngestEvent(StateRequest, ProviderSignal):
    """Принимает привязку подключения к субъекту после проверки подписи сервера."""

    def execute(self, path: str, owner: str) -> dict:
        """Сохраняет событие в одной транзакции с задачей."""
        with closing(postgres.open_postgres(path, require_entitlements=True)) as db, db:
            return publish(Scheduler(db, postgres.resolve_state_cipher(path)), owner, self)


class ListSchedules(StateRequest):
    """Принимает пустой объект без селектора владельца."""

    def execute(self, path: str, owner: str) -> dict:
        """Читает только метаданные фоновой очереди субъекта."""
        with closing(postgres.open_postgres(path, require_entitlements=True)) as db, db:
            return {"schedules": Scheduler(db, postgres.resolve_state_cipher(path)).pending(owner)}


class CancelSchedule(StateRequest):
    """Принимает канонический идентификатор задачи."""

    task_id: str = Field(pattern=r"^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$")

    def execute(self, path: str, owner: str) -> dict:
        """Не различает чужие, отсутствующие и завершённые задачи."""
        with closing(postgres.open_postgres(path, require_entitlements=True)) as db, db:
            return {"cancelled": Scheduler(db, postgres.resolve_state_cipher(path)).cancel(owner, self.task_id)}


class EntitlementSync(StateRequest):
    """Принимает только настройки, заверенные пользовательским сервером."""

    snapshot_id: str = Field(pattern=r"\S")
    version: int = Field(gt=0, lt=2**63)
    tier: Literal["Free", "Pro", "Max", "Ultra"]
    modes: dict[str, Literal["disabled", "manual", "automatic"]]
    expires_at: str

    def execute(self, path: str, owner: str) -> dict:
        """Сохраняет актуальную версию и возвращает одинаковую квитанцию при повторе."""
        expiry = datetime.fromisoformat(self.expires_at)
        if expiry.utcoffset() is None or any(not action.strip() for action in self.modes):
            raise ValueError
        settings = Entitlements(self.snapshot_id, self.version, expiry, self.tier, self.modes)
        with closing(postgres.open_postgres(path, require_entitlements=True)) as db, db:
            save_trusted_entitlements(db, postgres.resolve_state_cipher(path), owner, settings)
        return {"snapshot_id": self.snapshot_id, "version": self.version}


class AuthorityRequest(StateRequest):
    """Открывает хранилище только для проверенного субъекта."""

    def execute(self, path: str, owner: str) -> dict:
        """Требует схему полномочий до чтения и записи."""
        with closing(postgres.open_postgres(path, require_core=True)) as db:
            return self.apply(authority.AuthorityStore(db, postgres.resolve_state_cipher(path), owner))

    def apply(self, store: authority.AuthorityStore) -> dict:
        """Передаёт запрос в хранилище владельца."""
        raise NotImplementedError


class IssueGrant(AuthorityRequest, authority.Grant):
    """Принимает заверенные условия одного полномочия."""

    def apply(self, store: authority.AuthorityStore) -> dict:
        """Возвращает постоянный идентификатор полномочия."""
        return {"grant_id": store.issue(self.model_dump())}


class RevokeGrant(AuthorityRequest):
    """Ограничивает отзыв одним полномочием."""

    grant_id: authority.Identifier

    def apply(self, store: authority.AuthorityStore) -> dict:
        """Фиксирует отзыв без раскрытия условий."""
        store.revoke(self.grant_id)
        return {"revoked": True}


class EmergencyStop(AuthorityRequest, authority.Stop):
    """Принимает отдельную подписанную команду остановки или её снятия."""

    active: bool

    def apply(self, store: authority.AuthorityStore) -> dict:
        """Изменяет только указанный запрет."""
        store.stop(self.model_dump(exclude={"active"}), active=self.active)
        return {"stop_id": self.stop_id, "active": self.active}


class AuthorityList(AuthorityRequest):
    """Принимает пустой объект без идентификатора клиента."""

    def apply(self, store: authority.AuthorityStore) -> dict:
        """Возвращает полномочия и остановки владельца."""
        return {"records": store.records()}


class ActivityList(StateRequest):
    """Ограничивает размер выборки активности владельца без селектора клиента."""

    limit: int = Field(default=100, ge=1, le=1000)

    def execute(self, path: str, owner: str) -> dict:
        """Возвращает события, агрегаты, квоту Free и сводку тарифа владельца."""
        with closing(postgres.open_postgres(path, require_core=True)) as db:
            log = activity.Activity(db, postgres.resolve_state_cipher(path), owner)
            return {
                "events": log.history(self.limit),
                "aggregates": log.aggregates(self.limit),
                "quota": log.free_quota(),
                "entitlements": log.entitlement_summary(),
            }


class GoalList(StateRequest):
    """Ограничивает выборку целей одной страницей владельца."""

    parent_id: str | None = None
    status: str | None = None
    limit: int = Field(default=100, ge=0, le=100)
    offset: int = Field(default=0, ge=0)

    def execute(self, path: str, owner: str) -> dict:
        """Вычисляет конфликты внутри возвращаемой выборки."""
        with goals.PostgresGoalStore(path) as store:
            records = store.list_goals(owner, **self.model_dump(exclude_unset=True))
        conflicts = goals.detect_goal_conflicts(records)
        return {
            "goals": [record.model_dump(mode="json") for record in records],
            "conflicts": {key: [item.model_dump(mode="json") for item in items] for key, items in conflicts.items()},
        }


class GoalUpsert(StateRequest):
    """Различает создание, замену и перенос по ревизии и наличию полей."""

    goal_id: str
    expected_revision: str | None = None
    parent_id: str | None = None
    payload: goals.GoalPayload | None = None

    def execute(self, path: str, owner: str) -> dict:
        """Сохраняет цель без безусловной перезаписи существующей ревизии."""
        revision = self.expected_revision
        payload = self.payload
        with goals.PostgresGoalStore(path) as store:
            if payload is None:
                if revision is None or "parent_id" not in self.model_fields_set:
                    raise ValueError
                record = store.reparent_goal(owner, self.goal_id, self.parent_id, expected_revision=revision)
            else:
                for target in {item.conflicting_goal_id for item in payload.conflicts}:
                    if store.get_goal(owner, target) is None:
                        raise goals.GoalNotFoundError
                payload = _evaluate_goal(payload)
                if revision is None:
                    record = store.create_goal(owner, self.goal_id, payload, parent_id=self.parent_id)
                else:
                    parent = self.model_dump(include={"parent_id"}, exclude_unset=True)
                    record = store.update_goal(owner, self.goal_id, payload, expected_revision=revision, **parent)
        return record.model_dump(mode="json")


def _evaluate_goal(payload: goals.GoalPayload) -> goals.GoalPayload:
    """Вычисляет прогресс и достижимость на один момент без преобразования сумм во float."""
    progress = payload.progress
    if progress.status == goals.GoalStatus.CANCELLED:
        raise ValueError
    # Ограничивает размер целых чисел при точном преобразовании Decimal во Fraction.
    for amount in (progress.current_amount, progress.target_amount):
        if amount is not None and abs(amount.as_tuple().exponent) > _MAX_BODY:
            raise ValueError
    if progress.target_amount is not None and progress.current_amount is not None:
        progress = goals.calculate_goal_progress(
            progress.current_amount, progress.target_amount, currency=progress.currency, notes=progress.notes,
            status=progress.status if "status" in progress.model_fields_set else None, updated_at=progress.updated_at,
        )
        payload = payload.model_copy(update={"progress": progress})
    feasibility = goals.assess_goal_feasibility(payload, as_of=payload.updated_at)
    return payload.model_copy(update={"feasibility": feasibility})


class GoalArchive(StateRequest):
    """Требует токен конкретной инкарнации цели для архивирования."""

    goal_id: str
    expected_revision: str

    def execute(self, path: str, owner: str) -> dict:
        """Сохраняет отменённую цель вместе с историей и связями."""
        with goals.PostgresGoalStore(path) as store:
            current = store.get_goal(owner, self.goal_id)
            if current is None:
                raise goals.GoalNotFoundError
            if self.expected_revision != current.revision:
                raise goals.GoalRevisionConflictError
            now = datetime.now(UTC)
            progress = current.payload.progress.model_copy(
                update={"status": goals.GoalStatus.CANCELLED, "updated_at": now}
            )
            payload = current.payload.model_copy(update={"progress": progress, "updated_at": now})
            record = store.update_goal(owner, self.goal_id, payload, expected_revision=self.expected_revision)
        return record.model_dump(mode="json")


class MemoryRequest(StateRequest):
    """Требует явную область памяти для каждой операции."""

    scope: str
    agent_id: str | None = None
    thread_id: str | None = None


class MemoryList(MemoryRequest):
    """Задаёт фильтр и границы страницы памяти."""

    kinds: list[str] | None = None
    include_stale: bool = True
    limit: int = Field(default=50, ge=0, le=100)
    offset: int = Field(default=0, ge=0)
    summarize: bool = False

    def execute(self, path: str, owner: str) -> dict:
        """Возвращает записи и по запросу сводку всей выбранной области на один момент."""
        filters = self.model_dump(exclude={"limit", "offset", "summarize"})
        now = datetime.now(UTC)
        with memory.PostgresMemoryStore(path) as store:
            records = store.list_memories(owner, **filters, limit=self.limit, offset=self.offset, now=now)
            result = {"memories": [record.model_dump(mode="json") for record in records]}
            if self.summarize:
                result["summary"] = store.summarize_memory(owner, **filters, now=now).model_dump(mode="json")
        return result


class MemoryUpsert(MemoryRequest):
    """Принимает содержимое, происхождение и необязательный срок жизни записи."""

    memory_id: str | None = None
    kind: str
    content: dict
    provenance: memory.MemoryProvenance
    ttl_seconds: float | None = None
    expires_at: str | None = None
    stale_after: str | None = None
    summary_text: str | None = None

    def execute(self, path: str, owner: str) -> dict:
        """Записывает память после проверки владельца указанного источника."""
        fields = self.model_dump()
        for key in ("expires_at", "stale_after"):
            if fields[key] is not None:
                fields[key] = datetime.fromisoformat(fields[key])
                if fields[key].utcoffset() is None:
                    raise ValueError
        with closing(postgres.open_postgres(path, require_core=True)) as db:
            source = self.provenance.thread_id
            if source is not None and not db.execute(
                "SELECT 1 FROM thread_owners WHERE thread_id=%s AND client_id=%s", (source, owner),
            ).fetchone():
                raise memory.MemoryAccessError
            if self.kind == "pending_task" and self.content.get("goal_id") is not None:
                target = self.content["goal_id"]
                if not isinstance(target, str):
                    raise ValueError
                if not db.execute(
                    "SELECT 1 FROM goals WHERE goal_id=%s AND client_id=%s", (target, owner),
                ).fetchone():
                    raise goals.GoalNotFoundError
            with memory.PostgresMemoryStore(path, conn=db) as store:
                record = store.upsert_memory(owner, **fields)
        return record.model_dump(mode="json")


class MemoryDelete(MemoryRequest):
    """Удаляет только запись из указанной области владельца."""

    memory_id: str

    def execute(self, path: str, owner: str) -> dict:
        """Скрывает различие между отсутствующей и недоступной записью."""
        with memory.PostgresMemoryStore(path) as store:
            if not store.delete_memory(owner, **self.model_dump()):
                raise memory.MemoryNotFoundError
        return {"deleted": True}


def _state_endpoint(scope: str, model: type[StateRequest]) -> Callable[[Request], Awaitable[dict]]:
    """Связывает маршрут с одним полномочием и одной схемой подписанного тела."""
    async def handle(request: Request) -> dict:
        """Проверяет подпись до разбора JSON и скрывает значения из исключений."""
        user, body = await _authorize(request, scope, payload=True)
        try:
            command = model.model_validate(_parse(body))
            return await asyncio.to_thread(command.execute, request.app.state.verifier.path, user.client_id)
        except (goals.GoalNotFoundError, memory.MemoryAccessError, memory.MemoryNotFoundError):
            raise HTTPException(404, "not_found") from None
        except (goals.GoalConflictError, EntitlementError):
            raise HTTPException(409, "conflict") from None
        except (ValueError, RecursionError, ArithmeticError, goals.GoalCycleError):
            pass
        except (goals.GoalStorageError, memory.MemoryStorageError):
            raise HTTPException(503, "unavailable") from None
        # Не сохраняет содержимое ошибки валидации в цепочке исключений HTTP.
        raise HTTPException(422, "invalid_request")

    return handle


def _parse(body: bytes) -> dict:
    """Разбирает объект UTF-8 без повторённых ключей и неоднозначных полей согласия."""
    def unique(pairs: list[tuple[str, object]]) -> dict:
        """Отклоняет повторённые имена, в том числе с альтернативным экранированием."""
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ValueError
        return fields

    def finite(value: str) -> float:
        """Отклоняет нестандартные константы и переполнение экспоненты."""
        number = float(value)
        if not math.isfinite(number):
            raise ValueError
        return number

    data = json.loads(body.decode("utf-8"), object_pairs_hook=unique, parse_constant=finite, parse_float=finite)
    if not isinstance(data, dict):
        raise ValueError
    json.dumps(data, ensure_ascii=False).encode("utf-8")
    return data


async def _read_body(request: Request) -> bytes:
    """Принимает ограниченное тело без кодирования и параметров URL."""
    if request.scope["query_string"] or "content-encoding" in request.headers:
        raise HTTPException(400, "invalid_request")
    size = request.headers.get("content-length")
    if size and (not size.isascii() or not size.isdigit() or len(size) > 6 or int(size) > _MAX_BODY):
        raise HTTPException(413, "body_too_large")
    body = bytearray()
    try:
        async with asyncio.timeout(5):
            async for chunk in request.stream():
                if len(body) + len(chunk) > _MAX_BODY:
                    raise HTTPException(413, "body_too_large")
                body.extend(chunk)
    except TimeoutError:
        raise HTTPException(408, "request_timeout") from None
    return bytes(body)


async def _authorize(request: Request, scope: str, *, payload: bool = False) -> tuple[Principal, bytes]:
    """Проверяет подпись над исходными байтами до разбора прикладного JSON."""
    body = await _read_body(request)
    path = request.scope["path"].encode("utf-8")
    if request.scope.get("raw_path", path) != path:
        raise HTTPException(401, "invalid_context")
    headers = request.headers.getlist("authorization")
    if len(headers) != 1:
        raise HTTPException(401, "invalid_context")
    verifier: RequestVerifier = request.app.state.verifier
    principal = await asyncio.to_thread(verifier.verify, headers[0], request.method, request.scope["path"], body, scope)
    if body and not payload:
        raise HTTPException(400, "unexpected_body")
    if payload and request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        raise HTTPException(415, "expected_json")
    return principal, body


def _report(jobs: Jobs) -> None:
    """Перечитывает клиентские сертификаты после возможного обновления."""
    client = resolve_rag_search(RagReportingClient.from_env)
    if client is not None:
        client.report(jobs.metrics())


async def _report_loop(jobs: Jobs) -> None:
    """Проверяет RAG независимо от наличия ключа выдачи пользовательских токенов."""
    while True:
        try:
            await asyncio.to_thread(_report, jobs)
        except Exception:
            # Недоступность мониторинга не должна останавливать обработку заданий.
            pass
        await asyncio.sleep(30)


def _build_delegated_executor(
    path: str,
    *,
    gateway_factory: Callable[[], ExternalGateway | None] = ExternalGateway.from_env,
    evidence_factory: Callable[[], EvidenceSource | None] | None = None,
    proof_issuer: ProofIssuer | None = None,
) -> Callable[[DelegatedDispatch], None]:
    """Собирает fail-closed исполнитель делегированных поручений для фоновой очереди.

    Без независимого издателя доказательств, источника подтверждений и внешнего шлюза
    исполнитель отклоняет поручение без обращения к провайдерам (эскалация на ручной разбор).
    Уже отправленное поручение штатный исполнитель сверяет и без ключа доказательств.
    """
    custom = proof_issuer is not None or evidence_factory is not None
    configured = not custom and verifier_from_env() is not None

    def execute_dispatch(dispatch: DelegatedDispatch) -> None:
        """Сначала ищет прежний исход, затем авторизует только новое поручение."""
        gateway = gateway_factory()
        if gateway is None:
            raise authority.AuthorityError("Недоступен внешний шлюз.")
        principal = PrivacyPrincipal(dispatch.client_id, PrivacyScope.DIALOG, f"goal:{dispatch.goal_id}")
        with PrivacyEngine.for_runtime() as privacy:
            runtime = DynamicRuntime(gateway, privacy, path)
            digest = None
            if not custom:
                digest = sha256(canonical_json(dispatch.model_dump())).hexdigest()
                result = runtime.recover_dispatch(principal, dispatch.operation_id, digest)
                if result is not None:
                    return finish(result)
            if configured:
                issuer = UserIssuer(dispatch)
                evidence, issue = issuer, issuer.issue
            else:
                evidence = evidence_factory() if evidence_factory is not None else None
                issue = proof_issuer
            if evidence is None or issue is None:
                raise authority.AuthorityError("Делегированное исполнение не настроено.")
            operation = prepare(dispatch)
            grant_source = operation.legs[0].source
            candidates = [
                candidate
                for candidate in runtime.available(dispatch.client_id).values()
                if isinstance(candidate, ExternalToolV2)
                and candidate.delegated_write is True
                and candidate.effect == "write"
                and candidate.provider_id == grant_source.provider
                and candidate.connection_id == grant_source.connection
                and runtime.select_delegated_write(principal, candidate) == candidate
            ]
            if len(candidates) != 1:
                raise authority.AuthorityError("Не найден однозначный инструмент делегированной записи.")
            result = runtime.execute_delegated(
                DelegatedCall(operation, candidates[0], digest),
                principal=principal,
                evidence=evidence,
                issue_proof=issue,
            )
        finish(result)

    def prepare(dispatch: DelegatedDispatch) -> Operation:
        """Строит единственную часть распоряжения по действующему полномочию владельца."""
        with closing(postgres.open_postgres(path, require_entitlements=True)) as db:
            cipher = postgres.resolve_state_cipher(path)
            store = authority.AuthorityStore(db, cipher, dispatch.client_id)
            grant = store.active(dispatch.grant_id)
            if (
                grant.action != dispatch.action
                or grant.agent_id != dispatch.agent_id
                or grant.currency != dispatch.currency
            ):
                raise authority.AuthorityError("Параметры поручения не соответствуют полномочию.")
            leg = Leg(
                action=grant.action,
                agent_id=grant.agent_id,
                instrument=grant.instrument,
                source=grant.source,
                destination=grant.destination,
                payee=grant.payee,
                risk=grant.risk,
                currency=dispatch.currency,
                grant_id=grant.grant_id,
                amount=dispatch.amount,
                entitlement_version=dispatch.entitlement_version,
            )
            return Operation(
                operation_id=dispatch.operation_id,
                registry_version=store.registry.version,
                action=grant.action,
                legs=(leg,),
            )

    def finish(result: dict) -> None:
        """Сообщает очереди о необходимости сверки без повторной записи."""
        status = result.get("status")
        if status == "operation_completed":
            return
        if status in ("operation_uncertain", "reconciliation_required", "pending"):
            raise DispatchReconciliationPending(
                requires_manual_review=not bool(result.get("reconciliation_retryable", False))
            )
        raise authority.AuthorityError("Делегированная операция не завершена.")

    return execute_dispatch


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Проверяет конфигурацию и открывает единую очередь. При остановке завершает её работников."""
    install_privacy_log_filter()
    path = postgres.state_locator()
    key = os.environ.get("AGENT_RUNTIME_ISSUER_KEY", "")
    validate_configuration(require_model=bool(key))
    verifier = RequestVerifier(path, key)
    app.state.verifier = verifier
    if uses_loopback() and verifier.enabled and app.state.worker is None:
        raise RuntimeError("Для очереди Gramine требуется заранее запущенный процесс.")
    delegated_executor = app.state.delegated_executor or _build_delegated_executor(path)
    # В Gramine один поток владеет каналом постоянного дочернего процесса.
    jobs = Jobs(
        path, execute, key_path=os.environ["AGENT_RUNTIME_JOBS_KEY_FILE"],
        workers=1 if uses_loopback() else 2, enabled=verifier.enabled,
        process=app.state.worker,
        delegated_executor=delegated_executor,
    )
    app.state.jobs = jobs
    jobs.start()
    reporter = asyncio.create_task(_report_loop(jobs))
    try:
        yield
    finally:
        reporter.cancel()
        await asyncio.gather(reporter, return_exceptions=True)
        jobs.close()
        # Uvicorn повторно направляет SIGTERM после окончания lifespan.
        if app.state.worker is not None:
            app.state.worker.close()


def _create_app(
    worker: GramineWorker | None = None,
    *,
    delegated_executor: Callable[[DelegatedDispatch], None] | None = None,
) -> FastAPI:
    """Собирает API без схемы, отладочных страниц и перенаправлений."""
    install_privacy_log_filter()
    app = FastAPI(openapi_url=None, redirect_slashes=False, lifespan=_lifespan)
    app.state.worker = worker
    app.state.delegated_executor = delegated_executor

    @app.exception_handler(JobError)
    async def job_error(request: Request, error: JobError) -> JSONResponse:
        """Возвращает согласованный код без внутренних деталей."""
        return JSONResponse({"detail": error.code}, status_code=error.status_code)

    @app.exception_handler(DialogNotFound)
    async def dialog_not_found(request: Request, error: DialogNotFound) -> JSONResponse:
        """Скрывает наличие чужих или отсутствующих диалогов."""
        return JSONResponse({"detail": "not_found"}, status_code=404)

    @app.exception_handler(PrivacyError)
    async def privacy_error(request: Request, error: PrivacyError) -> JSONResponse:
        """Возвращает согласованный код ошибки защиты данных без ПДн и секретов."""
        status_code = 503 if isinstance(error, (PrivacyKeyError, PrivacyStorageError)) else 422
        return JSONResponse({"detail": error.code}, status_code=status_code)

    @app.exception_handler(postgres.PostgresError)
    @app.exception_handler(OSError)
    async def storage_error(request: Request, error: Exception) -> JSONResponse:
        """Скрывает расположение хранилища и параметры исключений."""
        return JSONResponse({"detail": "unavailable"}, status_code=503)

    @app.get("/health")
    @app.get("/ready")
    def health(request: Request) -> dict:
        """Различает исправность процесса и возможность принимать подписанные запросы."""
        if not request.app.state.jobs.healthy():
            raise HTTPException(503, "unavailable")
        enabled = request.app.state.verifier.enabled
        if request.scope["path"] == "/ready" and not enabled:
            raise HTTPException(503, "issuer_not_configured")
        return {"status": "ok", "authorized_api": enabled}

    @app.post("/v1/dialogs", status_code=201)
    async def create_dialog(request: Request) -> dict:
        """Создаёт принадлежащий проверенному владельцу диалог."""
        user, _ = await _authorize(request, "dialogs:create")
        return await asyncio.to_thread(request.app.state.jobs.create, user.client_id, user.request_id)

    @app.post("/v1/dialogs/{thread_id:uuid}/messages", status_code=202, response_model=Receipt)
    async def submit_message(request: Request, thread_id: UUID) -> dict:
        """Ставит новое сообщение в очередь конкретного диалога."""
        user, body = await _authorize(request, "messages:send", payload=True)
        try:
            message = Message.model_validate(_parse(body)).message
            message.encode("utf-8")
            if not message.strip():
                raise ValueError
        except (ValueError, RecursionError):
            raise HTTPException(422, "invalid_message") from None
        return await asyncio.to_thread(
            request.app.state.jobs.submit, user.client_id, user.request_id, str(thread_id), message=message,
        )

    @app.post("/v1/dialogs/{thread_id:uuid}/decisions", status_code=202, response_model=Receipt)
    async def submit_decision(request: Request, thread_id: UUID) -> dict:
        """Подтверждает или отклоняет проект без вызова модели."""
        user, body = await _authorize(request, "operations:decide", payload=True)
        try:
            decision = Decision.model_validate(_parse(body))
            decision.operation_id.encode("utf-8")
            if validate_identifier(decision.operation_id) != decision.operation_id:
                raise ValueError
        except (ValueError, RecursionError):
            raise HTTPException(422, "invalid_decision") from None
        return await asyncio.to_thread(
            request.app.state.jobs.submit, user.client_id, user.request_id, str(thread_id), **decision.model_dump(),
        )

    @app.get("/v1/tasks/{task_id:uuid}")
    async def read_task(request: Request, task_id: UUID) -> dict:
        """Показывает состояние и результат задачи владельцу."""
        user, _ = await _authorize(request, "tasks:read")
        return await asyncio.to_thread(request.app.state.jobs.get, user.client_id, str(task_id))

    @app.post("/v1/tasks/{task_id:uuid}/cancel")
    async def cancel_task(request: Request, task_id: UUID) -> dict:
        """Отменяет ещё не начатую задачу владельца."""
        user, _ = await _authorize(request, "tasks:cancel")
        return await asyncio.to_thread(request.app.state.jobs.cancel, user.client_id, str(task_id))

    app.post("/v1/events/ingest")(_state_endpoint("events:ingest", IngestEvent))
    app.post("/v1/dialogs/list")(_state_endpoint("dialogs:read", DialogList))

    @app.post("/v1/dialogs/{thread_id}/history")
    async def read_dialog_history(request: Request, thread_id: str) -> dict:
        """Читает историю по идентификатору пути и подписанным параметрам страницы."""
        user, body = await _authorize(request, "dialogs:read", payload=True)
        try:
            params = _parse(body)
            if not isinstance(params, dict):
                raise ValueError
            params["thread_id"] = thread_id
            model = DialogHistory.model_validate(params)
        except (ValueError, RecursionError):
            raise HTTPException(422, "invalid_request") from None
        return await asyncio.to_thread(model.execute, request.app.state.verifier.path, user.client_id)

    app.post("/v1/analytics/list")(_state_endpoint("analytics:read", AnalyticsList))
    app.post("/v1/decisions/unresolved")(_state_endpoint("decisions:read", UnresolvedDecisions))
    app.post("/v1/schedules/list")(_state_endpoint("schedules:read", ListSchedules))
    app.post("/v1/schedules/cancel")(_state_endpoint("schedules:cancel", CancelSchedule))
    app.post("/v1/authority/grants")(_state_endpoint("authority:grant", IssueGrant))
    app.post("/v1/authority/revoke")(_state_endpoint("authority:revoke", RevokeGrant))
    app.post("/v1/authority/stop")(_state_endpoint("authority:stop", EmergencyStop))
    app.post("/v1/authority/list")(_state_endpoint("authority:read", AuthorityList))
    app.post("/v1/activity/list")(_state_endpoint("activity:read", ActivityList))
    app.post("/v1/entitlements/sync")(_state_endpoint("entitlements:sync", EntitlementSync))
    app.post("/v1/goals/list")(_state_endpoint("goals:read", GoalList))
    app.post("/v1/goals/upsert")(_state_endpoint("goals:write", GoalUpsert))
    app.post("/v1/goals/archive")(_state_endpoint("goals:archive", GoalArchive))
    app.post("/v1/memory/list")(_state_endpoint("memory:read", MemoryList))
    app.post("/v1/memory/upsert")(_state_endpoint("memory:write", MemoryUpsert))
    app.post("/v1/memory/delete")(_state_endpoint("memory:delete", MemoryDelete))

    return app


class RuntimeServer(uvicorn.Server):
    """Завершает HTTP-сервис при отказе очереди, чтобы Compose восстановил весь процесс."""

    async def on_tick(self, counter: int) -> bool:
        """Запрашивает штатную остановку с закрытием PostgreSQL и дочерних процессов."""
        jobs = self.config.app.state.jobs
        # Проверяем сессию с блокировкой даже без запросов и заданий.
        if counter % 50 == 0 and not jobs.failed:
            await asyncio.to_thread(jobs.healthy)
        return jobs.failed or await super().on_tick(counter)


@contextmanager
def _listener() -> Iterator[socket.socket]:
    """Открывает сокет внутри контейнера. Второй экземпляр не может заменить работающий сокет."""
    if uses_loopback():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((HOST, API_PORT))
            yield listener
        return

    import fcntl

    path = Path(os.environ["AGENT_RUNTIME_SOCKET"])
    with path.with_suffix(".lock").open("a") as lock, socket.socket(socket.AF_UNIX) as listener:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if path.is_socket():
            path.unlink()
        listener.bind(str(path))
        try:
            yield listener
        finally:
            path.unlink(missing_ok=True)


def main() -> None:
    """Запускает один экземпляр подписанного API на выделенном локальном сокете."""
    os.umask(0o077)
    start_worker = uses_loopback() and bool(os.environ.get("AGENT_RUNTIME_ISSUER_KEY"))
    worker = closing(GramineWorker(execute)) if start_worker else nullcontext()
    with worker as process, _listener() as listener:
        config = uvicorn.Config(
            _create_app(process), access_log=False, proxy_headers=False, server_header=False, ws="none",
            limit_concurrency=32, timeout_keep_alive=0 if uses_loopback() else 5,
            timeout_graceful_shutdown=10, lifespan="on",
        )
        server = RuntimeServer(config)
        server.run(sockets=[listener])
        if not server.started or config.app.state.jobs.failed:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
