"""Собирает корневой граф Supervisor, подграфы и жизненный цикл подтверждения операций."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import closing, contextmanager, nullcontext
from contextvars import Context, ContextVar
import copy
from dataclasses import asdict, dataclass, replace
from datetime import UTC
from functools import partial
import json
from pathlib import Path
from string import hexdigits
import threading
from typing import TYPE_CHECKING, Any, Literal, Protocol, TypedDict
import uuid
import weakref

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.graph import END, START, StateGraph
from langsmith import tracing_context
from pydantic import BaseModel, ConfigDict, Field, model_validator

from src.common.wire.connector import BANK_PROVIDERS, decode_json

from ...llm.vertex import _default_route_schema
from ...privacy import (
    REDACTED_SECRET_PLACEHOLDER,
    TOKEN_REGEX,
    UNTRUSTED_REF_PLACEHOLDER,
    PrivacyAuthSecretInputError,
    PrivacyEgressViolationError,
    PrivacyEngine,
    PrivacyError,
    PrivacyPrincipal,
    PrivacyScope,
    TrustZone,
    get_active_privacy_context,
)
from ...shared.models import (
    MAX_MESSAGE_LENGTH,
    ModelCallError,
    Route,
    mask_account_number,
    mask_card_number,
    mask_wallet_number,
    sanitize_card_text,
    validate_approval,
    validate_identifier,
)
from ...storage import postgres
from ...storage.authority import AuthorityError, AuthorityStore
from ...storage.checkpointer import PostgresCheckpointSaver
from ...storage.entitlements import (
    ACTIONS,
    ClaimedJobContext,
    EntitlementError,
    Entitlements,
    QuotaExceeded,
    current_entitlements,
    execution_mode,
    permits_activity,
    reserve_free_consultation,
    verify_claimed_job,
)
from ...storage.thread_owners import InMemoryThreadOwnerStore, ThreadOwnerStore
from ..analytics.graph import AnalyticsRuntime
from ..analytics.models import AnalyticsResult, AnalyticsStatus, sanitize_analytics_text
from ..digital_ruble import planning as digital_planning
from ..knowledge.graph import KnowledgeAgent
from ..knowledge.models import Mode
from ..knowledge.rag import MAX_RAG_HITS, RagHit, RagStatus
from ..knowledge.routing import (
    Consultation,
    InsufficientEvidence,
    choose_mode,
    consultation,
    requires_check,
    valid_question,
)
from . import tool_loop
from .coordination import Coordinator, PlanLimit, stopped
from .instructions import EXTERNAL_INSTRUCTION, SANDBOX_INSTRUCTION, SUPERVISOR_INSTRUCTION
from .planning import JOB_DEADLINE, Plan, remaining_time

if TYPE_CHECKING:
    from src.common.wire.connector import ExternalTool

    from ...privacy.store import StateCipher
    from ...tools.connectors.runtime import DynamicRuntime

MAX_DECISION_LENGTH = 16_384
MAX_REPLY_LENGTH = 3000
RECURSION_LIMIT = 24

Status = (
    Literal[
        "plan_completed",
        "plan_abstained",
        "plan_error",
        "plan_limit",
        "answer",
        "clarify",
        "branch_unavailable",
        "consultation_quota_exhausted",
        "model_error",
        "privacy_rejected",
        "external_result",
        "awaiting_confirmation",
        "operation_completed",
        "operation_uncertain",
        "operation_rejected",
        "operation_cancelled",
    ]
    | RagStatus
    | AnalyticsStatus
)

_BRANCH_NAMES: dict[Route, str] = {
    "rag": "Поиск по базе знаний недоступен: сервис поиска не подключён.",
    "bank": "Банковские операции недоступны: подключение к банковскому провайдеру не настроено.",
    "invest": "Инвестиционные операции недоступны: подключение к инвестиционному провайдеру не настроено.",
    "digital": "Операции с цифровым рублём недоступны: подключение к провайдеру цифрового рубля не настроено.",
    "analytics": "Аналитическая ветка недоступна: аналитический модуль не подключён.",
}

_MODEL_ERROR_MESSAGE = "Не удалось обработать запрос с помощью модели."

_DOMAIN_ACTIONS: dict[str, frozenset[str]] = {
    "bank": frozenset({"transfer_self", "transfer_third_party", "payment", "balance_distribution"}),
    "digital": frozenset({"transfer_self", "transfer_third_party", "payment", "balance_distribution"}),
    "invest": frozenset({"investment"}),
}


def _resolve_write_action(tool_id: str | None, domain: str | None) -> str | None:
    """Связывает инструмент записи с каноническим действием реестра и его доменом."""
    if not isinstance(tool_id, str) or not isinstance(domain, str):
        return None
    allowed_for_domain = _DOMAIN_ACTIONS.get(domain)
    if not allowed_for_domain:
        return None
    candidate = tool_id.rsplit(".", 1)[-1].rsplit(":", 1)[-1]
    if candidate in ACTIONS.actions and candidate in allowed_for_domain:
        return candidate
    return None


def _allows_write_action(settings: Entitlements, action: str | None) -> bool:
    """Проверяет разрешение конкретного канонического действия в действующем снимке тарифа."""
    if action is None:
        return False
    return execution_mode(settings, action) != "disabled"


class EntitlementGuard:
    """Проверяет контекст задачи, тарифные ограничения и резерв бесплатных консультаций в PostgreSQL."""

    def __init__(
        self,
        db_path: str | Path,
        state_cipher: StateCipher,
        *,
        job_context: ClaimedJobContext | None = None,
    ) -> None:
        """Связывает проверку прав с хранилищем состояния, шифром и контекстом задачи."""
        self._db_path = db_path
        self._state_cipher = state_cipher
        self._default_context = job_context

    def _resolve_context(
        self,
        client_id: str | None,
        override: ClaimedJobContext | Mapping[str, Any] | None,
    ) -> ClaimedJobContext:
        """Требует подтверждённый контекст задачи, совпадающий с владельцем."""
        raw = override if override is not None else self._default_context
        if raw is None:
            raise PermissionError("Требуется подтверждённый контекст задачи.")
        try:
            ctx = raw if isinstance(raw, ClaimedJobContext) else ClaimedJobContext.from_wire(raw)
        except EntitlementError as exc:
            raise PermissionError("Некорректный контекст задачи.") from exc
        if client_id is None or ctx.owner != client_id:
            raise PermissionError("Владелец контекста задачи не совпадает.")
        return ctx

    def schema_available(self) -> bool:
        """Проверяет наличие схемы настроек и квот версии 4."""
        with closing(postgres.open_postgres(self._db_path)) as db:
            return db.entitlements_available

    def verify_context(
        self,
        client_id: str | None,
        override: ClaimedJobContext | Mapping[str, Any] | None = None,
    ) -> ClaimedJobContext:
        """Сверяет аренду и поколение задачи с постоянным состоянием PostgreSQL."""
        ctx = self._resolve_context(client_id, override)
        with closing(postgres.open_postgres(self._db_path)) as db:
            try:
                verify_claimed_job(db, ctx)
            except (EntitlementError, postgres.OperationalError) as exc:
                raise PermissionError("Контекст задачи не подтверждён в хранилище.") from exc
        return ctx

    def load_entitlements(self, client_id: str) -> tuple[bool, Entitlements | None]:
        """Возвращает признак доступности схемы v4 и действующий снимок тарифа владельца."""
        with closing(postgres.open_postgres(self._db_path)) as db:
            if not db.entitlements_available:
                return False, None
            with db:
                try:
                    return True, current_entitlements(db, self._state_cipher, client_id)
                except EntitlementError:
                    return True, None

    def reserve_consultation(self, ctx: ClaimedJobContext) -> None:
        """Резервирует бесплатную консультацию в короткой транзакции до обращения к модели."""
        with closing(postgres.open_postgres(self._db_path, require_entitlements=True)) as db, db:
            reservation = reserve_free_consultation(db, self._state_cipher, ctx.to_consultation())
            if not reservation.acquired:
                raise PermissionError("Повторное использование резерва консультации запрещено.")

    def authorize_write_action(
        self,
        client_id: str,
        tool_id: str | None,
        domain: str | None,
        db: postgres.Connection | None = None,
    ) -> None:
        """Перепроверяет право на каноническое действие записи под блокировкой владельца в PostgreSQL."""
        action = _resolve_write_action(tool_id, domain)
        if action is None:
            raise PermissionError("Финансовое исполнение недоступно для текущего тарифа.")

        def _check_on(conn: postgres.Connection) -> None:
            if not conn.entitlements_available:
                raise PermissionError("Финансовое исполнение недоступно для текущего тарифа.")
            conn.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(current_schema() || ':entitlements:' || %s, 0))",
                (client_id,),
            )
            try:
                settings = current_entitlements(conn, self._state_cipher, client_id)
            except EntitlementError as exc:
                raise PermissionError("Финансовое исполнение недоступно для текущего тарифа.") from exc
            if not _allows_write_action(settings, action):
                raise PermissionError("Финансовое исполнение недоступно для текущего тарифа.")
            try:
                AuthorityStore(conn, self._state_cipher, client_id).check_stops(action=action)
            except AuthorityError as exc:
                raise PermissionError("Действие остановлено.") from exc

        if db is not None:
            _check_on(db)
            return
        with closing(postgres.open_postgres(self._db_path)) as conn:
            if not conn.entitlements_available:
                raise PermissionError("Финансовое исполнение недоступно для текущего тарифа.")
            with conn:
                _check_on(conn)


class SupervisorModel(Protocol):
    """Определяет границу вызова модели с отдельной системной инструкцией."""

    def generate(self, instruction: str, message: str) -> str:
        """Возвращает одно JSON-решение или вызывает ModelCallError при сбое модели.

        Аргументы:
            instruction: Системная инструкция маршрутизатора.
            message: Пользовательское сообщение.

        Возвращает:
            Строку JSON с выбранным маршрутом и необязательным текстом.

        Вызывает:
            ModelCallError: Вызов модели завершился ошибкой или вернул непригодный ответ.
        """


class _InvalidDecision(Exception):
    """Запрещает локальное выполнение при нарушении формата ответа модели."""


class _InvalidPlan(Exception):
    """Отделяет ошибку плана от отказа модели с локальным аналитическим резервом."""


class _Decision(BaseModel):
    """Проверяет недоверенный выбор модели и текст для диалоговых маршрутов."""

    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)

    route: Route | Literal["external"]
    text: str | None = Field(default=None, min_length=1, max_length=MAX_REPLY_LENGTH)
    plan: Plan | None = None
    knowledge_mode: Mode | None = None
    knowledge_query: str | None = Field(default=None, min_length=1, max_length=400)
    tool_id: str | None = Field(default=None, min_length=1, max_length=128)
    arguments: dict[str, Any] | None = None
    continue_after_result: bool = False
    cancel_operation_id: str | None = Field(default=None, min_length=1, max_length=128)

    @model_validator(mode="after")
    def _validate_dialog_text(self) -> "_Decision":
        """Требует непустой текст для ответа или уточнения."""
        if self.route == "plan":
            if self.plan is None or self.model_fields_set != {"route", "plan"}:
                raise ValueError("Ожидается только план чтения.")
        elif "plan" in self.model_fields_set:
            raise ValueError("План не относится к этому маршруту.")
        if self.route in ("answer", "clarify") and self.text is None:
            raise ValueError("Для диалогового маршрута нужен текст.")
        if self.route == "external":
            if not self.tool_id or self.arguments is None or self.text is not None:
                raise ValueError("Внешний вызов требует идентификатора и аргументов.")
        elif self.model_fields_set.intersection({
            "tool_id", "arguments", "cancel_operation_id", "continue_after_result",
        }):
            raise ValueError("Аргументы внешнего вызова не относятся к этому маршруту.")
        return self


_TRANSIENT_DECISION: ContextVar[_Decision | None] = ContextVar("_TRANSIENT_DECISION", default=None)


@dataclass(frozen=True, slots=True)
class SupervisorResult:
    """Хранит статус графа и явно отделяет текст модели от данных инструментов и подтверждений."""

    status: Status
    route: Route | Literal["external"] | None
    message: str
    model_text: str | None = None
    hits: tuple[RagHit, ...] = ()
    thread_id: str | None = None
    requires_confirmation: bool = False
    confirmation: dict[str, Any] | None = None
    bank_data: dict[str, Any] | None = None
    invest_data: dict[str, Any] | None = None
    digital_data: dict[str, Any] | None = None
    analytics_data: dict[str, Any] | None = None
    external_data: dict[str, Any] | None = None
    knowledge_data: dict[str, Any] | None = None
    plan_data: dict[str, Any] | None = None
    code: str | None = None
    reset_at: str | None = None
    requires_manual_review: bool = False


class _GraphInput(TypedDict):
    """Принимает сообщение, проверенного владельца и идентификатор потока."""

    message: str
    owner_client_id: str | None
    thread_id: str


class _GraphOutput(TypedDict):
    """Возвращает сериализуемый итог корневого графа."""

    result_payload: dict[str, Any] | None


class _GraphState(_GraphInput, _GraphOutput, total=False):
    """Хранит промежуточные решения графа строго в JSON-словарях."""

    decision_data: dict[str, Any] | None


class Supervisor:
    """Выполняет маршрутизацию, подграфы и возобновление операций через корневой граф LangGraph."""

    def __init__(
        self,
        model: SupervisorModel | None = None,
        *,
        continuation_model: Callable[[], Any] | None = None,
        suggest_topic: Callable[[str], None] | None = None,
        analytics_runtime: AnalyticsRuntime | None = None,
        local_analytics_runtime: AnalyticsRuntime | None = None,
        dynamic_runtime: DynamicRuntime | None = None,
        checkpointer: BaseCheckpointSaver[Any] | None = None,
        thread_owner_store: ThreadOwnerStore | None = None,
        privacy_engine: PrivacyEngine | None = None,
        entitlement_guard: EntitlementGuard | None = None,
    ) -> None:
        """Компилирует граф с заданной моделью, подграфами, checkpointer и хранилищем владельцев потоков.

        Аргументы:
            model: Модель маршрутизатора или ``None``.
            suggest_topic: Обработчик заявок на пополнение базы знаний или ``None``.
            analytics_runtime: Настроенный аналитический подграф или ``None``.
            dynamic_runtime: Доверенный доступ к внешнему каталогу для текущего запуска или ``None``.
            checkpointer: Постоянный или оперативный checkpointer LangGraph.
            thread_owner_store: Постоянное или оперативное хранилище владельцев диалоговых потоков.
            privacy_engine: Общий движок защиты ПДн, секретов и привязок или ``None``.
            entitlement_guard: Проверка контекста задачи, тарифных ограничений и квоты или ``None``.
        """
        self._model = model
        self._continuation_model = continuation_model
        self._analytics = analytics_runtime
        self._dynamic = dynamic_runtime
        self._suggest_topic = suggest_topic
        self._entitlement_guard = entitlement_guard
        self._checkpointer: BaseCheckpointSaver[Any] = (
            checkpointer
            if checkpointer is not None
            else InMemorySaver(serde=JsonPlusSerializer(pickle_fallback=False, allowed_msgpack_modules=None))
        )
        self._thread_owner_store: ThreadOwnerStore = (
            thread_owner_store if thread_owner_store is not None else InMemoryThreadOwnerStore()
        )
        self._privacy_finalizer: weakref.finalize | None = None
        if privacy_engine is not None:
            self._privacy_engine = privacy_engine
            self._owns_privacy_engine = False
        else:
            inferred_db_path = (
                getattr(self._thread_owner_store, "db_path", None)
                or getattr(self._checkpointer, "db_path", None)
                or getattr(getattr(analytics_runtime, "_store", None), "db_path", None)
            )
            if inferred_db_path is not None and str(inferred_db_path).strip() not in ("", ":memory:"):
                self._privacy_engine = PrivacyEngine.from_db_path(inferred_db_path)
            else:
                self._privacy_engine = PrivacyEngine.for_runtime()
            self._owns_privacy_engine = True
            self._privacy_finalizer = weakref.finalize(self, self._privacy_engine.close)

        if self._analytics is not None and getattr(self._analytics, "_privacy_engine", None) is None:
            binder_fn = getattr(self._analytics, "bind_privacy_engine", None)
            if callable(binder_fn):
                binder_fn(self._privacy_engine)

        self._local_analytics: AnalyticsRuntime | None = None
        if local_analytics_runtime is not None:
            self._local_analytics = local_analytics_runtime
            if getattr(self._local_analytics, "_privacy_engine", None) is None:
                binder_fn = getattr(self._local_analytics, "bind_privacy_engine", None)
                if callable(binder_fn):
                    binder_fn(self._privacy_engine)
        elif self._analytics is not None:
            if getattr(self._analytics, "_model", None) is None:
                self._local_analytics = self._analytics
            elif isinstance(self._analytics, AnalyticsRuntime):
                self._local_analytics = AnalyticsRuntime(
                    self._analytics._store,
                    None,
                    clock=self._analytics._clock,
                    privacy_engine=self._privacy_engine,
                )

        self._thread_locks_guard = threading.Lock()
        self._thread_locks: dict[str, tuple[threading.RLock, int]] = {}
        self._held_thread_locks = threading.local()

        graph = StateGraph(
            _GraphState,
            input_schema=_GraphInput,
            output_schema=_GraphOutput,
        )
        graph.add_node("decide", self._decide)
        graph.add_node("reply", _reply)
        graph.add_node("branch_unavailable", _branch_unavailable)
        graph.add_node("model_error", _model_error)
        graph.add_edge(START, "decide")
        routes = [
            "reply",
            "branch_unavailable",
            "model_error",
        ]
        if self._dynamic is not None:
            graph.add_node("rag", self._search_rag)
            graph.add_edge("rag", END)
            routes.append("rag")
        if self._analytics is not None:
            graph.add_node("analytics", self._analytics_node)
            graph.add_edge("analytics", END)
            routes.append("analytics")
        graph.add_conditional_edges("decide", self._next_node, routes)
        graph.add_edge("reply", END)
        graph.add_edge("branch_unavailable", END)
        graph.add_edge("model_error", END)
        self._graph = graph.compile(checkpointer=self._checkpointer)

    def close(self) -> None:
        """Закрывает внутренний движок защиты ПДн, если он был создан самим супервизором."""
        if self._privacy_finalizer is not None:
            self._privacy_finalizer.detach()
            self._privacy_finalizer = None
        if self._owns_privacy_engine:
            self._privacy_engine.close()
        self._owns_privacy_engine = False

    @staticmethod
    def _dialog_principal(client_id: str | None, thread_id: str) -> PrivacyPrincipal:
        """Формирует область изоляции диалога с безопасным замещением анонимного владельца."""
        owner = client_id if client_id is not None else f"__anon_{thread_id}"
        return PrivacyPrincipal(owner, PrivacyScope.DIALOG, thread_id)

    def _format_dialog_reply(self, text: str, *, client_id: str | None, thread_id: str) -> str:
        """Показывает только маски платёжных реквизитов в свободном тексте модели."""
        principal = self._dialog_principal(client_id, thread_id)

        def _mask_payment_or_secret(match: Any) -> str:
            """Преобразует платёжный токен в маску и необратимо скрывает токены секретов."""
            token = match.group(0)
            tag = match.group(1)
            if tag == "AUTH_SECRET":
                return REDACTED_SECRET_PLACEHOLDER
            if tag not in ("CARD", "ACCOUNT", "WALLET"):
                return UNTRUSTED_REF_PLACEHOLDER
            raw = self._privacy_engine.resolve_token(token, principal=principal, strict=False)
            if raw == UNTRUSTED_REF_PLACEHOLDER:
                return UNTRUSTED_REF_PLACEHOLDER
            if tag == "CARD":
                return mask_card_number(raw)
            if tag == "ACCOUNT":
                return mask_account_number(raw)
            return mask_wallet_number(raw)

        return sanitize_analytics_text(TOKEN_REGEX.sub(_mask_payment_or_secret, text)) or ""

    @contextmanager
    def _acquire_thread_lock(self, thread_id: str) -> Iterator[None]:
        """Сериализует операции графа в одном ``thread_id`` с безопасной реентерабельностью."""
        held: dict[str, int] | None = getattr(self._held_thread_locks, "counts", None)
        if held is None:
            held = {}
            self._held_thread_locks.counts = held
        depth = held.get(thread_id, 0)
        if depth > 0:
            held[thread_id] = depth + 1
            try:
                yield
            finally:
                held[thread_id] = depth
            return

        with self._thread_locks_guard:
            lock, refcount = self._thread_locks.get(thread_id, (threading.RLock(), 0))
            self._thread_locks[thread_id] = (lock, refcount + 1)
        lock.acquire()
        try:
            file_lock = (
                self._checkpointer.lock_thread(thread_id)
                if isinstance(self._checkpointer, PostgresCheckpointSaver)
                else nullcontext()
            )
            with file_lock:
                held[thread_id] = 1
                try:
                    yield
                finally:
                    held.pop(thread_id, None)
        finally:
            lock.release()
            with self._thread_locks_guard:
                current = self._thread_locks.get(thread_id)
                if current is not None:
                    cur_lock, cur_count = current
                    if cur_count <= 1:
                        self._thread_locks.pop(thread_id, None)
                    else:
                        self._thread_locks[thread_id] = (cur_lock, cur_count - 1)

    def run(
        self,
        message: str,
        *,
        client_id: str | None = None,
        thread_id: str | None = None,
        job_context: ClaimedJobContext | Mapping[str, Any] | None = None,
    ) -> SupervisorResult:
        """Запускает обработку сообщения и при необходимости запрашивает подтверждение внешней операции.

        Аргументы:
            message: Пользовательское сообщение UTF-8 длиной до ``MAX_MESSAGE_LENGTH`` символов.
            client_id: Идентификатор клиента из доверенного контекста запуска или ``None``.
            thread_id: Необязательный идентификатор потока диалога.
            job_context: Подтверждённый контекст захваченной задачи или ``None``.

        Возвращает:
            Структурированный результат ``SupervisorResult``.

        Вызывает:
            ValueError: Сообщение, клиент или поток имеют недопустимый формат.
            PermissionError: Указанный поток уже принадлежит другому клиенту или отсутствует контекст задачи.
        """
        if not isinstance(message, str) or len(message) > MAX_MESSAGE_LENGTH or not message.strip():
            raise ValueError(f"Введи непустое сообщение длиной до {MAX_MESSAGE_LENGTH} символов.")
        try:
            message.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("Сообщение должно содержать корректный текст UTF-8.") from None

        clean_client_id = validate_identifier(client_id, field_name="client_id") if client_id is not None else None
        resolved_thread_id = (
            validate_identifier(thread_id, field_name="thread_id") if thread_id is not None else str(uuid.uuid4())
        )
        config = {"configurable": {"thread_id": resolved_thread_id}}

        with self._acquire_thread_lock(resolved_thread_id):
            snapshot = self._graph.get_state(config)
            if snapshot.values:
                existing_owner = snapshot.values.get("owner_client_id")
                if existing_owner != clean_client_id:
                    raise PermissionError("Идентификатор потока принадлежит другому клиенту.")

            if not self._thread_owner_store.claim_thread_owner(resolved_thread_id, clean_client_id):
                raise PermissionError("Идентификатор потока принадлежит другому клиенту.")

            context = Context()
            context.run(JOB_DEADLINE.set, JOB_DEADLINE.get())
            return context.run(
                self._dispatch_message, message, clean_client_id, resolved_thread_id, job_context
            )

    def _dispatch_message(
        self,
        raw_message: str,
        client_id: str | None,
        thread_id: str,
        job_context: ClaimedJobContext | Mapping[str, Any] | None = None,
    ) -> SupervisorResult:
        """Проверяет секреты и обезличивает ввод до записи в checkpointer и выбора ветки."""
        dialog_principal = self._dialog_principal(client_id, thread_id)
        try:
            self._privacy_engine.scan_user_input_or_raise(
                raw_message,
                principal=dialog_principal,
                field_path="supervisor.message",
            )
            depersonalized = self._privacy_engine.depersonalize_text(
                raw_message,
                principal=dialog_principal,
                trust_zone=TrustZone.USER_INPUT,
                allow_existing_tokens=False,
                field_path="supervisor.message",
            )
        except PrivacyAuthSecretInputError as error:
            return SupervisorResult(
                status="privacy_rejected",
                route=None,
                message=error.safe_message,
                thread_id=thread_id,
            )
        except PrivacyError as error:
            return SupervisorResult(
                status="privacy_rejected",
                route=None,
                message=error.safe_message,
                thread_id=thread_id,
            )

        safe_message = depersonalized.text
        session = None
        if client_id and self._dynamic is not None:
            session = Consultation(safe_message, lambda question, mode: self._knowledge(client_id, question, mode))
        route: Route | Literal["external"] | None = "analytics"
        try:
            with tracing_context(enabled=False, parent=False):
                with self._privacy_engine.use_principal(dialog_principal), consultation(session):
                    if self._analytics is not None and client_id is not None and self._analytics.can_continue(
                        safe_message, client_id=client_id, thread_id=thread_id,
                    ):
                        result = self._run_analytics(
                            safe_message, client_id=client_id, thread_id=thread_id, local_only=True
                        )
                        return replace(result, knowledge_data=session.evidence) if session else result

                    catalog = self._dynamic.available(client_id) if client_id and self._dynamic else {}
                    summary = (
                        self._analytics.matches_multidomain_summary(safe_message)
                        if self._analytics is not None
                        else AnalyticsRuntime.matches_multidomain_summary(safe_message)
                    )
                    if summary and not any(tool.domain == "analytics" for tool in catalog.values()):
                        result = self._run_analytics(
                            safe_message, client_id=client_id, thread_id=thread_id, local_only=True
                        )
                        return replace(result, knowledge_data=session.evidence) if session else result

                    entitlements: Entitlements | None = None
                    if self._entitlement_guard is not None:
                        schema_v4, entitlements = (
                            self._entitlement_guard.load_entitlements(client_id)
                            if client_id is not None
                            else (self._entitlement_guard.schema_available(), None)
                        )
                        is_basic_analytics = (
                            self._analytics.matches_request(safe_message)
                            if self._analytics is not None
                            else AnalyticsRuntime.matches_request(safe_message)
                        )
                        if is_basic_analytics and (
                            entitlements is None or not permits_activity(entitlements, "requested_planning")
                        ):
                            result = self._run_analytics(
                                safe_message, client_id=client_id, thread_id=thread_id, local_only=True
                            )
                            return replace(result, knowledge_data=session.evidence) if session else result
                        if not schema_v4:
                            return SupervisorResult(
                                status="branch_unavailable",
                                route=None,
                                message=(
                                    "Консультации, платные функции и финансовые операции "
                                    "недоступны без схемы тарифов."
                                ),
                                thread_id=thread_id,
                            )
                        claimed = self._entitlement_guard.verify_context(client_id, job_context)
                        if entitlements is None:
                            return SupervisorResult(
                                status="branch_unavailable",
                                route=None,
                                message="Настройки тарифа отсутствуют или истекли.",
                                thread_id=thread_id,
                            )
                        if entitlements.tier == "Free":
                            try:
                                self._entitlement_guard.reserve_consultation(claimed)
                            except QuotaExceeded as exc:
                                return SupervisorResult(
                                    status="consultation_quota_exhausted",
                                    route=None,
                                    message="Лимит бесплатных консультаций исчерпан.",
                                    thread_id=thread_id,
                                    code="consultation_quota_exhausted",
                                    reset_at=exc.reset_at.astimezone(UTC).isoformat(),
                                )
                            catalog = {key: tool for key, tool in catalog.items() if tool.effect == "read"}

                    try:
                        budget = tool_loop.Budget()
                        decision = self._get_decision(safe_message, catalog, budget)
                    except PlanLimit:
                        return SupervisorResult(thread_id=thread_id, **stopped("plan_limit"))
                    except _InvalidDecision:
                        return SupervisorResult(
                            thread_id=thread_id, status="model_error", route=None, message=_MODEL_ERROR_MESSAGE,
                        )
                    except _InvalidPlan:
                        return SupervisorResult(thread_id=thread_id, **stopped("plan_error"))
                    if decision is not None and decision.plan is not None:
                        if entitlements is not None and not permits_activity(entitlements, "requested_planning"):
                            return SupervisorResult(
                                status="branch_unavailable",
                                route="plan",
                                message="Планирование по запросу недоступно на текущем тарифе.",
                                thread_id=thread_id,
                            )
                        payload = stopped("plan_abstained")
                        if client_id is not None:
                            payload = Coordinator(
                                decision.plan, message=safe_message, principal=dialog_principal, catalog=catalog,
                                dynamic=self._dynamic, analytics=self._analytics,
                                knowledge=partial(self._knowledge, suggest=False),
                                entitlements=entitlements,
                            ).run()
                        self._sync_branch_checkpoint(
                            thread_id=thread_id, client_id=client_id, result_payload=payload, as_node="reply",
                        )
                        return _result_from_payload(payload, thread_id=thread_id)
                    route = decision.route if decision is not None else None
                    evidence = None
                    if decision and route in ("external", "bank", "digital", "invest", "analytics") and (
                        decision.knowledge_query or decision.knowledge_mode or requires_check(safe_message)
                    ):
                        # Только общий вопрос. Тело поручения, подтверждение и реквизиты не покидают ветку.
                        query = decision.knowledge_query or ""
                        if not valid_question(query, safe_message):
                            raise InsufficientEvidence
                        mode = choose_mode(query, decision.knowledge_mode, mandatory=requires_check(safe_message))
                        evidence = self._knowledge(client_id, query, mode)
                        if not evidence or not evidence["sufficient"]:
                            return SupervisorResult(
                                status="rag_error",
                                route=route,
                                thread_id=thread_id,
                                knowledge_data=evidence,
                                message="Недостаточно подтверждений из источников. Действие не запущено.",
                            )
                    if session is not None:
                        session.evidence = evidence
                    if decision is not None and route == "external":
                        tool = catalog.get(decision.tool_id or "")
                        if tool is None or self._dynamic is None:
                            return SupervisorResult(
                                status="branch_unavailable",
                                route="external",
                                thread_id=thread_id,
                                message="Внешний инструмент недоступен.",
                            )
                        try:
                            budget.admit(tool, decision.arguments or {}, decision.cancel_operation_id)
                            outcome = self._invoke_external(
                                dialog_principal, safe_message, depersonalized.tokens_used,
                                tool, decision.arguments or {}, decision.cancel_operation_id,
                            )
                            if decision.continue_after_result:
                                outcome = self._advance(
                                    dialog_principal, safe_message, budget, outcome, depersonalized.tokens_used,
                                )
                        except PlanLimit:
                            return SupervisorResult(thread_id=thread_id, **stopped("plan_limit"))
                        except (ValueError, ModelCallError, PermissionError):
                            outcome = {"status": "branch_unavailable", "message": "Внешний инструмент недоступен."}
                        return SupervisorResult(
                            route="external", thread_id=thread_id, knowledge_data=evidence, **outcome,
                        )
                    if summary or route == "analytics" or (
                        route is None
                        and self._analytics is not None
                        and client_id is not None
                        and self._analytics.matches_request(safe_message)
                    ):
                        outcome = self._run_analytics(safe_message, client_id=client_id, thread_id=thread_id)
                        return replace(outcome, knowledge_data=session.evidence if session else evidence)

                    # Сбой маршрутизации не является новым поручением и не отменяет ранее выданное подтверждение.
                    if decision is None:
                        return SupervisorResult(
                            status="model_error",
                            route=None,
                            message=_MODEL_ERROR_MESSAGE,
                            thread_id=thread_id,
                        )

                    result = self._invoke_run(safe_message, client_id, thread_id, decision)
                    return replace(result, knowledge_data=session.evidence) if session and session.evidence else result
        except InsufficientEvidence:
            return SupervisorResult(
                status="rag_error",
                route=route,
                thread_id=thread_id,
                knowledge_data=session.evidence if session else None,
                message="Недостаточно подтверждений из источников. Действие не запущено.",
            )
        except PrivacyEgressViolationError as error:
            return SupervisorResult(
                status="privacy_rejected",
                route=None,
                message=error.safe_message,
                thread_id=thread_id,
            )
        except PrivacyError as error:
            return SupervisorResult(
                status="privacy_rejected",
                route=None,
                message=error.safe_message,
                thread_id=thread_id,
            )

    def _sync_branch_checkpoint(
        self,
        *,
        thread_id: str | None,
        client_id: str | None,
        result_payload: dict[str, Any],
        as_node: str,
    ) -> None:
        """Сохраняет итог аналитики или плана, не перезаписывая ожидающее подтверждение."""
        if not isinstance(thread_id, str) or not thread_id:
            return
        config = {"configurable": {"thread_id": thread_id}}
        snapshot = self._graph.get_state(config)
        if getattr(snapshot, "interrupts", None):
            return

        state_update: dict[str, Any] = {
            "owner_client_id": client_id,
            "result_payload": copy.deepcopy(result_payload),
        }
        self._graph.update_state(
            config,
            state_update,
            as_node=as_node,
        )

    def _run_analytics(
        self, message: str, *, client_id: str | None, thread_id: str, local_only: bool = False
    ) -> SupervisorResult:
        """Выполняет чтение аналитики и сохраняет итог в checkpointer."""
        runtime = self._local_analytics if local_only else self._analytics
        if runtime is None:
            result_payload = _branch_unavailable_output("analytics")["result_payload"]
            if isinstance(result_payload, dict):
                self._sync_branch_checkpoint(
                    thread_id=thread_id,
                    client_id=client_id,
                    result_payload=result_payload,
                    as_node="branch_unavailable",
                )
            return SupervisorResult(
                status="branch_unavailable",
                route="analytics",
                message=_BRANCH_NAMES["analytics"],
                thread_id=thread_id,
            )
        if client_id is None:
            result_payload = {
                "status": "analytics_rejected",
                "route": "analytics",
                "message": "Для аналитики нужен доверенный идентификатор клиента.",
                "analytics_data": None,
            }
            self._sync_branch_checkpoint(
                thread_id=thread_id,
                client_id=None,
                result_payload=result_payload,
                as_node="analytics",
            )
            return SupervisorResult(
                status="analytics_rejected",
                route="analytics",
                message="Для аналитики нужен доверенный идентификатор клиента.",
                thread_id=thread_id,
            )
        outcome = runtime.run(message, client_id=client_id, thread_id=thread_id)
        result_payload = _analytics_payload(outcome)
        self._sync_branch_checkpoint(
            thread_id=thread_id,
            client_id=client_id,
            result_payload=result_payload,
            as_node="analytics",
        )
        return _result_from_payload(result_payload, thread_id=thread_id)

    def _authorization(
        self, principal: PrivacyPrincipal, provider: str, arguments: dict, cancel: str | None,
    ) -> Callable | None:
        """Связывает применение тарифа с подтверждаемым действием, включая отмену исходного проекта."""
        if not self._entitlement_guard:
            return None
        if cancel and provider in BANK_PROVIDERS:
            saved = self._dynamic._read(cancel, principal)
            if not saved:
                raise PermissionError
            arguments = saved[0]["draft"]["arguments"]
        action = None
        if provider in BANK_PROVIDERS:
            preview = arguments.get("preview")
            if not isinstance(preview, str):
                raise PermissionError
            action = decode_json(preview.encode()).get("action")
            if not isinstance(action, str) or action not in _DOMAIN_ACTIONS["bank"]:
                raise PermissionError
        elif provider == "tinvest_mcp":
            action = "investment"

        def authorize(tool_id: str, domain: str, db: postgres.Connection | None = None) -> None:
            """Сверяет тариф и запреты под блокировкой перед созданием и исполнением проекта."""
            if remaining_time() <= 15:
                raise PermissionError
            self._entitlement_guard.authorize_write_action(principal.owner_client_id, action or tool_id, domain, db)

        return authorize

    def _invoke_external(
        self, principal: PrivacyPrincipal, message: str, tokens: tuple[str, ...],
        tool: ExternalTool, arguments: dict, cancel: str | None,
    ) -> dict:
        """Проверяет разрешение, компилирует учебную программу и передаёт вызов в журнал."""
        options = dict(principal=principal, allowed_tokens=tokens, cancel_operation_id=cancel)
        if tool.provider_id in BANK_PROVIDERS and tool.effect == "write" and not cancel:
            prepared = self._dynamic.prepare_commit(tool, arguments, principal)
            options["prepared"] = prepared
            arguments = prepared.arguments
        if tool.effect == "write":
            authorize = self._authorization(principal, tool.provider_id, arguments, cancel)
            if authorize:
                authorize(tool.tool_id, tool.domain)
                options["authorize"] = authorize
        if tool.kind == "sandbox":
            legacy = tool.tool_id.startswith("digital_demo.simulate.")
            compile_inputs = digital_planning.compile_program if legacy else getattr(
                digital_planning, "compile_artifact", None,
            )
            report = digital_planning.report if legacy else getattr(digital_planning, "program_report", None)
            if cancel or not callable(compile_inputs) or not callable(report):
                raise ValueError("Программа недоступна.")
            try:
                arguments = compile_inputs(message, arguments)
            except ValueError:
                return {"status": "clarify", "message": "Уточни условия и учебные данные для симуляции."}
        outcome = self._dynamic.run(tool, arguments=arguments, **options)
        return report(arguments, outcome) if tool.kind == "sandbox" else outcome

    def _advance(
        self, principal: PrivacyPrincipal, message: str, budget: tool_loop.Budget, outcome: dict,
        tokens: tuple[str, ...] = (),
    ) -> dict:
        """Снова получает права и каталог владельца после каждого наблюдения."""
        def catalog() -> dict:
            """Не допускает отозванные инструменты и запись при снижении тарифа."""
            owner = principal.owner_client_id
            tools = self._dynamic.available(owner)
            if self._entitlement_guard:
                _, settings = self._entitlement_guard.load_entitlements(owner)
                if settings is None:
                    raise PermissionError
                if settings.tier == "Free":
                    tools = {key: item for key, item in tools.items() if item.effect == "read"}
            return tools

        model = self._model
        if model is None and self._continuation_model:
            model = self._continuation_model()
        return tool_loop.advance(
            request=message, budget=budget, outcome=outcome, model=model, catalog=catalog,
            invoke=partial(self._invoke_external, principal, message, tokens), runtime=self._dynamic,
            principal=principal,
        )

    def resume(
        self,
        *,
        thread_id: str,
        client_id: str,
        approved: bool,
        operation_id: str | None = None,
        draft_hash: str | None = None,
        job_context: ClaimedJobContext | Mapping[str, Any] | None = None,
    ) -> SupervisorResult:
        """Возобновляет подтверждённую внешнюю операцию, сверяет её статус или возвращает сохранённый итог.

        Аргументы:
            thread_id: Идентификатор ранее созданного потока диалога.
            client_id: Доверенный идентификатор владельца потока.
            approved: Явное согласие (``True``) или отклонение (``False``) операции.
            operation_id: Контрольный идентификатор подтверждаемой операции.
            draft_hash: Контрольный SHA-256 хэш проекта операции.
            job_context: Подтверждённый контекст захваченной задачи или ``None``.

        Возвращает:
            Структурированный результат ``SupervisorResult``.

        Вызывает:
            ValueError: Поток не найден, реквизиты не совпадают или сервис не настроен.
            PermissionError: Поток или операция принадлежат другому клиенту либо запрещены тарифом.
        """
        validate_approval(approved)
        clean_thread_id = validate_identifier(thread_id, field_name="thread_id")
        clean_client_id = validate_identifier(client_id, field_name="client_id")
        clean_op_id = validate_identifier(operation_id, field_name="operation_id") if operation_id is not None else None
        clean_hash = _validate_optional_hash(draft_hash)

        entitlements: Entitlements | None = None
        if self._entitlement_guard is not None:
            schema_v4, entitlements = self._entitlement_guard.load_entitlements(clean_client_id)
            if approved and not schema_v4:
                raise PermissionError("Финансовое исполнение недоступно для текущего тарифа.")
            if schema_v4:
                self._entitlement_guard.verify_context(clean_client_id, job_context)

        config = {"configurable": {"thread_id": clean_thread_id}}
        with self._acquire_thread_lock(clean_thread_id):
            if self._dynamic is not None and clean_op_id is not None:
                principal = self._dialog_principal(clean_client_id, clean_thread_id)
                authorize: Callable[[str, str, postgres.Connection], None] | None = None
                if approved and self._entitlement_guard is not None:
                    saved = self._dynamic._read(clean_op_id, principal)
                    if saved and not saved[0].get("delegated"):
                        draft = saved[0]["draft"]
                        authorize = self._authorization(
                            principal, draft["provider_id"], draft["arguments"], draft["cancel_operation_id"],
                        )
                resume_kwargs: dict[str, Any] = {
                    "principal": principal,
                    "draft_hash": clean_hash,
                    "approved": approved,
                }
                if authorize is not None:
                    resume_kwargs["authorize"] = authorize
                outcome = self._dynamic.resume(clean_op_id, **resume_kwargs)
                if outcome is not None:
                    if approved and outcome["status"] in {"operation_completed", "operation_cancelled"}:
                        try:
                            continuation = tool_loop.claim_continuation(self._dynamic, principal, clean_op_id)
                            if continuation:
                                with self._privacy_engine.use_principal(principal):
                                    outcome = self._advance(
                                        principal, continuation["request"],
                                        tool_loop.Budget(**continuation["budget"]), outcome,
                                    )
                        except (ValueError, ModelCallError, PrivacyError, PlanLimit, PermissionError):
                            # Сбой следующего решения не отменяет проверенную квитанцию.
                            pass
                    return SupervisorResult(route="external", thread_id=clean_thread_id, **outcome)
            if approved and self._entitlement_guard is not None:
                schema_v4, entitlements = self._entitlement_guard.load_entitlements(clean_client_id)
                if not schema_v4 or entitlements is None or not any(
                    _allows_write_action(entitlements, act) for act in ACTIONS.actions
                ):
                    raise PermissionError("Финансовое исполнение недоступно для текущего тарифа.")

            snapshot = self._graph.get_state(config)
            if not snapshot.values and snapshot.created_at is None:
                raise ValueError("Указанный поток диалога не найден.")

            existing_owner = snapshot.values.get("owner_client_id")
            if existing_owner != clean_client_id:
                raise PermissionError("Доступ к чужому потоку запрещён.")

            if clean_op_id is not None or clean_hash is not None:
                raise ValueError("В указанном потоке нет операции с переданными реквизитами.")

            saved_payload = snapshot.values.get("result_payload")
            if isinstance(saved_payload, dict):
                formatted_payload = copy.deepcopy(saved_payload)
                if formatted_payload.get("route") in ("answer", "clarify") and isinstance(
                    formatted_payload.get("model_text"), str
                ):
                    formatted_payload["model_text"] = self._format_dialog_reply(
                        formatted_payload["model_text"],
                        client_id=clean_client_id,
                        thread_id=clean_thread_id,
                    )
                return _result_from_payload(formatted_payload, thread_id=clean_thread_id)
            raise ValueError("Поток не содержит ожидающего подтверждения или сохранённого результата.")

    def _invoke_run(
        self,
        safe_message: str,
        client_id: str | None,
        thread_id: str,
        decision: _Decision | None,
    ) -> SupervisorResult:
        """Запускает граф с обезличенным сообщением и проверенным решением маршрутизатора."""
        config = {"configurable": {"thread_id": thread_id}, "recursion_limit": RECURSION_LIMIT}
        decision_token = _TRANSIENT_DECISION.set(decision)
        try:
            with tracing_context(enabled=False, parent=False):
                output = self._graph.invoke(
                    {"message": safe_message, "owner_client_id": client_id, "thread_id": thread_id},
                    config=config,
                )
        finally:
            _TRANSIENT_DECISION.reset(decision_token)
        return self._extract_output_result(output, thread_id=thread_id, client_id=client_id)

    def _extract_output_result(
        self,
        output: dict[str, Any],
        *,
        thread_id: str,
        client_id: str | None = None,
    ) -> SupervisorResult:
        """Преобразует сериализуемый выход графа в ``SupervisorResult``."""
        payload = output.get("result_payload")
        if not isinstance(payload, dict):
            return SupervisorResult(
                status="model_error",
                route=None,
                message="Не удалось обработать запрос.",
                thread_id=thread_id,
            )
        formatted_payload = copy.deepcopy(payload)
        if formatted_payload.get("route") in ("answer", "clarify") and isinstance(
            formatted_payload.get("model_text"), str
        ):
            resolved_client = client_id if client_id is not None else output.get("owner_client_id")
            formatted_payload["model_text"] = self._format_dialog_reply(
                formatted_payload["model_text"],
                client_id=resolved_client if isinstance(resolved_client, str) else None,
                thread_id=thread_id,
            )
        return _result_from_payload(formatted_payload, thread_id=thread_id)

    def _decide(self, state: _GraphState) -> dict[str, Any]:
        """Вносит проверенное решение в граф и сбрасывает данные прошлого шага."""
        reset: dict[str, Any] = {
            "decision_data": None,
            "result_payload": None,
        }
        decision = _TRANSIENT_DECISION.get()
        if decision is None:
            return reset
        decision_dict = decision.model_dump(mode="json", exclude={"knowledge_query", "plan"})
        if isinstance(decision_dict.get("text"), str):
            active_ctx = get_active_privacy_context()
            if active_ctx is not None:
                dep_text = active_ctx.engine.depersonalize_text(
                    decision_dict["text"],
                    principal=active_ctx.principal,
                    trust_zone=TrustZone.USER_INPUT,
                    allow_existing_tokens=True,
                    field_path="supervisor.decision_text",
                ).text
            else:
                dep_text = decision_dict["text"]
            decision_dict["text"] = sanitize_analytics_text(dep_text)
        return {**reset, "decision_data": decision_dict}

    def _get_decision(
        self, message: str, catalog: dict[str, ExternalTool], budget: tool_loop.Budget | None = None,
    ) -> _Decision | None:
        """Запрашивает и проверяет одно решение до запуска ветки с побочными эффектами."""
        if self._model is None:
            return None
        try:
            if catalog:
                tools = tool_loop.descriptors(catalog)
                # Сохраняет прежний контракт маршрутизатора без структурированных решений.
                if not callable(getattr(self._model, "generate_structured", None)) and not digital_planning.conditions(
                    message
                ):
                    tools = [item for item in tools if not item["tool_id"].startswith("digital_demo.simulate.")]
                instruction = SUPERVISOR_INSTRUCTION + EXTERNAL_INSTRUCTION
                if any(item.kind == "sandbox" for item in catalog.values()):
                    instruction += SANDBOX_INSTRUCTION
                prompt = json.dumps({"request": message, "tools": tools}, ensure_ascii=False, sort_keys=True)
                schema = _default_route_schema(external=True)
                if budget:
                    budget.reserve(instruction, prompt, schema)
                generate = getattr(self._model, "generate_structured", None)
                if callable(generate):
                    raw_decision = generate(instruction, prompt, response_schema=schema)
                else:
                    raw_decision = self._model.generate(instruction, prompt)
            else:
                raw_decision = self._model.generate(SUPERVISOR_INSTRUCTION, message)
            if not isinstance(raw_decision, str) or len(raw_decision) > MAX_DECISION_LENGTH:
                raise _InvalidDecision
            if catalog and budget:
                budget.charge(raw_decision)
            data = decode_json(raw_decision.encode("utf-8"))
            try:
                return _Decision.model_validate(data)
            except ValueError as error:
                if data.get("route") == "plan" or "plan" in data:
                    raise _InvalidPlan from error
                raise
        except ModelCallError:
            return None
        except ValueError as error:
            raise _InvalidDecision from error

    def _next_node(
        self,
        state: _GraphState,
    ) -> Literal["reply", "rag", "analytics", "branch_unavailable", "model_error"]:
        """Выбирает заданный в коде переход с учётом доступности веток."""
        decision = state.get("decision_data")
        if not isinstance(decision, dict):
            return "model_error"
        route = decision.get("route")
        if route in ("answer", "clarify"):
            return "reply"
        if route == "rag" and self._dynamic is not None:
            return "rag"
        if route == "analytics" and self._analytics is not None:
            return "analytics"
        return "branch_unavailable"

    def _analytics_node(self, state: _GraphState) -> _GraphOutput:
        """Выполняет аналитический подграф при переходе корневого графа."""
        if self._analytics is None:
            return _branch_unavailable_output("analytics")
        client_id = state.get("owner_client_id")
        if client_id is None:
            return {
                "result_payload": {
                    "status": "analytics_rejected",
                    "route": "analytics",
                    "message": "Для аналитики нужен доверенный идентификатор клиента.",
                    "analytics_data": None,
                }
            }
        outcome = self._analytics.run(state["message"], client_id=client_id, thread_id=state["thread_id"])
        return {"result_payload": _analytics_payload(outcome)}

    def _knowledge(self, owner: str | None, query: str, mode: Mode, *, suggest: bool = True) -> dict | None:
        """Связывает поиск с владельцем и отключает подачу заявок на пополнение базы в плане чтения."""
        if self._dynamic is None or not owner:
            return None
        model = self._model if callable(getattr(self._model, "generate_structured", None)) else None
        callback = self._suggest_topic if suggest else None
        return KnowledgeAgent(self._dynamic.gateway, owner, callback, model=model).run(query, mode)

    def _search_rag(self, state: _GraphState) -> _GraphOutput:
        """Запрашивает агента знаний и сохраняет проверенные выдержки."""
        decision = state.get("decision_data") or {}
        query = state["message"]
        mode = choose_mode(query, decision.get("knowledge_mode"))
        evidence = self._knowledge(state["owner_client_id"], query, mode)
        if not evidence:
            return _branch_unavailable_output("rag")
        hits = [
            asdict(
                RagHit(
                    document_id=fact["document_id"],
                    version=fact["version"],
                    title=fact["title"],
                    snippet=fact["quote"],
                    source_url=fact["source_url"],
                )
            )
            for fact in evidence["facts"][:MAX_RAG_HITS]
        ]
        status = "rag_results" if hits else "rag_error"
        if not hits and all(gap.endswith(".empty") for gap in evidence["gaps"]):
            status = "rag_no_results"
        return {
            "result_payload": {
                "route": "rag",
                "status": status,
                "hits": hits,
                "knowledge_data": evidence,
                "message": "Найдены источники." if evidence["sufficient"] else "Недостаточно подтверждений.",
            }
        }


def _reply(state: _GraphState) -> _GraphOutput:
    """Возвращает текст модели с фиксированной маркировкой источника и маскированием карт."""
    decision = state.get("decision_data")
    if not isinstance(decision, dict) or decision.get("route") not in ("answer", "clarify"):
        return _model_error(state)
    route = decision["route"]
    raw_text = decision.get("text")
    safe_text = sanitize_card_text(raw_text) if isinstance(raw_text, str) else None
    return {
        "result_payload": {
            "status": route,
            "route": route,
            "message": "Текст модели. Данные счетов и статус операций не проверялись.",
            "model_text": safe_text,
            "hits": [],
            "bank_data": None,
        }
    }


def _branch_unavailable(state: _GraphState) -> _GraphOutput:
    """Сообщает о недоступной ветке без передачи её модельного текста."""
    decision = state.get("decision_data")
    if not isinstance(decision, dict) or decision.get("route") not in _BRANCH_NAMES:
        return _model_error(state)
    route: Route = decision["route"]
    return _branch_unavailable_output(route)


def _branch_unavailable_output(route: Route) -> _GraphOutput:
    """Формирует стандартный выход графа о недоступности выбранной ветки."""
    return {
        "result_payload": {
            "status": "branch_unavailable",
            "route": route,
            "message": _BRANCH_NAMES[route],
            "model_text": None,
            "hits": [],
            "bank_data": None,
        }
    }


def _model_error(_: _GraphState) -> _GraphOutput:
    """Завершает граф сообщением без ответа модели и деталей транспорта."""
    return {
        "result_payload": {
            "status": "model_error",
            "route": None,
            "message": _MODEL_ERROR_MESSAGE,
            "model_text": None,
            "hits": [],
            "bank_data": None,
        }
    }


def _analytics_payload(outcome: AnalyticsResult) -> dict[str, Any]:
    """Преобразует итог аналитического подграфа в сериализуемый выход Supervisor."""
    return {
        "status": outcome["status"],
        "route": "analytics",
        "message": outcome["message"],
        "analytics_data": outcome.get("analytics_data"),
    }


def _result_from_payload(payload: dict[str, Any], *, thread_id: str | None) -> SupervisorResult:
    """Восстанавливает ``SupervisorResult`` из JSON-совместимого словаря состояния."""
    raw_hits = payload.get("hits") or []
    hits = tuple(RagHit(**hit) for hit in raw_hits)
    return SupervisorResult(
        status=payload["status"],
        route=payload.get("route"),
        message=payload["message"],
        model_text=payload.get("model_text"),
        hits=hits,
        thread_id=thread_id,
        requires_manual_review=payload.get("requires_manual_review") is True,
        requires_confirmation=bool(payload.get("requires_confirmation", False)),
        confirmation=copy.deepcopy(payload.get("confirmation")),
        bank_data=copy.deepcopy(payload.get("bank_data")),
        invest_data=copy.deepcopy(payload.get("invest_data")),
        digital_data=copy.deepcopy(payload.get("digital_data")),
        analytics_data=copy.deepcopy(payload.get("analytics_data")),
        external_data=copy.deepcopy(payload.get("external_data")),
        knowledge_data=copy.deepcopy(payload.get("knowledge_data")),
        plan_data=copy.deepcopy(payload.get("plan_data")),
        code=payload.get("code"),
        reset_at=payload.get("reset_at"),
    )


def _validate_optional_hash(value: str | None) -> str | None:
    """Принимает необязательный SHA-256 в шестнадцатеричном представлении."""
    if value is None:
        return None
    clean = value.strip() if isinstance(value, str) else ""
    if len(clean) != 64 or any(character not in hexdigits for character in clean):
        raise ValueError("Поле draft_hash должно содержать 64 шестнадцатеричных символа.")
    return clean.lower()
