"""Собирает изолированный Supervisor для одного задания внутреннего сервиса или CLI."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from contextlib import ExitStack
from dataclasses import asdict
import logging
import os
from pathlib import Path
from threading import Lock
from typing import Any

from ...llm.vertex import VertexModel, VertexModelConfig
from ...privacy import PrivacyEngine, PrivacyKeyError, PrivacyKeyring, PrivacyLogFilter, StateCipher
from ...shared.models import validate_identifier
from ...storage import postgres
from ...storage.checkpointer import PostgresCheckpointSaver
from ...storage.entitlements import ClaimedJobContext, EntitlementError
from ...storage.thread_owners import PostgresThreadOwnerStore
from ...tools.connectors.gateway import ExternalGateway
from ...tools.connectors.runtime import DynamicRuntime
from ..analytics.graph import AnalyticsRuntime
from ..analytics.models import AnalyticsModel
from ..analytics.store import AnalyticsStore
from ..knowledge.rag.reporting import RagReportingClient
from .coordination import PlanLimit
from .graph import EntitlementGuard, Supervisor
from .planning import MAX_MODEL_CALLS

_CLIENT_ID_ENV = "AGENT_RUNTIME_CLIENT_ID"
_DEFAULT_OWNER_CLIENT_ID = "default-client"
_RAG_PROVIDER_ENV = "AGENT_RUNTIME_RAG_PROVIDER"
_DISABLED_PROVIDERS = frozenset({"none", "disabled"})
_RAG_SUPPORTED_PROVIDERS = frozenset({"http", "http_mtls", "admin"})
_PRIVACY_KEY_FILE_ENV = "AGENT_RUNTIME_PRIVACY_KEY_FILE"
_RUNTIME_LOGGERS: tuple[str, ...] = (
    "",
    "src.agent_runtime",
    "agent_runtime",
    "uvicorn",
    "uvicorn.error",
    "uvicorn.access",
    "fastapi",
)
ERROR_STATUSES = frozenset({
    "plan_error", "plan_limit", "consultation_quota_exhausted",
    "model_error", "rag_error", "bank_error", "invest_error", "digital_error", "analytics_error",
})


class _BoundedModel:
    """Делит бюджет одного запуска между маршрутизатором, аналитикой и агентом знаний."""

    def __init__(self, model: VertexModel) -> None:
        """Ограничивает число попыток, включая неудачные вызовы."""
        self._model = model
        self._remaining = MAX_MODEL_CALLS
        self._lock = Lock()

    def _reserve(self) -> None:
        """Атомарно резервирует один вызов до обращения к модели."""
        with self._lock:
            if self._remaining <= 0:
                raise PlanLimit
            self._remaining -= 1

    def generate(self, instruction: str, message: str) -> str:
        """Получает первое решение в рамках общего бюджета."""
        self._reserve()
        return self._model.generate(instruction, message)

    def generate_structured(self, instruction: str, message: str, *, response_schema: dict[str, Any]) -> str:
        """Учитывает обращения вложенных графов и запрос с каталогом."""
        self._reserve()
        return self._model.generate_structured(instruction, message, response_schema=response_schema)


def resolve_owner_client_id(
    client_id: str | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Определяет владельца текущего запуска рантайма из аргумента или окружения.

    Аргументы:
        client_id: Явный идентификатор клиента от вызывающей стороны или ``None``.
        environ: Необязательное отображение окружения процесса.

    Возвращает:
        Проверенный идентификатор владельца.

    Вызывает:
        ValueError: Переданный или заданный в окружении идентификатор некорректен.
    """
    if client_id is not None:
        return validate_identifier(client_id, field_name="client_id")
    source = os.environ if environ is None else environ
    env_client = source.get(_CLIENT_ID_ENV, "").strip()
    if env_client:
        return validate_identifier(env_client, field_name=_CLIENT_ID_ENV)
    return _DEFAULT_OWNER_CLIENT_ID


def resolve_rag_search(
    from_env_fn: Callable[[], Any],
    *,
    environ: Mapping[str, str] | None = None,
) -> Any | None:
    """Подключает отправку метрик и заявок на пополнение базы знаний по настройкам RAG.

    Аргументы:
        from_env_fn: Фабрика клиента отчётности из окружения, например ``RagReportingClient.from_env``.
        environ: Необязательное отображение окружения процесса.

    Возвращает:
        Экземпляр клиента отчётности или ``None``, если провайдер не настроен либо отключён.

    Вызывает:
        ValueError: Задан неизвестный провайдер либо неполная/ошибочная конфигурация.
    """
    source = os.environ if environ is None else environ
    provider = source.get(_RAG_PROVIDER_ENV, "").strip().lower()
    if provider in _DISABLED_PROVIDERS:
        return None
    if provider and provider not in _RAG_SUPPORTED_PROVIDERS:
        raise ValueError("Неизвестный провайдер поиска.")
    client = from_env_fn()
    if provider and client is None:
        raise ValueError("Для поиска задай адрес, CA, клиентский сертификат и ключ, сертификат подписи сервера.")
    return client


def install_privacy_log_filter() -> None:
    """Подключает фильтр редактирования ПДн и секретов к логгерам и их обработчикам без дубликатов."""
    for logger_name in _RUNTIME_LOGGERS:
        logger = logging.getLogger(logger_name)
        if not any(isinstance(existing, PrivacyLogFilter) for existing in logger.filters):
            logger.addFilter(PrivacyLogFilter())
        for handler in logger.handlers:
            if not any(isinstance(existing, PrivacyLogFilter) for existing in handler.filters):
                handler.addFilter(PrivacyLogFilter())


def _validate_privacy_key_env() -> None:
    """Проверяет переменную ``AGENT_RUNTIME_PRIVACY_KEY_FILE``, если она задана в окружении."""
    if _PRIVACY_KEY_FILE_ENV not in os.environ:
        return
    raw_key_file = os.environ[_PRIVACY_KEY_FILE_ENV]
    if not isinstance(raw_key_file, str) or not raw_key_file.strip():
        raise PrivacyKeyError("Переменная AGENT_RUNTIME_PRIVACY_KEY_FILE не должна быть пустой.")
    key_path = Path(raw_key_file.strip())
    if key_path.is_symlink():
        raise PrivacyKeyError("Файл ключа ПДн не должен быть символической ссылкой.")
    if key_path.exists():
        PrivacyKeyring.load_existing_key(key_path)


def validate_configuration(*, require_model: bool = True) -> None:
    """Проверяет настройки рантайма и открывает постоянные хранилища без сетевых запросов.

    При запуске без ключа отправителя допускает отсутствие настроек модели.
    Вызывает ValueError/PrivacyKeyError при неполной конфигурации и пробрасывает ошибки PostgreSQL.
    """
    install_privacy_log_filter()
    _validate_privacy_key_env()
    if require_model:
        VertexModelConfig.from_env()
    with ExitStack() as stores:
        _open_supervisor(stores, model=None, decision=False)


def _parse_job_context(job_context: ClaimedJobContext | Mapping[str, Any] | None) -> ClaimedJobContext | None:
    """Проверяет формат контекста захваченной задачи до запуска Supervisor."""
    if job_context is None:
        return None
    if isinstance(job_context, ClaimedJobContext):
        return job_context
    try:
        return ClaimedJobContext.from_wire(job_context)
    except EntitlementError as exc:
        raise PermissionError("Некорректный контекст задачи.") from exc


def execute(
    *,
    client_id: str | None,
    thread_id: str | None,
    message: str | None,
    approved: bool | None,
    operation_id: str | None,
    draft_hash: str | None,
    job_context: ClaimedJobContext | Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Выполняет сообщение или отдельное решение пользователя и возвращает ответ в формате CLI.

    Идентичность получает от вызывающей стороны, не подставляя клиента из окружения.
    Для решения загружает модель только после подтверждённого результата с продолжением.
    Вызывает ValueError при неверных реквизитах и PermissionError при несовпадении владельца.
    Закрывает все хранилища задания при успехе и ошибке.
    """
    install_privacy_log_filter()
    parsed_context = _parse_job_context(job_context)
    with ExitStack() as stores:
        if approved is None:
            if message is None or operation_id is not None or draft_hash is not None:
                raise ValueError("Новый запрос требует сообщения без реквизитов подтверждения.")
            model = VertexModel(VertexModelConfig.from_env())
            supervisor = _open_supervisor(
                stores, model=model, decision=False, client_id=client_id, job_context=parsed_context
            )
            result = supervisor.run(message, client_id=client_id, thread_id=thread_id, job_context=parsed_context)
        else:
            if message is not None or not isinstance(approved, bool):
                raise ValueError("Требуется явное согласие или отказ без текста сообщения.")
            if not thread_id:
                raise ValueError("Для --confirm и --reject необходимо указать --thread-id.")
            if not client_id:
                raise ValueError("Для --confirm и --reject необходимо указать --client-id или AGENT_RUNTIME_CLIENT_ID.")
            if operation_id is None and draft_hash is None:
                raise ValueError("Для --confirm и --reject необходимо указать --operation-id или --draft-hash.")
            supervisor = _open_supervisor(
                stores, model=None, decision=True, client_id=client_id, job_context=parsed_context
            )
            result = supervisor.resume(
                thread_id=thread_id,
                client_id=client_id,
                approved=approved,
                operation_id=operation_id,
                draft_hash=draft_hash,
                job_context=parsed_context,
            )
        payload = asdict(result)
        if not result.requires_manual_review:
            payload.pop("requires_manual_review")
        if payload.get("plan_data") is None:
            payload.pop("plan_data", None)
        if payload.get("knowledge_data") is None:
            payload.pop("knowledge_data", None)
        if payload.get("code") is None:
            payload.pop("code", None)
        if payload.get("reset_at") is None:
            payload.pop("reset_at", None)
        for branch in ("invest", "digital", "analytics", "external"):
            if result.route != branch:
                payload.pop(f"{branch}_data")
        return payload


def _open_supervisor(
    stores: ExitStack,
    *,
    model: VertexModel | None,
    decision: bool,
    client_id: str | None = None,
    job_context: ClaimedJobContext | None = None,
) -> Supervisor:
    """Собирает внешние коннекторы, аналитику и Supervisor с закрытием ресурсов задания."""
    raw_path = postgres.state_locator()
    privacy_engine = PrivacyEngine.from_db_path(raw_path)
    stores.callback(privacy_engine.close)
    state_cipher = privacy_engine.state_cipher
    resolve_owner_client_id(client_id)
    gateway = ExternalGateway.from_env()
    dynamic = None
    if gateway is not None:
        dynamic = DynamicRuntime(gateway, privacy_engine, raw_path)

    reporting = None if decision else resolve_rag_search(RagReportingClient.from_env)
    checkpointer, thread_owner_store = _open_state_stores(stores, state_cipher=state_cipher)
    analytics_store = None if decision else _open_analytics_store(stores, state_cipher=state_cipher)
    bounded = _BoundedModel(model) if isinstance(model, AnalyticsModel) else model
    has_snapshots = analytics_store is not None and analytics_store.has_any_snapshot()
    analytics_runtime = (
        AnalyticsRuntime(
            analytics_store,
            bounded if isinstance(bounded, AnalyticsModel) else None,
            privacy_engine=privacy_engine,
        )
        if has_snapshots
        else None
    )
    local_analytics_runtime = (
        AnalyticsRuntime(
            analytics_store,
            None,
            privacy_engine=privacy_engine,
        )
        if has_snapshots
        else None
    )
    entitlement_guard = EntitlementGuard(raw_path, state_cipher, job_context=job_context)

    return Supervisor(
        bounded,
        continuation_model=(lambda: _BoundedModel(VertexModel(VertexModelConfig.from_env()))) if decision else None,
        dynamic_runtime=dynamic,
        suggest_topic=reporting.suggest_topic if reporting else None,
        analytics_runtime=analytics_runtime,
        local_analytics_runtime=local_analytics_runtime,
        checkpointer=checkpointer,
        thread_owner_store=thread_owner_store,
        privacy_engine=privacy_engine,
        entitlement_guard=entitlement_guard,
    )


def _open_state_stores(
    stores: ExitStack,
    *,
    state_cipher: StateCipher | None = None,
) -> tuple[PostgresCheckpointSaver, PostgresThreadOwnerStore]:
    """Открывает постоянные хранилища состояния диалогов в PostgreSQL."""
    raw_path = postgres.state_locator()
    checkpointer = PostgresCheckpointSaver(raw_path, state_cipher=state_cipher)
    stores.callback(checkpointer.close)
    thread_owner_store = PostgresThreadOwnerStore(raw_path)
    stores.callback(thread_owner_store.close)
    return checkpointer, thread_owner_store


def _open_analytics_store(stores: ExitStack, *, state_cipher: StateCipher | None = None) -> AnalyticsStore:
    """Открывает хранилище зашифрованных аналитических снимков и состояния уточнений."""
    raw_path = postgres.state_locator()
    store = AnalyticsStore(raw_path, state_cipher=state_cipher)
    stores.callback(store.close)
    return store
