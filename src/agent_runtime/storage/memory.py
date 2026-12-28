"""Хранит долговременную память агента в PostgreSQL (схема v3) и предоставляет адаптер ``BaseStore`` LangGraph."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from enum import Enum
from functools import lru_cache
import hashlib
import json
import math
from pathlib import Path
import threading
from types import TracebackType
from typing import Any, Iterator, get_args
from uuid import uuid4

from langgraph.store.base import (
    BaseStore,
    GetOp,
    Item,
    ListNamespacesOp,
    MatchCondition,
    Op,
    PutOp,
    Result,
    SearchItem,
    SearchOp,
)
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from ..privacy.errors import PrivacyStorageError
from ..privacy.store import StateCipher
from . import postgres

_TABLE_MEMORY_PROVENANCE = "conversations.memory_entries.provenance"
_TABLE_MEMORY_PAYLOAD = "conversations.memory_entries.payload"
_ENVELOPE_VERSION = 1


class MemoryStorageError(RuntimeError):
    """Описывает общую ошибку подсистемы долговременного хранения памяти."""


class MemoryValidationError(ValueError):
    """Сигнализирует о некорректных идентификаторах, параметрах или структуре записи памяти."""


class MemoryAccessError(PermissionError):
    """Сигнализирует о нарушении политики доступа или прав владения областью памяти."""


class MemoryNotFoundError(KeyError):
    """Сигнализирует об отсутствии запрошенной записи памяти."""


class MemoryScope(str, Enum):
    """Определяет допустимые области изоляции долговременной памяти."""

    SHARED = "shared"
    AGENT = "agent"
    THREAD = "thread"


class MemoryKind(str, Enum):
    """Определяет поддерживаемые доменные типы записей памяти."""

    PREFERENCE = "preference"
    EPISODE = "episode"
    ACTION = "action"
    DECISION = "decision"
    PENDING_TASK = "pending_task"
    OUTCOME = "outcome"
    GENERAL = "general"


class MemoryFreshness(str, Enum):
    """Описывает состояние актуальности записи памяти относительно текущего времени."""

    FRESH = "fresh"
    STALE = "stale"
    EXPIRED = "expired"


def _utc_now() -> datetime:
    """Возвращает текущее время в часовом поясе UTC."""
    return datetime.now(UTC)


def _normalize_utc(value: datetime | None, *, field_name: str) -> datetime | None:
    """Проверяет и нормализует временную метку в часовой пояс UTC.

    Аргументы:
        value: Исходный объект ``datetime`` или ``None``.
        field_name: Имя поля для диагностического сообщения.

    Возвращает:
        Временную метку с часовым поясом UTC либо ``None``.

    Вызывает:
        MemoryValidationError: Переданное значение не является ``datetime``.
    """
    if value is None:
        return None
    if not isinstance(value, datetime):
        raise MemoryValidationError(f"Поле {field_name} должно быть объектом datetime.")
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _require_non_empty_id(value: str, field_name: str) -> str:
    """Проверяет, что строковый идентификатор не пуст и не состоит из одних пробелов.

    Аргументы:
        value: Проверяемое значение идентификатора.
        field_name: Имя аргумента для сообщения об ошибке.

    Возвращает:
        Исходную строку идентификатора без изменения содержимого.

    Вызывает:
        MemoryValidationError: Значение не является строкой или содержит только пробелы.
    """
    if not isinstance(value, str) or not value.strip():
        raise MemoryValidationError(f"Идентификатор {field_name} должен быть непустой строкой.")
    return value


@lru_cache(maxsize=None)
def _collect_schema_field_names(model_cls: type[BaseModel]) -> frozenset[str]:
    """Собирает белый список допустимых имён полей Pydantic-модели и её вложенных моделей."""
    names: set[str] = set()
    visited: set[type[BaseModel]] = set()

    def _walk(annotation: Any) -> None:
        if isinstance(annotation, type) and issubclass(annotation, BaseModel):
            if annotation in visited:
                return
            visited.add(annotation)
            for field_name, field_info in annotation.model_fields.items():
                names.add(field_name)
                if field_info.alias:
                    names.add(field_info.alias)
                _walk(field_info.annotation)
            return
        for arg in get_args(annotation):
            _walk(arg)

    _walk(model_cls)
    return frozenset(names)


def _format_validation_error(exc: ValidationError, model_cls: type[BaseModel]) -> str:
    """Формирует безопасное описание ошибки валидации без раскрытия значений и неизвестных имён полей."""
    allowed_fields = _collect_schema_field_names(model_cls)
    parts: list[str] = []
    for err in exc.errors(include_url=False, include_context=False, include_input=False):
        safe_loc: list[str] = []
        for item in err.get("loc", ()):
            if isinstance(item, int) and not isinstance(item, bool):
                safe_loc.append(str(item))
            elif isinstance(item, str) and item in allowed_fields:
                safe_loc.append(item)
            else:
                safe_loc.append("<unknown_field>")
        loc = ".".join(safe_loc) or "<root>"
        err_type = str(err.get("type", "validation_error"))
        parts.append(f"{loc} ({err_type})")
    return "; ".join(parts) if parts else "validation_error"


def _validate_scope_args(
    scope: MemoryScope | str,
    agent_id: str | None,
    thread_id: str | None,
) -> tuple[MemoryScope, str | None, str | None]:
    """Проверяет согласованность области видимости ``scope`` и идентификаторов ``agent_id``/``thread_id``.

    Аргументы:
        scope: Область памяти (``shared``, ``agent`` или ``thread``).
        agent_id: Идентификатор агента для области ``agent``.
        thread_id: Идентификатор диалогового потока для области ``thread``.

    Возвращает:
        Нормализованный кортеж ``(MemoryScope, agent_id, thread_id)``.

    Вызывает:
        MemoryValidationError: Недопустимое значение области либо несогласованные идентификаторы.
    """
    resolved_scope: MemoryScope | None = None
    try:
        resolved_scope = scope if isinstance(scope, MemoryScope) else MemoryScope(scope)
    except ValueError:
        resolved_scope = None
    if resolved_scope is None:
        raise MemoryValidationError("Недопустимая область памяти.")

    if resolved_scope is MemoryScope.SHARED:
        if agent_id is not None or thread_id is not None:
            raise MemoryValidationError("Для области shared параметры agent_id и thread_id должны быть None.")
        return resolved_scope, None, None

    if resolved_scope is MemoryScope.AGENT:
        if thread_id is not None:
            raise MemoryValidationError("Для области agent параметр thread_id должен быть None.")
        if agent_id is None:
            raise MemoryValidationError("Для области agent требуется непустой agent_id.")
        return resolved_scope, _require_non_empty_id(agent_id, "agent_id"), None

    if agent_id is not None:
        raise MemoryValidationError("Для области thread параметр agent_id должен быть None.")
    if thread_id is None:
        raise MemoryValidationError("Для области thread требуется непустой thread_id.")
    return resolved_scope, None, _require_non_empty_id(thread_id, "thread_id")


def _aad_row_key(*components: Any) -> str:
    """Формирует однозначный SHA-256 ``row_key`` для AAD из канонического JSON-массива компонентов."""
    canonical = json.dumps(list(components), ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _lg_memory_id(namespace: tuple[str, ...], key: str) -> str:
    """Формирует детерминированный непрозрачный ``memory_id`` для записи ``LangGraphMemoryStore``."""
    canonical = json.dumps([list(namespace), key], ensure_ascii=False, separators=(",", ":"))
    return "lg:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _compute_freshness(
    *,
    now: datetime,
    expires_at: datetime | None,
    stale_after: datetime | None,
) -> MemoryFreshness:
    """Вычисляет статус актуальности записи памяти относительно момента ``now``."""
    if expires_at is not None and expires_at <= now:
        return MemoryFreshness.EXPIRED
    if stale_after is not None and stale_after <= now:
        return MemoryFreshness.STALE
    return MemoryFreshness.FRESH


class _BaseMemoryModel(BaseModel):
    """Задаёт общую конфигурацию строгой валидации и неизменяемости моделей памяти."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class MemoryProvenance(_BaseMemoryModel):
    """Описывает происхождение и контекст получения записи долговременной памяти."""

    source: str
    actor_id: str | None = None
    thread_id: str | None = None
    operation_id: str | None = None
    source_ref: str | None = None
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    observed_at: datetime = Field(default_factory=_utc_now)

    @field_validator("source")
    @classmethod
    def _validate_source(cls, value: str) -> str:
        """Проверяет непустой источник происхождения записи."""
        return _require_non_empty_id(value, "provenance.source")

    @field_validator("confidence")
    @classmethod
    def _validate_confidence(cls, value: float | None) -> float | None:
        """Отклоняет нечисловые значения уверенности ``NaN`` и ``inf``."""
        if value is not None and not math.isfinite(value):
            raise ValueError("Поле confidence должно быть конечным числом в диапазоне 0.0..1.0.")
        return value

    @field_validator("observed_at")
    @classmethod
    def _validate_observed_at(cls, value: datetime) -> datetime:
        """Нормализует временную метку наблюдения к UTC."""
        normalized = _normalize_utc(value, field_name="provenance.observed_at")
        assert normalized is not None
        return normalized


class PreferenceMemoryPayload(_BaseMemoryModel):
    """Хранит структурированное предпочтение пользователя или профиля."""

    key: str
    value: Any
    category: str | None = None
    priority: int | None = None
    rationale: str | None = None
    updated_by: str | None = None

    @field_validator("key")
    @classmethod
    def _validate_key(cls, value: str) -> str:
        """Проверяет непустой ключ предпочтения."""
        return _require_non_empty_id(value, "preference.key")


class EpisodeMemoryPayload(_BaseMemoryModel):
    """Хранит описание завершённого эпизода взаимодействия."""

    summary: str
    details: str | None = None
    occurred_at: datetime | None = None
    tags: tuple[str, ...] = ()

    @field_validator("summary")
    @classmethod
    def _validate_summary(cls, value: str) -> str:
        """Проверяет непустое резюме эпизода."""
        return _require_non_empty_id(value, "episode.summary")

    @field_validator("occurred_at")
    @classmethod
    def _validate_occurred_at(cls, value: datetime | None) -> datetime | None:
        """Нормализует время события к UTC."""
        return _normalize_utc(value, field_name="episode.occurred_at")


class ActionMemoryPayload(_BaseMemoryModel):
    """Хранит запись о выполненном или инициированном действии агента."""

    action_type: str
    domain: str | None = None
    target: str | None = None
    parameters_summary: dict[str, Any] = Field(default_factory=dict)
    status: str | None = None
    operation_id: str | None = None

    @field_validator("action_type")
    @classmethod
    def _validate_action_type(cls, value: str) -> str:
        """Проверяет непустой тип действия."""
        return _require_non_empty_id(value, "action.action_type")


class DecisionMemoryPayload(_BaseMemoryModel):
    """Хранит принятое решение, обоснование и рассмотренные альтернативы."""

    summary: str
    rationale: str | None = None
    alternatives: tuple[str, ...] = ()
    status: str | None = None
    policy_ref: str | None = None

    @field_validator("summary")
    @classmethod
    def _validate_summary(cls, value: str) -> str:
        """Проверяет непустое описание решения."""
        return _require_non_empty_id(value, "decision.summary")


class PendingTaskMemoryPayload(_BaseMemoryModel):
    """Хранит отложенную задачу, ожидающую дальнейшего выполнения или контроля."""

    title: str
    description: str | None = None
    status: str = "pending"
    priority: int | None = None
    due_at: datetime | None = None
    goal_id: str | None = None
    assignee_agent_id: str | None = None

    @field_validator("title")
    @classmethod
    def _validate_title(cls, value: str) -> str:
        """Проверяет непустой заголовок отложенной задачи."""
        return _require_non_empty_id(value, "pending_task.title")

    @field_validator("due_at")
    @classmethod
    def _validate_due_at(cls, value: datetime | None) -> datetime | None:
        """Нормализует срок выполнения задачи к UTC."""
        return _normalize_utc(value, field_name="pending_task.due_at")


class OutcomeMemoryPayload(_BaseMemoryModel):
    """Хранит наблюдаемый результат ранее выполненного действия или решения."""

    summary: str
    result_status: str
    related_id: str | None = None
    observed_at: datetime | None = None
    metrics: dict[str, Any] = Field(default_factory=dict)

    @field_validator("summary")
    @classmethod
    def _validate_summary(cls, value: str) -> str:
        """Проверяет непустое резюме результата."""
        return _require_non_empty_id(value, "outcome.summary")

    @field_validator("result_status")
    @classmethod
    def _validate_result_status(cls, value: str) -> str:
        """Проверяет непустой статус результата."""
        return _require_non_empty_id(value, "outcome.result_status")

    @field_validator("observed_at")
    @classmethod
    def _validate_observed_at(cls, value: datetime | None) -> datetime | None:
        """Нормализует время фиксации результата к UTC."""
        return _normalize_utc(value, field_name="outcome.observed_at")


class GeneralMemoryPayload(_BaseMemoryModel):
    """Хранит произвольную структурированную запись памяти общего назначения."""

    summary: str | None = None
    data: dict[str, Any] = Field(default_factory=dict)
    tags: tuple[str, ...] = ()


MemoryPayload = (
    PreferenceMemoryPayload
    | EpisodeMemoryPayload
    | ActionMemoryPayload
    | DecisionMemoryPayload
    | PendingTaskMemoryPayload
    | OutcomeMemoryPayload
    | GeneralMemoryPayload
)

_KIND_TO_PAYLOAD_MODEL: dict[MemoryKind, type[BaseModel]] = {
    MemoryKind.PREFERENCE: PreferenceMemoryPayload,
    MemoryKind.EPISODE: EpisodeMemoryPayload,
    MemoryKind.ACTION: ActionMemoryPayload,
    MemoryKind.DECISION: DecisionMemoryPayload,
    MemoryKind.PENDING_TASK: PendingTaskMemoryPayload,
    MemoryKind.OUTCOME: OutcomeMemoryPayload,
    MemoryKind.GENERAL: GeneralMemoryPayload,
}


def _coerce_payload(kind: MemoryKind, content: MemoryPayload | Mapping[str, Any]) -> MemoryPayload:
    """Проверяет и преобразует полезную нагрузку в целевую модель для заданного ``MemoryKind``."""
    expected_cls = _KIND_TO_PAYLOAD_MODEL[kind]
    if isinstance(content, expected_cls):
        return content  # type: ignore[return-value]
    if isinstance(content, BaseModel):
        raise MemoryValidationError(
            f"Тип полезной нагрузки {type(content).__name__} не соответствует виду памяти {kind.value}."
        )
    if isinstance(content, Mapping):
        error_message: str | None = None
        try:
            return expected_cls.model_validate(dict(content))  # type: ignore[return-value]
        except ValidationError as exc:
            details = _format_validation_error(exc, expected_cls)
            error_message = f"Некорректное содержимое памяти вида {kind.value}: {details}."
        if error_message is not None:
            raise MemoryValidationError(error_message)
    raise MemoryValidationError(f"Неподдерживаемый тип содержимого памяти: {type(content).__name__}.")


def _coerce_provenance(provenance: MemoryProvenance | Mapping[str, Any]) -> MemoryProvenance:
    """Проверяет и преобразует метаданные происхождения в ``MemoryProvenance``."""
    if isinstance(provenance, MemoryProvenance):
        return provenance
    if isinstance(provenance, Mapping):
        error_message: str | None = None
        try:
            return MemoryProvenance.model_validate(dict(provenance))
        except ValidationError as exc:
            details = _format_validation_error(exc, MemoryProvenance)
            error_message = f"Некорректные метаданные происхождения памяти: {details}."
        if error_message is not None:
            raise MemoryValidationError(error_message)
    raise MemoryValidationError(f"Неподдерживаемый тип provenance: {type(provenance).__name__}.")


def _render_summary_text(record: MemoryRecord) -> str:
    """Формирует компактное текстовое представление записи памяти для ограниченной сводки."""
    if record.summary_text and record.summary_text.strip():
        return record.summary_text.strip()
    content = record.content
    if isinstance(content, PreferenceMemoryPayload):
        return f"[preference] {content.key}={content.value}"
    if isinstance(content, EpisodeMemoryPayload):
        return f"[episode] {content.summary}"
    if isinstance(content, ActionMemoryPayload):
        parts = [f"[action] {content.action_type}"]
        if content.target:
            parts.append(f"target={content.target}")
        if content.status:
            parts.append(f"status={content.status}")
        return " ".join(parts)
    if isinstance(content, DecisionMemoryPayload):
        return f"[decision] {content.summary}"
    if isinstance(content, PendingTaskMemoryPayload):
        return f"[pending_task] {content.title} ({content.status})"
    if isinstance(content, OutcomeMemoryPayload):
        return f"[outcome] {content.result_status}: {content.summary}"
    if content.summary:
        return f"[general] {content.summary}"
    serialized = json.dumps(content.data, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return f"[general] {serialized}"


class MemoryRecord(_BaseMemoryModel):
    """Представляет расшифрованную запись долговременной памяти с метаданными и свежестью."""

    client_id: str
    memory_id: str
    scope: MemoryScope
    agent_id: str | None = None
    thread_id: str | None = None
    kind: MemoryKind
    content: MemoryPayload
    provenance: MemoryProvenance
    created_at: datetime
    updated_at: datetime
    expires_at: datetime | None = None
    stale_after: datetime | None = None
    freshness: MemoryFreshness
    summary_text: str | None = None


class MemoryAccessPolicy(_BaseMemoryModel):
    """Определяет доверенную политику доступа ``LangGraphMemoryStore`` для одного клиента."""

    client_id: str
    scopes: frozenset[MemoryScope] = Field(
        default_factory=lambda: frozenset({MemoryScope.SHARED, MemoryScope.AGENT, MemoryScope.THREAD})
    )
    allowed_agent_ids: frozenset[str] | None = None
    allowed_thread_ids: frozenset[str] | None = None

    @field_validator("client_id")
    @classmethod
    def _validate_client_id(cls, value: str) -> str:
        """Проверяет обязательный непустой ``client_id`` политики доступа."""
        return _require_non_empty_id(value, "client_id")

    @field_validator("scopes", mode="before")
    @classmethod
    def _validate_scopes(cls, value: Any) -> frozenset[MemoryScope]:
        """Нормализует набор разрешённых областей видимости."""
        if value is None:
            return frozenset({MemoryScope.SHARED, MemoryScope.AGENT, MemoryScope.THREAD})
        if isinstance(value, (bytes, bytearray, Mapping)):
            raise ValueError("Поле scopes должно быть областью MemoryScope или коллекцией областей.")
        if isinstance(value, (str, MemoryScope)):
            return frozenset({value if isinstance(value, MemoryScope) else MemoryScope(value)})
        if not isinstance(value, Iterable):
            raise ValueError("Поле scopes должно быть коллекцией областей MemoryScope.")
        resolved: list[MemoryScope] = []
        for item in value:
            if not isinstance(item, (str, MemoryScope)):
                raise ValueError("Элементы scopes должны быть строками или MemoryScope.")
            resolved.append(item if isinstance(item, MemoryScope) else MemoryScope(item))
        return frozenset(resolved)

    @field_validator("allowed_agent_ids", "allowed_thread_ids", mode="before")
    @classmethod
    def _validate_optional_id_set(cls, value: Any) -> frozenset[str] | None:
        """Проверяет, что ограничение задано коллекцией непустых строк, а не скаляром или словарём."""
        if value is None:
            return None
        if isinstance(value, (str, bytes, bytearray, Mapping)) or not isinstance(value, Iterable):
            raise ValueError(
                "Список разрешённых идентификаторов политики должен быть коллекцией строк, "
                "а не скаляром, байтами или словарём."
            )
        return frozenset(_require_non_empty_id(item, "policy_id") for item in value)


class MemorySummaryItem(_BaseMemoryModel):
    """Описывает один элемент ограниченной сводки долговременной памяти."""

    memory_id: str
    scope: MemoryScope
    kind: MemoryKind
    freshness: MemoryFreshness
    text: str
    updated_at: datetime
    expires_at: datetime | None = None
    agent_id: str | None = None
    thread_id: str | None = None


class MemorySummary(_BaseMemoryModel):
    """Представляет детерминированную сводку памяти с соблюдением лимитов числа элементов и символов."""

    items: tuple[MemorySummaryItem, ...]
    total_matched: int
    truncated: bool
    used_chars: int
    max_items: int
    max_chars: int
    generated_at: datetime


class PostgresMemoryStore:
    """Управляет зашифрованными записями долговременной памяти в ``conversations.memory_entries``."""

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        state_cipher: StateCipher | None = None,
        conn: postgres.Connection | None = None,
    ) -> None:
        """Инициализирует хранилище памяти на схеме PostgreSQL версии 3 в режиме fail-closed.

        Аргументы:
            path: Необязательный базовый путь к файлу ключа шифрования.
            state_cipher: Необязательный шифратор ``StateCipher``; при ``None`` вычисляется по ``path``.
            conn: Необязательное существующее соединение ``postgres.Connection`` с ``core_available == True``.

        Вызывает:
            postgres.OperationalError: Схема PostgreSQL версии 3 недоступна либо соединение не открыто.
        """
        self._lock = threading.RLock()
        self._db_path = Path(path or postgres.state_locator())
        self._owns_conn = conn is None
        self._closed = False
        if conn is not None:
            if not conn.core_available:
                raise postgres.OperationalError("Для хранилища памяти требуется версия схемы PostgreSQL 3.")
            self._conn = conn
        else:
            self._conn = postgres.open_postgres(self._db_path, require_core=True)

        try:
            self._state_cipher = (
                state_cipher if state_cipher is not None else postgres.resolve_state_cipher(self._db_path)
            )
        except BaseException:
            if self._owns_conn:
                self._conn.close()
                self._closed = True
            raise

    @property
    def db_path(self) -> Path:
        """Возвращает базовый путь ключа хранилища."""
        return self._db_path

    def __enter__(self) -> PostgresMemoryStore:
        """Поддерживает контекстный менеджер ``with`` для гарантированного закрытия соединения."""
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Закрывает собственное соединение PostgreSQL при выходе из контекстного блока."""
        self.close()

    def close(self) -> None:
        """Закрывает соединение PostgreSQL, если оно было открыто самим экземпляром."""
        with self._lock:
            if self._closed:
                return
            if self._owns_conn:
                self._conn.close()
            self._closed = True

    def _ensure_open(self) -> None:
        """Проверяет, что экземпляр хранилища не был закрыт."""
        if self._closed:
            raise MemoryStorageError("Хранилище памяти уже закрыто.")

    @contextmanager
    def _client_write_tx(self, client_id: str) -> Iterator[postgres.Connection]:
        """Открывает транзакцию или точку сохранения с клиентской advisory-блокировкой для записи памяти."""
        with self._lock:
            self._ensure_open()
            if self._conn.in_transaction:
                sp_name = f"sp_mem_{uuid4().hex}"
                self._conn.execute(f"SAVEPOINT {sp_name}")
                try:
                    self._conn.execute(
                        "SELECT pg_advisory_xact_lock(hashtextextended(current_schema() || ':memory:' || %s, 0))",
                        (client_id,),
                    )
                    yield self._conn
                    self._conn.execute(f"RELEASE SAVEPOINT {sp_name}")
                except BaseException:
                    if self._conn.in_transaction:
                        self._conn.execute(f"ROLLBACK TO SAVEPOINT {sp_name}")
                        self._conn.execute(f"RELEASE SAVEPOINT {sp_name}")
                    raise
            else:
                self._conn.execute("BEGIN")
                try:
                    self._conn.execute(
                        "SELECT pg_advisory_xact_lock(hashtextextended(current_schema() || ':memory:' || %s, 0))",
                        (client_id,),
                    )
                    yield self._conn
                    self._conn.commit()
                except BaseException:
                    postgres._rollback_if_active(self._conn)
                    raise

    def _ensure_thread_owner(self, client_id: str, thread_id: str) -> None:
        """Проверяет в ``operations.thread_owners``, что поток ``thread_id`` принадлежит ``client_id``.

        Вызывает:
            MemoryAccessError: Поток не зарегистрирован либо принадлежит другому клиенту.
        """
        row = self._conn.execute(
            "SELECT client_id FROM thread_owners WHERE thread_id = %s",
            (thread_id,),
        ).fetchone()
        if row is None or row["client_id"] != client_id:
            raise MemoryAccessError("Доступ к памяти диалогового потока запрещён: владелец потока не подтверждён.")

    def _encrypt_entry(
        self,
        *,
        client_id: str,
        memory_id: str,
        scope: MemoryScope,
        agent_id: str | None,
        thread_id: str | None,
        kind: MemoryKind,
        content: MemoryPayload,
        provenance: MemoryProvenance,
        updated_at: datetime,
        stale_after: datetime | None,
        summary_text: str | None,
        lg_meta: dict[str, Any] | None = None,
    ) -> tuple[bytes, bytes]:
        """Шифрует ``provenance`` и ``payload`` с раздельными таблицами AAD и хэш-ключом строки."""
        row_key = _aad_row_key(scope.value, agent_id, thread_id, memory_id)
        provenance_envelope = {
            "v": _ENVELOPE_VERSION,
            "provenance": provenance.model_dump(mode="json"),
        }
        payload_envelope: dict[str, Any] = {
            "v": _ENVELOPE_VERSION,
            "kind": kind.value,
            "content": content.model_dump(mode="json"),
            "updated_at": updated_at.isoformat(),
            "stale_after": stale_after.isoformat() if stale_after is not None else None,
            "summary_text": summary_text,
        }
        if lg_meta is not None:
            payload_envelope["lg"] = lg_meta

        provenance_bytes = json.dumps(
            provenance_envelope, ensure_ascii=False, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
        payload_bytes = json.dumps(
            payload_envelope, ensure_ascii=False, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")

        enc_provenance = self._state_cipher.encrypt_bytes(
            provenance_bytes,
            table=_TABLE_MEMORY_PROVENANCE,
            row_key=row_key,
            client_id=client_id,
        )
        enc_payload = self._state_cipher.encrypt_bytes(
            payload_bytes,
            table=_TABLE_MEMORY_PAYLOAD,
            row_key=row_key,
            client_id=client_id,
        )
        return enc_provenance, enc_payload

    def _decrypt_row(self, row: Any, *, now: datetime) -> tuple[MemoryRecord, dict[str, Any] | None]:
        """Расшифровывает строку ``memory_entries`` с проверкой AAD и собирает ``MemoryRecord``."""
        client_id = str(row["client_id"])
        memory_id = str(row["memory_id"])
        scope = MemoryScope(str(row["scope"]))
        agent_id = str(row["agent_id"]) if row["agent_id"] is not None else None
        thread_id = str(row["thread_id"]) if row["thread_id"] is not None else None
        row_key = _aad_row_key(scope.value, agent_id, thread_id, memory_id)

        raw_prov = self._state_cipher.decrypt_bytes(
            row["provenance"],
            table=_TABLE_MEMORY_PROVENANCE,
            row_key=row_key,
            client_id=client_id,
        )
        raw_payload = self._state_cipher.decrypt_bytes(
            row["payload"],
            table=_TABLE_MEMORY_PAYLOAD,
            row_key=row_key,
            client_id=client_id,
        )

        json_error: str | None = None
        prov_envelope: Any = None
        payload_envelope: Any = None
        try:
            prov_envelope = json.loads(raw_prov.decode("utf-8"))
            payload_envelope = json.loads(raw_payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
            json_error = "Повреждённый JSON внутри зашифрованной записи памяти."
        if json_error is not None:
            raise PrivacyStorageError(json_error)

        if not isinstance(prov_envelope, dict) or not isinstance(payload_envelope, dict):
            raise PrivacyStorageError("Некорректная структура конверта зашифрованной записи памяти.")

        parse_error: str | None = None
        provenance: MemoryProvenance | None = None
        kind: MemoryKind | None = None
        content: MemoryPayload | None = None
        created_at: datetime | None = None
        updated_at: datetime | None = None
        expires_at: datetime | None = None
        stale_after: datetime | None = None
        summary_text: Any = None
        try:
            provenance = MemoryProvenance.model_validate(prov_envelope["provenance"])
            kind = MemoryKind(payload_envelope["kind"])
            content = _coerce_payload(kind, payload_envelope["content"])
            created_at = _normalize_utc(row["created_at"], field_name="created_at")
            assert created_at is not None
            updated_at = (
                postgres._parse_iso_utc(payload_envelope.get("updated_at")) or created_at
            )
            expires_at = _normalize_utc(row["expires_at"], field_name="expires_at")
            stale_after = postgres._parse_iso_utc(payload_envelope.get("stale_after"))
            summary_text = payload_envelope.get("summary_text")
            if summary_text is not None and not isinstance(summary_text, str):
                parse_error = "Некорректный тип summary_text в конверте памяти."
        except (KeyError, ValueError, ValidationError, MemoryValidationError):
            parse_error = "Не удалось восстановить структуру зашифрованной записи памяти."
        if parse_error is not None:
            raise PrivacyStorageError(parse_error)
        assert provenance is not None and kind is not None and content is not None
        assert created_at is not None and updated_at is not None

        freshness = _compute_freshness(now=now, expires_at=expires_at, stale_after=stale_after)
        record = MemoryRecord(
            client_id=client_id,
            memory_id=memory_id,
            scope=scope,
            agent_id=agent_id,
            thread_id=thread_id,
            kind=kind,
            content=content,
            provenance=provenance,
            created_at=created_at,
            updated_at=updated_at,
            expires_at=expires_at,
            stale_after=stale_after,
            freshness=freshness,
            summary_text=summary_text,
        )
        lg_meta = payload_envelope.get("lg")
        return record, lg_meta if isinstance(lg_meta, dict) else None

    def put_memory(
        self,
        client_id: str,
        *,
        scope: MemoryScope | str,
        kind: MemoryKind | str,
        content: MemoryPayload | Mapping[str, Any],
        provenance: MemoryProvenance | Mapping[str, Any],
        memory_id: str | None = None,
        agent_id: str | None = None,
        thread_id: str | None = None,
        ttl_seconds: float | None = None,
        expires_at: datetime | None = None,
        stale_after: datetime | None = None,
        summary_text: str | None = None,
        now: datetime | None = None,
        _lg_meta: dict[str, Any] | None = None,
    ) -> MemoryRecord:
        """Создаёт или обновляет зашифрованную запись памяти с проверкой области и TTL.

        Аргументы:
            client_id: Обязательный непустой идентификатор клиента-владельца.
            scope: Область видимости (``shared``, ``agent`` или ``thread``).
            kind: Доменный тип записи памяти.
            content: Типизированная полезная нагрузка или словарь, валидируемый под ``kind``.
            provenance: Метаданные происхождения ``MemoryProvenance`` или словарь.
            memory_id: Необязательный непрозрачный идентификатор; при ``None`` генерируется автоматически.
            agent_id: Обязателен для области ``agent`` и запрещён для остальных.
            thread_id: Обязателен для области ``thread`` и должен принадлежать ``client_id``.
            ttl_seconds: Необязательный срок жизни записи в секундах (взаимоисключающий с ``expires_at``).
            expires_at: Необязательная временная метка истечения в UTC (строго больше ``created_at``).
            stale_after: Необязательная временная метка устаревания в UTC.
            summary_text: Необязательное короткое описание для сводки.
            now: Необязательное текущее время UTC (для детерминированных проверок).

        Возвращает:
            Сохранённую запись ``MemoryRecord``.

        Вызывает:
            MemoryValidationError: Некорректные идентификаторы, параметры TTL или содержимое.
            MemoryAccessError: Поток ``thread_id`` не принадлежит клиенту либо попытка сменить область записи.
        """
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        resolved_memory_id = (
            f"mem_{uuid4().hex}" if memory_id is None else _require_non_empty_id(memory_id, "memory_id")
        )
        resolved_scope, resolved_agent_id, resolved_thread_id = _validate_scope_args(scope, agent_id, thread_id)
        resolved_kind: MemoryKind | None = None
        try:
            resolved_kind = kind if isinstance(kind, MemoryKind) else MemoryKind(kind)
        except ValueError:
            resolved_kind = None
        if resolved_kind is None:
            raise MemoryValidationError("Недопустимый вид памяти.")

        resolved_content = _coerce_payload(resolved_kind, content)
        resolved_provenance = _coerce_provenance(provenance)
        effective_now = _normalize_utc(now, field_name="now") or _utc_now()
        resolved_stale_after = _normalize_utc(stale_after, field_name="stale_after")

        if ttl_seconds is not None and expires_at is not None:
            raise MemoryValidationError("Нельзя одновременно задавать ttl_seconds и expires_at.")
        if ttl_seconds is not None:
            if not isinstance(ttl_seconds, (int, float)) or isinstance(ttl_seconds, bool):
                raise MemoryValidationError("Параметр ttl_seconds должен быть числом.")
            if not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
                raise MemoryValidationError("Параметр ttl_seconds должен быть строго больше нуля.")
            resolved_expires_at: datetime | None = effective_now + timedelta(seconds=float(ttl_seconds))
        else:
            resolved_expires_at = _normalize_utc(expires_at, field_name="expires_at")

        with self._client_write_tx(validated_client_id) as db:
            if resolved_scope is MemoryScope.THREAD:
                assert resolved_thread_id is not None
                self._ensure_thread_owner(validated_client_id, resolved_thread_id)

            existing = db.execute(
                "SELECT scope, agent_id, thread_id, created_at FROM memory_entries "
                "WHERE client_id = %s AND memory_id = %s",
                (validated_client_id, resolved_memory_id),
            ).fetchone()

            if existing is not None:
                if (
                    existing["scope"] != resolved_scope.value
                    or existing["agent_id"] != resolved_agent_id
                    or existing["thread_id"] != resolved_thread_id
                ):
                    raise MemoryAccessError(
                        "Запрещено перезаписывать существующую запись памяти с другой областью видимости."
                    )
                created_at = _normalize_utc(existing["created_at"], field_name="created_at")
                assert created_at is not None
            else:
                created_at = effective_now

            if resolved_expires_at is not None and resolved_expires_at <= created_at:
                raise MemoryValidationError("Время истечения expires_at должно быть строго больше created_at.")

            enc_provenance, enc_payload = self._encrypt_entry(
                client_id=validated_client_id,
                memory_id=resolved_memory_id,
                scope=resolved_scope,
                agent_id=resolved_agent_id,
                thread_id=resolved_thread_id,
                kind=resolved_kind,
                content=resolved_content,
                provenance=resolved_provenance,
                updated_at=effective_now,
                stale_after=resolved_stale_after,
                summary_text=summary_text,
                lg_meta=_lg_meta,
            )

            db.execute(
                """
                INSERT INTO memory_entries (
                    client_id, memory_id, scope, agent_id, thread_id,
                    provenance, payload, created_at, expires_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (client_id, memory_id) DO UPDATE SET
                    provenance = EXCLUDED.provenance,
                    payload = EXCLUDED.payload,
                    expires_at = EXCLUDED.expires_at
                """,
                (
                    validated_client_id,
                    resolved_memory_id,
                    resolved_scope.value,
                    resolved_agent_id,
                    resolved_thread_id,
                    enc_provenance,
                    enc_payload,
                    created_at,
                    resolved_expires_at,
                ),
            )

        freshness = _compute_freshness(
            now=effective_now,
            expires_at=resolved_expires_at,
            stale_after=resolved_stale_after,
        )
        return MemoryRecord(
            client_id=validated_client_id,
            memory_id=resolved_memory_id,
            scope=resolved_scope,
            agent_id=resolved_agent_id,
            thread_id=resolved_thread_id,
            kind=resolved_kind,
            content=resolved_content,
            provenance=resolved_provenance,
            created_at=created_at,
            updated_at=effective_now,
            expires_at=resolved_expires_at,
            stale_after=resolved_stale_after,
            freshness=freshness,
            summary_text=summary_text,
        )

    def upsert_memory(
        self,
        client_id: str,
        *,
        scope: MemoryScope | str,
        kind: MemoryKind | str,
        content: MemoryPayload | Mapping[str, Any],
        provenance: MemoryProvenance | Mapping[str, Any],
        memory_id: str | None = None,
        agent_id: str | None = None,
        thread_id: str | None = None,
        ttl_seconds: float | None = None,
        expires_at: datetime | None = None,
        stale_after: datetime | None = None,
        summary_text: str | None = None,
        now: datetime | None = None,
    ) -> MemoryRecord:
        """Выполняет создание или идемпотентное обновление записи памяти (псевдоним ``put_memory``)."""
        return self.put_memory(
            client_id,
            scope=scope,
            kind=kind,
            content=content,
            provenance=provenance,
            memory_id=memory_id,
            agent_id=agent_id,
            thread_id=thread_id,
            ttl_seconds=ttl_seconds,
            expires_at=expires_at,
            stale_after=stale_after,
            summary_text=summary_text,
            now=now,
        )

    def put_preference(
        self,
        client_id: str,
        payload: PreferenceMemoryPayload | Mapping[str, Any],
        *,
        provenance: MemoryProvenance | Mapping[str, Any],
        scope: MemoryScope | str = MemoryScope.SHARED,
        memory_id: str | None = None,
        agent_id: str | None = None,
        thread_id: str | None = None,
        ttl_seconds: float | None = None,
        expires_at: datetime | None = None,
        stale_after: datetime | None = None,
        summary_text: str | None = None,
        now: datetime | None = None,
    ) -> MemoryRecord:
        """Сохраняет типизированную запись предпочтения пользователя."""
        return self.put_memory(
            client_id,
            scope=scope,
            kind=MemoryKind.PREFERENCE,
            content=payload,
            provenance=provenance,
            memory_id=memory_id,
            agent_id=agent_id,
            thread_id=thread_id,
            ttl_seconds=ttl_seconds,
            expires_at=expires_at,
            stale_after=stale_after,
            summary_text=summary_text,
            now=now,
        )

    def put_episode(
        self,
        client_id: str,
        payload: EpisodeMemoryPayload | Mapping[str, Any],
        *,
        provenance: MemoryProvenance | Mapping[str, Any],
        scope: MemoryScope | str = MemoryScope.SHARED,
        memory_id: str | None = None,
        agent_id: str | None = None,
        thread_id: str | None = None,
        ttl_seconds: float | None = None,
        expires_at: datetime | None = None,
        stale_after: datetime | None = None,
        summary_text: str | None = None,
        now: datetime | None = None,
    ) -> MemoryRecord:
        """Сохраняет типизированную запись эпизода взаимодействия."""
        return self.put_memory(
            client_id,
            scope=scope,
            kind=MemoryKind.EPISODE,
            content=payload,
            provenance=provenance,
            memory_id=memory_id,
            agent_id=agent_id,
            thread_id=thread_id,
            ttl_seconds=ttl_seconds,
            expires_at=expires_at,
            stale_after=stale_after,
            summary_text=summary_text,
            now=now,
        )

    def put_action(
        self,
        client_id: str,
        payload: ActionMemoryPayload | Mapping[str, Any],
        *,
        provenance: MemoryProvenance | Mapping[str, Any],
        scope: MemoryScope | str = MemoryScope.AGENT,
        memory_id: str | None = None,
        agent_id: str | None = None,
        thread_id: str | None = None,
        ttl_seconds: float | None = None,
        expires_at: datetime | None = None,
        stale_after: datetime | None = None,
        summary_text: str | None = None,
        now: datetime | None = None,
    ) -> MemoryRecord:
        """Сохраняет типизированную запись выполненного действия."""
        return self.put_memory(
            client_id,
            scope=scope,
            kind=MemoryKind.ACTION,
            content=payload,
            provenance=provenance,
            memory_id=memory_id,
            agent_id=agent_id,
            thread_id=thread_id,
            ttl_seconds=ttl_seconds,
            expires_at=expires_at,
            stale_after=stale_after,
            summary_text=summary_text,
            now=now,
        )

    def put_decision(
        self,
        client_id: str,
        payload: DecisionMemoryPayload | Mapping[str, Any],
        *,
        provenance: MemoryProvenance | Mapping[str, Any],
        scope: MemoryScope | str = MemoryScope.SHARED,
        memory_id: str | None = None,
        agent_id: str | None = None,
        thread_id: str | None = None,
        ttl_seconds: float | None = None,
        expires_at: datetime | None = None,
        stale_after: datetime | None = None,
        summary_text: str | None = None,
        now: datetime | None = None,
    ) -> MemoryRecord:
        """Сохраняет типизированную запись принятого решения."""
        return self.put_memory(
            client_id,
            scope=scope,
            kind=MemoryKind.DECISION,
            content=payload,
            provenance=provenance,
            memory_id=memory_id,
            agent_id=agent_id,
            thread_id=thread_id,
            ttl_seconds=ttl_seconds,
            expires_at=expires_at,
            stale_after=stale_after,
            summary_text=summary_text,
            now=now,
        )

    def put_pending_task(
        self,
        client_id: str,
        payload: PendingTaskMemoryPayload | Mapping[str, Any],
        *,
        provenance: MemoryProvenance | Mapping[str, Any],
        scope: MemoryScope | str = MemoryScope.SHARED,
        memory_id: str | None = None,
        agent_id: str | None = None,
        thread_id: str | None = None,
        ttl_seconds: float | None = None,
        expires_at: datetime | None = None,
        stale_after: datetime | None = None,
        summary_text: str | None = None,
        now: datetime | None = None,
    ) -> MemoryRecord:
        """Сохраняет типизированную запись отложенной задачи."""
        return self.put_memory(
            client_id,
            scope=scope,
            kind=MemoryKind.PENDING_TASK,
            content=payload,
            provenance=provenance,
            memory_id=memory_id,
            agent_id=agent_id,
            thread_id=thread_id,
            ttl_seconds=ttl_seconds,
            expires_at=expires_at,
            stale_after=stale_after,
            summary_text=summary_text,
            now=now,
        )

    def put_outcome(
        self,
        client_id: str,
        payload: OutcomeMemoryPayload | Mapping[str, Any],
        *,
        provenance: MemoryProvenance | Mapping[str, Any],
        scope: MemoryScope | str = MemoryScope.SHARED,
        memory_id: str | None = None,
        agent_id: str | None = None,
        thread_id: str | None = None,
        ttl_seconds: float | None = None,
        expires_at: datetime | None = None,
        stale_after: datetime | None = None,
        summary_text: str | None = None,
        now: datetime | None = None,
    ) -> MemoryRecord:
        """Сохраняет типизированную запись наблюдаемого результата."""
        return self.put_memory(
            client_id,
            scope=scope,
            kind=MemoryKind.OUTCOME,
            content=payload,
            provenance=provenance,
            memory_id=memory_id,
            agent_id=agent_id,
            thread_id=thread_id,
            ttl_seconds=ttl_seconds,
            expires_at=expires_at,
            stale_after=stale_after,
            summary_text=summary_text,
            now=now,
        )

    def get_memory(
        self,
        client_id: str,
        memory_id: str,
        *,
        scope: MemoryScope | str | None = None,
        agent_id: str | None = None,
        thread_id: str | None = None,
        now: datetime | None = None,
    ) -> MemoryRecord | None:
        """Возвращает неистёкшую запись памяти клиента с проверкой области и прав владения потоком.

        Аргументы:
            client_id: Идентификатор клиента-владельца.
            memory_id: Идентификатор записи памяти.
            scope: Необязательная ожидаемая область видимости.
            agent_id: Необязательный ожидаемый ``agent_id``.
            thread_id: Необязательный ожидаемый ``thread_id``.
            now: Необязательное текущее время UTC.

        Возвращает:
            Расшифрованный ``MemoryRecord`` либо ``None``, если запись отсутствует, не совпала по области
            или срок её действия истёк.

        Вызывает:
            MemoryValidationError: Переданы пустые или несогласованные идентификаторы.
            MemoryAccessError: Запрошенный или найденный поток ``thread_id`` не принадлежит клиенту.
            PrivacyStorageError: Нарушена целостность или AAD-привязка шифротекста.
        """
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        validated_memory_id = _require_non_empty_id(memory_id, "memory_id")
        effective_now = _normalize_utc(now, field_name="now") or _utc_now()

        resolved_scope: MemoryScope | None = None
        resolved_agent_id = agent_id
        resolved_thread_id = thread_id
        if scope is not None:
            resolved_scope, resolved_agent_id, resolved_thread_id = _validate_scope_args(
                scope, agent_id, thread_id
            )
        else:
            if agent_id is not None:
                resolved_agent_id = _require_non_empty_id(agent_id, "agent_id")
            if thread_id is not None:
                resolved_thread_id = _require_non_empty_id(thread_id, "thread_id")

        with self._lock:
            self._ensure_open()
            if resolved_scope is MemoryScope.THREAD:
                assert resolved_thread_id is not None
                self._ensure_thread_owner(validated_client_id, resolved_thread_id)
            elif resolved_thread_id is not None:
                self._ensure_thread_owner(validated_client_id, resolved_thread_id)

            row = self._conn.execute(
                """
                SELECT client_id, memory_id, scope, agent_id, thread_id,
                       provenance, payload, created_at, expires_at
                FROM memory_entries
                WHERE client_id = %s AND memory_id = %s
                """,
                (validated_client_id, validated_memory_id),
            ).fetchone()
            if row is None:
                return None

            row_scope = MemoryScope(str(row["scope"]))
            if row_scope is MemoryScope.THREAD:
                self._ensure_thread_owner(validated_client_id, str(row["thread_id"]))

            if resolved_scope is not None and row_scope is not resolved_scope:
                return None
            if resolved_agent_id is not None and row["agent_id"] != resolved_agent_id:
                return None
            if resolved_thread_id is not None and row["thread_id"] != resolved_thread_id:
                return None

            expires_at = _normalize_utc(row["expires_at"], field_name="expires_at")
            if expires_at is not None and expires_at <= effective_now:
                return None

            record, _ = self._decrypt_row(row, now=effective_now)
            return record

    def _fetch_scope_entries(
        self,
        client_id: str,
        *,
        scope: MemoryScope,
        agent_id: str | None = None,
        thread_id: str | None = None,
        allowed_agent_ids: frozenset[str] | None = None,
        allowed_thread_ids: frozenset[str] | None = None,
        now: datetime,
    ) -> list[tuple[MemoryRecord, dict[str, Any] | None]]:
        """Загружает и расшифровывает неистёкшие записи клиента в заданной области с SQL-фильтрацией политики."""
        clauses = ["m.client_id = %s", "m.scope = %s", "(m.expires_at IS NULL OR m.expires_at > %s)"]
        params: list[Any] = [client_id, scope.value, now]
        if agent_id is not None:
            clauses.append("m.agent_id = %s")
            params.append(agent_id)
        elif scope is MemoryScope.AGENT and allowed_agent_ids is not None:
            if not allowed_agent_ids:
                return []
            clauses.append("m.agent_id = ANY(%s)")
            params.append(sorted(allowed_agent_ids))

        if thread_id is not None:
            clauses.append("m.thread_id = %s")
            params.append(thread_id)
        elif scope is MemoryScope.THREAD:
            if allowed_thread_ids is not None:
                if not allowed_thread_ids:
                    return []
                clauses.append("m.thread_id = ANY(%s)")
                params.append(sorted(allowed_thread_ids))
            clauses.append(
                "EXISTS (SELECT 1 FROM thread_owners AS t "
                "WHERE t.client_id = m.client_id AND t.thread_id = m.thread_id)"
            )

        rows = self._conn.execute(
            f"""
            SELECT m.client_id, m.memory_id, m.scope, m.agent_id, m.thread_id,
                   m.provenance, m.payload, m.created_at, m.expires_at
            FROM memory_entries AS m
            WHERE {' AND '.join(clauses)}
            ORDER BY m.created_at DESC, m.memory_id ASC
            """,
            params,
        ).fetchall()

        return [self._decrypt_row(row, now=now) for row in rows]

    def list_memories(
        self,
        client_id: str,
        *,
        scope: MemoryScope | str,
        agent_id: str | None = None,
        thread_id: str | None = None,
        kinds: Sequence[MemoryKind | str] | None = None,
        include_stale: bool = True,
        limit: int = 50,
        offset: int = 0,
        now: datetime | None = None,
    ) -> list[MemoryRecord]:
        """Возвращает неистёкшие записи памяти клиента в указанной области с пагинацией.

        Аргументы:
            client_id: Идентификатор клиента-владельца.
            scope: Область видимости (``shared``, ``agent`` или ``thread``).
            agent_id: Обязателен для ``agent``, запрещён для остальных.
            thread_id: Обязателен для ``thread``, запрещён для остальных.
            kinds: Необязательный фильтр по набору видов ``MemoryKind``.
            include_stale: Включать ли записи со статусом ``stale``.
            limit: Максимальное число возвращаемых записей.
            offset: Смещение для пагинации.
            now: Необязательное текущее время UTC.

        Возвращает:
            Список расшифрованных объектов ``MemoryRecord``.

        Вызывает:
            MemoryValidationError: Некорректные аргументы фильтрации или пагинации.
            MemoryAccessError: Поток ``thread_id`` не принадлежит клиенту.
        """
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        resolved_scope, resolved_agent_id, resolved_thread_id = _validate_scope_args(scope, agent_id, thread_id)
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
            raise MemoryValidationError("Параметр limit должен быть целым числом >= 0.")
        if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
            raise MemoryValidationError("Параметр offset должен быть целым числом >= 0.")
        effective_now = _normalize_utc(now, field_name="now") or _utc_now()

        allowed_kinds: set[MemoryKind] | None = None
        if kinds is not None:
            kinds_invalid = False
            try:
                allowed_kinds = {item if isinstance(item, MemoryKind) else MemoryKind(item) for item in kinds}
            except ValueError:
                kinds_invalid = True
            if kinds_invalid:
                raise MemoryValidationError("Недопустимый вид памяти в фильтре kinds.")

        with self._lock:
            self._ensure_open()
            if resolved_scope is MemoryScope.THREAD:
                assert resolved_thread_id is not None
                self._ensure_thread_owner(validated_client_id, resolved_thread_id)

            entries = self._fetch_scope_entries(
                validated_client_id,
                scope=resolved_scope,
                agent_id=resolved_agent_id,
                thread_id=resolved_thread_id,
                now=effective_now,
            )

        filtered: list[MemoryRecord] = []
        for record, _ in entries:
            if allowed_kinds is not None and record.kind not in allowed_kinds:
                continue
            if not include_stale and record.freshness is MemoryFreshness.STALE:
                continue
            filtered.append(record)

        filtered.sort(key=lambda item: (-item.updated_at.timestamp(), item.memory_id))
        return filtered[offset : offset + limit]

    def delete_memory(
        self,
        client_id: str,
        memory_id: str,
        *,
        scope: MemoryScope | str | None = None,
        agent_id: str | None = None,
        thread_id: str | None = None,
    ) -> bool:
        """Удаляет запись памяти клиента после проверки области видимости и владения потоком.

        Аргументы:
            client_id: Идентификатор клиента-владельца.
            memory_id: Идентификатор удаляемой записи.
            scope: Необязательная проверяемая область видимости.
            agent_id: Необязательный проверяемый ``agent_id``.
            thread_id: Необязательный проверяемый ``thread_id``.

        Возвращает:
            ``True``, если запись удалена, иначе ``False``.

        Вызывает:
            MemoryValidationError: Некорректные идентификаторы или параметры области.
            MemoryAccessError: Поток ``thread_id`` не принадлежит клиенту.
        """
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        validated_memory_id = _require_non_empty_id(memory_id, "memory_id")

        resolved_scope: MemoryScope | None = None
        resolved_agent_id = agent_id
        resolved_thread_id = thread_id
        if scope is not None:
            resolved_scope, resolved_agent_id, resolved_thread_id = _validate_scope_args(
                scope, agent_id, thread_id
            )
        else:
            if agent_id is not None:
                resolved_agent_id = _require_non_empty_id(agent_id, "agent_id")
            if thread_id is not None:
                resolved_thread_id = _require_non_empty_id(thread_id, "thread_id")

        with self._client_write_tx(validated_client_id) as db:
            if resolved_scope is MemoryScope.THREAD:
                assert resolved_thread_id is not None
                self._ensure_thread_owner(validated_client_id, resolved_thread_id)
            elif resolved_thread_id is not None:
                self._ensure_thread_owner(validated_client_id, resolved_thread_id)

            row = db.execute(
                "SELECT scope, agent_id, thread_id FROM memory_entries WHERE client_id = %s AND memory_id = %s",
                (validated_client_id, validated_memory_id),
            ).fetchone()
            if row is None:
                return False

            row_scope = MemoryScope(str(row["scope"]))
            if row_scope is MemoryScope.THREAD:
                self._ensure_thread_owner(validated_client_id, str(row["thread_id"]))

            if resolved_scope is not None and row_scope is not resolved_scope:
                return False
            if resolved_agent_id is not None and row["agent_id"] != resolved_agent_id:
                return False
            if resolved_thread_id is not None and row["thread_id"] != resolved_thread_id:
                return False

            cursor = db.execute(
                "DELETE FROM memory_entries WHERE client_id = %s AND memory_id = %s",
                (validated_client_id, validated_memory_id),
            )
            return cursor.rowcount > 0

    def purge_expired(self, client_id: str, *, now: datetime | None = None) -> int:
        """Удаляет истёкшие записи памяти строго в пределах одного клиента ``client_id``.

        Аргументы:
            client_id: Идентификатор клиента, чьи истёкшие записи очищаются.
            now: Необязательное текущее время UTC.

        Возвращает:
            Количество удалённых строк.
        """
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        effective_now = _normalize_utc(now, field_name="now") or _utc_now()
        with self._client_write_tx(validated_client_id) as db:
            cursor = db.execute(
                "DELETE FROM memory_entries WHERE client_id = %s AND expires_at IS NOT NULL AND expires_at <= %s",
                (validated_client_id, effective_now),
            )
            return int(cursor.rowcount)

    def summarize_memory(
        self,
        client_id: str,
        *,
        scope: MemoryScope | str,
        agent_id: str | None = None,
        thread_id: str | None = None,
        kinds: Sequence[MemoryKind | str] | None = None,
        max_items: int = 20,
        max_chars: int = 4000,
        include_stale: bool = True,
        now: datetime | None = None,
    ) -> MemorySummary:
        """Формирует детерминированную сводку памяти с жёсткими ограничениями ``max_items`` и ``max_chars``.

        Аргументы:
            client_id: Идентификатор клиента-владельца.
            scope: Область видимости (``shared``, ``agent`` или ``thread``).
            agent_id: Идентификатор агента для области ``agent``.
            thread_id: Идентификатор потока для области ``thread``.
            kinds: Необязательный фильтр по видам памяти.
            max_items: Максимальное количество элементов в сводке (``>= 1``).
            max_chars: Максимальное суммарное количество символов текста в сводке (``>= 1``).
            include_stale: Включать ли устаревшие (``stale``) записи.
            now: Необязательное текущее время UTC.

        Возвращает:
            Объект ``MemorySummary`` с ``len(items) <= max_items`` и ``used_chars <= max_chars``.

        Вызывает:
            MemoryValidationError: Некорректные лимиты или параметры фильтрации.
            MemoryAccessError: Поток ``thread_id`` не принадлежит клиенту.
        """
        if not isinstance(max_items, int) or isinstance(max_items, bool) or max_items < 1:
            raise MemoryValidationError("Параметр max_items должен быть целым числом >= 1.")
        if not isinstance(max_chars, int) or isinstance(max_chars, bool) or max_chars < 1:
            raise MemoryValidationError("Параметр max_chars должен быть целым числом >= 1.")

        effective_now = _normalize_utc(now, field_name="now") or _utc_now()
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        resolved_scope, resolved_agent_id, resolved_thread_id = _validate_scope_args(scope, agent_id, thread_id)

        allowed_kinds: set[MemoryKind] | None = None
        if kinds is not None:
            kinds_invalid = False
            try:
                allowed_kinds = {item if isinstance(item, MemoryKind) else MemoryKind(item) for item in kinds}
            except ValueError:
                kinds_invalid = True
            if kinds_invalid:
                raise MemoryValidationError("Недопустимый вид памяти в фильтре kinds.")

        with self._lock:
            self._ensure_open()
            if resolved_scope is MemoryScope.THREAD:
                assert resolved_thread_id is not None
                self._ensure_thread_owner(validated_client_id, resolved_thread_id)
            entries = self._fetch_scope_entries(
                validated_client_id,
                scope=resolved_scope,
                agent_id=resolved_agent_id,
                thread_id=resolved_thread_id,
                now=effective_now,
            )

        candidates: list[MemoryRecord] = []
        for record, _ in entries:
            if allowed_kinds is not None and record.kind not in allowed_kinds:
                continue
            if not include_stale and record.freshness is MemoryFreshness.STALE:
                continue
            candidates.append(record)

        # Свежие записи всегда идут перед устаревшими, далее по убыванию updated_at и по memory_id.
        candidates.sort(
            key=lambda item: (
                0 if item.freshness is MemoryFreshness.FRESH else 1,
                -item.updated_at.timestamp(),
                item.memory_id,
            )
        )

        items: list[MemorySummaryItem] = []
        used_chars = 0
        truncated = False

        for record in candidates:
            if len(items) >= max_items:
                truncated = True
                break
            remaining = max_chars - used_chars
            if remaining <= 0:
                truncated = True
                break
            text = _render_summary_text(record)
            if len(text) > remaining:
                if remaining > 3:
                    text = text[: remaining - 3] + "..."
                else:
                    text = text[:remaining]
                truncated = True
                items.append(
                    MemorySummaryItem(
                        memory_id=record.memory_id,
                        scope=record.scope,
                        kind=record.kind,
                        freshness=record.freshness,
                        text=text,
                        updated_at=record.updated_at,
                        expires_at=record.expires_at,
                        agent_id=record.agent_id,
                        thread_id=record.thread_id,
                    )
                )
                used_chars += len(text)
                break
            items.append(
                MemorySummaryItem(
                    memory_id=record.memory_id,
                    scope=record.scope,
                    kind=record.kind,
                    freshness=record.freshness,
                    text=text,
                    updated_at=record.updated_at,
                    expires_at=record.expires_at,
                    agent_id=record.agent_id,
                    thread_id=record.thread_id,
                )
            )
            used_chars += len(text)

        if len(items) < len(candidates):
            truncated = True

        return MemorySummary(
            items=tuple(items),
            total_matched=len(candidates),
            truncated=truncated,
            used_chars=used_chars,
            max_items=max_items,
            max_chars=max_chars,
            generated_at=effective_now,
        )


def _matches_filter(value: Mapping[str, Any], filter_spec: Mapping[str, Any] | None) -> bool:
    """Проверяет соответствие словаря ``value`` фильтру ``SearchOp.filter`` с операторами сравнения."""
    if not filter_spec:
        return True
    for key, expected in filter_spec.items():
        if key not in value:
            return False
        actual = value[key]
        if isinstance(expected, Mapping) and expected and all(str(op).startswith("$") for op in expected):
            for op, target in expected.items():
                try:
                    if op == "$eq" and not (actual == target):
                        return False
                    if op == "$ne" and not (actual != target):
                        return False
                    if op == "$gt" and not (actual > target):
                        return False
                    if op == "$gte" and not (actual >= target):
                        return False
                    if op == "$lt" and not (actual < target):
                        return False
                    if op == "$lte" and not (actual <= target):
                        return False
                    if op not in {"$eq", "$ne", "$gt", "$gte", "$lt", "$lte"}:
                        return False
                except TypeError:
                    return False
        elif actual != expected:
            return False
    return True


def _matches_namespace_condition(namespace: tuple[str, ...], condition: MatchCondition) -> bool:
    """Проверяет соответствие пространства имён условию ``prefix`` или ``suffix`` с поддержкой ``*``."""
    pattern = tuple(condition.path)
    if len(pattern) > len(namespace):
        return False
    if condition.match_type == "prefix":
        segment = namespace[: len(pattern)]
    elif condition.match_type == "suffix":
        segment = namespace[len(namespace) - len(pattern) :]
    else:
        return False
    return all(pat == "*" or pat == actual for pat, actual in zip(pattern, segment, strict=True))


class LangGraphMemoryStore(BaseStore):
    """Адаптирует ``PostgresMemoryStore`` к интерфейсу ``langgraph.store.base.BaseStore`` с проверкой политики."""

    supports_ttl: bool = True

    def __init__(
        self,
        store: PostgresMemoryStore,
        policy: MemoryAccessPolicy,
        *,
        default_provenance_source: str = "langgraph_store",
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        """Привязывает адаптер LangGraph к ``PostgresMemoryStore`` и доверенной политике ``MemoryAccessPolicy``.

        Аргументы:
            store: Экземпляр ``PostgresMemoryStore``.
            policy: Доверенная политика доступа с обязательным ``client_id``.
            default_provenance_source: Источник происхождения, записываемый при ``PutOp``.
            now_fn: Необязательная функция часов, возвращающая текущее время (для детерминированных тестов).
        """
        if not isinstance(policy, MemoryAccessPolicy):
            raise MemoryValidationError("Политика доступа должна быть экземпляром MemoryAccessPolicy.")
        self._store = store
        self._policy = policy
        self._default_source = _require_non_empty_id(default_provenance_source, "default_provenance_source")
        self._now_fn: Callable[[], datetime] = now_fn if now_fn is not None else _utc_now

    def _now(self) -> datetime:
        """Возвращает текущую нормализованную временную метку UTC через настроенные часы адаптера."""
        current = _normalize_utc(self._now_fn(), field_name="now")
        assert current is not None
        return current

    def _resolve_now(self, now: datetime | None) -> datetime:
        """Возвращает переданную временную метку UTC либо текущее время через ``self._now()``."""
        if now is None:
            return self._now()
        normalized = _normalize_utc(now, field_name="now")
        assert normalized is not None
        return normalized

    @property
    def policy(self) -> MemoryAccessPolicy:
        """Возвращает привязанную политику доступа адаптера."""
        return self._policy

    def _resolve_namespace(self, namespace: tuple[str, ...]) -> tuple[MemoryScope, str | None, str | None]:
        """Отображает пространство имён LangGraph в область памяти и проверяет политику доступа.

        Вызывает:
            MemoryAccessError: Недопустимый корень пространства имён или запрещённый доступ по политике.
        """
        if not isinstance(namespace, tuple) or not namespace:
            raise MemoryAccessError("Пространство имён LangGraph должно быть непустым кортежем.")
        for label in namespace:
            if not isinstance(label, str) or not label.strip():
                raise MemoryAccessError("Сегменты пространства имён должны быть непустыми строками.")

        root = namespace[0]
        if root == MemoryScope.SHARED.value:
            scope, agent_id, thread_id = MemoryScope.SHARED, None, None
        elif root == MemoryScope.AGENT.value:
            if len(namespace) < 2:
                raise MemoryAccessError("Пространство имён области agent должно содержать agent_id вторым сегментом.")
            scope, agent_id, thread_id = MemoryScope.AGENT, namespace[1], None
        elif root == MemoryScope.THREAD.value:
            if len(namespace) < 2:
                raise MemoryAccessError("Пространство имён области thread должно содержать thread_id вторым сегментом.")
            scope, agent_id, thread_id = MemoryScope.THREAD, None, namespace[1]
        else:
            raise MemoryAccessError("Недопустимое корневое пространство имён памяти.")

        if scope not in self._policy.scopes:
            raise MemoryAccessError(f"Область памяти {scope.value} запрещена политикой доступа.")
        if (
            scope is MemoryScope.AGENT
            and self._policy.allowed_agent_ids is not None
            and agent_id not in self._policy.allowed_agent_ids
        ):
            raise MemoryAccessError("Доступ к памяти указанного агента запрещён политикой доступа.")
        if (
            scope is MemoryScope.THREAD
            and self._policy.allowed_thread_ids is not None
            and thread_id not in self._policy.allowed_thread_ids
        ):
            raise MemoryAccessError("Доступ к памяти указанного потока запрещён политикой доступа.")
        return scope, agent_id, thread_id

    def _collect_accessible_lg_entries(
        self,
        *,
        namespace_prefix: tuple[str, ...] = (),
        now: datetime,
    ) -> list[tuple[MemoryRecord, tuple[str, ...], str, float | None]]:
        """Загружает неистёкшие записи ``LangGraphMemoryStore``, доступные по политике и префиксу."""
        client_id = self._policy.client_id
        targets: list[tuple[MemoryScope, str | None, str | None]] = []

        if not namespace_prefix:
            if MemoryScope.SHARED in self._policy.scopes:
                targets.append((MemoryScope.SHARED, None, None))
            if MemoryScope.AGENT in self._policy.scopes:
                targets.append((MemoryScope.AGENT, None, None))
            if MemoryScope.THREAD in self._policy.scopes:
                targets.append((MemoryScope.THREAD, None, None))
        elif namespace_prefix == (MemoryScope.AGENT.value,):
            if MemoryScope.AGENT not in self._policy.scopes:
                raise MemoryAccessError("Область памяти agent запрещена политикой доступа.")
            targets.append((MemoryScope.AGENT, None, None))
        elif namespace_prefix == (MemoryScope.THREAD.value,):
            if MemoryScope.THREAD not in self._policy.scopes:
                raise MemoryAccessError("Область памяти thread запрещена политикой доступа.")
            targets.append((MemoryScope.THREAD, None, None))
        else:
            scope, agent_id, thread_id = self._resolve_namespace(namespace_prefix)
            targets.append((scope, agent_id, thread_id))

        collected: list[tuple[MemoryRecord, tuple[str, ...], str, float | None]] = []
        with self._store._lock:
            self._store._ensure_open()
            for scope, agent_id, thread_id in targets:
                if scope is MemoryScope.THREAD and thread_id is not None:
                    self._store._ensure_thread_owner(client_id, thread_id)
                entries = self._store._fetch_scope_entries(
                    client_id,
                    scope=scope,
                    agent_id=agent_id,
                    thread_id=thread_id,
                    allowed_agent_ids=self._policy.allowed_agent_ids,
                    allowed_thread_ids=self._policy.allowed_thread_ids,
                    now=now,
                )
                for record, lg_meta in entries:
                    if not lg_meta or "namespace" not in lg_meta or "key" not in lg_meta:
                        continue
                    ns_tuple = tuple(str(seg) for seg in lg_meta["namespace"])
                    item_key = str(lg_meta["key"])
                    if len(ns_tuple) < len(namespace_prefix) or ns_tuple[: len(namespace_prefix)] != namespace_prefix:
                        continue
                    raw_ttl = lg_meta.get("ttl_seconds")
                    ttl_sec: float | None = None
                    if (
                        isinstance(raw_ttl, (int, float))
                        and not isinstance(raw_ttl, bool)
                        and math.isfinite(raw_ttl)
                        and raw_ttl > 0
                    ):
                        ttl_sec = float(raw_ttl)
                    collected.append((record, ns_tuple, item_key, ttl_sec))
        return collected

    def _refresh_ttl_in_tx(
        self,
        db: postgres.Connection,
        *,
        client_id: str,
        record: MemoryRecord,
        ttl_seconds: float | None,
        now: datetime | None = None,
    ) -> bool:
        """Атомарно продлевает ``expires_at`` неистёкшей записи внутри открытой клиентской транзакции.

        Возвращает:
            ``True``, если запись остаётся неистёкшей (и при наличии TTL была продлена), иначе ``False``.
        """
        refresh_now = self._resolve_now(now)
        if record.expires_at is None:
            return True
        if record.expires_at <= refresh_now:
            return False
        if ttl_seconds is None:
            return True
        new_expires_at = refresh_now + timedelta(seconds=ttl_seconds)
        cursor = db.execute(
            """
            UPDATE memory_entries
            SET expires_at = GREATEST(expires_at, %s)
            WHERE client_id = %s
              AND memory_id = %s
              AND expires_at IS NOT NULL
              AND expires_at > %s
            """,
            (new_expires_at, client_id, record.memory_id, refresh_now),
        )
        return cursor.rowcount > 0

    def _exec_get(self, op: GetOp, *, now: datetime | None = None) -> Item | None:
        """Выполняет операцию ``GetOp`` с проверкой политики, владельца потока и атомарным продлением TTL."""
        namespace = tuple(op.namespace)
        scope, agent_id, thread_id = self._resolve_namespace(namespace)
        key = _require_non_empty_id(op.key, "key")
        memory_id = _lg_memory_id(namespace, key)
        client_id = self._policy.client_id

        if op.refresh_ttl:
            with self._store._client_write_tx(client_id) as db:
                effective_now = self._resolve_now(now)
                if scope is MemoryScope.THREAD:
                    assert thread_id is not None
                    self._store._ensure_thread_owner(client_id, thread_id)
                row = db.execute(
                    """
                    SELECT client_id, memory_id, scope, agent_id, thread_id,
                           provenance, payload, created_at, expires_at
                    FROM memory_entries
                    WHERE client_id = %s AND memory_id = %s
                    """,
                    (client_id, memory_id),
                ).fetchone()
                if row is None:
                    return None
                row_scope = MemoryScope(str(row["scope"]))
                if row_scope is not scope or row["agent_id"] != agent_id or row["thread_id"] != thread_id:
                    return None
                expires_at = _normalize_utc(row["expires_at"], field_name="expires_at")
                if expires_at is not None and expires_at <= effective_now:
                    return None
                record, lg_meta = self._store._decrypt_row(row, now=effective_now)
                if not isinstance(record.content, GeneralMemoryPayload):
                    return None
                raw_ttl = lg_meta.get("ttl_seconds") if lg_meta else None
                ttl_sec = (
                    float(raw_ttl)
                    if isinstance(raw_ttl, (int, float))
                    and not isinstance(raw_ttl, bool)
                    and math.isfinite(raw_ttl)
                    and raw_ttl > 0
                    else None
                )
                if not self._refresh_ttl_in_tx(
                    db,
                    client_id=client_id,
                    record=record,
                    ttl_seconds=ttl_sec,
                    now=now,
                ):
                    return None
                return Item(
                    value=dict(record.content.data),
                    key=key,
                    namespace=namespace,
                    created_at=record.created_at,
                    updated_at=record.updated_at,
                )

        effective_now = self._resolve_now(now)
        record = self._store.get_memory(
            client_id,
            memory_id,
            scope=scope,
            agent_id=agent_id,
            thread_id=thread_id,
            now=effective_now,
        )
        if record is None or not isinstance(record.content, GeneralMemoryPayload):
            return None
        return Item(
            value=dict(record.content.data),
            key=key,
            namespace=namespace,
            created_at=record.created_at,
            updated_at=record.updated_at,
        )

    def _exec_put(self, op: PutOp, *, now: datetime | None = None) -> None:
        """Выполняет операцию ``PutOp`` (запись, обновление или удаление при ``value is None``)."""
        namespace = tuple(op.namespace)
        scope, agent_id, thread_id = self._resolve_namespace(namespace)
        key = _require_non_empty_id(op.key, "key")
        memory_id = _lg_memory_id(namespace, key)

        if op.value is None:
            self._store.delete_memory(
                self._policy.client_id,
                memory_id,
                scope=scope,
                agent_id=agent_id,
                thread_id=thread_id,
            )
            return None

        if not isinstance(op.value, Mapping):
            raise MemoryValidationError("Значение PutOp.value должно быть словарём (Mapping).")

        # В интерфейсе LangGraph BaseStore параметр PutOp.ttl задаётся в минутах.
        ttl_seconds: float | None = None
        if op.ttl is not None:
            if not isinstance(op.ttl, (int, float)) or isinstance(op.ttl, bool):
                raise MemoryValidationError("Параметр PutOp.ttl должен быть числом минут.")
            if not math.isfinite(op.ttl) or op.ttl <= 0:
                raise MemoryValidationError("Параметр PutOp.ttl должен быть строго больше нуля.")
            ttl_seconds = float(op.ttl) * 60.0

        lg_meta: dict[str, Any] = {"namespace": list(namespace), "key": key}
        if ttl_seconds is not None:
            lg_meta["ttl_seconds"] = ttl_seconds

        effective_now = self._resolve_now(now)
        self._store.put_memory(
            self._policy.client_id,
            memory_id=memory_id,
            scope=scope,
            agent_id=agent_id,
            thread_id=thread_id,
            kind=MemoryKind.GENERAL,
            content=GeneralMemoryPayload(data=dict(op.value)),
            provenance=MemoryProvenance(
                source=self._default_source,
                actor_id=agent_id,
                thread_id=thread_id,
                observed_at=effective_now,
            ),
            ttl_seconds=ttl_seconds,
            now=effective_now,
            _lg_meta=lg_meta,
        )
        return None

    def _exec_search(self, op: SearchOp, *, now: datetime | None = None) -> list[SearchItem]:
        """Выполняет операцию ``SearchOp`` с фильтрацией, пагинацией и опциональным продлением TTL."""
        if op.limit < 0 or op.offset < 0:
            raise MemoryValidationError("Параметры limit и offset в SearchOp должны быть >= 0.")
        query_lower = op.query.strip().lower() if isinstance(op.query, str) and op.query.strip() else None

        def _search_and_slice(effective_now: datetime) -> list[tuple[SearchItem, MemoryRecord, float | None]]:
            entries = self._collect_accessible_lg_entries(
                namespace_prefix=tuple(op.namespace_prefix),
                now=effective_now,
            )
            matched: list[tuple[SearchItem, MemoryRecord, float | None]] = []
            for record, ns_tuple, item_key, ttl_sec in entries:
                if not isinstance(record.content, GeneralMemoryPayload):
                    continue
                value_dict = dict(record.content.data)
                if not _matches_filter(value_dict, op.filter):
                    continue
                score: float | None = None
                if query_lower is not None:
                    haystack = json.dumps(value_dict, ensure_ascii=False, sort_keys=True).lower()
                    if query_lower not in haystack:
                        continue
                    score = 1.0
                matched.append(
                    (
                        SearchItem(
                            namespace=ns_tuple,
                            key=item_key,
                            value=value_dict,
                            created_at=record.created_at,
                            updated_at=record.updated_at,
                            score=score,
                        ),
                        record,
                        ttl_sec,
                    )
                )

            matched.sort(key=lambda pair: (-pair[0].updated_at.timestamp(), pair[0].namespace, pair[0].key))
            return matched[op.offset : op.offset + op.limit]

        if op.refresh_ttl:
            client_id = self._policy.client_id
            with self._store._client_write_tx(client_id) as db:
                effective_now = self._resolve_now(now)
                page = _search_and_slice(effective_now)
                refreshed_items: list[SearchItem] = []
                for item, record, ttl_sec in page:
                    if self._refresh_ttl_in_tx(
                        db,
                        client_id=client_id,
                        record=record,
                        ttl_seconds=ttl_sec,
                        now=now,
                    ):
                        refreshed_items.append(item)
                return refreshed_items

        effective_now = self._resolve_now(now)
        page = _search_and_slice(effective_now)
        return [item for item, _, _ in page]

    def _exec_list_namespaces(self, op: ListNamespacesOp, *, now: datetime | None = None) -> list[tuple[str, ...]]:
        """Выполняет операцию ``ListNamespacesOp`` по доступным неистёкшим пространствам имён."""
        if op.limit < 0 or op.offset < 0:
            raise MemoryValidationError("Параметры limit и offset в ListNamespacesOp должны быть >= 0.")
        if op.max_depth is not None and op.max_depth < 1:
            raise MemoryValidationError("Параметр max_depth в ListNamespacesOp должен быть >= 1.")

        effective_now = self._resolve_now(now)
        entries = self._collect_accessible_lg_entries(namespace_prefix=(), now=effective_now)
        namespaces: set[tuple[str, ...]] = set()
        conditions = op.match_conditions or ()

        for _, ns_tuple, _, _ in entries:
            if conditions and not all(_matches_namespace_condition(ns_tuple, cond) for cond in conditions):
                continue
            truncated_ns = ns_tuple[: op.max_depth] if op.max_depth is not None else ns_tuple
            namespaces.add(truncated_ns)

        ordered = sorted(namespaces)
        return ordered[op.offset : op.offset + op.limit]

    def batch(self, ops: Iterable[Op]) -> list[Result]:
        """Синхронно выполняет пакет операций ``GetOp``, ``PutOp``, ``SearchOp`` и ``ListNamespacesOp``.

        Аргументы:
            ops: Последовательность операций интерфейса ``BaseStore``.

        Возвращает:
            Список результатов в порядке входных операций.

        Вызывает:
            MemoryAccessError: Попытка обращения к запрещённой области или чужому потоку.
            MemoryValidationError: Неподдерживаемая операция или некорректные параметры.
        """
        results: list[Result] = []
        for op in ops:
            if isinstance(op, GetOp):
                results.append(self._exec_get(op))
            elif isinstance(op, PutOp):
                results.append(self._exec_put(op))
            elif isinstance(op, SearchOp):
                results.append(self._exec_search(op))
            elif isinstance(op, ListNamespacesOp):
                results.append(self._exec_list_namespaces(op))
            else:
                raise MemoryValidationError(f"Неподдерживаемая операция BaseStore: {type(op).__name__}.")
        return results

    async def abatch(self, ops: Iterable[Op]) -> list[Result]:
        """Асинхронно выполняет пакет операций ``BaseStore`` в рабочем потоке."""
        op_list = list(ops)
        return await asyncio.to_thread(self.batch, op_list)


__all__ = [
    "ActionMemoryPayload",
    "DecisionMemoryPayload",
    "EpisodeMemoryPayload",
    "GeneralMemoryPayload",
    "LangGraphMemoryStore",
    "MemoryAccessError",
    "MemoryAccessPolicy",
    "MemoryFreshness",
    "MemoryKind",
    "MemoryNotFoundError",
    "MemoryPayload",
    "MemoryProvenance",
    "MemoryRecord",
    "MemoryScope",
    "MemoryStorageError",
    "MemorySummary",
    "MemorySummaryItem",
    "MemoryValidationError",
    "OutcomeMemoryPayload",
    "PendingTaskMemoryPayload",
    "PostgresMemoryStore",
    "PreferenceMemoryPayload",
]
