"""Хранит иерархию финансовых целей и версионированную историю планов в PostgreSQL (схема v3)."""

from __future__ import annotations

from collections import deque
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, date, datetime
from decimal import Decimal
from enum import Enum
import hashlib
import json
from pathlib import Path
import threading
from types import TracebackType
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from ..privacy.errors import PrivacyStorageError
from ..privacy.store import StateCipher
from . import postgres

_TABLE_GOALS_PAYLOAD = "conversations.goals.payload"
_TABLE_PLAN_VERSIONS_PAYLOAD = "conversations.plan_versions.payload"
_ENVELOPE_VERSION = 1
_MAX_GOAL_DEPTH = 64
_UNSET: Any = object()


class GoalStorageError(RuntimeError):
    """Описывает общую ошибку хранилища целей и версионированных планов."""


class GoalValidationError(ValueError):
    """Сигнализирует о некорректных идентификаторах, полях или параметрах запроса целей и планов."""


class GoalNotFoundError(KeyError):
    """Сигнализирует об отсутствии цели у указанного клиента."""


class GoalCycleError(GoalStorageError):
    """Сигнализирует о попытке создать цикл или превысить максимальную глубину иерархии целей."""


class GoalConflictError(GoalStorageError):
    """Сигнализирует о конфликте состояния цели (дубликат либо наличие дочерних целей/планов при удалении)."""


class PlanVersionConflictError(GoalStorageError):
    """Сигнализирует о конфликте оптимистичной версии при создании новой версии плана."""


class PlanHistoryIntegrityError(GoalStorageError):
    """Сигнализирует о пропуске версий или повреждении шифротекста при воспроизведении истории плана."""


class GoalStatus(str, Enum):
    """Определяет допустимые статусы жизненного цикла цели."""

    DRAFT = "draft"
    PROPOSED = "proposed"
    ACTIVE = "active"
    PAUSED = "paused"
    COMPLETED = "completed"
    CANCELLED = "cancelled"


def _utc_now() -> datetime:
    """Возвращает текущее время в часовом поясе UTC."""
    return datetime.now(UTC)


def _normalize_utc(value: datetime | None, *, field_name: str) -> datetime | None:
    """Проверяет и нормализует временную метку в часовой пояс UTC."""
    if value is None:
        return None
    if not isinstance(value, datetime):
        raise GoalValidationError(f"Поле {field_name} должно быть объектом datetime.")
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _require_non_empty_id(value: str, field_name: str) -> str:
    """Проверяет, что строковый идентификатор не пуст и не состоит из одних пробелов."""
    if not isinstance(value, str) or not value.strip():
        raise GoalValidationError(f"Идентификатор {field_name} должен быть непустой строкой.")
    return value


def _validate_finite_decimal(value: Decimal | None, *, field_name: str) -> Decimal | None:
    """Проверяет, что ``Decimal`` представляет конечное число."""
    if value is None:
        return None
    if not value.is_finite():
        raise ValueError(f"Поле {field_name} должно быть конечным числом Decimal.")
    return value


def _aad_row_key(*components: Any) -> str:
    """Формирует однозначный SHA-256 ``row_key`` для AAD из канонического JSON-массива компонентов."""
    canonical = json.dumps(list(components), ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _plan_lock_key(client_id: str, plan_id: str) -> str:
    """Формирует однозначный ключ advisory-блокировки пары ``(client_id, plan_id)``."""
    return _aad_row_key(client_id, plan_id)


class _BaseGoalModel(BaseModel):
    """Задаёт строгую валидацию и неизменяемость доменных моделей целей и планов."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class GoalHorizon(_BaseGoalModel):
    """Описывает временной горизонт и контрольные даты достижения цели."""

    horizon_type: Literal["short", "medium", "long", "custom"]
    start_date: date | None = None
    target_date: date | None = None
    deadline: datetime | None = None
    timezone: str = "UTC"

    @field_validator("deadline")
    @classmethod
    def _validate_deadline(cls, value: datetime | None) -> datetime | None:
        """Нормализует дедлайн горизонта к UTC."""
        return _normalize_utc(value, field_name="horizon.deadline")

    @field_validator("timezone")
    @classmethod
    def _validate_timezone(cls, value: str) -> str:
        """Проверяет непустое имя часового пояса."""
        return _require_non_empty_id(value, "horizon.timezone")


class GoalPriority(_BaseGoalModel):
    """Описывает числовой и категориальный приоритет цели."""

    rank: int = Field(ge=0, le=100)
    label: Literal["critical", "high", "medium", "low"]
    rationale: str | None = None


class GoalRiskConstraints(_BaseGoalModel):
    """Описывает допустимый риск и числовые ограничения цели с точной арифметикой ``Decimal``."""

    risk_tolerance: Literal["conservative", "moderate", "aggressive", "custom"]
    max_drawdown_pct: Decimal | None = Field(default=None, ge=Decimal("0"), le=Decimal("100"))
    liquidity_floor: Decimal | None = Field(default=None, ge=Decimal("0"))
    currency: str | None = None
    constraints: tuple[str, ...] = ()

    @field_validator("max_drawdown_pct")
    @classmethod
    def _validate_drawdown(cls, value: Decimal | None) -> Decimal | None:
        """Проверяет конечность допустимой просадки."""
        return _validate_finite_decimal(value, field_name="risk_constraints.max_drawdown_pct")

    @field_validator("liquidity_floor")
    @classmethod
    def _validate_liquidity(cls, value: Decimal | None) -> Decimal | None:
        """Проверяет конечность порога ликвидности."""
        return _validate_finite_decimal(value, field_name="risk_constraints.liquidity_floor")


class GoalProgress(_BaseGoalModel):
    """Описывает текущий статус и количественный прогресс достижения цели."""

    status: GoalStatus = GoalStatus.DRAFT
    completion_pct: Decimal = Field(default=Decimal("0"), ge=Decimal("0"), le=Decimal("100"))
    current_amount: Decimal | None = None
    target_amount: Decimal | None = None
    currency: str | None = None
    notes: str | None = None
    updated_at: datetime = Field(default_factory=_utc_now)

    @field_validator("completion_pct")
    @classmethod
    def _validate_completion_pct(cls, value: Decimal) -> Decimal:
        """Проверяет конечность процента выполнения."""
        checked = _validate_finite_decimal(value, field_name="progress.completion_pct")
        assert checked is not None
        return checked

    @field_validator("current_amount")
    @classmethod
    def _validate_current_amount(cls, value: Decimal | None) -> Decimal | None:
        """Проверяет конечность текущей суммы."""
        return _validate_finite_decimal(value, field_name="progress.current_amount")

    @field_validator("target_amount")
    @classmethod
    def _validate_target_amount(cls, value: Decimal | None) -> Decimal | None:
        """Проверяет конечность целевой суммы."""
        return _validate_finite_decimal(value, field_name="progress.target_amount")

    @field_validator("updated_at")
    @classmethod
    def _validate_updated_at(cls, value: datetime) -> datetime:
        """Нормализует время обновления прогресса к UTC."""
        normalized = _normalize_utc(value, field_name="progress.updated_at")
        assert normalized is not None
        return normalized


class GoalFeasibility(_BaseGoalModel):
    """Описывает оценку достижимости цели и принятые допущения."""

    status: Literal["feasible", "at_risk", "infeasible", "unknown"] = "unknown"
    score: Decimal | None = Field(default=None, ge=Decimal("0"), le=Decimal("1"))
    summary: str | None = None
    assumptions: tuple[str, ...] = ()
    evaluated_at: datetime | None = None

    @field_validator("score")
    @classmethod
    def _validate_score(cls, value: Decimal | None) -> Decimal | None:
        """Проверяет конечность оценки достижимости."""
        return _validate_finite_decimal(value, field_name="feasibility.score")

    @field_validator("evaluated_at")
    @classmethod
    def _validate_evaluated_at(cls, value: datetime | None) -> datetime | None:
        """Нормализует время оценки к UTC."""
        return _normalize_utc(value, field_name="feasibility.evaluated_at")


class GoalConflict(_BaseGoalModel):
    """Описывает выявленный конфликт между целями клиента."""

    conflict_id: str
    conflicting_goal_id: str
    kind: Literal["budget", "deadline", "risk", "resource", "dependency", "other"]
    severity: Literal["low", "medium", "high", "blocking"]
    description: str
    resolved: bool = False

    @field_validator("conflict_id", "conflicting_goal_id", "description")
    @classmethod
    def _validate_non_empty(cls, value: str) -> str:
        """Проверяет непустые строковые поля описания конфликта."""
        return _require_non_empty_id(value, "conflict_field")


class GoalDeadline(_BaseGoalModel):
    """Описывает контрольный срок (веху) внутри цели."""

    deadline_id: str
    label: str
    due_at: datetime
    timezone: str = "UTC"
    hard: bool = True
    status: str = "pending"

    @field_validator("deadline_id", "label", "timezone", "status")
    @classmethod
    def _validate_non_empty(cls, value: str) -> str:
        """Проверяет непустые строковые поля дедлайна."""
        return _require_non_empty_id(value, "deadline_field")

    @field_validator("due_at")
    @classmethod
    def _validate_due_at(cls, value: datetime) -> datetime:
        """Нормализует срок дедлайна к UTC."""
        normalized = _normalize_utc(value, field_name="deadline.due_at")
        assert normalized is not None
        return normalized


class ProposedSubgoal(_BaseGoalModel):
    """Описывает предложенную подцель, ожидающую принятия или отклонения."""

    proposal_id: str
    title: str
    description: str | None = None
    proposed_deadline: datetime | None = None
    priority: int | None = Field(default=None, ge=0, le=100)
    status: Literal["proposed", "accepted", "rejected"] = "proposed"

    @field_validator("proposal_id", "title")
    @classmethod
    def _validate_non_empty(cls, value: str) -> str:
        """Проверяет непустые идентификатор и заголовок предложенной подцели."""
        return _require_non_empty_id(value, "proposed_subgoal_field")

    @field_validator("proposed_deadline")
    @classmethod
    def _validate_proposed_deadline(cls, value: datetime | None) -> datetime | None:
        """Нормализует предполагаемый срок подцели к UTC."""
        return _normalize_utc(value, field_name="proposed_subgoal.proposed_deadline")


class GoalPayload(_BaseGoalModel):
    """Содержит полное зашифровываемое описание цели, её прогресс, риски, конфликты и подцели."""

    title: str
    description: str | None = None
    horizon: GoalHorizon | None = None
    priority: GoalPriority | None = None
    risk_constraints: GoalRiskConstraints | None = None
    progress: GoalProgress = Field(default_factory=GoalProgress)
    feasibility: GoalFeasibility | None = None
    conflicts: tuple[GoalConflict, ...] = ()
    deadlines: tuple[GoalDeadline, ...] = ()
    proposed_subgoals: tuple[ProposedSubgoal, ...] = ()
    metadata: dict[str, Any] = Field(default_factory=dict)
    updated_at: datetime = Field(default_factory=_utc_now)

    @field_validator("title")
    @classmethod
    def _validate_title(cls, value: str) -> str:
        """Проверяет непустой заголовок цели."""
        return _require_non_empty_id(value, "goal.title")

    @field_validator("updated_at")
    @classmethod
    def _validate_updated_at(cls, value: datetime) -> datetime:
        """Нормализует время обновления цели к UTC."""
        normalized = _normalize_utc(value, field_name="goal.updated_at")
        assert normalized is not None
        return normalized


class GoalRecord(_BaseGoalModel):
    """Представляет сохранённую цель клиента с привязкой к родительской цели."""

    client_id: str
    goal_id: str
    parent_id: str | None = None
    payload: GoalPayload
    created_at: datetime


class PlanVersionPayload(_BaseGoalModel):
    """Содержит неизменяемую полезную нагрузку одной версии плана достижения цели."""

    summary: str
    steps: tuple[dict[str, Any] | str, ...] = ()
    assumptions: tuple[str, ...] = ()
    constraints: tuple[str, ...] = ()
    change_reason: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_by: str | None = None

    @field_validator("summary")
    @classmethod
    def _validate_summary(cls, value: str) -> str:
        """Проверяет непустое резюме версии плана."""
        return _require_non_empty_id(value, "plan_version.summary")


class PlanVersionRecord(_BaseGoalModel):
    """Представляет одну неизменяемую версию плана в ``conversations.plan_versions``."""

    client_id: str
    plan_id: str
    version: int = Field(ge=1)
    goal_id: str
    payload: PlanVersionPayload
    created_at: datetime


def _coerce_goal_payload(payload: GoalPayload | Mapping[str, Any]) -> GoalPayload:
    """Валидирует и преобразует входные данные в ``GoalPayload``."""
    if isinstance(payload, GoalPayload):
        return payload
    if isinstance(payload, Mapping):
        try:
            return GoalPayload.model_validate(dict(payload))
        except ValidationError as exc:
            raise GoalValidationError(f"Некорректная полезная нагрузка цели: {exc}") from exc
    raise GoalValidationError(f"Неподдерживаемый тип payload цели: {type(payload).__name__}.")


def _coerce_plan_payload(payload: PlanVersionPayload | Mapping[str, Any]) -> PlanVersionPayload:
    """Валидирует и преобразует входные данные в ``PlanVersionPayload``."""
    if isinstance(payload, PlanVersionPayload):
        return payload
    if isinstance(payload, Mapping):
        try:
            return PlanVersionPayload.model_validate(dict(payload))
        except ValidationError as exc:
            raise GoalValidationError(f"Некорректная полезная нагрузка версии плана: {exc}") from exc
    raise GoalValidationError(f"Неподдерживаемый тип payload версии плана: {type(payload).__name__}.")


class PostgresGoalStore:
    """Управляет иерархией целей и append-only историей планов в PostgreSQL (схема v3)."""

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        state_cipher: StateCipher | None = None,
        conn: postgres.Connection | None = None,
    ) -> None:
        """Инициализирует хранилище целей и планов на схеме PostgreSQL версии 3 в режиме fail-closed.

        Аргументы:
            path: Необязательный базовый путь к файлу ключа шифрования.
            state_cipher: Необязательный шифратор ``StateCipher``; при ``None`` вычисляется по ``path``.
            conn: Необязательное существующее соединение ``postgres.Connection`` с ``core_available == True``.

        Вызывает:
            postgres.OperationalError: Схема PostgreSQL версии 3 недоступна.
        """
        self._lock = threading.RLock()
        self._db_path = Path(path or postgres.state_locator())
        self._owns_conn = conn is None
        self._closed = False
        if conn is not None:
            if not conn.core_available:
                raise postgres.OperationalError("Для хранилища целей и планов требуется версия схемы PostgreSQL 3.")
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

    def __enter__(self) -> PostgresGoalStore:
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
        """Проверяет, что экземпляр хранилища не закрыт."""
        if self._closed:
            raise GoalStorageError("Хранилище целей уже закрыто.")

    @contextmanager
    def _goal_write_tx(self, client_id: str) -> Iterator[postgres.Connection]:
        """Открывает транзакцию с клиентской advisory-блокировкой для мутаций иерархии целей."""
        with self._lock:
            self._ensure_open()
            self._conn.execute("BEGIN")
            try:
                self._conn.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended(current_schema() || ':goals:' || %s, 0))",
                    (client_id,),
                )
                yield self._conn
                self._conn.commit()
            except BaseException:
                postgres._rollback_if_active(self._conn)
                raise

    @contextmanager
    def _plan_write_tx(self, client_id: str, plan_id: str) -> Iterator[postgres.Connection]:
        """Открывает транзакцию с advisory-блокировкой пары ``(client_id, plan_id)`` для версий плана."""
        with self._lock:
            self._ensure_open()
            self._conn.execute("BEGIN")
            try:
                self._conn.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended(current_schema() || ':plan_versions:' || %s, 0))",
                    (_plan_lock_key(client_id, plan_id),),
                )
                yield self._conn
                self._conn.commit()
            except BaseException:
                postgres._rollback_if_active(self._conn)
                raise

    def _encrypt_goal_payload(self, client_id: str, goal_id: str, payload: GoalPayload) -> bytes:
        """Шифрует ``GoalPayload`` с таблицей ``conversations.goals.payload`` и хэш-ключом ``[goal_id]``."""
        envelope = {"v": _ENVELOPE_VERSION, "payload": payload.model_dump(mode="json")}
        raw = json.dumps(envelope, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return self._state_cipher.encrypt_bytes(
            raw,
            table=_TABLE_GOALS_PAYLOAD,
            row_key=_aad_row_key(goal_id),
            client_id=client_id,
        )

    def _decrypt_goal_row(self, row: Any) -> GoalRecord:
        """Расшифровывает строку таблицы ``goals`` с проверкой AAD и собирает ``GoalRecord``."""
        client_id = str(row["client_id"])
        goal_id = str(row["goal_id"])
        parent_id = str(row["parent_id"]) if row["parent_id"] is not None else None
        raw = self._state_cipher.decrypt_bytes(
            row["payload"],
            table=_TABLE_GOALS_PAYLOAD,
            row_key=_aad_row_key(goal_id),
            client_id=client_id,
        )
        try:
            envelope = json.loads(raw.decode("utf-8"))
            if not isinstance(envelope, dict) or "payload" not in envelope:
                raise PrivacyStorageError("Некорректная структура конверта цели.")
            payload = GoalPayload.model_validate(envelope["payload"])
            created_at = _normalize_utc(row["created_at"], field_name="created_at")
            assert created_at is not None
        except (UnicodeDecodeError, json.JSONDecodeError, ValidationError, GoalValidationError) as exc:
            raise PrivacyStorageError("Повреждённое содержимое зашифрованной цели.") from exc

        return GoalRecord(
            client_id=client_id,
            goal_id=goal_id,
            parent_id=parent_id,
            payload=payload,
            created_at=created_at,
        )

    def _encrypt_plan_payload(
        self,
        client_id: str,
        plan_id: str,
        version: int,
        goal_id: str,
        payload: PlanVersionPayload,
    ) -> bytes:
        """Шифрует ``PlanVersionPayload`` с таблицей ``conversations.plan_versions.payload``."""
        envelope = {"v": _ENVELOPE_VERSION, "payload": payload.model_dump(mode="json")}
        raw = json.dumps(envelope, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return self._state_cipher.encrypt_bytes(
            raw,
            table=_TABLE_PLAN_VERSIONS_PAYLOAD,
            row_key=_aad_row_key(plan_id, version, goal_id),
            client_id=client_id,
        )

    def _decrypt_plan_row(self, row: Any) -> PlanVersionRecord:
        """Расшифровывает строку таблицы ``plan_versions`` с проверкой AAD и собирает ``PlanVersionRecord``."""
        client_id = str(row["client_id"])
        plan_id = str(row["plan_id"])
        version = int(row["version"])
        goal_id = str(row["goal_id"])
        raw = self._state_cipher.decrypt_bytes(
            row["payload"],
            table=_TABLE_PLAN_VERSIONS_PAYLOAD,
            row_key=_aad_row_key(plan_id, version, goal_id),
            client_id=client_id,
        )
        try:
            envelope = json.loads(raw.decode("utf-8"))
            if not isinstance(envelope, dict) or "payload" not in envelope:
                raise PrivacyStorageError("Некорректная структура конверта версии плана.")
            payload = PlanVersionPayload.model_validate(envelope["payload"])
            created_at = _normalize_utc(row["created_at"], field_name="created_at")
            assert created_at is not None
        except (UnicodeDecodeError, json.JSONDecodeError, ValidationError, GoalValidationError) as exc:
            raise PrivacyStorageError("Повреждённое содержимое зашифрованной версии плана.") from exc

        return PlanVersionRecord(
            client_id=client_id,
            plan_id=plan_id,
            version=version,
            goal_id=goal_id,
            payload=payload,
            created_at=created_at,
        )

    def _validate_parent_locked(
        self,
        db: postgres.Connection,
        client_id: str,
        goal_id: str,
        parent_id: str | None,
    ) -> None:
        """Проверяет существование родителя и отсутствие циклов/превышения глубины под клиентской блокировкой.

        Вызывает:
            GoalCycleError: Обнаружена самоссылка, цикл в цепочке предков или превышена глубина 64.
            GoalNotFoundError: Указанный ``parent_id`` не найден у клиента ``client_id``.
        """
        if parent_id is None:
            return
        if parent_id == goal_id:
            raise GoalCycleError("Цель не может ссылаться сама на себя в качестве родителя.")

        current: str | None = parent_id
        visited: set[str] = {goal_id}
        depth = 0

        while current is not None:
            row = db.execute(
                "SELECT parent_id FROM goals WHERE client_id = %s AND goal_id = %s",
                (client_id, current),
            ).fetchone()
            if row is None:
                if depth == 0:
                    raise GoalNotFoundError(f"Родительская цель {parent_id!r} не найдена.")
                break
            if current in visited:
                raise GoalCycleError("Обнаружен цикл в иерархии целей.")
            visited.add(current)
            depth += 1
            if depth >= _MAX_GOAL_DEPTH:
                raise GoalCycleError(f"Превышена максимальная глубина иерархии целей ({_MAX_GOAL_DEPTH}).")
            next_parent = row["parent_id"]
            if next_parent == goal_id:
                raise GoalCycleError("Изменение родителя создаёт цикл в иерархии целей.")
            current = str(next_parent) if next_parent is not None else None

    def create_goal(
        self,
        client_id: str,
        goal_id: str,
        payload: GoalPayload | Mapping[str, Any],
        *,
        parent_id: str | None = None,
    ) -> GoalRecord:
        """Создаёт новую зашифрованную цель клиента с проверкой родителя и отсутствия циклов.

        Аргументы:
            client_id: Обязательный непустой идентификатор клиента-владельца.
            goal_id: Непрозрачный идентификатор цели.
            payload: Модель ``GoalPayload`` или валидный словарь.
            parent_id: Необязательный идентификатор родительской цели того же клиента.

        Возвращает:
            Созданную запись ``GoalRecord``.

        Вызывает:
            GoalValidationError: Некорректные идентификаторы или структура ``payload``.
            GoalConflictError: Цель с таким ``goal_id`` уже существует у клиента.
            GoalNotFoundError: Родительская цель ``parent_id`` не найдена.
            GoalCycleError: Обнаружена самоссылка, цикл или превышение глубины.
        """
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        validated_goal_id = _require_non_empty_id(goal_id, "goal_id")
        validated_parent_id = (
            _require_non_empty_id(parent_id, "parent_id") if parent_id is not None else None
        )
        resolved_payload = _coerce_goal_payload(payload)
        created_at = _utc_now()

        with self._goal_write_tx(validated_client_id) as db:
            exists = db.execute(
                "SELECT 1 FROM goals WHERE client_id = %s AND goal_id = %s",
                (validated_client_id, validated_goal_id),
            ).fetchone()
            if exists is not None:
                raise GoalConflictError(f"Цель {validated_goal_id!r} уже существует.")

            self._validate_parent_locked(db, validated_client_id, validated_goal_id, validated_parent_id)
            encrypted = self._encrypt_goal_payload(validated_client_id, validated_goal_id, resolved_payload)
            try:
                db.execute(
                    """
                    INSERT INTO goals (client_id, goal_id, parent_id, payload, created_at)
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (validated_client_id, validated_goal_id, validated_parent_id, encrypted, created_at),
                )
            except postgres.IntegrityError as exc:
                raise GoalConflictError("Не удалось создать цель из-за нарушения ограничений целостности.") from exc

        return GoalRecord(
            client_id=validated_client_id,
            goal_id=validated_goal_id,
            parent_id=validated_parent_id,
            payload=resolved_payload,
            created_at=created_at,
        )

    def get_goal(self, client_id: str, goal_id: str) -> GoalRecord | None:
        """Возвращает расшифрованную цель клиента или ``None``, если она не найдена."""
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        validated_goal_id = _require_non_empty_id(goal_id, "goal_id")
        with self._lock:
            self._ensure_open()
            row = self._conn.execute(
                """
                SELECT client_id, goal_id, parent_id, payload, created_at
                FROM goals
                WHERE client_id = %s AND goal_id = %s
                """,
                (validated_client_id, validated_goal_id),
            ).fetchone()
            if row is None:
                return None
            return self._decrypt_goal_row(row)

    def update_goal(
        self,
        client_id: str,
        goal_id: str,
        payload: GoalPayload | Mapping[str, Any],
        *,
        parent_id: str | None = _UNSET,
    ) -> GoalRecord:
        """Обновляет содержимое существующей цели и при необходимости меняет её родителя.

        Аргументы:
            client_id: Идентификатор клиента-владельца.
            goal_id: Идентификатор обновляемой цели.
            payload: Новая полезная нагрузка ``GoalPayload`` или словарь.
            parent_id: Новый ``parent_id`` (или ``None`` для переноса в корень); если не задан, не меняется.

        Возвращает:
            Обновлённую запись ``GoalRecord``.

        Вызывает:
            GoalNotFoundError: Цель или новый родитель не найдены.
            GoalCycleError: Новый родитель создаёт цикл или превышает глубину.
        """
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        validated_goal_id = _require_non_empty_id(goal_id, "goal_id")
        resolved_payload = _coerce_goal_payload(payload)
        change_parent = parent_id is not _UNSET
        validated_parent_id: str | None = None
        if change_parent and parent_id is not None:
            validated_parent_id = _require_non_empty_id(parent_id, "parent_id")

        with self._goal_write_tx(validated_client_id) as db:
            existing = db.execute(
                "SELECT parent_id, created_at FROM goals WHERE client_id = %s AND goal_id = %s",
                (validated_client_id, validated_goal_id),
            ).fetchone()
            if existing is None:
                raise GoalNotFoundError(f"Цель {validated_goal_id!r} не найдена.")

            target_parent = (
                validated_parent_id
                if change_parent
                else (str(existing["parent_id"]) if existing["parent_id"] is not None else None)
            )
            if change_parent:
                self._validate_parent_locked(db, validated_client_id, validated_goal_id, target_parent)

            encrypted = self._encrypt_goal_payload(validated_client_id, validated_goal_id, resolved_payload)
            db.execute(
                """
                UPDATE goals
                SET parent_id = %s, payload = %s
                WHERE client_id = %s AND goal_id = %s
                """,
                (target_parent, encrypted, validated_client_id, validated_goal_id),
            )
            created_at = _normalize_utc(existing["created_at"], field_name="created_at")
            assert created_at is not None

        return GoalRecord(
            client_id=validated_client_id,
            goal_id=validated_goal_id,
            parent_id=target_parent,
            payload=resolved_payload,
            created_at=created_at,
        )

    def reparent_goal(self, client_id: str, goal_id: str, new_parent_id: str | None) -> GoalRecord:
        """Переносит цель к новому родителю (или в корень) под клиентской блокировкой с защитой от циклов.

        Аргументы:
            client_id: Идентификатор клиента-владельца.
            goal_id: Идентификатор переносимой цели.
            new_parent_id: Идентификатор нового родителя либо ``None`` для корня.

        Возвращает:
            Обновлённую запись ``GoalRecord``.

        Вызывает:
            GoalNotFoundError: Переносимая цель или новый родитель не найдены.
            GoalCycleError: Перенос создаёт цикл или превышает глубину 64.
        """
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        validated_goal_id = _require_non_empty_id(goal_id, "goal_id")
        validated_parent_id = (
            _require_non_empty_id(new_parent_id, "new_parent_id") if new_parent_id is not None else None
        )

        with self._goal_write_tx(validated_client_id) as db:
            existing = db.execute(
                """
                SELECT client_id, goal_id, parent_id, payload, created_at
                FROM goals
                WHERE client_id = %s AND goal_id = %s
                """,
                (validated_client_id, validated_goal_id),
            ).fetchone()
            if existing is None:
                raise GoalNotFoundError(f"Цель {validated_goal_id!r} не найдена.")

            self._validate_parent_locked(db, validated_client_id, validated_goal_id, validated_parent_id)
            db.execute(
                "UPDATE goals SET parent_id = %s WHERE client_id = %s AND goal_id = %s",
                (validated_parent_id, validated_client_id, validated_goal_id),
            )
            record = self._decrypt_goal_row(existing)

        return GoalRecord(
            client_id=record.client_id,
            goal_id=record.goal_id,
            parent_id=validated_parent_id,
            payload=record.payload,
            created_at=record.created_at,
        )

    def delete_goal(self, client_id: str, goal_id: str) -> bool:
        """Удаляет цель клиента, если на неё не ссылаются дочерние цели или версии планов.

        Аргументы:
            client_id: Идентификатор клиента-владельца.
            goal_id: Идентификатор удаляемой цели.

        Возвращает:
            ``True``, если цель удалена, иначе ``False``.

        Вызывает:
            GoalConflictError: У цели есть дочерние цели либо связанные версии планов.
        """
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        validated_goal_id = _require_non_empty_id(goal_id, "goal_id")

        with self._goal_write_tx(validated_client_id) as db:
            exists = db.execute(
                "SELECT 1 FROM goals WHERE client_id = %s AND goal_id = %s",
                (validated_client_id, validated_goal_id),
            ).fetchone()
            if exists is None:
                return False

            has_children = db.execute(
                "SELECT 1 FROM goals WHERE client_id = %s AND parent_id = %s LIMIT 1",
                (validated_client_id, validated_goal_id),
            ).fetchone()
            if has_children is not None:
                raise GoalConflictError("Нельзя удалить цель, пока у неё существуют дочерние цели.")

            has_plans = db.execute(
                "SELECT 1 FROM plan_versions WHERE client_id = %s AND goal_id = %s LIMIT 1",
                (validated_client_id, validated_goal_id),
            ).fetchone()
            if has_plans is not None:
                raise GoalConflictError("Нельзя удалить цель, пока на неё ссылаются версии планов.")

            try:
                cursor = db.execute(
                    "DELETE FROM goals WHERE client_id = %s AND goal_id = %s",
                    (validated_client_id, validated_goal_id),
                )
            except postgres.IntegrityError as exc:
                raise GoalConflictError("Нельзя удалить цель, пока на неё существуют ссылки.") from exc
            return cursor.rowcount > 0

    def list_goals(
        self,
        client_id: str,
        *,
        parent_id: str | None = _UNSET,
        status: GoalStatus | str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[GoalRecord]:
        """Перечисляет цели клиента с необязательной фильтрацией по родителю и статусу."""
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
            raise GoalValidationError("Параметр limit должен быть целым числом >= 0.")
        if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
            raise GoalValidationError("Параметр offset должен быть целым числом >= 0.")

        resolved_status: GoalStatus | None = None
        if status is not None:
            try:
                resolved_status = status if isinstance(status, GoalStatus) else GoalStatus(status)
            except ValueError as exc:
                raise GoalValidationError(f"Недопустимый статус цели: {status!r}.") from exc

        clauses = ["client_id = %s"]
        params: list[Any] = [validated_client_id]
        if parent_id is not _UNSET:
            if parent_id is None:
                clauses.append("parent_id IS NULL")
            else:
                clauses.append("parent_id = %s")
                params.append(_require_non_empty_id(parent_id, "parent_id"))

        with self._lock:
            self._ensure_open()
            rows = self._conn.execute(
                f"""
                SELECT client_id, goal_id, parent_id, payload, created_at
                FROM goals
                WHERE {' AND '.join(clauses)}
                ORDER BY created_at ASC, goal_id ASC
                """,
                params,
            ).fetchall()
            records = [self._decrypt_goal_row(row) for row in rows]

        if resolved_status is not None:
            records = [item for item in records if item.payload.progress.status is resolved_status]
        return records[offset : offset + limit]

    def get_children(self, client_id: str, goal_id: str) -> list[GoalRecord]:
        """Возвращает прямых потомков указанной цели клиента."""
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        validated_goal_id = _require_non_empty_id(goal_id, "goal_id")
        return self.list_goals(validated_client_id, parent_id=validated_goal_id, limit=10000, offset=0)

    def get_ancestors(self, client_id: str, goal_id: str) -> list[GoalRecord]:
        """Возвращает цепочку предков цели от ближайшего родителя к корню.

        Вызывает:
            GoalNotFoundError: Исходная цель ``goal_id`` не найдена.
            GoalCycleError: В сохранённой иерархии обнаружен цикл или превышена глубина 64.
        """
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        validated_goal_id = _require_non_empty_id(goal_id, "goal_id")

        with self._lock:
            self._ensure_open()
            start_row = self._conn.execute(
                "SELECT parent_id FROM goals WHERE client_id = %s AND goal_id = %s",
                (validated_client_id, validated_goal_id),
            ).fetchone()
            if start_row is None:
                raise GoalNotFoundError(f"Цель {validated_goal_id!r} не найдена.")

            ancestors: list[GoalRecord] = []
            visited: set[str] = {validated_goal_id}
            current: str | None = str(start_row["parent_id"]) if start_row["parent_id"] is not None else None

            while current is not None:
                if current in visited:
                    raise GoalCycleError("В иерархии целей обнаружен цикл.")
                if len(ancestors) >= _MAX_GOAL_DEPTH:
                    raise GoalCycleError(f"Превышена максимальная глубина иерархии целей ({_MAX_GOAL_DEPTH}).")
                row = self._conn.execute(
                    """
                    SELECT client_id, goal_id, parent_id, payload, created_at
                    FROM goals
                    WHERE client_id = %s AND goal_id = %s
                    """,
                    (validated_client_id, current),
                ).fetchone()
                if row is None:
                    break
                visited.add(current)
                record = self._decrypt_goal_row(row)
                ancestors.append(record)
                current = record.parent_id
            return ancestors

    def get_subtree(self, client_id: str, goal_id: str) -> list[GoalRecord]:
        """Возвращает поддерево целей, начиная с ``goal_id``, в детерминированном обходе в ширину.

        Вызывает:
            GoalNotFoundError: Корневая цель поддерева ``goal_id`` не найдена.
        """
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        validated_goal_id = _require_non_empty_id(goal_id, "goal_id")

        with self._lock:
            self._ensure_open()
            root_row = self._conn.execute(
                """
                SELECT client_id, goal_id, parent_id, payload, created_at
                FROM goals
                WHERE client_id = %s AND goal_id = %s
                """,
                (validated_client_id, validated_goal_id),
            ).fetchone()
            if root_row is None:
                raise GoalNotFoundError(f"Цель {validated_goal_id!r} не найдена.")

            root = self._decrypt_goal_row(root_row)
            result: list[GoalRecord] = [root]
            visited: set[str] = {root.goal_id}
            queue: deque[str] = deque([root.goal_id])

            while queue:
                parent = queue.popleft()
                rows = self._conn.execute(
                    """
                    SELECT client_id, goal_id, parent_id, payload, created_at
                    FROM goals
                    WHERE client_id = %s AND parent_id = %s
                    ORDER BY created_at ASC, goal_id ASC
                    """,
                    (validated_client_id, parent),
                ).fetchall()
                for row in rows:
                    child = self._decrypt_goal_row(row)
                    if child.goal_id in visited:
                        raise GoalCycleError("В поддереве целей обнаружен цикл.")
                    visited.add(child.goal_id)
                    result.append(child)
                    queue.append(child.goal_id)
            return result

    def create_plan_version(
        self,
        client_id: str,
        plan_id: str,
        goal_id: str,
        payload: PlanVersionPayload | Mapping[str, Any],
        *,
        expected_version: int | None = None,
    ) -> PlanVersionRecord:
        """Добавляет новую неизменяемую версию плана в ``conversations.plan_versions`` (append-only).

        Аргументы:
            client_id: Идентификатор клиента-владельца.
            plan_id: Непрозрачный идентификатор плана.
            goal_id: Идентификатор существующей цели того же клиента.
            payload: Модель ``PlanVersionPayload`` или валидный словарь.
            expected_version: Необязательная ожидаемая текущая версия (``0`` для первой версии) для
                оптимистичной блокировки.

        Возвращает:
            Созданную запись ``PlanVersionRecord`` с версией ``current_version + 1``.

        Вызывает:
            GoalValidationError: Некорректные идентификаторы, ``expected_version < 0`` или ``payload``.
            GoalNotFoundError: Цель ``goal_id`` не существует у клиента ``client_id``.
            PlanVersionConflictError: Текущая версия не совпала с ``expected_version`` либо произошёл конфликт.
        """
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        validated_plan_id = _require_non_empty_id(plan_id, "plan_id")
        validated_goal_id = _require_non_empty_id(goal_id, "goal_id")
        if expected_version is not None:
            if not isinstance(expected_version, int) or isinstance(expected_version, bool) or expected_version < 0:
                raise GoalValidationError("Параметр expected_version должен быть целым числом >= 0.")
        resolved_payload = _coerce_plan_payload(payload)
        created_at = _utc_now()

        with self._plan_write_tx(validated_client_id, validated_plan_id) as db:
            goal_exists = db.execute(
                "SELECT 1 FROM goals WHERE client_id = %s AND goal_id = %s",
                (validated_client_id, validated_goal_id),
            ).fetchone()
            if goal_exists is None:
                raise GoalNotFoundError(f"Цель {validated_goal_id!r} не найдена.")

            row = db.execute(
                "SELECT COALESCE(MAX(version), 0) AS max_ver FROM plan_versions WHERE client_id = %s AND plan_id = %s",
                (validated_client_id, validated_plan_id),
            ).fetchone()
            current_version = int(row["max_ver"]) if row is not None else 0

            if expected_version is not None and current_version != expected_version:
                raise PlanVersionConflictError(
                    f"Конфликт версии плана {validated_plan_id!r}: ожидалась {expected_version}, "
                    f"фактическая {current_version}."
                )

            next_version = current_version + 1
            encrypted = self._encrypt_plan_payload(
                validated_client_id,
                validated_plan_id,
                next_version,
                validated_goal_id,
                resolved_payload,
            )
            try:
                db.execute(
                    """
                    INSERT INTO plan_versions (client_id, plan_id, version, goal_id, payload, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (
                        validated_client_id,
                        validated_plan_id,
                        next_version,
                        validated_goal_id,
                        encrypted,
                        created_at,
                    ),
                )
            except postgres.IntegrityError as exc:
                if getattr(exc, "pgcode", None) == "23503":
                    raise GoalNotFoundError(f"Цель {validated_goal_id!r} не найдена.") from exc
                raise PlanVersionConflictError(
                    f"Конфликт создания версии {next_version} плана {validated_plan_id!r}."
                ) from exc

        return PlanVersionRecord(
            client_id=validated_client_id,
            plan_id=validated_plan_id,
            version=next_version,
            goal_id=validated_goal_id,
            payload=resolved_payload,
            created_at=created_at,
        )

    def get_plan_version(self, client_id: str, plan_id: str, version: int) -> PlanVersionRecord | None:
        """Возвращает конкретную версию плана клиента или ``None``."""
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        validated_plan_id = _require_non_empty_id(plan_id, "plan_id")
        if not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise GoalValidationError("Номер версии плана должен быть целым числом >= 1.")

        with self._lock:
            self._ensure_open()
            row = self._conn.execute(
                """
                SELECT client_id, plan_id, version, goal_id, payload, created_at
                FROM plan_versions
                WHERE client_id = %s AND plan_id = %s AND version = %s
                """,
                (validated_client_id, validated_plan_id, version),
            ).fetchone()
            if row is None:
                return None
            return self._decrypt_plan_row(row)

    def get_latest_plan_version(self, client_id: str, plan_id: str) -> PlanVersionRecord | None:
        """Возвращает последнюю сохранённую версию плана клиента или ``None``."""
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        validated_plan_id = _require_non_empty_id(plan_id, "plan_id")
        with self._lock:
            self._ensure_open()
            row = self._conn.execute(
                """
                SELECT client_id, plan_id, version, goal_id, payload, created_at
                FROM plan_versions
                WHERE client_id = %s AND plan_id = %s
                ORDER BY version DESC
                LIMIT 1
                """,
                (validated_client_id, validated_plan_id),
            ).fetchone()
            if row is None:
                return None
            return self._decrypt_plan_row(row)

    def list_plan_versions(
        self,
        client_id: str,
        plan_id: str,
        *,
        limit: int = 100,
        offset: int = 0,
        descending: bool = False,
    ) -> list[PlanVersionRecord]:
        """Перечисляет версии плана клиента в возрастающем или убывающем порядке."""
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        validated_plan_id = _require_non_empty_id(plan_id, "plan_id")
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
            raise GoalValidationError("Параметр limit должен быть целым числом >= 0.")
        if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
            raise GoalValidationError("Параметр offset должен быть целым числом >= 0.")

        direction = "DESC" if descending else "ASC"
        with self._lock:
            self._ensure_open()
            rows = self._conn.execute(
                f"""
                SELECT client_id, plan_id, version, goal_id, payload, created_at
                FROM plan_versions
                WHERE client_id = %s AND plan_id = %s
                ORDER BY version {direction}
                LIMIT %s OFFSET %s
                """,
                (validated_client_id, validated_plan_id, limit, offset),
            ).fetchall()
            return [self._decrypt_plan_row(row) for row in rows]

    def list_goal_plans(
        self,
        client_id: str,
        goal_id: str,
        *,
        latest_only: bool = False,
    ) -> list[PlanVersionRecord]:
        """Возвращает версии планов, привязанных к указанной цели клиента."""
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        validated_goal_id = _require_non_empty_id(goal_id, "goal_id")

        with self._lock:
            self._ensure_open()
            if latest_only:
                rows = self._conn.execute(
                    """
                    SELECT DISTINCT ON (plan_id)
                           client_id, plan_id, version, goal_id, payload, created_at
                    FROM plan_versions
                    WHERE client_id = %s AND goal_id = %s
                    ORDER BY plan_id ASC, version DESC
                    """,
                    (validated_client_id, validated_goal_id),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT client_id, plan_id, version, goal_id, payload, created_at
                    FROM plan_versions
                    WHERE client_id = %s AND goal_id = %s
                    ORDER BY plan_id ASC, version ASC
                    """,
                    (validated_client_id, validated_goal_id),
                ).fetchall()
            return [self._decrypt_plan_row(row) for row in rows]

    def replay_plan_history(self, client_id: str, plan_id: str) -> list[PlanVersionRecord]:
        """Воспроизводит полную историю плана ``1..N`` с проверкой непрерывности версий и подлинности AEAD.

        Аргументы:
            client_id: Идентификатор клиента-владельца.
            plan_id: Идентификатор плана.

        Возвращает:
            Список всех версий ``PlanVersionRecord`` в строго возрастающем порядке ``1..N``.

        Вызывает:
            PlanHistoryIntegrityError: Обнаружен пропуск версии либо ошибка расшифровки/целостности AEAD.
        """
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        validated_plan_id = _require_non_empty_id(plan_id, "plan_id")

        with self._lock:
            self._ensure_open()
            rows = self._conn.execute(
                """
                SELECT client_id, plan_id, version, goal_id, payload, created_at
                FROM plan_versions
                WHERE client_id = %s AND plan_id = %s
                ORDER BY version ASC
                """,
                (validated_client_id, validated_plan_id),
            ).fetchall()

            history: list[PlanVersionRecord] = []
            for expected_ver, row in enumerate(rows, start=1):
                actual_ver = int(row["version"])
                if actual_ver != expected_ver:
                    raise PlanHistoryIntegrityError(
                        f"Нарушена непрерывность истории плана {validated_plan_id!r}: "
                        f"ожидалась версия {expected_ver}, найдена {actual_ver}."
                    )
                try:
                    history.append(self._decrypt_plan_row(row))
                except PrivacyStorageError as exc:
                    raise PlanHistoryIntegrityError(
                        f"Нарушена криптографическая целостность версии {actual_ver} плана {validated_plan_id!r}."
                    ) from exc
            return history


__all__ = [
    "GoalConflict",
    "GoalConflictError",
    "GoalCycleError",
    "GoalDeadline",
    "GoalFeasibility",
    "GoalHorizon",
    "GoalNotFoundError",
    "GoalPayload",
    "GoalPriority",
    "GoalProgress",
    "GoalRecord",
    "GoalRiskConstraints",
    "GoalStatus",
    "GoalStorageError",
    "GoalValidationError",
    "PlanHistoryIntegrityError",
    "PlanVersionConflictError",
    "PlanVersionPayload",
    "PlanVersionRecord",
    "PostgresGoalStore",
    "ProposedSubgoal",
]
