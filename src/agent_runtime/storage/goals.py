"""Хранит иерархию финансовых целей и версионированную историю планов в PostgreSQL (схема v3)."""

from __future__ import annotations

from collections import deque
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal, InvalidOperation
from enum import Enum
from fractions import Fraction
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import threading
from types import TracebackType
from typing import Any, Literal, get_args
from uuid import uuid4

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


class GoalRevisionConflictError(GoalConflictError):
    """Сигнализирует о конфликте оптимистичной ревизии при конкурентном обновлении цели."""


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


def _format_revision_token(incarnation_id: str, revision_number: int) -> str:
    """Формирует токен оптимистичной ревизии цели ``<incarnation_id>:<seq>``."""
    return f"{incarnation_id}:{revision_number}"


def _parse_revision_token(token: Any) -> tuple[str, int]:
    """Проверяет и разбирает токен ревизии цели ``<incarnation_id>:<seq>``.

    Вызывает:
        GoalValidationError: Токен не является строкой формата ``<incarnation_id>:<seq>`` с ``seq >= 1``.
    """
    if not isinstance(token, str) or ":" not in token:
        raise GoalValidationError(
            "Параметр expected_revision должен быть токеном ревизии формата '<incarnation_id>:<seq>'."
        )
    parts = token.split(":")
    if len(parts) != 2:
        raise GoalValidationError(
            "Параметр expected_revision должен быть токеном ревизии формата '<incarnation_id>:<seq>'."
        )
    incarnation_id, seq_str = parts
    if not incarnation_id or incarnation_id != incarnation_id.strip() or any(ch.isspace() for ch in incarnation_id):
        raise GoalValidationError("Некорректный идентификатор инкарнации в токене expected_revision.")
    if not seq_str.isascii() or not seq_str.isdigit():
        raise GoalValidationError("Номер ревизии в токене expected_revision должен быть целым числом >= 1.")
    seq = int(seq_str)
    if seq < 1:
        raise GoalValidationError("Номер ревизии в токене expected_revision должен быть целым числом >= 1.")
    return incarnation_id, seq


def _parse_exact_decimal(
    value: Any,
    *,
    field_name: str,
    allow_none: bool = True,
) -> Decimal | None:
    """Строго валидирует денежное или числовое значение до приведения Pydantic, отклоняя ``float`` и ``bool``."""
    if value is None:
        if allow_none:
            return None
        raise ValueError(f"Поле {field_name} обязательно и должно быть точным числом Decimal.")
    if isinstance(value, bool):
        raise ValueError(f"Поле {field_name} не допускает логические значения.")
    if isinstance(value, float):
        raise ValueError(f"Поле {field_name} не допускает значения float; используйте Decimal, int или строку.")
    if isinstance(value, Decimal):
        parsed = value
    elif isinstance(value, int):
        parsed = Decimal(value)
    elif isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            raise ValueError(f"Поле {field_name} должно быть корректной десятичной строкой.")
        parsed_opt: Decimal | None = None
        try:
            parsed_opt = Decimal(stripped)
        except InvalidOperation:
            parsed_opt = None
        if parsed_opt is None:
            raise ValueError(f"Поле {field_name} должно быть корректной десятичной строкой.")
        parsed = parsed_opt
    else:
        raise ValueError(f"Поле {field_name} должно быть Decimal, int или десятичной строкой.")
    if not parsed.is_finite():
        raise ValueError(f"Поле {field_name} должно быть конечным числом Decimal.")
    return parsed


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

    @field_validator("max_drawdown_pct", mode="before")
    @classmethod
    def _validate_drawdown(cls, value: Any) -> Decimal | None:
        """Строго проверяет допустимую просадку без преобразования из ``float`` или ``bool``."""
        return _parse_exact_decimal(value, field_name="risk_constraints.max_drawdown_pct")

    @field_validator("liquidity_floor", mode="before")
    @classmethod
    def _validate_liquidity(cls, value: Any) -> Decimal | None:
        """Строго проверяет порог ликвидности без преобразования из ``float`` или ``bool``."""
        return _parse_exact_decimal(value, field_name="risk_constraints.liquidity_floor")


class GoalProgress(_BaseGoalModel):
    """Описывает текущий статус и количественный прогресс достижения цели."""

    status: GoalStatus = GoalStatus.DRAFT
    completion_pct: Decimal = Field(default=Decimal("0"), ge=Decimal("0"), le=Decimal("100"))
    current_amount: Decimal | None = None
    target_amount: Decimal | None = None
    currency: str | None = None
    notes: str | None = None
    updated_at: datetime = Field(default_factory=_utc_now)

    @field_validator("completion_pct", mode="before")
    @classmethod
    def _validate_completion_pct(cls, value: Any) -> Decimal:
        """Строго проверяет процент выполнения без преобразования из ``float`` или ``bool``."""
        checked = _parse_exact_decimal(value, field_name="progress.completion_pct", allow_none=False)
        assert checked is not None
        return checked

    @field_validator("current_amount", mode="before")
    @classmethod
    def _validate_current_amount(cls, value: Any) -> Decimal | None:
        """Строго проверяет текущую сумму без преобразования из ``float`` или ``bool``."""
        return _parse_exact_decimal(value, field_name="progress.current_amount")

    @field_validator("target_amount", mode="before")
    @classmethod
    def _validate_target_amount(cls, value: Any) -> Decimal | None:
        """Строго проверяет целевую сумму без преобразования из ``float`` или ``bool``."""
        return _parse_exact_decimal(value, field_name="progress.target_amount")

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

    @field_validator("score", mode="before")
    @classmethod
    def _validate_score(cls, value: Any) -> Decimal | None:
        """Строго проверяет оценку достижимости без преобразования из ``float`` или ``bool``."""
        return _parse_exact_decimal(value, field_name="feasibility.score")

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
    """Представляет сохранённую цель клиента с привязкой к родительской цели и инкарнационной ревизией."""

    client_id: str
    goal_id: str
    parent_id: str | None = None
    payload: GoalPayload
    created_at: datetime
    revision: str = Field(default_factory=lambda: _format_revision_token(uuid4().hex, 1))
    revision_number: int = Field(default=1, ge=1)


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
    """Валидирует и преобразует входные данные в ``GoalPayload`` без раскрытия значений в ошибках."""
    if isinstance(payload, GoalPayload):
        return payload
    if isinstance(payload, Mapping):
        error_message: str | None = None
        try:
            return GoalPayload.model_validate(dict(payload))
        except ValidationError as exc:
            details = _format_validation_error(exc, GoalPayload)
            error_message = f"Некорректная полезная нагрузка цели: {details}."
        if error_message is not None:
            raise GoalValidationError(error_message)
    raise GoalValidationError(f"Неподдерживаемый тип payload цели: {type(payload).__name__}.")


def _coerce_plan_payload(payload: PlanVersionPayload | Mapping[str, Any]) -> PlanVersionPayload:
    """Валидирует и преобразует входные данные в ``PlanVersionPayload`` без раскрытия значений в ошибках."""
    if isinstance(payload, PlanVersionPayload):
        return payload
    if isinstance(payload, Mapping):
        error_message: str | None = None
        try:
            return PlanVersionPayload.model_validate(dict(payload))
        except ValidationError as exc:
            details = _format_validation_error(exc, PlanVersionPayload)
            error_message = f"Некорректная полезная нагрузка версии плана: {details}."
        if error_message is not None:
            raise GoalValidationError(error_message)
    raise GoalValidationError(f"Неподдерживаемый тип payload версии плана: {type(payload).__name__}.")


_RISK_ORDER: dict[str, int] = {
    "conservative": 0,
    "moderate": 1,
    "aggressive": 2,
}
_SECONDS_PER_MONTH = Fraction(2592000)


def _timedelta_seconds_exact(delta: timedelta) -> Fraction:
    """Возвращает точную длительность ``timedelta`` в секундах без промежуточного ``float``."""
    return Fraction(delta.days * 86400 + delta.seconds) + Fraction(delta.microseconds, 1_000_000)


def _fraction_to_decimal_half_up(value: Fraction, *, places: int) -> Decimal:
    """Точно округляет ``Fraction`` до ``places`` знаков после запятой по правилу ``ROUND_HALF_UP``."""
    sign = "-" if value < 0 else ""
    scale = 10**places
    scaled = abs(value) * scale
    quot, rem = divmod(scaled.numerator, scaled.denominator)
    if rem * 2 >= scaled.denominator:
        quot += 1
    if places == 0:
        return Decimal(f"{sign}{quot}")
    whole, frac = divmod(quot, scale)
    return Decimal(f"{sign}{whole}.{frac:0{places}d}")


def _decimal_scale(value: Decimal) -> int:
    """Возвращает количество знаков после запятой у конечного ``Decimal``."""
    exponent = value.as_tuple().exponent
    if not isinstance(exponent, int) or exponent >= 0:
        return 0
    return -exponent


def _effective_goal_deadline(payload: GoalPayload) -> datetime | None:
    """Возвращает нормализованный UTC-дедлайн цели из ``horizon.deadline`` либо ``horizon.target_date``."""
    if payload.horizon is None:
        return None
    if payload.horizon.deadline is not None:
        return payload.horizon.deadline
    if payload.horizon.target_date is not None:
        return datetime(
            payload.horizon.target_date.year,
            payload.horizon.target_date.month,
            payload.horizon.target_date.day,
            23,
            59,
            59,
            tzinfo=UTC,
        )
    return None


def _horizons_overlap(left: GoalPayload, right: GoalPayload) -> bool:
    """Проверяет пересечение временных горизонтов двух целей."""
    left_end = _effective_goal_deadline(left)
    right_end = _effective_goal_deadline(right)
    left_start = (
        datetime(left.horizon.start_date.year, left.horizon.start_date.month, left.horizon.start_date.day, tzinfo=UTC)
        if left.horizon is not None and left.horizon.start_date is not None
        else None
    )
    right_start = (
        datetime(
            right.horizon.start_date.year,
            right.horizon.start_date.month,
            right.horizon.start_date.day,
            tzinfo=UTC,
        )
        if right.horizon is not None and right.horizon.start_date is not None
        else None
    )
    if left_end is not None and right_start is not None and left_end < right_start:
        return False
    if right_end is not None and left_start is not None and right_end < left_start:
        return False
    return True


def calculate_goal_progress(
    current_amount: Decimal | int | str,
    target_amount: Decimal | int | str,
    *,
    status: GoalStatus | None = None,
    currency: str | None = None,
    notes: str | None = None,
    updated_at: datetime | None = None,
) -> GoalProgress:
    """Детерминированно вычисляет ``GoalProgress`` в точной арифметике ``Decimal``.

    Аргументы:
        current_amount: Текущая накопленная сумма (``Decimal``, ``int`` или десятичная строка).
        target_amount: Целевая сумма (``>= 0``, ``Decimal``, ``int`` или десятичная строка).
        status: Необязательный явный статус цели; если не задан, выводится из прогресса.
        currency: Необязательный код валюты.
        notes: Необязательное примечание.
        updated_at: Необязательная временная метка UTC.

    Возвращает:
        Нормализованный объект ``GoalProgress`` с ``completion_pct`` в диапазоне ``[0.00, 100.00]``.

    Вызывает:
        GoalValidationError: Переданы ``float``, ``bool``, нечисловые значения или ``target_amount < 0``.
    """
    parse_error: str | None = None
    current: Decimal | None = None
    target: Decimal | None = None
    try:
        current = _parse_exact_decimal(current_amount, field_name="current_amount", allow_none=False)
        target = _parse_exact_decimal(target_amount, field_name="target_amount", allow_none=False)
    except ValueError as exc:
        parse_error = str(exc)
    if parse_error is not None:
        raise GoalValidationError(parse_error)
    assert current is not None and target is not None
    current_exact = Fraction(current)
    target_exact = Fraction(target)
    if target_exact < 0:
        raise GoalValidationError("Целевая сумма target_amount не может быть отрицательной.")

    is_completed = current_exact >= target_exact
    if target_exact == 0:
        pct = Decimal("100.00") if current_exact >= 0 else Decimal("0.00")
    elif current_exact <= 0:
        pct = Decimal("0.00")
    elif is_completed:
        pct = Decimal("100.00")
    else:
        pct = _fraction_to_decimal_half_up((current_exact * 100) / target_exact, places=2)
        if pct < Decimal("0.00"):
            pct = Decimal("0.00")
        elif pct >= Decimal("100.00"):
            pct = Decimal("99.99")

    if status is not None:
        resolved_status = status
    elif is_completed:
        resolved_status = GoalStatus.COMPLETED
    elif current_exact > 0:
        resolved_status = GoalStatus.ACTIVE
    else:
        resolved_status = GoalStatus.DRAFT

    resolved_updated = _normalize_utc(updated_at, field_name="updated_at") or _utc_now()
    return GoalProgress(
        status=resolved_status,
        completion_pct=pct,
        current_amount=current,
        target_amount=target,
        currency=currency,
        notes=notes,
        updated_at=resolved_updated,
    )


def assess_goal_feasibility(
    payload: GoalPayload,
    *,
    monthly_contribution_capacity: Decimal | int | str | None = None,
    available_liquidity: Decimal | int | str | None = None,
    as_of: datetime | None = None,
) -> GoalFeasibility:
    """Детерминированно оценивает достижимость цели на основе остатка, срока, взносов и ограничений.

    Аргументы:
        payload: Полезная нагрузка цели ``GoalPayload``.
        monthly_contribution_capacity: Доступный ежемесячный взнос (``>= 0``) или ``None``.
        available_liquidity: Доступная ликвидность клиента (``>= 0``) для проверки ``liquidity_floor``.
        as_of: Момент оценки в UTC (по умолчанию текущее время UTC).

    Возвращает:
        Детерминированный объект ``GoalFeasibility``.

    Вызывает:
        GoalValidationError: Переданы некорректные числовые параметры или отрицательные суммы.
    """
    effective_now = _normalize_utc(as_of, field_name="as_of") or _utc_now()
    parse_error: str | None = None
    capacity: Decimal | None = None
    liquidity: Decimal | None = None
    try:
        capacity = _parse_exact_decimal(
            monthly_contribution_capacity,
            field_name="monthly_contribution_capacity",
            allow_none=True,
        )
        liquidity = _parse_exact_decimal(
            available_liquidity,
            field_name="available_liquidity",
            allow_none=True,
        )
    except ValueError as exc:
        parse_error = str(exc)
    if parse_error is not None:
        raise GoalValidationError(parse_error)

    capacity_exact = Fraction(capacity) if capacity is not None else None
    liquidity_exact = Fraction(liquidity) if liquidity is not None else None

    if capacity_exact is not None and capacity_exact < 0:
        raise GoalValidationError("Параметр monthly_contribution_capacity не может быть отрицательным.")
    if liquidity_exact is not None and liquidity_exact < 0:
        raise GoalValidationError("Параметр available_liquidity не может быть отрицательным.")

    if (
        payload.risk_constraints is not None
        and payload.risk_constraints.liquidity_floor is not None
        and liquidity_exact is not None
        and liquidity_exact < Fraction(payload.risk_constraints.liquidity_floor)
    ):
        return GoalFeasibility(
            status="infeasible",
            score=Decimal("0.0000"),
            summary="Доступная ликвидность ниже установленного порога liquidity_floor.",
            assumptions=(
                f"available_liquidity={liquidity}",
                f"liquidity_floor={payload.risk_constraints.liquidity_floor}",
            ),
            evaluated_at=effective_now,
        )

    target = payload.progress.target_amount
    if target is None:
        return GoalFeasibility(
            status="unknown",
            score=None,
            summary="Не задана целевая сумма для оценки достижимости.",
            assumptions=(),
            evaluated_at=effective_now,
        )
    target_exact = Fraction(target)
    if target_exact < 0:
        raise GoalValidationError("Целевая сумма target_amount не может быть отрицательной.")

    current = payload.progress.current_amount if payload.progress.current_amount is not None else Decimal("0")
    current_exact = Fraction(current)
    remaining_exact = max(Fraction(0), target_exact - current_exact)
    if remaining_exact == 0:
        return GoalFeasibility(
            status="feasible",
            score=Decimal("1.0000"),
            summary="Целевая сумма уже достигнута.",
            assumptions=("remaining=0",),
            evaluated_at=effective_now,
        )

    remaining_display = _fraction_to_decimal_half_up(
        remaining_exact,
        places=max(_decimal_scale(target), _decimal_scale(current)),
    )

    deadline_dt = _effective_goal_deadline(payload)
    if deadline_dt is None:
        if capacity_exact is not None and capacity_exact > 0:
            return GoalFeasibility(
                status="feasible",
                score=Decimal("0.7500"),
                summary="Срок не ограничен; цель достижима при регулярных взносах.",
                assumptions=(f"remaining={remaining_display}", f"monthly_capacity={capacity}"),
                evaluated_at=effective_now,
            )
        return GoalFeasibility(
            status="unknown",
            score=None,
            summary="Не заданы срок достижения цели и доступный регулярный взнос.",
            assumptions=(f"remaining={remaining_display}",),
            evaluated_at=effective_now,
        )

    delta_seconds_exact = _timedelta_seconds_exact(deadline_dt - effective_now)
    if delta_seconds_exact <= 0:
        return GoalFeasibility(
            status="infeasible",
            score=Decimal("0.0000"),
            summary="Срок достижения цели истёк при ненулевом остатке.",
            assumptions=(f"remaining={remaining_display}", "months_remaining=0"),
            evaluated_at=effective_now,
        )

    required_monthly_exact = (remaining_exact * _SECONDS_PER_MONTH) / delta_seconds_exact
    required_monthly_display = _fraction_to_decimal_half_up(required_monthly_exact, places=2)

    if capacity_exact is None:
        return GoalFeasibility(
            status="unknown",
            score=None,
            summary=f"Требуемый ежемесячный взнос: {required_monthly_display}; доступная способность не задана.",
            assumptions=(f"remaining={remaining_display}", f"required_monthly={required_monthly_display}"),
            evaluated_at=effective_now,
        )
    if capacity_exact == 0:
        return GoalFeasibility(
            status="infeasible",
            score=Decimal("0.0000"),
            summary=f"Требуется {required_monthly_display} в месяц при нулевой способности к взносам.",
            assumptions=(
                f"remaining={remaining_display}",
                f"required_monthly={required_monthly_display}",
                "monthly_capacity=0",
            ),
            evaluated_at=effective_now,
        )

    # Точное сравнение в рациональной арифметике Fraction без ограничений точности контекста Decimal.
    capacity_scaled = capacity_exact * delta_seconds_exact
    required_scaled = remaining_exact * _SECONDS_PER_MONTH
    ratio_exact = capacity_scaled / required_scaled

    if capacity_scaled >= required_scaled:
        status_val: Literal["feasible", "at_risk", "infeasible", "unknown"] = "feasible"
        score = Decimal("1.0000")
        summary = f"Цель достижима: доступно {capacity}/мес при потребности {required_monthly_display}/мес."
    elif capacity_scaled * 4 >= required_scaled * 3:
        status_val = "at_risk"
        score = _fraction_to_decimal_half_up(ratio_exact, places=4)
        if score >= Decimal("1.0000"):
            score = Decimal("0.9999")
        summary = f"Цель в зоне риска: доступно {capacity}/мес при потребности {required_monthly_display}/мес."
    else:
        status_val = "infeasible"
        score = _fraction_to_decimal_half_up(ratio_exact, places=4)
        summary = f"Цель недостижима в срок: доступно {capacity}/мес при потребности {required_monthly_display}/мес."

    return GoalFeasibility(
        status=status_val,
        score=score,
        summary=summary,
        assumptions=(
            f"remaining={remaining_display}",
            f"required_monthly={required_monthly_display}",
            f"monthly_capacity={capacity}",
        ),
        evaluated_at=effective_now,
    )


def detect_goal_conflicts(
    goals: Sequence[GoalRecord],
    *,
    monthly_budget: Decimal | int | str | None = None,
    as_of: datetime | None = None,
) -> dict[str, tuple[GoalConflict, ...]]:
    """Детерминированно выявляет конфликты горизонта, рисков, дедлайнов и бюджета между активными целями.

    Аргументы:
        goals: Последовательность целей клиента ``GoalRecord``.
        monthly_budget: Необщий доступный ежемесячный бюджет (``>= 0``) для проверки суммарной нагрузки.
        as_of: Момент оценки в UTC (по умолчанию текущее время UTC).

    Возвращает:
        Словарь ``goal_id -> tuple[GoalConflict, ...]`` в детерминированном порядке.
    """
    effective_now = _normalize_utc(as_of, field_name="as_of") or _utc_now()
    parse_error: str | None = None
    budget: Decimal | None = None
    try:
        budget = _parse_exact_decimal(monthly_budget, field_name="monthly_budget", allow_none=True)
    except ValueError as exc:
        parse_error = str(exc)
    if parse_error is not None:
        raise GoalValidationError(parse_error)
    if budget is not None and budget < Decimal("0"):
        raise GoalValidationError("Параметр monthly_budget не может быть отрицательным.")

    active_goals = sorted(
        (
            g
            for g in goals
            if g.payload.progress.status not in {GoalStatus.COMPLETED, GoalStatus.CANCELLED}
        ),
        key=lambda item: item.goal_id,
    )
    by_id: dict[str, GoalRecord] = {g.goal_id: g for g in active_goals}
    found: dict[str, list[GoalConflict]] = {g.goal_id: [] for g in active_goals}

    def _add_pair(
        left_id: str,
        right_id: str,
        *,
        kind: Literal["budget", "deadline", "risk", "resource", "dependency", "other"],
        severity: Literal["low", "medium", "high", "blocking"],
        desc_left: str,
        desc_right: str,
    ) -> None:
        a, b = sorted((left_id, right_id))
        base_id = f"{kind}:{a}:{b}"
        found[left_id].append(
            GoalConflict(
                conflict_id=f"{base_id}:{left_id}",
                conflicting_goal_id=right_id,
                kind=kind,
                severity=severity,
                description=desc_left,
            )
        )
        found[right_id].append(
            GoalConflict(
                conflict_id=f"{base_id}:{right_id}",
                conflicting_goal_id=left_id,
                kind=kind,
                severity=severity,
                description=desc_right,
            )
        )

    # 1. Конфликты между дочерней и родительской целью (горизонт и профиль риска).
    for child in active_goals:
        if child.parent_id is None or child.parent_id not in by_id:
            continue
        parent = by_id[child.parent_id]
        child_dl = _effective_goal_deadline(child.payload)
        parent_dl = _effective_goal_deadline(parent.payload)
        if child_dl is not None and parent_dl is not None and child_dl > parent_dl:
            _add_pair(
                child.goal_id,
                parent.goal_id,
                kind="deadline",
                severity="high",
                desc_left="Срок дочерней цели выходит за пределы срока родительской цели.",
                desc_right="Дочерняя цель имеет более поздний срок, чем родительская цель.",
            )

        child_rc = child.payload.risk_constraints
        parent_rc = parent.payload.risk_constraints
        if child_rc is not None and parent_rc is not None:
            child_rank = _RISK_ORDER.get(child_rc.risk_tolerance)
            parent_rank = _RISK_ORDER.get(parent_rc.risk_tolerance)
            risk_mismatch = child_rank is not None and parent_rank is not None and child_rank > parent_rank
            drawdown_mismatch = (
                child_rc.max_drawdown_pct is not None
                and parent_rc.max_drawdown_pct is not None
                and child_rc.max_drawdown_pct > parent_rc.max_drawdown_pct
            )
            if risk_mismatch or drawdown_mismatch:
                _add_pair(
                    child.goal_id,
                    parent.goal_id,
                    kind="risk",
                    severity="high",
                    desc_left="Ограничения риска дочерней цели мягче ограничений родительской цели.",
                    desc_right="Дочерняя цель допускает более высокий риск, чем родительская цель.",
                )

    # 2. Попарные конфликты противоречивого риска и коллизии жёстких высокоприоритетных дедлайнов.
    for idx, left in enumerate(active_goals):
        for right in active_goals[idx + 1 :]:
            if left.parent_id == right.goal_id or right.parent_id == left.goal_id:
                continue
            if _horizons_overlap(left.payload, right.payload):
                left_rc = left.payload.risk_constraints
                right_rc = right.payload.risk_constraints
                if left_rc is not None and right_rc is not None:
                    pair_risks = {left_rc.risk_tolerance, right_rc.risk_tolerance}
                    if pair_risks == {"conservative", "aggressive"}:
                        risk_desc = (
                            "Противоречивый профиль риска (conservative против aggressive) "
                            "на пересекающемся горизонте."
                        )
                        _add_pair(
                            left.goal_id,
                            right.goal_id,
                            kind="risk",
                            severity="medium",
                            desc_left=risk_desc,
                            desc_right=risk_desc,
                        )

            left_high = left.payload.priority is not None and left.payload.priority.label in {"critical", "high"}
            right_high = right.payload.priority is not None and right.payload.priority.label in {"critical", "high"}
            if left_high and right_high:
                left_dates = {d.due_at.date() for d in left.payload.deadlines if d.hard}
                right_dates = {d.due_at.date() for d in right.payload.deadlines if d.hard}
                left_dl = _effective_goal_deadline(left.payload)
                right_dl = _effective_goal_deadline(right.payload)
                if left_dl is not None:
                    left_dates.add(left_dl.date())
                if right_dl is not None:
                    right_dates.add(right_dl.date())
                if left_dates & right_dates:
                    _add_pair(
                        left.goal_id,
                        right.goal_id,
                        kind="deadline",
                        severity="medium",
                        desc_left="Совпадающая дата жёсткого дедлайна у высокоприоритетных целей.",
                        desc_right="Совпадающая дата жёсткого дедлайна у высокоприоритетных целей.",
                    )

    # 3. Бюджетный конфликт по суммарному точному (неокруглённому) требуемому ежемесячному взносу.
    if budget is not None:
        demands: list[tuple[GoalRecord, Fraction]] = []
        budget_exact = Fraction(budget)
        for g in active_goals:
            target = g.payload.progress.target_amount
            if target is None:
                continue
            target_exact = Fraction(target)
            if target_exact <= 0:
                continue
            raw_current = g.payload.progress.current_amount
            current_exact = Fraction(raw_current) if raw_current is not None else Fraction(0)
            remaining_exact = max(Fraction(0), target_exact - current_exact)
            if remaining_exact == 0:
                continue
            dl = _effective_goal_deadline(g.payload)
            if dl is None:
                continue
            delta_sec_exact = _timedelta_seconds_exact(dl - effective_now)
            if delta_sec_exact <= 0:
                continue
            req_exact = (remaining_exact * _SECONDS_PER_MONTH) / delta_sec_exact
            if req_exact > 0:
                demands.append((g, req_exact))

        total_required_exact = sum((req for _, req in demands), Fraction(0))
        if len(demands) >= 2 and total_required_exact > budget_exact:
            severity: Literal["high", "blocking"] = (
                "blocking"
                if (budget_exact == 0 or total_required_exact > budget_exact * Fraction(3, 2))
                else "high"
            )
            total_required_display = _fraction_to_decimal_half_up(total_required_exact, places=2)
            desc = f"Суммарный требуемый взнос ({total_required_display}/мес) превышает бюджет ({budget}/мес)."
            for idx, (left, _) in enumerate(demands):
                for right, _ in demands[idx + 1 :]:
                    _add_pair(
                        left.goal_id,
                        right.goal_id,
                        kind="budget",
                        severity=severity,
                        desc_left=desc,
                        desc_right=desc,
                    )

    return {
        goal_id: tuple(sorted(items, key=lambda item: (item.conflict_id, item.conflicting_goal_id)))
        for goal_id, items in found.items()
        if items
    }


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
        """Открывает транзакцию или точку сохранения с клиентской advisory-блокировкой для мутаций целей."""
        with self._lock:
            self._ensure_open()
            if self._conn.in_transaction:
                sp_name = f"sp_goal_{uuid4().hex}"
                self._conn.execute(f"SAVEPOINT {sp_name}")
                try:
                    self._conn.execute(
                        "SELECT pg_advisory_xact_lock(hashtextextended(current_schema() || ':goals:' || %s, 0))",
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
        """Открывает транзакцию или точку сохранения с advisory-блокировкой пары ``(client_id, plan_id)``."""
        plan_lock_sql = (
            "SELECT pg_advisory_xact_lock("
            "hashtextextended(current_schema() || ':plan_versions:' || %s, 0))"
        )
        with self._lock:
            self._ensure_open()
            if self._conn.in_transaction:
                sp_name = f"sp_plan_{uuid4().hex}"
                self._conn.execute(f"SAVEPOINT {sp_name}")
                try:
                    self._conn.execute(plan_lock_sql, (_plan_lock_key(client_id, plan_id),))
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
                    self._conn.execute(plan_lock_sql, (_plan_lock_key(client_id, plan_id),))
                    yield self._conn
                    self._conn.commit()
                except BaseException:
                    postgres._rollback_if_active(self._conn)
                    raise

    def _encrypt_goal_payload(
        self,
        client_id: str,
        goal_id: str,
        payload: GoalPayload,
        *,
        incarnation_id: str,
        revision_number: int = 1,
    ) -> bytes:
        """Шифрует ``GoalPayload``, инкарнацию и ревизию с таблицей ``conversations.goals.payload``."""
        envelope = {
            "v": _ENVELOPE_VERSION,
            "incarnation_id": incarnation_id,
            "revision": revision_number,
            "payload": payload.model_dump(mode="json"),
        }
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
        envelope_error: str | None = None
        payload: GoalPayload | None = None
        created_at: datetime | None = None
        incarnation_id: str | None = None
        raw_revision: Any = None
        try:
            envelope = json.loads(raw.decode("utf-8"))
            if not isinstance(envelope, dict) or "payload" not in envelope:
                envelope_error = "Некорректная структура конверта цели."
            else:
                raw_revision = envelope.get("revision", 1)
                if not isinstance(raw_revision, int) or isinstance(raw_revision, bool) or raw_revision < 1:
                    envelope_error = "Некорректное значение ревизии в конверте цели."
                else:
                    created_at = _normalize_utc(row["created_at"], field_name="created_at")
                    assert created_at is not None
                    raw_incarnation = envelope.get("incarnation_id")
                    if raw_incarnation is None:
                        incarnation_id = f"legacy-{_aad_row_key(client_id, goal_id, created_at.isoformat())[:16]}"
                    elif (
                        isinstance(raw_incarnation, str)
                        and raw_incarnation
                        and ":" not in raw_incarnation
                        and not any(ch.isspace() for ch in raw_incarnation)
                    ):
                        incarnation_id = raw_incarnation
                    else:
                        envelope_error = "Некорректный идентификатор инкарнации в конверте цели."
                    if envelope_error is None:
                        payload = GoalPayload.model_validate(envelope["payload"])
        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
            RecursionError,
            ValidationError,
            GoalValidationError,
        ):
            envelope_error = "Повреждённое содержимое зашифрованной цели."
        if envelope_error is not None:
            raise PrivacyStorageError(envelope_error)
        assert payload is not None and created_at is not None and incarnation_id is not None

        return GoalRecord(
            client_id=client_id,
            goal_id=goal_id,
            parent_id=parent_id,
            payload=payload,
            created_at=created_at,
            revision=_format_revision_token(incarnation_id, raw_revision),
            revision_number=raw_revision,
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
        envelope_error: str | None = None
        payload: PlanVersionPayload | None = None
        created_at: datetime | None = None
        try:
            envelope = json.loads(raw.decode("utf-8"))
            if not isinstance(envelope, dict) or "payload" not in envelope:
                envelope_error = "Некорректная структура конверта версии плана."
            else:
                payload = PlanVersionPayload.model_validate(envelope["payload"])
                created_at = _normalize_utc(row["created_at"], field_name="created_at")
                assert created_at is not None
        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
            RecursionError,
            ValidationError,
            GoalValidationError,
        ):
            envelope_error = "Повреждённое содержимое зашифрованной версии плана."
        if envelope_error is not None:
            raise PrivacyStorageError(envelope_error)
        assert payload is not None and created_at is not None

        return PlanVersionRecord(
            client_id=client_id,
            plan_id=plan_id,
            version=version,
            goal_id=goal_id,
            payload=payload,
            created_at=created_at,
        )

    def _subtree_height_locked(
        self,
        db: postgres.Connection,
        client_id: str,
        goal_id: str,
    ) -> int:
        """Вычисляет высоту поддерева (число рёбер до самого глубокого потомка) под клиентской блокировкой."""
        visited: set[str] = {goal_id}
        frontier: list[str] = [goal_id]
        height = 0

        while frontier:
            rows = db.execute(
                "SELECT goal_id FROM goals WHERE client_id = %s AND parent_id = ANY(%s)",
                (client_id, frontier),
            ).fetchall()
            next_frontier: list[str] = []
            for row in rows:
                child_id = str(row["goal_id"])
                if child_id in visited:
                    raise GoalCycleError("В поддереве целей обнаружен цикл.")
                visited.add(child_id)
                next_frontier.append(child_id)
            if not next_frontier:
                break
            height += 1
            if height >= _MAX_GOAL_DEPTH:
                raise GoalCycleError(f"Превышена максимальная глубина иерархии целей ({_MAX_GOAL_DEPTH}).")
            frontier = next_frontier

        return height

    def _validate_parent_locked(
        self,
        db: postgres.Connection,
        client_id: str,
        goal_id: str,
        parent_id: str | None,
        *,
        include_subtree_height: bool = True,
    ) -> None:
        """Проверяет существование родителя, отсутствие циклов и суммарную глубину под клиентской блокировкой.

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
        ancestor_depth = 0

        while current is not None:
            row = db.execute(
                "SELECT parent_id FROM goals WHERE client_id = %s AND goal_id = %s",
                (client_id, current),
            ).fetchone()
            if row is None:
                if ancestor_depth == 0:
                    raise GoalNotFoundError(f"Родительская цель {parent_id!r} не найдена.")
                break
            if current in visited:
                raise GoalCycleError("Обнаружен цикл в иерархии целей.")
            visited.add(current)
            ancestor_depth += 1
            if ancestor_depth >= _MAX_GOAL_DEPTH:
                raise GoalCycleError(f"Превышена максимальная глубина иерархии целей ({_MAX_GOAL_DEPTH}).")
            next_parent = row["parent_id"]
            if next_parent == goal_id:
                raise GoalCycleError("Изменение родителя создаёт цикл в иерархии целей.")
            current = str(next_parent) if next_parent is not None else None

        subtree_height = (
            self._subtree_height_locked(db, client_id, goal_id) if include_subtree_height else 0
        )
        if ancestor_depth + 1 + subtree_height > _MAX_GOAL_DEPTH:
            raise GoalCycleError(f"Превышена максимальная глубина иерархии целей ({_MAX_GOAL_DEPTH}).")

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

            self._validate_parent_locked(
                db,
                validated_client_id,
                validated_goal_id,
                validated_parent_id,
                include_subtree_height=False,
            )
            incarnation_id = uuid4().hex
            encrypted = self._encrypt_goal_payload(
                validated_client_id,
                validated_goal_id,
                resolved_payload,
                incarnation_id=incarnation_id,
                revision_number=1,
            )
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
            revision=_format_revision_token(incarnation_id, 1),
            revision_number=1,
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
        expected_revision: str | None = None,
    ) -> GoalRecord:
        """Обновляет содержимое существующей цели с оптимистичной проверкой ревизии и защитой иерархии.

        Аргументы:
            client_id: Идентификатор клиента-владельца.
            goal_id: Идентификатор обновляемой цели.
            payload: Новая полезная нагрузка ``GoalPayload`` или словарь.
            parent_id: Новый ``parent_id`` (или ``None`` для переноса в корень); если не задан, не меняется.
            expected_revision: Необязательный ожидаемый токен ревизии цели ``<incarnation_id>:<seq>``.

        Возвращает:
            Обновлённую запись ``GoalRecord`` с увеличенной ревизией в той же инкарнации.

        Вызывает:
            GoalValidationError: Некорректные идентификаторы, формат ``expected_revision`` или ``payload``.
            GoalNotFoundError: Цель или новый родитель не найдены.
            GoalRevisionConflictError: Текущий токен ревизии цели не совпал с ``expected_revision``.
            GoalCycleError: Новый родитель создаёт цикл или превышает глубину 64.
        """
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        validated_goal_id = _require_non_empty_id(goal_id, "goal_id")
        if expected_revision is not None:
            _parse_revision_token(expected_revision)
        resolved_payload = _coerce_goal_payload(payload)
        change_parent = parent_id is not _UNSET
        validated_parent_id: str | None = None
        if change_parent and parent_id is not None:
            validated_parent_id = _require_non_empty_id(parent_id, "parent_id")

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

            current_record = self._decrypt_goal_row(existing)
            if expected_revision is not None and current_record.revision != expected_revision:
                raise GoalRevisionConflictError(
                    f"Конфликт ревизии цели {validated_goal_id!r}: ожидалась {expected_revision}, "
                    f"фактическая {current_record.revision}."
                )

            target_parent = validated_parent_id if change_parent else current_record.parent_id
            if change_parent:
                self._validate_parent_locked(db, validated_client_id, validated_goal_id, target_parent)

            incarnation_id, _ = _parse_revision_token(current_record.revision)
            next_revision_number = current_record.revision_number + 1
            next_revision = _format_revision_token(incarnation_id, next_revision_number)
            encrypted = self._encrypt_goal_payload(
                validated_client_id,
                validated_goal_id,
                resolved_payload,
                incarnation_id=incarnation_id,
                revision_number=next_revision_number,
            )
            db.execute(
                """
                UPDATE goals
                SET parent_id = %s, payload = %s
                WHERE client_id = %s AND goal_id = %s
                """,
                (target_parent, encrypted, validated_client_id, validated_goal_id),
            )

        return GoalRecord(
            client_id=validated_client_id,
            goal_id=validated_goal_id,
            parent_id=target_parent,
            payload=resolved_payload,
            created_at=current_record.created_at,
            revision=next_revision,
            revision_number=next_revision_number,
        )

    def reparent_goal(
        self,
        client_id: str,
        goal_id: str,
        new_parent_id: str | None,
        *,
        expected_revision: str | None = None,
    ) -> GoalRecord:
        """Переносит цель к новому родителю (или в корень) под клиентской блокировкой с защитой от циклов.

        Аргументы:
            client_id: Идентификатор клиента-владельца.
            goal_id: Идентификатор переносимой цели.
            new_parent_id: Идентификатор нового родителя либо ``None`` для корня.
            expected_revision: Необязательный ожидаемый токен ревизии цели ``<incarnation_id>:<seq>``.

        Возвращает:
            Обновлённую запись ``GoalRecord`` с увеличенной ревизией в той же инкарнации.

        Вызывает:
            GoalValidationError: Некорректные идентификаторы или формат ``expected_revision``.
            GoalNotFoundError: Переносимая цель или новый родитель не найдены.
            GoalRevisionConflictError: Текущий токен ревизии цели не совпал с ``expected_revision``.
            GoalCycleError: Перенос создаёт цикл или превышает суммарную глубину 64.
        """
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        validated_goal_id = _require_non_empty_id(goal_id, "goal_id")
        validated_parent_id = (
            _require_non_empty_id(new_parent_id, "new_parent_id") if new_parent_id is not None else None
        )
        if expected_revision is not None:
            _parse_revision_token(expected_revision)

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

            record = self._decrypt_goal_row(existing)
            if expected_revision is not None and record.revision != expected_revision:
                raise GoalRevisionConflictError(
                    f"Конфликт ревизии цели {validated_goal_id!r}: ожидалась {expected_revision}, "
                    f"фактическая {record.revision}."
                )

            self._validate_parent_locked(db, validated_client_id, validated_goal_id, validated_parent_id)
            incarnation_id, _ = _parse_revision_token(record.revision)
            next_revision_number = record.revision_number + 1
            next_revision = _format_revision_token(incarnation_id, next_revision_number)
            encrypted = self._encrypt_goal_payload(
                validated_client_id,
                validated_goal_id,
                record.payload,
                incarnation_id=incarnation_id,
                revision_number=next_revision_number,
            )
            db.execute(
                "UPDATE goals SET parent_id = %s, payload = %s WHERE client_id = %s AND goal_id = %s",
                (validated_parent_id, encrypted, validated_client_id, validated_goal_id),
            )

        return GoalRecord(
            client_id=record.client_id,
            goal_id=record.goal_id,
            parent_id=validated_parent_id,
            payload=record.payload,
            created_at=record.created_at,
            revision=next_revision,
            revision_number=next_revision_number,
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
            status_invalid = False
            try:
                resolved_status = status if isinstance(status, GoalStatus) else GoalStatus(status)
            except ValueError:
                status_invalid = True
            if status_invalid:
                raise GoalValidationError("Недопустимый статус цели.")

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

    def analyze_client_conflicts(
        self,
        client_id: str,
        *,
        monthly_budget: Decimal | int | str | None = None,
        as_of: datetime | None = None,
    ) -> dict[str, tuple[GoalConflict, ...]]:
        """Загружает цели клиента и детерминированно выявляет конфликты между активными целями."""
        validated_client_id = _require_non_empty_id(client_id, "client_id")
        goals = self.list_goals(validated_client_id, limit=10000, offset=0)
        return detect_goal_conflicts(goals, monthly_budget=monthly_budget, as_of=as_of)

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
    "GoalRevisionConflictError",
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
    "assess_goal_feasibility",
    "calculate_goal_progress",
    "detect_goal_conflicts",
]
