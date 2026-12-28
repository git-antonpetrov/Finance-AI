"""Генерирует, независимо проверяет и ранжирует варианты финансового плана без побочных эффектов."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation, ROUND_DOWN, ROUND_HALF_UP
from fractions import Fraction
from typing import Any, Literal

from ...shared.models import format_money

_ZERO = Decimal("0.00")
_MONEY_QUANT = Decimal("0.01")
_SCORE_QUANT = Decimal("0.0001")

StrategyKind = Literal["no_action", "conservative", "balanced", "growth_constrained", "goal_first"]
OptimizationStatus = Literal["optimized", "infeasible", "abstained"]


def _parse_decimal(value: object, *, field_name: str, quant: Decimal | None = _MONEY_QUANT) -> Decimal:
    """Преобразует точное число в конечный ``Decimal``, отклоняя ``float`` и ``bool``."""
    if isinstance(value, (bool, float)) or value is None:
        raise ValueError(f"Поле {field_name} требует точного Decimal, int или строки без float.")
    if isinstance(value, Decimal):
        dec = value
    elif isinstance(value, int):
        dec = Decimal(value)
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError(f"Поле {field_name} не может быть пустой строкой.")
        try:
            dec = Decimal(text)
        except InvalidOperation:
            raise ValueError(f"Поле {field_name} содержит некорректное число.") from None
    else:
        raise ValueError(f"Поле {field_name} имеет неподдерживаемый тип {type(value).__name__}.")
    if not dec.is_finite():
        raise ValueError(f"Поле {field_name} должно быть конечным числом.")
    return dec.quantize(quant, rounding=ROUND_HALF_UP) if quant is not None else dec


def _fraction_to_decimal(value: Fraction, *, quant: Decimal = _MONEY_QUANT) -> Decimal:
    """Переводит точную дробь ``Fraction`` в ``Decimal`` по правилу ROUND_HALF_UP."""
    scaled = value * Fraction(Decimal(1) / quant)
    numerator = scaled.numerator
    denominator = scaled.denominator
    quotient, remainder = divmod(abs(numerator), denominator)
    if remainder * 2 >= denominator:
        quotient += 1
    if numerator < 0:
        quotient = -quotient
    return (Decimal(quotient) * quant).quantize(quant, rounding=ROUND_HALF_UP)


def _format_fraction_for_violation(actual: Fraction, limit: Fraction) -> str:
    """Форматирует точное значение нарушения так, чтобы оно не округлялось до предела."""
    rounded = _fraction_to_decimal(actual, quant=_SCORE_QUANT)
    if Fraction(rounded) > limit:
        return str(rounded)
    for digits in (6, 8, 12):
        quant = Decimal(1) / (Decimal(10) ** digits)
        candidate = _fraction_to_decimal(actual, quant=quant)
        if Fraction(candidate) > limit:
            return str(candidate)
    return f"{actual.numerator}/{actual.denominator}"


def _deadline_days(deadline_months: int) -> int:
    """Переводит срок цели в месяцах в консервативный порог ликвидности в днях."""
    return deadline_months * 30


def _accessible_for_goals(
    request: OptimizationRequest,
    allocations: Mapping[str, Decimal],
    deadline_days: int,
) -> Decimal:
    """Вычисляет капитал, доступный к сроку цели сверх защищённого ликвидного резерва."""
    accessible_gross = sum(
        (
            allocations.get(bucket.bucket_id, _ZERO)
            for bucket in request.buckets
            if bucket.liquidity_days <= deadline_days
        ),
        _ZERO,
    )
    inaccessible_liquid = sum(
        (
            allocations.get(bucket.bucket_id, _ZERO)
            for bucket in request.buckets
            if bucket.is_liquid and bucket.liquidity_days > deadline_days
        ),
        _ZERO,
    )
    reserve_in_accessible = max(_ZERO, request.constraints.min_liquidity_reserve - inaccessible_liquid)
    return max(_ZERO, (accessible_gross - reserve_in_accessible).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP))


def _floor_money(value: Fraction) -> Decimal:
    """Округляет сумму вниз до копеек без превышения бюджета."""
    scaled = value * Fraction(100, 1)
    kopecks = scaled.numerator // scaled.denominator
    return (Decimal(kopecks) / Decimal(100)).quantize(_MONEY_QUANT, rounding=ROUND_DOWN)


@dataclass(frozen=True, slots=True)
class AllocationBucket:
    """Описывает допустимую категорию размещения капитала и её параметры риска и ликвидности."""

    bucket_id: str
    label: str
    expected_annual_return: Decimal
    risk_score: Decimal
    liquidity_days: int = 0
    min_allocation: Decimal = _ZERO
    max_allocation: Decimal | None = None
    current_allocation: Decimal = _ZERO
    is_liquid: bool = False

    def __post_init__(self) -> None:
        """Проверяет ограничения корзины размещения."""
        if not isinstance(self.bucket_id, str) or not self.bucket_id.strip():
            raise ValueError("Идентификатор bucket_id должен быть непустой строкой.")
        if not isinstance(self.label, str) or not self.label.strip():
            raise ValueError("Название label должно быть непустой строкой.")
        if isinstance(self.liquidity_days, bool) or not isinstance(self.liquidity_days, int) or self.liquidity_days < 0:
            raise ValueError("Срок ликвидности liquidity_days должен быть целым числом >= 0.")
        annual_ret = _parse_decimal(
            self.expected_annual_return, field_name="expected_annual_return", quant=None
        )
        risk = _parse_decimal(self.risk_score, field_name="risk_score", quant=None)
        if risk < Decimal("0") or risk > Decimal("1"):
            raise ValueError("Оценка риска risk_score должна быть в диапазоне [0, 1].")
        min_alloc = _parse_decimal(self.min_allocation, field_name="min_allocation")
        cur_alloc = _parse_decimal(self.current_allocation, field_name="current_allocation")
        max_alloc = (
            _parse_decimal(self.max_allocation, field_name="max_allocation")
            if self.max_allocation is not None
            else None
        )
        if min_alloc < _ZERO or cur_alloc < _ZERO:
            raise ValueError("Минимальное и текущее размещение не могут быть отрицательными.")
        if max_alloc is not None and max_alloc < min_alloc:
            raise ValueError("Максимальное размещение не может быть меньше минимального.")
        object.__setattr__(self, "bucket_id", self.bucket_id.strip())
        object.__setattr__(self, "label", self.label.strip())
        object.__setattr__(self, "expected_annual_return", annual_ret)
        object.__setattr__(self, "risk_score", risk)
        object.__setattr__(self, "min_allocation", min_alloc)
        object.__setattr__(self, "max_allocation", max_alloc)
        object.__setattr__(self, "current_allocation", cur_alloc)


@dataclass(frozen=True, slots=True)
class FinancialGoalTarget:
    """Описывает финансовую цель, подлежащую учёту при распределении капитала."""

    goal_id: str
    label: str
    target_amount: Decimal
    deadline_months: int
    current_amount: Decimal = _ZERO
    priority: int = 50
    mandatory: bool = False
    max_risk_score: Decimal | None = None

    def __post_init__(self) -> None:
        """Проверяет параметры цели и точность сумм."""
        if not isinstance(self.goal_id, str) or not self.goal_id.strip():
            raise ValueError("Идентификатор goal_id должен быть непустой строкой.")
        if not isinstance(self.label, str) or not self.label.strip():
            raise ValueError("Название цели должно быть непустой строкой.")
        if (
            isinstance(self.deadline_months, bool)
            or not isinstance(self.deadline_months, int)
            or self.deadline_months < 1
        ):
            raise ValueError("Срок deadline_months должен быть целым числом >= 1.")
        if isinstance(self.priority, bool) or not isinstance(self.priority, int) or not (0 <= self.priority <= 100):
            raise ValueError("Приоритет цели должен находиться в диапазоне 0..100.")
        target = _parse_decimal(self.target_amount, field_name="target_amount")
        current = _parse_decimal(self.current_amount, field_name="current_amount")
        if target <= _ZERO or current < _ZERO:
            raise ValueError("Целевая сумма должна быть положительной, текущая — неотрицательной.")
        max_risk = (
            _parse_decimal(self.max_risk_score, field_name="max_risk_score", quant=None)
            if self.max_risk_score is not None
            else None
        )
        if max_risk is not None and (max_risk < Decimal("0") or max_risk > Decimal("1")):
            raise ValueError("Предел риска цели должен быть в диапазоне [0, 1].")
        object.__setattr__(self, "goal_id", self.goal_id.strip())
        object.__setattr__(self, "label", self.label.strip())
        object.__setattr__(self, "target_amount", target)
        object.__setattr__(self, "current_amount", current)
        object.__setattr__(self, "max_risk_score", max_risk)

    @property
    def remaining_amount(self) -> Decimal:
        """Возвращает недостающую сумму до достижения цели."""
        return max(_ZERO, (self.target_amount - self.current_amount).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP))


@dataclass(frozen=True, slots=True)
class OptimizationConstraints:
    """Задаёт жёсткие ограничения ликвидности, риска, горизонта и концентрации."""

    min_liquidity_reserve: Decimal = _ZERO
    max_portfolio_risk: Decimal = Decimal("0.5000")
    horizon_months: int = 12
    max_single_bucket_share: Decimal = Decimal("1.0000")
    require_mandatory_goals_funded: bool = False

    def __post_init__(self) -> None:
        """Проверяет корректность заданных ограничений."""
        min_liq = _parse_decimal(self.min_liquidity_reserve, field_name="min_liquidity_reserve")
        if min_liq < _ZERO:
            raise ValueError("Минимальный резерв ликвидности не может быть отрицательным.")
        max_risk = _parse_decimal(self.max_portfolio_risk, field_name="max_portfolio_risk", quant=None)
        if max_risk < Decimal("0") or max_risk > Decimal("1"):
            raise ValueError("Предел риска портфеля должен находиться в диапазоне [0, 1].")
        if (
            isinstance(self.horizon_months, bool)
            or not isinstance(self.horizon_months, int)
            or self.horizon_months < 1
        ):
            raise ValueError("Горизонт планирования должен быть целым числом >= 1.")
        max_share = _parse_decimal(
            self.max_single_bucket_share, field_name="max_single_bucket_share", quant=None
        )
        if max_share <= Decimal("0") or max_share > Decimal("1"):
            raise ValueError("Предельная доля одной корзины должна находиться в (0, 1].")
        object.__setattr__(self, "min_liquidity_reserve", min_liq)
        object.__setattr__(self, "max_portfolio_risk", max_risk)
        object.__setattr__(self, "max_single_bucket_share", max_share)


@dataclass(frozen=True, slots=True)
class OptimizationRequest:
    """Объединяет капитал, корзины размещения, цели и ограничения оптимизации."""

    client_id: str
    total_capital: Decimal
    buckets: Sequence[AllocationBucket]
    currency: str = "RUB"
    goals: Sequence[FinancialGoalTarget] = ()
    constraints: OptimizationConstraints = field(default_factory=OptimizationConstraints)
    as_of: datetime | None = None

    def __post_init__(self) -> None:
        """Проверяет уникальность идентификаторов и точность капитала."""
        if not isinstance(self.client_id, str) or not self.client_id.strip():
            raise ValueError("Идентификатор client_id должен быть непустой строкой.")
        if not isinstance(self.currency, str) or not self.currency.strip():
            raise ValueError("Валюта currency должна быть непустой строкой.")
        capital = _parse_decimal(self.total_capital, field_name="total_capital")
        if capital < _ZERO:
            raise ValueError("Совокупный капитал не может быть отрицательным.")
        buckets = tuple(self.buckets)
        bucket_ids = [item.bucket_id for item in buckets]
        if len(bucket_ids) != len(set(bucket_ids)):
            raise ValueError("Идентификаторы корзин размещения должны быть уникальными.")
        goals = tuple(self.goals)
        goal_ids = [item.goal_id for item in goals]
        if len(goal_ids) != len(set(goal_ids)):
            raise ValueError("Идентификаторы финансовых целей должны быть уникальными.")
        as_of_utc = self.as_of.astimezone(UTC) if self.as_of is not None and self.as_of.tzinfo else (
            self.as_of.replace(tzinfo=UTC) if self.as_of is not None else datetime.now(UTC)
        )
        object.__setattr__(self, "client_id", self.client_id.strip())
        object.__setattr__(self, "currency", self.currency.strip().upper())
        object.__setattr__(self, "total_capital", capital)
        object.__setattr__(self, "buckets", buckets)
        object.__setattr__(self, "goals", goals)
        object.__setattr__(self, "as_of", as_of_utc)


@dataclass(frozen=True, slots=True)
class ConstraintViolation:
    """Описывает конкретное нарушение ограничения, выявленное независимым валидатором."""

    code: str
    message: str
    actual: str
    limit: str

    def to_dict(self) -> dict[str, str]:
        """Сериализует нарушение ограничения в словарь."""
        return {
            "code": self.code,
            "message": self.message,
            "actual": self.actual,
            "limit": self.limit,
        }


@dataclass(frozen=True, slots=True)
class PlanValidationReport:
    """Хранит результат независимой проверки одного варианта плана."""

    is_feasible: bool
    violations: tuple[ConstraintViolation, ...]
    total_allocated: Decimal
    liquid_reserve: Decimal
    weighted_risk: Decimal
    weighted_annual_return: Decimal
    projected_horizon_value: Decimal
    funded_goal_ids: tuple[str, ...]
    unfunded_goal_ids: tuple[str, ...]
    exact_weighted_risk: Fraction = field(default=Fraction(0), repr=False)
    exact_weighted_annual_return: Fraction = field(default=Fraction(0), repr=False)

    def to_dict(self) -> dict[str, Any]:
        """Сериализует отчёт независимой проверки без float."""
        return {
            "is_feasible": self.is_feasible,
            "violations": [item.to_dict() for item in self.violations],
            "total_allocated": format_money(self.total_allocated),
            "liquid_reserve": format_money(self.liquid_reserve),
            "weighted_risk": str(self.weighted_risk),
            "weighted_annual_return": str(self.weighted_annual_return),
            "projected_horizon_value": format_money(self.projected_horizon_value),
            "funded_goal_ids": list(self.funded_goal_ids),
            "unfunded_goal_ids": list(self.unfunded_goal_ids),
        }


@dataclass(frozen=True, slots=True)
class PlanAlternative:
    """Описывает конкретный вариант распределения капитала и его оценку."""

    alternative_id: str
    strategy_kind: StrategyKind
    title: str
    allocations: dict[str, Decimal]
    goal_allocations: dict[str, Decimal]
    rank: int | None
    utility_score: Decimal
    validation: PlanValidationReport
    tradeoffs: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Сериализует вариант плана в JSON-совместимый словарь."""
        return {
            "alternative_id": self.alternative_id,
            "strategy_kind": self.strategy_kind,
            "title": self.title,
            "allocations": {key: format_money(val) for key, val in sorted(self.allocations.items())},
            "goal_allocations": {key: format_money(val) for key, val in sorted(self.goal_allocations.items())},
            "rank": self.rank,
            "utility_score": str(self.utility_score),
            "validation": self.validation.to_dict(),
            "tradeoffs": list(self.tradeoffs),
        }


@dataclass(frozen=True, slots=True)
class OptimizationResult:
    """Содержит ранжированный набор вариантов плана, включая базовый ``no_action``."""

    status: OptimizationStatus
    abstention_reason: str | None
    currency: str
    total_capital: Decimal
    recommended_alternative_id: str | None
    alternatives: tuple[PlanAlternative, ...]
    infeasible_reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Сериализует итог оптимизации без float."""
        return {
            "status": self.status,
            "abstention_reason": self.abstention_reason,
            "currency": self.currency,
            "total_capital": format_money(self.total_capital),
            "recommended_alternative_id": self.recommended_alternative_id,
            "alternatives": [item.to_dict() for item in self.alternatives],
            "infeasible_reasons": list(self.infeasible_reasons),
        }


def validate_plan_alternative(
    request: OptimizationRequest,
    allocations: Mapping[str, Decimal],
    goal_allocations: Mapping[str, Decimal] | None = None,
) -> PlanValidationReport:
    """Независимо проверяет вариант плана по всем ограничениям бюджета, ликвидности, риска и сроков.

    Аргументы:
        request: Исходный запрос оптимизации с ограничениями.
        allocations: Предлагаемое распределение капитала по идентификаторам корзин.
        goal_allocations: Необязательное распределение средств по идентификаторам целей.

    Возвращает:
        Подробный отчёт ``PlanValidationReport`` с перечнем всех выявленных нарушений.
    """
    violations: list[ConstraintViolation] = []
    bucket_map = {bucket.bucket_id: bucket for bucket in request.buckets}
    goal_map = {goal.goal_id: goal for goal in request.goals}
    constraints = request.constraints

    parsed_allocs: dict[str, Decimal] = {}
    for bucket_id, raw_amount in allocations.items():
        if bucket_id not in bucket_map:
            violations.append(
                ConstraintViolation(
                    code="unknown_bucket",
                    message=f"Указана неизвестная корзина размещения: {bucket_id}.",
                    actual=bucket_id,
                    limit="known_bucket",
                )
            )
            continue
        amount = _parse_decimal(raw_amount, field_name=f"allocations[{bucket_id}]")
        if amount < _ZERO:
            violations.append(
                ConstraintViolation(
                    code="negative_allocation",
                    message=f"Отрицательное размещение в корзине {bucket_id}.",
                    actual=format_money(amount),
                    limit="0.00",
                )
            )
        parsed_allocs[bucket_id] = amount

    for bucket_id in bucket_map:
        parsed_allocs.setdefault(bucket_id, _ZERO)

    total_allocated = sum(parsed_allocs.values(), _ZERO).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)
    if total_allocated != request.total_capital:
        violations.append(
            ConstraintViolation(
                code="budget_conservation",
                message="Сумма распределений не совпадает с совокупным капиталом.",
                actual=format_money(total_allocated),
                limit=format_money(request.total_capital),
            )
        )

    liquid_reserve = _ZERO
    weighted_risk_num = Fraction(0)
    weighted_ret_num = Fraction(0)
    total_cap_frac = Fraction(request.total_capital)

    for bucket_id, bucket in bucket_map.items():
        amount = parsed_allocs[bucket_id]
        if amount < bucket.min_allocation:
            violations.append(
                ConstraintViolation(
                    code="bucket_min_bound",
                    message=f"Размещение в {bucket_id} ниже минимального порога.",
                    actual=format_money(amount),
                    limit=format_money(bucket.min_allocation),
                )
            )
        if bucket.max_allocation is not None and amount > bucket.max_allocation:
            violations.append(
                ConstraintViolation(
                    code="bucket_max_bound",
                    message=f"Размещение в {bucket_id} превышает допустимый предел.",
                    actual=format_money(amount),
                    limit=format_money(bucket.max_allocation),
                )
            )
        if total_cap_frac > 0:
            share = Fraction(amount) / total_cap_frac
            max_share_frac = Fraction(constraints.max_single_bucket_share)
            if share > max_share_frac:
                violations.append(
                    ConstraintViolation(
                        code="concentration_limit",
                        message=f"Доля корзины {bucket_id} превышает лимит концентрации.",
                        actual=_format_fraction_for_violation(share, max_share_frac),
                        limit=str(constraints.max_single_bucket_share),
                    )
                )
        if bucket.is_liquid:
            liquid_reserve += amount
        weighted_risk_num += Fraction(amount) * Fraction(bucket.risk_score)
        weighted_ret_num += Fraction(amount) * Fraction(bucket.expected_annual_return)

    liquid_reserve = liquid_reserve.quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)
    if liquid_reserve < constraints.min_liquidity_reserve:
        violations.append(
            ConstraintViolation(
                code="liquidity_floor",
                message="Ликвидный резерв ниже минимально допустимого порога.",
                actual=format_money(liquid_reserve),
                limit=format_money(constraints.min_liquidity_reserve),
            )
        )

    weighted_risk_frac = (weighted_risk_num / total_cap_frac) if total_cap_frac > 0 else Fraction(0)
    weighted_ret_frac = (weighted_ret_num / total_cap_frac) if total_cap_frac > 0 else Fraction(0)
    weighted_risk = _fraction_to_decimal(weighted_risk_frac, quant=_SCORE_QUANT)
    weighted_ret = _fraction_to_decimal(weighted_ret_frac, quant=_SCORE_QUANT)

    max_portfolio_risk_frac = Fraction(constraints.max_portfolio_risk)
    if weighted_risk_frac > max_portfolio_risk_frac:
        violations.append(
            ConstraintViolation(
                code="risk_limit",
                message="Взвешенный риск портфеля превышает допустимый предел.",
                actual=_format_fraction_for_violation(weighted_risk_frac, max_portfolio_risk_frac),
                limit=str(constraints.max_portfolio_risk),
            )
        )

    horizon_years = Fraction(constraints.horizon_months, 12)
    projected_value_frac = total_cap_frac * (Fraction(1) + weighted_ret_frac * horizon_years)
    projected_value = _fraction_to_decimal(projected_value_frac, quant=_MONEY_QUANT)

    parsed_goals: dict[str, Decimal] = {}
    if goal_allocations is not None:
        for goal_id, raw_goal_amount in goal_allocations.items():
            if goal_id not in goal_map:
                violations.append(
                    ConstraintViolation(
                        code="unknown_goal",
                        message=f"Указана неизвестная цель: {goal_id}.",
                        actual=goal_id,
                        limit="known_goal",
                    )
                )
                continue
            goal_amount = _parse_decimal(raw_goal_amount, field_name=f"goal_allocations[{goal_id}]")
            if goal_amount < _ZERO:
                violations.append(
                    ConstraintViolation(
                        code="negative_goal_allocation",
                        message=f"Отрицательное финансирование цели {goal_id}.",
                        actual=format_money(goal_amount),
                        limit="0.00",
                    )
                )
            parsed_goals[goal_id] = goal_amount

    total_goal_alloc = sum(parsed_goals.values(), _ZERO).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)
    investable_for_goals = max(_ZERO, (request.total_capital - constraints.min_liquidity_reserve))
    if total_goal_alloc > investable_for_goals:
        violations.append(
            ConstraintViolation(
                code="goal_over_allocation",
                message="Суммарное распределение по целям превышает капитал, доступный сверх защищённого резерва.",
                actual=format_money(total_goal_alloc),
                limit=format_money(investable_for_goals),
            )
        )

    # Проверяем доступность капитала к срокам целей с учётом liquidity_days, резерва и более ранних целей.
    deadlines_months = sorted(
        {goal.deadline_months for goal in request.goals if parsed_goals.get(goal.goal_id, _ZERO) > _ZERO}
    )
    for deadline_m in deadlines_months:
        limit_days = _deadline_days(deadline_m)
        cumulative_goal_alloc = sum(
            (parsed_goals.get(goal.goal_id, _ZERO) for goal in request.goals if goal.deadline_months <= deadline_m),
            _ZERO,
        ).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)
        accessible_cap = _accessible_for_goals(request, parsed_allocs, limit_days)
        if cumulative_goal_alloc > accessible_cap:
            violations.append(
                ConstraintViolation(
                    code="goal_liquidity_mismatch",
                    message=(
                        f"К сроку {deadline_m} мес. ({limit_days} дн.) доступно сверх резерва "
                        f"{format_money(accessible_cap)}, но целям назначено {format_money(cumulative_goal_alloc)}."
                    ),
                    actual=format_money(cumulative_goal_alloc),
                    limit=format_money(accessible_cap),
                )
            )

    funded: list[str] = []
    unfunded: list[str] = []
    for goal in request.goals:
        allocated_to_goal = parsed_goals.get(goal.goal_id, _ZERO)
        if goal.deadline_months > constraints.horizon_months and goal.mandatory:
            violations.append(
                ConstraintViolation(
                    code="goal_horizon_mismatch",
                    message=f"Срок обязательной цели {goal.goal_id} выходит за горизонт планирования.",
                    actual=str(goal.deadline_months),
                    limit=str(constraints.horizon_months),
                )
            )
        if goal.max_risk_score is not None and allocated_to_goal > _ZERO:
            goal_risk_limit_frac = Fraction(goal.max_risk_score)
            if weighted_risk_frac > goal_risk_limit_frac:
                violations.append(
                    ConstraintViolation(
                        code="goal_risk_limit",
                        message=f"Риск портфеля превышает предел риска цели {goal.goal_id}.",
                        actual=_format_fraction_for_violation(weighted_risk_frac, goal_risk_limit_frac),
                        limit=str(goal.max_risk_score),
                    )
                )
        if goal.current_amount + allocated_to_goal >= goal.target_amount:
            funded.append(goal.goal_id)
        else:
            unfunded.append(goal.goal_id)
            if goal.mandatory and constraints.require_mandatory_goals_funded:
                violations.append(
                    ConstraintViolation(
                        code="mandatory_goal_unfunded",
                        message=(
                            f"Обязательная цель {goal.goal_id} не обеспечена капиталом "
                            f"(доступно сверх резерва: {format_money(investable_for_goals)})."
                        ),
                        actual=format_money(goal.current_amount + allocated_to_goal),
                        limit=format_money(goal.target_amount),
                    )
                )

    return PlanValidationReport(
        is_feasible=len(violations) == 0,
        violations=tuple(violations),
        total_allocated=total_allocated,
        liquid_reserve=liquid_reserve,
        weighted_risk=weighted_risk,
        weighted_annual_return=weighted_ret,
        projected_horizon_value=projected_value,
        funded_goal_ids=tuple(funded),
        unfunded_goal_ids=tuple(unfunded),
        exact_weighted_risk=weighted_risk_frac,
        exact_weighted_annual_return=weighted_ret_frac,
    )


def _bucket_upper_bound(bucket: AllocationBucket, total_capital: Decimal, max_share: Decimal) -> Decimal:
    """Вычисляет эффективный верхний предел размещения в корзине."""
    share_cap = _floor_money(Fraction(total_capital) * Fraction(max_share))
    if bucket.max_allocation is None:
        return share_cap
    return min(bucket.max_allocation, share_cap)


def _allocate_goals(
    request: OptimizationRequest,
    allocations: Mapping[str, Decimal],
) -> dict[str, Decimal]:
    """Распределяет доступный к сроку капитал по целям без нарушения резерва и конкурирующих сроков."""
    if not request.goals:
        return {}
    investable_total = max(_ZERO, request.total_capital - request.constraints.min_liquidity_reserve)
    deadlines = sorted({goal.deadline_months for goal in request.goals})
    slack_by_deadline: dict[int, Decimal] = {
        deadline_m: min(investable_total, _accessible_for_goals(request, allocations, _deadline_days(deadline_m)))
        for deadline_m in deadlines
    }
    remaining_total = investable_total
    ordered = sorted(
        request.goals,
        key=lambda g: (0 if g.mandatory else 1, -g.priority, g.deadline_months, g.goal_id),
    )
    goal_allocations: dict[str, Decimal] = {}
    for goal in ordered:
        need = goal.remaining_amount
        max_allowed = min(
            remaining_total,
            min(slack_by_deadline[d] for d in deadlines if d >= goal.deadline_months),
        )
        grant = max(_ZERO, min(need, max_allowed)).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)
        goal_allocations[goal.goal_id] = grant
        remaining_total = (remaining_total - grant).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)
        for d in deadlines:
            if d >= goal.deadline_months:
                slack_by_deadline[d] = (slack_by_deadline[d] - grant).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)
    return goal_allocations


def _build_no_action_allocations(request: OptimizationRequest) -> tuple[dict[str, Decimal], dict[str, Decimal]]:
    """Формирует базовый вариант ``no_action`` строго по текущим остаткам без выдумывания вложений."""
    allocations = {bucket.bucket_id: bucket.current_allocation for bucket in request.buckets}
    goal_allocs = {goal.goal_id: _ZERO for goal in request.goals}
    return allocations, goal_allocs


def _build_constrained_allocation(
    request: OptimizationRequest,
    *,
    mode: Literal["conservative", "balanced", "growth_constrained", "goal_first"],
) -> tuple[dict[str, Decimal], dict[str, Decimal]]:
    """Строит детерминированное распределение капитала с учётом ликвидности и риска."""
    total = request.total_capital
    constraints = request.constraints
    allocs: dict[str, Decimal] = {bucket.bucket_id: bucket.min_allocation for bucket in request.buckets}
    caps: dict[str, Decimal] = {
        bucket.bucket_id: _bucket_upper_bound(bucket, total, constraints.max_single_bucket_share)
        for bucket in request.buckets
    }
    remaining = (total - sum(allocs.values(), _ZERO)).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)
    if remaining < _ZERO:
        return allocs, _allocate_goals(request, allocs)

    # Шаг 1: гарантируем ликвидный резерв.
    current_liquid = sum(
        (allocs[b.bucket_id] for b in request.buckets if b.is_liquid),
        _ZERO,
    ).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)
    liquid_need = max(_ZERO, constraints.min_liquidity_reserve - current_liquid)
    liquid_buckets = sorted(
        (b for b in request.buckets if b.is_liquid),
        key=lambda b: (b.risk_score, -b.expected_annual_return, b.bucket_id),
    )
    for bucket in liquid_buckets:
        if liquid_need <= _ZERO or remaining <= _ZERO:
            break
        room = max(_ZERO, caps[bucket.bucket_id] - allocs[bucket.bucket_id])
        add_amount = min(room, liquid_need, remaining).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)
        allocs[bucket.bucket_id] = (allocs[bucket.bucket_id] + add_amount).quantize(
            _MONEY_QUANT, rounding=ROUND_HALF_UP
        )
        liquid_need = (liquid_need - add_amount).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)
        remaining = (remaining - add_amount).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)

    if mode == "conservative":
        ordered = sorted(request.buckets, key=lambda b: (b.risk_score, -b.expected_annual_return, b.bucket_id))
    elif mode == "growth_constrained":
        ordered = sorted(request.buckets, key=lambda b: (-b.expected_annual_return, b.risk_score, b.bucket_id))
    elif mode == "goal_first":
        ordered = sorted(
            request.buckets,
            key=lambda b: (0 if b.is_liquid else 1, b.risk_score, -b.expected_annual_return, b.bucket_id),
        )
    else:
        ordered = sorted(
            request.buckets,
            key=lambda b: (
                -(Fraction(b.expected_annual_return) / (Fraction(1) + Fraction(b.risk_score))),
                b.risk_score,
                b.bucket_id,
            ),
        )

    # Шаг 2: обеспечиваем ликвидность к срокам обязательных целей сверх защищённого резерва.
    risk_budget = Fraction(total) * Fraction(constraints.max_portfolio_risk)
    used_risk = sum(
        (Fraction(allocs[b.bucket_id]) * Fraction(b.risk_score) for b in request.buckets),
        Fraction(0),
    )

    mandatory_goals = [g for g in request.goals if g.mandatory and g.remaining_amount > _ZERO]
    if mandatory_goals and remaining > _ZERO:
        for deadline_m in sorted({g.deadline_months for g in mandatory_goals}):
            if remaining <= _ZERO:
                break
            limit_days = _deadline_days(deadline_m)
            cum_need = sum(
                (g.remaining_amount for g in mandatory_goals if g.deadline_months <= deadline_m),
                _ZERO,
            ).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)
            currently_accessible = _accessible_for_goals(request, allocs, limit_days)
            deficit = max(_ZERO, cum_need - currently_accessible)
            if deficit <= _ZERO:
                continue
            eligible_buckets = sorted(
                (b for b in request.buckets if b.liquidity_days <= limit_days),
                key=lambda b: (b.risk_score, -b.expected_annual_return, b.bucket_id),
            )
            for bucket in eligible_buckets:
                if deficit <= _ZERO or remaining <= _ZERO:
                    break
                room = max(_ZERO, caps[bucket.bucket_id] - allocs[bucket.bucket_id])
                if room <= _ZERO:
                    continue
                risk_frac = Fraction(bucket.risk_score)
                if risk_frac == 0:
                    max_by_risk = remaining
                else:
                    avail_risk = risk_budget - used_risk
                    if avail_risk <= 0:
                        continue
                    max_by_risk = _floor_money(avail_risk / risk_frac)
                add_amount = min(room, remaining, deficit, max_by_risk).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)
                if add_amount <= _ZERO:
                    continue
                allocs[bucket.bucket_id] = (allocs[bucket.bucket_id] + add_amount).quantize(
                    _MONEY_QUANT, rounding=ROUND_HALF_UP
                )
                used_risk += Fraction(add_amount) * risk_frac
                remaining = (remaining - add_amount).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)
                deficit = (deficit - add_amount).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)

    # Шаг 3: распределяем остаток, соблюдая бюджет риска total_capital * max_portfolio_risk.

    for bucket in ordered:
        if remaining <= _ZERO:
            break
        room = max(_ZERO, caps[bucket.bucket_id] - allocs[bucket.bucket_id])
        if room <= _ZERO:
            continue
        risk_frac = Fraction(bucket.risk_score)
        if risk_frac == 0:
            max_by_risk = remaining
        else:
            avail_risk = risk_budget - used_risk
            if avail_risk <= 0:
                continue
            max_by_risk = _floor_money(avail_risk / risk_frac)
        add_amount = min(room, remaining, max_by_risk).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)
        if add_amount <= _ZERO:
            continue
        allocs[bucket.bucket_id] = (allocs[bucket.bucket_id] + add_amount).quantize(
            _MONEY_QUANT, rounding=ROUND_HALF_UP
        )
        used_risk += Fraction(add_amount) * risk_frac
        remaining = (remaining - add_amount).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)

    # Шаг 3: остаток (при наличии) размещаем в минимально рискованные корзины.
    if remaining > _ZERO:
        safest = sorted(request.buckets, key=lambda b: (b.risk_score, b.liquidity_days, b.bucket_id))
        for bucket in safest:
            if remaining <= _ZERO:
                break
            room = max(_ZERO, caps[bucket.bucket_id] - allocs[bucket.bucket_id])
            add_amount = min(room, remaining).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)
            if add_amount > _ZERO:
                allocs[bucket.bucket_id] = (allocs[bucket.bucket_id] + add_amount).quantize(
                    _MONEY_QUANT, rounding=ROUND_HALF_UP
                )
                remaining = (remaining - add_amount).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)

    goal_allocs = _allocate_goals(request, allocs)
    return allocs, goal_allocs


def _compute_utility_fraction(request: OptimizationRequest, validation: PlanValidationReport) -> Fraction:
    """Вычисляет точную неокруглённую оценку полезности допустимого плана."""
    if not validation.is_feasible:
        return Fraction(0)
    total_goals = len(request.goals)
    goal_ratio = Fraction(len(validation.funded_goal_ids), total_goals) if total_goals > 0 else Fraction(1, 1)
    return_component = validation.exact_weighted_annual_return * Fraction(5, 1)
    risk_penalty = validation.exact_weighted_risk * Fraction(4, 10)
    liquidity_bonus = (
        (Fraction(validation.liquid_reserve) / Fraction(request.total_capital)) * Fraction(1, 10)
        if request.total_capital > _ZERO
        else Fraction(0)
    )
    score = goal_ratio * Fraction(5, 10) + return_component - risk_penalty + liquidity_bonus
    return max(Fraction(0), score)


def _compute_utility(request: OptimizationRequest, validation: PlanValidationReport) -> Decimal:
    """Форматирует детерминированную оценку полезности допустимого плана для вывода."""
    return _fraction_to_decimal(_compute_utility_fraction(request, validation), quant=_SCORE_QUANT)


def optimize_financial_plan(request: OptimizationRequest) -> OptimizationResult:
    """Генерирует, независимо проверяет и ранжирует варианты плана, всегда включая ``no_action``.

    Аргументы:
        request: Проверенные исходные данные, цели и жёсткие ограничения.

    Возвращает:
        Результат ``OptimizationResult`` с явной пометкой невыполнимости при противоречивых ограничениях.
    """
    if not request.buckets:
        empty_validation = validate_plan_alternative(request, {}, {})
        no_action = PlanAlternative(
            alternative_id="no_action",
            strategy_kind="no_action",
            title="Сохранить текущее распределение без изменений",
            allocations={},
            goal_allocations={goal.goal_id: _ZERO for goal in request.goals},
            rank=None,
            utility_score=Decimal("0.0000"),
            validation=empty_validation,
            tradeoffs=("Нет доступных корзин размещения; изменения не предлагаются.",),
        )
        return OptimizationResult(
            status="abstained",
            abstention_reason="Отсутствуют доступные корзины размещения для построения плана.",
            currency=request.currency,
            total_capital=request.total_capital,
            recommended_alternative_id=None,
            alternatives=(no_action,),
            infeasible_reasons=("Отсутствуют корзины размещения.",),
        )

    candidates_spec: tuple[tuple[str, StrategyKind, str, tuple[str, ...]], ...] = (
        (
            "no_action",
            "no_action",
            "Сохранить текущее распределение без изменений",
            ("Нулевые издержки ребалансировки.", "Может не покрывать новые цели или порог ликвидности."),
        ),
        (
            "conservative_liquidity",
            "conservative",
            "Консервативный план с приоритетом ликвидности",
            ("Минимальный риск портфеля.", "Потенциально более низкая ожидаемая доходность."),
        ),
        (
            "balanced_allocation",
            "balanced",
            "Сбалансированное распределение доходности и риска",
            ("Соотношение доходности к риску в рамках заданных ограничений.", "Умеренная доля ликвидного резерва."),
        ),
        (
            "growth_constrained",
            "growth_constrained",
            "Максимизация доходности в пределах лимита риска",
            ("Наивысшая ожидаемая доходность в рамках ограничений.", "Ближе к верхней границе допустимого риска."),
        ),
        (
            "goal_first",
            "goal_first",
            "Приоритетное финансирование целей по срокам",
            ("Сначала закрываются обязательные и приоритетные цели.", "Ограниченный потенциал роста сверх целей."),
        ),
    )

    built: list[tuple[PlanAlternative, Fraction]] = []
    for alt_id, kind, title, tradeoffs in candidates_spec:
        alt_tradeoffs = list(tradeoffs)
        if kind == "no_action":
            allocs, goal_allocs = _build_no_action_allocations(request)
            current_sum = sum(allocs.values(), _ZERO).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)
            if current_sum == _ZERO and request.total_capital > _ZERO:
                alt_tradeoffs.append(
                    "Текущие размещения не указаны; базовый вариант сохраняет неразмещённый капитал без изменений."
                )
            elif current_sum < request.total_capital:
                alt_tradeoffs.append(
                    f"Неразмещённый остаток капитала: {format_money(request.total_capital - current_sum)}."
                )
        else:
            allocs, goal_allocs = _build_constrained_allocation(request, mode=kind)
        validation = validate_plan_alternative(request, allocs, goal_allocs)
        exact_utility = _compute_utility_fraction(request, validation)
        utility = _fraction_to_decimal(exact_utility, quant=_SCORE_QUANT)
        built.append(
            (
                PlanAlternative(
                    alternative_id=alt_id,
                    strategy_kind=kind,
                    title=title,
                    allocations=allocs,
                    goal_allocations=goal_allocs,
                    rank=None,
                    utility_score=utility,
                    validation=validation,
                    tradeoffs=tuple(alt_tradeoffs),
                ),
                exact_utility,
            )
        )

    feasible = [(item, util) for item, util in built if item.validation.is_feasible]
    infeasible = [item for item, _ in built if not item.validation.is_feasible]

    feasible_sorted = [
        item
        for item, _ in sorted(
            feasible,
            key=lambda pair: (
                -pair[1],
                pair[0].validation.exact_weighted_risk,
                -pair[0].validation.exact_weighted_annual_return,
                0 if pair[0].alternative_id != "no_action" else 1,
                pair[0].alternative_id,
            ),
        )
    ]

    ranked_feasible = [
        PlanAlternative(
            alternative_id=item.alternative_id,
            strategy_kind=item.strategy_kind,
            title=item.title,
            allocations=item.allocations,
            goal_allocations=item.goal_allocations,
            rank=index,
            utility_score=item.utility_score,
            validation=item.validation,
            tradeoffs=item.tradeoffs,
        )
        for index, item in enumerate(feasible_sorted, start=1)
    ]

    all_alternatives = tuple(ranked_feasible + infeasible)
    infeasible_reasons = tuple(
        dict.fromkeys(
            violation.message
            for alt in infeasible
            for violation in alt.validation.violations
        )
    )

    if not ranked_feasible:
        return OptimizationResult(
            status="infeasible",
            abstention_reason="Ни один вариант плана не удовлетворяет всем заданным ограничениям.",
            currency=request.currency,
            total_capital=request.total_capital,
            recommended_alternative_id=None,
            alternatives=all_alternatives,
            infeasible_reasons=infeasible_reasons,
        )

    return OptimizationResult(
        status="optimized",
        abstention_reason=None,
        currency=request.currency,
        total_capital=request.total_capital,
        recommended_alternative_id=ranked_feasible[0].alternative_id,
        alternatives=all_alternatives,
        infeasible_reasons=infeasible_reasons,
    )
