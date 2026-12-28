"""Выполняет детерминированное прогнозирование денежных потоков, остатков и кассовых разрывов."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from fractions import Fraction
from typing import Any, Literal

from ...shared.models import format_money

_ZERO = Decimal("0.00")
_MONEY_QUANT = Decimal("0.01")
_SCORE_QUANT = Decimal("0.0001")
_MAX_HORIZON = 60

ForecastStatus = Literal["forecast_ready", "forecast_abstained"]
FreshnessStatus = Literal["fresh", "stale", "missing", "future_dated"]
CompletenessStatus = Literal["complete", "partial", "insufficient"]
AnomalyDirection = Literal["surge", "drop"]


def _parse_decimal(value: object, *, field_name: str, quant: Decimal | None = _MONEY_QUANT) -> Decimal:
    """Преобразует точное значение в конечный ``Decimal``, отклоняя ``float`` и ``bool``.

    Аргументы:
        value: Исходное значение (``Decimal``, ``int`` или десятичная строка).
        field_name: Имя проверяемого поля для сообщения об ошибке.
        quant: Шаг округления или ``None`` без округления.

    Возвращает:
        Нормализованное конечное значение ``Decimal``.

    Вызывает:
        ValueError: Значение имеет тип ``float``/``bool`` или не является конечным числом.
    """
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
            raise ValueError(f"Поле {field_name} содержит некорректное десятичное число.") from None
    else:
        raise ValueError(f"Поле {field_name} имеет неподдерживаемый тип {type(value).__name__}.")
    if not dec.is_finite():
        raise ValueError(f"Поле {field_name} должно быть конечным числом.")
    return dec.quantize(quant, rounding=ROUND_HALF_UP) if quant is not None else dec


def _fraction_to_decimal(value: Fraction, *, quant: Decimal = _MONEY_QUANT) -> Decimal:
    """Переводит точную дробь ``Fraction`` в ``Decimal`` с заданной точностью."""
    scaled = value * Fraction(Decimal(1) / quant)
    numerator = scaled.numerator
    denominator = scaled.denominator
    quotient, remainder = divmod(abs(numerator), denominator)
    if remainder * 2 >= denominator:
        quotient += 1
    if numerator < 0:
        quotient = -quotient
    return (Decimal(quotient) * quant).quantize(quant, rounding=ROUND_HALF_UP)


def _normalize_utc(value: datetime, *, field_name: str) -> datetime:
    """Приводит отметку времени к часовому поясу UTC."""
    if not isinstance(value, datetime):
        raise ValueError(f"Поле {field_name} должно быть объектом datetime.")
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _parse_iso_utc(raw: object) -> datetime | None:
    """Разбирает ISO-строку или ``datetime`` и переводит в UTC."""
    if isinstance(raw, datetime):
        return _normalize_utc(raw, field_name="timestamp")
    if isinstance(raw, str) and raw.strip():
        text = raw.strip()
        if text.endswith("Z"):
            text = f"{text[:-1]}+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        return _normalize_utc(parsed, field_name="timestamp")
    return None


@dataclass(frozen=True, slots=True)
class CashFlowObservation:
    """Описывает одно подтверждённое наблюдение денежного потока за период."""

    period_label: str
    income: Decimal
    expense: Decimal
    recorded_at: datetime
    currency: str = "RUB"
    source: str = "snapshot"

    def __post_init__(self) -> None:
        """Проверяет неизменяемые поля наблюдения и точность денежных сумм."""
        if not isinstance(self.period_label, str) or not self.period_label.strip():
            raise ValueError("Метка периода наблюдения должна быть непустой строкой.")
        if not isinstance(self.currency, str) or not self.currency.strip():
            raise ValueError("Валюта наблюдения должна быть непустой строкой.")
        income = _parse_decimal(self.income, field_name="income")
        expense = _parse_decimal(self.expense, field_name="expense")
        if income < _ZERO or expense < _ZERO:
            raise ValueError("Поступления и расходы наблюдения не могут быть отрицательными.")
        recorded_at = _normalize_utc(self.recorded_at, field_name="recorded_at")
        object.__setattr__(self, "period_label", self.period_label.strip())
        object.__setattr__(self, "currency", self.currency.strip().upper())
        object.__setattr__(self, "income", income)
        object.__setattr__(self, "expense", expense)
        object.__setattr__(self, "recorded_at", recorded_at)

    @property
    def net_flow(self) -> Decimal:
        """Возвращает чистый денежный поток наблюдения."""
        return (self.income - self.expense).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)


@dataclass(frozen=True, slots=True)
class ForecastRequest:
    """Задаёт параметры детерминированного прогноза денежных потоков и остатков."""

    client_id: str
    currency: str
    current_balance: Decimal
    observations: Sequence[CashFlowObservation]
    horizon_periods: int = 3
    expected_observations: int | None = None
    liquidity_floor: Decimal = _ZERO
    planned_obligations: Mapping[int, Decimal] = field(default_factory=dict)
    as_of: datetime | None = None
    max_freshness_hours: int = 24
    deviation_threshold_ratio: Decimal = Decimal("0.50")
    min_observations: int = 2

    def __post_init__(self) -> None:
        """Проверяет входные ограничения и нормализует точные числовые поля."""
        if not isinstance(self.client_id, str) or not self.client_id.strip():
            raise ValueError("Идентификатор client_id должен быть непустой строкой.")
        if not isinstance(self.currency, str) or not self.currency.strip():
            raise ValueError("Валюта currency должна быть непустой строкой.")
        if isinstance(self.horizon_periods, bool) or not isinstance(self.horizon_periods, int):
            raise ValueError("Горизонт прогноза должен быть целым числом.")
        if self.horizon_periods < 1 or self.horizon_periods > _MAX_HORIZON:
            raise ValueError(f"Горизонт прогноза должен находиться в пределах 1..{_MAX_HORIZON}.")
        if isinstance(self.max_freshness_hours, bool) or not isinstance(self.max_freshness_hours, int):
            raise ValueError("Порог свежести должен быть целым числом часов.")
        if self.max_freshness_hours < 0:
            raise ValueError("Порог свежести не может быть отрицательным.")
        if isinstance(self.min_observations, bool) or not isinstance(self.min_observations, int):
            raise ValueError("Минимум наблюдений должен быть целым числом.")
        if self.min_observations < 1:
            raise ValueError("Минимум наблюдений должен быть не меньше 1.")
        if self.expected_observations is not None:
            if isinstance(self.expected_observations, bool) or not isinstance(self.expected_observations, int):
                raise ValueError("Ожидаемое число наблюдений должно быть целым числом.")
            if self.expected_observations < 1:
                raise ValueError("Ожидаемое число наблюдений должно быть не меньше 1.")
        balance = _parse_decimal(self.current_balance, field_name="current_balance")
        floor = _parse_decimal(self.liquidity_floor, field_name="liquidity_floor")
        if floor < _ZERO:
            raise ValueError("Минимальный резерв ликвидности не может быть отрицательным.")
        ratio = _parse_decimal(
            self.deviation_threshold_ratio,
            field_name="deviation_threshold_ratio",
            quant=_SCORE_QUANT,
        )
        if ratio <= Decimal("0"):
            raise ValueError("Порог отклонения должен быть положительным.")
        normalized_obligations: dict[int, Decimal] = {}
        for period_idx, amount in self.planned_obligations.items():
            if isinstance(period_idx, bool) or not isinstance(period_idx, int) or period_idx < 1:
                raise ValueError("Индекс периода планового обязательства должен быть целым числом >= 1.")
            parsed_amount = _parse_decimal(amount, field_name=f"planned_obligations[{period_idx}]")
            if parsed_amount < _ZERO:
                raise ValueError("Сумма планового обязательства не может быть отрицательной.")
            normalized_obligations[period_idx] = parsed_amount
        as_of_utc = _normalize_utc(self.as_of, field_name="as_of") if self.as_of is not None else datetime.now(UTC)
        object.__setattr__(self, "client_id", self.client_id.strip())
        object.__setattr__(self, "currency", self.currency.strip().upper())
        object.__setattr__(self, "current_balance", balance)
        object.__setattr__(self, "liquidity_floor", floor)
        object.__setattr__(self, "deviation_threshold_ratio", ratio)
        object.__setattr__(self, "planned_obligations", normalized_obligations)
        object.__setattr__(self, "observations", tuple(self.observations))
        object.__setattr__(self, "as_of", as_of_utc)


@dataclass(frozen=True, slots=True)
class ForecastPoint:
    """Хранит прогнозную точку одного периода горизонта."""

    period_index: int
    projected_income: Decimal
    projected_expense: Decimal
    planned_obligation: Decimal
    projected_net_flow: Decimal
    projected_balance: Decimal
    shortfall_amount: Decimal
    below_liquidity_floor: bool

    def to_dict(self) -> dict[str, Any]:
        """Сериализует прогнозную точку в словарь со строковыми денежными суммами."""
        return {
            "period_index": self.period_index,
            "projected_income": format_money(self.projected_income),
            "projected_expense": format_money(self.projected_expense),
            "planned_obligation": format_money(self.planned_obligation),
            "projected_net_flow": format_money(self.projected_net_flow),
            "projected_balance": format_money(self.projected_balance),
            "shortfall_amount": format_money(self.shortfall_amount),
            "below_liquidity_floor": self.below_liquidity_floor,
        }


@dataclass(frozen=True, slots=True)
class DeviationAnomaly:
    """Фиксирует значимое отклонение наблюдаемого чистого потока от базового уровня."""

    period_label: str
    observed_net_flow: Decimal
    baseline_net_flow: Decimal
    deviation_amount: Decimal
    deviation_ratio: Decimal | None
    direction: AnomalyDirection

    def to_dict(self) -> dict[str, Any]:
        """Сериализует зафиксированную аномалию в словарь без float."""
        return {
            "period_label": self.period_label,
            "observed_net_flow": format_money(self.observed_net_flow),
            "baseline_net_flow": format_money(self.baseline_net_flow),
            "deviation_amount": format_money(self.deviation_amount),
            "deviation_ratio": str(self.deviation_ratio) if self.deviation_ratio is not None else None,
            "direction": self.direction,
        }


@dataclass(frozen=True, slots=True)
class ForecastResult:
    """Содержит итог детерминированного прогноза, полноту данных, свежесть и аномалии."""

    status: ForecastStatus
    abstention_reason: str | None
    currency: str
    as_of: str
    latest_snapshot_at: str | None
    freshness_status: FreshnessStatus
    age_hours: Decimal | None
    completeness_status: CompletenessStatus
    completeness_ratio: Decimal
    observed_periods: int
    expected_periods: int
    confidence_score: Decimal
    baseline_income: Decimal
    baseline_expense: Decimal
    baseline_net_flow: Decimal
    points: tuple[ForecastPoint, ...]
    shortfall_detected: bool
    first_shortfall_period: int | None
    max_shortfall_amount: Decimal
    anomalies: tuple[DeviationAnomaly, ...]
    assumptions: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Сериализует прогноз в JSON-совместимый словарь с точными строками Decimal."""
        return {
            "status": self.status,
            "abstention_reason": self.abstention_reason,
            "currency": self.currency,
            "as_of": self.as_of,
            "latest_snapshot_at": self.latest_snapshot_at,
            "freshness_status": self.freshness_status,
            "age_hours": str(self.age_hours) if self.age_hours is not None else None,
            "completeness_status": self.completeness_status,
            "completeness_ratio": str(self.completeness_ratio),
            "observed_periods": self.observed_periods,
            "expected_periods": self.expected_periods,
            "confidence_score": str(self.confidence_score),
            "baseline_income": format_money(self.baseline_income),
            "baseline_expense": format_money(self.baseline_expense),
            "baseline_net_flow": format_money(self.baseline_net_flow),
            "points": [point.to_dict() for point in self.points],
            "shortfall_detected": self.shortfall_detected,
            "first_shortfall_period": self.first_shortfall_period,
            "max_shortfall_amount": format_money(self.max_shortfall_amount),
            "anomalies": [anomaly.to_dict() for anomaly in self.anomalies],
            "assumptions": list(self.assumptions),
        }


def _compute_freshness(
    observations: Sequence[CashFlowObservation],
    *,
    as_of: datetime,
    max_freshness_hours: int,
) -> tuple[datetime | None, FreshnessStatus, Decimal | None]:
    """Оценивает актуальность самого свежего наблюдения относительно ``as_of``."""
    if not observations:
        return None, "missing", None
    latest = max(item.recorded_at for item in observations)
    if latest > as_of:
        return latest, "future_dated", None
    delta_seconds = int((as_of - latest).total_seconds())
    age_fraction = Fraction(delta_seconds, 3600)
    age_hours = _fraction_to_decimal(age_fraction, quant=_MONEY_QUANT)
    status: FreshnessStatus = "fresh" if age_fraction <= Fraction(max_freshness_hours, 1) else "stale"
    return latest, status, age_hours


def _median_fraction(values: Sequence[Fraction]) -> Fraction:
    """Возвращает точную медиану последовательности дробей ``Fraction``."""
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2 == 1:
        return ordered[mid]
    return (ordered[mid - 1] + ordered[mid]) / Fraction(2, 1)


def _detect_anomalies(
    observations: Sequence[CashFlowObservation],
    *,
    baseline_net: Fraction,
    threshold_ratio: Decimal,
) -> tuple[DeviationAnomaly, ...]:
    """Выявляет наблюдения, отклоняющиеся от робастного (медианного) уровня чистого потока."""
    if len(observations) < 2:
        return ()
    flows = [Fraction(obs.net_flow) for obs in observations]
    reference = _median_fraction(flows) if len(observations) >= 3 else baseline_net
    reference_dec = _fraction_to_decimal(reference, quant=_MONEY_QUANT)
    abs_devs = [abs(flow - reference) for flow in flows]
    mean_abs_dev = sum(abs_devs, Fraction(0)) / Fraction(len(abs_devs))
    threshold_fraction = Fraction(threshold_ratio)
    anomalies: list[DeviationAnomaly] = []
    for obs, flow in zip(observations, flows):
        diff = flow - reference
        abs_diff = abs(diff)
        if abs_diff == 0:
            continue
        if reference != 0:
            ratio_frac = abs_diff / abs(reference)
            is_anomalous = ratio_frac >= threshold_fraction
            ratio_dec: Decimal | None = _fraction_to_decimal(ratio_frac, quant=_SCORE_QUANT)
        elif mean_abs_dev != 0:
            ratio_frac = abs_diff / mean_abs_dev
            is_anomalous = ratio_frac >= (Fraction(1) + threshold_fraction)
            ratio_dec = _fraction_to_decimal(ratio_frac, quant=_SCORE_QUANT)
        else:
            is_anomalous = False
            ratio_dec = None
        if is_anomalous:
            anomalies.append(
                DeviationAnomaly(
                    period_label=obs.period_label,
                    observed_net_flow=obs.net_flow,
                    baseline_net_flow=reference_dec,
                    deviation_amount=_fraction_to_decimal(diff, quant=_MONEY_QUANT),
                    deviation_ratio=ratio_dec,
                    direction="surge" if diff > 0 else "drop",
                )
            )
    return tuple(anomalies)


def _compute_confidence(
    *,
    completeness_ratio: Fraction,
    freshness_status: FreshnessStatus,
    observed_periods: int,
    anomaly_count: int,
) -> Decimal:
    """Рассчитывает детерминированную оценку уверенности прогноза в диапазоне ``[0, 1]``."""
    if observed_periods <= 0 or freshness_status in ("missing", "future_dated"):
        return Decimal("0.0000")
    depth_factor = min(Fraction(observed_periods, 6), Fraction(1, 1))
    freshness_factor = Fraction(1, 1) if freshness_status == "fresh" else Fraction(6, 10)
    anomaly_share = Fraction(anomaly_count, observed_periods)
    stability_factor = max(Fraction(3, 10), Fraction(1, 1) - anomaly_share * Fraction(1, 2))
    raw_score = (
        completeness_ratio * Fraction(4, 10)
        + depth_factor * Fraction(2, 10)
        + freshness_factor * Fraction(2, 10)
        + stability_factor * Fraction(2, 10)
    )
    clamped = max(Fraction(0, 1), min(Fraction(1, 1), raw_score))
    return _fraction_to_decimal(clamped, quant=_SCORE_QUANT)


def build_cashflow_forecast(request: ForecastRequest) -> ForecastResult:
    """Строит детерминированный прогноз потоков, остатков, кассовых разрывов и аномалий.

    Аргументы:
        request: Проверенные параметры прогноза и набор наблюдений.

    Возвращает:
        Итог прогноза с оценкой уверенности, полноты, свежести и выявленными отклонениями.
    """
    as_of = request.as_of or datetime.now(UTC)
    matching = [obs for obs in request.observations if obs.currency == request.currency]
    observed_count = len(matching)
    expected_count = request.expected_observations if request.expected_observations is not None else max(
        observed_count, request.min_observations
    )
    completeness_frac = (
        min(Fraction(observed_count, expected_count), Fraction(1, 1)) if expected_count > 0 else Fraction(0, 1)
    )
    completeness_ratio = _fraction_to_decimal(completeness_frac, quant=_SCORE_QUANT)
    latest_dt, freshness_status, age_hours = _compute_freshness(
        matching,
        as_of=as_of,
        max_freshness_hours=request.max_freshness_hours,
    )

    if freshness_status == "future_dated":
        completeness_status_future: CompletenessStatus = (
            "insufficient"
            if observed_count < request.min_observations
            else ("complete" if completeness_frac == Fraction(1, 1) else "partial")
        )
        return ForecastResult(
            status="forecast_abstained",
            abstention_reason="Обнаружены наблюдения с меткой времени в будущем относительно as_of.",
            currency=request.currency,
            as_of=as_of.isoformat(),
            latest_snapshot_at=latest_dt.isoformat() if latest_dt is not None else None,
            freshness_status="future_dated",
            age_hours=None,
            completeness_status=completeness_status_future,
            completeness_ratio=completeness_ratio,
            observed_periods=observed_count,
            expected_periods=expected_count,
            confidence_score=Decimal("0.0000"),
            baseline_income=_ZERO,
            baseline_expense=_ZERO,
            baseline_net_flow=_ZERO,
            points=(),
            shortfall_detected=request.current_balance < request.liquidity_floor,
            first_shortfall_period=0 if request.current_balance < request.liquidity_floor else None,
            max_shortfall_amount=max(_ZERO, request.liquidity_floor - request.current_balance),
            anomalies=(),
            assumptions=("Прогноз не построен из-за снимков с датой в будущем.",),
        )

    if observed_count < request.min_observations:
        return ForecastResult(
            status="forecast_abstained",
            abstention_reason=(
                f"Недостаточно наблюдений для прогноза: получено {observed_count}, "
                f"требуется не менее {request.min_observations}."
            ),
            currency=request.currency,
            as_of=as_of.isoformat(),
            latest_snapshot_at=latest_dt.isoformat() if latest_dt is not None else None,
            freshness_status=freshness_status,
            age_hours=age_hours,
            completeness_status="insufficient",
            completeness_ratio=completeness_ratio,
            observed_periods=observed_count,
            expected_periods=expected_count,
            confidence_score=Decimal("0.0000"),
            baseline_income=_ZERO,
            baseline_expense=_ZERO,
            baseline_net_flow=_ZERO,
            points=(),
            shortfall_detected=request.current_balance < request.liquidity_floor,
            first_shortfall_period=0 if request.current_balance < request.liquidity_floor else None,
            max_shortfall_amount=max(_ZERO, request.liquidity_floor - request.current_balance),
            anomalies=(),
            assumptions=("Прогноз не построен из-за нехватки исторических наблюдений.",),
        )

    completeness_status: CompletenessStatus = "complete" if completeness_frac == Fraction(1, 1) else "partial"
    count_frac = Fraction(observed_count, 1)
    baseline_income_frac = sum((Fraction(obs.income) for obs in matching), Fraction(0)) / count_frac
    baseline_expense_frac = sum((Fraction(obs.expense) for obs in matching), Fraction(0)) / count_frac
    baseline_net_frac = baseline_income_frac - baseline_expense_frac

    baseline_income = _fraction_to_decimal(baseline_income_frac, quant=_MONEY_QUANT)
    baseline_expense = _fraction_to_decimal(baseline_expense_frac, quant=_MONEY_QUANT)
    baseline_net = _fraction_to_decimal(baseline_net_frac, quant=_MONEY_QUANT)

    anomalies = _detect_anomalies(
        matching,
        baseline_net=baseline_net_frac,
        threshold_ratio=request.deviation_threshold_ratio,
    )

    points: list[ForecastPoint] = []
    running_balance = Fraction(request.current_balance)
    floor_frac = Fraction(request.liquidity_floor)
    first_shortfall_period: int | None = None
    max_shortfall = _ZERO

    for idx in range(1, request.horizon_periods + 1):
        obligation = request.planned_obligations.get(idx, _ZERO)
        period_net_frac = baseline_net_frac - Fraction(obligation)
        running_balance += period_net_frac
        projected_balance = _fraction_to_decimal(running_balance, quant=_MONEY_QUANT)
        projected_net = _fraction_to_decimal(period_net_frac, quant=_MONEY_QUANT)
        below_floor = running_balance < floor_frac
        shortfall_amount = (
            _fraction_to_decimal(floor_frac - running_balance, quant=_MONEY_QUANT) if below_floor else _ZERO
        )
        if below_floor and first_shortfall_period is None:
            first_shortfall_period = idx
        if shortfall_amount > max_shortfall:
            max_shortfall = shortfall_amount
        points.append(
            ForecastPoint(
                period_index=idx,
                projected_income=baseline_income,
                projected_expense=baseline_expense,
                planned_obligation=obligation,
                projected_net_flow=projected_net,
                projected_balance=projected_balance,
                shortfall_amount=shortfall_amount,
                below_liquidity_floor=below_floor,
            )
        )

    confidence = _compute_confidence(
        completeness_ratio=completeness_frac,
        freshness_status=freshness_status,
        observed_periods=observed_count,
        anomaly_count=len(anomalies),
    )

    assumptions: list[str] = [
        "Расчёт выполнен локально без внешних запросов и без изменения счетов.",
        "Базовый поток рассчитан как точное среднее по подтверждённым наблюдениям выбранной валюты.",
    ]
    if freshness_status == "stale":
        assumptions.append("Последнее наблюдение старше порога свежести; уверенность прогноза снижена.")
    if completeness_status == "partial":
        assumptions.append("Набор исторических периодов неполный; часть периодов отсутствует.")
    if anomalies:
        assumptions.append(f"Выявлено значимых отклонений в истории: {len(anomalies)}.")

    return ForecastResult(
        status="forecast_ready",
        abstention_reason=None,
        currency=request.currency,
        as_of=as_of.isoformat(),
        latest_snapshot_at=latest_dt.isoformat() if latest_dt is not None else None,
        freshness_status=freshness_status,
        age_hours=age_hours,
        completeness_status=completeness_status,
        completeness_ratio=completeness_ratio,
        observed_periods=observed_count,
        expected_periods=expected_count,
        confidence_score=confidence,
        baseline_income=baseline_income,
        baseline_expense=baseline_expense,
        baseline_net_flow=baseline_net,
        points=tuple(points),
        shortfall_detected=first_shortfall_period is not None,
        first_shortfall_period=first_shortfall_period,
        max_shortfall_amount=max_shortfall,
        anomalies=anomalies,
        assumptions=tuple(assumptions),
    )


_COMPLETED_TX_STATUSES = frozenset({"completed", "succeeded", "posted", "settled"})


def _is_eligible_transaction(tx: Mapping[str, Any]) -> bool:
    """Отбирает только завершённые операции, исключая отклонённые, отменённые и неуспешные."""
    raw_status = tx.get("status")
    if raw_status is None:
        return True
    status = str(raw_status).strip().lower()
    if not status:
        return True
    return status in _COMPLETED_TX_STATUSES


def _transaction_period_label(tx: Mapping[str, Any], *, fallback_label: str) -> str:
    """Определяет метку периода транзакции по её дате или метке снимка."""
    explicit = tx.get("period_label")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    for field_name in ("date", "timestamp", "occurred_at", "recorded_at"):
        raw_val = tx.get(field_name)
        if isinstance(raw_val, str) and len(raw_val.strip()) >= 10:
            candidate = raw_val.strip()[:10]
            if _parse_iso_utc(candidate) is not None:
                return candidate
        parsed = _parse_iso_utc(raw_val)
        if parsed is not None:
            return parsed.date().isoformat()
    return fallback_label


def forecast_from_snapshots(
    snapshots: Sequence[Mapping[str, Any]],
    *,
    client_id: str,
    currency: str = "RUB",
    horizon_periods: int = 3,
    liquidity_floor: Decimal = _ZERO,
    planned_obligations: Mapping[int, Decimal] | None = None,
    as_of: datetime | None = None,
    max_freshness_hours: int = 24,
    expected_observations: int | None = None,
    min_observations: int = 2,
) -> ForecastResult:
    """Извлекает остаток и наблюдения потоков из сохранённых снимков и строит прогноз.

    Аргументы:
        snapshots: Последовательность сохранённых снимков аналитики.
        client_id: Идентификатор владельца.
        currency: Целевая валюта расчёта.
        horizon_periods: Число прогнозных периодов.
        liquidity_floor: Минимальный допустимый остаток.
        planned_obligations: Дополнительные плановые списания по номеру периода.
        as_of: Опорная метка времени в UTC.
        max_freshness_hours: Допустимый возраст последнего снимка в часах.
        expected_observations: Ожидаемое число периодов для оценки полноты.
        min_observations: Минимальное число наблюдений для построения прогноза.

    Возвращает:
        Результат ``ForecastResult`` с явным отказом при нехватке данных.
    """
    target_currency = currency.strip().upper()
    target_client_id = client_id.strip()
    as_of_utc = _normalize_utc(as_of, field_name="as_of") if as_of is not None else datetime.now(UTC)

    # Нормализуем и сортируем снимки детерминированно для независимости от порядка входа.
    parsed_snaps: list[tuple[datetime, str, str, Mapping[str, Any], Mapping[str, Any]]] = []
    for snap in snapshots:
        if not isinstance(snap, Mapping):
            continue
        snap_owner = snap.get("client_id")
        if snap_owner is not None and str(snap_owner).strip() != target_client_id:
            continue
        captured_at = _parse_iso_utc(snap.get("captured_at")) or _parse_iso_utc(snap.get("snapshot_at"))
        payload = snap.get("payload")
        if not isinstance(payload, Mapping) or captured_at is None:
            continue
        payload_owner = payload.get("client_id")
        if payload_owner is not None and str(payload_owner).strip() != target_client_id:
            continue
        conn_id = str(snap.get("connection_id") or "").strip()
        period_hint = str(snap.get("period_label") or "").strip()
        parsed_snaps.append((captured_at, conn_id, period_hint, snap, payload))

    parsed_snaps.sort(key=lambda item: (item[0], item[1], item[2]))

    future_snaps = [item[0] for item in parsed_snaps if item[0] > as_of_utc]
    if future_snaps:
        latest_future = max(future_snaps)
        expected_count = expected_observations if expected_observations is not None else min_observations
        return ForecastResult(
            status="forecast_abstained",
            abstention_reason="Обнаружены снимки с меткой времени в будущем относительно as_of.",
            currency=target_currency,
            as_of=as_of_utc.isoformat(),
            latest_snapshot_at=latest_future.isoformat(),
            freshness_status="future_dated",
            age_hours=None,
            completeness_status="insufficient",
            completeness_ratio=Decimal("0.0000"),
            observed_periods=0,
            expected_periods=expected_count,
            confidence_score=Decimal("0.0000"),
            baseline_income=_ZERO,
            baseline_expense=_ZERO,
            baseline_net_flow=_ZERO,
            points=(),
            shortfall_detected=False,
            first_shortfall_period=None,
            max_shortfall_amount=_ZERO,
            anomalies=(),
            assumptions=("Прогноз не построен из-за снимков с датой в будущем.",),
        )

    # 1. Агрегируем актуальные остатки независимо по каждому счёту и подключению.
    latest_identified_accounts: dict[tuple[str, str], tuple[datetime, set[Decimal]]] = {}
    latest_anonymous_by_conn: dict[str, tuple[datetime, set[Decimal]]] = {}

    # 2. Собираем наблюдения cashflow_observations и дедуплицированные транзакции.
    seen_cashflow_keys: set[tuple[str, str, datetime, Decimal, Decimal]] = set()
    explicit_observations: list[CashFlowObservation] = []
    seen_tx_ids: set[tuple[str, str]] = set()
    seen_anonymous_tx_snaps: set[tuple[str, datetime, str]] = set()
    tx_period_totals: dict[str, tuple[Decimal, Decimal, datetime]] = {}

    for captured_at, conn_id, period_hint, _snap, payload in parsed_snaps:
        accounts = payload.get("accounts")
        if isinstance(accounts, Sequence) and not isinstance(accounts, (str, bytes)):
            anon_sum = _ZERO
            has_anon = False
            for account in accounts:
                if not isinstance(account, Mapping):
                    continue
                acc_owner = account.get("client_id")
                if acc_owner is not None and str(acc_owner).strip() != target_client_id:
                    continue
                if str(account.get("currency") or "").strip().upper() != target_currency:
                    continue
                bal = _parse_decimal(account.get("balance", "0.00"), field_name="account.balance")
                raw_acc_id = account.get("account_id") or account.get("id") or account.get("account_number")
                if raw_acc_id is not None and str(raw_acc_id).strip():
                    acc_key = (conn_id, str(raw_acc_id).strip())
                    prev_acc = latest_identified_accounts.get(acc_key)
                    if prev_acc is None or captured_at > prev_acc[0]:
                        latest_identified_accounts[acc_key] = (captured_at, {bal})
                    elif captured_at == prev_acc[0]:
                        prev_acc[1].add(bal)
                else:
                    anon_sum = (anon_sum + bal).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)
                    has_anon = True
            if has_anon:
                prev_conn = latest_anonymous_by_conn.get(conn_id)
                if prev_conn is None or captured_at > prev_conn[0]:
                    latest_anonymous_by_conn[conn_id] = (captured_at, {anon_sum})
                elif captured_at == prev_conn[0]:
                    prev_conn[1].add(anon_sum)

        cashflow_rows = payload.get("cashflow_observations")
        if isinstance(cashflow_rows, Sequence) and not isinstance(cashflow_rows, (str, bytes)):
            for row in cashflow_rows:
                if not isinstance(row, Mapping):
                    continue
                row_owner = row.get("client_id")
                if row_owner is not None and str(row_owner).strip() != target_client_id:
                    continue
                row_currency = str(row.get("currency") or target_currency).strip().upper()
                if row_currency != target_currency:
                    continue
                row_dt = _parse_iso_utc(row.get("recorded_at")) or captured_at
                raw_label = row.get("period_label")
                label = (
                    raw_label.strip()
                    if isinstance(raw_label, str) and raw_label.strip()
                    else (period_hint or row_dt.isoformat())
                )
                row_income = _parse_decimal(row.get("income", "0.00"), field_name="cashflow.income")
                row_expense = _parse_decimal(row.get("expense", "0.00"), field_name="cashflow.expense")
                source = conn_id or "snapshot"
                dedup_key = (source, label, row_dt, row_income, row_expense)
                if dedup_key in seen_cashflow_keys:
                    continue
                seen_cashflow_keys.add(dedup_key)
                explicit_observations.append(
                    CashFlowObservation(
                        period_label=label,
                        income=row_income,
                        expense=row_expense,
                        recorded_at=row_dt,
                        currency=row_currency,
                        source=source,
                    )
                )
            continue

        txs = payload.get("transactions")
        if isinstance(txs, Sequence) and not isinstance(txs, (str, bytes)):
            fallback_period = period_hint or captured_at.date().isoformat()
            anon_snap_key = (conn_id, captured_at, fallback_period)
            skip_anonymous_txs = anon_snap_key in seen_anonymous_tx_snaps
            seen_anonymous_tx_snaps.add(anon_snap_key)

            for tx in txs:
                if not isinstance(tx, Mapping):
                    continue
                tx_owner = tx.get("client_id")
                if tx_owner is not None and str(tx_owner).strip() != target_client_id:
                    continue
                if str(tx.get("currency") or "").strip().upper() != target_currency:
                    continue
                if not _is_eligible_transaction(tx):
                    continue
                raw_tx_id = tx.get("id") or tx.get("transaction_id") or tx.get("tx_id") or tx.get("idempotency_key")
                if raw_tx_id is not None and str(raw_tx_id).strip():
                    tx_key = (conn_id, str(raw_tx_id).strip())
                    if tx_key in seen_tx_ids:
                        continue
                    seen_tx_ids.add(tx_key)
                elif skip_anonymous_txs:
                    continue

                amount = _parse_decimal(tx.get("amount", "0.00"), field_name="transaction.amount")
                direction = str(tx.get("direction") or "").strip().lower()
                add_income = _ZERO
                add_expense = _ZERO
                if direction in ("in", "credit", "income") or (not direction and amount > _ZERO):
                    add_income = abs(amount)
                elif direction in ("out", "debit", "expense") or (not direction and amount < _ZERO):
                    add_expense = abs(amount)
                else:
                    continue

                period_label = _transaction_period_label(tx, fallback_label=fallback_period)
                prev_inc, prev_exp, prev_dt = tx_period_totals.get(period_label, (_ZERO, _ZERO, captured_at))
                tx_period_totals[period_label] = (
                    (prev_inc + add_income).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP),
                    (prev_exp + add_expense).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP),
                    max(prev_dt, captured_at),
                )

    observations: list[CashFlowObservation] = sorted(
        explicit_observations,
        key=lambda obs: (obs.period_label, obs.recorded_at, obs.source, obs.income, obs.expense),
    )
    for period_label, (inc, exp, rec_dt) in sorted(tx_period_totals.items()):
        observations.append(
            CashFlowObservation(
                period_label=period_label,
                income=inc,
                expense=exp,
                recorded_at=rec_dt,
                currency=target_currency,
                source="reconciled_snapshots",
            )
        )

    balance_conflicts: list[str] = []
    for (c_id, acc_id), (_ts, balances) in sorted(latest_identified_accounts.items()):
        if len(balances) > 1:
            formatted = ", ".join(format_money(val) for val in sorted(balances))
            balance_conflicts.append(f"{c_id or 'default'}/{acc_id}: [{formatted}]")
    for c_id, (_ts, balances) in sorted(latest_anonymous_by_conn.items()):
        if len(balances) > 1:
            formatted = ", ".join(format_money(val) for val in sorted(balances))
            balance_conflicts.append(f"{c_id or 'default'}/anonymous: [{formatted}]")

    if balance_conflicts:
        observed_count = len(observations)
        expected_count = (
            expected_observations
            if expected_observations is not None
            else max(observed_count, min_observations)
        )
        completeness_frac = (
            min(Fraction(observed_count, expected_count), Fraction(1, 1)) if expected_count > 0 else Fraction(0, 1)
        )
        completeness_ratio = _fraction_to_decimal(completeness_frac, quant=_SCORE_QUANT)
        completeness_status: CompletenessStatus = (
            "insufficient"
            if observed_count < min_observations
            else ("complete" if completeness_frac == Fraction(1, 1) else "partial")
        )
        latest_dt, freshness_status, age_hours = _compute_freshness(
            observations,
            as_of=as_of_utc,
            max_freshness_hours=max_freshness_hours,
        )
        return ForecastResult(
            status="forecast_abstained",
            abstention_reason=(
                "Обнаружен конфликт остатков в снимках с одинаковой меткой времени: "
                + "; ".join(balance_conflicts)
            ),
            currency=target_currency,
            as_of=as_of_utc.isoformat(),
            latest_snapshot_at=latest_dt.isoformat() if latest_dt is not None else None,
            freshness_status=freshness_status,
            age_hours=age_hours,
            completeness_status=completeness_status,
            completeness_ratio=completeness_ratio,
            observed_periods=observed_count,
            expected_periods=expected_count,
            confidence_score=Decimal("0.0000"),
            baseline_income=_ZERO,
            baseline_expense=_ZERO,
            baseline_net_flow=_ZERO,
            points=(),
            shortfall_detected=False,
            first_shortfall_period=None,
            max_shortfall_amount=_ZERO,
            anomalies=(),
            assumptions=("Прогноз не построен из-за конфликта остатков в снимках с одинаковой меткой времени.",),
        )

    current_balance = (
        sum((next(iter(bals)) for _, bals in latest_identified_accounts.values()), _ZERO)
        + sum((next(iter(bals)) for _, bals in latest_anonymous_by_conn.values()), _ZERO)
    ).quantize(_MONEY_QUANT, rounding=ROUND_HALF_UP)

    request = ForecastRequest(
        client_id=target_client_id,
        currency=target_currency,
        current_balance=current_balance,
        observations=observations,
        horizon_periods=horizon_periods,
        expected_observations=expected_observations,
        liquidity_floor=liquidity_floor,
        planned_obligations=planned_obligations or {},
        as_of=as_of_utc,
        max_freshness_hours=max_freshness_hours,
        min_observations=min_observations,
    )
    return build_cashflow_forecast(request)
