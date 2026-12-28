"""Ограничивает запросы инвестиционных данных каталогом владельца и выполняет локальные сценарии."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from fractions import Fraction
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from ...shared.models import format_money
from ..supervisor.planning import Read, read_graph

_ZERO = Decimal("0.00")
_MONEY_QUANT = Decimal("0.01")
_SCORE_QUANT = Decimal("0.0001")
_SUPPORTED_INVESTMENT_INTENTS = frozenset(
    {"portfolio_summary", "allocation_breakdown", "concentration_check", "yield_overview"}
)


def build(read: Read) -> Read:
    """Создаёт подграф чтения инвестиционных данных через проверенный коннектор."""
    return read_graph("invest", read)


def _dec(value: object, *, field_name: str, quant: Decimal | None = _MONEY_QUANT) -> Decimal:
    """Преобразует точное значение в ``Decimal``, отклоняя ``float`` и ``bool``."""
    if isinstance(value, (bool, float)) or value is None:
        raise ValueError(f"Поле {field_name} требует Decimal, int или строки без float.")
    if isinstance(value, Decimal):
        dec = value
    elif isinstance(value, int):
        dec = Decimal(value)
    elif isinstance(value, str):
        try:
            dec = Decimal(value.strip())
        except InvalidOperation:
            raise ValueError(f"Поле {field_name} содержит некорректное десятичное число.") from None
    else:
        raise ValueError(f"Поле {field_name} имеет неподдерживаемый тип.")
    if not dec.is_finite():
        raise ValueError(f"Поле {field_name} должно быть конечным числом.")
    return dec.quantize(quant, rounding=ROUND_HALF_UP) if quant is not None else dec


def _frac_to_dec(value: Fraction, *, quant: Decimal = _SCORE_QUANT) -> Decimal:
    """Переводит ``Fraction`` в ``Decimal`` с округлением ROUND_HALF_UP."""
    scaled = value * Fraction(Decimal(1) / quant)
    quotient, remainder = divmod(abs(scaled.numerator), scaled.denominator)
    if remainder * 2 >= scaled.denominator:
        quotient += 1
    if scaled.numerator < 0:
        quotient = -quotient
    return (Decimal(quotient) * quant).quantize(quant, rounding=ROUND_HALF_UP)


def _parse_utc(raw: object) -> datetime | None:
    """Разбирает ISO-отметку времени в UTC."""
    if isinstance(raw, datetime):
        return raw.astimezone(UTC) if raw.tzinfo else raw.replace(tzinfo=UTC)
    if isinstance(raw, str) and raw.strip():
        text = raw.strip()
        if text.endswith("Z"):
            text = f"{text[:-1]}+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return None


def _normalize_restrictions(raw: object) -> tuple[str, ...]:
    """Приводит ограничения по инвестиционной позиции к каноническому кортежу строк."""
    if raw is None:
        return ()
    if isinstance(raw, str):
        text = raw.strip().lower()
        return (text,) if text else ()
    if isinstance(raw, Mapping):
        return tuple(
            f"{str(key).strip().lower()}={str(val).strip().lower()}"
            for key, val in sorted(raw.items(), key=lambda item: str(item[0]))
        )
    if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
        return tuple(sorted(str(item).strip().lower() for item in raw if str(item).strip()))
    return (str(raw).strip().lower(),)


class _ScenarioState(TypedDict, total=False):
    """Хранит параметры инвестиционного сценария внутри несохраняемого графа."""

    intent: str
    dataset: Mapping[str, Any] | None
    tool_available: bool
    as_of: datetime
    max_freshness_hours: int
    require_fresh: bool
    max_concentration_share: Decimal
    currency: str
    outcome: dict[str, Any]


def _run_scenario(state: _ScenarioState) -> _ScenarioState:
    """Выполняет детерминированный расчёт портфеля с проверкой свежести и конфликтов котировок."""
    intent = state["intent"]
    if intent not in _SUPPORTED_INVESTMENT_INTENTS:
        return {
            "outcome": {
                "domain": "invest",
                "intent": intent,
                "status": "abstained",
                "reason": "unsupported_intent",
                "message": f"Намерение {intent!r} не поддерживается доменом инвестиций.",
            }
        }
    if not state["tool_available"]:
        return {
            "outcome": {
                "domain": "invest",
                "intent": intent,
                "status": "abstained",
                "reason": "tool_unavailable",
                "message": "Инвестиционный провайдер недоступен.",
            }
        }
    dataset = state.get("dataset")
    if not isinstance(dataset, Mapping):
        return {
            "outcome": {
                "domain": "invest",
                "intent": intent,
                "status": "abstained",
                "reason": "missing_data",
                "message": "Инвестиционный срез отсутствует.",
            }
        }

    as_of = state["as_of"]
    snapshot_dt = _parse_utc(dataset.get("snapshot_at"))
    freshness_status = "missing"
    if snapshot_dt is not None:
        if snapshot_dt > as_of:
            freshness_status = "future_dated"
        else:
            age_seconds = int((as_of - snapshot_dt).total_seconds())
            freshness_status = "fresh" if age_seconds <= state["max_freshness_hours"] * 3600 else "stale"
    if freshness_status == "future_dated":
        return {
            "outcome": {
                "domain": "invest",
                "intent": intent,
                "status": "abstained",
                "reason": "future_dated",
                "message": "Инвестиционный снимок имеет метку времени в будущем.",
                "freshness_status": freshness_status,
            }
        }
    if state["require_fresh"] and freshness_status != "fresh":
        return {
            "outcome": {
                "domain": "invest",
                "intent": intent,
                "status": "abstained",
                "reason": "stale_data",
                "message": "Оценка инвестиционного портфеля устарела.",
                "freshness_status": freshness_status,
            }
        }

    target_ccy = state["currency"]
    raw_positions = dataset.get("positions")
    if not isinstance(raw_positions, Sequence) or isinstance(raw_positions, (str, bytes)):
        return {
            "outcome": {
                "domain": "invest",
                "intent": intent,
                "status": "abstained",
                "reason": "missing_data",
                "message": "Список инвестиционных позиций отсутствует в срезе.",
                "freshness_status": freshness_status,
            }
        }
    positions: Sequence[Mapping[str, Any]] = raw_positions
    seen: dict[str, tuple[str, dict[str, Any], dict[str, Any]]] = {}
    conflicts: list[dict[str, Any]] = []
    by_class: dict[str, Decimal] = {}
    by_instrument: dict[str, Decimal] = {}
    total_value = _ZERO
    weighted_yield_num = Fraction(0)

    for pos in positions:
        if not isinstance(pos, Mapping):
            continue
        ccy = str(pos.get("currency") or "RUB").strip().upper()
        instrument_id = str(pos.get("instrument_id") or "")
        asset_class = str(pos.get("asset_class") or "other").strip().lower()
        value = _dec(pos.get("market_value", "0.00"), field_name="position.market_value")
        expected_yield = _dec(
            pos.get("expected_annual_yield", "0.0000"),
            field_name="position.expected_annual_yield",
            quant=None,
        )
        expected_yield_exact = Fraction(expected_yield)
        status = str(pos.get("status") or "active").strip().lower()
        restrictions = _normalize_restrictions(pos.get("restrictions"))
        source = str(pos.get("source") or "broker")
        exact_fingerprint: dict[str, Any] = {
            "currency": ccy,
            "asset_class": asset_class,
            "market_value": Fraction(value),
            "expected_annual_yield": expected_yield_exact,
            "status": status,
            "restrictions": restrictions,
        }
        display_fingerprint: dict[str, Any] = {
            "currency": ccy,
            "asset_class": asset_class,
            "market_value": format_money(value),
            "expected_annual_yield": str(expected_yield),
            "status": status,
            "restrictions": list(restrictions),
        }
        if instrument_id:
            prev = seen.get(instrument_id)
            if prev is not None:
                prev_source, prev_exact, prev_display = prev
                if prev_exact != exact_fingerprint:
                    diff_fields = sorted(
                        key for key in exact_fingerprint if prev_exact.get(key) != exact_fingerprint.get(key)
                    )
                    conflicts.append(
                        {
                            "instrument_id": instrument_id,
                            "left_source": prev_source,
                            "right_source": source,
                            "left_value": prev_display["market_value"],
                            "right_value": display_fingerprint["market_value"],
                            "conflicting_fields": diff_fields,
                            "left": prev_display,
                            "right": display_fingerprint,
                        }
                    )
                continue
            seen[instrument_id] = (source, exact_fingerprint, display_fingerprint)
        if ccy != target_ccy:
            continue
        total_value = (total_value + value).quantize(_MONEY_QUANT, ROUND_HALF_UP)
        by_class[asset_class] = (by_class.get(asset_class, _ZERO) + value).quantize(_MONEY_QUANT, ROUND_HALF_UP)
        by_instrument[instrument_id or "unnamed"] = (
            by_instrument.get(instrument_id or "unnamed", _ZERO) + value
        ).quantize(_MONEY_QUANT, ROUND_HALF_UP)
        weighted_yield_num += Fraction(value) * expected_yield_exact

    if conflicts:
        return {
            "outcome": {
                "domain": "invest",
                "intent": intent,
                "status": "conflict",
                "reason": "conflicting_sources",
                "message": "Обнаружены противоречивые параметры одного инструмента из разных источников.",
                "conflicts": conflicts,
                "freshness_status": freshness_status,
            }
        }

    total_frac = Fraction(total_value)
    class_shares = {
        cls: str(_frac_to_dec(Fraction(val) / total_frac)) if total_frac > 0 else "0.0000"
        for cls, val in sorted(by_class.items())
    }
    breached_positions = [
        {
            "instrument_id": inst_id,
            "share": str(_frac_to_dec(Fraction(val) / total_frac)),
            "limit": str(state["max_concentration_share"]),
        }
        for inst_id, val in sorted(by_instrument.items())
        if total_frac > 0 and Fraction(val) / total_frac > Fraction(state["max_concentration_share"])
    ]
    weighted_yield = (
        str(_frac_to_dec(weighted_yield_num / total_frac)) if total_frac > 0 else "0.0000"
    )
    return {
        "outcome": {
            "domain": "invest",
            "intent": intent,
            "status": "verified",
            "reason": None,
            "message": "Инвестиционный сценарий рассчитан без выставления торговых поручений.",
            "data": {
                "currency": target_ccy,
                "freshness_status": freshness_status,
                "total_market_value": format_money(total_value),
                "allocation_by_class": {cls: format_money(val) for cls, val in sorted(by_class.items())},
                "allocation_shares": class_shares,
                "concentration_breaches": breached_positions,
                "weighted_expected_annual_yield": weighted_yield,
            },
        }
    }


def evaluate_investments_scenario(
    intent: str,
    dataset: Mapping[str, Any] | None,
    *,
    tool_available: bool = True,
    as_of: datetime | None = None,
    max_freshness_hours: int = 24,
    require_fresh: bool = True,
    max_concentration_share: Decimal = Decimal("0.4000"),
    currency: str = "RUB",
) -> dict[str, Any]:
    """Запускает локальный граф проверки инвестиционного сценария по фиксированным данным."""
    graph = StateGraph(_ScenarioState)
    graph.add_node("evaluate", _run_scenario)
    graph.add_edge(START, "evaluate")
    graph.add_edge("evaluate", END)
    as_of_utc = (
        as_of.astimezone(UTC) if as_of is not None and as_of.tzinfo else (
            as_of.replace(tzinfo=UTC) if as_of is not None else datetime.now(UTC)
        )
    )
    return graph.compile(checkpointer=False).invoke(
        {
            "intent": intent,
            "dataset": dataset,
            "tool_available": tool_available,
            "as_of": as_of_utc,
            "max_freshness_hours": max_freshness_hours,
            "require_fresh": require_fresh,
            "max_concentration_share": _dec(
                max_concentration_share,
                field_name="max_concentration_share",
                quant=_SCORE_QUANT,
            ),
            "currency": currency.strip().upper(),
        }
    )["outcome"]
