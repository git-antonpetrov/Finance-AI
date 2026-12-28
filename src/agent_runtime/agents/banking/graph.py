"""Ограничивает запросы банковских данных каталогом владельца и выполняет локальные сценарии чтения."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from ...shared.models import format_money
from ..supervisor.planning import Read, read_graph

_ZERO = Decimal("0.00")
_QUANT = Decimal("0.01")
_SUPPORTED_BANKING_INTENTS = frozenset(
    {"balance_summary", "cashflow_overview", "liquidity_check", "account_restrictions"}
)
_COMPLETED_TX_STATUSES = frozenset({"completed", "succeeded", "posted", "settled"})


def _is_eligible_transaction(tx: Mapping[str, Any]) -> bool:
    """Отбирает только завершённые банковские операции, исключая неуспешные и ожидающие."""
    raw_status = tx.get("status")
    if raw_status is None:
        return True
    status = str(raw_status).strip().lower()
    if not status:
        return True
    return status in _COMPLETED_TX_STATUSES


def build(read: Read) -> Read:
    """Создаёт подграф чтения банковских данных через проверенный коннектор."""
    return read_graph("bank", read)


def _money(value: object, *, field_name: str) -> Decimal:
    """Преобразует точную денежную сумму в ``Decimal``, отклоняя ``float`` и ``bool``."""
    if isinstance(value, (bool, float)) or value is None:
        raise ValueError(f"Поле {field_name} должно быть Decimal, int или строкой без float.")
    if isinstance(value, Decimal):
        dec = value
    elif isinstance(value, int):
        dec = Decimal(value)
    elif isinstance(value, str):
        try:
            dec = Decimal(value.strip())
        except InvalidOperation:
            raise ValueError(f"Поле {field_name} содержит некорректную сумму.") from None
    else:
        raise ValueError(f"Поле {field_name} имеет неподдерживаемый тип.")
    if not dec.is_finite():
        raise ValueError(f"Поле {field_name} должно быть конечным числом.")
    return dec.quantize(_QUANT, rounding=ROUND_HALF_UP)


def _parse_utc(raw: object) -> datetime | None:
    """Разбирает отметку времени в часовой пояс UTC."""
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
    """Приводит ограничения счёта к каноническому отсортированному кортежу строк."""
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
    """Передаёт параметры банковского сценария внутри локального графа."""

    intent: str
    dataset: Mapping[str, Any] | None
    tool_available: bool
    as_of: datetime
    max_freshness_hours: int
    require_fresh: bool
    liquidity_floor: Decimal
    currency: str
    outcome: dict[str, Any]


def _run_scenario(state: _ScenarioState) -> _ScenarioState:
    """Оценивает банковское намерение по фиксированным данным с проверкой свежести и конфликтов."""
    intent = state["intent"]
    if intent not in _SUPPORTED_BANKING_INTENTS:
        return {
            "outcome": {
                "domain": "bank",
                "intent": intent,
                "status": "abstained",
                "reason": "unsupported_intent",
                "message": f"Намерение {intent!r} не поддерживается банковским доменом.",
            }
        }
    if not state["tool_available"]:
        return {
            "outcome": {
                "domain": "bank",
                "intent": intent,
                "status": "abstained",
                "reason": "tool_unavailable",
                "message": "Банковский коннектор недоступен.",
            }
        }
    dataset = state.get("dataset")
    if not isinstance(dataset, Mapping):
        return {
            "outcome": {
                "domain": "bank",
                "intent": intent,
                "status": "abstained",
                "reason": "missing_data",
                "message": "Банковский срез отсутствует.",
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
                "domain": "bank",
                "intent": intent,
                "status": "abstained",
                "reason": "future_dated",
                "message": "Банковский снимок имеет метку времени в будущем.",
                "freshness_status": freshness_status,
            }
        }
    if state["require_fresh"] and freshness_status != "fresh":
        return {
            "outcome": {
                "domain": "bank",
                "intent": intent,
                "status": "abstained",
                "reason": "stale_data",
                "message": "Банковский снимок устарел или не содержит метки времени.",
                "freshness_status": freshness_status,
            }
        }

    raw_accounts = dataset.get("accounts")
    if not isinstance(raw_accounts, Sequence) or isinstance(raw_accounts, (str, bytes)):
        return {
            "outcome": {
                "domain": "bank",
                "intent": intent,
                "status": "abstained",
                "reason": "missing_data",
                "message": "Список банковских счетов отсутствует в срезе.",
                "freshness_status": freshness_status,
            }
        }
    accounts: Sequence[Mapping[str, Any]] = raw_accounts
    seen_accounts: dict[str, tuple[str, dict[str, Any]]] = {}
    conflicts: list[dict[str, Any]] = []
    totals_by_currency: dict[str, Decimal] = {}
    available_by_currency: dict[str, Decimal] = {}
    restricted_accounts: list[dict[str, Any]] = []

    for acc in accounts:
        if not isinstance(acc, Mapping):
            continue
        acc_id = str(acc.get("account_id") or "")
        ccy = str(acc.get("currency") or "RUB").strip().upper()
        balance = _money(acc.get("balance", "0.00"), field_name="account.balance")
        status = str(acc.get("status") or "active").strip().lower()
        restrictions = _normalize_restrictions(acc.get("restrictions"))
        source = str(acc.get("source") or "primary")
        fingerprint: dict[str, Any] = {
            "balance": format_money(balance),
            "currency": ccy,
            "status": status,
            "restrictions": list(restrictions),
        }
        if acc_id:
            prev = seen_accounts.get(acc_id)
            if prev is not None:
                prev_source, prev_fields = prev
                if prev_fields != fingerprint:
                    diff_fields = sorted(
                        key for key in fingerprint if prev_fields.get(key) != fingerprint.get(key)
                    )
                    conflicts.append(
                        {
                            "account_id": acc_id,
                            "left_source": prev_source,
                            "right_source": source,
                            "left_balance": prev_fields["balance"],
                            "right_balance": fingerprint["balance"],
                            "conflicting_fields": diff_fields,
                            "left": prev_fields,
                            "right": fingerprint,
                        }
                    )
                continue
            seen_accounts[acc_id] = (source, fingerprint)
        totals_by_currency[ccy] = (totals_by_currency.get(ccy, _ZERO) + balance).quantize(_QUANT, ROUND_HALF_UP)
        if status == "active" and not restrictions:
            available_by_currency[ccy] = (available_by_currency.get(ccy, _ZERO) + balance).quantize(
                _QUANT, ROUND_HALF_UP
            )
        else:
            restricted_accounts.append(
                {
                    "account_id": acc_id or "unknown",
                    "currency": ccy,
                    "balance": format_money(balance),
                    "status": status,
                    "restrictions": list(restrictions),
                }
            )

    if conflicts:
        return {
            "outcome": {
                "domain": "bank",
                "intent": intent,
                "status": "conflict",
                "reason": "conflicting_sources",
                "message": "Обнаружено расхождение параметров одного счёта между источниками.",
                "conflicts": conflicts,
                "freshness_status": freshness_status,
            }
        }

    target_ccy = state["currency"]
    data: dict[str, Any] = {
        "freshness_status": freshness_status,
        "totals_by_currency": {ccy: format_money(val) for ccy, val in sorted(totals_by_currency.items())},
        "available_by_currency": {ccy: format_money(val) for ccy, val in sorted(available_by_currency.items())},
        "restricted_accounts": restricted_accounts,
    }
    if intent == "liquidity_check":
        available = available_by_currency.get(target_ccy, _ZERO)
        floor = state["liquidity_floor"]
        shortfall = max(_ZERO, (floor - available).quantize(_QUANT, ROUND_HALF_UP))
        data["liquidity_check"] = {
            "currency": target_ccy,
            "available": format_money(available),
            "liquidity_floor": format_money(floor),
            "meets_floor": available >= floor,
            "shortfall": format_money(shortfall),
        }
    elif intent == "cashflow_overview":
        raw_transactions = dataset.get("transactions")
        if not isinstance(raw_transactions, Sequence) or isinstance(raw_transactions, (str, bytes)):
            return {
                "outcome": {
                    "domain": "bank",
                    "intent": intent,
                    "status": "abstained",
                    "reason": "missing_data",
                    "message": "Список банковских операций отсутствует в срезе.",
                    "freshness_status": freshness_status,
                }
            }
        income = _ZERO
        expense = _ZERO
        for tx in raw_transactions:
            if not isinstance(tx, Mapping):
                continue
            if str(tx.get("currency") or "RUB").strip().upper() != target_ccy:
                continue
            if not _is_eligible_transaction(tx):
                continue
            amount = _money(tx.get("amount", "0.00"), field_name="transaction.amount")
            direction = str(tx.get("direction") or "").strip().lower()
            if direction in ("in", "credit", "income"):
                income = (income + abs(amount)).quantize(_QUANT, ROUND_HALF_UP)
            elif direction in ("out", "debit", "expense"):
                expense = (expense + abs(amount)).quantize(_QUANT, ROUND_HALF_UP)
        data["cashflow"] = {
            "currency": target_ccy,
            "income": format_money(income),
            "expense": format_money(expense),
            "net_flow": format_money((income - expense).quantize(_QUANT, ROUND_HALF_UP)),
        }

    return {
        "outcome": {
            "domain": "bank",
            "intent": intent,
            "status": "verified",
            "reason": None,
            "message": "Банковский сценарий рассчитан без побочных эффектов.",
            "data": data,
        }
    }


def evaluate_banking_scenario(
    intent: str,
    dataset: Mapping[str, Any] | None,
    *,
    tool_available: bool = True,
    as_of: datetime | None = None,
    max_freshness_hours: int = 24,
    require_fresh: bool = True,
    liquidity_floor: Decimal = _ZERO,
    currency: str = "RUB",
) -> dict[str, Any]:
    """Запускает локальный граф проверки банковского сценария по фиксированному срезу."""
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
            "liquidity_floor": _money(liquidity_floor, field_name="liquidity_floor"),
            "currency": currency.strip().upper(),
        }
    )["outcome"]
