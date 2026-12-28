"""Ограничивает запросы данных цифрового рубля каталогом владельца и выполняет локальные сценарии."""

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
_SUPPORTED_DIGITAL_INTENTS = frozenset(
    {"wallet_summary", "contract_collateral_check", "escrow_obligations"}
)


def build(read: Read) -> Read:
    """Создаёт подграф чтения данных цифрового рубля через проверенный коннектор."""
    return read_graph("digital", read)


def _money(value: object, *, field_name: str) -> Decimal:
    """Преобразует точную денежную сумму в ``Decimal``, отклоняя ``float`` и ``bool``."""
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


class _ScenarioState(TypedDict, total=False):
    """Хранит параметры сценария цифрового рубля внутри локального графа."""

    intent: str
    dataset: Mapping[str, Any] | None
    tool_available: bool
    as_of: datetime
    max_freshness_hours: int
    require_fresh: bool
    proposed_collateral: object
    outcome: dict[str, Any]


def _run_scenario(state: _ScenarioState) -> _ScenarioState:
    """Проверяет кошелёк и обеспечение смарт-контрактов без активации и списания средств."""
    intent = state["intent"]
    if intent not in _SUPPORTED_DIGITAL_INTENTS:
        return {
            "outcome": {
                "domain": "digital",
                "intent": intent,
                "status": "abstained",
                "reason": "unsupported_intent",
                "message": f"Намерение {intent!r} не поддерживается доменом цифрового рубля.",
            }
        }
    if not state["tool_available"]:
        return {
            "outcome": {
                "domain": "digital",
                "intent": intent,
                "status": "abstained",
                "reason": "tool_unavailable",
                "message": "Коннектор цифрового рубля недоступен.",
            }
        }
    dataset = state.get("dataset")
    if not isinstance(dataset, Mapping):
        return {
            "outcome": {
                "domain": "digital",
                "intent": intent,
                "status": "abstained",
                "reason": "missing_data",
                "message": "Срез кошелька цифрового рубля отсутствует.",
            }
        }

    as_of = state["as_of"]
    snapshot_dt = _parse_utc(dataset.get("snapshot_at"))
    freshness_status = "missing"
    if snapshot_dt is not None:
        age_seconds = max(0, int((as_of - snapshot_dt).total_seconds()))
        freshness_status = "fresh" if age_seconds <= state["max_freshness_hours"] * 3600 else "stale"
    if state["require_fresh"] and freshness_status != "fresh":
        return {
            "outcome": {
                "domain": "digital",
                "intent": intent,
                "status": "abstained",
                "reason": "stale_data",
                "message": "Снимок кошелька цифрового рубля устарел.",
                "freshness_status": freshness_status,
            }
        }

    wallets: Sequence[Mapping[str, Any]] = dataset.get("wallets") or (
        (dataset["wallet"],) if isinstance(dataset.get("wallet"), Mapping) else ()
    )
    if not wallets:
        return {
            "outcome": {
                "domain": "digital",
                "intent": intent,
                "status": "abstained",
                "reason": "missing_data",
                "message": "Данные кошелька цифрового рубля отсутствуют.",
            }
        }

    try:
        proposed = _money(state["proposed_collateral"], field_name="proposed_collateral")
    except ValueError:
        return {
            "outcome": {
                "domain": "digital",
                "intent": intent,
                "status": "abstained",
                "reason": "invalid_monetary_data",
                "message": "Предлагаемое обеспечение имеет некорректное денежное значение.",
            }
        }
    if proposed < _ZERO:
        return {
            "outcome": {
                "domain": "digital",
                "intent": intent,
                "status": "abstained",
                "reason": "invalid_monetary_data",
                "message": "Предлагаемое обеспечение не может быть отрицательным.",
            }
        }

    seen_wallets: dict[str, tuple[str, Decimal]] = {}
    conflicts: list[dict[str, str]] = []
    wallet_balance = _ZERO
    for wallet in wallets:
        if not isinstance(wallet, Mapping):
            continue
        wallet_id = str(wallet.get("wallet_id") or "default")
        try:
            balance = _money(wallet.get("balance", "0.00"), field_name="wallet.balance")
        except ValueError:
            return {
                "outcome": {
                    "domain": "digital",
                    "intent": intent,
                    "status": "abstained",
                    "reason": "invalid_monetary_data",
                    "message": "Баланс кошелька цифрового рубля содержит некорректную сумму.",
                }
            }
        if balance < _ZERO:
            return {
                "outcome": {
                    "domain": "digital",
                    "intent": intent,
                    "status": "abstained",
                    "reason": "invalid_monetary_data",
                    "message": "Баланс кошелька цифрового рубля не может быть отрицательным.",
                }
            }
        source = str(wallet.get("source") or "platform")
        prev = seen_wallets.get(wallet_id)
        if prev is not None and prev[1] != balance:
            conflicts.append(
                {
                    "wallet_id": wallet_id,
                    "left_source": prev[0],
                    "right_source": source,
                    "left_balance": format_money(prev[1]),
                    "right_balance": format_money(balance),
                }
            )
            continue
        if prev is not None:
            continue
        seen_wallets[wallet_id] = (source, balance)
        wallet_balance = (wallet_balance + balance).quantize(_QUANT, ROUND_HALF_UP)

    if conflicts:
        return {
            "outcome": {
                "domain": "digital",
                "intent": intent,
                "status": "conflict",
                "reason": "conflicting_sources",
                "message": "Обнаружено расхождение баланса кошелька цифрового рубля между источниками.",
                "conflicts": conflicts,
                "freshness_status": freshness_status,
            }
        }

    contracts: Sequence[Mapping[str, Any]] = dataset.get("smart_contracts") or ()
    locked_collateral = _ZERO
    active_contracts: list[dict[str, str]] = []
    for contract in contracts:
        if not isinstance(contract, Mapping):
            continue
        status = str(contract.get("status") or "active").strip().lower()
        if status not in ("active", "locked", "pending"):
            continue
        try:
            locked = _money(contract.get("locked_amount", "0.00"), field_name="smart_contract.locked_amount")
        except ValueError:
            return {
                "outcome": {
                    "domain": "digital",
                    "intent": intent,
                    "status": "abstained",
                    "reason": "invalid_monetary_data",
                    "message": "Обеспечение смарт-контракта содержит некорректную сумму.",
                }
            }
        if locked < _ZERO:
            return {
                "outcome": {
                    "domain": "digital",
                    "intent": intent,
                    "status": "abstained",
                    "reason": "invalid_monetary_data",
                    "message": "Заблокированное обеспечение смарт-контракта не может быть отрицательным.",
                }
            }
        locked_collateral = (locked_collateral + locked).quantize(_QUANT, ROUND_HALF_UP)
        active_contracts.append(
            {
                "contract_id": str(contract.get("contract_id") or "unknown"),
                "status": status,
                "locked_amount": format_money(locked),
            }
        )

    free_balance = (wallet_balance - locked_collateral).quantize(_QUANT, ROUND_HALF_UP)
    collateral_sufficient = free_balance >= proposed and free_balance >= _ZERO
    shortfall = max(_ZERO, (proposed - free_balance).quantize(_QUANT, ROUND_HALF_UP))

    return {
        "outcome": {
            "domain": "digital",
            "intent": intent,
            "status": "verified",
            "reason": None,
            "message": "Сценарий цифрового рубля проверен без активации смарт-контрактов.",
            "data": {
                "currency": "RUB",
                "freshness_status": freshness_status,
                "wallet_balance": format_money(wallet_balance),
                "locked_collateral": format_money(locked_collateral),
                "free_balance": format_money(free_balance),
                "active_contracts": active_contracts,
                "proposed_collateral": format_money(proposed),
                "collateral_sufficient": collateral_sufficient,
                "collateral_shortfall": format_money(shortfall),
            },
        }
    }


def evaluate_digital_ruble_scenario(
    intent: str,
    dataset: Mapping[str, Any] | None,
    *,
    tool_available: bool = True,
    as_of: datetime | None = None,
    max_freshness_hours: int = 24,
    require_fresh: bool = True,
    proposed_collateral: Decimal = _ZERO,
) -> dict[str, Any]:
    """Запускает локальный граф проверки сценария цифрового рубля по фиксированному срезу."""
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
            "proposed_collateral": proposed_collateral,
        }
    )["outcome"]
