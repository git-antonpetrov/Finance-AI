"""Исполняет закрытый формат условного перевода на временных балансах без внешних эффектов."""

from datetime import UTC, datetime
from decimal import Decimal
import hashlib
import re

from src.common.wire.connector import canonical_json, provider_schemas, validate_payload

_FIELDS = ("version", "condition", "amount", "beneficiary", "oracle", "expires_at")
_ZERO = Decimal("0.00")


def _money(value: str) -> Decimal:
    """Принимает только неотрицательные суммы с точностью до копейки."""
    if not re.fullmatch(r"(?:0|[1-9][0-9]{0,14})\.[0-9]{2}", value):
        raise ValueError("Некорректная сумма.")
    return Decimal(value)


def _date(value: str) -> datetime:
    """Фиксирует единый формат времени до секунды и проверяет календарную дату."""
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value):
        raise ValueError("Ожидается время UTC.")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def _alias(value: str) -> None:
    """Запрещает реальные реквизиты и обращение к исходному кошельку по служебному имени."""
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", value) or value in {"payer", "escrow"}:
        raise ValueError("Нужен условный идентификатор.")


def _outcome(data: dict, deadline: datetime, now: datetime) -> str:
    """Выбирает первое подтверждение до дедлайна. При совпадении времени приоритет у отмены."""
    unique = {}
    candidates = []
    for event in data["events"]:
        event_id = event["event_id"]
        _alias(event_id)
        _alias(event["oracle"])
        date = _date(event["occurred_at"])
        if event_id in unique:
            if unique[event_id] != event:
                raise ValueError("Различные события с одним идентификатором.")
            continue
        unique[event_id] = event
        if event["oracle"] != data["oracle"] or date >= deadline or date > now:
            continue
        if event["type"] in (data["condition"], "cancelled"):
            candidates.append((date, event["type"] != "cancelled"))
    if candidates:
        return "released" if min(candidates)[1] else "refunded"
    return "refunded" if now >= deadline else "locked"


def simulate(data: dict) -> dict:
    """Проверяет артефакт независимо от автора и воспроизводит состояние на указанный момент."""
    _, inputs, outputs = provider_schemas("digital_demo", "simulate")
    validate_payload(inputs, data)
    contract = {key: data[key] for key in _FIELDS}
    digest = hashlib.sha256(canonical_json(contract)).hexdigest()
    if data["artifact_hash"] != digest:
        raise ValueError("Отпечаток контракта не совпадает.")
    _alias(data["beneficiary"])
    _alias(data["oracle"])
    amount, initial = _money(data["amount"]), _money(data["wallet_balance"])
    if amount <= 0:
        raise ValueError("Сумма должна быть положительной.")
    outcome = _outcome(data, _date(data["expires_at"]), _date(data["as_of"]))
    if amount > initial:
        outcome = "insufficient"
    locked = amount if outcome == "locked" else _ZERO
    credited = amount if outcome == "released" else _ZERO
    balance = initial - locked - credited
    if min(balance, locked, credited) < 0 or balance + locked + credited != initial:
        raise ValueError("Нарушен баланс учебных кошельков.")
    result = {
        "simulated": True, "artifact_hash": digest, "outcome": outcome, "wallet_balance": str(balance),
        "locked": str(locked), "beneficiary_balance": str(credited),
        "transfers": [{"destination": data["beneficiary"], "amount": str(credited)}] if credited else [],
    }
    validate_payload(outputs, result)
    return result
