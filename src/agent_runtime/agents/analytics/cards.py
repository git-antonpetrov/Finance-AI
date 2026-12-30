"""Версионированные безопасные карточки аналитики."""

from __future__ import annotations

from copy import deepcopy
from typing import Any


CARD_SCHEMA_VERSION = 1


def normalize_card(report: dict[str, Any] | None, *, source: str = "runtime") -> dict[str, Any]:
    """Нормализует отчёт, сохраняя Decimal-строки и явный подтверждённый ноль."""
    if not isinstance(report, dict):
        return {"schema": CARD_SCHEMA_VERSION, "source": source, "status": "unavailable", "data": None}
    card = deepcopy(report)
    card["schema"] = CARD_SCHEMA_VERSION
    card["source"] = source
    def normalize_status(value: Any) -> Any:
        """Приводит устаревшие метки свежести к текущему контракту."""
        if value == "fresh":
            return "current"
        if value == "confirmed_zero":
            return "current"
        if value == "stale_snapshot":
            return "stale"
        return value

    for item in card.get("sources", {}).values() if isinstance(card.get("sources"), dict) else ():
        if isinstance(item, dict):
            original_status = item.get("status")
            item["status"] = normalize_status(original_status)
            if original_status == "confirmed_zero":
                item["confirmed_zero"] = True
            if "snapshot_at" in item:
                item["as_of"] = item.pop("snapshot_at")
    original_status = card.get("status")
    card["status"] = normalize_status(original_status)
    if original_status == "confirmed_zero":
        card["confirmed_zero"] = True
    if "snapshot_at" in card:
        card["as_of"] = card.pop("snapshot_at")
    return card


def cards_from_result(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Извлекает только структурированные карточки результата без парсинга текста."""
    report = payload.get("analytics_data")
    if not isinstance(report, dict):
        return []
    return [normalize_card(report)]
