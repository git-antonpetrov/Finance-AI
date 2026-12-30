"""Проецирует проверенные отчёты аналитики в публичную схему карточки."""

from datetime import UTC, datetime
from typing import Any


def utc_stamp(value: datetime | str) -> str:
    """Представляет момент времени в UTC без потери микросекунд."""
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    if value.tzinfo is None:
        raise ValueError("Не указан часовой пояс.")
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def normalize_card(report: dict[str, Any]) -> dict[str, Any]:
    """Отбирает поля отчёта без реквизитов подключения и внутренней детализации."""
    sources = []
    statuses = {"fresh": "current", "confirmed_zero": "current", "stale_snapshot": "stale"}
    for source, meta in report["sources"].items():
        status = statuses.get(meta["status"], meta["status"])
        if status not in {"current", "stale", "empty", "unavailable", "insufficient_history", "partial"}:
            status = "partial"
        stamp = meta.get("snapshot_at")
        sources.append({"source": source, "status": status, "as_of": utc_stamp(stamp) if stamp else None})
    card = {key: report[key] for key in ("scenario", "is_partial", "coverage_note", "warnings")}
    card["sources"] = sources
    if report["scenario"] == "summary":
        card["totals_by_currency"] = report["totals_by_currency"]
        return card
    period = report["period"]
    card["period"] = {
        "timezone": period["timezone"],
        "start_at": utc_stamp(period["start_at"]),
        "end_at": utc_stamp(period["end_at"]),
    }
    card["flows_by_currency"] = report["flows_by_currency"]
    card["non_completed_operations"] = report["non_completed_operations"]
    card["unclassified"] = [
        f"{item['source']} ({item['currency']}) — {item['reason']}" for item in report["unclassified"]
    ]
    valuation = report["market_revaluation"]
    card["market_revaluation"] = valuation.get("by_currency") or None if valuation else None
    return card


def cards_from_result(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Читает прямой отчёт либо проверенные результаты плана после сериализации исполнителем."""
    reports = []
    if payload.get("route") == "analytics" and payload.get("status") == "analytics_read":
        reports.append(payload.get("analytics_data"))
    elif payload.get("route") == "plan":
        reports.extend(
            item["evidence"] for item in (payload.get("plan_data") or {}).get("results", [])
            if item["agent"] == "analytics" and item["status"] == "verified"
        )
    return [
        normalize_card(report) for report in reports
        if isinstance(report, dict) and report.get("scenario") in {"summary", "period_report"}
    ]
