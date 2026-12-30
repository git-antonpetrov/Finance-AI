"""Проверяет нормализацию карточек и границы owner-scoped истории."""

from src.agent_runtime.agents.analytics.cards import normalize_card


def test_normalize_card_maps_fresh_and_snapshot_fields() -> None:
    """Сохраняет подтверждённый ноль и переводит устаревшие метки."""
    card = normalize_card(
        {
            "status": "confirmed_zero",
            "snapshot_at": "2026-01-01T00:00:00+00:00",
            "sources": {"bank": {"status": "stale_snapshot", "snapshot_at": "2025-12-31T00:00:00+00:00"}},
        }
    )
    assert card["status"] == "current"
    assert card["confirmed_zero"] is True
    assert card["as_of"] == "2026-01-01T00:00:00+00:00"
    assert card["sources"]["bank"]["status"] == "stale"
    assert card["sources"]["bank"]["as_of"] == "2025-12-31T00:00:00+00:00"


def test_normalize_card_keeps_empty_distinct() -> None:
    """Не превращает пустую выборку в подтверждённый ноль."""
    card = normalize_card({"status": "empty", "totals_by_currency": {}})
    assert card["status"] == "empty"
    assert "confirmed_zero" not in card
