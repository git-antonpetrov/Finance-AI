"""Ограничивает число сверок после неопределённого исхода записи."""

from typing import Any

MAX_STATUS_CHECKS = 3


def claim_check(state: dict[str, Any]) -> dict[str, Any] | None:
    """Резервирует попытку до отправки, чтобы перезапуск не обнулял лимит."""
    attempts = state.get("status_checks", 0)
    if type(attempts) is not int or not 0 <= attempts < MAX_STATUS_CHECKS:
        return None
    return dict(state, status_checks=attempts + 1)


def escalate(uncertain: dict[str, Any]) -> dict[str, Any]:
    """Сохраняет неопределённость и требует ручной сверки без повторной отправки."""
    return dict(
        uncertain,
        requires_manual_review=True,
        message="Требуется ручная сверка с провайдером. Повторная отправка запрещена.",
    )
