"""Ограничивает число сверок после неопределённого исхода записи."""

from typing import Any

MAX_STATUS_CHECKS = 3


def has_remaining_checks(state: dict[str, Any]) -> bool:
    """Проверяет, остался ли лимит автоматических сверок статуса."""
    attempts = state.get("status_checks", 0)
    return type(attempts) is int and 0 <= attempts < MAX_STATUS_CHECKS


def claim_check(state: dict[str, Any]) -> dict[str, Any] | None:
    """Резервирует попытку до отправки, чтобы перезапуск не обнулял лимит."""
    if not has_remaining_checks(state):
        return None
    return dict(state, status_checks=state.get("status_checks", 0) + 1)


def escalate(uncertain: dict[str, Any], *, retryable: bool | None = None) -> dict[str, Any]:
    """Сохраняет неопределённость и требует ручной сверки без повторной отправки."""
    result = dict(
        uncertain,
        requires_manual_review=True,
        message="Требуется ручная сверка с провайдером. Повторная отправка запрещена.",
    )
    if retryable is not None:
        result["reconciliation_retryable"] = retryable
    return result
