"""Сравнивает подтверждённые наблюдения и оптимизирует варианты финансового плана без поручений."""

from __future__ import annotations

import json
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from ..supervisor.planning import Task, TaskResult, result
from .optimizer import OptimizationRequest, OptimizationResult, optimize_financial_plan

_SUPPORTED_STRATEGY_INTENTS = frozenset({"compare", "optimize"})


class _State(TypedDict, total=False):
    """Содержит лишь источники, явно перечисленные в зависимостях."""

    task: Task
    inputs: list[TaskResult]
    outcome: TaskResult


class _OptimizeState(TypedDict, total=False):
    """Передаёт запрос оптимизации через несохраняемый граф расчёта."""

    request: OptimizationRequest
    result: OptimizationResult


def _compare(state: _State) -> _State:
    """Выделяет совпадения и расхождения одноимённых полей без пересчёта валют."""
    task, inputs = state["task"], state["inputs"]
    if (
        len(inputs) < 2 or [item.id for item in inputs] != task.depends_on
        or any(item.status != "verified" for item in inputs)
    ):
        return {"outcome": result(task, status="missing")}
    common = set.intersection(*(set(item.evidence) for item in inputs))
    if not common or len({item.source for item in inputs}) != len(inputs):
        return {"outcome": result(task, status="missing")}
    equal, different = [], []
    for key in sorted(common):
        values = {json.dumps(item.evidence[key], sort_keys=True) for item in inputs}
        (equal if len(values) == 1 else different).append(key)
    comparison = {
        "sources": [{"id": item.id, "agent": item.agent, "fields": sorted(item.evidence)} for item in inputs],
        "equal_fields": equal,
        "different_fields": different,
    }
    return {"outcome": result(task, status="verified", evidence=comparison, source="comparison")}


def compare(task: Task, inputs: list[TaskResult]) -> TaskResult:
    """Запускает локальное сравнение с явными ссылками на исходные данные."""
    graph = StateGraph(_State)
    graph.add_node("compare", _compare)
    graph.add_edge(START, "compare")
    graph.add_edge("compare", END)
    return graph.compile(checkpointer=False).invoke({"task": task, "inputs": inputs})["outcome"]


def _run_optimizer(state: _OptimizeState) -> _OptimizeState:
    """Запускает детерминированную оптимизацию и независимую проверку ограничений."""
    return {"result": optimize_financial_plan(state["request"])}


def optimize_plan(request: OptimizationRequest) -> OptimizationResult:
    """Компилирует и запускает локальный граф оптимизации финансового плана без побочных эффектов."""
    graph = StateGraph(_OptimizeState)
    graph.add_node("optimize", _run_optimizer)
    graph.add_edge(START, "optimize")
    graph.add_edge("optimize", END)
    return graph.compile(checkpointer=False).invoke({"request": request})["result"]


def evaluate_strategy_scenario(
    intent: str,
    *,
    tool_available: bool = True,
    request: OptimizationRequest | None = None,
    task: Task | None = None,
    inputs: list[TaskResult] | None = None,
    upstream_stale: bool = False,
    upstream_conflict: bool = False,
) -> dict[str, Any]:
    """Оценивает сценарий домена стратегий по фиксированным данным без выпуска поручений.

    Аргументы:
        intent: Доменное намерение (``compare`` или ``optimize``).
        tool_available: Признак доступности входных источников.
        request: Запрос оптимизации для намерения ``optimize``.
        task: Задача сравнения для намерения ``compare``.
        inputs: Подтверждённые результаты зависимостей для ``compare``.
        upstream_stale: Признак устаревания исходных снимков.
        upstream_conflict: Признак конфликта в исходных данных.

    Возвращает:
        Детерминированный словарь с итогом сценария и явным отказом при невыполнимости.
    """
    if intent not in _SUPPORTED_STRATEGY_INTENTS:
        return {
            "domain": "strategies",
            "intent": intent,
            "status": "abstained",
            "reason": "unsupported_intent",
            "message": f"Намерение {intent!r} не поддерживается доменом стратегий.",
        }
    if not tool_available:
        return {
            "domain": "strategies",
            "intent": intent,
            "status": "abstained",
            "reason": "tool_unavailable",
            "message": "Необходимые источники данных для расчёта стратегии недоступны.",
        }
    if upstream_conflict:
        return {
            "domain": "strategies",
            "intent": intent,
            "status": "conflict",
            "reason": "conflicting_sources",
            "message": "Исходные данные противоречат друг другу; стратегический план не сформирован.",
        }
    if upstream_stale:
        return {
            "domain": "strategies",
            "intent": intent,
            "status": "abstained",
            "reason": "stale_data",
            "message": "Исходные снимки устарели; требуется обновление перед оптимизацией.",
        }
    if intent == "compare":
        if task is None or inputs is None:
            return {
                "domain": "strategies",
                "intent": intent,
                "status": "abstained",
                "reason": "missing_data",
                "message": "Не переданы входные результаты для сравнения.",
            }
        outcome = compare(task, inputs)
        if outcome.status != "verified":
            return {
                "domain": "strategies",
                "intent": intent,
                "status": "abstained",
                "reason": "incomplete_inputs",
                "message": "Недостаточно подтверждённых источников для сравнения.",
                "data": outcome.model_dump(mode="json"),
            }
        return {
            "domain": "strategies",
            "intent": intent,
            "status": "verified",
            "reason": None,
            "message": "Сравнение источников выполнено.",
            "data": outcome.model_dump(mode="json"),
        }

    if request is None:
        return {
            "domain": "strategies",
            "intent": intent,
            "status": "abstained",
            "reason": "missing_data",
            "message": "Не переданы параметры запроса оптимизации.",
        }
    opt_result = optimize_plan(request)
    if opt_result.status != "optimized":
        return {
            "domain": "strategies",
            "intent": intent,
            "status": "abstained",
            "reason": "infeasible_constraints" if opt_result.status == "infeasible" else "insufficient_data",
            "message": opt_result.abstention_reason or "Ограничения невыполнимы.",
            "data": opt_result.to_dict(),
        }
    return {
        "domain": "strategies",
        "intent": intent,
        "status": "verified",
        "reason": None,
        "message": f"Рекомендован вариант {opt_result.recommended_alternative_id}.",
        "data": opt_result.to_dict(),
    }
