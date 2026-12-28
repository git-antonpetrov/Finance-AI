"""Сравнивает подтверждённые наблюдения без генерации поручений и прогнозов."""

import json
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from ..supervisor.planning import Task, TaskResult, result


class _State(TypedDict, total=False):
    """Содержит лишь источники, явно перечисленные в зависимостях."""

    task: Task
    inputs: list[TaskResult]
    outcome: TaskResult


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
