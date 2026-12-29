"""Проверяет недоверенный план чтений и фиксирует происхождение каждого результата."""

from __future__ import annotations

from collections.abc import Callable
from contextvars import ContextVar
from graphlib import TopologicalSorter
import time
from typing import Annotated, Any, Literal, Self, TypedDict

from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel, ConfigDict, Field, model_validator

JOB_DEADLINE: ContextVar[float] = ContextVar("job_deadline", default=float("inf"))


def remaining_time() -> float:
    """Оставляет время на фиксацию результата и передачу ответа очереди."""
    return JOB_DEADLINE.get() - time.monotonic() - 0.5


MAX_TASKS = 8
MAX_WAVES = 8
MAX_DECISIONS = 12
# Оставляет четыре обращения для проверки источников и вложенных графов.
MAX_MODEL_CALLS = MAX_DECISIONS + 4
Agent = Literal["bank", "invest", "digital", "knowledge", "analytics", "strategies"]
Key = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,31}$")]


class Task(BaseModel):
    """Описывает проверяемое чтение либо сравнение уже полученных свидетельств."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)

    id: Key
    agent: Agent
    priority: int = Field(ge=0, le=100)
    depends_on: list[Key] = Field(max_length=MAX_TASKS - 1)
    evidence_key: Key
    tool_id: str | None = Field(default=None, min_length=1, max_length=128)
    arguments: dict[str, Any] | None = None
    query: str | None = Field(default=None, min_length=1, max_length=400)

    @model_validator(mode="after")
    def validate_inputs(self) -> Self:
        """Запрещает смешивать полномочия разных исполнителей в одной задаче."""
        if self.agent in ("bank", "invest", "digital"):
            if not self.tool_id or self.arguments is None or self.query is not None:
                raise ValueError("Для чтения нужен инструмент и его аргументы.")
        elif self.agent == "knowledge":
            if not self.query or self.tool_id is not None or self.arguments is not None:
                raise ValueError("Для поиска нужен вопрос.")
        elif self.tool_id is not None or self.arguments is not None or self.query is not None:
            raise ValueError("Локальный расчёт не принимает внешние аргументы.")
        if self.agent == "strategies" and len(self.depends_on) < 2:
            raise ValueError("Для сравнения нужны два источника.")
        if len(set(self.depends_on)) != len(self.depends_on):
            raise ValueError("Зависимость указана повторно.")
        return self


class Plan(BaseModel):
    """Проверяет версию, единственность узлов и ацикличность всего графа до первого чтения."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)

    version: int = Field(ge=1, le=1)
    tasks: list[Task] = Field(min_length=1, max_length=MAX_TASKS)

    @model_validator(mode="after")
    def validate_graph(self) -> Self:
        """Проверяет замкнутость графа и ограничивает обращения к состоянию диалога."""
        graph = {task.id: task.depends_on for task in self.tasks}
        if len(graph) != len(self.tasks) or any(set(deps) - graph.keys() for deps in graph.values()):
            raise ValueError("Повтор идентификатора или неизвестная зависимость.")
        TopologicalSorter(graph).prepare()
        for agent in ("analytics", "knowledge", "strategies"):
            if sum(task.agent == agent for task in self.tasks) > 1:
                raise ValueError("Локальный подграф указан повторно.")
        for task in self.tasks:
            if task.agent == "strategies" and any(task.id in deps for deps in graph.values()):
                raise ValueError("Сравнение должно завершать план.")
        return self


class TaskResult(BaseModel):
    """Отделяет подтверждённые данные от причины остановки и ссылок на зависимости."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)

    version: int = Field(default=1, ge=1, le=1)
    id: Key
    agent: Agent
    evidence_key: Key
    depends_on: list[Key]
    status: Literal["verified", "missing", "conflict", "clarify"]
    evidence: dict[str, Any] = Field(default_factory=dict)
    source: str | None = None

    @model_validator(mode="after")
    def validate_completion(self) -> Self:
        """Разрешает завершить задачу только при наличии данных и источника."""
        if self.status == "verified" and (not self.source or not self.evidence):
            raise ValueError("Отсутствуют данные или их источник.")
        return self


def result(task: Task, **fields: Any) -> TaskResult:
    """Привязывает результат к идентификаторам проверенной задачи."""
    return TaskResult(
        id=task.id, agent=task.agent, evidence_key=task.evidence_key, depends_on=task.depends_on, **fields,
    )


def plan_schema() -> dict[str, Any]:
    """Разворачивает локальные ссылки Pydantic для вложенной схемы Vertex."""
    schema = Plan.model_json_schema()
    schema["properties"]["tasks"]["items"] = schema.pop("$defs")["Task"]
    return schema


class ReadState(TypedDict, total=False):
    """Передаёт подграфу одну задачу без контекста соседних веток."""

    task: Task
    outcome: TaskResult


Read = Callable[[Task], TaskResult]


def read_graph(domain: Agent, read: Read) -> Read:
    """Компилирует подграф, ограниченный чтением из одного домена."""

    def execute(state: ReadState) -> ReadState:
        """Отклоняет ошибочную передачу задания в другой домен."""
        task = state["task"]
        if task.agent != domain:
            raise ValueError("Неверный домен чтения.")
        return {"outcome": read(task)}

    graph = StateGraph(ReadState)
    graph.add_node(domain, execute)
    graph.add_edge(START, domain)
    graph.add_edge(domain, END)
    compiled = graph.compile(checkpointer=False)

    def invoke(task: Task) -> TaskResult:
        """Запускает граф без сохранения аргументов коннектора."""
        return compiled.invoke({"task": task})["outcome"]

    return invoke
