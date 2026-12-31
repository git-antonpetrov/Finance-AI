"""Координирует независимые чтения, повторную проверку и завершение плана."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from hashlib import sha256
import json
from operator import add
from typing import Annotated, Any, Literal, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, Send

from src.common.wire.connector import ExternalTool, canonical_json, validate_payload

from ...privacy import PrivacyPrincipal
from ...storage.entitlements import Entitlements, permits_activity
from ...tools.connectors.runtime import DelegatedCall, DynamicRuntime, ProofIssuer
from ..analytics.graph import AnalyticsRuntime
from ..banking import graph as banking
from ..digital_ruble import graph as digital
from ..investments import graph as investments
from ..knowledge.models import Mode
from ..knowledge.routing import choose_mode, consultation, requires_check, valid_question
from ..strategies.graph import compare
from .policy import EvidenceSource
from .planning import MAX_WAVES, Plan, Task, TaskResult, result


class PlanLimit(Exception):
    """Останавливает вложенные вызовы при исчерпании общего бюджета модели."""


class _State(TypedDict, total=False):
    """Собирает добавления веток отдельно от принятого состояния предыдущей волны."""

    history: Annotated[list[TaskResult], add]
    accepted: dict[str, TaskResult]
    retry: list[str]
    iterations: int
    output: dict[str, Any]


class _Work(TypedDict):
    """Ограничивает вход ветки её собственными зависимостями."""

    task: Task
    inputs: list[TaskResult]


def _substantive(value: Any) -> bool:
    """Отличает пустые контейнеры и пробелы от наблюдений, включая числовой ноль."""
    if isinstance(value, dict):
        return any(_substantive(item) for item in value.values())
    if isinstance(value, list):
        return any(_substantive(item) for item in value)
    return bool(value.strip()) if isinstance(value, str) else value is not None


def _conflicts(items: list[TaskResult]) -> set[str]:
    """Сверяет результаты, которые план пометил как свидетельства одного факта."""
    groups: dict[str, set[str]] = {}
    for item in items:
        groups.setdefault(item.evidence_key, set()).add(json.dumps(item.evidence, sort_keys=True))
    return {item.id for item in items if len(groups[item.evidence_key]) > 1}


_MESSAGES = {
    "plan_completed": "Чтения завершены. Результаты приведены с указанием источников.",
    "plan_abstained": "Данных недостаточно или источники противоречат друг другу.",
    "plan_limit": "Лимит обработки исчерпан. Вывод не сформирован.",
    "plan_error": "План чтения отклонён.",
}


def stopped(status: str) -> dict[str, Any]:
    """Возвращает фиксированное сообщение без непроверенных полей плана."""
    return {"route": "plan", "status": status, "message": _MESSAGES[status]}


class Coordinator:
    """Связывает один DAG с каталогом и областью диалога на время одного запуска."""

    def __init__(
        self, plan: Plan, *, message: str, principal: PrivacyPrincipal, catalog: dict[str, ExternalTool],
        dynamic: DynamicRuntime | None, analytics: AnalyticsRuntime | None,
        knowledge: Callable[[str | None, str, Mode], dict | None],
        entitlements: Entitlements | None = None,
    ) -> None:
        """Привязывает ресурсы владельца вне сохраняемого состояния LangGraph."""
        self.tasks = sorted(plan.tasks, key=lambda task: (-task.priority, task.id))
        self.message = message
        self.principal = principal
        self.catalog = catalog
        self.dynamic = dynamic
        self.analytics = analytics
        self.knowledge = knowledge
        self.entitlements = entitlements
        self.readers = {
            "bank": banking.build(self._read),
            "invest": investments.build(self._read),
            "digital": digital.build(self._read),
        }

    def _preflight(self) -> str | None:
        """Проверяет все привязки до первого вызова, включая задачи более поздних волн."""
        if self.entitlements is not None and not permits_activity(self.entitlements, "requested_planning"):
            return "plan_abstained"
        if requires_check(self.message) and not any(task.agent == "knowledge" for task in self.tasks):
            return "plan_abstained"
        for task in self.tasks:
            if task.agent == "knowledge":
                if not valid_question(task.query or "", self.message):
                    return "plan_error"
                if self.dynamic is None:
                    return "plan_abstained"
            if task.agent == "analytics" and self.analytics is None:
                return "plan_abstained"
            if task.agent not in self.readers:
                continue
            tool = self.catalog.get(task.tool_id or "")
            if tool is None or self.dynamic is None:
                return "plan_abstained"
            if (
                tool.kind == "sandbox" or tool.domain != task.agent or tool.effect != "read" or not tool.enabled
                or self.principal.owner_client_id not in tool.owners or tool.tool_id != task.tool_id
            ):
                return "plan_error"
            try:
                validate_payload(tool.input_schema, task.arguments or {})
            except ValueError:
                return "plan_error"
        return None

    def _read(self, task: Task) -> TaskResult:
        """Разрешает исключительно чтение через DynamicRuntime без отмены и раскрытия реквизитов."""
        tool = self.catalog[task.tool_id or ""]
        if self.dynamic is None or tool.domain != task.agent or tool.effect != "read":
            return result(task, status="missing")
        outcome = self.dynamic.run(tool, principal=self.principal, arguments=task.arguments or {}, allowed_tokens=())
        data = outcome.get("external_data") or {}
        if (
            outcome["status"] != "external_result" or data.get("tool_id") != tool.tool_id
            or data.get("status") != "succeeded" or not _substantive(data.get("data"))
        ):
            return result(task, status="missing")
        return result(task, status="verified", evidence=data["data"], source=tool.tool_id)

    def _perform(self, task: Task, inputs: list[TaskResult]) -> TaskResult:
        """Исполняет задание по фиксированному набору доменов без интерпретации текста источников."""
        owner = self.principal.owner_client_id
        if task.agent == "strategies":
            return compare(task, inputs)
        if task.agent == "knowledge":
            query = task.query or ""
            mode = choose_mode(query, mandatory=requires_check(self.message))
            report = self.knowledge(owner, query, mode)
            if report and report.get("contradictions"):
                return result(task, status="conflict")
            if not report or not report.get("sufficient") or not report.get("facts") or report.get("gaps"):
                return result(task, status="missing")
            return result(task, status="verified", source="knowledge", evidence=report)
        if task.agent == "analytics":
            if self.analytics is None:
                return result(task, status="missing")
            outcome = self.analytics.run(self.message, client_id=owner, thread_id=self.principal.scope_id)
            if outcome["status"] == "analytics_clarify":
                return result(task, status="clarify", evidence={"question": outcome["message"]})
            data = outcome.get("analytics_data")
            if outcome["status"] != "analytics_read" or not data or not data.get("sources"):
                return result(task, status="missing")
            if data.get("is_partial") and not (
                data.get("data_mode") == "snapshots_only" and data.get("totals_by_currency")
                and all(entry["status"] in ("fresh", "stale_snapshot") for entry in data["sources"].values())
            ):
                return result(task, status="missing")
            return result(task, status="verified", source="analytics", evidence=data)
        return self.readers[task.agent](task)

    def _work(self, work: _Work) -> _State:
        """Изолирует изменяемое состояние консультации от параллельных веток."""
        with consultation(None):
            return {"history": [self._perform(work["task"], work["inputs"])]}

    def _dispatch(self, state: _State) -> list[Send]:
        """Отправляет готовые чтения в порядке приоритета после барьера зависимостей."""
        accepted = state["accepted"]
        return [
            Send("work", {
                "task": task,
                "inputs": [accepted[key] for key in task.depends_on] if task.agent == "strategies" else [],
            })
            for task in self.tasks
            if (task.id in state["retry"] if state["retry"] else task.id not in accepted)
            and all(key in accepted for key in task.depends_on)
        ]

    def _join(self, state: _State) -> Command[Literal["dispatch", "__end__"]]:
        """Повторяет спорные чтения один раз или останавливает план, если уже приняты зависимые результаты."""
        accepted = {item.id: item for item in state["history"]}
        items = [accepted[task.id] for task in self.tasks if task.id in accepted]
        waves = state["iterations"] + 1
        conflict = _conflicts(items)
        retry = [item.id for item in items if item.id in conflict and item.agent in self.readers]
        question = next((item for item in items if item.status == "clarify"), None)
        if question:
            output = {"route": "plan", "status": "clarify", "message": question.evidence["question"]}
        elif any(item.status != "verified" for item in items):
            output = stopped("plan_abstained")
        elif conflict and (not retry or state["retry"] or any(
            set(task.depends_on) & conflict and task.id in accepted for task in self.tasks
        )):
            output = stopped("plan_abstained")
        elif not conflict and len(items) == len(self.tasks):
            output = stopped("plan_completed")
        elif waves >= MAX_WAVES:
            output = stopped("plan_limit")
        else:
            return Command(update={"accepted": accepted, "iterations": waves, "retry": retry}, goto="dispatch")
        output["plan_data"] = {
            "version": 1, "iterations": waves, "conflicts": sorted(conflict),
            "results": [item.model_dump(mode="json") for item in items],
        }
        reports = [item.evidence for item in items if item.agent == "analytics" and item.status == "verified"]
        if reports:
            output["analytics_data"] = reports[0] if len(reports) == 1 else {"reports": reports}
        return Command(update={"output": output}, goto=END)

    def run(self) -> dict[str, Any]:
        """Выполняет ограниченное число волн без записи аргументов в контрольные точки."""
        error = self._preflight()
        if error:
            return stopped(error)
        graph = StateGraph(_State)
        graph.add_node("dispatch", lambda _: {})
        graph.add_node("work", self._work)
        graph.add_node("join", self._join)
        graph.add_edge(START, "dispatch")
        graph.add_conditional_edges("dispatch", self._dispatch)
        graph.add_edge("work", "join")
        try:
            state = graph.compile(checkpointer=False).invoke(
                {"accepted": {}, "iterations": 0, "retry": [], "history": []},
                config={"recursion_limit": 3 * MAX_WAVES + 2},
            )
        except PlanLimit:
            return stopped("plan_limit")
        return state["output"]


def execute_transfer_pair(
    runtime: DynamicRuntime, first: DelegatedCall, second: DelegatedCall, compensation: DelegatedCall | None,
    *, principal: PrivacyPrincipal, evidence: EvidenceSource, issue_proof: ProofIssuer,
) -> dict:
    """Сверяет две части по порядку. Обратный перевод требует собственного допуска и доказательства."""
    manual = {"status": "operation_uncertain", "requires_manual_review": True}
    calls = (first, second)
    if (
        first.operation.operation_id == second.operation.operation_id
        or any(len(call.operation.legs) != 1 for call in calls)
        or first.operation.legs[0].action != "transfer_self"
    ):
        return manual

    # Фиксирует все части до первой отправки, чтобы повтор не мог подменить обратный перевод.
    sequence = sha256(canonical_json({
        "steps": [
            {"operation": item.operation.model_dump(mode="json"), "tool": item.tool.model_dump(mode="json")}
            for item in (first, second, compensation) if item is not None
        ],
    })).hexdigest()

    def execute(call: DelegatedCall) -> dict:
        """Каждый шаг проходит полную политику, включая проверку актуальных остановок."""
        return runtime.execute_delegated(
            replace(call, sequence_digest=sequence), principal=principal, evidence=evidence, issue_proof=issue_proof,
        )

    initial = execute(first)
    if initial["status"] != "operation_completed":
        return initial
    outcome = execute(second)
    if outcome["status"] == "operation_completed":
        return outcome
    if (
        outcome.get("external_data", {}).get("status") != "rejected" or compensation is None
        or len(compensation.operation.legs) != 1
        or compensation.operation.operation_id in {call.operation.operation_id for call in calls}
    ):
        return manual
    original, reverse = first.operation.legs[0], compensation.operation.legs[0]
    if (
        reverse.action != "transfer_self" or reverse.source != original.destination
        or reverse.destination != original.source or reverse.currency != original.currency
        or reverse.amount != original.amount or reverse.grant_id == original.grant_id
    ):
        return manual
    restored = execute(compensation)
    if restored["status"] != "operation_completed":
        return manual
    return dict(outcome, compensation=restored["external_data"])
