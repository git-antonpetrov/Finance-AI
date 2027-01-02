"""Ограничивает последовательные решения по недоверенным наблюдениям внешних инструментов."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict, dataclass, field
import hashlib
import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from src.common.wire.connector import (
    BANK_PROVIDERS, ExternalTool, canonical_json, decode_json, provider_action, provider_schemas,
)
from ...privacy import TOKEN_REGEX, UNTRUSTED_REF_PLACEHOLDER, PrivacyPrincipal
from ...shared.models import ModelCallError
from ...tools.connectors.runtime import DynamicRuntime
from ..digital_ruble import planning as digital_planning
from .coordination import PlanLimit
from .instructions import STEP_INSTRUCTION
from .planning import MAX_DECISIONS, remaining_time

MAX_TOOLS = 12
MAX_INPUT = 32_000
MAX_OUTPUT = 8_000
MAX_REPEATS = 2


class Step(BaseModel):
    """Запрещает модели подменять статус, подтверждение и область действия вызова."""

    model_config = ConfigDict(strict=True, extra="forbid")
    route: Literal["external", "finish", "clarify"]
    tool_id: str | None = Field(default=None, min_length=1, max_length=128)
    arguments: dict[str, Any] | None = None
    cancel_operation_id: str | None = Field(default=None, min_length=1, max_length=128)
    text: str | None = Field(default=None, min_length=1, max_length=500)


def descriptors(catalog: dict[str, ExternalTool]) -> list[dict]:
    """Отдаёт схемы владельца без идентификатора подключения и служебных реквизитов."""
    fields = {"tool_id", "domain", "version", "description", "effect", "input_schema", "supports_cancel"}
    tools = []
    for item in catalog.values():
        descriptor = item.model_dump(mode="json", include=fields)
        if item.provider_id in BANK_PROVIDERS:
            action = provider_action(item.provider_id, item.tool_id, item.owners[0], item.connection_id)
            if action in {"prepare", "accounts"}:
                continue
            if action == "commit":
                descriptor["input_schema"] = provider_schemas(item.provider_id, "prepare")[1]
        if item.kind == "sandbox":
            if item.tool_id.startswith("digital_demo.simulate."):
                descriptor["input_schema"] = digital_planning.author_schema()
            else:
                schema = getattr(digital_planning, "program_schema", None)
                if not callable(schema):
                    continue
                descriptor["input_schema"] = schema()
        tools.append(descriptor)
    return tools


@dataclass
class Budget:
    """Переносит между решениями только счётчики и отпечатки наблюдений."""

    decisions: int = 0
    calls: int = 0
    inputs: int = 0
    outputs: int = 0
    observations: dict[str, int] = field(default_factory=dict)
    writes: list[str] = field(default_factory=list)

    def reserve(self, instruction: str, prompt: str, schema: dict) -> None:
        """Резервирует по токену на байт UTF-8, включая схему и служебные поля."""
        size = len(json.dumps([instruction, prompt, schema], ensure_ascii=False).encode()) + 128
        if (
            self.decisions >= MAX_DECISIONS or self.inputs + size > MAX_INPUT or self.outputs + 1024 > MAX_OUTPUT
            or remaining_time() <= 0
        ):
            raise PlanLimit
        self.decisions += 1
        self.inputs += size

    def charge(self, raw: str) -> None:
        """Учитывает ответ до разбора решения и отправки каких-либо команд."""
        self.outputs += len(raw.encode())
        if self.outputs > MAX_OUTPUT or remaining_time() <= 0:
            raise PlanLimit

    def admit(self, tool: ExternalTool, arguments: dict, cancel: str | None) -> None:
        """Ограничивает число команд и исключает повтор той же записи после подтверждения."""
        cost = 2 if tool.provider_id in BANK_PROVIDERS and tool.effect == "write" else 1
        if self.calls + cost > MAX_TOOLS or remaining_time() <= 15:
            raise PlanLimit
        if tool.effect == "write":
            digest = hashlib.sha256(canonical_json({
                "tool": tool.tool_id, "arguments": arguments, "cancel": cancel,
            })).hexdigest()
            if digest in self.writes:
                raise PlanLimit
            self.writes.append(digest)
        self.calls += cost

    def observe(self, outcome: dict) -> dict:
        """Исключает идентификатор операции и токены другой области из входа модели."""
        data = outcome["external_data"]
        observation = {key: data[key] for key in ("tool_id", "status", "data")}
        raw = TOKEN_REGEX.sub(UNTRUSTED_REF_PLACEHOLDER, canonical_json(observation).decode())
        digest = hashlib.sha256(raw.encode()).hexdigest()
        count = self.observations.get(digest, 0)
        if count > MAX_REPEATS:
            raise PlanLimit
        self.observations[digest] = count + 1
        return decode_json(raw.encode())


def save_continuation(
    runtime: DynamicRuntime, principal: PrivacyPrincipal, outcome: dict, message: str, budget: Budget,
) -> None:
    """Прикрепляет обезличенную цель к зашифрованному проекту до показа подтверждения."""
    operation = outcome["confirmation"]["operation_id"]
    state, previous = runtime._read(operation, principal)
    if state["status"] != "draft":
        raise ValueError("Проект изменился.")
    state["continuation"] = {"request": message, "budget": asdict(budget)}
    runtime._save(state, principal, previous)


def claim_continuation(runtime: DynamicRuntime, principal: PrivacyPrincipal, operation: str) -> dict | None:
    """Однократно забирает продолжение по окончательной квитанции, включая повтор после сбоя."""
    saved = runtime._read(operation, principal)
    if not saved:
        return None
    state, previous = saved
    continuation = state.pop("continuation", None)
    if continuation is None or state["status"] not in {"succeeded", "cancelled"}:
        return None
    runtime._save(state, principal, previous)
    return continuation


def advance(
    *, request: str, budget: Budget, outcome: dict, model: Any, catalog: Callable[[], dict[str, ExternalTool]],
    invoke: Callable[[ExternalTool, dict, str | None], dict], runtime: DynamicRuntime, principal: PrivacyPrincipal,
) -> dict:
    """Принимает новое решение после каждого результата, оставляя факты исполнения за журналом."""
    while outcome["status"] in {"external_result", "operation_completed", "operation_cancelled"}:
        observation = budget.observe(outcome)
        available = catalog()
        prompt = canonical_json({
            "request": request, "observation": observation, "tools": descriptors(available),
        }).decode()
        schema = Step.model_json_schema()
        budget.reserve(STEP_INSTRUCTION, prompt, schema)
        runtime.privacy.validate_llm_egress(
            instruction=STEP_INSTRUCTION, message=prompt, response_schema=schema, principal=principal,
        )
        generate = getattr(model, "generate_structured", None)
        if not callable(generate):
            raise ModelCallError("Модель не поддерживает продолжение.")
        raw = generate(STEP_INSTRUCTION, prompt, response_schema=schema)
        if not isinstance(raw, str):
            raise ValueError("Ожидается решение модели.")
        budget.charge(raw)
        step = Step.model_validate(decode_json(raw.encode()))
        if step.route == "finish" and step.model_fields_set == {"route"}:
            return outcome
        if step.route == "clarify" and step.text and step.model_fields_set == {"route", "text"}:
            runtime.privacy.validate_llm_egress(instruction="", message=step.text, principal=principal)
            return {"status": "clarify", "message": step.text}
        if step.route != "external" or not step.tool_id or step.arguments is None or step.text is not None:
            raise ValueError("Неверный шаг.")
        tool = available.get(step.tool_id)
        if tool is None:
            raise ValueError("Инструмент недоступен.")
        budget.admit(tool, step.arguments, step.cancel_operation_id)
        outcome = invoke(tool, step.arguments, step.cancel_operation_id)
    if outcome["status"] == "awaiting_confirmation":
        save_continuation(runtime, principal, outcome, request, budget)
    return outcome
