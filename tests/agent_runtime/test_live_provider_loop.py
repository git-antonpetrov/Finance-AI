"""Проверяет подготовку банковского поручения в штатном цикле Supervisor."""

import json
from pathlib import Path

import pytest

from src.agent_runtime import Supervisor
from src.agent_runtime.jobs.dialog_history import _terms
from src.agent_runtime.privacy import PrivacyEngine
from src.agent_runtime.tools.connectors.runtime import DynamicRuntime
from src.common.wire.connector import (
    ExternalToolV2, WireResult, canonical_json, preview_digest, provider_schemas, provider_tool_id,
)

_PROVIDER = "alfa_web"
_SELECTION = {"snapshot": "b" * 64, "ref": "final"}
_FIELDS = {"destination": "Merchant", "amount": "12.34", "currency": "RUB", "fee": "0.05", "source": "Wallet"}


def _tool(action: str) -> ExternalToolV2:
    """Создаёт описание с закрытыми схемами провода v2."""
    domain, inputs, outputs = provider_schemas(_PROVIDER, action)
    return ExternalToolV2(
        kind="browser", digest="c" * 64, tool_id=provider_tool_id(_PROVIDER, action, "alice", "link"),
        domain=domain, version=1, description=action, effect="write" if action == "commit" else "read",
        supports_status=action == "commit", input_schema=inputs, output_schema=outputs, connection_id="link",
        provider_id=_PROVIDER, owners=["alice"],
    )


class Driver:
    """Имитирует снимки и сверяет фактические параметры единственной отправки."""

    def __init__(self, fault: str = "") -> None:
        """Закрепляет набор инструментов владельца."""
        self.tools = {tool.tool_id: tool for tool in map(_tool, ("observe", "navigate", "prepare", "commit"))}
        self.calls = []
        self.fault = fault

    def available(self, client_id: str) -> dict:
        """Предоставляет только каталог тестового владельца."""
        assert client_id == "alice"
        return self.tools

    def call(self, tool: ExternalToolV2, *, client_id: str, arguments: dict, operation_id: str, **options) -> WireResult:
        """Подменяет одно свойство ответа при отрицательной проверке."""
        assert client_id == "alice" and tool.connection_id == "link"
        action = tool.description
        self.calls.append(action)
        if action in {"observe", "navigate"}:
            if action == "navigate":
                assert arguments == {"snapshot": "a" * 64, "ref": "first", "action": "open"}
            ref = "first" if action == "observe" else "final"
            data = dict(snapshot=("a" if ref == "first" else "b") * 64, summary="Page",
                        controls=[dict(ref=ref, role="button", label="Next")])
        elif action == "prepare":
            assert arguments == _SELECTION
            preview = canonical_json(dict(action="payment", fields=_FIELDS)).decode()
            digest = preview_digest(**arguments, preview=preview)
            self.prepared = dict(arguments, preview=preview, intent_digest_value=digest)
            data = dict(self.prepared)
            if self.fault == "operation":
                operation_id = "other"
            if self.fault in data:
                data[self.fault] = "d" * 64
        else:
            assert options["confirmed"] and arguments == self.prepared
            data = dict(receipt="R42", summary="Done")
        return WireResult(operation_id=operation_id, status="succeeded", data=data)


class Model:
    """Выбирает элементы без доступа к закрытым условиям."""

    def generate_structured(self, instruction: str, message: str, *, response_schema: dict) -> str:
        """Проверяет схему каждого шага и отсутствие результата подготовки."""
        prompt = json.loads(message)
        tools = {item["description"]: item for item in prompt["tools"]}
        assert "prepare" not in tools and "Merchant" not in message and "intent_digest_value" not in message
        assert tools["commit"]["input_schema"]["properties"].keys() == _SELECTION.keys()
        if "observation" not in prompt:
            return json.dumps(dict(route="external", tool_id=tools["observe"]["tool_id"], arguments={},
                                   continue_after_result=True))
        data = prompt["observation"]["data"]
        if "receipt" in data:
            return json.dumps(dict(route="finish"))
        ref = data["controls"][0]["ref"]
        args = dict(snapshot=data["snapshot"], ref=ref)
        if ref == "first":
            args["action"] = "open"
        tool = tools["navigate" if ref == "first" else "commit"]
        return json.dumps(dict(route="external", tool_id=tool["tool_id"], arguments=args))


def test_live_loop(tmp_path: Path) -> None:
    """Проходит чтение, переход, подготовку, создание проекта и однократное подтверждение."""
    driver = Driver()
    with PrivacyEngine.for_runtime() as privacy:
        runtime = DynamicRuntime(driver, privacy, str(tmp_path / "state.db"))
        supervisor = Supervisor(Model(), dynamic_runtime=runtime, privacy_engine=privacy)
        context = dict(client_id="alice", thread_id="thread")
        result = supervisor.run("Оплати заказ", **context)
        assert result.status == "awaiting_confirmation" and driver.calls == ["observe", "navigate", "prepare"]
        draft = result.confirmation
        assert "Merchant" not in str(draft) and "preview" not in str(draft)
        principal = Supervisor._dialog_principal("alice", "thread")
        state, _ = runtime._read(draft["operation_id"], principal)
        assert _terms(state["draft"])["recipient"] == "Merchant"
        decision = dict(context, operation_id=draft["operation_id"], draft_hash=draft["draft_hash"], approved=True)
        assert supervisor.resume(**decision).status == "operation_completed"
        assert supervisor.resume(**decision).status == "operation_completed"
        assert driver.calls == ["observe", "navigate", "prepare", "commit"]
        supervisor.close()


@pytest.mark.parametrize("fault", ["operation", "snapshot", "ref", "intent_digest_value", "model", "sibling"])
def test_invalid_preparation(tmp_path: Path, fault: str) -> None:
    """Запрещает подмену привязки, условий и инструмента даже при прямом выборе."""
    driver = Driver(fault)
    if fault == "sibling":
        driver.tools[_tool("prepare").tool_id] = _tool("observe")
    with PrivacyEngine.for_runtime() as privacy:
        runtime = DynamicRuntime(driver, privacy, str(tmp_path / "state.db"))
        principal = Supervisor._dialog_principal("alice", "thread")
        args = dict(_SELECTION, preview="forged") if fault == "model" else _SELECTION
        with pytest.raises(ValueError):
            runtime.prepare_commit(_tool("commit"), args, principal)
        assert driver.calls == ([] if fault in {"model", "sibling"} else ["prepare"])
        assert runtime.run(_tool("prepare"), principal=principal, arguments=_SELECTION,
                           allowed_tokens=())["status"] == "operation_rejected"


def test_direct_selection(tmp_path: Path) -> None:
    """Компилирует первый выбор до авторизации и отклоняет переданные моделью условия."""
    driver = Driver()

    class Direct:
        """Выбирает запись по ранее полученному снимку."""

        arguments = _SELECTION

        def generate(self, instruction: str, message: str) -> str:
            """Возвращает только модельную часть команды."""
            return json.dumps(dict(route="external", tool_id=_tool("commit").tool_id, arguments=self.arguments))

    with PrivacyEngine.for_runtime() as privacy:
        runtime = DynamicRuntime(driver, privacy, str(tmp_path / "state.db"))
        model = Direct()
        supervisor = Supervisor(model, dynamic_runtime=runtime, privacy_engine=privacy)
        context = dict(client_id="alice", thread_id="direct")
        draft = supervisor.run("Оплати заказ", **context)
        assert draft.status == "awaiting_confirmation" and driver.calls == ["prepare"]
        model.arguments = driver.prepared
        assert supervisor.run("Оплати заказ", **context).status == "branch_unavailable"
        assert driver.calls == ["prepare"]
        supervisor.close()
