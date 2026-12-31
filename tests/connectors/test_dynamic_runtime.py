"""Проверяет динамический маршрут штатного сервиса и привязки подтверждений к каталогу."""

import base64
from contextlib import closing
import json
import os
import time
from tests.helpers import pg_support
from pathlib import Path
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import httpx
import pytest

from src.agent_runtime.agents.supervisor import execution
from src.agent_runtime.agents.supervisor.coordination import execute_transfer_pair
from src.agent_runtime.agents.supervisor.policy import PolicyEngine
from src.agent_runtime.jobs import proactive
from src.agent_runtime.jobs.queue import Jobs
from src.agent_runtime.jobs.scheduler import Schedule, Scheduler
from src.agent_runtime.storage.authority import AuthorityStore
from src.agent_runtime.api import server as service
from src.agent_runtime.storage import postgres
from src.agent_runtime.tools.connectors.runtime import DelegatedCall, DynamicRuntime
from src.agent_runtime.tools.connectors.gateway import ExternalDenied, ExternalGateway, ExternalUncertain
from src.agent_runtime.privacy import PrivacyEngine, PrivacyPrincipal, PrivacyScope
from src.agent_runtime.privacy.models import EntityCategory
from src.common.wire.connector import (
    DelegationClaims, DelegationProof, DelegationVerifier, ExternalTool, ExternalToolV2, WireResult,
    canonical_json, decode_json, intent_digest,
)
from src.connectors import service as connector_service
from tests.agent_runtime.test_agent_runtime import _seed_entitlement_and_job
from tests.agent_runtime.test_agent_runtime_service import (
    _DIALOGS,
    _result,
    _signed,
    _sync_entitlements,
    issuer as issuer,
)
from tests.agent_runtime.test_authority import Provider, TERMS, _prepare
from tests.connectors.test_connector_wire import GatewayFixture, _body, _signed as signed_catalog
from tests.connectors.test_connectors import _delegate, _public, _publish


def _tool(*, write: bool = True, disclose: bool = False) -> ExternalTool:
    """Объявляет новый инструмент с произвольным идентификатором вне статического реестра."""
    schema = {
        "type": "object", "properties": {"message": {"type": "string"}},
        "required": ["message"], "additionalProperties": False,
    }
    return ExternalTool(
        tool_id="test.demo", domain="bank", version=1, description="Проверка",
        effect="write" if write else "read", input_schema=schema, output_schema=schema,
        connection_id="client-bank", provider_id="provider", owners=["alice"], kind="api",
        digest="a" * 64, supports_status=write, supports_cancel=write,
        disclose={"message": "phone"} if disclose else {},
    )


def test_read_candidates_require_pinned_owner_and_contract(tmp_path: Path) -> None:
    """Отбирает только явно разрешённые совместимые чтения без вызова запасного поставщика."""
    primary = _tool(write=False)
    backup = primary.model_copy(update={"tool_id": "backup", "provider_id": "second", "connection_id": "other"})
    alternatives = [
        primary.model_copy(update={"tool_id": f"bad{i}", **changes})
        for i, changes in enumerate((
            {"owners": ["bob"]}, {"enabled": False}, {"version": 2}, {"domain": "invest"},
            {"input_schema": {}}, {"output_schema": {}}, {"effect": "write", "supports_status": True},
        ))
    ]
    gateway = _Gateway(tmp_path / "calls", primary)
    principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "thread")
    catalog = {item.tool_id: item for item in [backup, *alternatives]}
    with patch.object(gateway, "available", return_value=catalog):
        runtime = DynamicRuntime(gateway, Mock(spec=PrivacyEngine), str(tmp_path / "state.db"))
        assert runtime.read_candidates(principal, primary) == ()
        assert runtime.read_candidates(principal, primary, (*alternatives, backup, backup)) == (backup,)
        assert runtime.read_candidates(principal, _tool(), (backup,)) == ()
        assert runtime.read_candidates(principal, primary, (backup.model_copy(update={"digest": "b" * 64}),)) == ()
        catalog[primary.tool_id] = primary
        assert runtime.read_candidates(principal, primary, (backup,)) == (primary, backup)
        assert not gateway.path.exists()


def test_gateway_v2_admission_and_protocol_floor(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """Проверяет четыре режима через шлюз и сервис, журнал отправки и запрет отката после перезапуска."""
    signer, authority = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    path = tmp_path / "catalog.json"
    state = str(tmp_path / "state.db")
    settings = dict(key=_public(signer), directory=tmp_path, state=state, writes=True)
    verifier = DelegationVerifier(issuer_key=_public(authority), is_active=lambda claims: claims.grant_version == 7)
    gateway = ExternalGateway(**settings, verifier=verifier)
    principal = PrivacyPrincipal("owner", PrivacyScope.DIALOG, "thread")
    requests = []
    app = connector_service.create_app("api", _public(signer), path, tmp_path, verifier=verifier)
    with TestClient(app) as client, PrivacyEngine.for_runtime() as privacy:
        def exchange(kind: str, method: str, body: bytes | None = None) -> bytes:
            """Читает подписанный файл напрямую для независимой проверки защиты шлюза от отката."""
            if kind != "api":
                raise FileNotFoundError
            if body is None:
                return path.read_bytes()
            requests.append(decode_json(body))
            response = client.post(f"/v1/{method}", content=body)
            assert response.status_code == 200
            return response.content

        runtime = DynamicRuntime(gateway, privacy, state)
        result = WireResult(operation_id="ticket", status="succeeded", data={"count": 1})
        with (
            patch.object(gateway, "_exchange", side_effect=exchange),
            patch.object(connector_service, "call_driver", return_value=result),
        ):
            _publish(path, signer, "api")
            tool = runtime.available("owner")["custom.lookup"]
            params = dict(client_id="owner", operation_id="ticket", arguments={})
            assert gateway.call(tool, **params) == result
            assert requests.pop()["confirmed"] is False
            _publish(path, signer, "api", protocol=2, revision=2)
            tool = runtime.available("owner")["custom.lookup"]
            assert gateway.call(tool, **params) == result
            data = _publish(path, signer, "api", protocol=2, revision=3, effect="write")
            tool = runtime.available("owner")["custom.lookup"]
            assert runtime.select_delegated_write(principal, tool) == tool
            assert runtime.select_delegated_write(principal, tool.model_copy(update={"digest": "b" * 64})) is None
            proof = DelegationProof.model_validate(_delegate(data, authority)["authorization"]["proof"])
            args = data["arguments"]
            draft = runtime.run(tool, principal=principal, arguments=args, allowed_tokens=())
            assert draft["status"] == "awaiting_confirmation" and len(requests) == 1
            assert proof.signature not in str(draft)
            write = dict(params, arguments=args)
            with pytest.raises(ExternalDenied):
                gateway.call(tool, **write, proof=proof, confirmed=True)
            with pytest.raises(ExternalDenied):
                gateway.call(tool, **write)
            assert gateway.call(tool, **write, proof=proof) == result
            with pytest.raises(ExternalUncertain):
                gateway.call(tool, **write, proof=proof)
            assert gateway.call(tool, **params, method="get_status") == result
            assert gateway.call(tool, **params, method="cancel", confirmed=True) == result
        assert [item["authorization"]["mode"] for item in requests] == [
            "read", "delegated", "status", "user_confirmed",
        ]
        assert all(item["protocol"] == 2 and "confirmed" not in item for item in requests)
        assert proof.signature not in caplog.text and proof.signature.encode() not in pg_support.dump_bytes(state)
        restarted = ExternalGateway(**settings)
        with patch.object(restarted, "_exchange", side_effect=exchange):
            _publish(path, signer, "api", revision=4)
            assert not restarted.available("owner")
            _publish(path, signer, "api", protocol=2, revision=3, effect="read")
            assert not restarted.available("owner")
            _publish(path, signer, "api", protocol=2, revision=4)
            assert restarted.available("owner")


class _Gateway:
    """Имитирует обрыв при первой отправке, сохраняя порядок вызовов без реквизитов."""

    def __init__(self, path: Path, tool: ExternalTool) -> None:
        self.path = path
        self.tool = tool

    def available(self, client_id: str) -> dict:
        assert client_id == "alice"
        return {self.tool.tool_id: self.tool}

    def call(
        self, tool: ExternalTool, *, client_id: str, arguments: dict, operation_id: str,
        method: str = "execute", confirmed: bool = False,
    ) -> WireResult:
        assert tool == self.tool and client_id == "alice"
        assert confirmed == (tool.effect == "write" and method != "get_status")
        if method == "execute":
            if tool.tool_id == "test.payment":
                assert arguments == {"recipient": "Demo", "amount": "10.00", "currency": "RUB", "fee": "0.00"}
            else:
                assert arguments == {"message": "+79991112233" if tool.disclose else "test"}
        else:
            assert not arguments
        with self.path.open("a") as log:
            log.write(f"{method} {operation_id}\n")
        if tool.effect == "write" and method == "execute":
            raise ExternalUncertain
        return WireResult(
            operation_id=operation_id, status="cancelled" if method == "cancel" else "succeeded",
            data={"message": "Телефон +79991112233"},
        )


def test_ambiguous_write_breaker_survives_restart(tmp_path: Path) -> None:
    """Прерывает сверку после трёх сбоев, сохраняя один идентификатор и одну отправку."""
    gateway = _Gateway(tmp_path / "calls", _tool())
    principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "thread")
    path = str(tmp_path / "state.db")
    with PrivacyEngine.for_runtime() as privacy:
        runtime = DynamicRuntime(gateway, privacy, path)
        draft = runtime.run(gateway.tool, arguments={"message": "test"}, principal=principal, allowed_tokens=())
        refs = {name: draft["confirmation"][name] for name in ("operation_id", "draft_hash")}
        assert runtime.resume(**refs, principal=principal, approved=True)["status"] == "operation_uncertain"
        with patch.object(gateway, "call", side_effect=ExternalUncertain) as remote:
            for _ in range(3):
                result = DynamicRuntime(gateway, privacy, path).resume(**refs, principal=principal, approved=True)
                assert result["status"] == "operation_uncertain"
            assert DynamicRuntime(gateway, privacy, path).resume(
                **refs, principal=principal, approved=True
            )["requires_manual_review"]
            assert remote.call_count == 3
            for call in remote.call_args_list:
                assert call.kwargs["method"] == "get_status"
                assert call.kwargs["operation_id"] == refs["operation_id"]
        assert gateway.path.read_text().splitlines() == ["execute " + refs["operation_id"]]


def test_recheck_after_draft_consumption(tmp_path: Path) -> None:
    """Закрывает отправку при отзыве после записи намерения и исключает обход при повторе."""
    gateway = _Gateway(tmp_path / "calls", _tool())
    principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "thread")
    guard = Mock(side_effect=[None, None, PermissionError()])
    with PrivacyEngine.for_runtime() as privacy:
        runtime = DynamicRuntime(gateway, privacy, str(tmp_path / "state.db"))
        draft = runtime.run(
            gateway.tool, arguments={"message": "test"}, principal=principal, allowed_tokens=(), authorize=guard,
        )
        refs = {name: draft["confirmation"][name] for name in ("operation_id", "draft_hash")}
        assert runtime.resume(**refs, principal=principal, approved=True)["status"] == "operation_rejected"
        with pytest.raises(PermissionError):
            runtime.resume(**refs, principal=principal, approved=True, authorize=guard)
        assert runtime.resume(**refs, principal=principal, approved=True, authorize=Mock())["status"] == "operation_rejected"
        assert guard.call_count == 3
        assert not gateway.path.exists()


class _Model:
    """Использует только предоставленный каталог без внутренних идентификаторов."""

    def generate_structured(self, instruction: str, message: str, *, response_schema: dict) -> str:
        assert "external" in instruction and "external" in str(response_schema)
        assert "alice" not in message and "client-bank" not in message
        tool, = json.loads(message)["tools"]
        if tool["tool_id"] == "test.payment":
            args = {"recipient": "Demo", "amount": "10.00", "currency": "RUB", "fee": "0.00"}
        else:
            args = {"message": "test"}
        return json.dumps({"route": "external", "tool_id": tool["tool_id"], "arguments": args})


def _execute(**kwargs: object) -> dict:
    """Заменяет платную модель и удалённый провайдер внутри дочернего процесса."""
    path = Path(os.environ["TEST_RUNTIME_STATE"]).with_suffix(".calls")
    payment_schema = {
        "type": "object",
        "properties": {
            "recipient": {"type": "string"},
            "amount": {"type": "string"},
            "currency": {"type": "string"},
            "fee": {"type": "string"},
        },
        "required": ["recipient", "amount", "currency", "fee"],
        "additionalProperties": False,
    }
    tool = _tool().model_copy(update={"tool_id": "test.payment", "input_schema": payment_schema})
    with (
        patch.object(execution, "VertexModel", return_value=_Model()),
        patch.object(execution.ExternalGateway, "from_env", return_value=_Gateway(path, tool)),
    ):
        pg_support.use_worker_state()
        return execution.execute(**kwargs)


@pytest.mark.usefixtures("issuer")
def test_multidomain_summary_uses_external_analytics(tmp_path: Path) -> None:
    """Сводка нескольких доменов доступна через внешний каталог при отключённых симуляциях."""
    tool = _tool(write=False).model_copy(update={"domain": "analytics", "description": "Общая сводка"})
    gateway = _Gateway(tmp_path / "calls", tool)
    job_context = _seed_entitlement_and_job(Path(os.environ["TEST_RUNTIME_STATE"]), "alice", tier="Pro", version=1)
    with (
        patch.object(execution, "VertexModel", return_value=_Model()),
        patch.object(execution.ExternalGateway, "from_env", return_value=gateway),
    ):
        result = execution.execute(
            client_id="alice", thread_id="summary", message="Покажи сводку по банку и инвестициям",
            approved=None, operation_id=None, draft_hash=None, job_context=job_context,
        )
    assert result["route"] == "external" and result["status"] == "external_result"
    assert result["external_data"]["tool_id"] == tool.tool_id
    assert gateway.path.read_text().count("execute") == 1


@pytest.mark.parametrize("downgrade", [None, 0, 1, 2])
def test_signed_decision_across_restart(
    issuer: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch, downgrade: int | None,
) -> None:
    """После неопределённого исхода повторное решение запускает только проверку статуса."""
    monkeypatch.setattr(service, "execute", _execute)
    calls = Path(os.environ["TEST_RUNTIME_STATE"]).with_suffix(".calls")
    with TestClient(service._create_app()) as client:
        _sync_entitlements(client, issuer, tier="Pro", modes={"payment": "manual"})
        thread = client.post(_DIALOGS, headers=_signed(issuer)).json()["thread_id"]
        path = f"{_DIALOGS}/{thread}/messages"
        body = json.dumps({"message": "test"}).encode()
        receipt = client.post(path, headers=_signed(issuer, path, "messages:send", body), content=body)
        draft = _result(client, issuer, receipt.json()["task_id"])
        assert draft["status"] == "awaiting_confirmation", draft
        assert not calls.exists()
    refs = {name: draft["confirmation"][name] for name in ("operation_id", "draft_hash")}
    path = f"{_DIALOGS}/{thread}/decisions"
    body = json.dumps({**refs, "approved": True}).encode()
    with TestClient(service._create_app()) as client:
        if downgrade == 0:
            _sync_entitlements(client, issuer, tier="Free", version=2)
        receipt = client.post(path, headers=_signed(issuer, path, "operations:decide", body), content=body)
        assert receipt.status_code == 202, receipt.text
        if downgrade == 0:
            task_path = "/v1/tasks/" + receipt.json()["task_id"]
            deadline = time.monotonic() + 40
            while True:
                task = client.get(task_path, headers=_signed(issuer, task_path, "tasks:read")).json()
                if task["status"] not in {"queued", "running"}:
                    break
                assert time.monotonic() < deadline
                time.sleep(0.1)
            assert task["status"] == "failed" and task["error"] == "access_denied"
            assert not calls.exists()
        else:
            result = _result(client, issuer, receipt.json()["task_id"])
            assert result["status"] == "operation_uncertain", result
            assert "79991112233" not in str(result)
        # Повторное решение с новым request_id запрещено схемой 5 (409 decision_conflict).
        repeat = client.post(path, headers=_signed(issuer, path, "operations:decide", body), content=body)
        assert repeat.status_code == 409 and repeat.json()["detail"] == "decision_conflict"
    for index, expected in ((1, "operation_completed"), (2, "operation_completed")):
        state_path = Path(os.environ["TEST_RUNTIME_STATE"])
        if downgrade == 0:
            expected = "operation_uncertain" if index == 1 else "operation_completed"
            job_context = _seed_entitlement_and_job(
                state_path, "alice", tier="Pro", modes={"payment": "manual"}, version=3,
            )
        elif downgrade == 1:
            expected = "operation_uncertain"
            job_context = _seed_entitlement_and_job(state_path, "alice", tier="Free", version=2)
        elif downgrade == 2 and index == 2:
            job_context = _seed_entitlement_and_job(state_path, "alice", tier="Free", version=2)
        else:
            job_context = _seed_entitlement_and_job(
                state_path, "alice", tier="Pro", modes={"payment": "manual"}, version=1,
            )
        result = _execute(
            client_id="alice", thread_id=thread, message=None, approved=True, job_context=job_context, **refs,
        )
        assert result["status"] == expected, result
        assert "79991112233" not in str(result)
        if downgrade == 1:
            assert result["requires_manual_review"]
    methods = ("execute",) if downgrade == 1 else ("execute", "get_status")
    assert calls.read_text().splitlines() == [f"{method} {refs['operation_id']}" for method in methods]


def test_dynamic_privacy_and_revocation(tmp_path: Path) -> None:
    """Отклоняет сырые ПДн, чужой диалог и отозванную версию до отправки."""
    gateway = _Gateway(tmp_path / "calls", _tool(write=False))
    principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "thread")
    with PrivacyEngine.for_runtime() as privacy:
        runtime = DynamicRuntime(gateway, privacy, str(tmp_path / "state.db"))
        token = privacy.tokenize_value("+79991112233", category=EntityCategory.PHONE, principal=principal)
        for value in ("+79991112233", token):
            result = runtime.run(
                gateway.tool, arguments={"message": value}, principal=principal, allowed_tokens=(token,),
            )
            assert result["status"] == "operation_rejected"
        assert not gateway.path.exists()
        result = runtime.run(gateway.tool, arguments={"message": "test"}, principal=principal, allowed_tokens=())
        assert result["status"] == "external_result" and "79991112233" not in str(result)
        gateway.tool = _tool(disclose=True)
        result = runtime.run(gateway.tool, arguments={"message": token}, principal=principal, allowed_tokens=(token,))
        assert result["status"] == "awaiting_confirmation", result
        refs = {name: result["confirmation"][name] for name in ("operation_id", "draft_hash")}
        with pytest.raises(PermissionError):
            runtime.resume(**refs, principal=PrivacyPrincipal("alice", PrivacyScope.DIALOG, "other"), approved=True)
        gateway.tool = gateway.tool.model_copy(update={"digest": "b" * 64, "version": 2})
        assert runtime.resume(**refs, principal=principal, approved=True)["status"] == "operation_rejected"
        assert len(gateway.path.read_text().splitlines()) == 1
        assert b"79991112233" not in pg_support.dump_bytes(tmp_path / "state.db")


def test_confirmed_cancel_and_disclosure(tmp_path: Path) -> None:
    """Отмена требует собственного решения и привязана к уже отправленной операции."""
    gateway = _Gateway(tmp_path / "calls", _tool(disclose=True))
    principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "thread")
    with PrivacyEngine.for_runtime() as privacy:
        runtime = DynamicRuntime(gateway, privacy, str(tmp_path / "state.db"))
        token = privacy.tokenize_value("+79991112233", category=EntityCategory.PHONE, principal=principal)
        draft = runtime.run(gateway.tool, arguments={"message": token}, principal=principal, allowed_tokens=(token,))
        refs = {name: draft["confirmation"][name] for name in ("operation_id", "draft_hash")}
        cancel = {"arguments": {}, "cancel_operation_id": refs["operation_id"], "allowed_tokens": ()}
        assert runtime.run(gateway.tool, principal=principal, **cancel)["status"] == "operation_rejected"
        wrong = {**refs, "draft_hash": "0" * 64}
        assert runtime.resume(**wrong, principal=principal, approved=True)["status"] == "operation_rejected"
        assert not gateway.path.exists()
        assert runtime.resume(**refs, principal=principal, approved=True)["status"] == "operation_uncertain"
        cancellation = runtime.run(gateway.tool, principal=principal, **cancel)
        assert cancellation["status"] == "awaiting_confirmation"
        cancel_refs = {name: cancellation["confirmation"][name] for name in ("operation_id", "draft_hash")}
        assert cancel_refs["operation_id"] != refs["operation_id"]
        write = runtime._write_operation

        def interrupt(db, operation_id, owner, payload, previous):
            """Прерывает вторую запись после обновления исходного поручения."""
            if operation_id == cancel_refs["operation_id"] and db.in_transaction:
                current = runtime._read(operation_id, principal)
                if current[0]["status"] == "sending":
                    raise postgres.OperationalError()
            write(db, operation_id, owner, payload, previous)

        with patch.object(runtime, "_write_operation", side_effect=interrupt), pytest.raises(postgres.OperationalError):
            runtime.resume(**cancel_refs, principal=principal, approved=True)
        assert runtime._read(refs["operation_id"], principal)[0]["status"] == "sending"
        reply = WireResult(operation_id=refs["operation_id"], status="cancelled", data={})
        with patch.object(gateway, "call", return_value=reply) as remote:
            for _ in range(2):
                assert runtime.resume(**cancel_refs, principal=principal, approved=True)["status"] == "operation_cancelled"
            assert remote.call_count == 1 and remote.call_args.kwargs["method"] == "get_status"
        assert runtime.resume(**refs, principal=principal, approved=True)["status"] == "operation_cancelled"
        assert runtime.run(gateway.tool, principal=principal, **cancel)["status"] == "operation_rejected"
        methods = ("execute", "cancel")
        assert gateway.path.read_text().splitlines() == [f"{method} {refs['operation_id']}" for method in methods]


@pytest.mark.parametrize("interrupted", [False, True])
def test_cancel_after_execution_preserves_original_result(tmp_path: Path, interrupted: bool) -> None:
    """Успех исходной операции при отмене не превращает саму отмену в успешную."""
    gateway = _Gateway(tmp_path / "calls", _tool())
    principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "thread")
    with PrivacyEngine.for_runtime() as privacy:
        runtime = DynamicRuntime(gateway, privacy, str(tmp_path / "state.db"))
        draft = runtime.run(gateway.tool, arguments={"message": "test"}, principal=principal, allowed_tokens=())
        refs = {name: draft["confirmation"][name] for name in ("operation_id", "draft_hash")}
        assert runtime.resume(**refs, principal=principal, approved=True)["status"] == "operation_uncertain"
        cancellation = runtime.run(
            gateway.tool, principal=principal, arguments={}, allowed_tokens=(),
            cancel_operation_id=refs["operation_id"],
        )
        cancel_refs = {name: cancellation["confirmation"][name] for name in ("operation_id", "draft_hash")}
        reply = WireResult(operation_id=refs["operation_id"], status="succeeded", data={"message": "paid"})
        responses = [ExternalUncertain(), reply] if interrupted else [reply]
        with patch.object(gateway, "call", side_effect=responses) as call:
            if interrupted:
                pending = runtime.resume(**cancel_refs, principal=principal, approved=True)
                assert pending["status"] == "operation_uncertain"
            for _ in range(2):
                result = runtime.resume(**cancel_refs, principal=principal, approved=True)
                assert result["status"] == "operation_rejected"
                assert not result["external_data"]["data"]
                original = runtime.resume(**refs, principal=principal, approved=True)
                assert original["status"] == "operation_completed"
                assert original["external_data"]["data"] == {"message": "paid"}
            methods = [invocation.kwargs["method"] for invocation in call.call_args_list]
            assert methods == (["cancel", "get_status"] if interrupted else ["cancel"])


@pytest.mark.parametrize("race", ["none", "sending", "completed"])
def test_catalog_failure_during_approval(tmp_path: Path, race: str) -> None:
    """При недоступном каталоге сохраняет отказ либо учитывает конкурирующее решение."""
    gateway = _Gateway(tmp_path / "calls", _tool())
    principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "thread")
    with PrivacyEngine.for_runtime() as privacy:
        path = str(tmp_path / "state.db")
        runtime = DynamicRuntime(gateway, privacy, path)
        concurrent = DynamicRuntime(gateway, privacy, path)
        draft = runtime.run(gateway.tool, arguments={"message": "test"}, principal=principal, allowed_tokens=())
        refs = {name: draft["confirmation"][name] for name in ("operation_id", "draft_hash")}

        def unavailable(client_id: str) -> dict:
            if race != "none":
                assert concurrent.resume(**refs, principal=principal, approved=True)["status"] == "operation_uncertain"
            if race == "completed":
                assert concurrent.resume(**refs, principal=principal, approved=True)["status"] == "operation_completed"
            return {}

        with patch.object(runtime, "available", side_effect=unavailable):
            result = runtime.resume(**refs, principal=principal, approved=True)
        expected = {"none": "operation_rejected", "sending": "operation_uncertain", "completed": "operation_completed"}
        assert result["status"] == expected[race]
        replay = concurrent.resume(**refs, principal=principal, approved=True)
        if race == "none":
            assert result == replay and not gateway.path.exists()
        else:
            assert replay["status"] == "operation_completed"
            assert gateway.path.read_text().count("execute") == 1


@pytest.mark.parametrize("reason", ["expired", "legacy", "revoked"])
def test_invalid_draft_never_sends(tmp_path: Path, reason: str) -> None:
    """Исключает промежуточную отправку до проверки привязки и прав."""
    gateway = _Gateway(tmp_path / "calls", _tool())
    principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "thread")
    with PrivacyEngine.for_runtime() as privacy:
        runtime = DynamicRuntime(gateway, privacy, str(tmp_path / "state.db"))
        guard = Mock(side_effect=[None, PermissionError()]) if reason == "revoked" else None
        draft = runtime.run(
            gateway.tool, arguments={"message": "test"}, principal=principal, allowed_tokens=(), authorize=guard,
        )
        refs = {key: draft["confirmation"][key] for key in ("operation_id", "draft_hash")}
        if reason == "legacy":
            state, previous = runtime._read(refs["operation_id"], principal)
            del state["guarded"]
            runtime._save(state, principal, previous)
        with (
            patch.object(runtime, "_save", wraps=runtime._save) as save,
            patch.object(privacy._store, "_is_expired", return_value=reason == "expired"),
        ):
            if reason == "revoked":
                with pytest.raises(PermissionError):
                    runtime.resume(**refs, principal=principal, approved=True, authorize=guard)
                save.assert_not_called()
                assert not gateway.path.exists()
                retry = runtime.resume(**refs, principal=principal, approved=True, authorize=Mock())
                assert retry["status"] == "operation_uncertain"
                return
            result = runtime.resume(**refs, principal=principal, approved=True, authorize=guard)
            assert result["status"] == "operation_rejected"
            assert all(call.args[0]["status"] != "sending" for call in save.call_args_list)
        if reason != "legacy":
            assert runtime.resume(**refs, principal=principal, approved=True, authorize=Mock()) == result
        assert not gateway.path.exists()


def test_status_poll_is_exclusive_and_releases_owner(tmp_path: Path) -> None:
    """Сохраняет успех при конкуренции и освобождает права владельца до обращения к сети."""
    gateway = _Gateway(tmp_path / "calls", _tool())
    principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "thread")
    path = str(tmp_path / "state.db")
    lock = "hashtextextended(current_schema() || ':entitlements:alice', 0)"

    def authorize(tool_id: str, domain: str, db: postgres.Connection) -> None:
        """Блокирует смену тарифа на время проверки."""
        db.execute(f"SELECT pg_advisory_xact_lock({lock})")

    with PrivacyEngine.for_runtime() as privacy:
        runtime = DynamicRuntime(gateway, privacy, path)
        draft = runtime.run(
            gateway.tool, arguments={"message": "test"}, principal=principal, allowed_tokens=(), authorize=authorize,
        )
        refs = {key: draft["confirmation"][key] for key in ("operation_id", "draft_hash")}
        options = dict(refs, principal=principal, approved=True, authorize=authorize)
        assert runtime.resume(**options)["status"] == "operation_uncertain"
        assert runtime.resume(**dict(options, authorize=None))["requires_manual_review"]
        denied = runtime.resume(**dict(options, authorize=Mock(side_effect=PermissionError)))
        assert denied["requires_manual_review"]
        assert "status_checks" not in runtime._read(refs["operation_id"], principal)[0]
        assert runtime.resume(**dict(options, approved=False))["requires_manual_review"]
        with patch.object(gateway, "available", return_value={}):
            assert runtime.resume(**options)["requires_manual_review"]
        pending = WireResult(operation_id=refs["operation_id"], status="pending", data={})
        with patch.object(gateway, "call", return_value=pending) as remote:
            for _ in range(4):
                assert runtime.resume(**options)["external_data"]["status"] == "pending"
            assert remote.call_count == 4

        def settle(*args: object, **kwargs: object) -> WireResult:
            """Проверяет доступность блокировки и запускает конкурирующую сверку."""
            with closing(postgres.open_postgres(path)) as other, other:
                assert other.execute(f"SELECT pg_try_advisory_xact_lock({lock})").fetchone()[0]
            concurrent = DynamicRuntime(gateway, privacy, path).resume(**options)
            assert concurrent["status"] == "operation_uncertain"
            return WireResult(operation_id=refs["operation_id"], status="succeeded", data={"message": "ok"})

        with patch.object(gateway, "call", side_effect=settle) as remote:
            for _ in range(2):
                assert runtime.resume(**options)["status"] == "operation_completed"
            assert remote.call_count == 1


def _delegated_tool(connection: str = "primary") -> ExternalToolV2:
    """Описывает полный набор платёжных реквизитов из одной части операции."""
    text = {"type": "string"}
    account = {"type": "object", "additionalProperties": False,
               "properties": dict.fromkeys(("provider", "connection", "account"), text)}
    schema = {
        "type": "object", "additionalProperties": False,
        "properties": dict(action=text, instrument=text, amount=text, currency=text, payee=text,
                           source=account, destination=account),
    }
    return ExternalToolV2(**(_tool().model_dump() | dict(
        connection_id=connection, provider_id="bank", delegated_write=True, input_schema=schema,
    )))


@pytest.fixture
def delegated():
    """Использует отдельный ключ доказательств и проверяет подпись у границы провайдера."""
    with PrivacyEngine.for_runtime() as privacy, closing(postgres.open_postgres(postgres.state_locator())) as db:
        store = AuthorityStore(db, privacy.state_cipher, "alice")
        operation = _prepare(store, "transfer_self")
        gateway = Mock(spec=ExternalGateway)
        runtime = DynamicRuntime(gateway, privacy, postgres.state_locator())
        signer = Ed25519PrivateKey.generate()
        verifier = DelegationVerifier(_public(signer), store.is_active)
        requests = []

        def issue(request, grant):
            """Формирует новое доказательство для точного намерения."""
            claims = DelegationClaims(
                sub=request.client_id, provider_id=request.provider_id, connection_id=request.connection_id,
                tool_id=request.tool_id, instrument=grant.instrument, action=grant.action, grant_id=grant.grant_id,
                grant_version=grant.grant_version, expires_at=int(time.time()) + 60, intent_digest=intent_digest(request),
            )
            proof = DelegationProof(
                claims=claims, signature=base64.b64encode(signer.sign(canonical_json(claims.model_dump()))).decode(),
            )
            verifier.verify(request, proof)
            requests.append(request)
            return proof

        tool = _delegated_tool()
        gateway.available.return_value = {tool.tool_id: tool}
        kwargs = dict(principal=PrivacyPrincipal("alice", PrivacyScope.DIALOG, "thread"),
                      evidence=Provider(), issue_proof=issue)
        yield runtime, store, DelegatedCall(operation, tool), kwargs, requests


@pytest.mark.parametrize("scenario", [
    "execute_denied", "status_denied", "reused", "sending", "response", "rollback", "cancelled", "missing",
])
def test_delegated_recovery(delegated, scenario: str) -> None:
    """Проверяет обрывы по обе стороны вызова и совместную фиксацию состояния и лимита."""
    runtime, store, call, kwargs, requests = delegated
    remote = runtime.gateway.call
    query = "SELECT status FROM limit_reservations WHERE reservation_id='op:0'"
    success = WireResult(operation_id="op", status="succeeded", data={})
    remote.return_value = success
    if scenario in {"reused", "missing"}:
        assert PolicyEngine(store, kwargs["evidence"]).evaluate(call.operation).status == "reserved"
        if scenario == "missing":
            runtime.gateway.available.return_value = {}
            outcome = runtime.execute_delegated(call, **kwargs)
            assert outcome["requires_manual_review"]
            assert outcome["reconciliation_retryable"] is False
            remote.assert_not_called()
            assert store.db.execute(query).fetchone()[0] == "reserved"
            return
    if scenario in {"execute_denied", "cancelled"}:
        remote.side_effect = [ExternalDenied() if scenario == "execute_denied" else
                              WireResult(operation_id="op", status="cancelled", data={})]
        result = runtime.execute_delegated(call, **kwargs)
        assert result["external_data"]["status"] == ("rejected" if scenario == "execute_denied" else "cancelled")
        assert store.db.execute(query).fetchone()[0] == "released"
        assert runtime.execute_delegated(call, **kwargs) == result
        assert remote.call_count == 1
        return
    if scenario == "rollback":
        with patch.object(runtime, "_save", side_effect=RuntimeError), pytest.raises(RuntimeError):
            runtime.execute_delegated(call, **kwargs)
        assert not store.db.execute(query).fetchone()
        remote.assert_not_called()
        return
    if scenario == "status_denied":
        remote.side_effect = [ExternalUncertain(), ExternalDenied(), ExternalDenied(), ExternalDenied()]
        for attempt in range(5):
            outcome = runtime.execute_delegated(call, **kwargs)
            assert outcome["requires_manual_review"]
            assert outcome["reconciliation_retryable"] is (attempt == 0)
        assert [c.kwargs["method"] for c in remote.call_args_list] == ["execute"] + ["get_status"] * 3
        assert store.db.execute(query).fetchone()[0] == "reserved"
        return
    if scenario in {"sending", "response"}:
        target = "_send_delegated" if scenario == "sending" else "_settle_delegated"
        with patch.object(runtime, target, side_effect=RuntimeError), pytest.raises(RuntimeError):
            runtime.execute_delegated(call, **kwargs)
        assert store.db.execute(query).fetchone()[0] == "reserved"
        state, _ = runtime._read("op", kwargs["principal"])
        assert state["status"] == "sending" and state["reservation_keys"] == ["op:0"]
    restarted = DynamicRuntime(runtime.gateway, runtime.privacy, runtime.path)
    assert restarted.execute_delegated(call, **kwargs)["status"] == "operation_completed"
    assert store.db.execute(query).fetchone()[0] == "committed"
    assert remote.call_args.kwargs["method"] == "get_status" and remote.call_args.kwargs["proof"] is None
    assert len(requests) == (1 if scenario == "response" else 0)


@pytest.mark.parametrize("scenario", ["denied", "rejected", "uncertain", "stopped", "missing", "unapproved"])
def test_independent_compensation(delegated, scenario: str) -> None:
    """Разрешает обратный перевод только после доказанного отказа второй части."""
    runtime, store, first, kwargs, requests = delegated
    op, tool = first.operation, first.tool
    second = DelegatedCall(op.model_copy(update={"operation_id": "next"}), tool)
    leg = op.legs[0]
    reverse = leg.model_copy(update={"source": leg.destination, "destination": leg.source, "grant_id": "reverse"})
    if scenario != "unapproved":
        store.issue(reverse.model_dump(exclude={"amount", "distribution_grant_id", "entitlement_version"}) | TERMS)
    undo = DelegatedCall(op.model_copy(update={"operation_id": "undo", "legs": (reverse,)}), _delegated_tool("secondary"))
    gateway = runtime.gateway

    def send(target, *, operation_id, **params):
        """Вызывает остановку после успеха первой части или теряет ответ второй."""
        if operation_id == "next":
            gateway.available.return_value = {tool.tool_id: undo.tool}
            if scenario == "stopped":
                store.stop({"stop_id": "stop"}, active=True)
            if scenario == "uncertain":
                raise ExternalUncertain()
            if scenario == "denied":
                raise ExternalDenied()
            return WireResult(operation_id=operation_id, status="rejected", data={})
        return WireResult(operation_id=operation_id, status="succeeded", data={})

    gateway.call.side_effect = send
    result = execute_transfer_pair(runtime, first, second, None if scenario == "missing" else undo, **kwargs)
    keys = dict(store.db.execute("SELECT reservation_id,status FROM limit_reservations").fetchall())
    assert keys["op:0"] == "committed"
    assert keys["next:0"] == ("reserved" if scenario == "uncertain" else "released")
    if scenario in {"denied", "rejected"}:
        assert result["compensation"]["operation_id"] == "undo"
        assert keys["undo:0"] == "committed"
        assert [request.operation_id for request in requests] == ["op", "next", "undo"]
        assert len({c.kwargs["proof"].signature for c in gateway.call.call_args_list}) == 3
        assert execute_transfer_pair(runtime, first, second, undo, **kwargs) == result
        changed = DelegatedCall(undo.operation.model_copy(update={"operation_id": "other"}), undo.tool)
        assert execute_transfer_pair(runtime, first, second, changed, **kwargs)["requires_manual_review"]
        assert gateway.call.call_count == 3
    else:
        assert result["requires_manual_review"]
        assert gateway.call.call_count == 2 and "undo:0" not in keys


def test_delegated_atomic_settlement(delegated) -> None:
    """Откатывает закрытие обоих резервов при обрыве записи результата."""
    runtime, store, first, kwargs, _ = delegated
    leg = first.operation.legs[0]
    terms = leg.model_dump(exclude={"amount", "distribution_grant_id", "entitlement_version"})
    store.issue(terms | TERMS | {"grant_id": "distribution", "action": "balance_distribution"})
    operation = first.operation.model_copy(update={
        "action": "balance_distribution", "legs": (leg.model_copy(update={"distribution_grant_id": "distribution"}),),
    })
    call = DelegatedCall(operation, first.tool)
    remote = runtime.gateway.call
    remote.return_value = WireResult(operation_id="op", status="succeeded", data={})
    save = runtime._save

    def interrupt(state, *args, **options):
        """Прерывает транзакцию после обновления статуса операции."""
        payload = save(state, *args, **options)
        if state["status"] == "succeeded":
            raise RuntimeError
        return payload

    with patch.object(runtime, "_save", side_effect=interrupt), pytest.raises(RuntimeError):
        runtime.execute_delegated(call, **kwargs)
    query = "SELECT status FROM limit_reservations"
    assert [row[0] for row in store.db.execute(query)] == ["reserved", "reserved"]
    assert runtime._read("op", kwargs["principal"])[0]["status"] == "sending"
    assert runtime.execute_delegated(call, **kwargs)["status"] == "operation_completed"
    assert [row[0] for row in store.db.execute(query)] == ["committed", "committed"]
    assert [item.kwargs["method"] for item in remote.call_args_list] == ["execute", "get_status"]


def test_delegated_revocation_during_issue(delegated) -> None:
    """Остановка между выдачей доказательства и вызовом исключает отправку."""
    runtime, store, call, kwargs, _ = delegated
    issue = kwargs["issue_proof"]

    def stop(request, grant):
        """Проверяет несовпадение версии, владельца и остановку после подписи."""
        proof = issue(request, grant)
        assert not store.is_active(proof.claims.model_copy(update={"grant_version": 2}))
        assert not store.is_active(proof.claims.model_copy(update={"sub": "other"}))
        store.stop({"stop_id": "pause"}, active=True)
        assert not store.is_active(proof.claims)
        return proof

    kwargs["issue_proof"] = stop
    assert runtime.execute_delegated(call, **kwargs)["status"] == "operation_rejected"
    runtime.gateway.call.assert_not_called()
    assert store.db.execute("SELECT status FROM limit_reservations").fetchone()[0] == "released"


def test_delegated_ownership_expiry_during_issue_blocks_dispatch(
    delegated, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Истечение срока подтверждения владения счетами во время выдачи доказательства блокирует отправку."""
    from datetime import UTC, timedelta

    from src.agent_runtime.agents.supervisor.policy import Capability, Ownership

    runtime, store, call, kwargs, _ = delegated
    issue = kwargs["issue_proof"]
    base_now = store.now().astimezone(UTC)
    clock = [base_now]
    monkeypatch.setattr(AuthorityStore, "now", lambda self: clock[0])

    class ShortLivedOwnershipProvider:
        """Выдаёт подтверждение владения счётом со сроком действия ровно 1 секунда."""

        def lookup(self, owner: str, operation, index: int) -> Capability:
            """Формирует корректное подтверждение с 1-секундным сроком годности владения."""
            leg = operation.legs[index]
            ownership = tuple(
                Ownership(
                    account=account,
                    subject=owner,
                    authenticated=True,
                    observed_at=base_now - timedelta(seconds=1),
                    expires_at=base_now + timedelta(seconds=1),
                )
                for account in (leg.source, leg.destination)
            )
            return Capability(
                subject=owner,
                leg=leg,
                expires_at=base_now + timedelta(hours=1),
                supported=True,
                automatic=True,
                externally_enabled=True,
                approved_plan=True,
                ownership=ownership,
            )

    def delayed_issue(request, grant):
        """Имитирует задержку издателя доказательств до истечения 1-секундного срока владения."""
        proof = issue(request, grant)
        clock[0] = base_now + timedelta(seconds=2)
        return proof

    kwargs["evidence"] = ShortLivedOwnershipProvider()
    kwargs["issue_proof"] = delayed_issue
    result = runtime.execute_delegated(call, **kwargs)
    assert result["status"] == "operation_rejected"
    assert runtime.gateway.call.call_count == 0
    assert store.db.execute("SELECT status FROM limit_reservations").fetchone()[0] == "released"


@pytest.mark.parametrize("phase", ["checkpoint", "claim", "sending", "response"])
def test_restart_dispatch_through_runtime(delegated, phase: str) -> None:
    """Восстанавливает доставку по устойчивому идентификатору на четырёх границах сбоя."""
    runtime, store, first, kwargs, _ = delegated
    remote = runtime.gateway.call
    outcomes = []

    class Interrupted(BaseException):
        """Моделирует потерю процесса без записи результата доставки."""

    def deliver(dispatch: proactive.DelegatedDispatch) -> None:
        """Восстанавливает условия из доверенного плана и проверяет задание до допуска."""
        leg = first.operation.legs[0]
        assert (dispatch.client_id, dispatch.agent_id, dispatch.grant_id) == (store.owner, leg.agent_id, leg.grant_id)
        assert (dispatch.amount, dispatch.currency, dispatch.action) == (leg.amount, leg.currency, leg.action)
        operation = first.operation.model_copy(update={"operation_id": dispatch.operation_id})
        current = DynamicRuntime(runtime.gateway, runtime.privacy, runtime.path)
        outcomes.append(current.execute_delegated(DelegatedCall(operation, first.tool), **kwargs))

    with closing(Jobs(runtime.path, dict, enabled=False, delegated_executor=deliver)) as jobs:
        jobs.start()
        with jobs._db as db:
            scheduler = Scheduler(db, jobs._state_cipher)
            row = db.execute("SELECT 'alice' AS client_id, 'parent' AS task_id, 1 AS fence").fetchone()
            plan = Schedule(activity="replanning", grant_id="g", agent_id="agent", action="transfer_self")
            result = {"plan_version": 1, "version": 1, "alternatives": {"daily": "0.40"},
                      "measurement": {"currency": "RUB"}}
            proactive._enqueue_dispatch(scheduler, row, plan, "goal", result)
            key = db.execute("SELECT task_id FROM scheduled_tasks").fetchone()[0]
        remote.return_value = WireResult(operation_id=key, status="succeeded", data={})
        if phase != "checkpoint":
            with db:
                claim = jobs._background()
            if phase in {"sending", "response"}:
                target = "_send_delegated" if phase == "sending" else "_settle_delegated"
                with patch.object(DynamicRuntime, target, side_effect=Interrupted), pytest.raises(Interrupted):
                    jobs._deliver(claim)
                assert db.execute("SELECT status FROM limit_reservations").fetchone()[0] == "reserved"

    with closing(Jobs(runtime.path, dict, enabled=False, delegated_executor=deliver)) as jobs:
        jobs.start()
        with jobs._db as db:
            db.execute("UPDATE scheduled_tasks SET lease_until=now()-interval '1 second' WHERE status='running'")
            claim = jobs._background()
        jobs._deliver(claim)
        assert db.execute("SELECT count(*) FROM task_events").fetchone()[0] == 1
        assert db.execute("SELECT status FROM limit_reservations").fetchone()[0] == "committed"
        assert [item["status"] for item in outcomes] == ["operation_completed"]
        expected = {"sending": ["get_status"], "response": ["execute", "get_status"]}.get(phase, ["execute"])
        assert [c.kwargs["method"] for c in remote.call_args_list] == expected
        assert {c.kwargs["operation_id"] for c in remote.call_args_list} == {key}


@pytest.mark.parametrize("change", ["none", "revision", "binding", "expiry", "timeout"])
def test_status_only_after_restart(tmp_path: Path, change: str) -> None:
    """После потери ответа разрешает только сверку по действующему снимку и исходной отправке."""
    signer = Ed25519PrivateKey.generate()
    gateway = GatewayFixture(tmp_path, signer)
    tool = gateway.available("alice")["other.plan"]
    principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "thread")
    path = str(tmp_path / "state.db")
    with PrivacyEngine.for_runtime() as privacy:
        runtime = DynamicRuntime(gateway, privacy, path)
        params = dict(principal=principal, arguments={"day": 1}, allowed_tokens=())

        def draft() -> dict:
            """Создаёт отдельное подтверждение на каждое намерение."""
            value = runtime.run(tool, **params)["confirmation"]
            return {name: value[name] for name in ("operation_id", "draft_hash")}

        first, second = draft(), draft()
        gateway.outcome = "timeout"
        assert runtime.resume(**first, principal=principal, approved=True)["status"] == "operation_uncertain"
        assert gateway.calls == ["execute"]
        cancel = dict(params, cancel_operation_id=first["operation_id"], arguments={})
        cancellation = runtime.run(tool, **cancel)["confirmation"]
        readonly = GatewayFixture(tmp_path, signer, writes=False)
        readonly.catalogs = gateway.catalogs.copy()
        runtime = DynamicRuntime(readonly, privacy, path)
        assert not runtime.available("alice")
        assert runtime.run(tool, **params)["status"] == "operation_rejected"
        assert runtime.run(tool, **cancel)["status"] == "operation_rejected"
        for pending in (second, cancellation):
            assert runtime.resume(
                pending["operation_id"], draft_hash=pending["draft_hash"], principal=principal, approved=True,
            )["status"] == "operation_rejected"
        with pytest.raises(PermissionError):
            runtime.resume(**first, principal=PrivacyPrincipal("bob", PrivacyScope.DIALOG, "thread"), approved=True)
        with pytest.raises(ExternalDenied):
            readonly.call(tool, client_id="alice", arguments={}, operation_id=first["operation_id"], method="get_status")
        if change == "revision":
            readonly.catalogs["api"] = signed_catalog(signer, _body(2))
        elif change == "expiry":
            readonly.catalogs["api"] = signed_catalog(signer, dict(_body(), expires_at=1))
        elif change == "binding":
            with closing(postgres.open_postgres(path)) as db:
                db.execute("UPDATE connector_sends SET binding=%s", ("0" * 64,))
        if change == "timeout":
            snapshot = readonly._load("api")
            with patch.object(readonly, "_load", side_effect=[snapshot, httpx.ReadTimeout("catalog")]):
                result = runtime.resume(**first, principal=principal, approved=True)
            assert result["status"] == "operation_uncertain" and not readonly.calls
            assert runtime.resume(**first, principal=principal, approved=True)["status"] == "operation_completed"
            assert readonly.calls == ["get_status"]
            return
        result = runtime.resume(**first, principal=principal, approved=True)
        if change == "none":
            assert result["status"] == "operation_completed"
            assert runtime.resume(**first, principal=principal, approved=True) == result
            assert readonly.calls == ["get_status"]
            readonly.catalogs["api"] = signed_catalog(signer, _body(2))
            assert not readonly.available("alice")
            assert not gateway.available("alice")
        else:
            assert result["status"] == "operation_uncertain" and result["requires_manual_review"]
            assert not readonly.calls
