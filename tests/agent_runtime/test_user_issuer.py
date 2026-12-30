"""Проверяет исполнение через частный сервер, шлюз ядра и отдельный коннектор с тестовым драйвером."""

from base64 import b64encode
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import time
from unittest.mock import patch
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import pytest

from src.agent_runtime.api import user_issuer
from src.agent_runtime.api.server import _build_delegated_executor
from src.agent_runtime.api.user_issuer import verifier_from_env
from src.agent_runtime.jobs.proactive import DelegatedDispatch
from src.agent_runtime.jobs.queue import DispatchReconciliationPending
from src.agent_runtime.shared import transport
from src.agent_runtime.storage import postgres
from src.agent_runtime.storage.authority import AuthorityError
from src.agent_runtime.tools.connectors.gateway import ExternalGateway
from src.common.wire.connector import DriverRequestV2, WireResult, canonical_json
from src.common.wire.user_issuer import Check, Issue, Lookup, Operation
from src.connectors import service as connector
from src.user_server import operator, storage
from src.user_server.app import create_app
from tests.connectors.test_connectors import _public
from tests.connectors.test_dynamic_runtime import _delegated_tool, delegated as delegated
from tests.user_server.test_postgres import _serve_uds, database, mobile_chain, service  # noqa: F401


def test_key_separation(monkeypatch: pytest.MonkeyPatch) -> None:
    """Отклоняет неполный набор ключей и совпадение с любым из двух других назначений."""
    api, catalog, proof = (_public(Ed25519PrivateKey.generate()) for _ in range(3))
    monkeypatch.setenv("AGENT_RUNTIME_ISSUER_KEY", api)
    monkeypatch.setenv("AGENT_RUNTIME_CONNECTOR_KEY", catalog)
    monkeypatch.delenv("AGENT_RUNTIME_PROOF_KEY", raising=False)
    assert verifier_from_env() is None
    for key in (catalog, api, "invalid"):
        monkeypatch.setenv("AGENT_RUNTIME_PROOF_KEY", key)
        with pytest.raises(ValueError):
            _build_delegated_executor(postgres.state_locator())
    monkeypatch.setenv("AGENT_RUNTIME_PROOF_KEY", proof)
    monkeypatch.delenv("AGENT_RUNTIME_ISSUER_KEY")
    with pytest.raises(ValueError):
        ExternalGateway.from_env()


def _catalog(path: Path, signer: Ed25519PrivateKey, owner: str) -> str:
    """Публикует одну возможность перевода без реального провайдера."""
    tool = _delegated_tool().model_dump(exclude={"kind", "digest"})
    tool["owners"] = [owner]
    body = {"protocol": 2, "kind": "api", "revision": 1, "expires_at": int(time.time()) + 600, "tools": [tool]}
    raw = canonical_json(body)
    path.write_bytes(canonical_json({"catalog": body, "signature": b64encode(signer.sign(raw)).decode()}))
    return sha256(raw).hexdigest()


@pytest.mark.parametrize("proof_cleared", [False, True])
def test_dispatch_through_private_server(
    mobile_chain: tuple, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, proof_cleared: bool,  # noqa: F811
) -> None:
    """После потери ответа, отзыва и отключения доказательств допускает только сверку по исходной привязке."""
    client, private, (headers, _) = mobile_chain
    owner = client.get("/user/v1/profile", headers=headers).json()["subject"]
    call = private.portal.call
    proof, catalog, source, target = (Ed25519PrivateKey.generate() for _ in range(4))
    proof_file = tmp_path / "proof"
    proof_file.write_bytes(proof.private_bytes_raw())
    proof_file.chmod(0o400)
    config = replace(private.app.state.settings, proof_key_file=proof_file)
    monkeypatch.setenv("AGENT_RUNTIME_ISSUER_KEY", _public(config.runtime_key))
    monkeypatch.setenv("AGENT_RUNTIME_CONNECTOR_KEY", _public(catalog))
    monkeypatch.setenv("AGENT_RUNTIME_PROOF_KEY", _public(proof))
    monkeypatch.delenv("AGENT_RUNTIME_CONNECTOR_WRITES", raising=False)
    monkeypatch.setenv("CONNECTOR_KIND", "api")
    monkeypatch.setenv("CONNECTOR_CATALOG", str(tmp_path / "catalog"))
    store = storage.UserStore(private.app.state.user_store.pool, config)
    assert call(operator.execute, store, "tier", {
        "subject": owner, "tier": "Max", "modes": {"transfer_self": "automatic"},
    })
    for name, signing in (("primary", source), ("secondary", target)):
        assert call(operator.execute, store, "bind", {
            "subject": owner, "provider": "bank", "connection_id": name, "public_key": _public(signing),
        })

    def post(action: str, body: dict) -> None:
        """Передаёт подписанную команду владельца через оба HTTP-сокета."""
        response = client.post(
            "/user/v1/authority/" + action, headers={**headers, "X-Request-ID": str(uuid4())}, json=body,
        )
        assert response.status_code == 200

    grant = {
        "action": "transfer_self", "agent_id": "bank", "instrument": "account", "payee": "self",
        "risk": "low", "currency": "RUB", "grant_id": "test",
        "source": {"provider": "bank", "connection": "primary", "account": "a"},
        "destination": {"provider": "bank", "connection": "secondary", "account": "b"},
    }
    post("grants", {
        **grant, "grant_version": 3, "valid_from": "2020-01-01T00:00:00Z", "expires_at": "2099-01-01T00:00:00Z",
        "per_operation": "10", "per_day": "20", "per_month": "30",
    })
    plan = {"goal_id": "goal-1", "plan_version": 2, "source_task": "task-1", "source_fence": 4}
    dispatch = DelegatedDispatch(
        **plan, client_id=owner, operation_id="op-1", entitlement_version=2, grant_id="test", agent_id="bank",
        action="transfer_self", amount="10", currency="RUB",
    )
    operation = Operation(
        operation_id="op-1", registry_version=1, action="transfer_self",
        legs=[dict(grant, amount="10", entitlement_version=2)],
    )
    request = DriverRequestV2(
        protocol=2, mode="delegated", tool_id="test.demo", client_id=owner, provider_id="bank",
        connection_id="primary", digest=_catalog(tmp_path / "catalog", catalog, owner), operation_id="op-1",
        arguments=operation.legs[0].model_dump(exclude_none=True, exclude={
            "agent_id", "grant_id", "risk", "entitlement_version",
        }),
    )
    evidence = {
        **plan, "subject": owner, "operation": operation.model_dump(), "request": request.model_dump(),
        "grant_version": 3, "observed_at": int(time.time()) - 1, "expires_at": int(time.time()) + 240,
        "approved_plan": True, "automatic": True, "supported": True, "externally_enabled": True,
    }
    raw = canonical_json(evidence)
    assert call(operator.execute, store, "approve-evidence", {
        "evidence": evidence, "signature": b64encode(source.sign(b"finance-ai:capability:v1:" + raw)).decode(),
        "destination_signature": b64encode(target.sign(b"finance-ai:destination:v1:" + raw)).decode(),
    })
    attempts = []
    commands = []
    exchange = user_issuer._exchange

    def observe(command: Check | Issue | Lookup) -> dict:
        """Проверяет, что при сетевом обмене исполнитель не удерживает блокировку полномочий."""
        with closing(postgres.open_postgres()) as db, db:
            assert db.execute(
                "SELECT pg_try_advisory_xact_lock(hashtextextended(current_schema() || ':entitlements:' || %s, 0))",
                (owner,),
            ).fetchone()[0]
        commands.append(command.command)
        return exchange(command)

    monkeypatch.setattr(user_issuer, "_exchange", observe)

    async def driver(directory: Path, kind: str, method: str, command: DriverRequestV2, origins: dict) -> WireResult:
        """Имитирует потерю квитанции после единственной принятой записи."""
        attempts.append((method, command))
        if method == "execute":
            raise OSError
        return WireResult(operation_id=command.operation_id, status="succeeded", data={"message": "ok"})

    with TemporaryDirectory() as directory:
        root = Path(directory)
        issue, check, api = root / "issue" / "i", root / "check" / "c", root / "api" / "connector.sock"
        for path in (issue, check, api):
            path.parent.mkdir(mode=0o700)
        monkeypatch.setattr(transport, "USER_ISSUE_SOCKET", issue)
        monkeypatch.setattr(transport, "USER_CHECK_SOCKET", check)
        monkeypatch.setattr(connector, "_CHECK_SOCKET", check)
        monkeypatch.setenv("AGENT_RUNTIME_CONNECTOR_DIR", directory)
        monkeypatch.setattr(connector, "call_driver", driver)
        with patch.object(connector, "serve") as serve:
            connector.main()
        app = serve.call_args.args[0]
        config = replace(config, issue_socket=issue, check_socket=check)
        with (
            TestClient(create_app(settings=config)),
            _serve_uds(private, app, api),
        ):
            api.chmod(0o600)
            execute = _build_delegated_executor(postgres.state_locator())
            with pytest.raises(AuthorityError):
                execute(dispatch)
            monkeypatch.setenv("AGENT_RUNTIME_CONNECTOR_WRITES", "true")
            with pytest.raises(AuthorityError):
                execute(dispatch.model_copy(update={"source_fence": 5}))
            assert not attempts
            with pytest.raises(DispatchReconciliationPending):
                execute(dispatch)
            assert attempts == [("execute", request)]
            assert commands == ["evidence", "evidence", "issue", "active"]
            commands.clear()
            post("revoke", {"grant_id": "test"})
            with pytest.raises(AuthorityError):
                execute(dispatch.model_copy(update={"operation_id": "op-2"}))
            with pytest.raises(AuthorityError):
                execute(dispatch.model_copy(update={"source_fence": 5}))
            monkeypatch.setenv("AGENT_RUNTIME_CONNECTOR_WRITES", "false")
            if proof_cleared:
                monkeypatch.delenv("AGENT_RUNTIME_PROOF_KEY")
            restart = _build_delegated_executor(postgres.state_locator())
            with pytest.raises(AuthorityError):
                restart(dispatch.model_copy(update={"operation_id": "op-3"}))
            restart(dispatch)
            restart(dispatch)
            assert not commands
            assert [method for method, _ in attempts] == ["execute", "get_status"]
            assert attempts[1][1].operation_id == request.operation_id and not attempts[1][1].arguments


@pytest.mark.parametrize("failure", ["unapproved", "malformed", "issue", "outage"])
def test_invalid_issuer_response_blocks_send(delegated: tuple, failure: str) -> None:
    """Не вызывает коннектор при ошибке подтверждения или выдачи доказательства."""
    runtime, _, call, options, _ = delegated
    dispatch = DelegatedDispatch(
        client_id="alice", operation_id="op", source_task="task", source_fence=1, goal_id="goal",
        plan_version=1, entitlement_version=1, grant_id="g", agent_id="agent", action="transfer_self",
        amount="0.40", currency="RUB",
    )
    issuer = user_issuer.UserIssuer(dispatch)
    data = options["evidence"].lookup("alice", call.operation, 0).model_dump(mode="json")
    if failure == "unapproved":
        data["approved_plan"] = False
    if failure == "malformed":
        data["automatic"] = 1
    second = OSError() if failure == "outage" else {"proof": {"claims": {}}}
    with patch.object(user_issuer, "_exchange", side_effect=[{"capability": data}, second]) as exchange:
        result = runtime.execute_delegated(
            call, principal=options["principal"], evidence=issuer, issue_proof=issuer.issue,
        )
    assert result["status"] == "operation_rejected"
    assert exchange.call_count == (2 if failure in ("issue", "outage") else 1)
    runtime.gateway.call.assert_not_called()
