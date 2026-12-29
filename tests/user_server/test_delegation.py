"""Проверяет закрытые каналы издателя с PostgreSQL, мобильным шлюзом и реальным ядром."""

from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
import socket
import stat
from threading import Event
import time
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import httpx
import pytest
from test_postgres import database, mobile_chain, service  # noqa: F401

from src.agent_runtime.agents.supervisor.policy import Capability, Operation
from src.agent_runtime.storage.authority import Grant
from src.common.wire.connector import DelegationProof, DelegationVerifier, DriverRequestV2, canonical_json, decode_json
from src.common.wire.user_issuer import frame
from src.user_server import authority, operator, storage
from src.user_server.app import create_app
from src.user_server.runtime_client import RuntimeClient, RuntimeRequest


def _public(key: Ed25519PrivateKey) -> str:
    """Кодирует открытый ключ в формате служб."""
    return b64encode(key.public_key().public_bytes_raw()).decode()


def _exchange(path: Path, data: dict) -> dict:
    """Отправляет один кадр и независимо разбирает длину ответа."""
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(3)
        channel.connect(str(path))
        channel.sendall(frame(data))
        size = int.from_bytes(channel.recv(4, socket.MSG_WAITALL), "big")
        assert 0 < size <= 524288
        return decode_json(channel.recv(size, socket.MSG_WAITALL))


def _grant() -> dict:
    """Готовит действующий грант по модели ядра."""
    now = datetime.now(UTC)
    return Grant(
        action="transfer_self", agent_id="bank", instrument="account", payee="self", risk="low", currency="RUB",
        source={"provider": "demo", "connection": "source", "account": "a"},
        destination={"provider": "demo", "connection": "target", "account": "b"},
        grant_id="test", grant_version=3, valid_from=(now - timedelta(minutes=1)).isoformat(),
        expires_at=(now + timedelta(hours=1)).isoformat(), per_operation="10", per_day="15", per_month="20",
    ).model_dump()


def _attestation(subject: str, grant: dict) -> dict:
    """Строит подтверждение из моделей исполнителя и коннектора."""
    leg = {k: v for k, v in grant.items() if k not in {
        "grant_version", "per_operation", "per_day", "per_month", "expires_at", "valid_from",
    }}
    leg.update(amount="10", entitlement_version=2)
    operation = Operation(
        operation_id="op-1", registry_version=1, action=grant["action"], legs=(leg,),
    )
    args = operation.legs[0].model_dump(exclude_none=True, exclude={
        "agent_id", "grant_id", "risk", "entitlement_version", "distribution_grant_id",
    })
    request = DriverRequestV2(
        protocol=2, mode="delegated", tool_id="transfer", client_id=subject, provider_id="demo",
        connection_id="source", digest="a" * 64, operation_id="op-1", arguments=args,
    )
    return {
        "subject": subject, "goal_id": "goal-1", "plan_version": 1, "source_task": "task-1", "source_fence": 1,
        "operation": operation.model_dump(mode="json"),
        "request": request.model_dump(), "grant_version": 3, "observed_at": int(time.time()) - 1,
        "expires_at": int(time.time()) + 240, "approved_plan": True, "automatic": True,
        "supported": True, "externally_enabled": True,
    }


def test_lost_grant_receipt(mobile_chain: tuple, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    """Сверяет выданный грант после потери ответа без повторной команды записи."""
    client, private, (first, _) = mobile_chain
    call = private.portal.call
    store = private.app.state.user_store
    settings = private.app.state.settings
    subject = UUID(client.get("/user/v1/profile", headers=first).json()["subject"])
    original = RuntimeClient.send
    grants = []

    async def lose_reply(self: RuntimeClient, request: RuntimeRequest) -> httpx.Response:
        """Имитирует разрыв после фиксации команды ядром."""
        result = await original(self, request)
        if request.scope == "authority:grant":
            grants.append(request.request_id)
            assert result.status_code == 200
            raise TimeoutError
        return result

    monkeypatch.setattr(RuntimeClient, "send", lose_reply)
    rid = str(uuid4())
    headers = {**first, "X-Request-ID": rid}
    grant = _grant()
    path = "/user/v1/authority/grants"
    assert client.post(path, headers=headers, json=grant).status_code == 503
    with pytest.raises(ValueError):
        call(authority.active, store.pool, store, subject, "test", 1)
    assert client.post(path, headers=headers, json={**grant, "per_day": "30"}).status_code == 422
    runtime = RuntimeClient(settings.runtime_socket, settings.runtime_key)
    assert call(authority.reconcile, storage.UserStore(store.pool, settings), runtime)
    assert call(authority.active, store.pool, store, subject, "test", 1).model_dump() == grant
    assert client.post(path, headers=headers, json=grant).status_code == 200
    assert grants == [rid]


def test_private_channels_and_recovery(
    mobile_chain: tuple, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,  # noqa: F811
) -> None:
    """Проверяет подтверждение, подпись, лимиты и заморозку до сетевого отзыва."""
    client, private, (first, second) = mobile_chain
    call = private.portal.call
    subject = client.get("/user/v1/profile", headers=first).json()["subject"]
    config = private.app.state.settings
    key = Ed25519PrivateKey.generate()
    proof_file = tmp_path / "proof"
    proof_file.write_bytes(key.private_bytes_raw())
    issue, check = tmp_path / "issue" / "i", tmp_path / "check" / "c"
    for path in (issue, check):
        path.parent.mkdir(mode=0o700)
    config = replace(config, proof_key_file=proof_file, issue_socket=issue, check_socket=check)
    monkeypatch.setenv("AGENT_RUNTIME_ISSUER_KEY", _public(config.runtime_key))
    monkeypatch.setenv("AGENT_RUNTIME_PROOF_KEY", _public(key))
    monkeypatch.setenv("AGENT_RUNTIME_CONNECTOR_KEY", _public(key))
    with pytest.raises(ValueError):
        config.verified_proof_key()
    monkeypatch.setenv("AGENT_RUNTIME_CONNECTOR_KEY", _public(Ed25519PrivateKey.generate()))
    store = storage.UserStore(private.app.state.user_store.pool, config)
    assert call(operator.execute, store, "tier", {
        "subject": subject, "tier": "Max", "modes": {"transfer_self": "automatic"},
    })
    keys = [Ed25519PrivateKey.generate() for _ in range(2)]
    for name, signing in zip(("source", "target"), keys, strict=True):
        assert call(operator.execute, store, "bind", {
            "subject": subject, "provider": "demo", "connection_id": name, "public_key": _public(signing),
        })

    def post(action: str, body: dict, headers: dict = first) -> int:
        """Передаёт одну команду через мобильный шлюз."""
        return client.post(
            "/user/v1/authority/" + action, headers={**headers, "X-Request-ID": str(uuid4())}, json=body,
        ).status_code

    grant = _grant()
    assert post("grants", grant) == 200
    assert post("grants", {**grant, "grant_version": 4}) == 422
    assert post("revoke", {"grant_id": "test"}, second) == 422
    data = _attestation(subject, grant)

    def signed(body: dict) -> dict:
        """Подписывает один документ от имени двух разных подключений."""
        raw = canonical_json(body)
        return {
            "evidence": body,
            "signature": b64encode(keys[0].sign(b"finance-ai:capability:v1:" + raw)).decode(),
            "destination_signature": b64encode(keys[1].sign(b"finance-ai:destination:v1:" + raw)).decode(),
        }

    with pytest.raises(InvalidSignature):
        forged = {**signed(data), "destination_signature": signed(data)["signature"]}
        call(operator.execute, store, "approve-evidence", forged)
    for change in ({"observed_at": 1}, {"approved_plan": False}, {"grant_version": 2}, {"subject": str(uuid4())}):
        with pytest.raises(ValueError):
            call(operator.execute, store, "approve-evidence", signed({**data, **change}))
    assert call(operator.execute, store, "approve-evidence", signed(data))
    plan = {"goal_id": "goal-1", "plan_version": 1, "source_task": "task-1", "source_fence": 1}
    lookup = {**plan, "command": "evidence", "subject": subject, "operation": data["operation"], "index": 0}
    command = {**plan, "command": "issue", "request": data["request"], "grant_id": "test", "grant_version": 3}
    with TestClient(create_app(settings=config)):
        for path in (issue, check):
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert _exchange(check, command) == {"active": False}
        assert _exchange(issue, {**lookup, "index": 1}) == {"error": "denied"}
        assert _exchange(issue, {**lookup, "goal_id": "other"}) == {"error": "denied"}
        assert _exchange(issue, {**command, "plan_version": 2}) == {"error": "denied"}
        assert _exchange(issue, {**command, "source_fence": 2}) == {"error": "denied"}
        capability = Capability.model_validate_json(canonical_json(_exchange(issue, lookup)["capability"]))
        assert capability.subject == subject and len(capability.ownership) == 2
        for field, value in (("tool_id", "other"), ("digest", "b" * 64), ("operation_id", "other")):
            forged = {**command, "request": {**data["request"], field: value}}
            assert _exchange(issue, forged) == {"error": "denied"}
        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(lambda _: _exchange(issue, command), range(2)))
        assert results[0] == results[1]
        proof = DelegationProof.model_validate(results[0]["proof"])
        active = {"command": "active", "claims": proof.claims.model_dump()}
        verifier = DelegationVerifier(_public(key), lambda claims: _exchange(check, active)["active"])
        verifier.verify(DriverRequestV2.model_validate(data["request"]), proof)
        assert _exchange(issue, active) == {"error": "denied"}
        assert post("stop", {"stop_id": "freeze", "active": False}) == 422
        assert post("stop", {"stop_id": "freeze", "active": True}) == 200
        assert not _exchange(check, active)["active"]
        assert post("stop", {"stop_id": "freeze", "active": False}) == 200
        assert _exchange(check, active)["active"]
        next_data = {**data, "request": {**data["request"], "operation_id": "op-2"},
                     "operation": {**data["operation"], "operation_id": "op-2"}}
        assert call(operator.execute, store, "approve-evidence", signed(next_data))
        assert _exchange(issue, {**command, "request": next_data["request"]}) == {"error": "denied"}
        original = RuntimeClient.send

        entered, release = Event(), Event()

        async def unavailable(self: RuntimeClient, request: object) -> None:
            """Приостанавливает сетевую попытку для параллельной проверки отзыва."""
            import asyncio

            entered.set()
            await asyncio.to_thread(release.wait, 5)
            raise OSError

        monkeypatch.setattr(RuntimeClient, "send", unavailable)
        with ThreadPoolExecutor(max_workers=1) as executor:
            revoking = executor.submit(post, "revoke", {"grant_id": "test"})
            try:
                assert entered.wait(3)
                assert not _exchange(check, active)["active"]
                assert _exchange(issue, command) == {"error": "denied"}
            finally:
                release.set()
            assert revoking.result() == 503
        monkeypatch.setattr(RuntimeClient, "send", original)
    assert not issue.exists() and not check.exists()
    with TestClient(create_app(settings=config)):
        assert not _exchange(check, active)["active"]
        assert _exchange(issue, command) == {"error": "denied"}
        client_runtime = RuntimeClient(config.runtime_socket, config.runtime_key)
        call(authority.reconcile, store, client_runtime)
        with pytest.raises(ValueError):
            call(authority.active, store.pool, store, UUID(subject), "test", 2)
