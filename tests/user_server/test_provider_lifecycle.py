"""Проверяет протокол владельца на PostgreSQL и частных сокетах Linux."""

from base64 import b64encode
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from typing import get_args
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
import httpx
import pytest

from src.common.wire import provider_control as wire
from src.user.server import banks, provider_control
from src.user.server.app import create_app
from src.user.server.live_settings import LiveSettings
from src.user.server.provider_lifecycle import Lifecycle
from tests.user_server.test_banks import auth
from tests.user_server.test_postgres import database, service

__all__ = ["database", "service", "auth"]
BASE = "/user/v1/banks/live/"
BROKER = {"provider_id": "tinvest_mcp", "generation": 1}
BANK = {"provider_id": "sber_web", "generation": 1}


@pytest.fixture(autouse=True)
def endpoints(monkeypatch: pytest.MonkeyPatch) -> Iterator[LiveSettings]:
    """Выделяет короткие пути Linux и оставляет управление временем заданий тесту."""
    if not hasattr(socket, "SO_PEERCRED"):
        pytest.skip("Linux peer credentials required")
    with TemporaryDirectory() as root:
        config = LiveSettings(True, Path(root), os.geteuid())
        for provider in get_args(wire.Provider):
            for role in ("control", "check"):
                config.path(provider, role).parent.mkdir(mode=0o700, parents=True)
        config.publisher.parent.mkdir(mode=0o700)
        monkeypatch.setattr(LiveSettings, "from_env", lambda: config)

        async def idle(self: Lifecycle, sweeping: bool) -> None:
            """Оставляет обработку заданий явным шагам теста."""

        monkeypatch.setattr(Lifecycle, "_worker", idle)
        yield config


def _post(client: TestClient, auth: dict, suffix: str, payload: dict, rid: str | None = None) -> httpx.Response:
    """Вызывает обычный маршрут с привязанным идентификатором запроса."""
    response = client.post(BASE + suffix, headers={**auth, "X-Request-ID": rid or str(uuid4())}, json=payload)
    assert response.headers["cache-control"] == "no-store"
    return response


def _exchange(path: Path, request: wire.Request) -> dict:
    """Передаёт канонический запрос по настоящему частному сокету."""
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(5)
        sock.connect(str(path))
        sock.sendall(wire.encode_frame(request))
        result = wire.decode_frame(sock.makefile("rb").readline(), request)
        assert result.ok
        return result.data


def _publish(config: LiveSettings, op: str, **data: object) -> dict:
    """Запрашивает или подтверждает полный каталог брокера."""
    return _exchange(config.publisher, wire.PublishRequest(v=1, id=str(uuid4()), op=op, kind="mcp", data=data))


def test_startup(service: tuple, endpoints: LiveSettings) -> None:
    """Проверяет независимо внедряемый флаг и отказ небезопасному тому."""
    _, store, _ = service
    with TestClient(create_app(settings=store.settings, live_settings=LiveSettings(False, Path("bad")))) as client:
        assert client.post(BASE + "list", json={}).status_code == 404
    endpoints.publisher.parent.chmod(0o755)
    with pytest.raises(PermissionError), TestClient(create_app(settings=store.settings, live_settings=endpoints)):
        pytest.fail("accepted public directory")


def test_perimeter(service: tuple, auth: dict) -> None:
    """Исключает подмену устройства, ложное поколение и отражение секретов."""
    client, _, (_, (other, _)) = service
    for op in ("list", "connect", "login/start", "login/frame", "login/input", "token", "disconnect"):
        denied = _post(client, {**auth, **other}, op, {})
        assert denied.status_code == 401 and denied.json() == {"detail": "invalid_proof"}
    for payload in ({**BROKER, "token": "secret", "subject": str(uuid4())},
                    {**BROKER, "token": "x" * 4097}, {**BROKER, "token": "x\n"},
                    {**BROKER, "generation": True, "token": "x"}, {**BANK, "token": "x"}):
        response = _post(client, auth, "token", payload)
        assert response.status_code == 400 and response.json() == {"detail": "invalid_request"}
    assert _post(client, auth, "token", {**BROKER, "token": "x" * 65536}).json() == {"detail": "body_too_large"}
    assert _post(client, auth, "connect", BANK).json() == {"detail": "stale_generation"}


def test_broker_lifecycle(service: tuple, auth: dict, endpoints: LiveSettings, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет потерю ответа, допуск, смену эпохи, очистку и вращение идентификатора."""
    client, store, _ = service
    call = client.portal.call
    lifecycle = client.app.state.providers
    calls = []

    async def command(config: LiveSettings, row: dict, op: str, data: dict) -> dict:
        """Имитирует потерю подтверждения уже записанного синтетического токена."""
        calls.append(op)
        assert not await store.pool.fetchval(
            "SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND state='idle in transaction'"
        )
        if op == "install":
            assert await store.pool.fetchval("SELECT state FROM provider_links") == "verifying"
            raise provider_control.LiveError("provider_unavailable")
        return {"state": "ready", "expires_at": None} if op == "probe" else {}

    monkeypatch.setattr(provider_control, "command", command)
    result = _post(client, auth, "connect", {**BROKER, "generation": 0})
    assert result.status_code == 202 and result.json() == {**BROKER, "state": "token_required"}
    inventory = _post(client, auth, "list", {}).json()
    assert inventory["prompt_first_bank"] and not inventory["entitlements_ready"]
    assert [p["label"] for p in inventory["providers"]] == list(banks.LIVE_CATALOG.values())
    assert call(store.pool.fetchval, "SELECT count(*) FROM bank_connections") == 0
    rid = str(uuid4())
    payload = {**BROKER, "token": uuid4().hex}
    for _ in range(2):
        assert _post(client, auth, "token", payload, rid).status_code == 503
    assert _post(client, auth, "token", {**BROKER, "token": "different"}, rid).status_code == 409
    assert calls == ["install"]
    record = call(store.pool.fetchrow, "SELECT * FROM request_receipts WHERE request_id=$1", UUID(rid))
    receipt = store.unseal(record["response_ciphertext"], b"request:" + UUID(rid).bytes + record["request_hash"])
    assert receipt == {"status": 503, "body": {"detail": "provider_unavailable"}}
    call(store.pool.execute, "UPDATE provider_jobs SET next_attempt_at=now()")
    assert call(lifecycle.step)
    snapshot = _publish(endpoints, "desired")
    binding, = snapshot["bindings"]
    ack = {"epoch": snapshot["epoch"], "revision": 1, "digest": "a" * 64,
           "expires_at": int(datetime.now(UTC).timestamp()) + 3600}
    assert _publish(endpoints, "ack", **ack)["accepted"]
    check = endpoints.path("tinvest_mcp", "check")
    lookup = wire.ControlRequest(v=1, id=str(uuid4()), op="lookup", data={}, **{**binding, "generation": 0})
    assert _exchange(check, lookup) == {"generation": 1}
    admit = wire.ControlRequest(v=1, id=str(uuid4()), op="admit", data={"phase": "use"}, **binding)
    assert _exchange(check, admit)["allowed"]
    assert _post(client, auth, "disconnect", BROKER).json()["state"] == "revoking"
    assert not _exchange(check, admit)["allowed"]
    assert not _publish(endpoints, "ack", **ack)["accepted"]
    assert call(lifecycle.step)
    assert call(store.pool.fetchval, "SELECT state FROM provider_links") == "revoking"
    empty = _publish(endpoints, "desired")
    assert empty["bindings"] == []
    ack.update(epoch=empty["epoch"], revision=2, digest="b" * 64)
    assert _publish(endpoints, "ack", **ack)["accepted"]
    assert call(store.pool.fetchval, "SELECT state FROM provider_links") == "absent"
    assert _post(client, auth, "connect", {**BROKER, "generation": 2}).json()["generation"] == 3
    assert str(call(store.pool.fetchval, "SELECT connection_id FROM provider_links")) != binding["connection"]
    assert calls == ["install", "probe", "purge"]


def test_login_binding(service: tuple, auth: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет одноразовый кадр, отсутствие пикселей в БД и отзыв при выходе."""
    client, store, _ = service
    call = client.portal.call
    login_id = str(uuid4())
    image = b64encode(b"\xff\xd8synthetic\xff\xd9").decode()

    async def command(config: LiveSettings, row: dict, op: str, data: dict) -> dict:
        """Имитирует изолированный экран входа."""
        if op == "start":
            return {"login_id": login_id, "expires_at": (datetime.now(UTC) + timedelta(minutes=3)).isoformat()}
        result = {"state": "login_required", "seq": 1}
        if op == "frame":
            result.update(origin="https://online.sberbank.ru", frame=image)
        return result

    monkeypatch.setattr(provider_control, "command", command)
    assert _post(client, auth, "connect", {**BANK, "generation": 0}).status_code == 202
    assert _post(client, auth, "login/start", BANK).json()["login_id"] == login_id
    assert _post(client, auth, "login/frame", {**BANK, "login_id": str(uuid4())}).status_code == 403
    payload = {**BANK, "login_id": login_id}
    rid = str(uuid4())
    assert _post(client, auth, "login/frame", payload, rid).json()["frame"] == image
    assert _post(client, auth, "login/frame", payload, rid).json() == {"detail": "stale_frame"}
    assert call(store.pool.fetchval, "SELECT response_ciphertext IS NULL FROM request_receipts WHERE request_id=$1",
                UUID(rid))
    event = {**payload, "seq": 1, "event": {"type": "text", "text": uuid4().hex}}
    assert _post(client, auth, "login/input", event).status_code == 200
    assert _post(client, auth, "login/input", event).json() == {"detail": "stale_frame"}
    assert client.post("/user/v1/logout", headers=auth).status_code == 200
    call(client.app.state.providers.sweep)
    assert call(store.pool.fetchval, "SELECT state FROM provider_links") == "revoking"
    assert call(store.pool.fetchval, "SELECT count(*) FROM bank_connections") == 0


def test_provider_subsets(service: tuple, auth: dict, endpoints: LiveSettings, monkeypatch: pytest.MonkeyPatch) -> None:
    """Перебирает 32 набора, меняя за шаг ровно один выбор."""
    client, store, _ = service
    call = client.portal.call
    ids = list(banks.LIVE_CATALOG)

    async def purge(config: LiveSettings, row: dict, op: str, data: dict) -> dict:
        """Подтверждает отсутствие материала у неавторизованного подключения."""
        assert op == "purge"
        return {}

    monkeypatch.setattr(provider_control, "command", purge)
    previous = 0
    generations = dict.fromkeys(ids, 0)
    for index in range(32):
        mask = index ^ (index >> 1)
        if index:
            bit = mask ^ previous
            provider = ids[bit.bit_length() - 1]
            op = "connect" if mask & bit else "disconnect"
            response = _post(client, auth, op, {"provider_id": provider, "generation": generations[provider]})
            assert response.status_code == 202
            generations[provider] += 1
            assert response.json()["generation"] == generations[provider]
            if op == "disconnect":
                assert call(client.app.state.providers.step)
                kind = "browser" if provider in banks.CATALOG else "mcp"
                desired = wire.PublishRequest(v=1, id=str(uuid4()), kind=kind, op="desired", data={})
                snapshot = _exchange(endpoints.publisher, desired)
                assert not snapshot["bindings"]
                ack = wire.PublishRequest(v=1, id=str(uuid4()), kind=kind, op="ack", data={
                    "epoch": snapshot["epoch"], "revision": index, "digest": "b" * 64,
                    "expires_at": int(datetime.now(UTC).timestamp()) + 3600,
                })
                assert _exchange(endpoints.publisher, ack)["accepted"]
        expected = {provider for i, provider in enumerate(ids) if mask & (1 << i)}
        listing = _post(client, auth, "list", {}).json()["providers"]
        assert {p["provider_id"] for p in listing if p["state"] != "absent"} == expected
        legacy = call(store.pool.fetch, "SELECT provider_id FROM bank_connections")
        assert {row["provider_id"] for row in legacy} == expected.intersection(banks.CATALOG)
        previous = mask


def test_late_install(service: tuple, auth: dict, endpoints: LiveSettings) -> None:
    """Имитирует драйвер с настоящей обратной проверкой и поздним подтверждением установки."""
    client, store, _ = service
    assert _post(client, auth, "connect", {**BROKER, "generation": 0}).status_code == 202
    path = endpoints.path("tinvest_mcp", "control")
    check = endpoints.path("tinvest_mcp", "check")
    payload = {**BROKER, "token": uuid4().hex}
    rid = str(uuid4())
    with socket.socket(socket.AF_UNIX) as listener, ThreadPoolExecutor(max_workers=1) as executor:
        listener.settimeout(5)
        listener.bind(str(path))
        path.chmod(0o600)
        listener.listen()
        pending = executor.submit(_post, client, auth, "token", payload, rid)
        with listener.accept()[0] as channel:
            channel.settimeout(5)
            message = wire.decode_frame(channel.makefile("rb").readline(), wire.ControlRequest)
            assert message.op == "install"
            binding = message.model_dump(exclude={"id", "op", "generation", "data"})
            lookup = wire.ControlRequest(**binding, id=str(uuid4()), op="lookup", generation=0, data={})
            assert _exchange(check, lookup)["generation"] == 1
            for phase in ("provision", "return", "use", "submit"):
                admit = wire.ControlRequest(**binding, id=str(uuid4()), op="admit", generation=1, data={"phase": phase})
                assert _exchange(check, admit)["allowed"] == (phase in ("provision", "return"))
            assert _post(client, auth, "token", payload, rid).json() == {"detail": "request_conflict"}
            assert _post(client, auth, "disconnect", BROKER).status_code == 202
            reply = wire.ControlResponse(v=1, id=message.id, ok=True, data={})
            channel.sendall(wire.encode_frame(reply, request=message))
        assert pending.result(timeout=5).json() == {"detail": "stale_generation"}
    assert client.portal.call(store.pool.fetchval, "SELECT state FROM provider_links") == "revoking"


def test_recovery_after_restart(service: tuple, auth: dict, endpoints: LiveSettings,
                                monkeypatch: pytest.MonkeyPatch) -> None:
    """Восстанавливает просроченную аренду, удаляет осиротевший профиль и закрывает прежний вход."""
    client, store, _ = service
    call = client.portal.call
    calls = []

    async def command(config: LiveSettings, row: dict, op: str, data: dict) -> dict:
        """Отвечает без настоящего браузера и брокера."""
        calls.append(op)
        if op == "start":
            return {"login_id": str(uuid4()), "expires_at": (datetime.now(UTC) + timedelta(minutes=4)).isoformat()}
        if op == "probe":
            return {"state": "ready", "expires_at": None}
        return {}

    monkeypatch.setattr(provider_control, "command", command)
    for item in (BROKER, BANK):
        assert _post(client, auth, "connect", {**item, "generation": 0}).status_code == 202
    login = _post(client, auth, "login/start", BANK).json()
    rid = str(uuid4())
    token = {**BROKER, "token": "x" * 4096}
    for _ in range(2):
        assert _post(client, auth, "token", token, rid).json() == {**BROKER, "state": "verifying"}
    assert calls == ["start", "install"]
    call(store.pool.execute, """UPDATE provider_jobs SET next_attempt_at=now()+interval '1 hour',attempts=1""")
    recovered = Lifecycle(store, endpoints)
    assert not call(recovered.step)
    call(store.pool.execute, """UPDATE provider_jobs SET next_attempt_at=now()-interval '1 second'
                                WHERE provider_id='tinvest_mcp'""")
    assert call(recovered.step)
    assert calls[-1] == "probe"
    assert len(_publish(endpoints, "desired")["bindings"]) == 1
    call(store.pool.execute, "DELETE FROM provider_links WHERE provider_id='tinvest_mcp'")
    call(recovered.sweep)
    assert _publish(endpoints, "desired")["bindings"] == []
    assert call(store.pool.fetchval, "SELECT count(*) FROM provider_jobs WHERE kind='purge'") == 2
    assert _post(client, auth, "login/frame", {**BANK, "login_id": login["login_id"]}).status_code == 409
    assert call(recovered.step) and call(recovered.step)
    assert calls == ["start", "install", "probe", "purge", "purge"]


def test_expiry_and_legacy_cleanup(service: tuple, auth: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет отзыв по сроку действия и удаление через старый API."""
    client, store, _ = service
    call = client.portal.call

    async def install(config: LiveSettings, row: dict, op: str, data: dict) -> dict:
        """Подтверждает приём тестового токена."""
        return {}

    monkeypatch.setattr(provider_control, "command", install)
    for item in (BROKER, BANK):
        assert _post(client, auth, "connect", {**item, "generation": 0}).status_code == 202
    assert _post(client, auth, "token", {**BROKER, "token": "x"}).status_code == 202
    call(store.pool.execute, "UPDATE provider_links SET expires_at=now() WHERE provider_id='tinvest_mcp'")
    call(client.app.state.providers.sweep)
    legacy = client.post("/user/v1/banks/remove", headers={**auth, "X-Request-ID": str(uuid4())},
                         json={"provider_id": BANK["provider_id"]})
    assert legacy.status_code == 200 and not legacy.json()["present"]
    assert call(store.pool.fetchval, "SELECT count(*) FROM provider_links WHERE state='revoking' AND generation=2") == 2
    assert call(store.pool.fetchval, "SELECT count(*) FROM provider_jobs WHERE kind='purge' AND generation=1") == 2
