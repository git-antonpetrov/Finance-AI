"""Проверяет горячую замену каталога и изоляцию коннекторов."""

import base64
from contextlib import ExitStack
import hashlib
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import socketserver
from threading import Thread, get_ident
import time
from unittest.mock import Mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import pytest
import yaml

from scripts.security.build_knowledge_catalog import declarations
from scripts.security.build_provider_catalog import declarations as provider_declarations
from src.common.wire.connector import (
    BANK_PROVIDERS, KINDS, PROVIDER_KINDS, Catalog, CatalogV2, DelegationVerifier, DriverRequestV2, WireRequest,
    WireResult, canonical_json, intent_digest, parse_request, preview_digest, provider_schemas, provider_tool_id,
)
from src.connectors import service
from src.connectors.api import knowledge
from src.connectors.drivers import browser_origins, driver_envelope, parse_response

_LEGACY_KINDS = ("api", "mcp", "browser")


@pytest.fixture
def signer() -> Ed25519PrivateKey:
    """Выпускает временный ключ издателя для одного сценария."""
    return Ed25519PrivateKey.generate()


def _public(signer: Ed25519PrivateKey) -> str:
    """Кодирует открытый ключ тестового издателя."""
    return base64.b64encode(signer.public_key().public_bytes_raw()).decode()


def _publish(
    path: Path, signer: Ed25519PrivateKey, kind: str, *, revision: int = 1, enabled: bool = True,
    effect: str = "read", tool_id: str = "custom.lookup", domain: str = "bank", provider_id: str = "demo",
    protocol: int = 1,
) -> dict:
    """Публикует проверяемый снимок и формирует контекст разрешённого вызова."""
    empty = {"type": "object", "properties": {}, "additionalProperties": False}
    tool = {
        "tool_id": tool_id, "domain": domain, "version": revision, "effect": effect, "description": "Сводка",
        "enabled": enabled, "provider_id": provider_id, "connection_id": "owner-account", "owners": ["owner"],
        "input_schema": empty, "output_schema": {**empty, "properties": {"count": {"type": "integer"}},
                                                "required": ["count"]},
        "supports_status": True, "supports_cancel": effect == "write",
    }
    arguments = {}
    if protocol == 2 and effect == "write":
        arguments = {"instrument": "bond", "action": "buy"}
        tool["delegated_write"] = True
        tool["input_schema"] = {
            **empty, "properties": {key: {"type": "string"} for key in arguments}, "required": list(arguments),
        }
    catalog = {
        "kind": kind, "protocol": protocol, "revision": revision, "expires_at": int(time.time()) + 600, "tools": [tool],
    }
    raw = canonical_json(catalog)
    path.write_bytes(canonical_json({"catalog": catalog, "signature": base64.b64encode(signer.sign(raw)).decode()}))
    data = {
        "tool_id": tool_id, "operation_id": "ticket", "client_id": "owner", "provider_id": provider_id,
        "connection_id": "owner-account", "arguments": arguments,
        "digest": hashlib.sha256(raw).hexdigest(),
    }
    if protocol == 2:
        return data | {"protocol": 2, "authorization": {"mode": "user_confirmed" if effect == "write" else "read"}}
    return data | {"confirmed": effect == "write"}


def _delegate(data: dict, issuer: Ed25519PrivateKey) -> dict:
    """Привязывает тестовую подпись к фактической команде драйвера."""
    body = data.copy()
    del body["authorization"]
    command = DriverRequestV2(**body, mode="delegated")
    claims = {
        "sub": command.client_id, "provider_id": command.provider_id, "connection_id": command.connection_id,
        "tool_id": command.tool_id, "instrument": "bond", "action": "buy",
        "grant_id": "plan", "grant_version": 7,
        "expires_at": int(time.time()) + 60, "intent_digest": intent_digest(command),
    }
    signature = base64.b64encode(issuer.sign(canonical_json(claims))).decode()
    return body | {"authorization": {"mode": "delegated", "proof": {"claims": claims, "signature": signature}}}


@pytest.mark.parametrize("kind", _LEGACY_KINDS)
def test_delegated_driver_boundary(
    kind: str, signer: Ed25519PrivateKey, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Проверяет отзыв перед вызовом и отсутствие доказательства во всех командах и журналах."""
    path = tmp_path / "catalog.json"
    issuer = Ed25519PrivateKey.generate()
    confirmed = _publish(path, signer, kind, protocol=2, effect="write")
    delegated = _delegate(confirmed, issuer)
    signature = delegated["authorization"]["proof"]["signature"]
    active_version = 7
    verification_threads = []

    def is_active(claims) -> bool:
        """Имитирует доступный реестр, отзыв и отказ проверки без записи секрета в журнал."""
        verification_threads.append(get_ident())
        if active_version is None:
            raise OSError(signature)
        return claims.grant_version == active_version

    verifier = DelegationVerifier(issuer_key=_public(issuer), is_active=is_active)
    calls = []

    async def dispatch(directory, channel, method, call, origins):
        """Проверяет границу службы и сериализацию реального драйвера."""
        assert get_ident() not in verification_threads
        assert isinstance(call, DriverRequestV2)
        route, message = driver_envelope(channel, method, call, origins)
        assert route == {"api": f"/v2/{method}", "mcp": "/mcp", "browser": "/v2/scenario"}[channel]
        raw = canonical_json(message)
        assert signature.encode() not in raw and b'"proof"' not in raw and b'"authorization"' not in raw
        assert b'"confirmed"' not in raw and f'"mode":"{call.mode}"'.encode() in raw
        calls.append((method, call.mode))
        return WireResult(operation_id=call.operation_id, status="pending", data={})

    monkeypatch.setattr(service, "call_driver", dispatch)
    with pytest.raises(ValueError):
        driver_envelope(kind, "execute", parse_request(delegated), {})
    with pytest.raises(ValueError):
        service.create_app(kind, _public(issuer), path, tmp_path, verifier=verifier)
    with TestClient(service.create_app(kind, _public(signer), path, tmp_path)) as client:
        assert client.post("/v1/execute", json=delegated).status_code == 403
    app = service.create_app(kind, _public(signer), path, tmp_path, '{"demo":"https://bank.example"}', verifier=verifier)
    with TestClient(app) as client:
        assert client.post("/v1/execute", json=delegated).status_code == 200
        assert client.post("/v1/cancel", json=delegated | {"arguments": {}}).status_code == 403
        assert client.post("/v1/execute", json=delegated | {"operation_id": "other"}).status_code == 403
        invalid = client.post("/v1/execute", json=delegated | {"confirmed": True})
        assert invalid.status_code == 422 and signature not in invalid.text
        active_version += 1
        denied = client.post("/v1/execute", json=delegated)
        assert denied.status_code == 403 and signature not in denied.text
        active_version = None
        unavailable = client.post("/v1/execute", json=delegated)
        assert unavailable.status_code == 403 and signature not in unavailable.text
        status = confirmed | {"arguments": {}, "authorization": {"mode": "status"}}
        assert client.post("/v1/get_status", json=status).status_code == 200
        assert client.post("/v1/execute", json=confirmed | {"operation_id": "another"}).status_code == 200
    assert calls == [("execute", "delegated"), ("get_status", "status"), ("execute", "user_confirmed")]
    assert signature not in caplog.text


def test_snapshot_downgrade_and_conflict(signer: Ed25519PrivateKey, tmp_path: Path) -> None:
    """Сохраняет принятую версию между чтением, описанием инструмента и вызовом."""
    path = tmp_path / "catalog.json"
    with TestClient(service.create_app("api", _public(signer), path, tmp_path)) as client:
        _publish(path, signer, "api", protocol=2, revision=2)
        assert client.get("/v1/list_tools").status_code == 200
        _publish(path, signer, "api", protocol=2, revision=2, enabled=False)
        assert client.get("/v1/describe_tool/custom.lookup").status_code == 503
        _publish(path, signer, "api", protocol=2, revision=1)
        assert client.get("/v1/list_tools").status_code == 503
        downgraded = _publish(path, signer, "api", revision=3)
        assert client.post("/v1/execute", json=downgraded).status_code == 503
        _publish(path, signer, "api", protocol=2, revision=3)
        assert client.get("/v1/list_tools").status_code == 200


@pytest.mark.parametrize("provider", ["rag", "tavily"])
def test_knowledge_driver_read_envelope(provider: str, signer: Ed25519PrivateKey, tmp_path: Path) -> None:
    """Сохраняет маршрут и режим чтения для повторной проверки встроенным драйвером."""
    path = tmp_path / "catalog.json"
    catalog = dict(kind="api", revision=1, protocol=2, expires_at=int(time.time()) + 120, tools=declarations("owner"))
    raw = canonical_json(catalog)
    path.write_bytes(canonical_json({"catalog": catalog, "signature": base64.b64encode(signer.sign(raw)).decode()}))
    request = parse_request({
        "protocol": 2, "authorization": {"mode": "read"}, "digest": hashlib.sha256(raw).hexdigest(),
        "tool_id": "knowledge.search" if provider == "rag" else "web.search",
        "provider_id": provider, "connection_id": provider, "operation_id": "ticket", "client_id": "owner",
        "arguments": {"query": "условия"},
    })
    route, message = driver_envelope("api", "execute", request.driver_request(), {})
    driver = Mock()
    driver.execute.return_value = {"status": "empty", "hits": []}
    with TestClient(knowledge.create_app(provider, _public(signer), path, driver)) as client:
        assert client.post(route, json=message).status_code == 200
        assert client.post(route, json=message | {"client_id": "other"}).status_code == 403
    driver.execute.assert_called_once_with("rag_search" if provider == "rag" else "web_search", request.arguments)


@pytest.mark.parametrize("kind", _LEGACY_KINDS)
def test_reloads_and_rechecks_snapshot(
    kind: str, signer: Ed25519PrivateKey, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Не отправляет запрос после смены контракта, отзыва и подмены идентификаторов."""
    path = tmp_path / "catalog.json"
    calls = []

    async def dispatch(directory, channel, method, call, origins):
        """Фиксирует число реально переданных запросов."""
        calls.append((channel, method, call.operation_id))
        return WireResult(operation_id=call.operation_id, status="succeeded", data={"count": 1})

    monkeypatch.setattr(service, "call_driver", dispatch)
    with TestClient(service.create_app(kind, _public(signer), path, tmp_path)) as client:
        assert client.get("/health").json() == {"kind": kind, "status": "ok"}
        assert client.get("/v1/list_tools").status_code == 404
        data = _publish(path, signer, kind)
        assert client.get("/v1/list_tools").content == path.read_bytes()
        assert client.get("/v1/describe_tool/custom.lookup").json()["digest"] == data["digest"]
        assert client.post("/v1/execute", json=data).json()["data"] == {"count": 1}
        for change in (
            {"provider_id": "other"}, {"connection_id": "other"}, {"client_id": "other"},
            {"confirmed": True}, {"arguments": {"method": "delete"}}, {"tool_id": "unknown"},
        ):
            assert client.post("/v1/execute", json=data | change).status_code == 403
        assert client.post("/v1/other", json=data).status_code == 403
        assert client.post("/v1/cancel", json=data).status_code == 403
        changed = _publish(path, signer, kind, revision=2, effect="write")
        assert client.post("/v1/execute", json=data).status_code == 403
        assert client.post("/v1/execute", json=changed | {"confirmed": False}).status_code == 403
        assert client.post("/v1/get_status", json=changed).status_code == 200
        assert client.post("/v1/cancel", json=changed).status_code == 200
        disabled = _publish(path, signer, kind, revision=3, enabled=False)
        assert client.post("/v1/execute", json=disabled).status_code == 403
        assert client.get("/v1/describe_tool/custom.lookup").status_code == 404
        _publish(path, Ed25519PrivateKey.generate(), kind)
        assert client.post("/v1/execute", json=data).status_code == 503
        assert client.get("/v1/list_tools").status_code == 503
        assert calls == [(kind, method, "ticket") for method in ("execute", "get_status", "cancel")]


@pytest.mark.parametrize("kind", _LEGACY_KINDS)
def test_driver_command_is_pinned(kind: str, signer: Ed25519PrivateKey, tmp_path: Path) -> None:
    """Проверяет фиксированные маршруты и корреляцию результатов каждого вида."""
    request = WireRequest.model_validate(_publish(tmp_path / "catalog.json", signer, kind))
    origins = browser_origins('{"demo":"https://bank.example"}')
    path, body = driver_envelope(kind, "execute", request, origins)
    if kind == "api":
        assert path == "/v1/execute" and body == request.model_dump()
    elif kind == "mcp":
        assert path == "/mcp" and body["method"] == "tools/call"
        assert body["params"]["name"] == request.tool_id
        assert body["params"]["_meta"]["method"] == "execute"
    else:
        assert path == "/v1/scenario" and body["origin"] == "https://bank.example"
        assert body["scenario"] == request.tool_id
        with pytest.raises(ValueError):
            driver_envelope(kind, "execute", request, {})
    with pytest.raises(ValueError):
        parse_response(b'{"operation_id":"other","status":"succeeded","data":{}}', kind, "ticket")


@pytest.mark.parametrize("bad", ["http://bank.example", "https://bank.example/path", "https://user@bank.example"])
def test_browser_rejects_untrusted_origins(bad: str) -> None:
    """Отвергает конфигурацию без HTTPS или с подменой источника."""
    with pytest.raises(ValueError):
        browser_origins(json.dumps({"demo": bad}))


@pytest.mark.skipif(os.name != "posix", reason="Требуется Linux UDS с правами владельца")
@pytest.mark.parametrize("kind", _LEGACY_KINDS)
def test_actual_driver_socket(kind: str, tmp_path: Path, signer: Ed25519PrivateKey) -> None:
    """Проверяет реальный UDS до драйвера, недопустимую схему результата и права файла."""
    path = tmp_path / "catalog.json"
    socket = tmp_path / "demo.sock"
    calls = []

    class Handler(BaseHTTPRequestHandler):
        """Возвращает контролируемый ответ на приватном сокете."""

        def address_string(self) -> str:
            """У подключения UDS нет IP-адреса для журнала HTTP."""
            return "uds"

        def do_POST(self) -> None:
            """Нарушает схему только во втором результате."""
            calls.append(self.path)
            self.rfile.read(int(self.headers["Content-Length"]))
            body = {"operation_id": "ticket", "status": "succeeded", "data": {"count": 1 if len(calls) == 1 else "1"}}
            if kind == "mcp":
                body = {"jsonrpc": "2.0", "id": "ticket", "result": {"structuredContent": body}}
            self.send_response(200)
            self.end_headers()
            self.wfile.write(canonical_json(body))

    app = service.create_app(kind, _public(signer), path, tmp_path, '{"demo":"https://bank.example"}')
    data = _publish(path, signer, kind)
    with socketserver.UnixStreamServer(str(socket), Handler) as server, TestClient(app) as client:
        socket.chmod(0o600)
        worker = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        worker.start()
        try:
            assert client.post("/v1/execute", json=data).json()["data"] == {"count": 1}
            assert client.post("/v1/execute", json=data).status_code == 502
            socket.chmod(0o666)
            assert client.post("/v1/execute", json=data).status_code == 502
            assert len(calls) == 2
        finally:
            server.shutdown()
            worker.join(timeout=2)


@pytest.mark.skipif(os.name != "posix", reason="Требуются Unix-сокеты")
def test_bank_socket_routing(tmp_path: Path, signer: Ed25519PrivateKey) -> None:
    """Проверяет подписанный маршрут каждого банка и отказ при наличии лишь общего сокета."""
    tools = [provider_declarations("owner", bank, "one")[0] for bank in BANK_PROVIDERS]
    catalog = CatalogV2(kind="browser", revision=1, expires_at=int(time.time()) + 60, protocol=2, tools=tools)
    raw = canonical_json(catalog.model_dump())
    path = tmp_path / "catalog.json"
    path.write_bytes(canonical_json({
        "catalog": catalog.model_dump(), "signature": base64.b64encode(signer.sign(raw)).decode(),
    }))
    shared = tmp_path / "drivers"
    shared.mkdir()
    origins = json.dumps({bank: "https://bank.example" for bank in BANK_PROVIDERS})
    app = service.create_app("browser", _public(signer), path, shared, origins)
    calls = []

    class Handler(BaseHTTPRequestHandler):
        """Фиксирует фактический адрес обращения к драйверу."""

        def address_string(self) -> str:
            """Возвращает метку локального соединения."""
            return "uds"

        def do_POST(self) -> None:
            """Проверяет маршрут и возвращает отказ без банковских данных."""
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            calls.append((Path(self.server.server_address), self.path, body["request"]["provider_id"]))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(canonical_json({"operation_id": "op", "status": "rejected", "data": {}}))

    with ExitStack() as stack, TestClient(app) as client:
        for bank in BANK_PROVIDERS:
            (tmp_path / bank).mkdir()
            for directory in (tmp_path / bank, shared):
                address = directory / f"{bank}.sock"
                server = stack.enter_context(socketserver.UnixStreamServer(str(address), Handler))
                address.chmod(0o600)
                worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
                worker.start()
                stack.callback(worker.join, 2)
                stack.callback(server.shutdown)
        for tool in tools:
            bank = tool.provider_id
            address = tmp_path / bank / f"{bank}.sock"
            data = {
                "protocol": 2, "authorization": {"mode": "read"}, "client_id": "owner", "connection_id": "one",
                "provider_id": bank, "tool_id": tool.tool_id, "operation_id": "op", "arguments": {},
                "digest": hashlib.sha256(raw).hexdigest(),
            }
            assert client.post("/v1/execute", json=data).json()["status"] == "rejected"
            address.unlink()
            assert client.post("/v1/execute", json=data).status_code == 502
            assert calls == [(address, "/v2/scenario", bank)]
            calls.clear()


@pytest.mark.parametrize(("provider", "kind"), PROVIDER_KINDS.items())
def test_provider_catalog_boundary(
    provider: str, kind: str, signer: Ed25519PrivateKey, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Отказывает до вызова провайдера при подмене владельца, режима, полномочий или версии."""
    path = tmp_path / "catalog.json"
    tools = provider_declarations("owner", provider, "one") + provider_declarations("other", provider, "one")
    catalog = CatalogV2(kind=kind, revision=1, expires_at=int(time.time()) + 60, protocol=2, tools=tools)
    body = catalog.model_dump(exclude_defaults=True)
    raw = canonical_json(body)
    path.write_bytes(canonical_json({"catalog": body, "signature": base64.b64encode(signer.sign(raw)).decode()}))
    arguments = {}
    if kind == "sandbox":
        arguments = {
            "version": 1, "condition": "delivered", "amount": "2.00", "wallet_balance": "5.00",
            "beneficiary": "seller", "oracle": "carrier", "expires_at": "2030-01-01T00:00:00Z",
            "as_of": "2029-01-01T00:00:00Z", "events": [], "artifact_hash": "a" * 64,
        }
    data = {
        "protocol": 2, "authorization": {"mode": "read"}, "client_id": "owner", "connection_id": "one",
        "provider_id": provider, "tool_id": tools[0].tool_id, "operation_id": "op", "arguments": arguments,
        "digest": hashlib.sha256(raw).hexdigest(),
    }
    sent = []

    async def dispatch(directory, channel, method, command, origins, *, snapshot):
        """Проверяет снятие полномочий, привязку драйвера и точный маршрут."""
        assert isinstance(command, DriverRequestV2)
        action = service.authorize_driver(command, provider, _public(signer), path)
        assert action == ("simulate" if kind == "sandbox" else "accounts")
        route, envelope = driver_envelope(channel, method, command, origins, snapshot=snapshot)
        assert route == {"sandbox": "/v2/execute", "browser": "/v2/scenario", "mcp": "/mcp"}[kind]
        assert b"authorization" not in canonical_json(envelope)
        with pytest.raises(ValueError):
            driver_envelope(channel, "cancel", command, origins)
        with pytest.raises(ValueError):
            driver_envelope(channel, method, command.model_copy(update={"mode": "user_confirmed"}), origins)
        sent.append(command)
        return WireResult(operation_id=command.operation_id, status="rejected", data={})

    monkeypatch.setattr(service, "call_driver", dispatch)
    origins = json.dumps({provider: "https://bank.example"})
    with TestClient(service.create_app(kind, _public(signer), path, tmp_path, origins)) as client:
        assert client.post("/v1/execute", json=data).json()["status"] == "rejected"
        legacy = {k: v for k, v in data.items() if k not in ("authorization", "protocol")} | {"confirmed": False}
        for invalid in (
            legacy, data | {"client_id": "other"}, data | {"connection_id": "two"}, data | {"digest": "0" * 64},
            data | {"authorization": {"mode": "user_confirmed"}}, data | {"arguments": {"unexpected": "value"}},
        ):
            assert client.post("/v1/execute", json=invalid).status_code == 403
        for method, mode in (("get_status", "status"), ("cancel", "user_confirmed")):
            request = data | {"arguments": {}, "authorization": {"mode": mode}}
            assert client.post(f"/v1/{method}", json=request).status_code == 403
    assert len(sent) == 1
    with pytest.raises(ValueError):
        Catalog.model_validate(body | {"protocol": 1})
    for patch in (
        {"effect": "write", "supports_status": True}, {"supports_status": True}, {"connection_id": "changed"},
        {"owners": ["owner", "other"]}, {"tool_id": "foreign"}, {"output_schema": tools[0].input_schema},
    ):
        with pytest.raises(ValueError):
            CatalogV2.model_validate(body | {"tools": [body["tools"][0] | patch]})


def test_connector_isolation() -> None:
    """Разрешает каждому коннектору запись только в собственный том сокета и чтение канала проверки."""
    compose = yaml.safe_load((Path(__file__).parents[2] / "docker-compose.yml").read_text(encoding="utf8"))
    services = compose["services"]
    for kind in KINDS:
        entry = services[f"connector-{kind}"]
        assert entry["network_mode"] == "none"
        assert entry["profiles"] == ["connectors"]
        assert entry["read_only"] and entry["user"] == "10001:10001"
        knowledge = ["rag_driver_socket:/app/rag:ro", "tavily_driver_socket:/app/tavily:ro"] if kind == "api" else []
        banks = [f"{bank}_driver_socket:/app/{bank}:ro" for bank in BANK_PROVIDERS] if kind == "browser" else []
        assert entry["volumes"] == [
            "user_check_socket:/app/user-check:ro",
            f"connector_{kind}_socket:/app/run",
            *knowledge,
            f"connector_{kind}_drivers:/app/drivers:ro",
            *banks,
            f"./.secrets/connectors/{kind}:/app/catalog:ro",
        ]
        assert f"connector_{kind}_socket:/app/connectors/{kind}:ro" in services["agent-runtime"]["volumes"]


def test_confirmed_browser_methods(signer: Ed25519PrivateKey, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Сверяет режим, метод, намерение и квитанцию на обеих границах драйвера."""
    provider = "sber_web"
    domain, inputs, outputs = provider_schemas(provider, "commit")
    tool_id = provider_tool_id(provider, "commit", "owner", "one")
    tool = dict(
        tool_id=tool_id, domain=domain, version=1, provider_id=provider, owners=["owner"], connection_id="one",
        effect="write", description="Подтвердить", input_schema=inputs, output_schema=outputs,
        supports_status=True, supports_cancel=True,
    )
    body = dict(protocol=2, kind="browser", revision=1, expires_at=int(time.time()) + 60, tools=[tool])
    raw = canonical_json(body)
    path = tmp_path / "catalog.json"
    path.write_bytes(canonical_json({"catalog": body, "signature": base64.b64encode(signer.sign(raw)).decode()}))
    preview = canonical_json({"action": "transfer", "fields": {"amount": "1.20", "currency": "RUB"}}).decode()
    args = dict(snapshot="a" * 64, ref="confirm", preview=preview)
    args["intent_digest_value"] = preview_digest(**args)
    data = dict(
        protocol=2, authorization={"mode": "user_confirmed"}, client_id="owner", connection_id="one",
        provider_id=provider, tool_id=tool_id, operation_id="op", arguments=args, digest=hashlib.sha256(raw).hexdigest(),
    )
    sent = []

    async def dispatch(directory, channel, method, command, origins, *, snapshot):
        """Повторно авторизует команду и имитирует потерю ответа на запись."""
        route, envelope = driver_envelope(channel, method, command, origins, snapshot=snapshot)
        assert route == "/v2/scenario" and envelope["method"] == method
        assert service.authorize_driver_tool(command, provider, _public(signer), path, method).tool_id == tool_id
        with pytest.raises(ValueError):
            service.authorize_driver(command, provider, _public(signer), path)
        sent.append(method)
        if method == "execute":
            raise TimeoutError
        if method == "cancel":
            return WireResult(operation_id="op", status="succeeded", data={"receipt": "missing_summary"})
        return WireResult(operation_id="op", status="succeeded", data={"receipt": "ok", "summary": "Готово"})

    monkeypatch.setattr(service, "call_driver", dispatch)
    origins = json.dumps({provider: "https://bank.example"})
    with TestClient(service.create_app("browser", _public(signer), path, tmp_path, origins)) as client:
        for patch in (
            {"arguments": dict(args, ref="other")}, {"authorization": {"mode": "read"}},
            {"arguments": dict(args, preview=preview.replace("1.20", "1.21"))},
            {"arguments": dict(args, snapshot="x" * 64)}, {"client_id": "other"},
        ):
            assert client.post("/v1/execute", json=data | patch).status_code == 403
        assert client.post("/v1/cancel", json=data).status_code == 403
        empty = dict(data, arguments={})
        status = dict(empty, authorization={"mode": "status"})
        assert client.post("/v1/cancel", json=status).status_code == 403
        assert client.post("/v1/get_status", json=empty).status_code == 403
        assert client.post("/v1/execute", json=data).status_code == 502
        assert client.post("/v1/get_status", json=status).status_code == 200
        assert client.post("/v1/cancel", json=empty).status_code == 502
    assert sent == ["execute", "get_status", "cancel"]
