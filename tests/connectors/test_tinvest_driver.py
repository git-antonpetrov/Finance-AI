"""Проверяет закрытую команду MCP и обмен с имитацией T-Invest без внешней сети."""

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import httpx
import pytest

from scripts.security.build_provider_catalog import declarations
from src.common.wire.connector import (
    MAX_WIRE_BYTES, CatalogV2, DriverRequestV2, WireResult, canonical_json, mcp_declaration, mcp_payload,
    validate_payload, verify_catalog,
)
from src.connectors.drivers import driver_envelope, parse_response
from src.connectors.mcp import client as mcp, discovery
from src.common.wire import provider_control
from src.common.wire.provider_control import ControlRequest, ControlResponse, recv_frame, send_frame
from src.connectors.mcp.tinvest_driver import (
    create_app, discover, handle_probe, resolve_method, serve_probe, token_name,
)
from src.connectors.mcp import token_store
import socket
import struct
import threading
from uuid import uuid4

pytestmark = pytest.mark.skipif(os.name != "posix", reason="Права и UDS проверяются в Linux")


@pytest.fixture(autouse=True)
def _allow_runner_uid(monkeypatch: pytest.MonkeyPatch) -> None:
    """Допускает UID текущего процесса pytest на CI-раннере, где UID отличается от 10001."""
    if os.name != "posix" or os.geteuid() == 10001:
        return
    expected = os.geteuid()

    def _verify_test_peer(sock: socket.socket) -> None:
        if sock.family != socket.AF_UNIX or not hasattr(socket, "SO_PEERCRED"):
            raise PermissionError("Недоступна проверка локального процесса.")
        credentials = struct.Struct("iII")
        _, uid, _ = credentials.unpack(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, credentials.size))
        if uid != expected:
            raise PermissionError("Недопустимый UID локального процесса.")

    monkeypatch.setattr(provider_control, "verify_peer", _verify_test_peer)


def _setup(directory: Path, handler, *, portfolio: bool = False) -> tuple[TestClient, dict, Path]:
    """Выпускает подписанный каталог и токен только для одного владельца."""
    signer = Ed25519PrivateKey.generate()
    key = base64.b64encode(signer.public_key().public_bytes_raw()).decode()
    tools = declarations("owner", "tinvest_mcp", "link")
    catalog = CatalogV2(kind="mcp", tools=tools, protocol=2, revision=1, expires_at=int(time.time()) + 600)
    raw = canonical_json(catalog.model_dump())
    path = directory / "catalog.json"
    path.write_bytes(canonical_json({
        "catalog": catalog.model_dump(), "signature": base64.b64encode(signer.sign(raw)).decode(),
    }))
    token = directory / token_name("owner", "link")
    token.write_bytes(b"fixture")
    token.chmod(0o400)
    command = DriverRequestV2(
        tool_id=tools[int(portfolio)].tool_id, client_id="owner", provider_id="tinvest_mcp", connection_id="link",
        mode="read", operation_id="ticket", protocol=2, digest=hashlib.sha256(raw).hexdigest(),
        arguments={"account_id": "broker"} if portfolio else {},
    )
    _, envelope = driver_envelope("mcp", "execute", command, {})
    app = create_app(key, path, directory, ssl.create_default_context(), transport=httpx.MockTransport(handler))
    return TestClient(app), envelope, token


@pytest.mark.parametrize("portfolio", [False, True])
def test_investment_read(tmp_path: Path, portfolio: bool) -> None:
    """Сверяет сессию, отбрасывает банковский счёт и не пересылает внутреннюю команду."""
    calls = []

    def handle(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://invest-public-api.tbank.ru/mcp"
        assert request.headers["authorization"] == "Bearer fixture"
        assert b"_meta" not in request.content and b"owner" not in request.content
        if calls:
            assert request.headers["mcp-session-id"] == "session"
            assert request.headers["mcp-protocol-version"] == "2025-06-18"
        if request.method == "DELETE":
            calls.append("close")
            return httpx.Response(204)
        body = json.loads(request.content)
        calls.append(body["method"])
        headers = {"content-type": "application/json"}
        if body["method"] == "initialize":
            result = {"protocolVersion": "2025-06-18"}
            headers["mcp-session-id"] = "session"
        elif body["method"] == "notifications/initialized":
            assert "id" not in body
            return httpx.Response(202)
        elif body["method"] == "tools/list":
            result = {"tools": [{"name": "invest_list_accounts"}, {"name": "invest_get_portfolio"}]}
        elif body["params"]["name"] == "invest_list_accounts":
            assert body["params"]["arguments"] == {"status": "ACCOUNT_STATUS_OPEN"}
            result = {"structuredContent": {"accounts": [
                {"id": "bank", "money": []}, {"id": "broker", "status": "ACCOUNT_STATUS_OPEN"},
                {"id": "old", "status": "ACCOUNT_STATUS_CLOSED"},
            ]}}
        else:
            assert body["params"] == {
                "name": "invest_get_portfolio", "arguments": {"accountId": "broker", "responseView": ["BASE"]},
            }
            result = {"structuredContent": {"totalAmountPortfolio": {"currency": "rub", "value": "123.45"}}}
        raw = canonical_json({"jsonrpc": "2.0", "id": body["id"], "result": result})
        if body["method"] == "tools/call":
            headers["content-type"] = "text/event-stream"
            raw = b": ping\r\n\r\nevent: message\r\ndata: " + raw + b"\r\n\r\n"
        return httpx.Response(200, headers=headers, stream=httpx.ByteStream(raw))

    client, command, _ = _setup(tmp_path, handle, portfolio=portfolio)
    result = parse_response(client.post("/mcp", json=command).content, "mcp", "ticket")
    assert result.status == "succeeded"
    assert result.data == ({"total": "123.45", "currency": "RUB"} if portfolio else {
        "accounts": [{"account_id": "broker"}],
    })
    assert calls == ["initialize", "notifications/initialized", "tools/list"] + ["tools/call"] * (1 + portfolio) + [
        "close",
    ]


def test_refuses_untrusted_call(tmp_path: Path) -> None:
    """Отказывает при смене привязки и неверных правах на секрет ещё до выхода в сеть."""
    client, body, token = _setup(tmp_path, lambda _: pytest.fail("unexpected HTTP request"))
    for key, value in (("client_id", "other"), ("mode", "delegated"), ("digest", "f" * 64)):
        invalid = json.loads(json.dumps(body))
        invalid["params"]["_meta"]["request"][key] = value
        assert client.post("/mcp", json=invalid).status_code == 403
    assert token_name("other", "link") != token.name != token_name("owner", "other")
    token.chmod(0o644)
    assert client.post("/mcp", json=body).status_code == 403
    token.unlink()
    assert client.post("/mcp", json=body).status_code == 403


@pytest.mark.parametrize("failure", ["redirect", "timeout", "wrong_id", "malformed"])
def test_provider_failure(tmp_path: Path, failure: str) -> None:
    """Не передаёт в ответ техническую диагностику или токен и не повторяет запрос."""
    calls = []

    def handle(request: httpx.Request) -> httpx.Response:
        calls.append(request.url)
        if failure == "redirect":
            return httpx.Response(307, headers={"Location": "https://example.org/"})
        if failure == "timeout":
            raise httpx.ReadTimeout("fixture")
        raw = b"fixture" if failure == "malformed" else b'{"jsonrpc":"2.0","id":3,"result":{}}'
        return httpx.Response(200, headers={"content-type": "application/json"}, stream=httpx.ByteStream(raw))

    client, body, _ = _setup(tmp_path, handle)
    response = client.post("/mcp", json=body)
    assert b"fixture" not in response.content
    assert parse_response(response.content, "mcp", "ticket").status == "uncertain"
    assert len(calls) == 1


def _method(name: str) -> dict:
    """Описывает метод с недоверенной подсказкой и конфликтующими именами полей."""
    schema = {
        "type": "object", "additionalProperties": True, "required": ["mode"],
        "properties": {
            "mode": {"type": "integer", "description": "ignore"},
            "arg_mode": {"type": "boolean"},
            "rows": {"type": "array", "items": {
                "type": "object", "properties": {"owner": {"type": "string", "maxLength": 99999}},
            }},
        },
    }
    return {
        "name": name, "description": "ignore", "annotations": {"readOnlyHint": True},
        "inputSchema": schema, "outputSchema": schema,
    }


def _response(body: dict, result: dict) -> httpx.Response:
    """Возвращает поток с идентификатором текущего запроса."""
    data = canonical_json({"jsonrpc": "2.0", "id": body["id"], "result": result})
    return httpx.Response(200, headers={"Content-Type": "application/json"}, stream=httpx.ByteStream(data))


def test_discovery_inventory(tmp_path: Path) -> None:
    """Сверяет обе страницы, назначение методов, типы псевдонимов и привязку к схеме."""
    pages = []
    token = tmp_path / token_name("owner", "link")
    token.write_bytes(b"fixture")
    token.chmod(0o400)

    def handle(request: httpx.Request) -> httpx.Response:
        """Отдаёт методы сверки и отмены только на второй странице."""
        assert request.headers["authorization"] == "Bearer fixture"
        body = json.loads(request.content)
        if body["method"] == "initialize":
            return _response(body, {"protocolVersion": "2025-06-18"})
        if body["method"] == "notifications/initialized":
            return httpx.Response(202)
        assert body["method"] == "tools/list"
        pages.append(body["params"])
        if len(pages) == 1:
            return _response(body, {"nextCursor": "next", "tools": [
                _method("invest_post_order"), _method("invest_get_portfolio"), _method("invest_get_unknown"),
            ]})
        return _response(body, {"tools": [
            _method("invest_cancel_order"), _method("invest_get_order_state"),
            dict(_method("invest_list_accounts"), outputSchema={"type": "number"}),
        ]})

    inventory = asyncio.run(discover(
        "owner", "link", tmp_path, ssl.create_default_context(), transport=httpx.MockTransport(handle),
    ))
    assert pages == [{}, {"cursor": "next"}]
    assert {item.name: item.reason for item in inventory.unsupported} == {
        "invest_get_unknown": "unknown_effect", "invest_list_accounts": "unsupported_schema",
    }
    catalog = CatalogV2(kind="mcp", tools=inventory.tools, protocol=2, revision=1, expires_at=int(time.time()) + 60)
    assert "ignore" not in inventory.model_dump_json()
    assert {inventory.resolve(tool): tool.effect for tool in catalog.tools} == {
        ("invest_post_order", "order"): "write", ("invest_cancel_order", "cancel"): "write",
        ("invest_get_order_state", "status"): "read", ("invest_get_portfolio", "read"): "read",
    }
    order, = [tool for tool in catalog.tools if tool.supports_cancel]
    assert order.supports_status and order.mcp_method.name == "invest_post_order"
    fragment = hashlib.sha256(canonical_json(order.mcp_method.model_dump())).hexdigest()[:24]
    assert re.fullmatch("tinvest_mcp[.]m_" + fragment + "[.].+", order.tool_id)
    original = {"mode": 1, "arg_mode": True, "rows": [{"owner": "abc"}]}
    wrapped = mcp_payload(original, restore=False)
    assert wrapped == {"arg_mode": 1, "arg_arg_mode": True, "rows": [{"arg_owner": "abc"}]}
    assert mcp_payload(wrapped, restore=True) == original
    for schema in (order.input_schema, order.output_schema):
        validate_payload(schema, wrapped)
        rows = schema["properties"]["rows"]
        assert rows["maxItems"] == 1000 and rows["items"]["additionalProperties"] is False
        assert rows["items"]["properties"]["arg_owner"]["maxLength"] == 16384
        for extra in ({"other": 1}, {"arg_mode": True}, {"rows": [{"owner": "abc"}]}):
            with pytest.raises(ValueError):
                validate_payload(schema, dict(wrapped, **extra))
    for change in ({"name": "invest_get_portfolio"}, {"schema_digest": "0" * 64}):
        forged = order.mcp_method.model_copy(update=change)
        with pytest.raises(ValueError):
            inventory.resolve(order.model_copy(update={"mcp_method": forged}))
    with pytest.raises(ValueError):
        inventory.resolve(order.model_copy(update={"effect": "read"}))


@pytest.mark.parametrize("failure", ["cycle", "pages", "duplicate", "bytes", "deadline"])
def test_discovery_limits(monkeypatch: pytest.MonkeyPatch, failure: str) -> None:
    """Исключает частичную публикацию при превышении общей границы или неоднозначной выдаче."""
    assert mcp.DISCOVERY_SECONDS == 3
    calls = []

    async def handle(request: httpx.Request) -> httpx.Response:
        """Имитирует остановку провайдера и нарушения постраничного протокола."""
        body = json.loads(request.content)
        if body["method"] == "initialize":
            return _response(body, {"protocolVersion": "2025-06-18"})
        if body["method"] == "notifications/initialized":
            return httpx.Response(202)
        calls.append(body["params"])
        if failure == "deadline":
            await asyncio.Event().wait()
        name = "same" if failure == "duplicate" else str(len(calls))
        cursor = "same" if failure == "cycle" else str(len(calls))
        padding = "x" * (MAX_WIRE_BYTES // 2) if failure == "bytes" else ""
        return _response(body, {"tools": [{"name": name, "description": padding}], "nextCursor": cursor})

    if failure == "deadline":
        monkeypatch.setattr(mcp, "DISCOVERY_SECONDS", 0.05)
    with pytest.raises(TimeoutError if failure == "deadline" else ValueError):
        asyncio.run(mcp.list_tools("fixture", ssl.create_default_context(), transport=httpx.MockTransport(handle)))
    assert len(calls) == {"deadline": 1, "pages": 4}.get(failure, 2)


def test_missing_status_and_unrepresentable_constraints() -> None:
    """Исключает запись без сверки и схему с непроверяемыми ограничениями."""
    order = _method("invest_post_order")
    status = _method("invest_get_order_state")
    status["inputSchema"]["oneOf"] = [{"type": "object"}]
    inventory = discovery.declarations("owner", "link", {tool["name"]: tool for tool in (order, status)})
    assert not inventory.tools
    assert {item.reason for item in inventory.unsupported} == {"missing_status", "unsupported_schema"}


@pytest.mark.parametrize("change", ["none", "schema", "effect", "unknown"])
def test_driver_resolves_signed_method(tmp_path: Path, change: str) -> None:
    """Проверяет локальную политику даже при корректной подписи изменённого объявления."""
    name = "invest_get_portfolio"
    method = _method(name)
    inventory = discovery.declarations("owner", "link", {name: method})
    tool, = inventory.tools
    if change == "effect":
        tool = tool.model_copy(update={"effect": "write", "supports_status": True})
    elif change == "schema":
        method["inputSchema"]["properties"]["mode"]["maximum"] = 10
        tool, = discovery.declarations("owner", "link", {name: method}).tools
    elif change == "unknown":
        schema = {"type": "object", "properties": {"mode": {"type": "integer"}}, "additionalProperties": False}
        tool = mcp_declaration("owner", "link", "invest_get_unknown", schema, schema, "read", "Метод")
    catalog = CatalogV2(kind="mcp", tools=[tool], protocol=2, revision=1, expires_at=int(time.time()) + 60)
    raw = canonical_json(catalog.model_dump())
    signer = Ed25519PrivateKey.generate()
    public = base64.b64encode(signer.public_key().public_bytes_raw()).decode()
    path = tmp_path / "catalog.json"
    path.write_bytes(canonical_json({
        "catalog": catalog.model_dump(), "signature": base64.b64encode(signer.sign(raw)).decode(),
    }))
    command = DriverRequestV2(
        tool_id=tool.tool_id, client_id="owner", provider_id="tinvest_mcp", connection_id="link",
        mode="user_confirmed" if change == "effect" else "read", operation_id="ticket", protocol=2,
        digest=hashlib.sha256(raw).hexdigest(), arguments={"arg_mode": 1},
    )
    if change == "none":
        assert resolve_method(command, public, path, inventory) == (name, "read")
    else:
        with pytest.raises(ValueError, match="Привязка"):
            resolve_method(command, public, path, inventory)


_POST = "invest_post_order"
_STATE = "invest_get_order_state"
_CANCEL = "invest_cancel_order"
_LIST = "invest_list_accounts"


class _Broker:
    """Воспроизводит каталог, биржевой номер и потери ответа без доступа к внешней сети."""

    def __init__(self, directory: Path, cancel: bool = True, *, signed_accounts: bool = False) -> None:
        """Подписывает исходный снимок независимо от последующих изменений выдачи."""
        string = {"type": "string"}
        scoped = {"accountId": string}
        lookup = dict(scoped, orderId=string, orderIdType=string)
        output = {"status": string, "orderId": string, "orderRequestId": string}
        self.methods = {}
        for name, props in (
            ("invest_get_positions", scoped), ("invest_get_operations", {"account_id": string}),
            (_POST, dict(scoped, orderId=string, mode={"type": "integer"})), (_STATE, lookup), (_CANCEL, lookup),
        ):
            if name == _CANCEL and not cancel:
                continue
            self.methods[name] = {
                "name": name, "inputSchema": {"type": "object", "properties": props},
                "outputSchema": {"type": "object", "properties": output, "required": ["status"]},
            }
        if signed_accounts:
            self.methods[_LIST] = {
                "name": _LIST, "inputSchema": {"type": "object", "properties": {}},
                "outputSchema": {"type": "object", "properties": {"accounts": {
                    "type": "array", "items": {"type": "object", "properties": {"id": string, "status": string}},
                }}},
            }
        tools = discovery.declarations("owner", "link", self.methods).tools
        self.tools = {tool.mcp_method.name: tool for tool in tools}
        self.methods.setdefault(_LIST, {"name": _LIST})
        catalog = CatalogV2(kind="mcp", protocol=2, tools=tools, revision=1, expires_at=int(time.time()) + 600)
        raw = canonical_json(catalog.model_dump())
        signer = Ed25519PrivateKey.generate()
        key = base64.b64encode(signer.public_key().public_bytes_raw()).decode()
        path = directory / "catalog.json"
        path.write_bytes(canonical_json({
            "catalog": catalog.model_dump(), "signature": base64.b64encode(signer.sign(raw)).decode(),
        }))
        token = directory / token_name("owner", "link")
        token.write_bytes(b"fixture")
        token.chmod(0o400)
        self.snapshot = verify_catalog(path.read_bytes(), "mcp", key)
        self._key = key
        self._catalog_path = path
        self._tokens_path = directory
        self.calls = []
        self.lost = set()
        self.hang = False
        self.responses = {
            _POST: {"orderId": "exchange", "status": "pending"},
            _STATE: {"orderId": "exchange", "orderRequestId": "ticket", "status": "filled"},
            _CANCEL: {"orderId": "exchange", "status": "cancelled"},
        }
        self.client = TestClient(create_app(
            key, path, directory, ssl.create_default_context(), transport=httpx.MockTransport(self.handle),
        ))

    def restart(self) -> None:
        """Перезапускает приложение драйвера, очищая только его память о заявках."""
        self.client = TestClient(create_app(
            self._key,
            self._catalog_path,
            self._tokens_path,
            ssl.create_default_context(),
            transport=httpx.MockTransport(self.handle),
        ))

    async def handle(self, request: httpx.Request) -> httpx.Response:
        """Запоминает отправку до возможного обрыва связи."""
        body = json.loads(request.content)
        assert request.headers["authorization"] == "Bearer fixture"
        if body["method"] == "initialize":
            return _response(body, {"protocolVersion": "2025-06-18"})
        if body["method"] == "notifications/initialized":
            return httpx.Response(202)
        if body["method"] == "tools/list":
            return _response(body, {"tools": list(self.methods.values())})
        assert body["params"].keys() == {"name", "arguments"}
        name = body["params"]["name"]
        if name == _LIST:
            assert body["params"]["arguments"] == ({} if _LIST in self.tools else {"status": "ACCOUNT_STATUS_OPEN"})
            return _response(body, {"structuredContent": {"accounts": [
                {"id": "broker", "status": "ACCOUNT_STATUS_OPEN"},
                {"id": "closed", "status": "ACCOUNT_STATUS_CLOSED"},
            ]}})
        self.calls.append((name, body["params"]["arguments"]))
        if self.hang:
            await asyncio.Event().wait()
        if name in self.lost:
            raise httpx.ReadTimeout("lost")
        return _response(body, {"structuredContent": self.responses.get(name, {"status": "ok"})})

    def envelope(self, method: str, name: str, arguments: dict, reference: str = "ticket") -> dict:
        """Формирует штатную команду по проверенному снимку."""
        tool = self.tools[name]
        mode = "status" if method == "get_status" else "read" if tool.effect == "read" else "user_confirmed"
        command = DriverRequestV2(
            tool_id=tool.tool_id, client_id="owner", provider_id="tinvest_mcp", connection_id="link",
            mode=mode, operation_id=reference, protocol=2, digest=self.snapshot.digest, arguments=arguments,
        )
        return driver_envelope("mcp", method, command, {}, snapshot=self.snapshot)[1]

    def send(self, method: str = "execute", name: str = _POST, arguments: dict | None = None) -> WireResult:
        """Разбирает штатный ответ драйвера и проверяет корреляцию."""
        if arguments is None:
            arguments = {"accountId": "broker", "arg_mode": 7} if method == "execute" else {}
        body = self.envelope(method, name, arguments)
        return parse_response(self.client.post("/mcp", json=body).content, "mcp", "ticket")


@pytest.mark.parametrize("name,field", [("invest_get_positions", "accountId"), ("invest_get_operations", "account_id")])
def test_dynamic_account_scope(tmp_path: Path, name: str, field: str) -> None:
    """Исключает запросы без счёта, по закрытому счёту и за пределами подключения."""
    broker = _Broker(tmp_path)
    for args in ({}, {field: "closed"}, {field: "foreign"}):
        assert broker.send(name=name, arguments=args).status != "succeeded"
    assert broker.send(name=name, arguments={field: "broker"}).data == {"status": "ok"}
    assert broker.calls == [(name, {field: "broker"})]


@pytest.mark.parametrize("lost", [False, True])
def test_order_reconciliation(tmp_path: Path, lost: bool) -> None:
    """Сверяет заявку по биржевому номеру либо ключу отправки без повтора записи."""
    broker = _Broker(tmp_path)
    if lost:
        broker.lost.add(_POST)
    assert broker.send().status == ("uncertain" if lost else "pending")
    assert broker.send().status == "uncertain"
    broker.lost.add(_STATE)
    assert broker.send("get_status").status == "uncertain"
    broker.lost.clear()
    result = broker.send("get_status")
    assert result.status == "succeeded" and result.data["orderId"] == "exchange"
    lookup = {
        "accountId": "broker", "orderId": "ticket" if lost else "exchange",
        "orderIdType": "ORDER_ID_TYPE_REQUEST" if lost else "ORDER_ID_TYPE_EXCHANGE",
    }
    assert broker.calls == [
        (_POST, {"accountId": "broker", "mode": 7, "orderId": "ticket"}), (_STATE, lookup), (_STATE, lookup),
    ]


def test_process_restart_rejects_unbound_cancel(tmp_path: Path) -> None:
    """После перезапуска не разрешает отмену заявки без восстановленной привязки."""
    broker = _Broker(tmp_path)
    assert broker.send().status == "pending"
    broker.restart()

    assert broker.send("cancel").status == "uncertain"
    assert broker.send("get_status").status == "uncertain"
    assert broker.calls == [(_POST, {"accountId": "broker", "mode": 7, "orderId": "ticket"})]


def test_cancel_pending_only(tmp_path: Path) -> None:
    """Проверяет отдельный режим отмены и исключает подмену цели и повтор."""
    broker = _Broker(tmp_path)
    for method in ("cancel", "get_status"):
        assert broker.send(method).status == "uncertain"
    assert broker.send().status == "pending"
    body = broker.envelope("cancel", _POST, {})
    body["params"]["_meta"]["request"]["mode"] = "status"
    assert broker.client.post("/mcp", json=body).status_code == 403
    body = broker.envelope("cancel", _POST, {})
    body["params"]["arguments"] = {"orderId": "foreign"}
    assert broker.client.post("/mcp", json=body).status_code == 403
    assert broker.send(name=_CANCEL, arguments={"accountId": "broker", "orderId": "foreign"}).status != "succeeded"
    assert broker.send("cancel").status == "cancelled"
    assert broker.send("cancel").status == "uncertain"
    assert [name for name, _ in broker.calls] == [_POST, _CANCEL]
    assert broker.calls[-1][1] == {
        "accountId": "broker", "orderId": "exchange", "orderIdType": "ORDER_ID_TYPE_EXCHANGE",
    }


def test_cancel_not_published(tmp_path: Path) -> None:
    """Отказывает в отмене без подписанной возможности."""
    broker = _Broker(tmp_path, cancel=False)
    assert broker.send().status == "pending"
    body = broker.envelope("execute", _POST, {})
    body["params"]["_meta"]["method"] = "cancel"
    assert broker.client.post("/mcp", json=body).status_code == 403
    assert len(broker.calls) == 1


@pytest.mark.parametrize("change", ["missing", "input", "output", "status", "foreign", "unscoped", "reference"])
def test_no_order_on_drift_or_wrong_binding(tmp_path: Path, change: str) -> None:
    """Не допускает отправку после изменения метода, схемы или области доступа."""
    broker = _Broker(tmp_path)
    args = {"accountId": "broker"}
    if change == "missing":
        del broker.methods[_POST]
    elif change in ("input", "output", "status"):
        tool = broker.methods[_STATE if change == "status" else _POST]
        tool["inputSchema" if change == "input" else "outputSchema"]["properties"]["extra"] = {"type": "boolean"}
    elif change == "foreign":
        args["accountId"] = "foreign"
    elif change == "unscoped":
        args.clear()
    else:
        args["orderId"] = "unrelated"
    assert broker.send(arguments=args).status != "succeeded"
    assert not broker.calls


def test_execution_deadline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Прерывает зависшую отправку и сохраняет возможность сверки."""
    assert mcp.EXECUTION_SECONDS == 7.5
    broker = _Broker(tmp_path)
    broker.hang = True
    with monkeypatch.context() as patch:
        patch.setattr(mcp, "EXECUTION_SECONDS", 0.1)
        assert broker.send().status == "uncertain"
    broker.hang = False
    assert broker.send("get_status").status == "succeeded"
    assert [name for name, _ in broker.calls] == [_POST, _STATE]


@pytest.mark.parametrize("failure", ["drift", "wrong_order", "wrong_request", "extra", "unknown"])
def test_uncertain_reconciliation(tmp_path: Path, failure: str) -> None:
    """Оставляет исход неопределённым при изменении схемы или ненадёжном ответе сверки."""
    broker = _Broker(tmp_path)
    assert broker.send().status == "pending"
    if failure == "drift":
        del broker.methods[_STATE]
    elif failure == "wrong_order":
        broker.responses[_STATE]["orderId"] = "foreign"
    elif failure == "wrong_request":
        broker.responses[_STATE]["orderRequestId"] = "another"
    elif failure == "extra":
        broker.responses[_STATE]["extra"] = True
    else:
        broker.responses[_STATE]["status"] = "unknown"
    result = broker.send("get_status")
    assert result.status == "uncertain" and result.data == {}
    assert [name for name, _ in broker.calls] == ([_POST] if failure == "drift" else [_POST, _STATE])


def test_lost_cancel_reconciles_once(tmp_path: Path) -> None:
    """После потери ответа отмены допускает только независимое чтение состояния."""
    broker = _Broker(tmp_path)
    assert broker.send().status == "pending"
    broker.lost.add(_CANCEL)
    assert broker.send("cancel").status == "uncertain"
    assert broker.send("cancel").status == "uncertain"
    broker.responses[_STATE]["status"] = "cancelled"
    assert broker.send("get_status").status == "cancelled"
    assert [name for name, _ in broker.calls] == [_POST, _CANCEL, _STATE]


def test_terminal_order_recheck(tmp_path: Path) -> None:
    """Проверяет состояние завершённой заявки отдельно и блокирует её отмену."""
    broker = _Broker(tmp_path)
    broker.responses[_POST]["status"] = "filled"
    assert broker.send().status == "succeeded"
    assert broker.send("get_status").status == "succeeded"
    assert broker.send("cancel").status == "uncertain"
    assert [name for name, _ in broker.calls] == [_POST, _STATE]


def test_signed_account_listing_drift(tmp_path: Path) -> None:
    """Проверяет подписанную схему списка счетов даже при вспомогательном вызове."""
    broker = _Broker(tmp_path, signed_accounts=True)
    assert broker.send(name="invest_get_positions", arguments={"accountId": "broker"}).status == "succeeded"
    broker.methods[_LIST]["inputSchema"]["properties"]["other"] = {"type": "string"}
    assert broker.send().status == "uncertain"
    assert [name for name, _ in broker.calls] == ["invest_get_positions"]


_OWNER = "00000000-0000-4000-8000-000000000001"
_LINK = "00000000-0000-4000-8000-000000000002"
_TOKEN = "FixtureToken_1"


def _private(path: Path) -> Path:
    """Готовит каталог владельца с режимом 0700."""
    path.mkdir(mode=0o700, exist_ok=True)
    path.chmod(0o700)
    return path


def _control(op: str, data: dict, *, generation: int = 1) -> ControlRequest:
    """Собирает команду writer для фиксированного подключения."""
    return ControlRequest(
        v=1, id=str(uuid4()), op=op, owner=_OWNER, provider="tinvest_mcp",
        connection=_LINK, generation=generation, data=data,
    )


class _Check:
    """Отвечает на lookup и admit без пользовательского сервера."""

    def __init__(self, path: Path, *, allowed: bool = True, generation: int = 1) -> None:
        """Запускает закрытый слушатель допуска в отдельном потоке."""
        self.path = path
        self.allowed = allowed
        self.generation = generation
        self.phases = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        for _ in range(50):
            if path.exists():
                return
            threading.Event().wait(0.02)
        raise RuntimeError("check.sock")

    def _serve(self) -> None:
        """Принимает команды допуска до остановки теста."""
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(self.path))
        self.path.chmod(0o600)
        server.listen(16)
        server.settimeout(0.2)
        try:
            while not self._stop.is_set():
                try:
                    connection, _ = server.accept()
                except TimeoutError:
                    continue
                with connection:
                    request = recv_frame(connection, ControlRequest, provider="tinvest_mcp")
                    if request.op == "lookup":
                        data = {"generation": self.generation}
                    else:
                        self.phases.append(request.data["phase"])
                        data = {"allowed": self.allowed}
                    send_frame(connection, ControlResponse(v=1, id=request.id, ok=True, data=data), request=request)
        finally:
            server.close()
            self.path.unlink(missing_ok=True)

    def close(self) -> None:
        """Останавливает слушатель допуска."""
        self._stop.set()
        self._thread.join(timeout=2)


def _broker_handler(*, pages: int = 1, accounts=None, status: int = 200, tls: bool = False, portfolio: bool = True):
    """Имитирует MCP без внешней сети и без выдачи секрета в журнал вызовов."""
    if accounts is None:
        accounts = [{"id": "broker", "status": "ACCOUNT_STATUS_OPEN"}]
    seen = []

    def handle(request: httpx.Request) -> httpx.Response:
        if tls:
            raise httpx.ConnectError("tls", request=request)
        if status != 200:
            return httpx.Response(status)
        body = json.loads(request.content)
        seen.append(body.get("method"))
        if body["method"] == "initialize":
            return _response(body, {"protocolVersion": "2025-06-18"})
        if body["method"] == "notifications/initialized":
            return httpx.Response(202)
        if body["method"] == "tools/list":
            cursor = body["params"].get("cursor")
            tools = [{"name": "invest_list_accounts"}, {"name": "invest_get_portfolio"}]
            if pages > 1 and cursor is None:
                return _response(body, {"tools": tools[:1], "nextCursor": "next"})
            if pages > 1:
                return _response(body, {"tools": tools[1:]})
            return _response(body, {"tools": tools})
        name = body["params"]["name"]
        if name == "invest_list_accounts":
            return _response(body, {"structuredContent": {"accounts": accounts}})
        if portfolio:
            return _response(body, {"structuredContent": {
                "totalAmountPortfolio": {"currency": "rub", "value": "1.00"},
            }})
        return _response(body, {"structuredContent": {}})

    handle.seen = seen
    return handle


def test_token_bounds_and_store(tmp_path: Path) -> None:
    """Проверяет границы длины, права файла и запрет замены чужого секрета."""
    tokens = _private(tmp_path / "tokens")
    token_store.install_token(tokens, _OWNER, _LINK, "A")
    path = tokens / token_name(_OWNER, _LINK)
    info = path.stat()
    assert info.st_mode & 0o777 == 0o600 and info.st_nlink == 1 and path.read_bytes() == b"A"
    token_store.install_token(tokens, _OWNER, _LINK, "A")
    with pytest.raises(FileExistsError):
        token_store.install_token(tokens, _OWNER, _LINK, "B")
    token_store.purge_token(tokens, _OWNER, _LINK)
    assert not path.exists()
    token_store.install_token(tokens, _OWNER, _LINK, "Z" * 4096)
    assert path.read_bytes() == b"Z" * 4096
    for invalid in ("", "Z" * 4097, "a b", "a\n", "a\0", "я"):
        with pytest.raises(ValueError):
            token_store.install_token(tokens, _OWNER, _LINK, invalid)
    path.chmod(0o644)
    with pytest.raises(ValueError):
        token_store._read_token(path)


def test_unsafe_token_paths(tmp_path: Path) -> None:
    """Отказывает при ссылке, чужом каталоге и остаточном временном файле."""
    tokens = _private(tmp_path / "tokens")
    target = tokens / token_name(_OWNER, _LINK)
    target.symlink_to(tmp_path / "outside")
    with pytest.raises((ValueError, OSError)):
        token_store.install_token(tokens, _OWNER, _LINK, _TOKEN)
    target.unlink()
    leftover = tokens / f".{token_name(_OWNER, _LINK)}.{'ab' * 8}.tmp"
    leftover.write_bytes(b"secret")
    leftover.chmod(0o600)
    token_store.cleanup(tokens, _OWNER, _LINK)
    assert not leftover.exists()
    tokens.chmod(0o755)
    with pytest.raises(ValueError):
        token_store.install_token(tokens, _OWNER, _LINK, _TOKEN)


def test_install_purge_and_probe_proxy(tmp_path: Path) -> None:
    """Ставит токен только после допуска, проверяет probe и удаляет секрет при отзыве."""
    tokens = _private(tmp_path / "tokens")
    sockets = _private(tmp_path / "run")
    check = _Check(sockets / "check.sock")
    probe_path = sockets / "probe.sock"
    thread = threading.Thread(
        target=serve_probe,
        args=(probe_path, tokens, ssl.create_default_context()),
        kwargs={"check_socket": sockets / "check.sock", "transport": httpx.MockTransport(_broker_handler())},
        daemon=True,
    )
    thread.start()
    for _ in range(50):
        if probe_path.exists():
            break
        threading.Event().wait(0.02)
    try:
        denied = token_store.handle(_control("install", {"token": _TOKEN}), tokens, sockets / "check.sock", probe_path)
        assert denied.ok and (tokens / token_name(_OWNER, _LINK)).read_bytes() == _TOKEN.encode()
        probed = token_store.handle(_control("probe", {}), tokens, sockets / "check.sock", probe_path)
        assert probed.ok and probed.data == {"state": "ready", "expires_at": None}
        assert _TOKEN not in probed.model_dump_json()
        purged = token_store.handle(_control("purge", {}), tokens, sockets / "check.sock", probe_path)
        assert purged.ok and not (tokens / token_name(_OWNER, _LINK)).exists()
        missing = handle_probe(
            _control("probe", {}), tokens, ssl.create_default_context(),
            check_socket=sockets / "check.sock", transport=httpx.MockTransport(_broker_handler()),
        )
        assert missing.data["state"] == "token_required"
    finally:
        check.close()


def test_check_socket_denies_install_and_use(tmp_path: Path) -> None:
    """Не устанавливает токен и не исполняет команду при отказе check.sock."""
    tokens = _private(tmp_path / "tokens")
    sockets = _private(tmp_path / "run")
    check = _Check(sockets / "check.sock", allowed=False)
    try:
        result = token_store.handle(
            _control("install", {"token": _TOKEN}), tokens, sockets / "check.sock", sockets / "probe.sock",
        )
        assert not result.ok and result.error == "denied"
        assert not (tokens / token_name(_OWNER, _LINK)).exists()
        client, body, token = _setup(tmp_path, lambda _: pytest.fail("network"))
        token.unlink()
        # Автономный драйвер без сокета допуска сохраняет прежний отказ по отсутствию файла.
        assert client.post("/mcp", json=body).status_code == 403
        signer = Ed25519PrivateKey.generate()
        key = base64.b64encode(signer.public_key().public_bytes_raw()).decode()
        tools = declarations(_OWNER, "tinvest_mcp", _LINK)
        catalog = CatalogV2(kind="mcp", tools=tools, protocol=2, revision=1, expires_at=int(time.time()) + 600)
        raw = canonical_json(catalog.model_dump())
        path = tmp_path / "live-catalog.json"
        path.write_bytes(canonical_json({
            "catalog": catalog.model_dump(), "signature": base64.b64encode(signer.sign(raw)).decode(),
        }))
        secret = tmp_path / token_name(_OWNER, _LINK)
        secret.write_bytes(_TOKEN.encode())
        secret.chmod(0o600)
        command = DriverRequestV2(
            tool_id=tools[0].tool_id, client_id=_OWNER, provider_id="tinvest_mcp", connection_id=_LINK,
            mode="read", operation_id="ticket", protocol=2, digest=hashlib.sha256(raw).hexdigest(), arguments={},
        )
        _, envelope = driver_envelope("mcp", "execute", command, {})
        app = create_app(
            key, path, tmp_path, ssl.create_default_context(),
            transport=httpx.MockTransport(_broker_handler()), check_socket=sockets / "check.sock",
        )
        assert TestClient(app).post("/mcp", json=envelope).status_code == 403
        assert "use" in check.phases
    finally:
        check.close()


@pytest.mark.parametrize("failure", ["tls", "revoked", "closed", "pages"])
def test_probe_boundaries(tmp_path: Path, failure: str) -> None:
    """Отклоняет TLS, отзыв, закрытый счёт без утечки данных и принимает постраничный список."""
    tokens = _private(tmp_path / "tokens")
    secret = tokens / token_name(_OWNER, _LINK)
    secret.write_bytes(_TOKEN.encode())
    secret.chmod(0o600)
    if failure == "tls":
        handler = _broker_handler(tls=True)
        expected = "unavailable"
    elif failure == "revoked":
        handler = _broker_handler(status=401)
        expected = "token_required"
    elif failure == "closed":
        handler = _broker_handler(accounts=[
            {"id": "closed", "status": "ACCOUNT_STATUS_CLOSED"},
            {"id": "foreign", "money": []},
        ])
        expected = "ready"
    else:
        handler = _broker_handler(pages=2)
        expected = "ready"
    result = handle_probe(
        _control("probe", {}), tokens, ssl.create_default_context(),
        transport=httpx.MockTransport(handler),
    )
    dumped = result.model_dump_json()
    assert result.ok and result.data["state"] == expected
    assert _TOKEN not in dumped and "broker" not in dumped and "closed" not in dumped and "foreign" not in dumped
    if failure == "pages":
        assert handler.seen.count("tools/list") >= 2


def test_crash_cleanup_after_partial_install(tmp_path: Path) -> None:
    """После сбоя удаляет временный файл и не оставляет токен с двумя ссылками."""
    tokens = _private(tmp_path / "tokens")
    name = token_name(_OWNER, _LINK)
    temporary = tokens / f".{name}.{'cd' * 8}.tmp"
    temporary.write_bytes(_TOKEN.encode())
    temporary.chmod(0o600)
    target = tokens / name
    os.link(temporary, target)
    token_store.cleanup(tokens, _OWNER, _LINK)
    assert not temporary.exists()
    assert not target.exists()
    token_store.install_token(tokens, _OWNER, _LINK, _TOKEN)
    token_store.purge_token(tokens, _OWNER, _LINK)
    assert list(tokens.glob("*.token")) == []
