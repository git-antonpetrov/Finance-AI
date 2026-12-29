"""Проверяет закрытую команду MCP и обмен с имитацией T-Invest без внешней сети."""

import base64
import hashlib
import json
import os
from pathlib import Path
import ssl
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import httpx
import pytest

from scripts.security.build_provider_catalog import declarations
from src.common.wire.connector import CatalogV2, DriverRequestV2, canonical_json
from src.connectors.drivers import driver_envelope, parse_response
from src.connectors.mcp.tinvest_driver import create_app, token_name

pytestmark = pytest.mark.skipif(os.name != "posix", reason="Права и UDS проверяются в Linux")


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
