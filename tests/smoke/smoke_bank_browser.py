"""Проверяет изолированный Chromium на локальных страницах четырёх банков без выхода в сеть."""

import argparse
import asyncio
import base64
import hashlib
import os
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from src.common.wire.connector import (
    CatalogV2,
    DeclaredToolV2,
    DriverRequestV2,
    canonical_json,
    preview_digest,
    provider_schemas,
    provider_tool_id,
)
from src.connectors.browser import bank_driver, banks
from src.connectors.browser.profiles import Profile, ProfileUnavailable
from src.connectors.drivers import driver_envelope
from src.connectors.service import read_catalog

_FIELDS = {
    "tbank_web": 'data-qa-type="account-balance"',
    "sber_web": 'data-testid="account-balance"',
    "alfa_web": 'data-test-id="account-amount"',
    "vtb_web": 'data-testid="account-amount"',
}


async def _visit(provider: str, state: dict, scenario: str) -> tuple[dict, dict]:
    """Подменяет только получение страницы, сохраняя проверку источника и чтение DOM."""
    async def fixture(route) -> None:
        """Возвращает локальную страницу для проверки чтения остатков."""
        if not banks.same_origin(route.request.url, banks.ORIGINS[provider]):
            raise AssertionError("Запрос за пределами заданного источника")
        html = f'<div {_FIELDS[provider]}>1 234,56 ₽</div>'
        if scenario == "restart":
            html += '<script>if (!localStorage.fixture) document.body.textContent = "Вход";</script>'
        elif scenario == "initial":
            html += '<script>localStorage.fixture = "restored";</script>'
        elif scenario == "redirect":
            html = '<script>location.replace("https://outside.example/");</script>'
        elif scenario == "captcha":
            html += '<div id="captcha">Подтвердите вход</div>'
        elif scenario == "drift":
            html = '<div data-unknown="balance">1 234,56 ₽</div>'
        await route.fulfill(status=200, content_type="text/html; charset=utf-8", body=html)

    async with asyncio.timeout(8):
        with patch.object(banks, "_fetch", fixture):
            return await banks.visit(provider, state)


async def _check(provider: str) -> None:
    """Проверяет повторный запуск, блокировку, отказ при смене страницы, срок и отзыв."""
    args = ("training", provider, "one")
    profile = Profile(*args)
    with profile.lock():
        data, state = await _visit(provider, {"cookies": [], "origins": []}, "initial")
        assert data == {"accounts": [{"balance": "1234.56", "currency": "RUB"}]}
        profile.save(state)
        try:
            with Profile(*args).lock():
                raise AssertionError("Не сработала блокировка профиля")
        except BlockingIOError:
            pass
    restored = Profile(*args)
    with restored.lock():
        data_after_restart, _ = await _visit(provider, restored.load(), "restart")
        assert data_after_restart == data
        for scenario in ("captcha", "redirect", "drift"):
            try:
                await _visit(provider, restored.load(), scenario)
            except banks.BankUnavailable:
                continue
            raise AssertionError(f"{provider}: не отклонён сценарий {scenario}")
        with patch("src.connectors.browser.profiles.time.time", return_value=restored.expires_at):
            try:
                restored.load()
            except ProfileUnavailable:
                pass
            else:
                raise AssertionError("Сессия не истекла")
        assert not restored.path.exists()
        profile.save(state)
        profile.revoke()
        assert not profile.path.exists()
    print(f"{provider} OK", flush=True)


def declarations(owner: str, provider: str, connection: str, action: str) -> DeclaredToolV2:
    """Создаёт описание инструмента по схеме драйвера."""
    domain, inputs, outputs = provider_schemas(provider, action)
    return DeclaredToolV2(
        tool_id=provider_tool_id(provider, action, owner, connection),
        domain=domain,
        version=1,
        description=f"{provider} {action}",
        effect="write" if action == "commit" else "read",
        supports_status=action == "commit",
        input_schema=inputs,
        output_schema=outputs,
        connection_id=connection,
        provider_id=provider,
        owners=[owner],
    )


class FixturePages:
    """Возвращает локальные страницы владельцев."""

    def __init__(self, provider: str) -> None:
        """Запоминает проверяемый банк."""
        self.provider = provider
        self.mode = "normal"
        self.posts = []

    async def __call__(self, route, *, reference=None) -> None:
        """Проверяет источник и подставляет страницу банка."""
        origin = banks.ORIGINS[self.provider]
        assert banks.same_origin(route.request.url, origin)
        owner = route.request.headers.get("cookie", "").replace("fixture-owner=", "") or "unknown"
        path = urlsplit(route.request.url).path
        if reference:
            assert owner == "alice" and path == "/transfer" and route.request.method == "POST"
            self.posts.append(reference)
            raise banks.BankUnavailable("Ответ потерян.")
        if self.mode == "payment" and path == "/history":
            assert route.request.method == "GET" and owner == "alice"
            body = (
                f'<article data-reference="{self.posts[0]}">'
                '<span data-field="amount">5.00</span><span data-field="currency">RUB</span>'
                '<span data-field="destination">B42</span><span data-field="receipt">R1</span>'
                '<span data-field="status">succeeded</span></article>'
            )
        elif self.mode == "payment":
            body = (
                '<form method="post" action="/transfer"><input name="amount" value="5.00">'
                '<input name="currency" value="RUB"><input name="destination" value="B42">'
                '<button>Перевести</button></form>'
            )
        elif self.mode == "challenge":
            body = '<div id="captcha">Подтвердите вход</div>'
        elif self.mode == "secret":
            body = '<input type="password" aria-label="secret">'
        elif path in {"/products/42", "/products/42/"}:
            body = (
                f'<title>{owner} accounts</title><a href="/history">History</a>'
                f"<div {_FIELDS[self.provider]}>1 234,56 руб.</div>"
                '<input type="search" placeholder="Filter" oninput="document.querySelector(\'output\').innerText=this.value">'
                "<output></output>"
            )
        else:
            body = (
                f'<title>{owner} overview</title><a href="/products/42?range=week">Accounts</a>'
                f"<div {_FIELDS[self.provider]}>1 234,56 руб.</div>"
            )
        await route.fulfill(status=200, content_type="text/html; charset=utf-8", body=body)


def make_catalog(directory: Path, provider: str) -> tuple[Path, str, dict[tuple[str, str], DeclaredToolV2]]:
    """Подписывает каталог двух владельцев."""
    signer = Ed25519PrivateKey.generate()
    tools = {}
    declared = []
    for owner in ("alice", "bob"):
        for action in ("observe", "navigate", "commit"):
            tool = declarations(owner, provider, "link", action)
            tools[owner, action] = tool
            declared.append(tool)
    catalog = CatalogV2(kind="browser", revision=1, expires_at=int(time.time()) + 300, protocol=2, tools=declared)
    raw = canonical_json(catalog.model_dump())
    path = directory / f"{provider}.catalog.json"
    path.write_bytes(
        canonical_json({"catalog": catalog.model_dump(), "signature": base64.b64encode(signer.sign(raw)).decode()})
    )
    public = base64.b64encode(signer.public_key().public_bytes_raw()).decode()
    return path, public, tools


def call(
    client: TestClient, path: Path, public: str, tool: DeclaredToolV2, owner: str, arguments: dict,
    *, operation: str = "", method: str = "execute",
) -> dict:
    """Отправляет запрос через штатный маршрут драйвера."""
    _, verified_catalog = read_catalog(path, "browser", public)
    command = DriverRequestV2(
        tool_id=tool.tool_id,
        client_id=owner,
        connection_id="link",
        provider_id=tool.provider_id,
        operation_id=operation or uuid4().hex,
        protocol=2,
        arguments=arguments,
        mode="status" if method == "get_status" else "user_confirmed" if tool.effect == "write" else "read",
        digest=verified_catalog.digest,
    )
    route, body = driver_envelope("browser", method, command, banks.ORIGINS, snapshot=verified_catalog)
    response = client.post(route, json=body)
    assert response.status_code == 200
    return response.json()


def check(provider: str, directory: Path) -> None:
    """Проверяет навигацию и изоляцию владельцев через подписанный каталог."""
    catalog, public, tools = make_catalog(directory, provider)
    origin = banks.ORIGINS[provider]
    fixture = FixturePages(provider)
    for owner in ("alice", "bob"):
        Profile(owner, provider, "link").save(
            {
                "cookies": [{"name": "fixture-owner", "value": owner, "domain": urlsplit(origin).netloc, "path": "/"}],
                "origins": [],
            }
        )
    with (
        patch.object(banks, "_fetch", fixture),
        TestClient(bank_driver.create_app(provider, public, catalog)) as client,
    ):
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(
                pool.map(
                    lambda owner: call(client, catalog, public, tools[owner, "observe"], owner, {}), ("alice", "bob")
                )
            )
        assert all(item["status"] == "succeeded" for item in results)
        pages = {owner: result["data"] for owner, result in zip(("alice", "bob"), results, strict=True)}
        assert pages["alice"]["summary"] != pages["bob"]["summary"]
        opened = call(
            client,
            catalog,
            public,
            tools["alice", "navigate"],
            "alice",
            {"action": "open", "snapshot": pages["alice"]["snapshot"], "ref": pages["alice"]["controls"][0]["ref"]},
        )
        assert opened["status"] == "succeeded" and "accounts" in opened["data"]["summary"]
        resumed = call(client, catalog, public, tools["alice", "observe"], "alice", {})
        assert resumed["status"] == "succeeded" and resumed["data"]["summary"] == opened["data"]["summary"]
        search = next(c for c in resumed["data"]["controls"] if c["role"] == "searchbox")
        filtered = call(
            client,
            catalog,
            public,
            tools["alice", "navigate"],
            "alice",
            {
                "action": "fill",
                "snapshot": resumed["data"]["snapshot"],
                "ref": search["ref"],
                "value": "Groceries",
            },
        )
        assert filtered["status"] == "succeeded" and "Groceries" in filtered["data"]["summary"]
        stale = call(
            client,
            catalog,
            public,
            tools["alice", "navigate"],
            "alice",
            {"action": "open", "snapshot": pages["alice"]["snapshot"], "ref": pages["alice"]["controls"][0]["ref"]},
        )
        assert stale["status"] == "rejected"
        for mode in ("challenge", "secret"):
            fixture.mode = mode
            assert call(client, catalog, public, tools["alice", "observe"], "alice", {})["status"] == "rejected"
        fixture.mode = "normal"
        assert call(client, catalog, public, tools["bob", "observe"], "bob", {})["status"] == "succeeded"
        fixture.mode = "payment"
        view = call(client, catalog, public, tools["alice", "observe"], "alice", {})["data"]
        fields = {"amount": "5.00", "currency": "RUB", "destination": "B42"}
        args = {
            "ref": next(item["ref"] for item in view["controls"] if item["label"] == "Перевести"),
            "snapshot": view["snapshot"],
            "preview": canonical_json({"action": "transfer", "fields": fields}).decode(),
        }
        args["intent_digest_value"] = preview_digest(**args)
        tool = tools["alice", "commit"]
        result = call(client, catalog, public, tool, "alice", args, operation="transfer1")
        assert result["status"] == "uncertain" and len(fixture.posts) == 1
    with (
        patch.object(banks, "_fetch", fixture),
        TestClient(bank_driver.create_app(provider, public, catalog)) as restarted,
    ):
        result = call(restarted, catalog, public, tool, "alice", {}, operation="transfer1", method="get_status")
        assert result["status"] == "succeeded" and result["data"]["receipt"] == "R1" and len(fixture.posts) == 1
    print(f"{provider} commit and read-only recovery after restart OK", flush=True)
    print(f"{provider} signed observe/navigate/observe, stale-ref, owner-isolation, and refusal checks OK", flush=True)


async def main() -> None:
    """Запускает проверки в отдельном каталоге от непривилегированного пользователя."""
    if os.getuid() == 0:
        raise RuntimeError("Нужен непривилегированный пользователь для Chromium.")
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        key = directory / "fixture.key"
        key.write_bytes(os.urandom(32))
        key.chmod(0o400)
        with patch.dict(os.environ, {"BROWSER_KEY_FILE": str(key), "BROWSER_PROFILE_DIR": tmp}):
            for provider in banks.ORIGINS:
                await _check(provider)
                await asyncio.to_thread(check, provider, directory)


def _prepare(directory: Path) -> None:
    """Публикует тестовый каталог и открытый ключ в пустом временном каталоге."""

    signer = Ed25519PrivateKey.generate()
    tools = [declarations("training", provider, "one", "accounts") for provider in banks.ORIGINS]
    catalog = CatalogV2(kind="browser", revision=1, expires_at=int(time.time()) + 300, protocol=2, tools=tools)
    raw = canonical_json(catalog.model_dump())
    with (directory / "catalog.json").open("xb") as output:
        output.write(canonical_json({
            "catalog": catalog.model_dump(), "signature": base64.b64encode(signer.sign(raw)).decode(),
        }))
    print(base64.b64encode(signer.public_key().public_bytes_raw()).decode())


def _probe() -> None:
    """Проверяет четыре штатных драйвера без сессий через сокет коннектора."""
    transport = httpx.HTTPTransport(uds="/app/run/connector.sock")
    with httpx.Client(transport=transport, base_url="http://localhost", trust_env=False) as client:
        catalog = client.get("/v1/list_tools").raise_for_status().json()["catalog"]
        digest = hashlib.sha256(canonical_json(catalog)).hexdigest()
        assert {tool["provider_id"] for tool in catalog["tools"]} == set(banks.ORIGINS)
        for tool in catalog["tools"]:
            provider = tool["provider_id"]
            request = {
                "protocol": 2, "authorization": {"mode": "read"}, "client_id": "training", "connection_id": "one",
                "provider_id": provider, "tool_id": tool["tool_id"], "operation_id": provider, "arguments": {},
                "digest": digest,
            }
            response = client.post("/v1/execute", json=request).raise_for_status()
            assert response.json() == {"operation_id": provider, "status": "rejected", "data": {}}
            assert client.post("/v1/execute", json=request | {"digest": "0" * 64}).status_code == 403
            print(f"{provider} UDS OK", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--prepare", type=Path)
    mode.add_argument("--probe", action="store_true")
    args = parser.parse_args()
    if args.prepare:
        _prepare(args.prepare)
    elif args.probe:
        _probe()
    else:
        asyncio.run(main())
