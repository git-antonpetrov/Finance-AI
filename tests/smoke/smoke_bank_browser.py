"""Проверяет изолированный Chromium на локальных страницах четырёх банков без выхода в сеть."""

import argparse
import asyncio
import base64
import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import httpx

from src.common.wire.connector import CatalogV2, canonical_json

from src.connectors.browser import banks
from src.connectors.browser.profiles import Profile, ProfileUnavailable

_FIELDS = {
    "tbank_web": 'data-qa-type="account-balance"',
    "sber_web": 'data-testid="account-balance"',
    "alfa_web": 'data-test-id="account-amount"',
    "vtb_web": 'data-testid="account-amount"',
}


async def _visit(provider: str, state: dict, scenario: str) -> tuple[dict, dict]:
    """Подменяет только получение страницы, сохраняя проверку источника и чтение DOM."""
    async def fixture(route) -> None:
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


def _prepare(directory: Path) -> None:
    """Публикует тестовый каталог и открытый ключ в пустом временном каталоге."""
    from scripts.security.build_provider_catalog import declarations

    signer = Ed25519PrivateKey.generate()
    tools = [declarations("training", provider, "one")[0] for provider in banks.ORIGINS]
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
