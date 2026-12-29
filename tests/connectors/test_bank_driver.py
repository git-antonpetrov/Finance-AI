"""Проверяет профиль, ограничения банковского сценария и подписанный маршрут без браузера."""

import base64
import hashlib
import os
from pathlib import Path
import time
from unittest.mock import AsyncMock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import pytest

from scripts.security.build_provider_catalog import declarations
from src.common.wire.connector import BANK_PROVIDERS, CatalogV2, DriverRequestV2, canonical_json
from src.connectors.browser import bank_driver
from src.connectors.browser.banks import ORIGINS, BankUnavailable, parse_balance, same_origin
from src.connectors.browser.profiles import Profile, ProfileUnavailable
from src.connectors.drivers import driver_envelope


@pytest.fixture
def private_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Создаёт каталог и независимый эфемерный ключ для одного теста."""
    if os.name != "posix":
        pytest.skip("Файловые права и блокировки проверяются в Linux")
    key = tmp_path / "key"
    key.write_bytes(os.urandom(32))
    key.chmod(0o400)
    directory = tmp_path / "profiles"
    directory.mkdir(mode=0o700)
    monkeypatch.setenv("BROWSER_KEY_FILE", str(key))
    monkeypatch.setenv("BROWSER_PROFILE_DIR", str(directory))
    return directory


def test_encrypted_binding(private_store: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет перенос шифротекста между профилями, конкуренцию и истечение срока."""
    profile = Profile("owner", "alfa_web", "one")
    state = {"cookies": [{"value": "fixture"}], "origins": []}
    with profile.lock():
        profile.save(state)
        with pytest.raises(BlockingIOError), Profile("owner", "alfa_web", "one").lock():
            pytest.fail("Конкурирующее открытие профиля")
    raw = profile.path.read_bytes()
    assert b"fixture" not in raw and profile.path.parent == private_store
    for other in (
        Profile("other", "alfa_web", "one"), Profile("owner", "vtb_web", "one"), Profile("owner", "alfa_web", "two"),
    ):
        other.path.write_bytes(raw)
        other.path.chmod(0o600)
        with pytest.raises(ProfileUnavailable):
            other.load()
    restarted = Profile("owner", "alfa_web", "one")
    assert restarted.load() == state
    deadline = profile.expires_at
    monkeypatch.setattr(time, "time", lambda: deadline - 1)
    restarted.save(state)
    monkeypatch.setattr(time, "time", lambda: deadline)
    with pytest.raises(ProfileUnavailable):
        restarted.load()
    assert not restarted.path.exists()


@pytest.mark.parametrize("provider", BANK_PROVIDERS)
def test_signed_browser_call(
    provider: str, private_store: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Проверяет отзыв, привязку источника и отсутствие браузерных данных в результате."""
    signer = Ed25519PrivateKey.generate()
    public = base64.b64encode(signer.public_key().public_bytes_raw()).decode()
    tools = declarations("owner", provider, "link")
    catalog = CatalogV2(kind="browser", protocol=2, revision=1, expires_at=int(time.time()) + 300, tools=tools)
    raw = canonical_json(catalog.model_dump())
    path = private_store.parent / "catalog.json"
    path.write_bytes(canonical_json({
        "catalog": catalog.model_dump(), "signature": base64.b64encode(signer.sign(raw)).decode(),
    }))
    command = DriverRequestV2(
        tool_id=tools[0].tool_id, client_id="owner", connection_id="link", provider_id=provider,
        operation_id="op", protocol=2, arguments={}, mode="read", digest=hashlib.sha256(raw).hexdigest(),
    )
    route, body = driver_envelope("browser", "execute", command, ORIGINS)
    profile = Profile("owner", provider, "link")
    state = {"cookies": [], "origins": []}
    profile.save(state)
    balances = {"accounts": [{"balance": "5.00", "currency": "RUB"}]}
    visit = AsyncMock(return_value=(balances, {"secret": "fixture"}))
    monkeypatch.setattr(bank_driver, "visit", visit)
    with TestClient(bank_driver.create_app(provider, public, path)) as client:
        for patch in ({"origin": "https://example.org"}, {"method": "cancel"}, {"scenario": "foreign"}):
            assert client.post(route, json=body | patch).status_code == 403
        with profile.lock():
            assert client.post(route, json=body).json()["status"] == "rejected"
        visit.assert_not_awaited()
        response = client.post(route, json=body)
        assert response.json()["data"] == balances and b"fixture" not in response.content
        visit.assert_awaited_once_with(provider, state)
        assert profile.load() == {"secret": "fixture"}
        visit.side_effect = BankUnavailable("challenge")
        assert client.post(route, json=body).json()["status"] == "rejected"
        profile.revoke()
        assert client.post(route, json=body).json()["status"] == "rejected"
        assert visit.await_count == 2


def test_bank_origin_and_amount() -> None:
    """Разрешает только точный источник и одну однозначную сумму."""
    assert parse_balance("1\u00a0234,56 ₽") == {"balance": "1234.56", "currency": "RUB"}
    assert parse_balance("−0,5 USD") == {"balance": "-0.50", "currency": "USD"}
    for malformed in ("1 USD 2 USD", "100", "Баланс скрыт", "1.999 ₽", "12 34 ₽"):
        with pytest.raises(BankUnavailable):
            parse_balance(malformed)
    for origin in ORIGINS.values():
        assert same_origin(origin + "/accounts", origin)
        for url in (origin + ".example.com", origin + "@example.com", origin.replace("https:", "http:")):
            assert not same_origin(url, origin)
