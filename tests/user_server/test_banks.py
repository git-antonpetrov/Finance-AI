"""Проверяет закрытый контракт сохранения выбора банка и отказы middleware."""

from typing import get_args
from uuid import uuid4

import pytest

from src.connectors.browser.banks import ORIGINS
from src.user.server import banks, storage
from tests.user_server.test_postgres import database, service

__all__ = ["database", "service"]
BASE = "/user/v1/banks/"
PROVIDER = {"provider_id": "sber_web"}


@pytest.fixture
def auth(service: tuple) -> dict:
    """Регистрирует владельца с тестовым сертификатом."""
    client, store, ((headers, fingerprint), _) = service
    client.portal.call(store.enroll_device, fingerprint)
    response = client.post("/user/v1/register", headers=headers, json={
        "login": "bank-owner", "password": uuid4().hex, "consent": True,
    })
    assert response.status_code == 201
    return {**headers, "Authorization": "Bearer " + response.json()["access_token"]}


def test_catalog_and_first_choice(service: tuple, auth: dict) -> None:
    """Проверяет порядок, подписи и отсутствие повторного приглашения после удаления."""
    client, store, _ = service
    expected = {"tbank_web": "Т-Банк", "sber_web": "Сбер", "alfa_web": "Альфа-Банк", "vtb_web": "ВТБ"}
    assert set(get_args(banks.Provider)) == set(ORIGINS) == set(expected)

    def post(path: str, **payload: str) -> dict:
        """Выполняет новое намерение владельца."""
        response = client.post(BASE + path, headers={**auth, "X-Request-ID": str(uuid4())}, json=payload)
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        return response.json()

    for provider in reversed(expected):
        assert post("add", provider_id=provider) == {"provider_id": provider, "present": True}
    assert post("list") == {
        "banks": [{"provider_id": key, "label": label, "status": "saved"} for key, label in expected.items()],
        "prompt_first_bank": False,
    }
    for provider in expected:
        assert post("remove", provider_id=provider) == {"provider_id": provider, "present": False}
    assert post("list") == {"banks": [], "prompt_first_bank": False}
    assert client.portal.call(store.pool.fetchval, "SELECT count(*) FROM connections") == 0


def test_strict_bank_payloads(service: tuple, auth: dict) -> None:
    """Отклоняет секреты, подмену владельца и неоднозначный ввод без отражения полей."""
    client, store, _ = service
    headers = {**auth, "X-Request-ID": str(uuid4()), "Content-Type": "application/json"}
    for path in ("add", "remove", "list", "onboarding/dismiss"):
        valid = PROVIDER if path in ("add", "remove") else {}
        for field in ("subject", "password", "sms", "cookie", "token", "url", "account", "label"):
            response = client.post(BASE + path, headers=headers, json={**valid, field: "private"})
            assert response.status_code == 422 and response.json() == {"detail": "invalid_request"}
    for body in (b"", b"[]", b"null", b"{}", b'{"provider_id":1}', b'{"provider_id":"unknown"}'):
        response = client.post(BASE + "add", headers=headers, content=body)
        assert response.status_code == 422 and response.json() == {"detail": "invalid_request"}
    for body in (b"{", b'{"provider_id":1,"provider_id":2}'):
        assert client.post(BASE + "add", headers=headers, content=body).status_code == 400
    for rid in ("", "123", str(uuid4()).upper()):
        assert client.post(BASE + "list", headers={**headers, "X-Request-ID": rid}, json={}).status_code == 400
    oversized = b" " * (store.settings.max_body_bytes + 1)
    assert client.post(BASE + "list", headers=headers, content=oversized).status_code == 413
    assert client.portal.call(store.pool.fetchval, "SELECT count(*) FROM bank_connections") == 0


def test_bank_middleware_errors(service: tuple, auth: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет одинаковые ошибки сессии и ограничителя на каждом пути."""

    async def throttled(*args: object) -> None:
        """Имитирует исчерпание лимита до открытия транзакции."""
        raise storage.Throttled(37)

    client, store, _ = service
    monkeypatch.setattr(store, "throttle", throttled)
    for path in ("list", "add", "remove", "onboarding/dismiss"):
        payload = PROVIDER if path in ("add", "remove") else {}
        headers = {**auth, "X-Request-ID": str(uuid4())}
        denied = client.post(BASE + path, headers={**headers, "Authorization": "Bearer bad"}, json=payload)
        assert denied.status_code == 401 and denied.json() == {"detail": "invalid_proof"}
        limited = client.post(BASE + path, headers=headers, json=payload)
        assert limited.status_code == 429 and limited.json() == {"detail": "rate_limited"}
        assert limited.headers["retry-after"] == "37"
