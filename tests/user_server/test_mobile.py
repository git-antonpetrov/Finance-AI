"""Проверяет закрытые mobile-маршруты."""

from uuid import uuid4

from fastapi.testclient import TestClient
from src.user_server.app import create_app


def test_server_is_fail_closed_without_device_identity() -> None:
    """Запрос без сертификата отклоняется до доступа к сессии."""
    client = TestClient(create_app())
    response = client.post(
        "/user/v1/register", json={"login": "owner", "password": "a" * 12, "consent": True, "profile": {}}
    )
    assert response.status_code in {401, 503}


def test_new_identity_routes_are_fail_closed_without_device() -> None:
    """Новые маршруты сессии и аккаунта закрыты без сертификата устройства."""
    client = TestClient(create_app())
    headers = {"X-Request-ID": str(uuid4())}
    for path, body in (
        ("/user/v1/session/start", {"login": "owner", "password": "a" * 12}),
        ("/user/v1/session/verify", {"challenge_id": str(uuid4()), "proof": {"kind": "totp", "code": "123456"}}),
        ("/user/v1/account/get", {}),
        ("/user/v1/account/reauth", {"action": "/account/password", "password": "a" * 12}),
        ("/user/v1/devices/revoke", {"grant_id": str(uuid4()), "device_id": str(uuid4()), "confirm": True}),
    ):
        response = client.post(path, headers=headers, json=body)
        assert response.status_code in {401, 503}
        assert "a" * 12 not in response.text
