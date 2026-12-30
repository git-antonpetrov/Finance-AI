"""Проверяет закрытые mobile-маршруты."""

from fastapi.testclient import TestClient
from src.user_server.app import create_app


def test_server_is_fail_closed_without_device_identity() -> None:
    """Запрос без сертификата отклоняется до доступа к сессии."""
    client = TestClient(create_app())
    response = client.post(
        "/user/v1/register", json={"login": "owner", "password": "a" * 12, "consent": True, "profile": {}}
    )
    assert response.status_code in {401, 503}
