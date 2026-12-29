"""Проверяет границу user-edge."""

from uuid import uuid4

from fastapi.testclient import TestClient

from src.user_edge.app import EdgeSettings, create_edge_app
from src.user_edge.device import verify_edge_request


def test_proxy_secret_fail_closed() -> None:
    """Пустая конфигурация и неверный секрет запрещают запрос."""
    assert not verify_edge_request("secret", "")
    assert verify_edge_request("secret", "secret")
    assert not verify_edge_request("other", "secret")


def test_exact_mobile_methods_and_paths() -> None:
    """Отклоняет лишние пути, неверные методы и запросы без доверенного прокси."""
    settings = EdgeSettings("test-secret")
    assert settings.socket_path == "/app/user-mobile/mobile.sock"
    with TestClient(create_edge_app(settings=settings), follow_redirects=False) as client:
        for path in (
            "/openapi.json",
            "/v1/dialogs",
            "/user/v1/dialogs/",
            "/user/v1/tasks/not-a-uuid",
            "/user/v1/events/ingest",
            "/user/v1/entitlements/sync",
        ):
            assert client.post(path).status_code == 404
        for path in ("/user/v1/dialogs", "/user/v1/register", "/user/v1/schedules/list"):
            assert client.get(path).status_code == 405
            assert client.post(path).status_code == 403
        for path in ("/user/v1/profile", f"/user/v1/tasks/{uuid4()}"):
            assert client.post(path).status_code == 405
            assert client.get(path).status_code == 403
