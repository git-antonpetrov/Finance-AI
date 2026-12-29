"""Проверяет подпись и ограничения runtime-клиента."""

from uuid import uuid4
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from src.user_server.runtime_client import RuntimeClient, RuntimeProtocolError


def test_runtime_requires_signing_key() -> None:
    """Клиент без Ed25519-ключа закрывается."""
    with pytest.raises(RuntimeProtocolError):
        RuntimeClient("/tmp/user.sock", object()).build("POST", "/v1/dialogs", b"", uuid4(), "dialogs:create")


def test_runtime_rejects_query_and_oversize_body() -> None:
    """Запросы вне allowlist и лимита тела не подписываются."""
    client = RuntimeClient("/tmp/user.sock", Ed25519PrivateKey.generate())
    with pytest.raises(RuntimeProtocolError):
        client.build("POST", "/v1/dialogs?x=1", b"", uuid4(), "dialogs:create")
    with pytest.raises(RuntimeProtocolError):
        client.build("POST", "/v1/schedules/list", b"x" * (64 * 1024 + 1), uuid4(), "schedules:read")


@pytest.mark.parametrize(
    ("method", "path", "scope"),
    [
        ("POST", "/v1/events/ingest", "events:ingest"),
        ("POST", "/v1/entitlements/sync", "entitlements:sync"),
        ("GET", "/v1/schedules/list", "schedules:read"),
        ("POST", "/v1/schedules/list", "authority:read"),
    ],
)
def test_rejects_untrusted_context(method: str, path: str, scope: str) -> None:
    """Отказывает в подписи служебных маршрутов и несовместимых полномочий."""
    client = RuntimeClient("/tmp/user.sock", Ed25519PrivateKey.generate())
    with pytest.raises(RuntimeProtocolError):
        client.build(method, path, b"{}", uuid4(), scope)
