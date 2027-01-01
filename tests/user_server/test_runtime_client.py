"""Проверяет подпись и ограничения runtime-клиента."""

from uuid import uuid4
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from src.user.server.runtime_client import RuntimeClient, RuntimeProtocolError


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
    ("path", "scope"),
    [
        ("/v1/dialogs/list", "dialogs:read"),
        ("/v1/dialogs/00000000-0000-4000-8000-000000000003/history", "history:read"),
        ("/v1/decisions/unresolved", "decisions:read"),
        ("/v1/analytics/list", "analytics:read"),
    ],
)
def test_signed_reads_use_exact_paths_and_body_hash(path: str, scope: str) -> None:
    """Подписывает чтения Task G по точному пути, включая /dialogs/list до нормализации UUID."""
    import hashlib
    import jwt

    key = Ed25519PrivateKey.generate()
    client = RuntimeClient("/tmp/user.sock", key)
    body = b'{"limit":20,"cursor":null}'
    signed = client.build("POST", path, body, uuid4(), scope)
    claims = jwt.decode(signed.token, key.public_key(), algorithms=["EdDSA"], audience="agent-runtime")
    assert claims["path"] == path
    assert claims["scope"] == scope
    assert claims["body_sha256"] == hashlib.sha256(body).hexdigest()
    with pytest.raises(RuntimeProtocolError):
        client.build("POST", path, body, uuid4(), "dialogs:create")


def test_dialogs_list_is_not_treated_as_thread_uuid() -> None:
    """Путь /v1/dialogs/list остаётся списком и не проходит проверку UUID диалога."""
    client = RuntimeClient("/tmp/user.sock", Ed25519PrivateKey.generate())
    signed = client.build("POST", "/v1/dialogs/list", b'{"limit":1,"cursor":null}', uuid4(), "dialogs:read")
    assert signed.path == "/v1/dialogs/list"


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
