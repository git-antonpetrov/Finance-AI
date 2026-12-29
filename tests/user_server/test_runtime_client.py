"""Проверяет подпись и ограничения runtime-клиента."""
from uuid import uuid4
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from src.user_server.runtime_client import RuntimeClient, RuntimeProtocolError

def test_runtime_requires_signing_key():
    """Клиент без Ed25519-ключа закрывается."""
    with pytest.raises(RuntimeProtocolError):
        RuntimeClient("/tmp/user.sock", object()).build("POST", "/v1/dialogs", b"{}", uuid4(), "dialogs:create")

def test_runtime_rejects_query_and_oversize_body():
    """Запросы вне allowlist и лимита тела не подписываются."""
    client = RuntimeClient("/tmp/user.sock", Ed25519PrivateKey.generate())
    with pytest.raises(RuntimeProtocolError):
        client.build("POST", "/v1/dialogs?x=1", b"{}", uuid4(), "dialogs:create")
    with pytest.raises(RuntimeProtocolError):
        client.build("POST", "/v1/dialogs", b"x" * (64 * 1024 + 1), uuid4(), "dialogs:create")
