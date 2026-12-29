"""Проверяет соответствие серверной идентификации профилю центра сертификации."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
import secrets

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import pytest

from src.pki.core import CertificateIssuer, RootCAEngine
from src.user_server.identity import IdentityError, verify_device_certificate
from src.user_server.settings import Settings


def test_device_profile_and_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Принимает только действующий пользовательский лист закреплённого корня."""
    monkeypatch.setenv("ROOT_CA_PASSPHRASE", secrets.token_hex(20))
    engine = RootCAEngine(tmp_path / "issuer", key_size=2048)
    root, _ = engine.initialize()
    other, _ = RootCAEngine(tmp_path / "other", key_size=2048).initialize()
    issuer = CertificateIssuer(engine)
    now = datetime.now(UTC)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    leaf = issuer.issue_user_device_certificate(key, now)
    admin = issuer.issue_admin_device_certificate(key, x509.random_serial_number(), now)
    der = leaf.public_bytes(serialization.Encoding.DER)
    assert verify_device_certificate(der, root) == leaf.fingerprint(hashes.SHA256())
    for invalid in (admin, root):
        with pytest.raises(IdentityError):
            verify_device_certificate(invalid.public_bytes(serialization.Encoding.DER), root)
    with pytest.raises(IdentityError):
        verify_device_certificate(der, other)
    for moment in (leaf.not_valid_before_utc - timedelta(seconds=1), leaf.not_valid_after_utc):
        with pytest.raises(IdentityError):
            verify_device_certificate(der, root, now=moment)
    with pytest.raises(IdentityError):
        verify_device_certificate(der[:-1] + bytes([der[-1] ^ 1]), root)


def test_settings_require_real_material(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Отклоняет отсутствие ключа и шаблонный пароль при запуске."""
    monkeypatch.delenv("USER_STATE_KEY_FILE", raising=False)
    with pytest.raises(KeyError):
        Settings.from_env()
    with pytest.raises(ValueError):
        Settings(tmp_path, "change_this_password", secrets.token_bytes(32))
    with pytest.raises(ValueError):
        Settings(tmp_path, secrets.token_hex(16), bytes(32))
