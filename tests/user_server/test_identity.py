"""Проверяет соответствие серверной идентификации профилю центра сертификации."""

from datetime import UTC, datetime, timedelta
import os
from pathlib import Path
import secrets

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import pytest

from src.pki.core import CertificateIssuer, RootCAEngine
from src.user_server.identity import IdentityError, trusted_device_issuers, verify_device_certificate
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


def test_trusted_issuer_allowlist_accepts_platform_and_user_ca(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Принимает лист платформенного корня и лист выделенного user-ca только из явного списка."""
    monkeypatch.setenv("ROOT_CA_PASSPHRASE", secrets.token_hex(20))
    platform_engine = RootCAEngine(tmp_path / "platform", key_size=2048)
    platform, _ = platform_engine.initialize()
    user_engine = RootCAEngine(tmp_path / "user-ca", key_size=2048)
    user_ca, _ = user_engine.initialize()
    stranger, _ = RootCAEngine(tmp_path / "stranger", key_size=2048).initialize()
    now = datetime.now(UTC)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    platform_leaf = CertificateIssuer(platform_engine).issue_user_device_certificate(key, now)
    user_leaf = CertificateIssuer(user_engine).issue_user_device_certificate(key, now)
    allowlist = trusted_device_issuers(platform, user_ca)
    assert verify_device_certificate(platform_leaf.public_bytes(serialization.Encoding.DER), allowlist)
    assert verify_device_certificate(user_leaf.public_bytes(serialization.Encoding.DER), allowlist)
    with pytest.raises(IdentityError):
        verify_device_certificate(user_leaf.public_bytes(serialization.Encoding.DER), platform)
    with pytest.raises(IdentityError):
        verify_device_certificate(
            user_leaf.public_bytes(serialization.Encoding.DER), trusted_device_issuers(platform, stranger),
        )


def test_extra_device_ca_must_be_ca(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Дополнительный издатель без BasicConstraints.ca и keyCertSign отклоняется."""
    monkeypatch.setenv("ROOT_CA_PASSPHRASE", secrets.token_hex(20))
    engine = RootCAEngine(tmp_path / "platform", key_size=2048)
    root, _ = engine.initialize()
    ca = tmp_path / "ca.crt"
    ca.write_bytes(root.public_bytes(serialization.Encoding.PEM))
    now = datetime.now(UTC)
    leaf = CertificateIssuer(engine).issue_user_device_certificate(
        rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key(), now,
    )
    leaf_path = tmp_path / "leaf.crt"
    leaf_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    settings = Settings(ca, secrets.token_hex(16), secrets.token_bytes(32), device_ca_file=leaf_path)
    with pytest.raises(ValueError):
        _ = settings.trusted_issuers


def test_settings_require_real_material(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Отклоняет отсутствие ключа и шаблонный пароль при запуске."""
    monkeypatch.delenv("USER_STATE_KEY_FILE", raising=False)
    with pytest.raises(KeyError):
        Settings.from_env()
    with pytest.raises(ValueError):
        Settings(tmp_path, "change_this_password", secrets.token_bytes(32))
    with pytest.raises(ValueError):
        Settings(tmp_path, secrets.token_hex(16), bytes(32))


@pytest.mark.skipif(not hasattr(os, "geteuid"), reason="requires POSIX file permissions")
@pytest.mark.parametrize("name", ["USER_STATE_KEY_FILE", "USER_API_KEY_FILE", "USER_PROOF_KEY_FILE"])
def test_key_files_require_private_regular_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str,
) -> None:
    """Принимает только закрытый обычный файл текущего пользователя для каждого ключа."""
    monkeypatch.setenv("USER_DB_PASSWORD", secrets.token_hex(16))
    paths = {}
    for key in ("USER_STATE_KEY_FILE", "USER_API_KEY_FILE", "USER_PROOF_KEY_FILE"):
        paths[key] = tmp_path / key
        paths[key].write_bytes(secrets.token_bytes(32))
        paths[key].chmod(0o400)
        monkeypatch.setenv(key, str(paths[key]))
    assert len(Settings.from_env().state_key) == 32
    for mode in (0o440, 0o404, 0o620):
        paths[name].chmod(mode)
        with pytest.raises(PermissionError):
            Settings.from_env()
    paths[name].chmod(0o600)
    Settings.from_env()
    link = tmp_path / "link"
    link.symlink_to(paths[name])
    monkeypatch.setenv(name, str(link))
    with pytest.raises(PermissionError):
        Settings.from_env()
    monkeypatch.setenv(name, str(paths[name]))
    monkeypatch.setattr(os, "geteuid", lambda: paths[name].stat().st_uid + 1)
    with pytest.raises(PermissionError):
        Settings.from_env()
