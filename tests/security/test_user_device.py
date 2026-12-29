"""Проверяет выпуск пользовательского сертификата по одобренному запросу."""

from datetime import timedelta
import hashlib
import os
from pathlib import Path
import subprocess
import sys
from uuid import UUID

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import pytest

from src.pki.core import RootCAEngine
from src.pki.core.cert_issuer import admin_device_subject
from src.pki.issue_admin_device import DeviceIssuanceError
from src.pki.issue_user_device import issue_user_device
from src.pki.renew_admin_device import RenewalError, _validate_predecessor


def _request(bits: int = 2048) -> bytes:
    """Запрашивает привилегии, которые пользовательский профиль должен игнорировать."""
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(admin_device_subject())
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(rsa.generate_private_key(public_exponent=65537, key_size=bits), hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )


def test_user_device_issuance(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет профиль, доверие, повтор выпуска, запрет продления администратором, срок и отзыв."""
    monkeypatch.setenv("ROOT_CA_PASSPHRASE", "test-root-ca-passphrase")
    engine = RootCAEngine(tmp_path, key_size=2048)
    root, _ = engine.initialize()
    der = _request()
    approval = hashlib.sha256(der).hexdigest()
    result = subprocess.run(
        [sys.executable, "-m", "src.pki.issue_user_device", "--approved-sha256", approval],
        env={**os.environ, "ROOT_CA_DATA_DIR": str(tmp_path)},
        input=der, capture_output=True, check=True, timeout=20,
    )
    leaf = x509.load_pem_x509_certificate(result.stdout)
    assert result.stdout == leaf.public_bytes(serialization.Encoding.PEM)
    assert result.stderr == b""
    leaf.verify_directly_issued_by(root)
    assert leaf.public_key() == x509.load_der_x509_csr(der).public_key()
    cn = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    assert cn.startswith("user-") and UUID(cn[5:]).version == 4
    assert leaf.subject.rfc4514_string() == f"CN={cn},OU=user_device,O=Finance AI Platform,C=RU"
    assert leaf.not_valid_after_utc - leaf.not_valid_before_utc == timedelta(days=90)
    assert not leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    usage = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
    assert usage.digital_signature and not usage.key_cert_sign and not usage.crl_sign
    assert list(leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == [ExtendedKeyUsageOID.CLIENT_AUTH]
    with pytest.raises(RenewalError):
        _validate_predecessor(leaf, root, leaf.not_valid_after_utc - timedelta(days=1))
    assert issue_user_device(der, approval, tmp_path) == result.stdout
    with pytest.raises(DeviceIssuanceError, match="истёк"):
        issue_user_device(der, approval, tmp_path, now=leaf.not_valid_after_utc)
    engine.revoke_serial(leaf.serial_number)
    with pytest.raises(DeviceIssuanceError, match="отозван"):
        issue_user_device(der, approval, tmp_path)


def test_rejects_unapproved_weak_or_invalid_request(tmp_path: Path) -> None:
    """Отклоняет неверный отпечаток, короткий ключ и повреждённую подпись до обращения к CA."""
    der = _request()
    with pytest.raises(DeviceIssuanceError, match="Отпечаток"):
        issue_user_device(der, "0" * 64, tmp_path)
    for invalid in (_request(1024), der[:-1] + bytes([der[-1] ^ 1])):
        with pytest.raises(DeviceIssuanceError, match="Ключ или подпись"):
            issue_user_device(invalid, hashlib.sha256(invalid).hexdigest(), tmp_path)
    assert not list(tmp_path.iterdir())
