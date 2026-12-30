"""Проверяет изолированный пользовательский издатель на синтетических CSR."""

from datetime import UTC, datetime, timedelta
import base64
import hashlib
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from src.pki.user_device_issuer import IssuanceError, UserDeviceIssuer


def make_request(attempt_id: str = "123e4567-e89b-42d3-a456-426614174000") -> dict[str, str]:
    """Создаёт синтетический RSA CSR и точный запрос издателю."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ignored-by-issuer")])
    ).sign(key, hashes.SHA256())
    der = csr.public_bytes(serialization.Encoding.DER)
    return {
        "attempt_id": attempt_id,
        "csr": base64.urlsafe_b64encode(der).decode().rstrip("="),
        "csr_sha256": hashlib.sha256(der).hexdigest(),
        "expires_at": (datetime.now(UTC) + timedelta(days=1)).isoformat().replace("+00:00", "Z"),
    }


def test_issuer_uses_fixed_profile_and_is_idempotent(tmp_path: Path) -> None:
    """Повтор исходного допуска возвращает ту же квитанцию и фиксированный профиль."""
    issuer = UserDeviceIssuer(tmp_path)
    request = make_request()
    first = issuer.issue(request)
    second = issuer.issue(request)
    assert first == second
    certificate = x509.load_pem_x509_certificate(base64.urlsafe_b64decode(first["certificate"] + "=="))
    assert certificate.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)[0].value == "user_device"
    assert certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value.startswith("user-")
    assert certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    assert certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value == x509.ExtendedKeyUsage(
        [ExtendedKeyUsageOID.CLIENT_AUTH]
    )


def test_issuer_rejects_replay_and_expiry(tmp_path: Path) -> None:
    """Чужой attempt и истёкший допуск не создают второй сертификат."""
    issuer = UserDeviceIssuer(tmp_path)
    request = make_request()
    issuer.issue(request)
    replay = {**request, "attempt_id": "223e4567-e89b-42d3-a456-426614174000"}
    with pytest.raises(IssuanceError, match="csr_replay"):
        issuer.issue(replay)
    expired = make_request("323e4567-e89b-42d3-a456-426614174000")
    expired["expires_at"] = (datetime.now(UTC) - timedelta(seconds=1)).isoformat().replace("+00:00", "Z")
    with pytest.raises(IssuanceError, match="invalid_expiry"):
        issuer.issue(expired)


def test_status_requires_exact_receipt_identity(tmp_path: Path) -> None:
    """Статус выдаётся только для сохранённой пары attempt и CSR hash."""
    issuer = UserDeviceIssuer(tmp_path)
    request = make_request()
    issued = issuer.issue(request)
    assert issuer.status({"attempt_id": request["attempt_id"], "csr_sha256": request["csr_sha256"]}) == issued
    with pytest.raises(IssuanceError, match="not_found"):
        issuer.status({"attempt_id": request["attempt_id"], "csr_sha256": "0" * 64})
