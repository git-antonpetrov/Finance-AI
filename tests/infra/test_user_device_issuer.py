"""Проверяет изолированный пользовательский издатель на синтетических CSR."""

from datetime import UTC, datetime, timedelta
import base64
import hashlib
import sqlite3
import http.client
import json
import os
import secrets
import socket
import threading
from uuid import uuid4
from contextlib import closing
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from src.pki.user_device_issuer import IssuanceError, IssuerServer, UserDeviceIssuer, main as issuer_main
from src.user_server.identity import verify_device_certificate


def make_request(attempt_id: str = "123e4567-e89b-42d3-a456-426614174000") -> dict[str, str]:
    """Создаёт синтетический RSA CSR и точный запрос издателю."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ignored-by-issuer")]))
        .sign(key, hashes.SHA256())
    )
    der = csr.public_bytes(serialization.Encoding.DER)
    return {
        "attempt_id": attempt_id,
        "csr": base64.urlsafe_b64encode(der).decode().rstrip("="),
        "csr_sha256": hashlib.sha256(der).hexdigest(),
        "expires_at": (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z"),
    }


def test_issuer_uses_fixed_profile_and_is_idempotent(tmp_path: Path) -> None:
    """Повтор исходного допуска возвращает ту же квитанцию и фиксированный профиль."""
    issuer = UserDeviceIssuer(tmp_path)
    request = make_request()
    first = issuer.issue(request)
    second = issuer.issue(request)
    assert first == second
    certificate = x509.load_der_x509_certificate(base64.urlsafe_b64decode(first["certificate"] + "=="))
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


def test_persisted_receipt_survives_expired_admission(tmp_path: Path) -> None:
    """Сверяет подпись, профиль и возможность сверки после потери ответа."""
    admission = make_request()
    issuer = UserDeviceIssuer(tmp_path)
    now = datetime.now(UTC)
    receipt = issuer.issue(admission, now=now)
    restored = UserDeviceIssuer(tmp_path)
    query = {field: admission[field] for field in ("attempt_id", "csr_sha256")}
    assert restored.status(query) == receipt
    assert restored.issue(admission, now=now) == receipt
    with pytest.raises(IssuanceError, match="invalid_expiry"):
        restored.issue(admission, now=now + timedelta(minutes=16))
    der = base64.urlsafe_b64decode(receipt["certificate"] + "==")
    assert verify_device_certificate(der, restored.ensure_ca(), now=now).hex() == receipt["fingerprint"]
    assert x509.load_der_x509_certificate(der).not_valid_after_utc == (now + timedelta(days=90)).replace(microsecond=0)
    with closing(sqlite3.connect(issuer.database_path)) as db:
        db.execute("UPDATE issuance SET fingerprint=?", ("0" * 64,))
        db.commit()
    with pytest.raises(IssuanceError, match="issuer_unavailable"):
        restored.status(query)


def test_missing_journal_or_partial_ca_prevents_reissue(tmp_path: Path) -> None:
    """Исключает повторный выпуск при потере ключа или журнала."""
    issuer = UserDeviceIssuer(tmp_path)
    admission = make_request()
    issuer.issue(admission)
    issuer.database_path.unlink()
    with pytest.raises(IssuanceError, match="issuer_unavailable"):
        issuer.issue(admission)
    issuer.ca_key_path.unlink()
    with pytest.raises(IssuanceError, match="issuer_unavailable"):
        issuer.ensure_ca()
    assert not issuer.ca_key_path.exists() and not issuer.database_path.exists()


def test_request_id_binds_exact_body_and_path_across_restart(tmp_path: Path) -> None:
    """Отвергает повтор ID с другим маршрутом или телом после перезапуска."""
    issuer = UserDeviceIssuer(tmp_path)
    issuer.ensure_ca()
    request_id = "123e4567-e89b-42d3-a456-426614174000"
    issuer.bind_request(request_id, "/v1/issue", b"{}")
    restored = UserDeviceIssuer(tmp_path)
    restored.bind_request(request_id, "/v1/issue", b"{}")
    for path, body in (("/v1/status", b"{}"), ("/v1/issue", b"{ }")):
        with pytest.raises(IssuanceError, match="request_conflict"):
            restored.bind_request(request_id, path, body)


@pytest.mark.parametrize("case", ["signature", "hash", "extensions", "sha384", "small_key", "exponent", "padding"])
def test_invalid_proof_does_not_issue(tmp_path: Path, case: str) -> None:
    """Отклоняет подмену CSR, неподдерживаемые ключи и расширения до создания CA."""
    request = make_request()
    key = rsa.generate_private_key(
        public_exponent=3 if case == "exponent" else 65537, key_size=1024 if case == "small_key" else 2048
    )
    builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([]))
    if case == "extensions":
        builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
    csr = builder.sign(key, hashes.SHA384() if case == "sha384" else hashes.SHA256())
    raw = csr.public_bytes(serialization.Encoding.DER)
    if case == "signature":
        raw = raw[:-1] + bytes([raw[-1] ^ 1])
    request["csr"] = base64.urlsafe_b64encode(raw).decode().rstrip("=") + ("=" if case == "padding" else "")
    request["csr_sha256"] = "0" * 64 if case == "hash" else hashlib.sha256(raw).hexdigest()
    issuer = UserDeviceIssuer(tmp_path)
    with pytest.raises(IssuanceError):
        issuer.issue(request)
    assert not issuer.ca_key_path.exists()


def test_ca_extensions_secret_preflight_and_wiped_status(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет расширения CA, проверку секрета до генерации CA и fail-closed status."""
    bad_data = tmp_path / "bad-data"
    bad_pub = tmp_path / "bad-pub"
    monkeypatch.setenv("USER_SIGNER_SECRET", "short")
    monkeypatch.setenv("USER_SIGNER_DATA", str(bad_data))
    monkeypatch.setenv("USER_CA_PUBLIC_DIR", str(bad_pub))
    with pytest.raises(IssuanceError, match="invalid_signer_secret"):
        issuer_main()
    assert not (bad_data / "user-ca.key").exists()
    assert not (bad_data / "user-ca.crt").exists()
    assert not (bad_pub / "ca.crt").exists()

    data_dir = tmp_path / "data"
    pub_dir = tmp_path / "pub"
    issuer = UserDeviceIssuer(data_dir, pub_dir)
    ca = issuer.ensure_ca()
    eku = ca.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    assert eku.critical is True
    assert list(eku.value) == [ExtendedKeyUsageOID.CLIENT_AUTH]
    assert ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier) is not None

    issuer.database_path.unlink()
    issuer.ca_cert_path.unlink()
    issuer.ca_key_path.unlink()
    with pytest.raises(IssuanceError, match="issuer_unavailable"):
        issuer.status({"attempt_id": str(uuid4()), "csr_sha256": "a" * 64})


@pytest.mark.skipif(not hasattr(socket, "SO_PEERCRED"), reason="Linux SO_PEERCRED")
def test_signer_socket_requires_uid_and_bearer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет UID и отдельный Bearer при реальном обмене HTTP через UDS."""
    token = secrets.token_urlsafe(32)
    monkeypatch.setenv("USER_SIGNER_SECRET", token)
    issuer = UserDeviceIssuer(tmp_path)
    issuer.ensure_ca()
    path = tmp_path / "issuer.sock"
    admission = make_request()
    with IssuerServer(path, issuer, os.getuid()) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for credential, expected in (("", 403), (token, 200)):
                connection = http.client.HTTPConnection("localhost")
                with socket.socket(socket.AF_UNIX) as client:
                    client.settimeout(5)
                    client.connect(str(path))
                    connection.sock = client
                    try:
                        connection.request(
                            "POST",
                            "/v1/issue",
                            json.dumps(admission),
                            {
                                "Authorization": "Bearer " + credential,
                                "X-Request-ID": str(uuid4()),
                                "Content-Type": "application/json",
                            },
                        )
                    except BrokenPipeError:
                        assert expected == 403
                    response = connection.getresponse()
                    assert response.status == expected
                    assert token.encode() not in response.read()
                    connection.close()
        finally:
            server.shutdown()
            thread.join(timeout=5)
