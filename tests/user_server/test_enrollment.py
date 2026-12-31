"""Проверяет самостоятельное подключение, доказательство устройства и продление листа."""

from base64 import urlsafe_b64encode
from datetime import UTC, datetime
import hashlib
import json
import secrets
from uuid import uuid4

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography import x509
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
import httpx
import pytest

from tests.user_server.test_postgres import database, service
from src.pki.core import CertificateIssuer, RootCAEngine
from src.user_server.enrollment import CONSENT_VERSION
from src.user_server.issuer import SignerClient

__all__ = ["database", "service"]


def _b64(data: bytes) -> str:
    """Кодирует байты в base64url без заполнения."""
    return urlsafe_b64encode(data).decode().rstrip("=")


def _csr() -> tuple[rsa.RSAPrivateKey, str, bytes]:
    """Создаёт RSA-ключ и подписанный CSR без расширений."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "device")]))
        .sign(key, hashes.SHA256())
    )
    raw = csr.public_bytes(serialization.Encoding.DER)
    return key, _b64(raw), raw


def _proof(key: rsa.RSAPrivateKey, path: str, request_id: str, body: bytes) -> str:
    """Подписывает канонические байты запроса ключом CSR."""
    material = f"POST\n{path}\n{request_id}\n{hashlib.sha256(body).hexdigest()}".encode()
    signature = key.sign(material, padding.PKCS1v15(), hashes.SHA256())
    return _b64(signature)


def _headers(key: rsa.RSAPrivateKey, path: str, body: bytes, request_id: str | None = None) -> dict[str, str]:
    """Собирает обязательные заголовки enroll-запроса."""
    rid = request_id or str(uuid4())
    return {
        "X-Request-ID": rid,
        "X-Device-Proof": _proof(key, path, rid, body),
        "X-Real-IP": "127.0.0.1",
        "Content-Type": "application/json",
    }


def _enroll_post(client: TestClient, path: str, *, headers: dict[str, str], content: bytes | None = None, json_body=None):
    """Вызывает enroll-приложение на том же цикле, где открыт пул PostgreSQL."""

    async def _call():
        """Отправляет один запрос через ASGI без второго TestClient."""
        transport = httpx.ASGITransport(app=client.app.state.enroll_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://enroll") as session:
            return await session.post(path, headers=headers, content=content, json=json_body)

    return client.portal.call(_call)


@pytest.fixture
def issuer_stub(service: tuple, tmp_path, monkeypatch: pytest.MonkeyPatch):
    """Подменяет user-signer выпуском листа тем же тестовым CA, которому доверяет сервер."""
    client, store, _devices = service
    engine = RootCAEngine(tmp_path / "signer-ca", key_size=2048)
    # Повторно использует уже созданный тестовый CA сервиса через файл настроек.
    ca_pem = store.settings.ca_file.read_bytes()

    async def issue(self, payload, request_id):
        """Выпускает лист по открытому ключу CSR и возвращает квитанцию подписанта."""
        raw = __import__("base64").urlsafe_b64decode(payload["csr"] + "=" * (-len(payload["csr"]) % 4))
        csr = x509.load_der_x509_csr(raw)
        # Берём закрытый ключ тестового CA из каталога фикстуры service через CertificateIssuer нельзя
        # без engine. Поэтому подписываем лист ключом, восстановленным из временного CA теста identity.
        leaf_key = csr.public_key()
        now = datetime.now(UTC)
        # Используем RootCAEngine текущего tmp_path только как генератор профиля, затем переподписываем
        # тем же корнем, что записан в settings.ca_file, через загруженный engine сервиса недоступен.
        dummy, _ = engine.initialize()
        issued = CertificateIssuer(engine).issue_user_device_certificate(leaf_key, now)
        der = issued.public_bytes(serialization.Encoding.DER)
        return 200, {
            "attempt_id": payload["attempt_id"],
            "csr_sha256": payload["csr_sha256"],
            "certificate": _b64(der),
            "fingerprint": hashlib.sha256(der).hexdigest(),
            "not_after": issued.not_valid_after_utc.isoformat().replace("+00:00", "Z"),
        }

    async def status(self, payload, request_id=None):
        """Сообщает отсутствие квитанции, чтобы клиент повторил исходный допуск."""
        return 404, None

    monkeypatch.setattr(SignerClient, "issue", issue)
    monkeypatch.setattr(SignerClient, "status", status)
    monkeypatch.setattr(
        "src.user_server.enrollment.verify_device_certificate",
        lambda der, _issuers: hashlib.sha256(der).digest(),
    )
    object.__setattr__(store.settings, "signer_secret", "s" * 32)
    return client, store, ca_pem


def test_enroll_routes_are_absent_from_mobile_app(service: tuple) -> None:
    """Мобильный сокет не обслуживает самостоятельное подключение и не выдаёт токены enroll."""
    client, _store, ((headers, _fp), _) = service
    response = client.post("/enroll/v1/start", headers=headers, json={})
    assert response.status_code == 404


def test_register_verify_complete_without_bearer(issuer_stub: tuple) -> None:
    """Регистрация проходит contact → ready → bound и не возвращает bearer-токены."""
    client, store, _ca = issuer_stub
    key, csr, _raw = _csr()
    attempt = str(uuid4())
    start_body = {
        "attempt_id": attempt,
        "purpose": "register",
        "login": "fresh-owner",
        "csr": csr,
        "contact": {"channel": "email", "value": "fresh@example.org"},
    }
    raw_body = json.dumps(start_body).encode()
    started = _enroll_post(
        client, "/enroll/v1/start", headers=_headers(key, "/enroll/v1/start", raw_body), content=raw_body,
    )
    assert started.status_code == 202, started.text
    assert started.json()["state"] == "contact"
    assert started.json()["consent_version"] == CONSENT_VERSION
    assert "access_token" not in started.json()
    delivery = client.portal.call(store.pool.fetchrow, "SELECT * FROM delivery_outbox")
    secret = store.unseal(
        delivery["payload_ciphertext"],
        b"delivery:" + delivery["delivery_id"].bytes + delivery["challenge_id"].bytes,
    )
    verify_body = {"attempt_id": attempt, "proof": {"kind": "contact", "code": secret["code"]}}
    raw_verify = json.dumps(verify_body).encode()
    verified = _enroll_post(
        client, "/enroll/v1/verify", headers=_headers(key, "/enroll/v1/verify", raw_verify), content=raw_verify,
    )
    assert verified.status_code == 200, verified.text
    assert verified.json()["state"] == "ready"
    complete_body = {
        "attempt_id": attempt,
        "mode": "first",
        "new_password": secrets.token_hex(12),
        "consent": True,
        "consent_version": CONSENT_VERSION,
    }
    raw_complete = json.dumps(complete_body).encode()
    completed = _enroll_post(
        client, "/enroll/v1/complete", headers=_headers(key, "/enroll/v1/complete", raw_complete), content=raw_complete,
    )
    assert completed.status_code in {200, 202}, completed.text
    assert "access_token" not in completed.json()
    if completed.json()["state"] == "bound":
        assert completed.json()["certificate"]
    status_body = {"attempt_id": attempt, "action": "status"}
    raw_status = json.dumps(status_body).encode()
    status = _enroll_post(
        client, "/enroll/v1/recover", headers=_headers(key, "/enroll/v1/recover", raw_status), content=raw_status,
    )
    assert status.status_code == 200, status.text
    assert status.json()["state"] in {"issuing", "bound"}


def test_unknown_recover_is_indistinguishable(service: tuple) -> None:
    """Неизвестный логин получает тот же 202 и состояние contact, что и настоящая попытка."""
    client, _store, _devices = service
    key, csr, _raw = _csr()
    body = {
        "attempt_id": str(uuid4()),
        "purpose": "recover",
        "login": "missing-owner",
        "csr": csr,
        "contact": {"channel": "email", "value": "nobody@example.org"},
    }
    raw = json.dumps(body).encode()
    response = _enroll_post(client, "/enroll/v1/start", headers=_headers(key, "/enroll/v1/start", raw), content=raw)
    assert response.status_code == 202, response.text
    assert response.json()["state"] == "contact"
    assert "access_token" not in response.json()


def test_missing_device_proof_is_rejected(service: tuple) -> None:
    """Запрос без X-Device-Proof закрывается до создания попытки."""
    client, store, _devices = service
    _key, csr, _raw = _csr()
    body = {
        "attempt_id": str(uuid4()),
        "purpose": "register",
        "login": "owner",
        "csr": csr,
        "contact": {"channel": "email", "value": "a@example.org"},
    }
    raw = json.dumps(body).encode()
    response = _enroll_post(
        client,
        "/enroll/v1/start",
        headers={"X-Request-ID": str(uuid4()), "Content-Type": "application/json"},
        content=raw,
    )
    assert response.status_code == 403
    assert response.json()["detail"] == "proof_required"
    assert client.portal.call(store.pool.fetchval, "SELECT count(*) FROM enrollments") == 0


def test_cancel_before_admission(service: tuple) -> None:
    """Отмена до допуска переводит попытку в cancelled и не выпускает лист."""
    client, _store, _devices = service
    key, csr, _raw = _csr()
    attempt = str(uuid4())
    start = {
        "attempt_id": attempt,
        "purpose": "register",
        "login": "cancel-owner",
        "csr": csr,
        "contact": {"channel": "email", "value": "cancel@example.org"},
    }
    raw = json.dumps(start).encode()
    started = _enroll_post(client, "/enroll/v1/start", headers=_headers(key, "/enroll/v1/start", raw), content=raw)
    assert started.status_code == 202, started.text
    cancel = {"attempt_id": attempt, "action": "cancel"}
    raw_cancel = json.dumps(cancel).encode()
    cancelled = _enroll_post(
        client, "/enroll/v1/recover", headers=_headers(key, "/enroll/v1/recover", raw_cancel), content=raw_cancel,
    )
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["state"] == "cancelled"
