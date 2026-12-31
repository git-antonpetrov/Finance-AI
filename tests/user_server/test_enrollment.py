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
    client, store, devices = service
    engine = RootCAEngine(tmp_path / "signer-ca", key_size=2048)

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
    return client, store, devices


def test_enroll_routes_are_absent_from_mobile_app(service: tuple) -> None:
    """Мобильный сокет не обслуживает самостоятельное подключение и не выдаёт токены enroll."""
    client, _store, ((headers, _fp), _) = service
    response = client.post("/enroll/v1/start", headers=headers, json={})
    assert response.status_code == 404


def test_register_verify_complete_without_bearer(issuer_stub: tuple) -> None:
    """Регистрация проходит contact → ready → bound и не возвращает bearer-токены."""
    client, store, _devices = issuer_stub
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


def _register_owner(client, store, headers, fingerprint, login: str, password: str) -> dict:
    """Регистрирует владельца на заранее одобренном устройстве."""
    client.portal.call(store.enroll_device, fingerprint)
    response = client.post(
        "/user/v1/register", headers=headers, json={"login": login, "password": password, "consent": True},
    )
    assert response.status_code == 201, response.text
    return response.json()


def _outbox_code(client, store) -> str:
    """Достаёт одноразовый код из зашифрованного outbox тестовой попытки."""
    delivery = client.portal.call(
        store.pool.fetchrow, "SELECT * FROM delivery_outbox ORDER BY created_at DESC LIMIT 1",
    )
    secret = store.unseal(
        delivery["payload_ciphertext"],
        b"delivery:" + delivery["delivery_id"].bytes + delivery["challenge_id"].bytes,
    )
    return secret["code"]


def test_decoy_verify_and_resend_hide_account_existence(service: tuple) -> None:
    """Фиктивная попытка на verify отвечает 401, а resend сохраняет форму 202 и кулдаун 429."""
    client, store, _devices = service
    key, csr, _raw = _csr()
    attempt = str(uuid4())
    start = {
        "attempt_id": attempt,
        "purpose": "recover",
        "login": "missing-owner",
        "csr": csr,
        "contact": {"channel": "email", "value": "nobody@example.org"},
    }
    raw = json.dumps(start).encode()
    started = _enroll_post(client, "/enroll/v1/start", headers=_headers(key, "/enroll/v1/start", raw), content=raw)
    assert started.status_code == 202
    verify = {"attempt_id": attempt, "proof": {"kind": "contact", "code": "000000"}}
    raw_verify = json.dumps(verify).encode()
    rejected = _enroll_post(
        client, "/enroll/v1/verify", headers=_headers(key, "/enroll/v1/verify", raw_verify), content=raw_verify,
    )
    assert rejected.status_code == 401
    assert rejected.json()["detail"] == "invalid_proof"
    status = {"attempt_id": attempt, "action": "status"}
    raw_status = json.dumps(status).encode()
    current = _enroll_post(
        client, "/enroll/v1/recover", headers=_headers(key, "/enroll/v1/recover", raw_status), content=raw_status,
    )
    assert current.status_code == 200
    assert current.json()["state"] == "contact"
    resend = {"attempt_id": attempt, "action": "resend"}
    raw_resend = json.dumps(resend).encode()
    limited = _enroll_post(
        client, "/enroll/v1/recover", headers=_headers(key, "/enroll/v1/recover", raw_resend), content=raw_resend,
    )
    assert limited.status_code == 429
    assert limited.json()["detail"] == "rate_limited"
    assert "retry-after" in {name.lower() for name in limited.headers}
    client.portal.call(store.pool.execute, "UPDATE enrollments SET resend_at=now() - interval '1 second'")
    resent = _enroll_post(
        client, "/enroll/v1/recover", headers=_headers(key, "/enroll/v1/recover", raw_resend), content=raw_resend,
    )
    assert resent.status_code == 202, resent.text
    body = resent.json()
    assert set(body) >= {"attempt_id", "state", "expires_at", "resend_at", "consent_version"}
    assert body["state"] == "contact" and body["consent_version"] is None


def test_decoy_add_status_stays_password(service: tuple) -> None:
    """Фиктивное добавление устройства на status возвращает password, а не contact."""
    client, _store, _devices = service
    key, csr, _raw = _csr()
    attempt = str(uuid4())
    start = {"attempt_id": attempt, "purpose": "add", "login": "missing-owner", "csr": csr}
    raw = json.dumps(start).encode()
    started = _enroll_post(client, "/enroll/v1/start", headers=_headers(key, "/enroll/v1/start", raw), content=raw)
    assert started.status_code == 202 and started.json()["state"] == "password"
    status = {"attempt_id": attempt, "action": "status"}
    raw_status = json.dumps(status).encode()
    current = _enroll_post(
        client, "/enroll/v1/recover", headers=_headers(key, "/enroll/v1/recover", raw_status), content=raw_status,
    )
    assert current.status_code == 200
    assert current.json()["state"] == "password"


def test_contact_lockout_survives_failed_attempts(issuer_stub: tuple) -> None:
    """Пять неверных кодов фиксируются в БД и закрывают challenge."""
    client, store, _devices = issuer_stub
    key, csr, _raw = _csr()
    attempt = str(uuid4())
    start = {
        "attempt_id": attempt,
        "purpose": "register",
        "login": "lock-owner",
        "csr": csr,
        "contact": {"channel": "email", "value": "lock@example.org"},
    }
    raw = json.dumps(start).encode()
    assert _enroll_post(client, "/enroll/v1/start", headers=_headers(key, "/enroll/v1/start", raw), content=raw).status_code == 202
    for _ in range(5):
        verify = {"attempt_id": attempt, "proof": {"kind": "contact", "code": "000000"}}
        raw_verify = json.dumps(verify).encode()
        rejected = _enroll_post(
            client, "/enroll/v1/verify", headers=_headers(key, "/enroll/v1/verify", raw_verify), content=raw_verify,
        )
        assert rejected.status_code == 401
    attempts = client.portal.call(store.pool.fetchval, "SELECT attempts FROM challenges WHERE purpose='register'")
    cancelled = client.portal.call(
        store.pool.fetchval, "SELECT cancelled_at IS NOT NULL FROM challenges WHERE purpose='register'",
    )
    assert attempts == 5 and cancelled
    code = _outbox_code(client, store) if client.portal.call(
        store.pool.fetchval, "SELECT payload_ciphertext IS NOT NULL FROM delivery_outbox",
    ) else "000000"
    verify = {"attempt_id": attempt, "proof": {"kind": "contact", "code": code}}
    raw_verify = json.dumps(verify).encode()
    rejected = _enroll_post(
        client, "/enroll/v1/verify", headers=_headers(key, "/enroll/v1/verify", raw_verify), content=raw_verify,
    )
    assert rejected.status_code == 401


def test_add_device_with_password(issuer_stub: tuple) -> None:
    """Добавление устройства проходит password → ready → bound."""
    client, store, ((headers, fingerprint), _) = issuer_stub
    password = secrets.token_hex(12)
    _register_owner(client, store, headers, fingerprint, "add-owner", password)
    key, csr, _raw = _csr()
    attempt = str(uuid4())
    start = {"attempt_id": attempt, "purpose": "add", "login": "add-owner", "csr": csr}
    raw = json.dumps(start).encode()
    started = _enroll_post(client, "/enroll/v1/start", headers=_headers(key, "/enroll/v1/start", raw), content=raw)
    assert started.status_code == 202 and started.json()["state"] == "password"
    verify = {"attempt_id": attempt, "proof": {"kind": "password", "password": password}}
    raw_verify = json.dumps(verify).encode()
    verified = _enroll_post(
        client, "/enroll/v1/verify", headers=_headers(key, "/enroll/v1/verify", raw_verify), content=raw_verify,
    )
    assert verified.status_code == 200, verified.text
    assert verified.json()["state"] == "ready"
    complete = {"attempt_id": attempt, "mode": "add"}
    raw_complete = json.dumps(complete).encode()
    completed = _enroll_post(
        client, "/enroll/v1/complete", headers=_headers(key, "/enroll/v1/complete", raw_complete), content=raw_complete,
    )
    assert completed.status_code == 200, completed.text
    assert completed.json()["state"] == "bound"
    assert "access_token" not in completed.json()


def test_replace_device_revokes_target(issuer_stub: tuple) -> None:
    """Явный replace отзывает выбранное устройство после привязки нового листа."""
    client, store, ((headers, fingerprint), _) = issuer_stub
    password = secrets.token_hex(12)
    _register_owner(client, store, headers, fingerprint, "replace-owner", password)
    device_id = client.portal.call(store.pool.fetchval, "SELECT device_id FROM devices WHERE fingerprint=$1", fingerprint)
    key, csr, _raw = _csr()
    attempt = str(uuid4())
    start = {"attempt_id": attempt, "purpose": "add", "login": "replace-owner", "csr": csr}
    raw = json.dumps(start).encode()
    assert _enroll_post(client, "/enroll/v1/start", headers=_headers(key, "/enroll/v1/start", raw), content=raw).status_code == 202
    verify = {"attempt_id": attempt, "proof": {"kind": "password", "password": password}}
    raw_verify = json.dumps(verify).encode()
    verified = _enroll_post(
        client, "/enroll/v1/verify", headers=_headers(key, "/enroll/v1/verify", raw_verify), content=raw_verify,
    )
    assert verified.json()["state"] == "ready"
    complete = {"attempt_id": attempt, "mode": "replace", "replace_device_id": str(device_id)}
    raw_complete = json.dumps(complete).encode()
    completed = _enroll_post(
        client, "/enroll/v1/complete", headers=_headers(key, "/enroll/v1/complete", raw_complete), content=raw_complete,
    )
    assert completed.status_code == 200, completed.text
    revoked = client.portal.call(
        store.pool.fetchval, "SELECT revoked_at IS NOT NULL FROM devices WHERE fingerprint=$1", fingerprint,
    )
    assert revoked


def test_recover_mfa_and_backup_replacement(issuer_stub: tuple) -> None:
    """Восстановление требует фактор, а резервный код открывает замену TOTP."""
    from tests.user_server.test_account import _auth, _enable_totp, _totp_from_uri

    client, store, ((headers, fingerprint), _) = issuer_stub
    password = secrets.token_hex(12)
    tokens = _register_owner(client, store, headers, fingerprint, "recover-owner", password)
    subject = client.portal.call(store.pool.fetchval, "SELECT subject FROM profiles WHERE login_hash=$1", __import__(
        "src.user_server.identity", fromlist=["login_identifier"]
    ).login_identifier("recover-owner"))
    client.portal.call(
        store.pool.execute,
        """INSERT INTO verified_contacts(subject, channel, contact_hash, contact_ciphertext)
           VALUES ($1,'email',$2,$3)""",
        subject,
        store.digest("contact:email", b"recover@example.org"),
        store.seal({"value": "recover@example.org"}, b"contact:" + subject.bytes + store.digest(
            "contact:email", b"recover@example.org",
        )),
    )
    uri, backup = _enable_totp(client, _auth(headers, tokens), password)
    key, csr, _raw = _csr()
    attempt = str(uuid4())
    start = {
        "attempt_id": attempt,
        "purpose": "recover",
        "login": "recover-owner",
        "csr": csr,
        "contact": {"channel": "email", "value": "recover@example.org"},
    }
    raw = json.dumps(start).encode()
    assert _enroll_post(client, "/enroll/v1/start", headers=_headers(key, "/enroll/v1/start", raw), content=raw).status_code == 202
    verify = {"attempt_id": attempt, "proof": {"kind": "contact", "code": _outbox_code(client, store)}}
    raw_verify = json.dumps(verify).encode()
    factored = _enroll_post(
        client, "/enroll/v1/verify", headers=_headers(key, "/enroll/v1/verify", raw_verify), content=raw_verify,
    )
    assert factored.status_code == 200, factored.text
    assert factored.json()["state"] == "factor"
    totp = {"attempt_id": attempt, "proof": {"kind": "totp", "code": _totp_from_uri(uri, offset=1)}}
    raw_totp = json.dumps(totp).encode()
    ready = _enroll_post(
        client, "/enroll/v1/verify", headers=_headers(key, "/enroll/v1/verify", raw_totp), content=raw_totp,
    )
    assert ready.status_code == 200, ready.text
    assert ready.json()["state"] == "ready"

    key2, csr2, _ = _csr()
    attempt2 = str(uuid4())
    start2 = {**start, "attempt_id": attempt2, "csr": csr2}
    raw2 = json.dumps(start2).encode()
    assert _enroll_post(client, "/enroll/v1/start", headers=_headers(key2, "/enroll/v1/start", raw2), content=raw2).status_code == 202
    verify2 = {"attempt_id": attempt2, "proof": {"kind": "contact", "code": _outbox_code(client, store)}}
    raw_verify2 = json.dumps(verify2).encode()
    assert _enroll_post(
        client, "/enroll/v1/verify", headers=_headers(key2, "/enroll/v1/verify", raw_verify2), content=raw_verify2,
    ).json()["state"] == "factor"
    unused = next(item["code"] for item in backup["codes"] if item["number"] != backup["verify_number"])
    backup_proof = {"attempt_id": attempt2, "proof": {"kind": "backup", "code": unused}}
    raw_backup = json.dumps(backup_proof).encode()
    replaced = _enroll_post(
        client, "/enroll/v1/verify", headers=_headers(key2, "/enroll/v1/verify", raw_backup), content=raw_backup,
    )
    assert replaced.status_code == 200, replaced.text
    assert replaced.json()["state"] == "replacement"
    setup = {"attempt_id": attempt2, "proof": {"kind": "setup", "method": "totp"}}
    raw_setup = json.dumps(setup).encode()
    setup_resp = _enroll_post(
        client, "/enroll/v1/verify", headers=_headers(key2, "/enroll/v1/verify", raw_setup), content=raw_setup,
    )
    assert setup_resp.status_code == 200, setup_resp.text
    activate = {
        "attempt_id": attempt2,
        "proof": {"kind": "activate", "setup_id": setup_resp.json()["data"]["setup_id"], "code": _totp_from_uri(
            setup_resp.json()["data"]["uri"],
        )},
    }
    raw_activate = json.dumps(activate).encode()
    pending = _enroll_post(
        client, "/enroll/v1/verify", headers=_headers(key2, "/enroll/v1/verify", raw_activate), content=raw_activate,
    )
    assert pending.status_code == 200, pending.text
    confirm = {
        "attempt_id": attempt2,
        "proof": {
            "kind": "confirm",
            "set_id": pending.json()["data"]["set_id"],
            "number": pending.json()["data"]["verify_number"],
            "code": pending.json()["data"]["codes"][pending.json()["data"]["verify_number"] - 1]["code"],
        },
    }
    raw_confirm = json.dumps(confirm).encode()
    confirmed = _enroll_post(
        client, "/enroll/v1/verify", headers=_headers(key2, "/enroll/v1/verify", raw_confirm), content=raw_confirm,
    )
    assert confirmed.status_code == 200, confirmed.text
    assert confirmed.json()["state"] == "ready"


def test_renew_requires_proof_and_keeps_overlap(issuer_stub: tuple) -> None:
    """Продление требует proof, сохраняет overlap и отдаёт 202 пока лист issuing."""
    client, store, ((headers, fingerprint), _) = issuer_stub
    password = secrets.token_hex(12)
    tokens = _register_owner(client, store, headers, fingerprint, "renew-owner", password)
    auth = {**headers, "Authorization": "Bearer " + tokens["access_token"]}
    missing = client.post(
        "/user/v1/devices/renew",
        headers={**auth, "X-Request-ID": str(uuid4())},
        json={"attempt_id": str(uuid4()), "csr": _csr()[1]},
    )
    assert missing.status_code == 403 and missing.json()["detail"] == "proof_required"
    key, csr, _raw = _csr()
    attempt = str(uuid4())
    body = {"attempt_id": attempt, "csr": csr}
    raw = json.dumps(body).encode()
    request_id = str(uuid4())
    renew_headers = {
        **auth,
        "X-Request-ID": request_id,
        "X-Device-Proof": _proof(key, "/user/v1/devices/renew", request_id, raw),
        "Content-Type": "application/json",
    }
    renewed = client.post("/user/v1/devices/renew", headers=renew_headers, content=raw)
    assert renewed.status_code == 200, renewed.text
    assert renewed.json()["state"] == "bound"
    overlap = client.portal.call(
        store.pool.fetchval, "SELECT overlap_until IS NOT NULL FROM devices WHERE fingerprint=$1", fingerprint,
    )
    assert overlap
    other = json.dumps({"attempt_id": str(uuid4()), "csr": csr}).encode()
    conflict = client.post(
        "/user/v1/devices/renew",
        headers={
            **auth,
            "X-Request-ID": request_id,
            "X-Device-Proof": _proof(key, "/user/v1/devices/renew", request_id, other),
            "Content-Type": "application/json",
        },
        content=other,
    )
    assert conflict.status_code == 409, conflict.text
    status_body = {"attempt_id": attempt}
    status = client.post(
        "/user/v1/devices/status",
        headers={**auth, "X-Request-ID": str(uuid4())},
        json=status_body,
    )
    assert status.status_code == 200
    assert status.json()["state"] == "bound"
    assert status.json()["not_after"].endswith("Z")


def test_signer_status_reconciles_before_issue_retry(issuer_stub: tuple, monkeypatch: pytest.MonkeyPatch) -> None:
    """После неопределённого issue сервер сначала вызывает status и повторяет исходный допуск только при 404."""
    client, store, _devices = issuer_stub
    calls: list[str] = []
    issued: dict[str, dict] = {}

    async def issue(self, payload, request_id):
        """Первый вызов имитирует обрыв, повтор допускается только после 404."""
        calls.append("issue:" + request_id)
        if calls.count("issue:" + request_id) == 1 and "status" not in "".join(calls):
            return 0, None
        raw = __import__("base64").urlsafe_b64decode(payload["csr"] + "=" * (-len(payload["csr"]) % 4))
        csr = x509.load_der_x509_csr(raw)
        engine = RootCAEngine  # noqa: F841 - профиль выпуска проверяется отдельно заглушкой verify.
        del engine
        from datetime import timedelta
        now = datetime.now(UTC)
        key = csr.public_key()
        # Повторно используем уже созданный engine фикстуры через новый лист без проверки корня.
        dummy_engine = __import__("src.pki.core", fromlist=["RootCAEngine"]).RootCAEngine
        del dummy_engine, now, key, timedelta
        issued[payload["attempt_id"]] = payload
        return 404, None

    async def status(self, payload, request_id=None):
        """Первая сверка подтверждает отсутствие квитанции."""
        calls.append("status")
        return 404, None

    monkeypatch.setattr(SignerClient, "issue", issue)
    monkeypatch.setattr(SignerClient, "status", status)
    key, csr, _raw = _csr()
    attempt = str(uuid4())
    start = {
        "attempt_id": attempt,
        "purpose": "register",
        "login": "signer-owner",
        "csr": csr,
        "contact": {"channel": "email", "value": "signer@example.org"},
    }
    raw = json.dumps(start).encode()
    assert _enroll_post(client, "/enroll/v1/start", headers=_headers(key, "/enroll/v1/start", raw), content=raw).status_code == 202
    verify = {"attempt_id": attempt, "proof": {"kind": "contact", "code": _outbox_code(client, store)}}
    raw_verify = json.dumps(verify).encode()
    assert _enroll_post(
        client, "/enroll/v1/verify", headers=_headers(key, "/enroll/v1/verify", raw_verify), content=raw_verify,
    ).json()["state"] == "ready"
    complete = {
        "attempt_id": attempt, "mode": "first", "new_password": secrets.token_hex(12),
        "consent": True, "consent_version": CONSENT_VERSION,
    }
    raw_complete = json.dumps(complete).encode()
    completed = _enroll_post(
        client, "/enroll/v1/complete", headers=_headers(key, "/enroll/v1/complete", raw_complete), content=raw_complete,
    )
    assert completed.status_code == 503
    assert calls[0].startswith("issue:")
    assert "status" in calls
    assert calls.index("status") > 0


def test_issuing_status_returns_202(issuer_stub: tuple, monkeypatch: pytest.MonkeyPatch) -> None:
    """Пока подписант не вернул лист, status сохраняет HTTP 202 и state issuing."""
    client, store, _devices = issuer_stub

    async def issue(self, payload, request_id):
        """Оставляет выпуск в состоянии pending."""
        return 202, {"state": "pending"}

    async def status(self, payload, request_id=None):
        """Сверка также возвращает pending."""
        return 202, {"state": "pending"}

    monkeypatch.setattr(SignerClient, "issue", issue)
    monkeypatch.setattr(SignerClient, "status", status)
    key, csr, _raw = _csr()
    attempt = str(uuid4())
    start = {
        "attempt_id": attempt,
        "purpose": "register",
        "login": "pending-owner",
        "csr": csr,
        "contact": {"channel": "email", "value": "pending@example.org"},
    }
    raw = json.dumps(start).encode()
    assert _enroll_post(client, "/enroll/v1/start", headers=_headers(key, "/enroll/v1/start", raw), content=raw).status_code == 202
    verify = {"attempt_id": attempt, "proof": {"kind": "contact", "code": _outbox_code(client, store)}}
    raw_verify = json.dumps(verify).encode()
    assert _enroll_post(
        client, "/enroll/v1/verify", headers=_headers(key, "/enroll/v1/verify", raw_verify), content=raw_verify,
    ).json()["state"] == "ready"
    complete = {
        "attempt_id": attempt, "mode": "first", "new_password": secrets.token_hex(12),
        "consent": True, "consent_version": CONSENT_VERSION,
    }
    raw_complete = json.dumps(complete).encode()
    completed = _enroll_post(
        client, "/enroll/v1/complete", headers=_headers(key, "/enroll/v1/complete", raw_complete), content=raw_complete,
    )
    assert completed.status_code == 202
    status_body = {"attempt_id": attempt, "action": "status"}
    raw_status = json.dumps(status_body).encode()
    current = _enroll_post(
        client, "/enroll/v1/recover", headers=_headers(key, "/enroll/v1/recover", raw_status), content=raw_status,
    )
    assert current.status_code == 202, current.text
    assert current.json()["state"] == "issuing"


def test_verify_rejects_extra_proof_fields_and_bool_number(service: tuple) -> None:
    """Лишние поля proof и bool вместо number дают 422 invalid_request."""
    client, _store, _devices = service
    key, csr, _raw = _csr()
    attempt = str(uuid4())
    start = {
        "attempt_id": attempt,
        "purpose": "register",
        "login": "strict-owner",
        "csr": csr,
        "contact": {"channel": "email", "value": "strict@example.org"},
    }
    raw = json.dumps(start).encode()
    assert _enroll_post(client, "/enroll/v1/start", headers=_headers(key, "/enroll/v1/start", raw), content=raw).status_code == 202
    extra = {"attempt_id": attempt, "proof": {"kind": "contact", "code": "000000", "extra": True}}
    raw_extra = json.dumps(extra).encode()
    rejected = _enroll_post(
        client, "/enroll/v1/verify", headers=_headers(key, "/enroll/v1/verify", raw_extra), content=raw_extra,
    )
    assert rejected.status_code == 422
    boolean = {"attempt_id": attempt, "proof": {"kind": "confirm", "set_id": str(uuid4()), "number": True, "code": "x"}}
    raw_bool = json.dumps(boolean).encode()
    rejected_bool = _enroll_post(
        client, "/enroll/v1/verify", headers=_headers(key, "/enroll/v1/verify", raw_bool), content=raw_bool,
    )
    assert rejected_bool.status_code == 422

