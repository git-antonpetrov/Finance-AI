"""Проверяет начальные права владельца и восстановление доставки после регистрации."""

from dataclasses import replace
from datetime import datetime, timedelta
import json
from pathlib import Path
import secrets
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import asyncpg
import httpx
import pytest

from src.user.server import entitlements
from src.user.server.enrollment import CONSENT_VERSION
from src.user.server.runtime_client import RuntimeClient, RuntimeRequest
from src.user.server.settings import Settings
from src.user.server.storage import UserStore
from tests.user_server.test_enrollment import _csr, _enroll_post, _headers, _outbox_code, issuer_stub
from tests.user_server.test_postgres import database, service

__all__ = ["database", "service", "issuer_stub"]
MODES = dict.fromkeys(
    ("transfer_self", "transfer_third_party", "payment", "balance_distribution", "investment"), "manual",
)


@pytest.fixture
def environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Готовит временные ключи для штатного чтения настроек."""
    for name in ("USER_STATE_KEY_FILE", "USER_API_KEY_FILE", "USER_PROOF_KEY_FILE"):
        path = tmp_path / name
        path.write_bytes(secrets.token_bytes(32))
        path.chmod(0o600)
        monkeypatch.setenv(name, str(path))
    monkeypatch.setenv("USER_DB_PASSWORD", secrets.token_hex(20))
    monkeypatch.delenv("USER_DEFAULT_TIER", raising=False)
    monkeypatch.delenv("USER_DEFAULT_MODES", raising=False)


@pytest.mark.parametrize("tier", ["Free", "Pro", "Max", "Ultra"])
def test_settings(environment: None, monkeypatch: pytest.MonkeyPatch, tier: str) -> None:
    """Проверяет отсутствие переменных, пустую строку и явно заданные параметры."""
    settings = Settings.from_env()
    assert (settings.default_tier, settings.default_modes) == ("Free", {})
    monkeypatch.setenv("USER_DEFAULT_MODES", "")
    assert Settings.from_env().default_modes == {}
    monkeypatch.setenv("USER_DEFAULT_TIER", tier)
    modes = {**MODES, "payment": "disabled"}
    monkeypatch.setenv("USER_DEFAULT_MODES", json.dumps(modes))
    settings = Settings.from_env()
    assert (settings.default_tier, settings.default_modes) == (tier, modes)


@pytest.mark.parametrize("tier,modes", [
    ("", "{}"), ("ultra", "{}"), ("Pro ", "{}"), ("Other", "{}"),
    ("Free", "null"), ("Pro", "[]"), ("Pro", " "), ("Free", "{"), ("Max", '{"payment": "manual",}'),
    ("Ultra", '{"payment":"manual","payment":"disabled"}'), ("Free", '{"other":"manual"}'),
    ("Max", '{"investment":"automatic"}'), ("Pro", '{"payment":false}'), ("Free", '{"payment":{}}'),
])
def test_invalid_settings(environment: None, monkeypatch: pytest.MonkeyPatch, tier: str, modes: str) -> None:
    """Отклоняет неверные настройки до подключения к базе."""
    monkeypatch.setenv("USER_DEFAULT_TIER", tier)
    monkeypatch.setenv("USER_DEFAULT_MODES", modes)
    with pytest.raises(ValueError, match="USER_DEFAULT_"):
        Settings.from_env()


def _enroll(client, store: UserStore) -> None:
    """Регистрирует владельца через CSR и повторно получает состояние привязки."""
    key, csr, _ = _csr()
    attempt = str(uuid4())

    def post(step: str, **fields: object) -> dict:
        """Подписывает запрос для текущей попытки."""
        path = "/enroll/v1/" + step
        raw = json.dumps({"attempt_id": attempt, **fields}).encode()
        response = _enroll_post(client, path, headers=_headers(key, path, raw), content=raw)
        assert response.status_code in (200, 202)
        return response.json()

    assert post("start", purpose="register", login="new-owner", csr=csr,
                contact={"channel": "email", "value": "new@example.org"})["state"] == "contact"
    assert post("verify", proof={"kind": "contact", "code": _outbox_code(client, store)})["state"] == "ready"
    assert post("complete", mode="first", new_password=secrets.token_hex(20), consent=True,
                consent_version=CONSENT_VERSION)["state"] == "bound"
    assert post("recover", action="status")["state"] == "bound"


@pytest.mark.parametrize("legacy", [True, False])
@pytest.mark.parametrize("tier,modes", [("Free", {}), ("Ultra", MODES)])
def test_registration_delivery(
    issuer_stub: tuple, monkeypatch: pytest.MonkeyPatch, legacy: bool, tier: str, modes: dict,
) -> None:
    """Проверяет фиксацию до отправки, повтор того же тела и приоритет оператора при продлении."""
    client, store, ((headers, fingerprint), _) = issuer_stub
    call = client.portal.call
    object.__setattr__(store.settings, "default_tier", tier)
    object.__setattr__(store.settings, "default_modes", modes)
    object.__setattr__(store.settings, "runtime_key", Ed25519PrivateKey.generate())
    sent = []

    async def send(self: RuntimeClient, request: RuntimeRequest) -> httpx.Response:
        """Имитирует тайм-аут и несовпадение квитанции до успешного повтора."""
        assert await store.pool.fetchval("SELECT 1 FROM profiles WHERE subject=$1", request.subject)
        sent.append(request.body)
        if len(sent) == 1:
            raise httpx.ReadTimeout("timeout")
        body = json.loads(request.body)
        return httpx.Response(200, json={
            "snapshot_id": str(uuid4()) if len(sent) == 2 else body["snapshot_id"],
            "version": 99 if len(sent) == 3 else body["version"],
        })

    monkeypatch.setattr(RuntimeClient, "send", send)
    before = call(store.pool.fetchval, "SELECT clock_timestamp()")
    if legacy:
        call(store.enroll_device, fingerprint)
        credentials = {"login": "new-owner", "password": secrets.token_hex(20)}
        response = client.post("/user/v1/register", headers=headers, json={**credentials, "consent": True})
        assert response.status_code == 201
        assert client.post("/user/v1/login", headers=headers, json=credentials).status_code == 200
    else:
        _enroll(client, store)
    assert len(sent) == 1
    body = json.loads(sent[0])
    rid = UUID(body["snapshot_id"])
    assert rid.version == 4
    assert body == {"tier": tier, "modes": modes, "version": 1, "snapshot_id": str(rid), "expires_at": body["expires_at"]}
    assert before <= datetime.fromisoformat(body["expires_at"]) - timedelta(hours=24) <= call(
        store.pool.fetchval, "SELECT clock_timestamp()",
    )
    rows = call(store.pool.fetch, "SELECT * FROM outbox WHERE kind='entitlements'")
    assert len(rows) == 1 and rows[0]["request_id"] == rid and rows[0]["completed_at"] is None
    subject = rows[0]["subject"]
    context = b"entitlements:" + subject.bytes
    assert store.unseal(rows[0]["payload_ciphertext"], context + rid.bytes) == body
    data = call(store.pool.fetchval, "SELECT payload_ciphertext FROM owner_state WHERE kind='entitlements'")
    assert store.unseal(data, context) == {**body, "epoch": 1}
    restarted = UserStore(store.pool, replace(store.settings, default_tier="Max", default_modes={}))
    assert call(entitlements.prepare, restarted, subject) == rid
    for _ in range(2):
        assert not call(entitlements.deliver, restarted, store.settings, rid)
        with pytest.raises(ValueError, match="unavailable"):
            call(entitlements.current, restarted.pool, restarted, subject)
    assert call(entitlements.reconcile, restarted, store.settings)
    assert sent == [sent[0]] * 4
    assert call(entitlements.current, restarted.pool, restarted, subject) == {**body, "epoch": 1}
    override = {"payment": "automatic"}
    updated = call(entitlements.prepare, restarted, subject, "Pro", override)
    assert updated != rid and call(entitlements.deliver, restarted, store.settings, updated)
    monkeypatch.setattr(entitlements, "_RENEW", entitlements._LIFETIME)
    renewed = call(entitlements.prepare, restarted, subject)
    assert renewed != updated and call(entitlements.deliver, restarted, store.settings, renewed)
    latest = call(entitlements.current, restarted.pool, restarted, subject)
    assert (latest["tier"], latest["modes"], latest["version"], latest["epoch"]) == ("Pro", override, 3, 2)


def test_preexisting_owner(service: tuple) -> None:
    """Восстанавливает Free для старого профиля независимо от новых настроек."""
    client, store, _ = service
    call = client.portal.call
    subject = uuid4()
    call(store.pool.execute, """INSERT INTO profiles
         (subject,login_hash,password_salt,password_hash,profile_ciphertext) VALUES ($1,$2,$3,$4,$5)""",
         subject, secrets.token_bytes(32), secrets.token_bytes(16), secrets.token_bytes(32), b"old")
    restarted = UserStore(store.pool, replace(store.settings, default_tier="Ultra", default_modes=MODES))
    call(entitlements.prepare, restarted, subject)
    snapshot = call(entitlements._snapshot, store.pool, restarted, subject)
    assert (snapshot["tier"], snapshot["modes"]) == ("Free", {})


def test_outbox_failure_rolls_back_registration(service: tuple) -> None:
    """Проверяет, что отказ очереди отменяет создание профиля и начального снимка."""
    client, store, ((_, fingerprint), _) = service
    call = client.portal.call
    call(store.enroll_device, fingerprint)
    call(store.pool.execute, "ALTER TABLE outbox ADD CHECK (kind <> 'entitlements')")
    with pytest.raises(asyncpg.CheckViolationError):
        call(client.app.state.sessions.register, fingerprint, "new-owner", secrets.token_hex(20), {})
    for table in ("profiles", "owner_state", "sessions", "outbox"):
        assert not call(store.pool.fetchval, f"SELECT EXISTS(SELECT FROM {table})")
    assert call(store.pool.fetchval, "SELECT subject IS NULL FROM devices WHERE fingerprint=$1", fingerprint)
