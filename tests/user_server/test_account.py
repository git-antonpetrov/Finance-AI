"""Проверяет сессии MFA, повторную аутентификацию и настройки аккаунта."""

from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qs, urlparse
from uuid import uuid4
import secrets
import time

from tests.user_server.test_factors import _assert_passkey, _register_passkey
from tests.user_server.test_postgres import database, service
from src.user.server.factors import WebAuthnConfig, totp_code_for_step

__all__ = ["database", "service"]


def _rid() -> dict[str, str]:
    """Создаёт канонический заголовок X-Request-ID."""
    return {"X-Request-ID": str(uuid4())}


def _register(client, store, headers, fingerprint, login: str, password: str) -> dict:
    """Регистрирует владельца на заранее одобренном устройстве."""
    client.portal.call(store.enroll_device, fingerprint)
    response = client.post(
        "/user/v1/register",
        headers=headers,
        json={"login": login, "password": password, "consent": True},
    )
    assert response.status_code == 201
    return response.json()


def _auth(headers: dict, tokens: dict) -> dict:
    """Добавляет bearer-токен к заголовкам устройства."""
    return {**headers, "Authorization": "Bearer " + tokens["access_token"]}


def _grant(client, headers: dict, password: str, action: str) -> str:
    """Получает одноразовый grant без MFA."""
    response = client.post(
        "/user/v1/account/reauth",
        headers={**headers, **_rid()},
        json={"action": action, "password": password},
    )
    assert response.status_code == 200, response.text
    return response.json()["grant_id"]


def _totp_from_uri(uri: str, *, offset: int = 0) -> str:
    """Извлекает секрет из otpauth URI и считает код выбранного шага окна."""
    secret = parse_qs(urlparse(uri).query)["secret"][0]
    return totp_code_for_step(secret, int(time.time()) // 30 + offset)


def _enable_totp(client, headers: dict, password: str) -> tuple[str, dict]:
    """Включает TOTP, подтверждает резервный набор и возвращает секрет URI и набор."""
    grant_id = _grant(client, headers, password, "/account/factors/start")
    started = client.post(
        "/user/v1/account/factors/start",
        headers={**headers, **_rid()},
        json={"grant_id": grant_id, "method": "totp"},
    )
    assert started.status_code == 200, started.text
    setup = started.json()
    verified = client.post(
        "/user/v1/account/factors/verify",
        headers={**headers, **_rid()},
        json={"setup_id": setup["setup_id"], "code": _totp_from_uri(setup["uri"])},
    )
    assert verified.status_code == 202, verified.text
    backup = verified.json()
    confirmed = client.post(
        "/user/v1/account/backup/confirm",
        headers={**headers, **_rid()},
        json={
            "set_id": backup["set_id"],
            "number": backup["verify_number"],
            "code": backup["codes"][backup["verify_number"] - 1]["code"],
        },
    )
    assert confirmed.status_code == 200, confirmed.text
    assert confirmed.json()["backup_remaining"] == 9
    return setup["uri"], backup


def test_session_start_verify_and_legacy_login_require_mfa(service: tuple) -> None:
    """Проверяет вход без MFA, обязательный proof и запрет старого login после включения TOTP."""
    client, store, ((headers, fingerprint), _) = service
    password = secrets.token_hex(20)
    tokens = _register(client, store, headers, fingerprint, "owner-a", password)
    started = client.post(
        "/user/v1/session/start",
        headers={**headers, **_rid()},
        json={"login": "owner-a", "password": password},
    )
    assert started.status_code == 200
    assert set(started.json()) == {"access_token", "refresh_token", "token_type"}
    retry = client.post(
        "/user/v1/session/start",
        headers={**headers, "X-Request-ID": started.request.headers["x-request-id"]},
        json={"login": "owner-a", "password": password},
    )
    assert retry.status_code == 409 and retry.json()["detail"] == "secret_already_issued"
    auth = _auth(headers, tokens)
    uri, _ = _enable_totp(client, auth, password)
    denied = client.post("/user/v1/login", headers=headers, json={"login": "owner-a", "password": password})
    assert denied.status_code == 403 and denied.json() == {"detail": "proof_required"}
    assert client.get("/user/v1/profile", headers=auth).status_code == 401
    challenge = client.post(
        "/user/v1/session/start",
        headers={**headers, **_rid()},
        json={"login": "owner-a", "password": password},
    )
    assert challenge.status_code == 202
    body = challenge.json()
    assert body["methods"] == ["totp"] and "challenge_id" in body
    verified = client.post(
        "/user/v1/session/verify",
        headers={**headers, **_rid()},
        json={"challenge_id": body["challenge_id"], "proof": {"kind": "totp", "code": _totp_from_uri(uri, offset=1)}},
    )
    assert verified.status_code == 200
    assert client.get("/user/v1/profile", headers=_auth(headers, verified.json())).status_code == 200


def test_refresh_rejects_stale_security_version(service: tuple) -> None:
    """Отклоняет refresh после смены версии защиты и сохраняет атомарность ротации."""
    client, store, ((headers, fingerprint), _) = service
    password = secrets.token_hex(20)
    tokens = _register(client, store, headers, fingerprint, "owner-b", password)
    auth = _auth(headers, tokens)
    grant_id = _grant(client, auth, password, "/account/password")
    changed = client.post(
        "/user/v1/account/password",
        headers={**auth, **_rid()},
        json={"grant_id": grant_id, "new_password": secrets.token_hex(20)},
    )
    assert changed.status_code == 200 and changed.json() == {"changed": True}
    rotated = client.post("/user/v1/refresh", headers=headers, json={"refresh_token": tokens["refresh_token"]})
    assert rotated.status_code == 401
    assert client.get("/user/v1/profile", headers=auth).status_code == 401


def test_account_get_reauth_contact_cancel_and_revoke(service: tuple) -> None:
    """Проверяет чтение аккаунта, grant, контакт, отмену и отзыв устройства без утечки секретов."""
    client, store, ((headers, fingerprint), (other, other_fp)) = service
    password = secrets.token_hex(20)
    tokens = _register(client, store, headers, fingerprint, "owner-c", password)
    client.portal.call(store.enroll_device, other_fp)
    auth = _auth(headers, tokens)
    snapshot = client.post("/user/v1/account/get", headers={**auth, **_rid()}, json={})
    assert snapshot.status_code == 200
    body = snapshot.json()
    assert body["login"] == "owner-c" and body["contacts"] == [] and body["factors"] == []
    assert body["backup_remaining"] == 0 and body["devices"][0]["current"] is True
    conflict = client.post(
        "/user/v1/account/get",
        headers={**auth, "X-Request-ID": snapshot.request.headers["x-request-id"]},
        json={"extra": True},
    )
    assert conflict.status_code == 422
    grant_id = _grant(client, auth, password, "/account/contact/start")
    started = client.post(
        "/user/v1/account/contact/start",
        headers={**auth, **_rid()},
        json={"grant_id": grant_id, "contact": {"channel": "email", "value": "Owner@Example.ORG"}},
    )
    assert started.status_code == 202
    assert "code" not in started.text and "Owner@Example.ORG" not in started.text
    challenge_id = started.json()["challenge_id"]
    row = client.portal.call(
        store.pool.fetchrow,
        "SELECT delivery_id, challenge_id, payload_ciphertext FROM delivery_outbox",
    )
    payload = store.unseal(row["payload_ciphertext"], b"delivery:" + row["delivery_id"].bytes + row["challenge_id"].bytes)
    verified = client.post(
        "/user/v1/account/contact/verify",
        headers={**auth, **_rid()},
        json={"challenge_id": challenge_id, "code": payload["code"]},
    )
    assert verified.status_code == 200 and verified.json() == {"verified": True}
    after = client.post("/user/v1/account/get", headers={**auth, **_rid()}, json={}).json()
    assert after["contacts"] == [{"channel": "email", "value": "Owner@example.org", "verified": True}]
    grant_id = _grant(client, auth, password, "/account/contact/start")
    pending = client.post(
        "/user/v1/account/contact/start",
        headers={**auth, **_rid()},
        json={"grant_id": grant_id, "contact": {"channel": "sms", "value": "+79991234567"}},
    )
    cancelled = client.post(
        "/user/v1/account/cancel",
        headers={**auth, **_rid()},
        json={"pending_id": pending.json()["challenge_id"]},
    )
    assert cancelled.status_code == 200 and cancelled.json() == {"cancelled": True}
    device_id = after["devices"][0]["device_id"]
    grant_id = _grant(client, auth, password, "/devices/revoke")
    revoked = client.post(
        "/user/v1/devices/revoke",
        headers={**auth, **_rid()},
        json={"grant_id": grant_id, "device_id": device_id, "confirm": True},
    )
    assert revoked.status_code == 200 and revoked.json() == {"revoked": True}
    assert client.get("/user/v1/profile", headers=auth).status_code == 401
    assert client.post("/user/v1/account/get", headers={**other, **_rid()}, json={}).status_code == 401


def test_account_request_conflict_and_strict_payload(service: tuple) -> None:
    """Отвергает повтор с другим телом, лишние поля и неверный X-Request-ID."""
    client, store, ((headers, fingerprint), _) = service
    password = secrets.token_hex(20)
    tokens = _register(client, store, headers, fingerprint, "owner-d", password)
    auth = _auth(headers, tokens)
    request_id = str(uuid4())
    first = client.post("/user/v1/account/get", headers={**auth, "X-Request-ID": request_id}, json={})
    assert first.status_code == 200
    replay = client.post("/user/v1/account/get", headers={**auth, "X-Request-ID": request_id}, json={})
    assert replay.status_code == 200 and replay.json() == first.json()
    changed = client.post(
        "/user/v1/account/reauth",
        headers={**auth, "X-Request-ID": request_id},
        json={"action": "/account/password", "password": password},
    )
    assert changed.status_code == 409 and changed.json()["detail"] == "request_conflict"
    extra = client.post(
        "/user/v1/account/reauth",
        headers={**auth, **_rid()},
        json={"action": "/account/password", "password": password, "subject": str(uuid4())},
    )
    assert extra.status_code == 422 and password not in extra.text
    missing = client.post("/user/v1/account/get", headers=auth, json={})
    assert missing.status_code == 400
    bad = client.post(
        "/user/v1/session/start",
        headers={**headers, "X-Request-ID": "not-a-uuid"},
        json={"login": "owner-d", "password": password},
    )
    assert bad.status_code == 400
    wrong = client.post(
        "/user/v1/account/reauth",
        headers={**auth, **_rid()},
        json={"action": "/account/password", "password": "x" * 12},
    )
    assert wrong.status_code == 401 and wrong.json()["detail"] == "invalid_proof"
    assert "owner-d" not in wrong.text


def _login_mfa(client, headers, login: str, password: str, uri: str) -> dict:
    """Входит по TOTP следующим шагом окна после включения фактора."""
    started = client.post(
        "/user/v1/session/start",
        headers={**headers, **_rid()},
        json={"login": login, "password": password},
    )
    assert started.status_code == 202, started.text
    verified = client.post(
        "/user/v1/session/verify",
        headers={**headers, **_rid()},
        json={
            "challenge_id": started.json()["challenge_id"],
            "proof": {"kind": "totp", "code": _totp_from_uri(uri, offset=1)},
        },
    )
    assert verified.status_code == 200, verified.text
    return verified.json()


def test_concurrent_mfa_failures_stop_at_five_attempts(service: tuple) -> None:
    """Сериализует неверные MFA-проверки под блокировкой и закрывает challenge после пяти ошибок."""
    client, store, ((headers, fingerprint), _) = service
    password = secrets.token_hex(20)
    tokens = _register(client, store, headers, fingerprint, "owner-mfa", password)
    uri, _ = _enable_totp(client, _auth(headers, tokens), password)
    started = client.post(
        "/user/v1/session/start",
        headers={**headers, **_rid()},
        json={"login": "owner-mfa", "password": password},
    )
    challenge_id = started.json()["challenge_id"]

    def fail_once(_: int) -> int:
        """Отправляет заведомо неверный TOTP по общему challenge."""
        response = client.post(
            "/user/v1/session/verify",
            headers={**headers, **_rid()},
            json={"challenge_id": challenge_id, "proof": {"kind": "totp", "code": "000000"}},
        )
        return response.status_code

    with ThreadPoolExecutor(max_workers=8) as pool:
        statuses = list(pool.map(fail_once, range(8)))
    assert statuses.count(401) == 8
    attempts = client.portal.call(
        store.pool.fetchval, "SELECT attempts FROM challenges WHERE challenge_id=$1", challenge_id
    )
    cancelled = client.portal.call(
        store.pool.fetchval, "SELECT cancelled_at IS NOT NULL FROM challenges WHERE challenge_id=$1", challenge_id
    )
    assert attempts == 5 and cancelled
    rejected = client.post(
        "/user/v1/session/verify",
        headers={**headers, **_rid()},
        json={"challenge_id": challenge_id, "proof": {"kind": "totp", "code": _totp_from_uri(uri, offset=1)}},
    )
    assert rejected.status_code == 401


def test_contact_verify_bumps_security_and_revokes_other_sessions(service: tuple) -> None:
    """После подтверждения контакта повышает версию защиты и закрывает чужие сессии и grant."""
    client, store, ((headers, fingerprint), (other, other_fp)) = service
    password = secrets.token_hex(20)
    tokens = _register(client, store, headers, fingerprint, "owner-contact", password)
    subject = client.portal.call(store.pool.fetchval, "SELECT subject FROM profiles")
    client.portal.call(store.enroll_device, other_fp, subject)
    other_tokens = client.post("/user/v1/login", headers=other, json={"login": "owner-contact", "password": password})
    assert other_tokens.status_code == 200
    auth = _auth(headers, tokens)
    stale_grant = _grant(client, auth, password, "/account/password")
    grant_id = _grant(client, auth, password, "/account/contact/start")
    started = client.post(
        "/user/v1/account/contact/start",
        headers={**auth, **_rid()},
        json={"grant_id": grant_id, "contact": {"channel": "email", "value": "secure@example.org"}},
    )
    row = client.portal.call(
        store.pool.fetchrow,
        "SELECT delivery_id, challenge_id, payload_ciphertext FROM delivery_outbox WHERE state='queued'",
    )
    payload = store.unseal(row["payload_ciphertext"], b"delivery:" + row["delivery_id"].bytes + row["challenge_id"].bytes)
    verified = client.post(
        "/user/v1/account/contact/verify",
        headers={**auth, **_rid()},
        json={"challenge_id": started.json()["challenge_id"], "code": payload["code"]},
    )
    assert verified.status_code == 200
    version = client.portal.call(store.pool.fetchval, "SELECT security_version FROM profiles WHERE subject=$1", subject)
    assert version == 2
    assert client.get("/user/v1/profile", headers=auth).status_code == 200
    assert client.get("/user/v1/profile", headers=_auth(other, other_tokens.json())).status_code == 401
    reused = client.post(
        "/user/v1/account/password",
        headers={**auth, **_rid()},
        json={"grant_id": stale_grant, "new_password": secrets.token_hex(20)},
    )
    assert reused.status_code in {401, 409}


def _passkey_grant(client, auth: dict, password: str, action: str, config, key, credential_id, sign_count: int) -> str:
    """Получает grant после проверки passkey."""
    challenge = client.post(
        "/user/v1/account/reauth",
        headers={**auth, **_rid()},
        json={"action": action, "password": password},
    )
    assert challenge.status_code == 202, challenge.text
    assertion = _assert_passkey(challenge.json()["options"]["challenge"], config, key, credential_id, sign_count)
    grant = client.post(
        "/user/v1/account/verify",
        headers={**auth, **_rid()},
        json={
            "challenge_id": challenge.json()["challenge_id"],
            "proof": {"kind": "passkey", "credential": assertion},
        },
    )
    assert grant.status_code == 200, grant.text
    return grant.json()["grant_id"]


def test_expired_backup_rotation_allows_new_rotate(service: tuple) -> None:
    """После истечения незавершённой ротации разрешает выпустить новый набор."""
    client, store, ((headers, fingerprint), _) = service
    password = secrets.token_hex(20)
    tokens = _register(client, store, headers, fingerprint, "owner-backup", password)
    auth = _auth(headers, tokens)
    grant_id = _grant(client, auth, password, "/account/factors/start")
    started = client.post(
        "/user/v1/account/factors/start",
        headers={**auth, **_rid()},
        json={"grant_id": grant_id, "method": "passkey"},
    )
    config = WebAuthnConfig.from_env()
    credential, key, credential_id = _register_passkey(started.json()["options"]["challenge"], config)
    verified = client.post(
        "/user/v1/account/factors/verify",
        headers={**auth, **_rid()},
        json={"setup_id": started.json()["setup_id"], "credential": credential},
    )
    backup = verified.json()
    confirmed = client.post(
        "/user/v1/account/backup/confirm",
        headers={**auth, **_rid()},
        json={
            "set_id": backup["set_id"],
            "number": backup["verify_number"],
            "code": backup["codes"][backup["verify_number"] - 1]["code"],
        },
    )
    assert confirmed.status_code == 200
    login = client.post(
        "/user/v1/session/start",
        headers={**headers, **_rid()},
        json={"login": "owner-backup", "password": password},
    )
    assertion = _assert_passkey(login.json()["options"]["challenge"], config, key, credential_id, 2)
    logged = client.post(
        "/user/v1/session/verify",
        headers={**headers, **_rid()},
        json={"challenge_id": login.json()["challenge_id"], "proof": {"kind": "passkey", "credential": assertion}},
    )
    assert logged.status_code == 200, logged.text
    auth = _auth(headers, logged.json())
    grant_id = _passkey_grant(client, auth, password, "/account/backup/rotate", config, key, credential_id, 3)
    rotated = client.post(
        "/user/v1/account/backup/rotate",
        headers={**auth, **_rid()},
        json={"grant_id": grant_id, "confirm": True},
    )
    assert rotated.status_code == 202, rotated.text
    client.portal.call(
        store.pool.execute,
        """UPDATE challenges SET created_at=clock_timestamp() - interval '12 minutes',
               expires_at=clock_timestamp() - interval '3 minutes'
           WHERE challenge_id=$1""",
        rotated.json()["set_id"],
    )
    grant_id = _passkey_grant(client, auth, password, "/account/backup/rotate", config, key, credential_id, 4)
    again = client.post(
        "/user/v1/account/backup/rotate",
        headers={**auth, **_rid()},
        json={"grant_id": grant_id, "confirm": True},
    )
    assert again.status_code == 202, again.text


def test_contact_resend_cooldown_returns_429(service: tuple) -> None:
    """Повторный start того же канала раньше 60 секунд возвращает 429 и Retry-After."""
    client, store, ((headers, fingerprint), _) = service
    password = secrets.token_hex(20)
    tokens = _register(client, store, headers, fingerprint, "owner-resend", password)
    auth = _auth(headers, tokens)
    grant_id = _grant(client, auth, password, "/account/contact/start")
    first = client.post(
        "/user/v1/account/contact/start",
        headers={**auth, **_rid()},
        json={"grant_id": grant_id, "contact": {"channel": "email", "value": "first@example.org"}},
    )
    assert first.status_code == 202
    grant_id = _grant(client, auth, password, "/account/contact/start")
    second = client.post(
        "/user/v1/account/contact/start",
        headers={**auth, **_rid()},
        json={"grant_id": grant_id, "contact": {"channel": "email", "value": "second@example.org"}},
    )
    assert second.status_code == 429 and second.json()["detail"] == "rate_limited"
    assert int(second.headers["retry-after"]) >= 1


def _contact_code(client, store) -> str:
    """Достаёт одноразовый код из зашифрованного outbox, не проверяя HTTP-ответ."""
    row = client.portal.call(
        store.pool.fetchrow,
        "SELECT delivery_id, challenge_id, payload_ciphertext FROM delivery_outbox WHERE payload_ciphertext IS NOT NULL",
    )
    payload = store.unseal(row["payload_ciphertext"], b"delivery:" + row["delivery_id"].bytes + row["challenge_id"].bytes)
    return payload["code"]


def test_contact_resend_cooldown_survives_cancel_and_verify(service: tuple) -> None:
    """После cancel или verify повторный start того же канала в пределах 60 секунд остаётся 429."""
    client, store, ((headers, fingerprint), _) = service
    password = secrets.token_hex(20)
    tokens = _register(client, store, headers, fingerprint, "owner-cooldown", password)
    auth = _auth(headers, tokens)
    grant_id = _grant(client, auth, password, "/account/contact/start")
    started = client.post(
        "/user/v1/account/contact/start",
        headers={**auth, **_rid()},
        json={"grant_id": grant_id, "contact": {"channel": "email", "value": "cancel@example.org"}},
    )
    assert started.status_code == 202
    cancelled = client.post(
        "/user/v1/account/cancel",
        headers={**auth, **_rid()},
        json={"pending_id": started.json()["challenge_id"]},
    )
    assert cancelled.status_code == 200
    grant_id = _grant(client, auth, password, "/account/contact/start")
    after_cancel = client.post(
        "/user/v1/account/contact/start",
        headers={**auth, **_rid()},
        json={"grant_id": grant_id, "contact": {"channel": "email", "value": "again@example.org"}},
    )
    assert after_cancel.status_code == 429 and after_cancel.json()["detail"] == "rate_limited"
    assert int(after_cancel.headers["retry-after"]) >= 1

    other_headers, other_fp = service[2][1]
    tokens = _register(client, store, other_headers, other_fp, "owner-verify-cd", password)
    auth = _auth(other_headers, tokens)
    grant_id = _grant(client, auth, password, "/account/contact/start")
    started = client.post(
        "/user/v1/account/contact/start",
        headers={**auth, **_rid()},
        json={"grant_id": grant_id, "contact": {"channel": "sms", "value": "+79991234567"}},
    )
    assert started.status_code == 202
    verified = client.post(
        "/user/v1/account/contact/verify",
        headers={**auth, **_rid()},
        json={"challenge_id": started.json()["challenge_id"], "code": _contact_code(client, store)},
    )
    assert verified.status_code == 200
    grant_id = _grant(client, auth, password, "/account/contact/start")
    after_verify = client.post(
        "/user/v1/account/contact/start",
        headers={**auth, **_rid()},
        json={"grant_id": grant_id, "contact": {"channel": "sms", "value": "+79997654321"}},
    )
    assert after_verify.status_code == 429 and after_verify.json()["detail"] == "rate_limited"
    assert int(after_verify.headers["retry-after"]) >= 1


def test_confirm_numeric_one_is_rejected(service: tuple) -> None:
    """Отвергает confirm: 1 как нарушение строгого булева подтверждения."""
    client, store, ((headers, fingerprint), _) = service
    password = secrets.token_hex(20)
    tokens = _register(client, store, headers, fingerprint, "owner-confirm", password)
    auth = _auth(headers, tokens)
    for path, body in (
        ("/user/v1/account/backup/rotate", {"grant_id": str(uuid4()), "confirm": 1}),
        ("/user/v1/account/factors/remove", {"grant_id": str(uuid4()), "factor_id": str(uuid4()), "confirm": 1}),
        ("/user/v1/devices/revoke", {"grant_id": str(uuid4()), "device_id": str(uuid4()), "confirm": 1}),
    ):
        response = client.post(path, headers={**auth, **_rid()}, json=body)
        assert response.status_code == 422
        assert response.json()["detail"] == "invalid_request"
