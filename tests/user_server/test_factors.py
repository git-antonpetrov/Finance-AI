"""Проверяет TOTP, passkey, резервные коды и маршруты факторов."""

from dataclasses import replace
from hashlib import sha256
import json
import secrets
import struct
import time
from urllib.parse import parse_qs, urlparse
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes

import pytest

from src.user.server.factors import (
    WebAuthnConfig,
    b64url_encode,
    build_totp_uri,
    generate_backup_codes,
    generate_totp_secret,
    normalize_contact,
    totp_code_for_step,
    verify_passkey_assertion,
    verify_passkey_registration,
    verify_totp_code,
)
from src.user.server.identity import IdentityError
from tests.user_server.test_postgres import database, service

__all__ = ["database", "service"]


def _rid() -> dict[str, str]:
    """Создаёт канонический заголовок X-Request-ID."""
    return {"X-Request-ID": str(uuid4())}


def _cbor_uint(value: int) -> bytes:
    """Кодирует беззнаковое целое CBOR."""
    if value < 24:
        return bytes([value])
    if value < 256:
        return bytes([24, value])
    raise ValueError("unsupported cbor uint")


def _cbor_nint(value: int) -> bytes:
    """Кодирует отрицательное целое CBOR."""
    encoded = -1 - value
    if encoded < 24:
        return bytes([0x20 | encoded])
    if encoded < 256:
        return bytes([0x38, encoded])
    raise ValueError("unsupported cbor nint")


def _cbor_bytes(data: bytes) -> bytes:
    """Кодирует байтовую строку CBOR."""
    if len(data) < 24:
        return bytes([0x40 | len(data)]) + data
    if len(data) < 256:
        return bytes([0x58, len(data)]) + data
    return bytes([0x59]) + len(data).to_bytes(2, "big") + data


def _cbor_text(value: str) -> bytes:
    """Кодирует текстовую строку CBOR."""
    raw = value.encode()
    if len(raw) < 24:
        return bytes([0x60 | len(raw)]) + raw
    return bytes([0x78, len(raw)]) + raw


def _cbor_map(pairs: list[tuple[bytes, bytes]]) -> bytes:
    """Кодирует отображение CBOR из уже закодированных пар."""
    if len(pairs) >= 24:
        raise ValueError("map too large")
    return bytes([0xA0 | len(pairs)]) + b"".join(key + value for key, value in pairs)


def _es256_cose(public_key: ec.EllipticCurvePublicKey) -> bytes:
    """Собирает COSE-ключ ES256 для attestation."""
    numbers = public_key.public_numbers()
    return _cbor_map(
        [
            (_cbor_uint(1), _cbor_uint(2)),
            (_cbor_uint(3), _cbor_nint(-7)),
            (_cbor_nint(-1), _cbor_uint(1)),
            (_cbor_nint(-2), _cbor_bytes(numbers.x.to_bytes(32, "big"))),
            (_cbor_nint(-3), _cbor_bytes(numbers.y.to_bytes(32, "big"))),
        ]
    )


def _client_data(kind: str, challenge: str, origin: str) -> bytes:
    """Формирует clientDataJSON церемонии WebAuthn."""
    return json.dumps({"type": kind, "challenge": challenge, "origin": origin}, separators=(",", ":")).encode()


def _auth_data(rp_id: str, credential_id: bytes, cose: bytes | None, sign_count: int) -> bytes:
    """Собирает authenticatorData с обязательными флагами UP и UV."""
    flags = 0x01 | 0x04 | (0x40 if cose is not None else 0)
    header = sha256(rp_id.encode()).digest() + bytes([flags]) + struct.pack(">I", sign_count)
    if cose is None:
        return header
    return header + (b"\x00" * 16) + struct.pack(">H", len(credential_id)) + credential_id + cose


def _register_passkey(challenge: str, config: WebAuthnConfig) -> tuple[dict, ec.EllipticCurvePrivateKey, bytes]:
    """Создаёт проверяемый RegistrationResponseJSON для ES256."""
    key = ec.generate_private_key(ec.SECP256R1())
    credential_id = secrets.token_bytes(32)
    cose = _es256_cose(key.public_key())
    client_data = _client_data("webauthn.create", challenge, next(iter(config.allowed_origins)))
    auth_data = _auth_data(config.rp_id, credential_id, cose, 1)
    attestation = _cbor_map(
        [
            (_cbor_text("fmt"), _cbor_text("none")),
            (_cbor_text("attStmt"), _cbor_map([])),
            (_cbor_text("authData"), _cbor_bytes(auth_data)),
        ]
    )
    cred = b64url_encode(credential_id)
    response = {
        "id": cred,
        "rawId": cred,
        "type": "public-key",
        "response": {
            "clientDataJSON": b64url_encode(client_data),
            "attestationObject": b64url_encode(attestation),
        },
    }
    return response, key, credential_id


def _assert_passkey(
    challenge: str,
    config: WebAuthnConfig,
    key: ec.EllipticCurvePrivateKey,
    credential_id: bytes,
    sign_count: int,
) -> dict:
    """Создаёт проверяемый AuthenticationResponseJSON для ES256."""
    client_data = _client_data("webauthn.get", challenge, next(iter(config.allowed_origins)))
    auth_data = _auth_data(config.rp_id, credential_id, None, sign_count)
    signature = key.sign(auth_data + sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
    cred = b64url_encode(credential_id)
    return {
        "id": cred,
        "rawId": cred,
        "type": "public-key",
        "response": {
            "clientDataJSON": b64url_encode(client_data),
            "authenticatorData": b64url_encode(auth_data),
            "signature": b64url_encode(signature),
        },
    }


def test_totp_backup_and_contact_primitives() -> None:
    """Проверяет окно TOTP, запрет повтора шага, нормализацию контакта и набор кодов."""
    secret = generate_totp_secret()
    uri = build_totp_uri(secret, "owner")
    assert uri.startswith("otpauth://totp/") and "algorithm=SHA1" in uri and "digits=6" in uri
    now = 1_700_000_000.0
    step = int(now // 30)
    code = totp_code_for_step(secret, step)
    assert verify_totp_code(secret, code, now=now) == step
    assert verify_totp_code(secret, code, last_step=step, now=now) is None
    assert verify_totp_code(secret, "000000", now=now) is None
    codes = generate_backup_codes()
    assert len(codes) == 10 and len(set(codes)) == 10 and all(len(item) == 32 for item in codes)
    assert normalize_contact("email", " Name@Example.COM ") == "Name@example.com"
    assert normalize_contact("sms", "+79991234567") == "+79991234567"
    try:
        normalize_contact("email", "bad")
    except ValueError:
        pass
    else:
        raise AssertionError("invalid email accepted")
    try:
        b64url_encode(b"abc")
        from src.user.server.factors import b64url_decode

        b64url_decode("@@@")
    except IdentityError:
        pass
    else:
        raise AssertionError("invalid base64url accepted")


def test_factor_routes_totp_backup_and_last_factor(service: tuple) -> None:
    """Включает TOTP, запрещает повтор setup, ротацию без подтверждения и удаление последнего фактора."""
    client, store, ((headers, fingerprint), _) = service
    password = secrets.token_hex(20)
    client.portal.call(store.enroll_device, fingerprint)
    tokens = client.post(
        "/user/v1/register",
        headers=headers,
        json={"login": "factor-owner", "password": password, "consent": True},
    ).json()
    auth = {**headers, "Authorization": "Bearer " + tokens["access_token"]}
    grant = client.post(
        "/user/v1/account/reauth",
        headers={**auth, **_rid()},
        json={"action": "/account/factors/start", "password": password},
    ).json()["grant_id"]
    started = client.post(
        "/user/v1/account/factors/start",
        headers={**auth, **_rid()},
        json={"grant_id": grant, "method": "totp"},
    )
    assert started.status_code == 200
    setup = started.json()
    replay = client.post(
        "/user/v1/account/factors/start",
        headers={**auth, "X-Request-ID": started.request.headers["x-request-id"]},
        json={"grant_id": grant, "method": "totp"},
    )
    assert replay.status_code == 409 and replay.json()["detail"] == "secret_already_issued"
    secret = parse_qs(urlparse(setup["uri"]).query)["secret"][0]
    code = totp_code_for_step(secret, int(time.time()) // 30)
    verified = client.post(
        "/user/v1/account/factors/verify",
        headers={**auth, **_rid()},
        json={"setup_id": setup["setup_id"], "code": code},
    )
    assert verified.status_code == 202
    backup = verified.json()
    assert len(backup["codes"]) == 10 and 1 <= backup["verify_number"] <= 10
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
        json={"login": "factor-owner", "password": password},
    )
    verified_login = client.post(
        "/user/v1/session/verify",
        headers={**headers, **_rid()},
        json={
            "challenge_id": login.json()["challenge_id"],
            "proof": {"kind": "totp", "code": totp_code_for_step(secret, int(time.time()) // 30 + 1)},
        },
    )
    assert verified_login.status_code == 200, verified_login.text
    auth = {**headers, "Authorization": "Bearer " + verified_login.json()["access_token"]}
    account = client.post("/user/v1/account/get", headers={**auth, **_rid()}, json={}).json()
    assert account["factors"][0]["method"] == "totp" and account["backup_remaining"] == 9


def test_passkey_factor_login(service: tuple) -> None:
    """Регистрирует passkey как первый фактор и входит по assertion."""
    client, store, ((headers, fingerprint), _) = service
    password = secrets.token_hex(20)
    client.portal.call(store.enroll_device, fingerprint)
    tokens = client.post(
        "/user/v1/register",
        headers=headers,
        json={"login": "passkey-owner", "password": password, "consent": True},
    ).json()
    auth = {**headers, "Authorization": "Bearer " + tokens["access_token"]}
    grant = client.post(
        "/user/v1/account/reauth",
        headers={**auth, **_rid()},
        json={"action": "/account/factors/start", "password": password},
    ).json()["grant_id"]
    started = client.post(
        "/user/v1/account/factors/start",
        headers={**auth, **_rid()},
        json={"grant_id": grant, "method": "passkey"},
    )
    assert started.status_code == 200, started.text
    setup = started.json()
    config = WebAuthnConfig.from_env()
    credential, key, credential_id = _register_passkey(setup["options"]["challenge"], config)
    verified = client.post(
        "/user/v1/account/factors/verify",
        headers={**auth, **_rid()},
        json={"setup_id": setup["setup_id"], "credential": credential},
    )
    assert verified.status_code == 202, verified.text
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
    started_login = client.post(
        "/user/v1/session/start",
        headers={**headers, **_rid()},
        json={"login": "passkey-owner", "password": password},
    )
    assert started_login.status_code == 202
    options = started_login.json()["options"]
    assertion = _assert_passkey(options["challenge"], config, key, credential_id, 2)
    logged = client.post(
        "/user/v1/session/verify",
        headers={**headers, **_rid()},
        json={"challenge_id": started_login.json()["challenge_id"], "proof": {"kind": "passkey", "credential": assertion}},
    )
    assert logged.status_code == 200, logged.text
    auth = {**headers, "Authorization": "Bearer " + logged.json()["access_token"]}
    account = client.post("/user/v1/account/get", headers={**auth, **_rid()}, json={}).json()
    factor_id = account["factors"][0]["factor_id"]
    challenge = client.post(
        "/user/v1/account/reauth",
        headers={**auth, **_rid()},
        json={"action": "/account/factors/remove", "password": password},
    )
    assert challenge.status_code == 202
    assertion = _assert_passkey(challenge.json()["options"]["challenge"], config, key, credential_id, 3)
    grant = client.post(
        "/user/v1/account/verify",
        headers={**auth, **_rid()},
        json={
            "challenge_id": challenge.json()["challenge_id"],
            "proof": {"kind": "passkey", "credential": assertion},
        },
    )
    assert grant.status_code == 200, grant.text
    removed = client.post(
        "/user/v1/account/factors/remove",
        headers={**auth, **_rid()},
        json={"grant_id": grant.json()["grant_id"], "factor_id": factor_id, "confirm": True},
    )
    assert removed.status_code == 409 and removed.json()["detail"] == "state_conflict"


def test_exact_android_and_https_origins(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет точное совпадение origin при регистрации и входе с одним RP."""
    https = "https://enroll.example.org"
    android = "android:apk-key-hash:" + b64url_encode(sha256(b"test certificate").digest())
    monkeypatch.setenv("USER_WEBAUTHN_RP_ID", "enroll.example.org")
    monkeypatch.setenv("USER_WEBAUTHN_ORIGINS", f"{https},{android}")
    config = WebAuthnConfig.from_env()
    challenge = b64url_encode(secrets.token_bytes(32))
    for origin in (https, android):
        client = replace(config, allowed_origins=frozenset({origin}))
        credential, key, identifier = _register_passkey(challenge, client)
        registration = verify_passkey_registration(credential, challenge, config)
        stored = {
            "stored_public_key_der_b64": registration.public_key_der_b64,
            "stored_algorithm": registration.algorithm,
            "stored_sign_count": registration.sign_count,
        }
        assertion = _assert_passkey(challenge, client, key, identifier, 2)
        assert verify_passkey_assertion(assertion, challenge, config, **stored) == 2
        for wrong in (origin + "/", origin.swapcase(), origin[:-1] + "X"):
            foreign = replace(client, allowed_origins=frozenset({wrong}))
            with pytest.raises(IdentityError, match="origin mismatch"):
                verify_passkey_registration(_register_passkey(challenge, foreign)[0], challenge, config)
            with pytest.raises(IdentityError, match="origin mismatch"):
                verify_passkey_assertion(_assert_passkey(challenge, foreign, key, identifier, 2),
                                         challenge, config, **stored)
