"""Реализует криптографические примитивы TOTP, WebAuthn passkey и резервных кодов."""

from base64 import b32decode, b32encode, urlsafe_b64decode, urlsafe_b64encode
from dataclasses import dataclass
from datetime import UTC, datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import time
from typing import Any
from urllib.parse import quote
from uuid import UUID

import asyncpg
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from .identity import IdentityError
from .storage import UserStore

TOTP_PERIOD_SECONDS = 30
TOTP_DIGITS = 6
TOTP_WINDOW_STEPS = 1
BACKUP_CODE_COUNT = 10
BACKUP_CODE_BYTES = 16
WEBAUTHN_CHALLENGE_BYTES = 32
WEBAUTHN_TIMEOUT_MS = 300_000

_DIGITS_6_RE = re.compile(r"^[0-9]{6}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_E164_RE = re.compile(r"^\+[1-9][0-9]{6,14}$")

_FLAG_UP = 0x01
_FLAG_UV = 0x04
_FLAG_AT = 0x40


def b64url_encode(data: bytes) -> str:
    """Кодирует байты в base64url без символов заполнения."""
    return urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(value: str) -> bytes:
    """Декодирует строку base64url без заполнения и отклоняет некорректный ввод."""
    if not isinstance(value, str) or not value or not _B64URL_RE.fullmatch(value):
        raise IdentityError("invalid base64url")
    pad = "=" * ((4 - len(value) % 4) % 4)
    try:
        return urlsafe_b64decode(value + pad)
    except ValueError as exc:
        raise IdentityError("invalid base64url") from exc


def normalize_contact(channel: str, value: str) -> str:
    """Проверяет и нормализует адрес email или номер телефона в формате E.164."""
    if channel == "email":
        cleaned = value.strip()
        if not cleaned or len(cleaned) > 320 or not cleaned.isascii():
            raise ValueError("invalid email")
        if not _EMAIL_RE.fullmatch(cleaned):
            raise ValueError("invalid email")
        local, domain = cleaned.rsplit("@", 1)
        if len(domain) > 253 or ".." in local or local.startswith(".") or local.endswith("."):
            raise ValueError("invalid email")
        return f"{local}@{domain.lower()}"
    if channel == "sms":
        cleaned = value.strip()
        if not _E164_RE.fullmatch(cleaned):
            raise ValueError("invalid phone")
        return cleaned
    raise ValueError("unsupported channel")


def generate_totp_secret() -> str:
    """Создаёт 160-битный секрет TOTP в кодировке Base32 без заполнения."""
    return b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def build_totp_uri(secret_b32: str, account_label: str, *, issuer: str = "Finance AI") -> str:
    """Формирует URI otpauth://totp с параметрами SHA1, 6 цифр и периодом 30 секунд."""
    label = quote(f"{issuer}:{account_label}", safe="")
    issuer_param = quote(issuer, safe="")
    return (
        f"otpauth://totp/{label}?secret={secret_b32}&issuer={issuer_param}"
        f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD_SECONDS}"
    )


def totp_code_for_step(secret_b32: str, step: int) -> str:
    """Вычисляет шестизначный код RFC 6238 HMAC-SHA1 для указанного шага времени."""
    if step < 0:
        raise ValueError("negative totp step")
    pad = "=" * ((8 - len(secret_b32) % 8) % 8)
    key = b32decode(secret_b32.upper() + pad, casefold=False)
    digest = hmac.digest(key, struct.pack(">Q", step), "sha1")
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{binary % (10**TOTP_DIGITS):0{TOTP_DIGITS}d}"


def verify_totp_code(
    secret_b32: str,
    code: str,
    *,
    last_step: int | None = None,
    now: float | None = None,
    window: int = TOTP_WINDOW_STEPS,
) -> int | None:
    """Проверяет код TOTP с защитой от повтора шага и возвращает принятый шаг либо None."""
    if not isinstance(code, str) or not _DIGITS_6_RE.fullmatch(code):
        return None
    current_step = int((time.time() if now is None else now) // TOTP_PERIOD_SECONDS)
    matched: int | None = None
    for delta in range(-window, window + 1):
        step = current_step + delta
        if step < 0:
            continue
        expected = totp_code_for_step(secret_b32, step)
        if hmac.compare_digest(expected, code) and matched is None:
            matched = step
    if matched is None:
        return None
    if last_step is not None and matched <= last_step:
        return None
    return matched


def generate_backup_codes() -> list[str]:
    """Создаёт десять независимых 128-битных резервных кодов в строчном hex."""
    return [secrets.token_hex(BACKUP_CODE_BYTES) for _ in range(BACKUP_CODE_COUNT)]


def generate_otp_code() -> str:
    """Создаёт одноразовый шестизначный код подтверждения контакта."""
    return f"{secrets.randbelow(10**TOTP_DIGITS):0{TOTP_DIGITS}d}"


@dataclass(frozen=True, slots=True)
class WebAuthnConfig:
    """Задаёт доверенный RP ID и закрытый список разрешённых origin для WebAuthn."""

    rp_id: str
    rp_name: str
    allowed_origins: frozenset[str]

    @classmethod
    def from_env(cls) -> "WebAuthnConfig":
        """Загружает параметры RP из переменных окружения со значениями по умолчанию."""
        rp_id = os.getenv("USER_WEBAUTHN_RP_ID", "enroll.example.org").strip().lower()
        rp_name = os.getenv("USER_WEBAUTHN_RP_NAME", "Finance AI").strip() or "Finance AI"
        raw_origins = os.getenv("USER_WEBAUTHN_ORIGINS", f"https://{rp_id}")
        origins = frozenset(item.strip() for item in raw_origins.split(",") if item.strip())
        if not rp_id or not origins:
            raise ValueError("invalid webauthn configuration")
        return cls(rp_id=rp_id, rp_name=rp_name, allowed_origins=origins)


@dataclass(frozen=True, slots=True)
class VerifiedRegistration:
    """Хранит проверенные параметры нового passkey для сохранения в базе."""

    credential_id: str
    credential_hash: bytes
    public_key_der_b64: str
    algorithm: int
    sign_count: int


def build_passkey_creation_options(
    config: WebAuthnConfig,
    subject: UUID,
    user_name: str,
    exclude_credential_ids: list[str],
) -> tuple[dict[str, Any], str]:
    """Формирует PublicKeyCredentialCreationOptionsJSON и возвращает его со случайным challenge."""
    challenge = b64url_encode(secrets.token_bytes(WEBAUTHN_CHALLENGE_BYTES))
    options: dict[str, Any] = {
        "rp": {"id": config.rp_id, "name": config.rp_name},
        "user": {
            "id": b64url_encode(subject.bytes),
            "name": user_name,
            "displayName": user_name,
        },
        "challenge": challenge,
        "pubKeyCredParams": [
            {"type": "public-key", "alg": -7},
            {"type": "public-key", "alg": -8},
            {"type": "public-key", "alg": -257},
        ],
        "timeout": WEBAUTHN_TIMEOUT_MS,
        "authenticatorSelection": {
            "residentKey": "preferred",
            "userVerification": "required",
        },
        "attestation": "none",
        "excludeCredentials": [{"type": "public-key", "id": cid} for cid in exclude_credential_ids],
    }
    return options, challenge


def build_passkey_request_options(
    config: WebAuthnConfig,
    allow_credential_ids: list[str],
) -> tuple[dict[str, Any], str]:
    """Формирует PublicKeyCredentialRequestOptionsJSON с обязательной проверкой UV."""
    challenge = b64url_encode(secrets.token_bytes(WEBAUTHN_CHALLENGE_BYTES))
    options: dict[str, Any] = {
        "challenge": challenge,
        "timeout": WEBAUTHN_TIMEOUT_MS,
        "rpId": config.rp_id,
        "userVerification": "required",
        "allowCredentials": [{"type": "public-key", "id": cid} for cid in allow_credential_ids],
    }
    return options, challenge


def _cbor_read_uint(data: bytes, offset: int, additional: int) -> tuple[int, int]:
    """Читает беззнаковое целое CBOR согласно RFC 8949."""
    if additional < 24:
        return additional, offset
    sizes = {24: 1, 25: 2, 26: 4, 27: 8}
    size = sizes.get(additional)
    if size is None or offset + size > len(data):
        raise IdentityError("invalid cbor")
    return int.from_bytes(data[offset : offset + size], "big"), offset + size


def _cbor_decode(data: bytes, offset: int = 0, depth: int = 0) -> tuple[Any, int]:
    """Разбирает ограниченное подмножество CBOR для attestationObject и COSE-ключей."""
    if depth > 16 or offset >= len(data):
        raise IdentityError("invalid cbor")
    initial = data[offset]
    major = initial >> 5
    additional = initial & 0x1F
    offset += 1
    if major == 0:
        return _cbor_read_uint(data, offset, additional)
    if major == 1:
        value, next_offset = _cbor_read_uint(data, offset, additional)
        return -1 - value, next_offset
    if major == 2:
        length, next_offset = _cbor_read_uint(data, offset, additional)
        end = next_offset + length
        if end > len(data):
            raise IdentityError("invalid cbor")
        return data[next_offset:end], end
    if major == 3:
        length, next_offset = _cbor_read_uint(data, offset, additional)
        end = next_offset + length
        if end > len(data):
            raise IdentityError("invalid cbor")
        try:
            return data[next_offset:end].decode("utf-8"), end
        except UnicodeDecodeError as exc:
            raise IdentityError("invalid cbor") from exc
    if major == 4:
        length, next_offset = _cbor_read_uint(data, offset, additional)
        items = []
        for _ in range(length):
            item, next_offset = _cbor_decode(data, next_offset, depth + 1)
            items.append(item)
        return items, next_offset
    if major == 5:
        length, next_offset = _cbor_read_uint(data, offset, additional)
        mapping: dict[Any, Any] = {}
        for _ in range(length):
            key, next_offset = _cbor_decode(data, next_offset, depth + 1)
            if not isinstance(key, (int, str)) or key in mapping:
                raise IdentityError("invalid cbor")
            val, next_offset = _cbor_decode(data, next_offset, depth + 1)
            mapping[key] = val
        return mapping, next_offset
    if major == 7:
        if additional == 20:
            return False, offset
        if additional == 21:
            return True, offset
        if additional == 22:
            return None, offset
    raise IdentityError("unsupported cbor")


def _cose_to_public_key(cose: dict[Any, Any]) -> tuple[Any, int]:
    """Преобразует COSE-ключ ES256, EdDSA или RS256 в объект открытого ключа cryptography."""
    kty = cose.get(1)
    alg = cose.get(3)
    if kty == 2 and alg == -7 and cose.get(-1) == 1:
        x_bytes, y_bytes = cose.get(-2), cose.get(-3)
        if not isinstance(x_bytes, bytes) or not isinstance(y_bytes, bytes) or len(x_bytes) != 32 or len(y_bytes) != 32:
            raise IdentityError("invalid ec cose key")
        numbers = ec.EllipticCurvePublicNumbers(
            int.from_bytes(x_bytes, "big"),
            int.from_bytes(y_bytes, "big"),
            ec.SECP256R1(),
        )
        return numbers.public_key(), -7
    if kty == 1 and alg == -8 and cose.get(-1) == 6:
        x_bytes = cose.get(-2)
        if not isinstance(x_bytes, bytes) or len(x_bytes) != 32:
            raise IdentityError("invalid ed25519 cose key")
        return ed25519.Ed25519PublicKey.from_public_bytes(x_bytes), -8
    if kty == 3 and alg == -257:
        n_bytes, e_bytes = cose.get(-1), cose.get(-2)
        if not isinstance(n_bytes, bytes) or not isinstance(e_bytes, bytes) or len(n_bytes) < 256:
            raise IdentityError("invalid rsa cose key")
        numbers = rsa.RSAPublicNumbers(int.from_bytes(e_bytes, "big"), int.from_bytes(n_bytes, "big"))
        return numbers.public_key(), -257
    raise IdentityError("unsupported cose algorithm")


def _verify_client_data(
    client_data_bytes: bytes,
    expected_type: str,
    expected_challenge: str,
    config: WebAuthnConfig,
) -> None:
    """Проверяет тип церемонии, одноразовый challenge, origin и запрет crossOrigin."""
    try:
        data = json.loads(client_data_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise IdentityError("invalid clientDataJSON") from exc
    if not isinstance(data, dict):
        raise IdentityError("invalid clientDataJSON")
    if data.get("type") != expected_type:
        raise IdentityError("invalid ceremony type")
    challenge = data.get("challenge")
    if not isinstance(challenge, str) or not hmac.compare_digest(challenge, expected_challenge):
        raise IdentityError("challenge mismatch")
    origin = data.get("origin")
    if not isinstance(origin, str) or origin not in config.allowed_origins:
        raise IdentityError("origin mismatch")
    if data.get("crossOrigin") is True:
        raise IdentityError("cross-origin rejected")


def _check_auth_data_header(auth_data: bytes, rp_id: str, *, require_attested: bool) -> int:
    """Проверяет rpIdHash, флаги UP и UV и возвращает счётчик подписей."""
    if len(auth_data) < 37:
        raise IdentityError("short authData")
    expected_rp_hash = hashlib.sha256(rp_id.encode("ascii")).digest()
    if not hmac.compare_digest(auth_data[:32], expected_rp_hash):
        raise IdentityError("rpIdHash mismatch")
    flags = auth_data[32]
    if not (flags & _FLAG_UP) or not (flags & _FLAG_UV):
        raise IdentityError("up/uv required")
    if require_attested and not (flags & _FLAG_AT):
        raise IdentityError("attested credential data required")
    return struct.unpack(">I", auth_data[33:37])[0]


def verify_passkey_registration(
    credential: dict[str, Any],
    expected_challenge: str,
    config: WebAuthnConfig,
) -> VerifiedRegistration:
    """Проверяет RegistrationResponseJSON и извлекает credential ID и открытый ключ."""
    if not isinstance(credential, dict) or credential.get("type") != "public-key":
        raise IdentityError("invalid credential")
    cred_id = credential.get("id")
    raw_id = credential.get("rawId")
    response = credential.get("response")
    if not isinstance(cred_id, str) or raw_id != cred_id or not isinstance(response, dict):
        raise IdentityError("invalid registration response")
    client_data_b64 = response.get("clientDataJSON")
    attestation_b64 = response.get("attestationObject")
    if not isinstance(client_data_b64, str) or not isinstance(attestation_b64, str):
        raise IdentityError("missing registration fields")
    client_data_bytes = b64url_decode(client_data_b64)
    _verify_client_data(client_data_bytes, "webauthn.create", expected_challenge, config)
    attestation_bytes = b64url_decode(attestation_b64)
    attestation, consumed = _cbor_decode(attestation_bytes)
    if consumed != len(attestation_bytes) or not isinstance(attestation, dict):
        raise IdentityError("invalid attestationObject")
    auth_data = attestation.get("authData")
    if not isinstance(auth_data, bytes):
        raise IdentityError("missing authData")
    sign_count = _check_auth_data_header(auth_data, config.rp_id, require_attested=True)
    if len(auth_data) < 55:
        raise IdentityError("short attested data")
    cred_len = struct.unpack(">H", auth_data[53:55])[0]
    if not 1 <= cred_len <= 1023 or 55 + cred_len >= len(auth_data):
        raise IdentityError("invalid credential id length")
    cred_bytes = auth_data[55 : 55 + cred_len]
    if not hmac.compare_digest(b64url_encode(cred_bytes), cred_id):
        raise IdentityError("credential id mismatch")
    cose_key, key_end = _cbor_decode(auth_data, 55 + cred_len)
    if not isinstance(cose_key, dict) or key_end > len(auth_data):
        raise IdentityError("invalid cose key")
    public_key, algorithm = _cose_to_public_key(cose_key)
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return VerifiedRegistration(
        credential_id=cred_id,
        credential_hash=hashlib.sha256(cred_bytes).digest(),
        public_key_der_b64=b64url_encode(der),
        algorithm=algorithm,
        sign_count=sign_count,
    )


def verify_passkey_assertion(
    credential: dict[str, Any],
    expected_challenge: str,
    config: WebAuthnConfig,
    *,
    stored_public_key_der_b64: str,
    stored_algorithm: int,
    stored_sign_count: int,
) -> int:
    """Проверяет AuthenticationResponseJSON, подпись утверждения и монотонность signCount."""
    if not isinstance(credential, dict) or credential.get("type") != "public-key":
        raise IdentityError("invalid credential")
    cred_id = credential.get("id")
    raw_id = credential.get("rawId")
    response = credential.get("response")
    if not isinstance(cred_id, str) or raw_id != cred_id or not isinstance(response, dict):
        raise IdentityError("invalid assertion response")
    client_data_b64 = response.get("clientDataJSON")
    auth_data_b64 = response.get("authenticatorData")
    signature_b64 = response.get("signature")
    if not all(isinstance(v, str) for v in (client_data_b64, auth_data_b64, signature_b64)):
        raise IdentityError("missing assertion fields")
    client_data_bytes = b64url_decode(client_data_b64)
    _verify_client_data(client_data_bytes, "webauthn.get", expected_challenge, config)
    auth_data = b64url_decode(auth_data_b64)
    sign_count = _check_auth_data_header(auth_data, config.rp_id, require_attested=False)
    signature = b64url_decode(signature_b64)
    signed_data = auth_data + hashlib.sha256(client_data_bytes).digest()
    public_key = serialization.load_der_public_key(b64url_decode(stored_public_key_der_b64))
    try:
        if stored_algorithm == -7 and isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(signature, signed_data, ec.ECDSA(hashes.SHA256()))
        elif stored_algorithm == -8 and isinstance(public_key, ed25519.Ed25519PublicKey):
            public_key.verify(signature, signed_data)
        elif stored_algorithm == -257 and isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(signature, signed_data, padding.PKCS1v15(), hashes.SHA256())
        else:
            raise IdentityError("unsupported algorithm")
    except InvalidSignature as exc:
        raise IdentityError("invalid assertion signature") from exc
    if (stored_sign_count > 0 or sign_count > 0) and sign_count <= stored_sign_count:
        raise IdentityError("sign count rollback")
    return sign_count


def format_rfc3339(value: datetime) -> str:
    """Форматирует отметку времени в канонический RFC 3339 UTC с суффиксом Z."""
    return value.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


async def active_passkey_credential_ids(db: asyncpg.Connection, store: UserStore, subject: UUID) -> list[str]:
    """Возвращает идентификаторы активных passkey владельца для опций WebAuthn."""
    rows = await db.fetch(
        """SELECT factor_id, payload_ciphertext FROM factors
           WHERE subject=$1 AND method='passkey' AND activated_at IS NOT NULL AND revoked_at IS NULL
           ORDER BY created_at, factor_id""",
        subject,
    )
    result: list[str] = []
    for row in rows:
        data = store.unseal(row["payload_ciphertext"], b"factor:" + subject.bytes + row["factor_id"].bytes)
        result.append(data["credential_id"])
    return result


async def active_factor_methods(
    db: asyncpg.Connection,
    store: UserStore,
    subject: UUID,
    webauthn: WebAuthnConfig,
) -> tuple[list[str], dict[str, Any] | None, str | None]:
    """Возвращает доступные методы MFA и опции WebAuthn при наличии активного passkey."""
    rows = await db.fetch(
        """SELECT factor_id, method, payload_ciphertext FROM factors
           WHERE subject=$1 AND activated_at IS NOT NULL AND revoked_at IS NULL
           ORDER BY created_at, factor_id""",
        subject,
    )
    has_totp = False
    passkey_ids: list[str] = []
    for row in rows:
        if row["method"] == "totp":
            has_totp = True
        elif row["method"] == "passkey":
            data = store.unseal(row["payload_ciphertext"], b"factor:" + subject.bytes + row["factor_id"].bytes)
            passkey_ids.append(data["credential_id"])
    methods: list[str] = []
    if has_totp:
        methods.append("totp")
    options: dict[str, Any] | None = None
    challenge: str | None = None
    if passkey_ids:
        methods.append("passkey")
        options, challenge = build_passkey_request_options(webauthn, passkey_ids)
    return methods, options, challenge


async def verify_enrolled_factor(
    db: asyncpg.Connection,
    store: UserStore,
    subject: UUID,
    proof: dict[str, Any],
    webauthn: WebAuthnConfig,
    *,
    expected_webauthn_challenge: str | None = None,
    now: float | None = None,
) -> bool:
    """Проверяет TOTP или passkey владельца под блокировкой строки и обновляет счётчик повтора."""
    kind = proof.get("kind")
    if kind == "totp":
        code = proof.get("code")
        if not isinstance(code, str) or not _DIGITS_6_RE.fullmatch(code):
            return False
        rows = await db.fetch(
            """SELECT factor_id, payload_ciphertext, last_step FROM factors
               WHERE subject=$1 AND method='totp' AND activated_at IS NOT NULL AND revoked_at IS NULL
               ORDER BY created_at, factor_id FOR UPDATE""",
            subject,
        )
        for row in rows:
            data = store.unseal(row["payload_ciphertext"], b"factor:" + subject.bytes + row["factor_id"].bytes)
            step = verify_totp_code(data["secret"], code, last_step=row["last_step"], now=now)
            if step is not None:
                await db.execute("UPDATE factors SET last_step=$2 WHERE factor_id=$1", row["factor_id"], step)
                return True
        return False
    if kind == "passkey":
        credential = proof.get("credential")
        if not isinstance(credential, dict) or not expected_webauthn_challenge:
            return False
        cred_id = credential.get("id")
        if not isinstance(cred_id, str):
            return False
        try:
            cred_hash = hashlib.sha256(b64url_decode(cred_id)).digest()
        except IdentityError:
            return False
        row = await db.fetchrow(
            """SELECT factor_id, payload_ciphertext, sign_count FROM factors
               WHERE subject=$1 AND method='passkey' AND credential_hash=$2
                 AND activated_at IS NOT NULL AND revoked_at IS NULL FOR UPDATE""",
            subject,
            cred_hash,
        )
        if row is None:
            return False
        data = store.unseal(row["payload_ciphertext"], b"factor:" + subject.bytes + row["factor_id"].bytes)
        try:
            new_count = verify_passkey_assertion(
                credential,
                expected_webauthn_challenge,
                webauthn,
                stored_public_key_der_b64=data["public_key_der_b64"],
                stored_algorithm=data["algorithm"],
                stored_sign_count=row["sign_count"] or 0,
            )
        except IdentityError:
            return False
        await db.execute("UPDATE factors SET sign_count=$2 WHERE factor_id=$1", row["factor_id"], new_count)
        return True
    return False
