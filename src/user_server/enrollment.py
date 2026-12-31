"""Самостоятельное подключение устройств через ограниченный Unix-сокет."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import secrets
from datetime import timedelta
import httpx
from typing import Any, Literal
from uuid import UUID, uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .identity import IdentityError, login_identifier
from .runtime_client import validate_request_id
from .sessions import password_hash
from .storage import IdentityTransaction, ProofScope

_STRICT = ConfigDict(strict=True, extra="forbid")
_UUID4 = r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"


class Contact(BaseModel):
    """Описывает канал доставки одноразового кода."""

    model_config = _STRICT
    channel: Literal["email", "sms"]
    value: str = Field(min_length=3, max_length=320)


class StartRequest(BaseModel):
    """Принимает новую попытку подключения."""

    model_config = _STRICT
    attempt_id: str = Field(pattern=_UUID4)
    purpose: Literal["register", "add", "recover"]
    login: str = Field(min_length=1, max_length=320)
    csr: str = Field(min_length=1, max_length=32768)
    contact: Contact | None = None


class VerifyRequest(BaseModel):
    """Принимает одноразовое доказательство попытки."""

    model_config = _STRICT
    attempt_id: str = Field(pattern=_UUID4)
    proof: dict[str, Any]


class CompleteRequest(BaseModel):
    """Завершает проверенную попытку выпуском листа устройства."""

    model_config = _STRICT
    attempt_id: str = Field(pattern=_UUID4)
    mode: Literal["first", "add", "replace", "recover"]
    replace_device_id: str | None = Field(default=None, pattern=_UUID4)
    new_password: str | None = Field(default=None, min_length=12, max_length=512)
    consent: bool | None = None
    consent_version: str | None = Field(default=None, min_length=1, max_length=64)


class RecoverRequest(BaseModel):
    """Управляет статусом, повтором и отменой восстановления."""

    model_config = _STRICT
    attempt_id: str = Field(pattern=_UUID4)
    action: Literal["status", "resend", "cancel"]


def decode_csr(value: str) -> tuple[bytes, x509.CertificateSigningRequest, rsa.RSAPublicKey]:
    """Декодирует и проверяет новый RSA CSR без расширений."""
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
        csr = x509.load_der_x509_csr(raw)
        key = csr.public_key()
    except (ValueError, TypeError):
        raise IdentityError("invalid csr") from None
    if len(raw) > 16384 or not isinstance(key, rsa.RSAPublicKey) or not csr.is_signature_valid:
        raise IdentityError("invalid csr")
    if csr.extensions or key.key_size < 2048 or key.public_numbers().e != 65537:
        raise IdentityError("invalid csr")
    return raw, csr, key


def verify_device_proof(key: rsa.RSAPublicKey, path: str, request_id: str, body: bytes, value: str) -> None:
    """Проверяет RSA PKCS#1 v1.5 SHA-256 над каноническими байтами запроса."""
    try:
        signature = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
        material = f"POST\n{path}\n{request_id}\n{hashlib.sha256(body).hexdigest()}".encode()
        key.verify(signature, material, padding.PKCS1v15(), hashes.SHA256())
    except (ValueError, TypeError):
        raise IdentityError("invalid device proof") from None


async def issue_certificate(settings: object, payload: dict, request_id: str) -> dict | None:
    """Запрашивает выпуск через signer UDS и возвращает квитанцию при известном ответе."""
    socket_path = getattr(settings, "signer_socket", None)
    secret = getattr(settings, "signer_secret", None)
    if not socket_path or not secret:
        return None
    transport = httpx.AsyncHTTPTransport(uds=socket_path, trust_env=False)
    headers = {"Authorization": "Bearer " + secret, "X-Request-ID": request_id, "Content-Type": "application/json"}
    try:
        async with asyncio.timeout(10), httpx.AsyncClient(transport=transport, trust_env=False) as client:
            response = await client.post("http://user-signer/v1/issue", headers=headers, json=payload)
    except (OSError, httpx.HTTPError, TimeoutError):
        return None
    if response.status_code != 200:
        return None
    data = response.json()
    if not isinstance(data, dict) or not all(isinstance(data.get(key), str) for key in ("certificate", "not_after")):
        return None
    return data


def _parse(request: Request, model: type[BaseModel]) -> BaseModel:
    """Строго разбирает уже ограниченное JSON-тело запроса."""
    try:
        return model.model_validate(request.state.payload)
    except ValidationError as exc:
        raise HTTPException(422, "invalid_request") from exc


async def _attempt_key(request: Request, attempt_id: UUID, csr: str | None = None) -> tuple[bytes, rsa.RSAPublicKey]:
    """Загружает ключ CSR из новой или сохранённой попытки."""
    if csr is not None:
        raw, _parsed, key = decode_csr(csr)
        return hashlib.sha256(raw).digest(), key
    row = await request.app.state.user_store.pool.fetchrow(
        "SELECT csr_sha256,key_hash FROM enrollments WHERE attempt_id=$1", attempt_id,
    )
    if not row:
        raise IdentityError("invalid attempt")
    raise IdentityError("csr required")


def _response(attempt_id: UUID, state: str, *, expires_at: Any = None, data: dict | None = None) -> dict:
    """Формирует безопасный ответ состояния без одноразовых секретов."""
    result: dict[str, Any] = {"attempt_id": str(attempt_id), "state": state}
    if expires_at is not None:
        result["expires_at"] = expires_at.isoformat().replace("+00:00", "Z")
    if data is not None:
        result["data"] = data
    return result


router = APIRouter(prefix="/enroll/v1")


@router.post("/start", status_code=202)
async def start(request: Request) -> dict:
    """Регистрирует попытку и ставит контактный код в зашифрованный outbox."""
    details = _parse(request, StartRequest)
    attempt = UUID(details.attempt_id)
    raw, _csr, key = decode_csr(details.csr)
    if details.purpose in ("register", "recover") and details.contact is None:
        raise HTTPException(422, "contact required")
    rid = request.headers.get("x-request-id", "")
    proof = request.headers.get("x-device-proof", "")
    verify_device_proof(key, "/enroll/v1/start", rid, request.state.raw_body, proof)
    store = request.app.state.user_store
    login_hash = login_identifier(details.login)
    contact_hash = (
        store.digest("contact:" + details.contact.channel, details.contact.value.encode())
        if details.contact else None
    )
    await store.throttle(
        {"ip": request.headers.get("x-real-ip", "").encode(), "login": login_hash,
         "key": hashlib.sha256(raw).digest()}, 10, timedelta(minutes=5),
    )
    subject = None
    version = None
    if details.purpose in ("add", "recover"):
        row = await store.pool.fetchrow("SELECT subject,security_version FROM profiles WHERE login_hash=$1", login_hash)
        if row:
            subject, version = row["subject"], row["security_version"]
    async with store.pool.acquire() as db, db.transaction():
        tx = IdentityTransaction(store, db)
        known = details.purpose == "register" or (
            subject is not None and (details.purpose != "recover" or bool(contact_hash))
        )
        await tx.start(
            attempt, details.purpose, login_hash, hashlib.sha256(raw).digest(),
            hashlib.sha256(key.public_bytes(Encoding.DER)).digest(), {"login": details.login, "csr": details.csr},
            subject=subject if known else None, version=version, contact_hash=contact_hash, decoy=not known,
        )
        row = (
            await tx.attempt(attempt, hashlib.sha256(raw).digest()) if known
            else await db.fetchrow("SELECT * FROM enrollments WHERE attempt_id=$1", attempt)
        )
        if details.contact is not None and row["state"] == "contact":
            code = f"{secrets.randbelow(1_000_000):06d}"
            scope = ProofScope(
                details.purpose, subject if known and subject else None, version if known else None,
                attempt, hashlib.sha256(raw).digest(), contact_hash=contact_hash,
            )
            await tx.challenge(
                scope, {}, code=code,
                delivery={"channel": details.contact.channel, "value": details.contact.value},
            )
        expires = row["expires_at"]
        state = row["state"]
    return _response(attempt, state, expires_at=expires)


@router.post("/verify")
async def verify(request: Request) -> dict:
    """Проверяет контактный код и переводит попытку к следующему состоянию."""
    details = _parse(request, VerifyRequest)
    attempt = UUID(details.attempt_id)
    row = await request.app.state.user_store.pool.fetchrow("SELECT * FROM enrollments WHERE attempt_id=$1", attempt)
    if not row or row["is_decoy"]:
        return _response(attempt, "contact")
    raw_hash = row["csr_sha256"]
    proof = details.proof
    async with request.app.state.user_store.pool.acquire() as db, db.transaction():
        tx = IdentityTransaction(request.app.state.user_store, db)
        if proof.get("kind") != "contact" or not isinstance(proof.get("code"), str):
            raise HTTPException(422, "invalid_request")
        challenge = await db.fetchrow(
            "SELECT challenge_id FROM challenges WHERE attempt_id=$1 AND purpose=$2 "
            "AND consumed_at IS NULL AND cancelled_at IS NULL ORDER BY created_at DESC LIMIT 1",
            attempt, row["purpose"],
        )
        if not challenge:
            raise IdentityError("invalid challenge")
        scope = ProofScope(
            row["purpose"], row["subject"], row["security_version"], attempt, raw_hash,
            contact_hash=row["contact_hash"],
        )
        if await tx.consume(challenge["challenge_id"], scope, code=proof["code"]) is None:
            raise IdentityError("invalid proof")
        target = "ready" if row["purpose"] == "register" else "factor"
        await tx.advance(attempt, raw_hash, "contact", target)
        updated = await db.fetchrow("SELECT state,expires_at FROM enrollments WHERE attempt_id=$1", attempt)
    return _response(attempt, updated["state"], expires_at=updated["expires_at"], data={})


@router.post("/complete", status_code=202)
async def complete(request: Request) -> dict:
    """Проверяет допуск и возвращает состояние выпуска без выдачи bearer-токена."""
    details = _parse(request, CompleteRequest)
    if details.mode == "first" and (details.consent is not True or not details.consent_version):
        raise HTTPException(422, "consent required")
    attempt = UUID(details.attempt_id)
    store = request.app.state.user_store
    request_id = UUID(validate_request_id(request.headers.get("x-request-id", "")))
    async with store.pool.acquire() as db, db.transaction():
        tx = IdentityTransaction(store, db)
        row = await db.fetchrow("SELECT * FROM enrollments WHERE attempt_id=$1 FOR UPDATE", attempt)
        if not row or row["state"] != "ready" or row["is_decoy"]:
            raise IdentityError("invalid admission")
        subject = row["subject"]
        if details.mode == "first":
            subject = uuid4()
            salt = secrets.token_bytes(16)
            digest = password_hash(details.new_password or "", salt)
            profile = store.seal({}, b"profile:" + subject.bytes)
            details_payload = store.unseal(
                row["payload_ciphertext"], b"enrollment:" + attempt.bytes + row["csr_sha256"],
            )
            login_value = str(details_payload.get("login", ""))
            login_ciphertext = store.seal({"login": login_value}, b"login:" + subject.bytes)
            await db.execute(
                "INSERT INTO profiles(subject,login_hash,password_salt,password_hash,profile_ciphertext,"
                "login_ciphertext,consent_version,consent_at) "
                "VALUES($1,$2,$3,$4,$5,$6,$7,clock_timestamp())",
                subject, row["login_hash"], salt, digest, profile, login_ciphertext, details.consent_version,
            )
            await db.execute(
                "UPDATE enrollments SET subject=$2,security_version=1 WHERE attempt_id=$1", attempt, subject,
            )
            payload: dict[str, Any] = {}
            await tx.admit(attempt, row["csr_sha256"], request_id, details.mode, payload)
        else:
            salt = secrets.token_bytes(16)
            digest = password_hash(details.new_password or "", salt) if details.new_password else None
            await tx.admit(
                attempt, row["csr_sha256"], request_id, details.mode, {},
                UUID(details.replace_device_id) if details.replace_device_id else None,
                new_password=(salt, digest) if digest else None,
            )
    return _response(attempt, "issuing")


@router.post("/recover")
async def recover(request: Request) -> dict:
    """Возвращает безопасный статус или отменяет попытку до допуска."""
    details = _parse(request, RecoverRequest)
    attempt = UUID(details.attempt_id)
    row = await request.app.state.user_store.pool.fetchrow(
        "SELECT state,expires_at FROM enrollments WHERE attempt_id=$1", attempt,
    )
    if not row:
        raise HTTPException(404, "not_found")
    if details.action == "cancel":
        await request.app.state.user_store.pool.execute(
            "UPDATE enrollments SET state='cancelled',payload_ciphertext=NULL "
            "WHERE attempt_id=$1 AND state NOT IN ('issuing','bound')", attempt,
        )
        return _response(attempt, "cancelled")
    return _response(attempt, row["state"], expires_at=row["expires_at"])
