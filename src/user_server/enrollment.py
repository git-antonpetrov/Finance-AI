"""Самостоятельное подключение устройств через ограниченный Unix-сокет."""

from __future__ import annotations

import asyncio
import base64
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
import hashlib
import hmac
import secrets
from typing import Any, Literal
from uuid import UUID, uuid4

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi import APIRouter, FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .factors import (
    WebAuthnConfig,
    active_factor_methods,
    format_rfc3339,
    normalize_contact,
    verify_enrolled_factor,
)
from .identity import IdentityError, login_identifier, verify_device_certificate
from .issuer import SignerClient
from .recovery import (
    activate_recovery_replacement_setup,
    build_recovery_factor_options,
    confirm_recovery_backup_set,
    enqueue_contact_challenge,
    restart_recovery_setup,
    start_recovery_replacement_setup,
    verify_recovery_factor,
)
from .runtime_client import RuntimeProtocolError, validate_request_id
from .sessions import password_hash, request_digest
from .storage import IdentityTransaction, ProofScope, Throttled, UserStore

_STRICT = ConfigDict(strict=True, extra="forbid")
_UUID4 = r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
CONSENT_VERSION = "v1"
_ENROLL_LIMIT = 10
_ENROLL_WINDOW = timedelta(minutes=5)


class IssuerUnavailable(Exception):
    """Указывает на недоступность подписанта после сохранённого допуска."""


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
    if (
        len(raw) > 16384 or not isinstance(key, rsa.RSAPublicKey) or not csr.is_signature_valid
        or csr.extensions or not 2048 <= key.key_size <= 4096 or key.public_numbers().e != 65537
    ):
        raise IdentityError("invalid csr")
    return raw, csr, key


def verify_device_proof(key: rsa.RSAPublicKey, path: str, request_id: str, body: bytes, value: str) -> None:
    """Проверяет RSA PKCS#1 v1.5 SHA-256 над каноническими байтами запроса."""
    try:
        signature = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
        material = f"POST\n{path}\n{request_id}\n{hashlib.sha256(body).hexdigest()}".encode()
        key.verify(signature, material, padding.PKCS1v15(), hashes.SHA256())
    except (ValueError, TypeError, InvalidSignature):
        raise IdentityError("invalid device proof") from None


def _parse(request: Request, model: type[BaseModel]) -> BaseModel:
    """Строго разбирает уже ограниченное JSON-тело запроса."""
    try:
        return model.model_validate(request.state.payload)
    except ValidationError as exc:
        raise HTTPException(422, "invalid_request") from exc


def _require_ids(request: Request) -> str:
    """Требует канонический X-Request-ID и непустой X-Device-Proof."""
    values = request.headers.getlist("x-request-id")
    proofs = request.headers.getlist("x-device-proof")
    if len(values) != 1 or len(proofs) != 1 or not proofs[0]:
        raise HTTPException(403, "proof_required")
    try:
        return validate_request_id(values[0])
    except RuntimeProtocolError as exc:
        raise HTTPException(400, "invalid_request") from exc


def _response(
    attempt_id: UUID, state: str, *, expires_at: Any = None, data: dict | None = None,
    resend_at: Any = None, consent_version: str | None = None, start: bool = False,
) -> dict:
    """Формирует безопасный ответ состояния без одноразовых секретов."""
    result: dict[str, Any] = {"attempt_id": str(attempt_id), "state": state}
    if expires_at is not None:
        result["expires_at"] = format_rfc3339(expires_at) if hasattr(expires_at, "isoformat") else expires_at
    if start:
        result["resend_at"] = format_rfc3339(resend_at) if resend_at is not None else None
        result["consent_version"] = consent_version
    if data is not None:
        result["data"] = data
    return result


def _dummy_start(attempt_id: UUID, purpose: str) -> dict:
    """Возвращает неотличимый от успеха ответ для неизвестной или занятой попытки."""
    now = datetime.now(UTC)
    state = "password" if purpose == "add" else "contact"
    return _response(
        attempt_id,
        state,
        expires_at=now + timedelta(minutes=15),
        resend_at=None if purpose == "add" else now + timedelta(seconds=60),
        consent_version=CONSENT_VERSION if purpose == "register" else None,
        start=True,
    )


async def _attempt_row(store: UserStore, attempt_id: UUID) -> Any:
    """Читает попытку без раскрытия причины отсутствия."""
    return await store.pool.fetchrow("SELECT * FROM enrollments WHERE attempt_id=$1", attempt_id)


async def _attempt_public_key(store: UserStore, row: Any) -> rsa.RSAPublicKey:
    """Восстанавливает ключ сохранённой попытки из зашифрованного CSR."""
    if not row or not row["payload_ciphertext"]:
        raise IdentityError("invalid attempt")
    payload = store.unseal(row["payload_ciphertext"], b"enrollment:" + row["attempt_id"].bytes + row["csr_sha256"])
    _raw, _csr, key = decode_csr(str(payload["csr"]))
    return key


async def _devices(store: UserStore, subject: UUID) -> list[dict[str, Any]]:
    """Возвращает активные устройства владельца без признака текущего листа."""
    rows = await store.pool.fetch(
        """SELECT device_id, enrolled_at, not_after FROM devices
           WHERE subject=$1 AND revoked_at IS NULL
             AND (not_after IS NULL OR not_after>clock_timestamp())
             AND (overlap_until IS NULL OR overlap_until>clock_timestamp())
           ORDER BY enrolled_at, device_id""",
        subject,
    )
    return [
        {
            "device_id": str(row["device_id"]),
            "current": False,
            "created_at": format_rfc3339(row["enrolled_at"]),
            "not_after": format_rfc3339(row["not_after"]) if row["not_after"] else None,
        }
        for row in rows
    ]


async def _has_mfa(store: UserStore, subject: UUID | None) -> bool:
    """Проверяет наличие активированного фактора владельца."""
    if subject is None:
        return False
    return bool(await store.pool.fetchval(
        "SELECT 1 FROM factors WHERE subject=$1 AND activated_at IS NOT NULL AND revoked_at IS NULL LIMIT 1",
        subject,
    ))


def _bound_body(attempt_id: UUID, device_id: UUID, certificate: bytes, fingerprint: bytes, not_after: datetime) -> dict:
    """Собирает ответ привязанного листа без выдачи токенов."""
    return {
        "attempt_id": str(attempt_id),
        "state": "bound",
        "device_id": str(device_id),
        "certificate": base64.urlsafe_b64encode(certificate).decode().rstrip("="),
        "fingerprint": fingerprint.hex(),
        "not_after": format_rfc3339(not_after),
    }


async def finish_issuance(request: Request, attempt_id: UUID, request_id: str) -> tuple[int, dict]:
    """Вызывает подписанта после допуска, записывает квитанцию и привязывает лист одной транзакцией."""
    store: UserStore = request.app.state.user_store
    settings = request.app.state.settings
    row = await store.pool.fetchrow("SELECT * FROM enrollments WHERE attempt_id=$1", attempt_id)
    if not row:
        raise IdentityError("invalid attempt")
    if row["state"] == "bound":
        receipt = await store.pool.fetchrow(
            """SELECT r.certificate, r.fingerprint, r.not_after, d.device_id
               FROM issuance_receipts r JOIN devices d ON d.fingerprint=r.fingerprint
               WHERE r.attempt_id=$1""",
            attempt_id,
        )
        if not receipt:
            raise IdentityError("invalid attempt")
        return 200, _bound_body(
            attempt_id, receipt["device_id"], receipt["certificate"], receipt["fingerprint"], receipt["not_after"],
        )
    if row["state"] != "issuing":
        raise IdentityError("invalid admission")
    payload = store.unseal(row["payload_ciphertext"], b"enrollment:" + attempt_id.bytes + row["csr_sha256"])
    admission = await store.pool.fetchrow("SELECT * FROM issuance_admissions WHERE attempt_id=$1", attempt_id)
    if not admission:
        raise IdentityError("invalid admission")
    secret = getattr(settings, "signer_secret", None)
    socket_path = getattr(settings, "signer_socket", None)
    if not secret or not socket_path:
        raise IssuerUnavailable
    client = SignerClient(str(socket_path), str(secret))
    issue_body = {
        "attempt_id": str(attempt_id),
        "csr": payload["csr"],
        "csr_sha256": row["csr_sha256"].hex(),
        "expires_at": format_rfc3339(admission["expires_at"]),
    }
    status_code, data = await client.issue(issue_body, request_id)
    if status_code == 0:
        status_code, data = await client.status(
            {"attempt_id": str(attempt_id), "csr_sha256": row["csr_sha256"].hex()}, request_id,
        )
        if status_code == 404:
            status_code, data = await client.issue(issue_body, request_id)
    if status_code == 202:
        return 202, {"attempt_id": str(attempt_id), "state": "issuing"}
    if status_code != 200 or not data:
        raise IssuerUnavailable
    try:
        der = base64.urlsafe_b64decode(data["certificate"] + "=" * (-len(data["certificate"]) % 4))
        fingerprint = verify_device_certificate(der, settings.trusted_issuers)
        not_after = datetime.fromisoformat(str(data["not_after"]).replace("Z", "+00:00"))
    except (KeyError, ValueError, IdentityError, TypeError):
        raise IssuerUnavailable from None
    if fingerprint.hex() != data.get("fingerprint") or data.get("csr_sha256") != row["csr_sha256"].hex():
        raise IssuerUnavailable
    async with store.pool.acquire() as db, db.transaction():
        tx = IdentityTransaction(store, db)
        current = await tx.attempt(attempt_id, row["csr_sha256"])
        await tx.record_leaf(attempt_id, row["csr_sha256"], der, not_after)
        subject = current["subject"]
        admission_payload = store.unseal(
            admission["payload_ciphertext"],
            b"admission:" + attempt_id.bytes + admission["request_id"].bytes,
        ) if admission["payload_ciphertext"] else {}
        if admission["mode"] == "first":
            subject = UUID(admission_payload["subject"])
            if not await db.fetchval("SELECT 1 FROM profiles WHERE subject=$1", subject):
                salt = bytes.fromhex(admission_payload["password_salt"])
                digest = bytes.fromhex(admission_payload["password_hash"])
                login_value = str(payload.get("login", ""))
                await db.execute(
                    """INSERT INTO profiles(subject,login_hash,password_salt,password_hash,profile_ciphertext,
                           login_ciphertext,consent_version,consent_at)
                       VALUES($1,$2,$3,$4,$5,$6,$7,clock_timestamp())""",
                    subject,
                    current["login_hash"],
                    salt,
                    digest,
                    store.seal({}, b"profile:" + subject.bytes),
                    store.seal({"login": login_value.strip().casefold()}, b"login:" + subject.bytes),
                    admission_payload["consent_version"],
                )
                contact = payload["contact"]
                await tx.verified_contact(subject, contact["channel"], contact["value"])
                await db.execute(
                    "UPDATE enrollments SET subject=$2,security_version=1 WHERE attempt_id=$1",
                    attempt_id,
                    subject,
                )
        device_id = await tx.bind(attempt_id, row["csr_sha256"], subject)
    return 200, _bound_body(attempt_id, device_id, der, fingerprint, not_after)


async def complete_renewal(request: Request, attempt_id: UUID, csr: str, request_id: str) -> tuple[int, dict]:
    """Фиксирует допуск продления, вызывает подписанта и сохраняет прежний лист до нового входа."""
    store: UserStore = request.app.state.user_store
    raw, _parsed, key = decode_csr(csr)
    from .mobile import current_context

    context = await current_context(request)
    async with store.pool.acquire() as db, db.transaction():
        tx = IdentityTransaction(store, db)
        existing = await db.fetchrow("SELECT * FROM enrollments WHERE attempt_id=$1", attempt_id)
        if existing is None:
            await tx.start(
                attempt_id, "renew", b"", hashlib.sha256(raw).digest(),
                hashlib.sha256(
                    key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo),
                ).digest(),
                {"csr": csr},
                subject=context.subject, version=context.security_version, source=context.fingerprint,
            )
        row = await tx.attempt(attempt_id, hashlib.sha256(raw).digest())
        if row["purpose"] != "renew" or row["subject"] != context.subject:
            raise IdentityError("invalid renewal")
        if row["state"] == "ready":
            await tx.admit(attempt_id, row["csr_sha256"], UUID(request_id), "renew", {})
    return await finish_issuance(request, attempt_id, request_id)


def create_enroll_app() -> FastAPI:
    """Создаёт приложение только с четырьмя маршрутами самостоятельного подключения."""

    @asynccontextmanager
    async def lifespan(_application: FastAPI) -> AsyncIterator[None]:
        """Оставляет состояние родительского процесса без собственного пула."""
        yield

    server = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
    server.include_router(router)

    @server.middleware("http")
    async def validate(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        """Ограничивает enroll API и скрывает причины отказа до подтверждения личности."""
        parent = getattr(request.app.state, "parent", None)
        if parent is not None:
            request.app.state.settings = parent.state.settings
            request.app.state.user_store = parent.state.user_store
            request.app.state.sessions = parent.state.sessions
        if not hasattr(request.app.state, "settings"):
            return Response(status_code=503)
        if request.scope["path"] not in {
            "/enroll/v1/start", "/enroll/v1/verify", "/enroll/v1/complete", "/enroll/v1/recover",
        }:
            return Response(status_code=404)
        try:
            from .app import _bounded_request

            async with asyncio.timeout(5):
                await _bounded_request(request, request.app.state.settings.max_body_bytes)
        except TimeoutError:
            return Response(status_code=408)
        except OverflowError:
            return Response(status_code=413)
        except (ValueError, RecursionError):
            return Response(status_code=400)
        try:
            response = await call_next(request)
        except HTTPException as exc:
            detail = exc.detail if isinstance(exc.detail, str) else "invalid_request"
            response = JSONResponse({"detail": detail}, status_code=exc.status_code)
        except IssuerUnavailable:
            response = JSONResponse({"detail": "issuer_unavailable"}, status_code=503)
        except Throttled as exc:
            retry = exc.args[0] if exc.args else 60
            response = JSONResponse({"detail": "rate_limited"}, status_code=429)
            response.headers["Retry-After"] = str(int(retry))
        except IdentityError as exc:
            reason = str(exc)
            if "expired" in reason:
                response = JSONResponse({"detail": "expired"}, status_code=410)
            elif reason in {"request_conflict", "secret_already_issued"}:
                response = JSONResponse({"detail": reason}, status_code=409)
            else:
                response = JSONResponse({"detail": "invalid_proof"}, status_code=401)
        response.headers["Cache-Control"] = "no-store"
        return response

    return server


router = APIRouter(prefix="/enroll/v1")


@router.post("/start", status_code=202)
async def start(request: Request) -> dict:
    """Регистрирует попытку и ставит контактный код в зашифрованный outbox."""
    details = _parse(request, StartRequest)
    attempt = UUID(details.attempt_id)
    raw, _csr, key = decode_csr(details.csr)
    request_id = _require_ids(request)
    verify_device_proof(key, "/enroll/v1/start", request_id, request.state.raw_body, request.headers["x-device-proof"])
    if details.purpose in ("register", "recover") and details.contact is None:
        raise HTTPException(422, "invalid_request")
    if details.purpose == "add" and details.contact is not None:
        raise HTTPException(422, "invalid_request")
    store: UserStore = request.app.state.user_store
    login_hash = login_identifier(details.login)
    contact_hash = None
    contact_value = None
    if details.contact is not None:
        try:
            contact_value = normalize_contact(details.contact.channel, details.contact.value)
        except ValueError as exc:
            raise HTTPException(422, "invalid_request") from exc
        contact_hash = store.digest("contact:" + details.contact.channel, contact_value.encode())
    buckets = {
        "ip": request.headers.get("x-real-ip", "unknown").encode(),
        "login": login_hash,
        "key": hashlib.sha256(raw).digest(),
    }
    if contact_hash:
        buckets["contact"] = contact_hash
    await store.throttle(buckets, _ENROLL_LIMIT, _ENROLL_WINDOW)
    request_hash = request_digest("POST", "/enroll/v1/start", request.state.raw_body, hashlib.sha256(raw).digest())
    subject = None
    version = None
    decoy = False
    if details.purpose == "register":
        taken = await store.pool.fetchval(
            """SELECT EXISTS(SELECT FROM profiles WHERE login_hash=$1)
               OR EXISTS(SELECT FROM verified_contacts WHERE contact_hash=$2)""",
            login_hash,
            contact_hash,
        )
        decoy = bool(taken)
    else:
        row = await store.pool.fetchrow("SELECT subject,security_version FROM profiles WHERE login_hash=$1", login_hash)
        if row:
            subject, version = row["subject"], row["security_version"]
        else:
            decoy = True
        if details.purpose == "recover" and not decoy:
            matched = await store.pool.fetchval(
                "SELECT 1 FROM verified_contacts WHERE subject=$1 AND contact_hash=$2",
                subject,
                contact_hash,
            )
            decoy = not bool(matched)
    async with store.pool.acquire() as db, db.transaction():
        tx = IdentityTransaction(store, db)
        cached = await tx.request(UUID(request_id), request_hash)
        if cached is not None:
            return cached["body"]
        existing = await db.fetchrow("SELECT * FROM enrollments WHERE attempt_id=$1", attempt)
        if existing:
            if existing["csr_sha256"] != hashlib.sha256(raw).digest() or existing["purpose"] != details.purpose:
                raise IdentityError("request_conflict")
            body = _response(
                attempt, existing["state"] if not existing["is_decoy"] else (
                    "password" if details.purpose == "add" else "contact"
                ),
                expires_at=existing["expires_at"],
                resend_at=existing["resend_at"],
                consent_version=CONSENT_VERSION if details.purpose == "register" else None,
                start=True,
            )
            await tx.finish_request(UUID(request_id), request_hash, {"status": 202, "body": body})
            return body
        try:
            await tx.start(
                attempt, details.purpose, login_hash, hashlib.sha256(raw).digest(),
                hashlib.sha256(
                    key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo),
                ).digest(),
                {
                    "login": details.login,
                    "csr": details.csr,
                    "contact": None if details.contact is None else {
                        "channel": details.contact.channel, "value": contact_value,
                    },
                },
                subject=None if decoy else subject,
                version=None if decoy else version,
                contact_hash=contact_hash,
                decoy=decoy,
            )
        except Exception as exc:
            if getattr(exc, "sqlstate", None) not in {"23505"}:
                raise
            body = _dummy_start(attempt, details.purpose)
            await tx.finish_request(UUID(request_id), request_hash, {"status": 202, "body": body})
            return body
        row = await db.fetchrow("SELECT * FROM enrollments WHERE attempt_id=$1", attempt)
        if details.contact is not None and not decoy and row["state"] == "contact":
            scope = ProofScope(
                details.purpose, subject, version, attempt, hashlib.sha256(raw).digest(), contact_hash=contact_hash,
            )
            await enqueue_contact_challenge(tx, scope, details.contact.channel, contact_value)
            row = await db.fetchrow("SELECT * FROM enrollments WHERE attempt_id=$1", attempt)
        body = _response(
            attempt,
            "password" if details.purpose == "add" else "contact",
            expires_at=row["expires_at"],
            resend_at=row["resend_at"] if details.purpose != "add" else None,
            consent_version=CONSENT_VERSION if details.purpose == "register" else None,
            start=True,
        )
        if decoy:
            body = _dummy_start(attempt, details.purpose)
            body["expires_at"] = format_rfc3339(row["expires_at"])
        await tx.finish_request(UUID(request_id), request_hash, {"status": 202, "body": body})
    return body


@router.post("/verify")
async def verify(request: Request) -> dict:
    """Проверяет доказательство попытки и переводит её к следующему состоянию."""
    details = _parse(request, VerifyRequest)
    attempt = UUID(details.attempt_id)
    request_id = _require_ids(request)
    store: UserStore = request.app.state.user_store
    row = await _attempt_row(store, attempt)
    if not row or row["is_decoy"] or not row["payload_ciphertext"]:
        dummy_state = "password" if row and row["purpose"] == "add" else "contact"
        return _response(attempt, dummy_state, expires_at=row["expires_at"] if row else None, data={})
    key = await _attempt_public_key(store, row)
    verify_device_proof(key, "/enroll/v1/verify", request_id, request.state.raw_body, request.headers["x-device-proof"])
    proof = details.proof
    kind = proof.get("kind")
    request_hash = request_digest(
        "POST", "/enroll/v1/verify", request.state.raw_body, row["csr_sha256"],
    )
    webauthn = getattr(request.app.state.sessions, "webauthn", WebAuthnConfig.from_env())
    async with store.pool.acquire() as db, db.transaction():
        tx = IdentityTransaction(store, db)
        cached = await tx.request(UUID(request_id), request_hash)
        if cached is not None:
            return cached["body"]
        current = await tx.attempt(attempt, row["csr_sha256"])
        data: dict[str, Any] = {}
        if kind == "contact":
            if current["state"] != "contact" or not isinstance(proof.get("code"), str):
                raise IdentityError("invalid_proof")
            challenge = await db.fetchrow(
                """SELECT challenge_id FROM challenges WHERE attempt_id=$1 AND purpose=$2
                   AND consumed_at IS NULL AND cancelled_at IS NULL ORDER BY created_at DESC LIMIT 1""",
                attempt, current["purpose"],
            )
            if not challenge:
                raise IdentityError("invalid challenge")
            scope = ProofScope(
                current["purpose"], current["subject"], current["security_version"], attempt, current["csr_sha256"],
                contact_hash=current["contact_hash"],
            )
            if await tx.consume(challenge["challenge_id"], scope, code=proof["code"]) is None:
                raise IdentityError("invalid_proof")
            if current["purpose"] == "register":
                target = "ready"
            elif await _has_mfa(store, current["subject"]):
                target = "factor"
            else:
                target = "ready"
            await tx.advance(attempt, current["csr_sha256"], "contact", target)
        elif kind == "password":
            if (
                current["purpose"] != "add" or current["state"] != "password"
                or not isinstance(proof.get("password"), str)
            ):
                raise IdentityError("invalid_proof")
            profile = await db.fetchrow(
                "SELECT password_salt, password_hash FROM profiles WHERE subject=$1", current["subject"],
            )
            digest = password_hash(proof["password"], profile["password_salt"]) if profile else secrets.token_bytes(32)
            if not profile or not hmac.compare_digest(digest, profile["password_hash"]):
                raise IdentityError("invalid_proof")
            target = "factor" if await _has_mfa(store, current["subject"]) else "ready"
            await tx.advance(attempt, current["csr_sha256"], "password", target)
        elif kind in {"totp", "passkey", "backup"}:
            if current["state"] != "factor":
                raise IdentityError("invalid_proof")
            if current["purpose"] == "recover":
                await verify_recovery_factor(tx, attempt, current["csr_sha256"], proof, webauthn)
            elif kind == "backup":
                raise IdentityError("invalid_proof")
            else:
                ok = await verify_enrolled_factor(db, store, current["subject"], proof, webauthn)
                if not ok:
                    raise IdentityError("invalid_proof")
                await tx.advance(attempt, current["csr_sha256"], "factor", "ready")
        elif kind == "setup":
            method = proof.get("method")
            if method not in {"totp", "passkey"}:
                raise HTTPException(422, "invalid_request")
            label = "user"
            encrypted = await db.fetchval("SELECT login_ciphertext FROM profiles WHERE subject=$1", current["subject"])
            if encrypted:
                label = store.unseal(encrypted, b"login:" + current["subject"].bytes)["login"]
            setup = await start_recovery_replacement_setup(
                tx, attempt, current["csr_sha256"], method, webauthn, label,
            )
            data = {
                "setup_id": str(setup["setup_id"]),
                "method": setup["method"],
                "expires_at": format_rfc3339(setup["expires_at"]),
            }
            if "uri" in setup:
                data["uri"] = setup["uri"]
            if "options" in setup:
                data["options"] = setup["options"]
        elif kind == "activate":
            setup_id = UUID(str(proof.get("setup_id")))
            activated = await activate_recovery_replacement_setup(
                tx, attempt, current["csr_sha256"], setup_id,
                code=proof.get("code"), credential=proof.get("credential"), webauthn=webauthn,
            )
            if activated is None:
                raise IdentityError("invalid_proof")
            data = {
                "set_id": str(activated["set_id"]),
                "codes": activated["codes"],
                "verify_number": activated["verify_number"],
                "expires_at": format_rfc3339(activated["expires_at"]),
            }
        elif kind == "confirm":
            ok = await confirm_recovery_backup_set(
                tx, attempt, current["csr_sha256"], UUID(str(proof.get("set_id"))),
                int(proof.get("number")), str(proof.get("code")),
            )
            if not ok:
                raise IdentityError("invalid_proof")
        elif kind == "restart_setup":
            await restart_recovery_setup(tx, attempt, current["csr_sha256"])
        else:
            raise HTTPException(422, "invalid_request")
        updated = await db.fetchrow(
            "SELECT state,expires_at,subject,purpose FROM enrollments WHERE attempt_id=$1", attempt,
        )
        if updated["state"] == "factor":
            if updated["purpose"] == "recover":
                methods, options, _challenge = await build_recovery_factor_options(
                    db, store, updated["subject"], webauthn,
                )
            else:
                methods, options, _challenge = await active_factor_methods(
                    db, store, updated["subject"], webauthn,
                )
            data = {"methods": methods}
            if options is not None:
                data["options"] = options
        elif updated["state"] == "ready":
            data = {"devices": await _devices(store, updated["subject"])} if updated["subject"] else {}
        body = _response(attempt, updated["state"], expires_at=updated["expires_at"], data=data)
        secret = kind in {"setup", "activate"}
        await tx.finish_request(UUID(request_id), request_hash, None if secret else {"status": 200, "body": body})
    return body


@router.post("/complete")
async def complete(request: Request) -> JSONResponse:
    """Фиксирует допуск до подписанта и возвращает issuing либо bound без bearer-токена."""
    details = _parse(request, CompleteRequest)
    attempt = UUID(details.attempt_id)
    request_id = _require_ids(request)
    store: UserStore = request.app.state.user_store
    row = await _attempt_row(store, attempt)
    if not row or row["is_decoy"] or not row["payload_ciphertext"]:
        raise IdentityError("invalid admission")
    key = await _attempt_public_key(store, row)
    verify_device_proof(
        key, "/enroll/v1/complete", request_id, request.state.raw_body, request.headers["x-device-proof"],
    )
    request_hash = request_digest("POST", "/enroll/v1/complete", request.state.raw_body, row["csr_sha256"])
    async with store.pool.acquire() as db, db.transaction():
        tx = IdentityTransaction(store, db)
        cached = await tx.request(UUID(request_id), request_hash)
        if cached is not None:
            return JSONResponse(cached["body"], status_code=int(cached["status"]))
        current = await tx.attempt(attempt, row["csr_sha256"])
        if current["state"] == "issuing":
            await tx.finish_request(
                UUID(request_id), request_hash,
                {"status": 202, "body": {"attempt_id": str(attempt), "state": "issuing"}},
            )
        elif current["state"] != "ready":
            raise IdentityError("invalid admission")
        else:
            payload: dict[str, Any] = {}
            password_material = None
            if details.mode == "first":
                if (
                    details.consent is not True or details.consent_version != CONSENT_VERSION
                    or not details.new_password
                ):
                    raise HTTPException(422, "invalid_request")
                salt = secrets.token_bytes(16)
                digest = password_hash(details.new_password, salt)
                payload = {
                    "subject": str(uuid4()),
                    "password_salt": salt.hex(),
                    "password_hash": digest.hex(),
                    "consent_version": details.consent_version,
                }
            elif details.mode == "recover":
                if not details.new_password:
                    raise HTTPException(422, "invalid_request")
                salt = secrets.token_bytes(16)
                digest = password_hash(details.new_password, salt)
                password_material = (salt, digest)
            elif details.mode == "replace" and not details.replace_device_id:
                raise HTTPException(422, "invalid_request")
            await tx.admit(
                attempt, current["csr_sha256"], UUID(request_id), details.mode, payload,
                UUID(details.replace_device_id) if details.replace_device_id else None,
                new_password=password_material,
            )
            await tx.finish_request(
                UUID(request_id), request_hash,
                {"status": 202, "body": {"attempt_id": str(attempt), "state": "issuing"}},
            )
    status, body = await finish_issuance(request, attempt, request_id)
    return JSONResponse(body, status_code=status)


@router.post("/recover")
async def recover(request: Request) -> dict:
    """Возвращает безопасный статус, повторяет код или отменяет попытку до допуска."""
    details = _parse(request, RecoverRequest)
    attempt = UUID(details.attempt_id)
    request_id = _require_ids(request)
    store: UserStore = request.app.state.user_store
    row = await _attempt_row(store, attempt)
    if not row:
        raise HTTPException(404, "not_found")
    if row["payload_ciphertext"]:
        key = await _attempt_public_key(store, row)
        verify_device_proof(
            key, "/enroll/v1/recover", request_id, request.state.raw_body, request.headers["x-device-proof"],
        )
    elif details.action != "status":
        raise IdentityError("invalid_proof")
    request_hash = request_digest(
        "POST", "/enroll/v1/recover", request.state.raw_body, row["csr_sha256"] or b"",
    )
    if details.action == "cancel":
        if row["state"] in {"issuing", "bound"}:
            raise IdentityError("invalid admission")
        async with store.pool.acquire() as db, db.transaction():
            tx = IdentityTransaction(store, db)
            cached = await tx.request(UUID(request_id), request_hash)
            if cached is not None:
                return cached["body"]
            await db.execute(
                """UPDATE enrollments SET state='cancelled', payload_ciphertext=NULL
                   WHERE attempt_id=$1 AND state NOT IN ('issuing','bound')""",
                attempt,
            )
            await db.execute(
                """UPDATE challenges SET cancelled_at=clock_timestamp(), payload_ciphertext=NULL
                   WHERE attempt_id=$1 AND consumed_at IS NULL AND cancelled_at IS NULL""",
                attempt,
            )
            body = {"attempt_id": str(attempt), "state": "cancelled"}
            await tx.finish_request(UUID(request_id), request_hash, {"status": 200, "body": body})
        return body
    if details.action == "resend":
        if row["is_decoy"] or row["state"] != "contact" or not row["payload_ciphertext"]:
            return _response(attempt, "contact", expires_at=row["expires_at"], data={})
        payload = store.unseal(row["payload_ciphertext"], b"enrollment:" + attempt.bytes + row["csr_sha256"])
        contact = payload.get("contact") or {}
        async with store.pool.acquire() as db, db.transaction():
            tx = IdentityTransaction(store, db)
            cached = await tx.request(UUID(request_id), request_hash)
            if cached is not None:
                return cached["body"]
            scope = ProofScope(
                row["purpose"], row["subject"], row["security_version"], attempt, row["csr_sha256"],
                contact_hash=row["contact_hash"],
            )
            await enqueue_contact_challenge(tx, scope, contact["channel"], contact["value"])
            updated = await db.fetchrow("SELECT expires_at, resend_at FROM enrollments WHERE attempt_id=$1", attempt)
            body = _response(
                attempt, "contact", expires_at=updated["expires_at"],
                resend_at=updated["resend_at"], consent_version=None, start=True,
            )
            await tx.finish_request(UUID(request_id), request_hash, {"status": 202, "body": body})
        return JSONResponse(body, status_code=202)
    if row["state"] in {"issuing", "bound"}:
        _status, body = await finish_issuance(request, attempt, request_id)
        return body
    data: dict[str, Any] = {}
    if row["state"] in {"setup", "backup_pending"}:
        pending = await store.pool.fetchrow(
            """SELECT challenge_id, expires_at FROM challenges
               WHERE attempt_id=$1 AND purpose=$2 AND cancelled_at IS NULL
               ORDER BY created_at DESC LIMIT 1""",
            attempt, "setup" if row["state"] == "setup" else "backup",
        )
        if pending:
            key_name = "setup_id" if row["state"] == "setup" else "set_id"
            data = {key_name: str(pending["challenge_id"]), "expires_at": format_rfc3339(pending["expires_at"])}
    elif row["state"] == "ready" and row["subject"]:
        data = {"devices": await _devices(store, row["subject"])}
    elif row["state"] == "factor" and row["subject"]:
        webauthn = getattr(request.app.state.sessions, "webauthn", WebAuthnConfig.from_env())
        async with store.pool.acquire() as db:
            if row["purpose"] == "recover":
                methods, options, _challenge = await build_recovery_factor_options(
                    db, store, row["subject"], webauthn,
                )
            else:
                methods, options, _challenge = await active_factor_methods(db, store, row["subject"], webauthn)
        data = {"methods": methods}
        if options is not None:
            data["options"] = options
    state = row["state"] if not row["is_decoy"] else "contact"
    return _response(attempt, state, expires_at=row["expires_at"], data=data)
