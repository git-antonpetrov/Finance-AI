"""Привязывает короткие сессии, проверку MFA и одноразовое обновление к устройству владельца."""

import asyncio
from dataclasses import dataclass
from datetime import timedelta
import hashlib
import hmac
import secrets
from typing import Any
from uuid import UUID, uuid4

import asyncpg

from . import entitlements
from .factors import WebAuthnConfig, active_factor_methods, format_rfc3339, verify_enrolled_factor
from .identity import IdentityError, login_identifier
from .settings import Settings
from .storage import (
    IdentityTransaction,
    ProofScope,
    UserStore,
    close_renewal_overlap,
    fail_locked_challenge,
    lock_device,
)


class RegistrationConflict(Exception):
    """Указывает на уже занятое имя или зарегистрированное устройство."""


class ProofRequired(Exception):
    """Указывает на необходимость проверки MFA при попытке старого входа."""


class SessionExpired(Exception):
    """Указывает на истёкший challenge подтверждения сессии."""


class RequestConflict(Exception):
    """Указывает на повтор X-Request-ID с другими параметрами."""


class SecretAlreadyIssued(Exception):
    """Указывает на повтор запроса, уже выдавшего одноразовый секрет."""


@dataclass(frozen=True, slots=True)
class SessionContext:
    """Хранит подтверждённый контекст активной сессии для операций аккаунта."""

    subject: UUID
    fingerprint: bytes
    access_hash: bytes
    security_version: int


def password_hash(password: str, salt: bytes) -> bytes:
    """Вычисляет scrypt с ограничением памяти в 256 МиБ."""
    if not 12 <= len(password) <= 512:
        raise IdentityError("invalid password")
    return hashlib.scrypt(password.encode(), salt=salt, n=131072, r=8, p=1, maxmem=256 * 1024 * 1024)


def token_hash(token: str) -> bytes:
    """Возвращает односторонний идентификатор случайного токена."""
    return hashlib.sha256(token.encode("ascii")).digest()


def request_digest(
    method: str,
    path: str,
    raw_body: bytes,
    fingerprint: bytes,
    access_hash: bytes | None = None,
) -> bytes:
    """Связывает X-Request-ID с методом, путём, точным телом, устройством и сессией."""
    material = (
        method.encode("ascii")
        + b"\0"
        + path.encode("ascii")
        + b"\0"
        + hashlib.sha256(raw_body).digest()
        + fingerprint
        + (access_hash or b"")
    )
    return hashlib.sha256(material).digest()


async def _issue(
    db: asyncpg.Connection,
    subject: UUID,
    fingerprint: bytes,
    security_version: int,
    settings: Settings,
) -> dict[str, str]:
    """Создаёт пару токенов в транзакции владельца с привязкой к текущей версии защиты."""
    await close_renewal_overlap(db, fingerprint)
    access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
    await db.execute(
        """INSERT INTO sessions(access_hash, refresh_hash, subject, fingerprint,
               access_expires_at, refresh_expires_at, security_version)
           VALUES ($1, $2, $3, $4, now() + $5::interval, now() + $6::interval, $7)""",
        token_hash(access),
        token_hash(refresh),
        subject,
        fingerprint,
        timedelta(seconds=settings.access_ttl_seconds),
        timedelta(seconds=settings.refresh_ttl_seconds),
        security_version,
    )
    return {"access_token": access, "refresh_token": refresh, "token_type": "bearer"}


def _map_receipt_error(exc: IdentityError) -> Exception:
    """Преобразует ошибки request_receipts в доменные исключения идемпотентности."""
    reason = str(exc)
    if reason == "request_conflict":
        return RequestConflict()
    if reason == "secret_already_issued":
        return SecretAlreadyIssued()
    return exc


class SessionService:
    """Управляет транзакциями регистрации, MFA-входа и обновления с ограничением параллельных scrypt."""

    def __init__(self, store: UserStore, webauthn: WebAuthnConfig | None = None) -> None:
        """Ограничивает суммарное потребление памяти процессом при проверке пароля."""
        self.store = store
        self.webauthn = webauthn or WebAuthnConfig.from_env()
        self._workers = asyncio.Semaphore(2)

    async def derive_password(self, password: str, salt: bytes) -> bytes:
        """Выполняет расчёт scrypt вне цикла событий и транзакции базы."""
        async with self._workers:
            return await asyncio.to_thread(password_hash, password, salt)

    async def _derive(self, password: str, salt: bytes) -> bytes:
        """Сохраняет внутренний псевдоним расчёта пароля."""
        return await self.derive_password(password, salt)

    async def register(
        self, fingerprint: bytes, login: str, password: str, profile: dict,
    ) -> tuple[dict[str, str], UUID]:
        """Создаёт профиль, закрепляет устройство и открывает сессию одной транзакцией."""
        await self.store.count_attempt(fingerprint)
        subject, salt = uuid4(), secrets.token_bytes(16)
        login_hash = login_identifier(login)
        digest = await self._derive(password, salt)
        encrypted = self.store.seal(profile, b"profile:" + subject.bytes)
        login_encrypted = self.store.seal({"login": login.strip().casefold()}, b"login:" + subject.bytes)
        async with self.store.pool.acquire() as db, db.transaction():
            if await lock_device(db, fingerprint) is not None:
                raise RegistrationConflict
            created = await db.fetchval(
                """INSERT INTO profiles(subject, login_hash, password_salt, password_hash, profile_ciphertext,
                       login_ciphertext)
                   VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (login_hash) DO NOTHING RETURNING subject""",
                subject,
                login_hash,
                salt,
                digest,
                encrypted,
                login_encrypted,
            )
            if created is None:
                raise RegistrationConflict
            await db.execute("UPDATE devices SET subject=$2 WHERE fingerprint=$1", fingerprint, subject)
            rid = await entitlements.seed_registration(db, self.store, subject)
            return await _issue(db, subject, fingerprint, 1, self.store.settings), rid

    async def login(self, fingerprint: bytes, login: str, password: str) -> dict[str, str]:
        """Сверяет привязку и пароль; при включённом MFA возвращает ProofRequired без токенов."""
        await self.store.count_attempt(fingerprint)
        row = await self.store.pool.fetchrow(
            """SELECT p.subject, p.password_salt, p.password_hash FROM profiles p JOIN devices d USING(subject)
               WHERE d.fingerprint=$1 AND p.login_hash=$2 AND d.revoked_at IS NULL""",
            fingerprint,
            login_identifier(login),
        )
        digest = await self._derive(password, row["password_salt"] if row else secrets.token_bytes(16))
        if not row or not hmac.compare_digest(digest, row["password_hash"]):
            raise IdentityError("invalid credentials")
        async with self.store.pool.acquire() as db, db.transaction():
            if await lock_device(db, fingerprint) != row["subject"]:
                raise IdentityError("invalid credentials")
            profile_row = await db.fetchrow(
                "SELECT password_hash, security_version FROM profiles WHERE subject=$1 FOR SHARE",
                row["subject"],
            )
            if not profile_row or not hmac.compare_digest(digest, profile_row["password_hash"]):
                raise IdentityError("invalid credentials")
            has_mfa = await db.fetchval(
                "SELECT 1 FROM factors WHERE subject=$1 AND activated_at IS NOT NULL AND revoked_at IS NULL LIMIT 1",
                row["subject"],
            )
            if has_mfa:
                raise ProofRequired
            return await _issue(db, row["subject"], fingerprint, profile_row["security_version"], self.store.settings)

    async def start_session(
        self,
        fingerprint: bytes,
        login: str,
        password: str,
        request_id: UUID,
        request_hash: bytes,
    ) -> tuple[int, dict[str, Any]]:
        """Открывает сессию без MFA либо создаёт одноразовый challenge для второго фактора."""
        login_hash = login_identifier(login)
        await self.store.throttle(
            {"session_device": fingerprint, "session_login": login_hash},
            10,
            timedelta(minutes=5),
        )
        row = await self.store.pool.fetchrow(
            """SELECT p.subject, p.password_salt, p.password_hash FROM profiles p JOIN devices d USING(subject)
               WHERE d.fingerprint=$1 AND p.login_hash=$2 AND d.revoked_at IS NULL""",
            fingerprint,
            login_hash,
        )
        digest = await self._derive(password, row["password_salt"] if row else secrets.token_bytes(16))
        async with self.store.pool.acquire() as db, db.transaction():
            tx = IdentityTransaction(self.store, db)
            try:
                cached = await tx.request(request_id, request_hash)
            except IdentityError as exc:
                raise _map_receipt_error(exc) from exc
            if cached is not None:
                return int(cached["status"]), cached["body"]
            if not row or not hmac.compare_digest(digest, row["password_hash"]):
                raise IdentityError("invalid_proof")
            if await lock_device(db, fingerprint) != row["subject"]:
                raise IdentityError("invalid_proof")
            profile_row = await db.fetchrow(
                "SELECT password_hash, security_version FROM profiles WHERE subject=$1 FOR SHARE",
                row["subject"],
            )
            if not profile_row or not hmac.compare_digest(digest, profile_row["password_hash"]):
                raise IdentityError("invalid_proof")
            subject = row["subject"]
            version = profile_row["security_version"]
            methods, options, webauthn_challenge = await active_factor_methods(db, self.store, subject, self.webauthn)
            if not methods:
                tokens = await _issue(db, subject, fingerprint, version, self.store.settings)
                await tx.finish_request(request_id, request_hash, None)
                return 200, tokens
            payload: dict[str, Any] = {"methods": methods}
            if webauthn_challenge is not None:
                payload["webauthn_challenge"] = webauthn_challenge
            scope = ProofScope("session", subject, version, fingerprint=fingerprint)
            challenge_id = await tx.challenge(scope, payload)
            expires_at = await db.fetchval("SELECT expires_at FROM challenges WHERE challenge_id=$1", challenge_id)
            body: dict[str, Any] = {
                "challenge_id": str(challenge_id),
                "methods": methods,
                "expires_at": format_rfc3339(expires_at),
            }
            if options is not None:
                body["options"] = options
            await tx.finish_request(request_id, request_hash, {"status": 202, "body": body})
            return 202, body

    async def verify_session(
        self,
        fingerprint: bytes,
        challenge_id: UUID,
        proof: dict[str, Any],
        request_id: UUID,
        request_hash: bytes,
    ) -> dict[str, str]:
        """Выдаёт пару токенов после проверки TOTP или passkey по привязанному challenge."""
        await self.store.throttle(
            {"session_verify_device": fingerprint, "session_verify_challenge": challenge_id.bytes},
            10,
            timedelta(minutes=5),
        )
        failed_challenge = False
        async with self.store.pool.acquire() as db, db.transaction():
            tx = IdentityTransaction(self.store, db)
            try:
                cached = await tx.request(request_id, request_hash)
            except IdentityError as exc:
                raise _map_receipt_error(exc) from exc
            if cached is not None:
                return cached["body"]
            subject = await lock_device(db, fingerprint)
            if subject is None:
                raise IdentityError("invalid_proof")
            version = await db.fetchval("SELECT security_version FROM profiles WHERE subject=$1 FOR SHARE", subject)
            ch = await db.fetchrow(
                "SELECT * FROM challenges WHERE challenge_id=$1 FOR UPDATE",
                challenge_id,
            )
            if (
                ch is None
                or ch["purpose"] != "session"
                or ch["subject"] != subject
                or ch["fingerprint"] != fingerprint
                or ch["security_version"] != version
                or ch["access_hash"] is not None
                or ch["consumed_at"] is not None
                or ch["cancelled_at"] is not None
                or ch["attempts"] >= 5
            ):
                raise IdentityError("invalid_proof")
            if not await db.fetchval("SELECT clock_timestamp() < $1::timestamptz", ch["expires_at"]):
                raise SessionExpired
            details = self.store.unseal(ch["payload_ciphertext"], b"challenge:" + challenge_id.bytes)
            ok = await verify_enrolled_factor(
                db,
                self.store,
                subject,
                proof,
                self.webauthn,
                expected_webauthn_challenge=details.get("webauthn_challenge"),
            )
            if not ok:
                await fail_locked_challenge(db, challenge_id)
                failed_challenge = True
            else:
                scope = ProofScope("session", subject, version, fingerprint=fingerprint)
                await tx.consume(challenge_id, scope, verified=True)
                tokens = await _issue(db, subject, fingerprint, version, self.store.settings)
                await tx.finish_request(request_id, request_hash, None)
                return tokens
        if failed_challenge:
            raise IdentityError("invalid_proof")
        raise IdentityError("invalid_proof")

    async def rotate(self, fingerprint: bytes, refresh: str) -> dict[str, str]:
        """Атомарно заменяет пару токенов с проверкой текущей версии защиты; конкурент получает 401."""
        async with self.store.pool.acquire() as db, db.transaction():
            subject = await lock_device(db, fingerprint)
            if subject is None:
                raise IdentityError("invalid session")
            version = await db.fetchval(
                "SELECT security_version FROM profiles WHERE subject=$1 FOR SHARE",
                subject,
            )
            matched = await db.fetchval(
                """UPDATE sessions SET revoked_at=clock_timestamp()
                   WHERE fingerprint=$1 AND refresh_hash=$2 AND subject=$3
                     AND security_version=$4 AND revoked_at IS NULL
                     AND refresh_expires_at > clock_timestamp()
                   RETURNING subject""",
                fingerprint,
                token_hash(refresh),
                subject,
                version,
            )
            if matched is None:
                raise IdentityError("invalid session")
            return await _issue(db, subject, fingerprint, version, self.store.settings)

    async def authenticate_context(
        self,
        fingerprint: bytes,
        token: str,
        *,
        logout: bool = False,
    ) -> SessionContext:
        """Проверяет токен, сертификат и версию защиты и возвращает полный контекст сессии."""
        access = token_hash(token)
        async with self.store.pool.acquire() as db, db.transaction():
            subject = await lock_device(db, fingerprint)
            if subject is None:
                raise IdentityError("invalid session")
            row = await db.fetchrow(
                """SELECT s.subject, s.security_version
                   FROM sessions s JOIN profiles p USING(subject)
                   WHERE s.fingerprint=$1 AND s.access_hash=$2 AND s.subject=$3
                     AND s.security_version=p.security_version
                     AND s.revoked_at IS NULL AND s.access_expires_at > clock_timestamp()""",
                fingerprint,
                access,
                subject,
            )
            if row is None:
                raise IdentityError("invalid session")
            if logout:
                await db.execute("UPDATE sessions SET revoked_at=now() WHERE access_hash=$1", access)
            return SessionContext(
                subject=row["subject"],
                fingerprint=fingerprint,
                access_hash=access,
                security_version=row["security_version"],
            )

    async def authenticate(self, fingerprint: bytes, token: str, *, logout: bool = False) -> UUID:
        """Проверяет токен с привязкой к сертификату и при выходе сразу отзывает сессию."""
        ctx = await self.authenticate_context(fingerprint, token, logout=logout)
        return ctx.subject
