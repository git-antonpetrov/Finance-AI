"""Привязывает короткие сессии и одноразовое обновление к устройству владельца."""

import asyncio
from datetime import timedelta
import hashlib
import hmac
import secrets
from uuid import UUID, uuid4

import asyncpg

from .identity import IdentityError, login_identifier
from .settings import Settings
from .storage import UserStore, lock_device


def password_hash(password: str, salt: bytes) -> bytes:
    """Вычисляет scrypt с ограничением памяти в 256 МиБ."""
    if not 12 <= len(password) <= 512:
        raise IdentityError("invalid password")
    return hashlib.scrypt(password.encode(), salt=salt, n=131072, r=8, p=1, maxmem=256 * 1024 * 1024)


def token_hash(token: str) -> bytes:
    """Возвращает односторонний идентификатор случайного токена."""
    return hashlib.sha256(token.encode("ascii")).digest()


async def _issue(db: asyncpg.Connection, subject: UUID, fingerprint: bytes, settings: Settings) -> dict[str, str]:
    """Создаёт пару токенов в транзакции владельца и сохраняет только хеши."""
    access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
    await db.execute(
        """INSERT INTO sessions(access_hash, refresh_hash, subject, fingerprint, access_expires_at, refresh_expires_at)
           VALUES ($1, $2, $3, $4, now() + $5::interval, now() + $6::interval)""",
        token_hash(access), token_hash(refresh), subject, fingerprint,
        timedelta(seconds=settings.access_ttl_seconds), timedelta(seconds=settings.refresh_ttl_seconds),
    )
    return {"access_token": access, "refresh_token": refresh, "token_type": "bearer"}


class RegistrationConflict(Exception):
    """Указывает на уже занятое имя или зарегистрированное устройство."""


class SessionService:
    """Управляет транзакциями регистрации и входа с ограничением параллельных scrypt."""

    def __init__(self, store: UserStore) -> None:
        """Ограничивает суммарное потребление памяти процессом при проверке пароля."""
        self.store = store
        self._workers = asyncio.Semaphore(2)

    async def _derive(self, password: str, salt: bytes) -> bytes:
        """Выполняет расчёт вне цикла событий и транзакции базы."""
        async with self._workers:
            return await asyncio.to_thread(password_hash, password, salt)

    async def register(self, fingerprint: bytes, login: str, password: str, profile: dict) -> dict[str, str]:
        """Создаёт профиль, закрепляет устройство и открывает сессию одной транзакцией."""
        await self.store.count_attempt(fingerprint)
        subject, salt = uuid4(), secrets.token_bytes(16)
        login_hash = login_identifier(login)
        digest = await self._derive(password, salt)
        encrypted = self.store.seal(profile, b"profile:" + subject.bytes)
        async with self.store.pool.acquire() as db, db.transaction():
            if await lock_device(db, fingerprint) is not None:
                raise RegistrationConflict
            created = await db.fetchval(
                """INSERT INTO profiles(subject, login_hash, password_salt, password_hash, profile_ciphertext)
                   VALUES ($1, $2, $3, $4, $5) ON CONFLICT (login_hash) DO NOTHING RETURNING subject""",
                subject, login_hash, salt, digest, encrypted,
            )
            if created is None:
                raise RegistrationConflict
            await db.execute("UPDATE devices SET subject=$2 WHERE fingerprint=$1", fingerprint, subject)
            return await _issue(db, subject, fingerprint, self.store.settings)

    async def login(self, fingerprint: bytes, login: str, password: str) -> dict[str, str]:
        """Сверяет привязку и повторно проверяет состояние после вычисления scrypt."""
        await self.store.count_attempt(fingerprint)
        row = await self.store.pool.fetchrow(
            """SELECT p.subject, p.password_salt, p.password_hash FROM profiles p JOIN devices d USING(subject)
               WHERE d.fingerprint=$1 AND p.login_hash=$2 AND d.revoked_at IS NULL""",
            fingerprint, login_identifier(login),
        )
        digest = await self._derive(password, row["password_salt"] if row else secrets.token_bytes(16))
        if not row or not hmac.compare_digest(digest, row["password_hash"]):
            raise IdentityError("invalid credentials")
        async with self.store.pool.acquire() as db, db.transaction():
            if await lock_device(db, fingerprint) != row["subject"]:
                raise IdentityError("invalid credentials")
            current = await db.fetchval(
                "SELECT password_hash FROM profiles WHERE subject=$1 FOR SHARE", row["subject"]
            )
            if not current or not hmac.compare_digest(digest, current):
                raise IdentityError("invalid credentials")
            return await _issue(db, row["subject"], fingerprint, self.store.settings)

    async def rotate(self, fingerprint: bytes, refresh: str) -> dict[str, str]:
        """Заменяет пару токенов один раз даже при одновременном повторе."""
        async with self.store.pool.acquire() as db, db.transaction():
            await lock_device(db, fingerprint)
            subject = await db.fetchval(
                """UPDATE sessions SET revoked_at=clock_timestamp()
                   WHERE fingerprint=$1 AND refresh_hash=$2 AND revoked_at IS NULL
                     AND refresh_expires_at > clock_timestamp() RETURNING subject""",
                fingerprint, token_hash(refresh),
            )
            if subject is None:
                raise IdentityError("invalid session")
            return await _issue(db, subject, fingerprint, self.store.settings)

    async def authenticate(self, fingerprint: bytes, token: str, *, logout: bool = False) -> UUID:
        """Проверяет токен с привязкой к сертификату и при выходе сразу отзывает сессию."""
        async with self.store.pool.acquire() as db, db.transaction():
            await lock_device(db, fingerprint)
            subject = await db.fetchval(
                """SELECT subject FROM sessions WHERE fingerprint=$1 AND access_hash=$2
                   AND revoked_at IS NULL AND access_expires_at > clock_timestamp()""",
                fingerprint, token_hash(token),
            )
            if subject is None:
                raise IdentityError("invalid session")
            if logout:
                await db.execute("UPDATE sessions SET revoked_at=now() WHERE access_hash=$1", token_hash(token))
            return subject
