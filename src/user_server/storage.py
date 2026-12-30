"""Управляет пулом PostgreSQL, привязками устройств и зашифрованным состоянием."""

import json
import secrets
import ssl
from uuid import UUID

import asyncpg
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .identity import IdentityError
from .settings import Settings


class Throttled(Exception):
    """Указывает на превышение числа попыток входа."""


async def open_pool(settings: Settings) -> asyncpg.Pool:
    """Подключается только к базе пользователей с проверкой имени и цепочки TLS."""
    context = ssl.create_default_context(cafile=str(settings.ca_file))
    return await asyncpg.create_pool(
        host="postgres-db", port=5432, database="user_db", user="user_app", password=settings.password,
        ssl=context, min_size=1, max_size=12, timeout=5, command_timeout=10,
    )


class UserStore:
    """Хранит общее состояние владельцев в схеме user_service."""

    def __init__(self, pool: asyncpg.Pool, settings: Settings) -> None:
        """Связывает пул и ключ с одним экземпляром сервиса."""
        self.pool = pool
        self.settings = settings
        self._cipher = AESGCM(settings.state_key)

    def seal(self, value: dict, context: bytes) -> bytes:
        """Шифрует JSON с привязкой к назначению и субъекту."""
        raw = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
        nonce = secrets.token_bytes(12)
        return nonce + self._cipher.encrypt(nonce, raw, context)

    def unseal(self, data: bytes, context: bytes) -> dict:
        """Проверяет подлинность и привязку до разбора JSON."""
        return json.loads(self._cipher.decrypt(data[:12], data[12:], context))

    async def enroll_device(self, fingerprint: bytes, subject: UUID | None = None) -> None:
        """Регистрирует устройство по решению оператора без отмены отзыва и смены владельца."""
        async with self.pool.acquire() as db, db.transaction():
            await db.execute(
                "INSERT INTO devices(fingerprint, subject) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                fingerprint, subject,
            )
            if await lock_device(db, fingerprint) != subject:
                raise IdentityError("device ownership conflict")

    async def revoke_device(self, fingerprint: bytes) -> None:
        """Атомарно отзывает устройство и закрывает все его сессии.

        Блокировка владельца упорядочивает отзыв с выпуском и проверкой доказательств.
        """
        async with self.pool.acquire() as db, db.transaction():
            subject = await db.fetchval("SELECT subject FROM devices WHERE fingerprint=$1 FOR UPDATE", fingerprint)
            if subject is not None:
                await lock_owner(db, subject)
            await db.execute(
                "UPDATE devices SET revoked_at=now() WHERE fingerprint=$1 AND revoked_at IS NULL", fingerprint
            )
            await db.execute(
                "UPDATE sessions SET revoked_at=now() WHERE fingerprint=$1 AND revoked_at IS NULL", fingerprint
            )

    async def count_attempt(self, fingerprint: bytes) -> None:
        """Фиксирует попытку до проверки пароля в отдельной транзакции на пять минут."""
        async with self.pool.acquire() as db, db.transaction():
            await lock_device(db, fingerprint)
            attempts = await db.fetchval(
                """INSERT INTO throttles(bucket_hash, attempts, expires_at)
                   VALUES ($1, 1, now() + interval '5 minutes')
                   ON CONFLICT (bucket_hash) DO UPDATE SET
                       attempts = CASE WHEN throttles.expires_at <= now() THEN 1
                                       ELSE LEAST(throttles.attempts + 1, 11) END,
                       expires_at = CASE WHEN throttles.expires_at <= now() THEN excluded.expires_at
                                         ELSE throttles.expires_at END
                   RETURNING attempts""",
                fingerprint,
            )
        if attempts > 10:
            raise Throttled


async def lock_owner(db: asyncpg.Connection, subject: UUID) -> None:
    """Сериализует проверки, смену тарифа, изменение полномочий и отзыв устройств владельца."""
    if not await db.fetchval("SELECT subject FROM profiles WHERE subject=$1 FOR UPDATE", subject):
        raise ValueError("unknown subject")


async def lock_device(db: asyncpg.Connection, fingerprint: bytes) -> UUID | None:
    """Блокирует устройство перед сессией и возвращает привязку или отказ."""
    row = await db.fetchrow(
        "SELECT subject FROM devices WHERE fingerprint=$1 AND revoked_at IS NULL FOR UPDATE", fingerprint
    )
    if row is None:
        raise IdentityError("device not enrolled")
    return row["subject"]
