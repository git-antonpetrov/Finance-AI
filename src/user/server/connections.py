"""Закрепляет ключ поставщика и подключение за единственным владельцем."""

from base64 import b64decode
import hashlib
import json
import re
from uuid import UUID

import asyncpg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .storage import UserStore


def canonical(data: object) -> bytes:
    """Формирует однозначное представление JSON для подписи и повторной доставки."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def binding_hash(provider: str, connection_id: str) -> bytes:
    """Проверяет идентификаторы ядра до построения составного ключа."""
    for value in (provider, connection_id):
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_:.\-]{1,128}", value):
            raise ValueError("invalid connection identifier")
    return hashlib.sha256(canonical([provider, connection_id])).digest()


async def binding(
    db: asyncpg.Connection, store: UserStore, subject: UUID, provider: str, connection_id: str,
) -> dict:
    """Читает активную привязку под блокировкой от одновременного отзыва."""
    index = binding_hash(provider, connection_id)
    data = await db.fetchval(
        """SELECT binding_ciphertext FROM connections
           WHERE binding_hash=$1 AND subject=$2 AND revoked_at IS NULL FOR SHARE""", index, subject,
    )
    if data is None:
        raise ValueError("unknown connection")
    return store.unseal(data, b"binding:" + subject.bytes + index)


async def bind(store: UserStore, subject: UUID, provider: str, connection_id: str, public_key: str) -> None:
    """Закрепляет ключ Ed25519 без замены владельца, смены ключа или восстановления после отзыва."""
    index = binding_hash(provider, connection_id)
    Ed25519PublicKey.from_public_bytes(b64decode(public_key, validate=True))
    data = {"provider": provider, "connection_id": connection_id, "public_key": public_key}
    encrypted = store.seal(data, b"binding:" + subject.bytes + index)
    async with store.pool.acquire() as db, db.transaction():
        await db.execute(
            """INSERT INTO connections(binding_hash, subject, binding_ciphertext)
               VALUES ($1,$2,$3) ON CONFLICT DO NOTHING""", index, subject, encrypted,
        )
        if await binding(db, store, subject, provider, connection_id) != data:
            raise ValueError("binding conflict")


async def revoke(store: UserStore, subject: UUID, provider: str, connection_id: str) -> None:
    """Необратимо закрывает подключение для новых проверок и повторной доставки."""
    result = await store.pool.execute(
        """UPDATE connections SET revoked_at=COALESCE(revoked_at,now())
           WHERE binding_hash=$1 AND subject=$2""", binding_hash(provider, connection_id), subject,
    )
    if result != "UPDATE 1":
        raise ValueError("unknown connection")
