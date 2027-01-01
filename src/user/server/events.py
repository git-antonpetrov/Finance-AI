"""Проверяет подписанные сигналы поставщика перед записью в очередь ядра."""

from base64 import b64decode
import hashlib
from typing import Annotated, Literal
from uuid import UUID, uuid4

import asyncpg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field

from .connections import binding, canonical
from .storage import UserStore

Identifier = Annotated[str, Field(pattern=r"^[A-Za-z0-9_:.\-]{1,128}$")]


class ProviderEvent(BaseModel):
    """Ограничивает поля сигнала схемой входного маршрута ядра."""

    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)
    provider: Identifier
    connection_id: Identifier
    event_id: Identifier
    topic: Identifier
    value: float
    previous: float | None = None
    threshold: float | None = None
    significance: float = Field(default=0, ge=0)
    priority: int = Field(default=0, ge=0, le=2**31 - 1)
    coalesce: bool = False
    trigger: Literal["always", "change", "above", "below"] = "always"
    goal_id: Identifier | None = None


async def verify(db: asyncpg.Connection, store: UserStore, subject: UUID, envelope: dict) -> dict:
    """Проверяет подпись исходного JSON с доменом и владельцем по часам PostgreSQL."""
    if set(envelope) != {"subject", "issued_at", "event", "signature"} or envelope["subject"] != str(subject):
        raise ValueError("invalid event envelope")
    issued = envelope["issued_at"]
    if type(issued) is not int or not 0 <= (await db.fetchval("SELECT clock_timestamp()")).timestamp() - issued <= 300:
        raise ValueError("invalid event time")
    event = ProviderEvent.model_validate(envelope["event"])
    if (event.trigger == "change" or event.significance) and event.previous is None:
        raise ValueError("missing previous value")
    if (event.trigger in ("above", "below")) != (event.threshold is not None):
        raise ValueError("invalid threshold")
    source = await binding(db, store, subject, event.provider, event.connection_id)
    key = Ed25519PublicKey.from_public_bytes(b64decode(source["public_key"], validate=True))
    signed = {name: envelope[name] for name in ("subject", "issued_at", "event")}
    key.verify(b64decode(envelope["signature"], validate=True), b"finance-ai:event:v1:" + canonical(signed))
    return envelope["event"]


async def ingest(store: UserStore, envelope: dict) -> UUID:
    """Сохраняет один неизменяемый конверт для события и отклоняет конфликтующий повтор."""
    subject = UUID(envelope["subject"])
    async with store.pool.acquire() as db, db.transaction():
        event = await verify(db, store, subject, envelope)
        index = hashlib.sha256(canonical([event[k] for k in ("provider", "connection_id", "event_id")])).digest()
        rid = uuid4()
        data = store.seal(envelope, b"event:" + subject.bytes + rid.bytes)
        await db.execute(
            """INSERT INTO outbox(request_id,subject,kind,dedup_hash,payload_ciphertext)
               VALUES ($1,$2,'event',$3,$4) ON CONFLICT (subject,kind,dedup_hash) DO NOTHING""",
            rid, subject, index, data,
        )
        row = await db.fetchrow(
            """SELECT request_id,payload_ciphertext FROM outbox
               WHERE subject=$1 AND kind='event' AND dedup_hash=$2""", subject, index,
        )
        saved = store.unseal(row["payload_ciphertext"], b"event:" + subject.bytes + row["request_id"].bytes)
        if canonical(saved) != canonical(envelope):
            raise ValueError("event conflict")
        return row["request_id"]
