"""Проверяет подписанную поддержку операции и принадлежность счетов."""

from base64 import b64decode
from datetime import UTC, datetime
from decimal import Decimal
from hashlib import sha256
from uuid import UUID

import asyncpg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import StrictBool

from src.common.wire.connector import DriverRequestV2, Identifier, Revision, canonical_json
from src.common.wire.user_issuer import Operation, Plan, Record

from . import authority, connections, entitlements
from .storage import UserStore


class Attestation(Plan):
    """Связывает решение провайдера с точным вызовом и утверждённым планом."""

    subject: Identifier
    operation: Operation
    request: DriverRequestV2
    grant_version: Revision
    observed_at: Revision
    expires_at: Revision
    approved_plan: StrictBool
    supported: StrictBool
    automatic: StrictBool
    externally_enabled: StrictBool


class Envelope(Record):
    """Для перевода между своими счетами требует отдельную подпись получателя."""

    evidence: Attestation
    signature: str
    destination_signature: str | None = None


def timestamp(value: int) -> str:
    """Переводит секунды Unix в UTC для контракта ядра."""
    return datetime.fromtimestamp(value, UTC).isoformat()


async def verify(
    db: asyncpg.Connection, store: UserStore, subject: UUID, data: dict,
) -> tuple[Attestation, authority.Grant, dict]:
    """Повторно проверяет привязки, срок и права при каждом обращении."""
    envelope = Envelope.model_validate(data)
    proof = envelope.evidence
    operation, request = proof.operation, proof.request
    leg = operation.legs[0]
    now = (await db.fetchval("SELECT clock_timestamp()")).timestamp()
    if (
        proof.subject != str(subject) or request.client_id != proof.subject
        or not all((proof.approved_plan, proof.supported, proof.automatic, proof.externally_enabled))
        or not proof.observed_at <= now < proof.expires_at <= proof.observed_at + 300
        or operation.action != leg.action or operation.action == "balance_distribution"
        or request.mode != "delegated" or request.operation_id != operation.operation_id
        or request.provider_id != leg.source.provider or request.connection_id != leg.source.connection
        or request.arguments != leg.model_dump(exclude_none=True, exclude={
            "agent_id", "risk", "grant_id", "entitlement_version", "distribution_grant_id",
        })
    ):
        raise ValueError("invalid evidence")
    if not await db.fetchval("SELECT true FROM devices WHERE subject=$1 AND revoked_at IS NULL LIMIT 1", subject):
        raise ValueError("no active device")
    accounts = [(leg.source, envelope.signature, b"capability")]
    if leg.action == "transfer_self":
        if not leg.destination or leg.destination == leg.source or not envelope.destination_signature:
            raise ValueError("missing destination ownership")
        accounts.append((leg.destination, envelope.destination_signature, b"destination"))
    elif envelope.destination_signature is not None:
        raise ValueError("unexpected signature")
    ownership = []
    for account, signature, purpose in accounts:
        source = await connections.binding(db, store, subject, account.provider, account.connection)
        public = Ed25519PublicKey.from_public_bytes(b64decode(source["public_key"], validate=True))
        public.verify(
            b64decode(signature, validate=True), b"finance-ai:" + purpose + b":v1:" + canonical_json(data["evidence"]),
        )
        ownership.append({
            "account": account.model_dump(), "subject": proof.subject, "authenticated": True,
            "observed_at": timestamp(proof.observed_at), "expires_at": timestamp(proof.expires_at),
        })
    settings = await entitlements.current(db, store, subject)
    if (
        settings["tier"] not in ("Max", "Ultra") or settings["modes"].get(leg.action) != "automatic"
        or settings["version"] != leg.entitlement_version
    ):
        raise ValueError("automatic execution disabled")
    grant = await authority.active(db, store, subject, leg.grant_id, settings["epoch"])
    if (
        grant.grant_version != proof.grant_version
        or any(getattr(leg, key) != getattr(grant, key) for key in authority.Scope.model_fields)
        or not 0 < Decimal(leg.amount) <= min(map(Decimal, (grant.per_operation, grant.per_day, grant.per_month)))
    ):
        raise ValueError("grant mismatch")
    expiry = min(datetime.fromtimestamp(proof.expires_at, UTC), datetime.fromisoformat(settings["expires_at"]),
                 datetime.fromisoformat(grant.expires_at))
    capability = {
        "subject": proof.subject, "leg": leg.model_dump(), "expires_at": expiry.isoformat(),
        "supported": True, "automatic": True, "externally_enabled": True, "approved_plan": True, "ownership": ownership,
    }
    return proof, grant, capability


async def approve(store: UserStore, data: dict) -> None:
    """Регистрирует одобренное оператором поручение один раз без замены намерения."""
    proof = Envelope.model_validate(data).evidence
    subject = UUID(proof.subject)
    index = sha256(proof.operation.operation_id.encode()).digest()
    context = b"evidence:" + subject.bytes + index
    async with store.pool.acquire() as db, db.transaction():
        await authority.lock_owner(db, subject)
        await verify(db, store, subject, data)
        await db.execute(
            """INSERT INTO owner_state(subject,kind,key_hash,version,payload_ciphertext)
               VALUES ($1,'evidence',$2,1,$3) ON CONFLICT DO NOTHING""",
            subject, index, store.seal(data, context),
        )
        if await read(db, store, subject, proof.operation.operation_id) != data:
            raise ValueError("operation conflict")


async def read(db: asyncpg.Connection, store: UserStore, subject: UUID, operation_id: str) -> dict:
    """Извлекает неизменяемое подтверждение конкретного владельца."""
    index = sha256(operation_id.encode()).digest()
    raw = await db.fetchval(
        "SELECT payload_ciphertext FROM owner_state WHERE subject=$1 AND kind='evidence' AND key_hash=$2",
        subject, index,
    )
    if not raw:
        raise ValueError("evidence unavailable")
    return store.unseal(raw, b"evidence:" + subject.bytes + index)
