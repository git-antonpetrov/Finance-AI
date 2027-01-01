"""Выпускает доказательство одного намерения и проверяет его отзыв."""

from base64 import b64encode
from datetime import datetime, timedelta, timezone
from decimal import Decimal, localcontext
from hashlib import sha256
from uuid import UUID

import asyncpg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.common.wire.connector import DelegationClaims, DelegationProof, canonical_json, intent_digest
from src.common.wire.user_issuer import Check, Issue, Lookup, Plan

from . import authority, evidence
from .storage import UserStore


async def _charge(
    db: asyncpg.Connection, store: UserStore, subject: UUID, grant: authority.Grant, amount: str, now: datetime,
) -> None:
    """Учитывает выданные разрешения до конца периода даже при неизвестном результате."""
    day = now.astimezone(timezone(timedelta(hours=3))).date().isoformat()
    for period, limit in ((day, grant.per_day), (day[:7], grant.per_month)):
        index = sha256(f"{grant.grant_id}|{period}".encode()).digest()
        context = b"budget:" + subject.bytes + index
        raw = await db.fetchval(
            "SELECT payload_ciphertext FROM owner_state WHERE subject=$1 AND kind='budget' AND key_hash=$2",
            subject, index,
        )
        with localcontext() as ctx:
            ctx.prec = 60
            total = Decimal(store.unseal(raw, context)["total"] if raw else "0") + Decimal(amount)
            if total > Decimal(limit):
                raise ValueError("limit exceeded")
        await db.execute(
            """INSERT INTO owner_state(subject,kind,key_hash,version,payload_ciphertext)
               VALUES ($1,'budget',$2,1,$3) ON CONFLICT (subject,kind,key_hash) DO UPDATE
               SET payload_ciphertext=excluded.payload_ciphertext,version=owner_state.version+1""",
            subject, index, store.seal({"total": str(total)}, context),
        )


async def _issued(db: asyncpg.Connection, store: UserStore, subject: UUID, digest: str) -> dict | None:
    """Читает выданные утверждения по отпечатку намерения."""
    raw = await db.fetchval(
        "SELECT payload_ciphertext FROM owner_state WHERE subject=$1 AND kind='issued' AND key_hash=$2",
        subject, bytes.fromhex(digest),
    )
    return store.unseal(raw, b"issued:" + subject.bytes + bytes.fromhex(digest)) if raw else None


async def issue(store: UserStore, key: Ed25519PrivateKey, command: Lookup | Issue) -> dict:
    """Подписывает только проверенный вызов, повтор не продлевает срок."""
    lookup = isinstance(command, Lookup)
    subject = UUID(command.subject if lookup else command.request.client_id)
    operation_id = command.operation.operation_id if lookup else command.request.operation_id
    async with store.pool.acquire() as db, db.transaction():
        await authority.lock_owner(db, subject)
        data = await evidence.read(db, store, subject, operation_id)
        proof, grant, capability = await evidence.verify(db, store, subject, data)
        if any(getattr(proof, field) != getattr(command, field) for field in Plan.model_fields):
            raise ValueError("plan conflict")
        if lookup:
            if proof.operation != command.operation or proof.subject != command.subject:
                raise ValueError("operation conflict")
            return {"capability": capability}
        if (
            proof.request != command.request or grant.grant_id != command.grant_id
            or grant.grant_version != command.grant_version
        ):
            raise ValueError("request conflict")
        digest = intent_digest(command.request)
        saved = await _issued(db, store, subject, digest)
        now = await db.fetchval("SELECT clock_timestamp()")
        if saved:
            if saved["claims"]["expires_at"] <= now.timestamp():
                raise ValueError("proof expired")
            claims = DelegationClaims.model_validate(saved["claims"])
        else:
            expiry = min(int(now.timestamp()) + 60, int(datetime.fromisoformat(capability["expires_at"]).timestamp()))
            if expiry <= now.timestamp():
                raise ValueError("proof expired")
            claims = DelegationClaims(
                sub=str(subject), provider_id=grant.source.provider, connection_id=grant.source.connection,
                instrument=grant.instrument, action=grant.action, grant_id=grant.grant_id,
                grant_version=grant.grant_version, tool_id=command.request.tool_id,
                intent_digest=digest, expires_at=expiry,
            )
            await _charge(db, store, subject, grant, proof.operation.legs[0].amount, now)
            saved = {"claims": claims.model_dump(), "operation_id": operation_id}
            index = bytes.fromhex(digest)
            await db.execute(
                """INSERT INTO owner_state(subject,kind,key_hash,version,payload_ciphertext)
                   VALUES ($1,'issued',$2,1,$3)""",
                subject, index, store.seal(saved, b"issued:" + subject.bytes + index),
            )
        signature = key.sign(canonical_json(claims.model_dump()))
        return {"proof": DelegationProof(claims=claims, signature=b64encode(signature).decode()).model_dump()}


async def check(store: UserStore, command: Check) -> dict:
    """Разрешает только ранее выданные и всё ещё действующие доказательства."""
    claims = command.claims
    subject = UUID(claims.sub)
    async with store.pool.acquire() as db, db.transaction():
        await authority.lock_owner(db, subject)
        saved = await _issued(db, store, subject, claims.intent_digest)
        if not saved or saved["claims"] != claims.model_dump():
            return {"active": False}
        data = await evidence.read(db, store, subject, saved["operation_id"])
        await evidence.verify(db, store, subject, data)
        return {"active": claims.expires_at > (await db.fetchval("SELECT clock_timestamp()")).timestamp()}
