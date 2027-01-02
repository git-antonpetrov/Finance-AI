"""Сохраняет выбор банков владельца без доступа к банковским сессиям."""

from typing import Literal
from uuid import UUID

import asyncpg

from . import bank_store
from .account import ACCOUNT_THROTTLE_LIMIT, ACCOUNT_THROTTLE_WINDOW
from .identity import IdentityError
from .sessions import SessionContext
from .storage import IdentityTransaction, UserStore, lock_device

Provider = Literal["tbank_web", "sber_web", "alfa_web", "vtb_web"]
Operation = Literal["list", "add", "remove", "dismiss"]
CATALOG = {
    "tbank_web": "Т-Банк",
    "sber_web": "Сбер",
    "alfa_web": "Альфа-Банк",
    "vtb_web": "ВТБ",
}


async def _apply(db: asyncpg.Connection, subject: UUID, operation: Operation, provider_id: Provider | None) -> dict:
    """Формирует ответ по текущему состоянию либо выполняет одно изменение."""
    if operation == "list":
        selected, prompt = await bank_store.inventory(db, subject)
        return {
            "banks": [
                {"provider_id": key, "label": label, "status": "saved"}
                for key, label in CATALOG.items() if key in selected
            ],
            "prompt_first_bank": prompt,
        }
    if operation == "dismiss":
        await bank_store.complete(db, subject)
        return {"prompt_first_bank": False}
    if provider_id is None or operation not in ("add", "remove"):
        raise ValueError("invalid bank operation")
    if operation == "add":
        await bank_store.add(db, subject, provider_id)
    else:
        await bank_store.remove(db, subject, provider_id)
    return {"provider_id": provider_id, "present": operation == "add"}


async def execute(
    store: UserStore, ctx: SessionContext, request_id: UUID, request_hash: bytes,
    operation: Operation, provider_id: Provider | None = None,
) -> dict:
    """Проверяет сессию под блокировкой и фиксирует результат вместе с квитанцией повтора."""
    await store.throttle(
        {"bank_device": ctx.fingerprint, "bank_owner": ctx.subject.bytes},
        ACCOUNT_THROTTLE_LIMIT, ACCOUNT_THROTTLE_WINDOW,
    )
    digest = store.digest("banks", ctx.subject.bytes + request_hash)
    async with store.pool.acquire() as db, db.transaction():
        tx = IdentityTransaction(store, db)
        cached = await tx.request(request_id, digest)
        await revalidate(tx, ctx)
        if cached is not None:
            return cached
        body = await _apply(db, ctx.subject, operation, provider_id)
        response = {"status": 200, "body": body}
        await tx.finish_request(request_id, digest, response)
        return response


LIVE_CATALOG = {**CATALOG, "tinvest_mcp": "Т-Инвестиции"}


async def revalidate(tx: IdentityTransaction, ctx: SessionContext) -> None:
    """Сверяет устройство, версию защиты и действующую пару под блокировкой."""
    db = tx.db
    if await lock_device(db, ctx.fingerprint) != ctx.subject:
        raise IdentityError("invalid device")
    await tx.owner(ctx.subject, ctx.security_version)
    if not await db.fetchval(
        """SELECT 1 FROM sessions WHERE fingerprint=$1 AND access_hash=$2 AND subject=$3
           AND security_version=$4 AND revoked_at IS NULL AND access_expires_at > clock_timestamp()
           FOR UPDATE""",
        ctx.fingerprint, ctx.access_hash, ctx.subject, ctx.security_version,
    ):
        raise IdentityError("invalid session")
