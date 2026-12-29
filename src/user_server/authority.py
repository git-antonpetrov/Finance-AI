"""Фиксирует запреты до сетевого вызова и активирует сверенные полномочия."""

from datetime import UTC, datetime
from decimal import Decimal
from hashlib import sha256
from uuid import UUID

import asyncpg
import httpx

from src.common.wire.connector import Identifier, Revision, canonical_json, decode_json
from src.common.wire.user_issuer import Amount, Record, Scope

from . import entitlements
from .runtime_client import OWNER_ROUTES, RuntimeClient
from .storage import UserStore


class Grant(Scope):
    """Хранит полную версию условий из списка владельца."""

    grant_version: Revision = 1
    valid_from: str
    expires_at: str
    per_operation: Amount
    per_day: Amount
    per_month: Amount


class Stop(Record):
    """Останавливает пересечение указанных областей."""

    stop_id: Identifier
    action: Identifier | None = None
    agent_id: Identifier | None = None
    active: bool


class Revoke(Record):
    """Окончательно отзывает одно полномочие."""

    grant_id: Identifier


_COMMANDS = {"/v1/authority/grants": Grant, "/v1/authority/stop": Stop, "/v1/authority/revoke": Revoke}


async def lock_owner(db: asyncpg.Connection, subject: UUID) -> None:
    """Сериализует проверки, смену тарифа и изменение полномочий владельца."""
    if not await db.fetchval("SELECT subject FROM profiles WHERE subject=$1 FOR UPDATE", subject):
        raise ValueError("unknown subject")


def _context(subject: UUID, rid: UUID) -> bytes:
    """Привязывает шифротекст к владельцу и идентификатору команды."""
    return b"authority:" + subject.bytes + rid.bytes


async def _journal(db: asyncpg.Connection, store: UserStore, subject: UUID) -> list[dict]:
    """Читает журнал подтверждённых и ожидающих команд владельца."""
    rows = await db.fetch(
        "SELECT request_id,payload_ciphertext,completed_at FROM outbox WHERE subject=$1 AND kind='authority'",
        subject,
    )
    return [
        dict(store.unseal(row["payload_ciphertext"], _context(subject, row["request_id"])),
             confirmed=row["completed_at"] is not None)
        for row in rows
    ]


async def active(db: asyncpg.Connection, store: UserStore, subject: UUID, grant_id: str, epoch: int) -> Grant:
    """Применяет запреты даже при недоступном ядре. Снятие требует подтверждения."""
    entries = await _journal(db, store, subject)
    grants = [
        Grant.model_validate(item["body"]) for item in entries
        if item["path"].endswith("/grants") and item["body"]["grant_id"] == grant_id
        and item["confirmed"] and item["epoch"] == epoch
    ]
    if not grants:
        raise ValueError("unknown grant")
    grant = grants[0]
    cleared = {
        item["body"]["stop_id"] for item in entries
        if item["confirmed"] and item["body"].get("active") is False
    }
    for item in entries:
        body = item["body"]
        if item["path"].endswith("/revoke") and body["grant_id"] == grant_id:
            raise ValueError("revoked")
        if (
            body.get("active") is True and body["stop_id"] not in cleared
            and body["action"] in (None, grant.action) and body["agent_id"] in (None, grant.agent_id)
        ):
            raise ValueError("stopped")
    now = await db.fetchval("SELECT clock_timestamp()")
    if not datetime.fromisoformat(grant.valid_from) <= now < datetime.fromisoformat(grant.expires_at):
        raise ValueError("expired")
    return grant


async def _prepare(store: UserStore, subject: UUID, rid: UUID, path: str, raw: bytes) -> dict:
    """Проверяет условия и фиксирует неизменяемый запрос под блокировкой владельца."""
    model = _COMMANDS[path].model_validate(decode_json(raw))
    body = model.model_dump()
    if isinstance(model, Grant):
        start, end = datetime.fromisoformat(model.valid_from), datetime.fromisoformat(model.expires_at)
        if (
            not start.tzinfo or not end.tzinfo or start >= end or end <= datetime.now(UTC)
            or min(map(Decimal, (model.per_operation, model.per_day, model.per_month))) <= 0
        ):
            raise ValueError("invalid grant")
    if body.get("grant_id", "").startswith("stop:"):
        raise ValueError("reserved")
    async with store.pool.acquire() as db, db.transaction():
        await lock_owner(db, subject)
        previous = await db.fetchrow("SELECT * FROM outbox WHERE request_id=$1", rid)
        if previous:
            if previous["subject"] != subject or previous["kind"] != "authority":
                raise ValueError("request conflict")
            saved = store.unseal(previous["payload_ciphertext"], _context(subject, rid))
            if saved["raw"] != raw.decode() or saved["path"] != path:
                raise ValueError("request conflict")
            return saved
        epoch = None
        if isinstance(model, Stop):
            stops = [
                item for item in await _journal(db, store, subject)
                if item["body"].get("stop_id") == model.stop_id
            ]
            if any({**item["body"], "active": model.active} != body for item in stops):
                raise ValueError("stop conflict")
            if not model.active and not any(item["confirmed"] and item["body"]["active"] for item in stops):
                raise ValueError("unconfirmed stop")
            if model.active and any(not item["body"]["active"] for item in stops):
                raise ValueError("stop already lifted")
        if isinstance(model, Grant):
            epoch = (await entitlements.current(db, store, subject))["epoch"]
            for item in await _journal(db, store, subject):
                if item["body"].get("grant_id") == model.grant_id and (
                    item["body"] != body or item["epoch"] != epoch
                ):
                    raise ValueError("grant conflict")
        entry = {"path": path, "body": body, "epoch": epoch, "raw": raw.decode()}
        await db.execute(
            """INSERT INTO outbox(request_id,subject,kind,dedup_hash,payload_ciphertext)
               VALUES ($1,$2,'authority',$3,$4)""",
            rid, subject, sha256(rid.bytes).digest(), store.seal(entry, _context(subject, rid)),
        )
        return entry


def _confirmed(entry: dict, records: list[dict]) -> bool:
    """Сравнивает условия и статус с ответом ядра без приведения типов."""
    body = entry["body"]
    if "stop_id" in body:
        expected = {k: v for k, v in body.items() if k != "active"}
        expected["revoked"] = not body["active"]
        return any(canonical_json(row) == canonical_json(expected) for row in records)
    if entry["path"].endswith("/revoke"):
        return any(row.get("grant_id") == body["grant_id"] and row.get("revoked") is True for row in records)
    expected = canonical_json({**body, "revoked": False})
    return any(canonical_json(row) == expected for row in records)


async def deliver(store: UserStore, client: RuntimeClient, subject: UUID, rid: UUID, entry: dict) -> httpx.Response:
    """Сверяет неоднозначную доставку перед повтором идемпотентной команды."""
    path, body = entry["path"], entry["body"]
    for attempt in range(2):
        result = await client.send(client.build("POST", "/v1/authority/list", b"{}", subject, "authority:read"))
        if not result.is_success:
            return result
        records = decode_json(result.content).get("records")
        if not isinstance(records, list) or not all(isinstance(row, dict) for row in records):
            raise ValueError("invalid authority records")
        if _confirmed(entry, records):
            async with store.pool.acquire() as db, db.transaction():
                await lock_owner(db, subject)
                await db.execute(
                    """UPDATE outbox SET completed_at=coalesce(completed_at,now())
                       WHERE request_id=$1 AND subject=$2 AND kind='authority'""", rid, subject,
                )
            if "stop_id" in body:
                response = {"stop_id": body["stop_id"], "active": body["active"]}
            elif path.endswith("/revoke"):
                response = {"revoked": True}
            else:
                response = {"grant_id": body["grant_id"]}
            return httpx.Response(200, json=response)
        if not attempt:
            result = await client.send(client.build(
                "POST", path, entry["raw"].encode(), subject, OWNER_ROUTES["POST", path], str(rid),
            ))
            if not result.is_success:
                if result.status_code == 422:
                    # Отклонённая команда не должна примениться к будущему состоянию.
                    await store.pool.execute(
                        "UPDATE outbox SET next_attempt_at='infinity' WHERE request_id=$1", rid,
                    )
                return result
    return httpx.Response(503)


async def mutate(
    store: UserStore, client: RuntimeClient, subject: UUID, rid: UUID, path: str, raw: bytes,
) -> httpx.Response:
    """Сохраняет точную команду до сетевого вызова."""
    entry = await _prepare(store, subject, rid, path, raw)
    return await deliver(store, client, subject, rid, entry)


async def reconcile(store: UserStore, client: RuntimeClient) -> bool:
    """Повторяет неподтверждённые команды после перезапуска."""
    rows = await store.pool.fetch(
        """UPDATE outbox SET attempts=attempts+1,next_attempt_at=now()+interval '30 seconds'
           WHERE request_id IN (SELECT request_id FROM outbox WHERE kind='authority'
           AND completed_at IS NULL AND next_attempt_at<=now() ORDER BY next_attempt_at LIMIT 32
           FOR UPDATE SKIP LOCKED) RETURNING subject,request_id,payload_ciphertext"""
    )
    success = True
    for row in rows:
        subject, rid = row["subject"], row["request_id"]
        entry = store.unseal(row["payload_ciphertext"], _context(subject, rid))
        try:
            result = await deliver(store, client, subject, rid, entry)
            success &= result.is_success
        except (ValueError, httpx.HTTPError, OSError):
            success = False
    return success
