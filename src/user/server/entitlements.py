"""Синхронизирует версии прав и доставляет проверенные события из закрытой очереди."""

import asyncio
from datetime import datetime, timedelta
import hashlib
from uuid import UUID, uuid4

import asyncpg
from cryptography.exceptions import InvalidSignature, InvalidTag
import httpx

from . import events
from .connections import canonical
from .runtime_client import RuntimeClient
from .settings import Settings
from .storage import UserStore

_KEY = hashlib.sha256(b"entitlements").digest()
_KIND = "entitlements"
_LIFETIME = timedelta(hours=24)
_RENEW = timedelta(hours=1)
_ERRORS = (
    ValueError, OSError, httpx.HTTPError, InvalidSignature, InvalidTag, asyncpg.PostgresError, asyncpg.InterfaceError,
)


async def _snapshot(db: asyncpg.Connection, store: UserStore, subject: UUID) -> dict | None:
    """Расшифровывает последнюю версию с привязкой к субъекту."""
    data = await db.fetchval(
        "SELECT payload_ciphertext FROM owner_state WHERE subject=$1 AND kind='entitlements' AND key_hash=$2",
        subject, _KEY,
    )
    return store.unseal(data, b"entitlements:" + subject.bytes) if data else None


async def current(db: asyncpg.Connection, store: UserStore, subject: UUID) -> dict:
    """Требует действующую подтверждённую версию под блокировкой профиля."""
    await db.fetchval("SELECT subject FROM profiles WHERE subject=$1 FOR SHARE", subject)
    snapshot = await _snapshot(db, store, subject)
    if not snapshot or not await db.fetchval(
        """SELECT completed_at IS NOT NULL AND clock_timestamp() < $3 FROM outbox
           WHERE request_id=$1 AND subject=$2 AND kind='entitlements'""",
        UUID(snapshot["snapshot_id"]), subject, datetime.fromisoformat(snapshot["expires_at"]),
    ):
        raise ValueError("entitlements unavailable")
    return snapshot


async def prepare(store: UserStore, subject: UUID, tier: str | None = None, modes: dict | None = None) -> UUID:
    """Создаёт Free или новую версию и сохраняет точное тело до сетевого запроса.

    Смена настроек увеличивает эпоху немедленно и закрывает старые права.
    Продление без изменений сохраняет эпоху. Повтор возвращает прежний UUID.
    """
    if tier is not None and (tier not in {"Free", "Pro", "Max", "Ultra"} or not isinstance(modes, dict)):
        raise ValueError("invalid tier")
    if modes is not None and (tier is None or any(
        not isinstance(action, str) or not action.strip() or mode not in {"disabled", "manual", "automatic"}
        for action, mode in modes.items()
    )):
        raise ValueError("invalid modes")
    async with store.pool.acquire() as db, db.transaction():
        if not await db.fetchval("SELECT subject FROM profiles WHERE subject=$1 FOR UPDATE", subject):
            raise ValueError("unknown owner")
        old = await _snapshot(db, store, subject)
        now = await db.fetchval("SELECT clock_timestamp()")
        changed = tier is not None and (not old or tier != old["tier"] or modes != old["modes"])
        if old and not changed and datetime.fromisoformat(old["expires_at"]) > now + _RENEW:
            return UUID(old["snapshot_id"])
        return await _write_snapshot(
            db, store, subject, now,
            tier if changed else old["tier"] if old else "Free",
            modes if changed else old["modes"] if old else {},
            old["version"] + 1 if old else 1,
            old["epoch"] + int(changed) if old else 1,
        )


async def seed_registration(db: asyncpg.Connection, store: UserStore, subject: UUID) -> UUID:
    """Сохраняет начальные права в транзакции вставки нового профиля."""
    now = await db.fetchval("SELECT clock_timestamp()")
    return await _write_snapshot(
        db, store, subject, now, store.settings.default_tier, store.settings.default_modes, version=1, epoch=1,
    )


async def _write_snapshot(
    db: asyncpg.Connection, store: UserStore, subject: UUID, now: datetime,
    tier: str, modes: dict, version: int, epoch: int,
) -> UUID:
    """Записывает снимок и точное тело доставки под общей блокировкой профиля."""
    rid = uuid4()
    body = {
        "snapshot_id": str(rid), "version": version, "expires_at": (now + _LIFETIME).isoformat(),
        "tier": tier,
        "modes": modes,
    }
    if len(canonical(body)) > 65536:
        raise ValueError("snapshot too large")
    snapshot = {**body, "epoch": epoch}
    await db.execute(
        """INSERT INTO owner_state(subject,kind,key_hash,version,payload_ciphertext)
           VALUES ($1,'entitlements',$2,$3,$4) ON CONFLICT(subject,kind,key_hash)
           DO UPDATE SET version=excluded.version,payload_ciphertext=excluded.payload_ciphertext""",
        subject, _KEY, version, store.seal(snapshot, b"entitlements:" + subject.bytes),
    )
    await db.execute(
        """INSERT INTO outbox(request_id,subject,kind,dedup_hash,payload_ciphertext)
           VALUES ($1,$2,'entitlements',$3,$4)""",
        rid, subject, hashlib.sha256(rid.bytes).digest(),
        store.seal(body, b"entitlements:" + subject.bytes + rid.bytes),
    )
    return rid


async def deliver(store: UserStore, settings: Settings, rid: UUID) -> bool:
    """Проверяет актуальность до отправки и отмечает доставку только по квитанции ядра."""
    try:
        async with store.pool.acquire() as db, db.transaction():
            row = await db.fetchrow(
                """SELECT subject,kind,payload_ciphertext,completed_at FROM outbox
                   WHERE request_id=$1 AND kind IN ('entitlements','event')""", rid,
            )
            if not row:
                return False
            if row["completed_at"]:
                return True
            subject, kind = row["subject"], row["kind"]
            body = store.unseal(row["payload_ciphertext"], kind.encode() + b":" + subject.bytes + rid.bytes)
            if kind == _KIND:
                snapshot = await _snapshot(db, store, subject)
                if not snapshot or snapshot["snapshot_id"] != str(rid):
                    await db.execute("UPDATE outbox SET next_attempt_at='infinity' WHERE request_id=$1", rid)
                    return False
            else:
                try:
                    body = await events.verify(db, store, subject, body)
                except (ValueError, InvalidSignature):
                    # Просроченный сигнал и отозванная привязка больше не подлежат доставке.
                    await db.execute("UPDATE outbox SET next_attempt_at='infinity' WHERE request_id=$1", rid)
                    return False
        key = settings.runtime_key
        if key is None:
            return False
        client = RuntimeClient(settings.runtime_socket, key)
        response = await client.send(client.trusted(kind, canonical(body), subject, rid))
        if response.status_code != 200:
            return False
        receipt = response.json()
        if kind == _KIND:
            if canonical(receipt) != canonical({k: body[k] for k in ("snapshot_id", "version")}):
                return False
        elif not isinstance(receipt, dict) or type(receipt.get("accepted")) is not bool:
            return False
        await store.pool.execute(
            "UPDATE outbox SET completed_at=clock_timestamp() WHERE request_id=$1 AND completed_at IS NULL", rid,
        )
        return True
    except _ERRORS:
        return False


async def reconcile(store: UserStore, settings: Settings) -> bool:
    """Восстанавливает пропущенные регистрации, продлевает права и повторяет доставку без открытой транзакции."""
    from . import authority

    success = True
    if settings.runtime_key is not None:
        success = await authority.reconcile(store, RuntimeClient(settings.runtime_socket, settings.runtime_key))
    last = None
    while True:
        owners = await store.pool.fetch(
            "SELECT subject FROM profiles WHERE $1::uuid IS NULL OR subject>$1 ORDER BY subject LIMIT 128", last,
        )
        if not owners:
            break
        for owner in owners:
            last = owner["subject"]
            try:
                await prepare(store, last)
            except _ERRORS:
                success = False
    rows = await store.pool.fetch(
        """UPDATE outbox SET attempts=attempts+1, next_attempt_at=now()+interval '30 seconds'
           WHERE request_id IN (SELECT request_id FROM outbox
               WHERE kind IN ('entitlements','event') AND completed_at IS NULL AND next_attempt_at<=now()
               ORDER BY next_attempt_at LIMIT 32 FOR UPDATE SKIP LOCKED) RETURNING request_id""",
    )
    for row in rows:
        success = await deliver(store, settings, row["request_id"]) and success
    return success


async def recover(store: UserStore, settings: Settings) -> None:
    """Возобновляет доставку при старте и после временной недоступности базы."""
    while True:
        try:
            await reconcile(store, settings)
        except _ERRORS:
            pass
        await asyncio.sleep(15)
