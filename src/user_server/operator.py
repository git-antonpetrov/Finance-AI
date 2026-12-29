"""Выполняет закрытые команды оператора с одним объектом JSON из стандартного ввода."""

import argparse
import asyncio
from base64 import b64decode
import json
import sys
from uuid import UUID

import asyncpg
from cryptography.exceptions import InvalidSignature, InvalidTag

from . import connections, entitlements, events, evidence, storage
from .identity import verify_device_certificate
from .settings import Settings
from .storage import UserStore

_COMMANDS = ("enroll", "revoke-device", "tier", "bind", "unbind", "event", "reconcile", "approve-evidence")


def _unique(pairs: list[tuple[str, object]]) -> dict:
    """Отклоняет неоднозначные повторяющиеся поля."""
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate field")
    return value


async def execute(store: UserStore, command: str, data: dict) -> bool:
    """Исполняет только указанную команду с точным набором параметров."""
    settings = store.settings
    fields = set(data)
    if command == "reconcile" and not fields:
        return await entitlements.reconcile(store, settings)
    if command == "enroll" and fields in ({"der"}, {"der", "subject"}):
        fingerprint = verify_device_certificate(b64decode(data["der"], validate=True), settings.root)
        await store.enroll_device(fingerprint, UUID(data["subject"]) if "subject" in fields else None)
    elif command == "revoke-device" and fields == {"fingerprint"}:
        fingerprint = bytes.fromhex(data["fingerprint"])
        if len(fingerprint) != 32 or not await store.pool.fetchval(
            "SELECT true FROM devices WHERE fingerprint=$1", fingerprint,
        ):
            raise ValueError("unknown device")
        await store.revoke_device(fingerprint)
    elif command == "bind" and fields == {"subject", "provider", "connection_id", "public_key"}:
        await connections.bind(
            store, UUID(data["subject"]), data["provider"], data["connection_id"], data["public_key"],
        )
    elif command == "unbind" and fields == {"subject", "provider", "connection_id"}:
        await connections.revoke(store, UUID(data["subject"]), data["provider"], data["connection_id"])
    elif command == "tier" and fields == {"subject", "tier", "modes"} and isinstance(data["tier"], str):
        rid = await entitlements.prepare(store, UUID(data["subject"]), data["tier"], data["modes"])
        return await entitlements.deliver(store, settings, rid)
    elif command == "approve-evidence":
        await evidence.approve(store, data)
    elif command == "event":
        rid = await events.ingest(store, data)
        return await entitlements.deliver(store, settings, rid)
    else:
        raise ValueError("unsupported command")
    return True


async def _run(command: str) -> bool:
    """Закрывает пул после одной команды, в том числе при ошибке проверки."""
    raw = sys.stdin.buffer.read(65537)
    if len(raw) > 65536:
        raise ValueError("oversized command")
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    if not isinstance(data, dict):
        raise ValueError("expected object")
    config = Settings.from_env()
    config.verified_proof_key()
    pool = await storage.open_pool(config)
    try:
        if await pool.fetchval("SELECT array_agg(version) FROM schema_migrations") != [1]:
            raise ValueError("unsupported user schema")
        return await execute(UserStore(pool, config), command, data)
    finally:
        await pool.close()


def main() -> int:
    """Возвращает код отказа без раскрытия тела команды или реквизитов доступа."""
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=_COMMANDS)
    args = parser.parse_args()
    try:
        return 0 if asyncio.run(_run(args.command)) else 2
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, OSError, InvalidTag, InvalidSignature,
            asyncpg.PostgresError, asyncpg.InterfaceError):
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
