"""Обслуживает изолированные каналы управления, проверки допуска и публикации."""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from datetime import UTC, datetime
import socket
import struct
from typing import get_args
from uuid import UUID, uuid4

import asyncpg

from src.common.wire import provider_control as wire
from src.common.wire.connector import BANK_PROVIDERS, MAX_WIRE_BYTES, PROVIDER_KINDS

from . import bank_store
from .bank_store import LiveError
from .issuer import private_socket
from .live_settings import LiveSettings
from .storage import UserStore


def _peer(writer: asyncio.StreamWriter, config: LiveSettings) -> None:
    """Проверяет UID ядра до чтения и отправки данных."""
    sock = writer.get_extra_info("socket")
    if config.peer_uid == 10001:
        wire.verify_peer(sock)
        return
    credentials = struct.Struct("iII")
    _, uid, _ = credentials.unpack(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, credentials.size))
    if sock.family != socket.AF_UNIX or uid != config.peer_uid:
        raise PermissionError("unexpected peer")


async def command(config: LiveSettings, row: asyncpg.Record, op: str, data: dict) -> dict:
    """Выполняет один обмен без повторной передачи секретов."""
    path = config.path(row["provider_id"], "control")
    try:
        message = wire.ControlRequest(
            v=1, id=str(uuid4()), op=op, owner=str(row["subject"]), provider=row["provider_id"],
            connection=str(row["connection_id"]), generation=row["generation"], data=data,
        )
        async with asyncio.timeout(wire.TIMEOUT_SECONDS):
            config.check_socket(path)
            reader, writer = await asyncio.open_unix_connection(path, limit=MAX_WIRE_BYTES)
            try:
                _peer(writer, config)
                writer.write(wire.encode_frame(message))
                await writer.drain()
                response = wire.decode_frame(await reader.readline(), message)
            finally:
                writer.close()
    except (OSError, ValueError, RecursionError) as exc:
        raise LiveError("provider_unavailable") from exc
    if not response.ok:
        raise LiveError({
            "invalid": "stale_frame" if op == "input" else "invalid_request",
            "expired": "login_expired", "denied": "forbidden", "busy": "rate_limited",
        }.get(response.error, "provider_unavailable"))
    return response.data


async def check(store: UserStore, request: wire.ControlRequest, *, provisioning: bool = False) -> dict:
    """Разрешает исполнение только по подтверждённой действующей публикации."""
    row = await store.pool.fetchrow(
        """SELECT l.generation,l.state,l.applied_revision=e.applied_revision
                  AND e.expires_at>clock_timestamp() AS published
           FROM provider_links l JOIN provider_publication_epochs e ON e.kind=$4
           WHERE l.subject=$1 AND l.provider_id=$2 AND l.connection_id=$3
           AND (l.expires_at IS NULL OR l.expires_at>clock_timestamp())""",
        UUID(request.owner), request.provider, UUID(request.connection), PROVIDER_KINDS[request.provider],
    )
    ready = bool(row and row["state"] == "ready" and row["published"])
    pending = bool(provisioning and row and row["state"] in (
        "login_required", "verifying", "publishing", "unavailable", "ready",
    ))
    if request.op == "lookup" and (ready or pending):
        return {"generation": row["generation"]}
    if request.op != "admit":
        raise PermissionError
    phase = request.data["phase"]
    allowed = pending if phase == "provision" else ready or (pending and phase == "return")
    return {"allowed": bool(allowed and row["generation"] == request.generation)}


async def publication(store: UserStore, request: wire.PublishRequest) -> dict:
    """Читает полный снимок или подтверждает его под общей блокировкой эпохи."""
    providers = list(BANK_PROVIDERS) if request.kind == "browser" else ["tinvest_mcp"]
    async with store.pool.acquire() as db, db.transaction():
        epoch = await db.fetchrow(
            "SELECT * FROM provider_publication_epochs WHERE kind=$1 FOR UPDATE", request.kind,
        )
        if request.op == "desired":
            rows = await db.fetch(
                """SELECT subject::text AS owner,provider_id AS provider,connection_id::text AS connection,generation
                   FROM provider_links WHERE provider_id=ANY($1::text[]) AND state IN ('publishing','ready')
                   AND (expires_at IS NULL OR expires_at>clock_timestamp()) ORDER BY subject,provider_id""", providers,
            )
            return {"epoch": epoch["epoch"], "bindings": [dict(row) for row in rows]}
        data = request.data
        revision = data["revision"]
        if (data["epoch"] != epoch["epoch"] or data["expires_at"] <= datetime.now(UTC).timestamp()
                or data["expires_at"] > 253402300799 or revision < (epoch["applied_revision"] or 0)
                or (revision == epoch["applied_revision"] and (
                    data["digest"] != epoch["applied_digest"]
                    or data["expires_at"] != epoch["expires_at"].timestamp()
                ))):
            return {"accepted": False}
        if await db.fetchval(
            """SELECT 1 FROM provider_links WHERE provider_id=ANY($1::text[])
               AND state IN ('publishing','ready') AND expires_at<=clock_timestamp()""", providers,
        ):
            return {"accepted": False}
        await db.execute(
            """UPDATE provider_publication_epochs SET applied_epoch=epoch,applied_revision=$2,
               applied_digest=$3,expires_at=to_timestamp($4),updated_at=now() WHERE kind=$1""",
            request.kind, revision, data["digest"], data["expires_at"],
        )
        await db.execute(
            """UPDATE provider_links SET state='ready',applied_revision=$2,updated_at=now()
               WHERE provider_id=ANY($1::text[]) AND state IN ('publishing','ready')
               AND applied_revision IS DISTINCT FROM $2""", providers, revision,
        )
        jobs = await db.fetch(
            """UPDATE provider_jobs SET completed_at=now() WHERE kind='publish' AND completed_at IS NULL
               AND provider_id=ANY($1::text[]) RETURNING connection_id""", providers,
        )
        for job in jobs:
            await bank_store.settle(db, job["connection_id"])
        return {"accepted": True}


@asynccontextmanager
async def listeners(
    store: UserStore, config: LiveSettings, admit: Callable[[wire.ControlRequest], Awaitable[dict]],
) -> AsyncIterator[None]:
    """Открывает частные сокеты и отменяет незавершённые обмены до закрытия пула."""
    active: set[asyncio.Task] = set()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, provider: str | None) -> None:
        """Принимает одно сообщение только от назначенного участника."""
        try:
            async with asyncio.timeout(wire.TIMEOUT_SECONDS):
                _peer(writer, config)
                schema = wire.ControlRequest if provider else wire.PublishRequest
                request = wire.decode_frame(await reader.readline(), schema)
                try:
                    if provider:
                        if request.provider != provider or request.op not in ("admit", "lookup"):
                            raise PermissionError
                        data = await admit(request)
                    else:
                        data = await publication(store, request)
                    result = wire.ControlResponse(v=1, id=request.id, ok=True, data=data)
                except PermissionError:
                    result = wire.ControlResponse(v=1, id=request.id, ok=False, error="denied")
                writer.write(wire.encode_frame(result, request=request))
                await writer.drain()
        except (ValueError, RecursionError, OSError, asyncpg.PostgresError, asyncpg.InterfaceError):
            return
        finally:
            writer.close()

    def accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, provider: str | None) -> None:
        """Учитывает обработчик до первой приостановки корутины."""
        task = asyncio.create_task(handle(reader, writer, provider))
        active.add(task)
        task.add_done_callback(active.discard)

    try:
        async with AsyncExitStack() as stack:
            for provider in (*get_args(wire.Provider), None):
                path = config.path(provider, "check") if provider else config.publisher
                sock = stack.enter_context(private_socket(path))
                stack.callback(path.unlink, missing_ok=True)
                listener = await asyncio.start_unix_server(
                    lambda r, w, p=provider: accept(r, w, p), sock=sock, limit=MAX_WIRE_BYTES,
                )
                await stack.enter_async_context(listener)
            yield
    finally:
        for task in active:
            task.cancel()
        await asyncio.gather(*active, return_exceptions=True)
