"""Согласует намерения владельца с драйверами и подтверждённым каталогом."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

import asyncpg

from src.common.wire.connector import PROVIDER_KINDS
from src.common.wire.provider_control import ControlRequest

from . import bank_store, banks, entitlements, provider_control
from .bank_store import LiveError
from .identity import IdentityError
from .live_settings import LiveSettings
from .sessions import SessionContext
from .storage import IdentityTransaction, UserStore


@dataclass
class Login:
    """Хранит привязку контекста только в памяти процесса."""

    ctx: SessionContext
    login_id: str
    expires: datetime
    seq: int | None = None
    uncertain: bool = False


def _receipt(body: dict, status: int = 200) -> dict:
    """Формирует квитанцию без транспортных заголовков."""
    return {"status": status, "body": body}


def _state(row: asyncpg.Record) -> dict:
    """Скрывает внутренний идентификатор подключения."""
    return {key: row[key] for key in ("provider_id", "generation", "state")}


async def _inventory(tx: IdentityTransaction, subject: UUID) -> dict:
    """Возвращает пять вариантов независимо от числа сохранённых подключений."""
    _, prompt = await bank_store.inventory(tx.db, subject)
    rows = await tx.db.fetch("SELECT * FROM provider_links WHERE subject=$1", subject)
    links = {row["provider_id"]: row for row in rows}
    providers = []
    for provider, label in banks.LIVE_CATALOG.items():
        row = links.get(provider)
        state = _state(row) if row else {"provider_id": provider, "generation": 0, "state": "absent"}
        expires = row and row["expires_at"]
        providers.append({**state, "label": label, "kind": PROVIDER_KINDS[provider],
                          "expires_at": expires.isoformat() if expires else None})
    try:
        await entitlements.current(tx.db, tx.store, subject)
        ready = True
    except ValueError:
        ready = False
    return _receipt({"providers": providers, "prompt_first_bank": prompt, "entitlements_ready": ready})


async def _selection(db: asyncpg.Connection, subject: UUID, provider: str, row: asyncpg.Record | None,
                     op: str) -> dict:
    """Меняет выбор без обращения к драйверу внутри транзакции."""
    if op == "disconnect":
        if row["state"] == "absent":
            return _receipt(_state(row))
        if row["state"] != "revoking":
            row = await bank_store.revoke(db, row)
    elif not row or row["state"] in ("absent", "saved"):
        browser = provider in banks.CATALOG
        row = await bank_store.create_link(db, subject, provider, "login_required" if browser else "token_required")
        if browser:
            await bank_store.select_bank(db, subject, provider)
    elif row["state"] in ("ready", "revoking", "unavailable"):
        raise LiveError("request_conflict")
    return _receipt(_state(row), 202)


class Lifecycle:
    """Разделяет фиксацию намерения, однократный вызов и сверку поколения."""

    def __init__(self, store: UserStore, settings: LiveSettings) -> None:
        """Создаёт пустой реестр сеансов для текущего процесса."""
        self.store = store
        self.settings = settings
        self.logins: dict[UUID, Login] = {}
        self.busy: set[UUID] = set()
        self.starting: dict[UUID, SessionContext] = {}

    async def execute(self, ctx: SessionContext, rid: UUID, bound: bytes, op: str, payload: dict) -> dict:
        """Сериализует повторы и не передаёт секреты в хранилище."""
        await self.store.throttle(
            {"live_device": ctx.fingerprint, "live_owner": ctx.subject.bytes}, 240, timedelta(minutes=1),
        )
        digest = self.store.digest("live", ctx.subject.bytes + bound)
        reserved = None
        try:
            async with self.store.pool.acquire() as db, db.transaction():
                tx = IdentityTransaction(self.store, db)
                try:
                    cached = await tx.request(rid, digest)
                except IdentityError as exc:
                    if str(exc) == "incomplete receipt":
                        raise LiveError("stale_frame" if op == "login/frame" else "request_conflict") from None
                    raise
                await banks.revalidate(tx, ctx)
                if cached:
                    if op == "login/frame":
                        raise LiveError("stale_frame")
                    if op == "login/start" and cached["status"] == 200:
                        row = await bank_store.locked_link(db, ctx.subject, payload["provider_id"])
                        login = row and self.logins.get(row["connection_id"])
                        if (not login or row["state"] != "login_required" or login.ctx != ctx
                                or login.login_id != cached["body"]["login_id"] or login.expires <= datetime.now(UTC)):
                            raise LiveError("login_expired")
                    return cached
                if op == "list":
                    response = await _inventory(tx, ctx.subject)
                else:
                    provider = payload["provider_id"]
                    row = await bank_store.locked_link(db, ctx.subject, provider)
                    if payload["generation"] != (row["generation"] if row else 0):
                        raise LiveError("stale_generation")
                    if op in ("connect", "disconnect"):
                        response = await _selection(db, ctx.subject, provider, row, op)
                    else:
                        connection = row["connection_id"]
                        if connection in self.busy:
                            raise LiveError("request_conflict")
                        self.busy.add(connection)
                        reserved = connection
                        await self._reserve(db, ctx, row, op, payload)
                if reserved is None:
                    await tx.finish_request(rid, digest, response)
                    return response
            if op == "login/start":
                self.starting[reserved] = ctx
            return await self._dispatch(ctx, row, rid, digest, op, payload)
        finally:
            if reserved is not None:
                self.busy.discard(reserved)
                self.starting.pop(reserved, None)

    async def _reserve(self, db: asyncpg.Connection, ctx: SessionContext, row: asyncpg.Record,
                       op: str, payload: dict) -> None:
        """Резервирует проверку до вызова и потребляет номер кадра до отправки ввода."""
        connection = row["connection_id"]
        if op == "token":
            if row["state"] != "token_required":
                raise LiveError("request_conflict")
            await db.execute(
                """UPDATE provider_links SET state='verifying',updated_at=now(),expires_at=now()+interval '5 minutes'
                   WHERE connection_id=$1""", connection,
            )
            await bank_store.enqueue(db, row, "probe", 12)
            return
        if row["state"] != "login_required":
            raise LiveError("login_expired")
        login = self.logins.get(connection)
        if op == "login/start":
            if login or row["expires_at"]:
                raise LiveError("request_conflict")
            await db.execute(
                "UPDATE provider_links SET expires_at=now()+interval '10 minutes' WHERE connection_id=$1", connection,
            )
            await bank_store.enqueue(db, row, "probe", 12)
            return
        if not login or login.expires <= datetime.now(UTC):
            raise LiveError("login_expired")
        if login.ctx != ctx or login.login_id != payload["login_id"]:
            raise LiveError("forbidden")
        if login.uncertain:
            raise LiveError("request_conflict")
        if op == "login/input":
            if login.seq != payload["seq"]:
                raise LiveError("stale_frame")
            login.seq = None

    async def _dispatch(self, ctx: SessionContext, row: asyncpg.Record, rid: UUID, digest: bytes,
                        op: str, payload: dict) -> dict:
        """Отбрасывает запоздалый результат после смены сессии или поколения."""
        data = {key: value for key, value in payload.items() if key not in ("provider_id", "generation")}
        command = "install" if op == "token" else op.removeprefix("login/")
        try:
            result = await provider_control.command(self.settings, row, command, data)
            error = None
        except LiveError as exc:
            result, error = {}, exc
        async with self.store.pool.acquire() as db, db.transaction():
            tx = IdentityTransaction(self.store, db)
            await banks.revalidate(tx, ctx)
            current = await bank_store.locked_link(db, ctx.subject, row["provider_id"])
            if (not current or current["generation"] != row["generation"]
                    or current["connection_id"] != row["connection_id"]):
                raise LiveError("stale_generation")
            if error:
                if op.startswith("login/") and error.code in ("login_expired", "forbidden"):
                    self.logins.pop(row["connection_id"], None)
                    await bank_store.revoke(db, current)
                elif op.startswith("login/") and error.code == "provider_unavailable":
                    await db.execute(
                        "UPDATE provider_jobs SET next_attempt_at=now() WHERE connection_id=$1 AND kind='probe'",
                        row["connection_id"],
                    )
                    if login := self.logins.get(row["connection_id"]):
                        login.uncertain = True
                response = _receipt({"detail": error.code}, error.status)
            else:
                response = await self._accept(db, ctx, current, op, result, data)
            if op != "login/frame":
                await tx.finish_request(rid, digest, response)
            return response

    async def _accept(self, db: asyncpg.Connection, ctx: SessionContext, row: asyncpg.Record,
                      op: str, result: dict, data: dict) -> dict:
        """Не объявляет готовность по одному ответу драйвера."""
        connection = row["connection_id"]
        if op == "login/start":
            expiry = datetime.fromisoformat(result["expires_at"])
            if not datetime.now(UTC) < expiry <= datetime.now(UTC) + timedelta(minutes=10):
                raise LiveError("login_expired")
            await db.execute("UPDATE provider_links SET expires_at=$2 WHERE connection_id=$1", connection, expiry)
            self.logins[connection] = Login(ctx, result["login_id"], expiry)
            return _receipt(result)
        if op != "token":
            login = self.logins.get(connection)
            if not login or login.expires <= datetime.now(UTC):
                raise LiveError("login_expired")
            if data.get("event", {}).get("type") == "cancel":
                await bank_store.revoke(db, row)
                self.logins.pop(connection, None)
                return _receipt({"state": "revoking", "seq": result["seq"]})
            if result["state"] == "login_required":
                if op == "login/frame":
                    login.seq = result["seq"]
                return _receipt(result)
            self.logins.pop(connection, None)
            await db.execute(
                """UPDATE provider_links SET state='verifying',expires_at=now()+interval '5 minutes',updated_at=now()
                   WHERE connection_id=$1""", connection,
            )
            result["state"] = "verifying"
        await db.execute(
            "UPDATE provider_jobs SET next_attempt_at=now() WHERE connection_id=$1 AND kind='probe'", connection,
        )
        return _receipt(_state(row), 202) if op == "token" else _receipt(result)

    async def admit(self, request: ControlRequest) -> dict:
        """Проверяет сессию при подготовке браузерного входа."""
        connection = UUID(request.connection)
        provisioning = connection in self.busy or connection in self.logins
        if provisioning:
            login = self.logins.get(connection)
            if login:
                provisioning = await self._valid(login)
            elif connection in self.starting:
                provisioning = await self._valid_session(self.starting[connection])
        return await provider_control.check(self.store, request, provisioning=provisioning)

    async def _valid(self, login: Login) -> bool:
        """Сверяет привязку после выхода, отзыва устройства и ротации."""
        if login.expires <= datetime.now(UTC):
            return False
        return await self._valid_session(login.ctx)

    async def _valid_session(self, ctx: SessionContext) -> bool:
        """Проверяет текущую пару до передачи данных драйвером."""
        async with self.store.pool.acquire() as db, db.transaction():
            try:
                await banks.revalidate(IdentityTransaction(self.store, db), ctx)
            except (IdentityError, ValueError):
                return False
        return True

    async def sweep(self) -> None:
        """Ставит на очистку истёкшие подключения и осиротевшие материалы."""
        async with self.store.pool.acquire() as db, db.transaction():
            orphans = await db.fetch(
                """SELECT j.* FROM provider_jobs j WHERE j.kind='probe' AND j.completed_at IS NULL
                   AND NOT EXISTS (SELECT FROM provider_links l WHERE l.connection_id=j.connection_id)
                   FOR UPDATE SKIP LOCKED""",
            )
            for orphan in orphans:
                await bank_store.enqueue(db, orphan, "purge")
                await db.execute("UPDATE provider_jobs SET completed_at=now() WHERE job_id=$1", orphan["job_id"])
                await bank_store.publish(db, orphan)
        rows = await self.store.pool.fetch(
            """SELECT * FROM provider_links WHERE expires_at<=clock_timestamp()
               OR (state='login_required' AND expires_at IS NOT NULL)""",
        )
        active = set()
        for row in rows:
            connection = row["connection_id"]
            active.add(connection)
            if connection in self.busy:
                continue
            login = self.logins.get(connection)
            if login and await self._valid(login):
                continue
            async with self.store.pool.acquire() as db, db.transaction():
                await db.fetchval("SELECT subject FROM profiles WHERE subject=$1 FOR UPDATE", row["subject"])
                current = await bank_store.locked_link(db, row["subject"], row["provider_id"])
                if (current and current["generation"] == row["generation"] and connection not in self.busy
                        and current["state"] == row["state"] and current["expires_at"] == row["expires_at"]):
                    await bank_store.revoke(db, current)
                    self.logins.pop(connection, None)
        for connection in self.logins.keys() - active:
            if connection not in self.busy and not await self.store.pool.fetchval(
                "SELECT 1 FROM provider_links WHERE connection_id=$1 AND state='login_required'", connection,
            ):
                self.logins.pop(connection, None)

    async def step(self) -> bool:
        """Арендует одно задание на 20 секунд, не удерживая транзакцию во время обмена."""
        job = await self.store.pool.fetchrow(
            """UPDATE provider_jobs SET attempts=attempts+1,next_attempt_at=now()+interval '20 seconds'
               WHERE job_id=(SELECT job_id FROM provider_jobs WHERE completed_at IS NULL
               AND kind IN ('purge','probe') AND next_attempt_at<=now()
               ORDER BY next_attempt_at FOR UPDATE SKIP LOCKED LIMIT 1) RETURNING *""",
        )
        if not job:
            return False
        connection = job["connection_id"]
        if connection in self.busy:
            await self._retry(self.store.pool, job, 1)
            return True
        self.busy.add(connection)
        try:
            if job["kind"] == "probe":
                state = await self.store.pool.fetchval(
                    "SELECT state FROM provider_links WHERE connection_id=$1 AND generation=$2",
                    connection, job["generation"],
                )
                if not state:
                    await self._finalize(job, {})
                    return True
                login = self.logins.get(connection)
                if state == "login_required" and (not login or not login.uncertain):
                    await self._retry(self.store.pool, job, 5)
                    return True
            try:
                result = await provider_control.command(self.settings, job, job["kind"], {})
            except LiveError as exc:
                if job["kind"] == "probe" and exc.code in ("login_expired", "forbidden"):
                    result = {"state": "absent", "expires_at": None}
                else:
                    await self._retry(self.store.pool, job, min(60, 2 ** min(job["attempts"], 6)))
                    return True
            await self._finalize(job, result)
        finally:
            self.busy.discard(connection)
        return True

    async def _finalize(self, job: asyncpg.Record, result: dict) -> None:
        """Сверяет аренду и поколение после ответа, сохраняет повторную проверку профиля."""
        async with self.store.pool.acquire() as db, db.transaction():
            await db.fetchval("SELECT subject FROM profiles WHERE subject=$1 FOR UPDATE", job["subject"])
            row = await bank_store.locked_link(db, job["subject"], job["provider_id"])
            if not await db.fetchval(
                """SELECT 1 FROM provider_jobs WHERE job_id=$1 AND attempts=$2 AND completed_at IS NULL
                   FOR UPDATE""", job["job_id"], job["attempts"],
            ):
                return
            if job["kind"] == "purge":
                await self._complete(db, job)
                await bank_store.settle(db, job["connection_id"])
                return
            if not row or row["connection_id"] != job["connection_id"]:
                await bank_store.enqueue(db, job, "purge")
                await bank_store.publish(db, job)
                await self._complete(db, job)
                return
            if row["generation"] != job["generation"] or not result:
                await self._complete(db, job)
                return
            if row["state"] == "login_required":
                login = self.logins.get(job["connection_id"])
                if not login or not login.uncertain:
                    await self._retry(db, job, 5)
                    return
                self.logins.pop(job["connection_id"], None)
            expiry = result["expires_at"] and datetime.fromisoformat(result["expires_at"])
            if (row["expires_at"] and row["expires_at"] <= datetime.now(UTC)) or (
                expiry and expiry <= datetime.now(UTC)
            ) or result["state"] in ("absent", "login_required", "token_required", "revoking"):
                await bank_store.revoke(db, row)
                await self._complete(db, job)
                return
            if result["state"] == "ready":
                if row["state"] not in ("publishing", "ready"):
                    await db.execute(
                        """UPDATE provider_links SET state='publishing',expires_at=$2,updated_at=now()
                           WHERE connection_id=$1""", job["connection_id"], expiry,
                    )
                    await bank_store.publish(db, row)
                elif expiry and (not row["expires_at"] or expiry < row["expires_at"]):
                    await db.execute("UPDATE provider_links SET expires_at=$2 WHERE connection_id=$1",
                                     job["connection_id"], expiry)
                await self._retry(db, job, 60, reset=True)
            elif row["state"] in ("publishing", "ready"):
                await bank_store.revoke(db, row)
                await self._complete(db, job)
            else:
                await db.execute(
                    "UPDATE provider_links SET state='unavailable',updated_at=now() WHERE connection_id=$1",
                    job["connection_id"],
                )
                await self._retry(db, job, min(60, 2 ** min(job["attempts"], 6)))

    @staticmethod
    async def _complete(db: asyncpg.Connection | asyncpg.Pool, job: asyncpg.Record) -> None:
        """Завершает только текущую попытку."""
        await db.execute("UPDATE provider_jobs SET completed_at=now() WHERE job_id=$1 AND attempts=$2",
                         job["job_id"], job["attempts"])

    @staticmethod
    async def _retry(db: asyncpg.Connection | asyncpg.Pool, job: asyncpg.Record, delay: int,
                     reset: bool = False) -> None:
        """Освобождает аренду с ограниченной задержкой в секундах."""
        await db.execute(
            """UPDATE provider_jobs SET next_attempt_at=now()+$3*interval '1 second',
               attempts=CASE WHEN $4 THEN 0 ELSE attempts END WHERE job_id=$1 AND attempts=$2""",
            job["job_id"], job["attempts"], delay, reset,
        )

    async def _worker(self, sweeping: bool) -> None:
        """Возобновляет обработку после временного отказа БД."""
        while True:
            try:
                if sweeping:
                    await self.sweep()
                elif await self.step():
                    continue
            except (OSError, asyncpg.PostgresError, asyncpg.InterfaceError):
                pass
            await asyncio.sleep(2 if sweeping else 0.5)

    @asynccontextmanager
    async def run(self) -> AsyncIterator[None]:
        """Запускает слушателей и обработчики только для включённой конфигурации."""
        if not self.settings.enabled:
            yield
            return
        await self.sweep()
        async with provider_control.listeners(self.store, self.settings, self.admit):
            tasks = [asyncio.create_task(self._worker(mode)) for mode in (True, False)]
            try:
                yield
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                self.logins.clear()
