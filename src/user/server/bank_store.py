"""Хранит выбор банков на соединении текущей транзакции владельца."""

from uuid import UUID, uuid4

import asyncpg

from src.common.wire.connector import PROVIDER_KINDS


async def inventory(db: asyncpg.Connection, subject: UUID) -> tuple[set[str], bool]:
    """Возвращает выбранные банки и необходимость первого приглашения."""
    rows = await db.fetch("SELECT provider_id FROM bank_connections WHERE subject=$1", subject)
    selected = {row["provider_id"] for row in rows}
    prompt = not selected and not await db.fetchval("SELECT 1 FROM bank_onboarding WHERE subject=$1", subject)
    return selected, prompt


async def complete(db: asyncpg.Connection, subject: UUID) -> None:
    """Запоминает завершение первого выбора для всех устройств владельца."""
    await db.execute("INSERT INTO bank_onboarding(subject) VALUES ($1) ON CONFLICT DO NOTHING", subject)


async def add(db: asyncpg.Connection, subject: UUID, provider_id: str) -> None:
    """Сохраняет выбор и завершает приглашение даже при повторном добавлении."""
    row = await locked_link(db, subject, provider_id)
    if not row or row["state"] == "absent":
        await create_link(db, subject, provider_id, "saved")
    elif row["state"] == "revoking":
        raise LiveError("request_conflict")
    await select_bank(db, subject, provider_id)


async def select_bank(db: asyncpg.Connection, subject: UUID, provider_id: str) -> None:
    """Синхронизирует выбор браузерного банка со старым клиентом."""
    await db.execute(
        "INSERT INTO bank_connections(subject, provider_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        subject, provider_id,
    )
    await complete(db, subject)


async def remove(db: asyncpg.Connection, subject: UUID, provider_id: str) -> None:
    """Убирает банк из списка владельца, сохраняя отметку завершения."""
    row = await locked_link(db, subject, provider_id)
    if row and row["state"] == "saved":
        await db.execute("DELETE FROM bank_connections WHERE subject=$1 AND provider_id=$2", subject, provider_id)
        await db.execute(
            "UPDATE provider_links SET state='absent',generation=generation+1,updated_at=now() WHERE connection_id=$1",
            row["connection_id"],
        )
    elif row and row["state"] not in ("revoking", "absent"):
        await revoke(db, row)


class LiveError(Exception):
    """Передаёт наружу только код доменной ошибки."""

    def __init__(self, code: str) -> None:
        """Выбирает статус HTTP без включения входных данных."""
        super().__init__(code)
        self.code = code
        self.status = {
            "invalid_request": 400, "forbidden": 403, "login_expired": 410,
            "provider_unavailable": 503, "rate_limited": 429,
        }.get(code, 409)


async def locked_link(db: asyncpg.Connection, subject: UUID, provider: str) -> asyncpg.Record | None:
    """Блокирует эпоху перед строкой подключения в том же порядке, что и издатель."""
    await db.fetchval("SELECT epoch FROM provider_publication_epochs WHERE kind=$1 FOR UPDATE",
                      PROVIDER_KINDS[provider])
    return await db.fetchrow("SELECT * FROM provider_links WHERE subject=$1 AND provider_id=$2 FOR UPDATE",
                             subject, provider)


async def create_link(db: asyncpg.Connection, subject: UUID, provider: str, state: str) -> asyncpg.Record:
    """Создаёт новое поколение под блокировкой владельца и эпохи."""
    return await db.fetchrow(
        """INSERT INTO provider_links(subject,provider_id,connection_id,generation,state)
           VALUES ($1,$2,$3,1,$4)
           ON CONFLICT (subject,provider_id) DO UPDATE SET connection_id=excluded.connection_id,
             generation=provider_links.generation+1,state=excluded.state,expires_at=NULL,
             applied_revision=NULL,updated_at=now() RETURNING *""", subject, provider, uuid4(), state,
    )


async def enqueue(db: asyncpg.Connection, row: asyncpg.Record, kind: str, delay: int = 0) -> None:
    """Запоминает только идентификаторы и срок следующей попытки в секундах."""
    await db.execute(
        """INSERT INTO provider_jobs(job_id,subject,provider_id,connection_id,generation,kind,next_attempt_at)
           VALUES($1,$2,$3,$4,$5,$6,now()+$7*interval '1 second')
           ON CONFLICT(connection_id,generation,kind) DO NOTHING""",
        uuid4(), row["subject"], row["provider_id"], row["connection_id"], row["generation"], kind, delay,
    )


async def publish(db: asyncpg.Connection, row: asyncpg.Record) -> None:
    """Меняет эпоху одновременно с составом каталога."""
    await db.execute("UPDATE provider_publication_epochs SET epoch=epoch+1,updated_at=now() WHERE kind=$1",
                     PROVIDER_KINDS[row["provider_id"]])
    await enqueue(db, row, "publish")


async def revoke(db: asyncpg.Connection, row: asyncpg.Record) -> asyncpg.Record:
    """Закрывает доступ до очистки прежнего поколения и подтверждения отзыва."""
    subject, provider_id = row["subject"], row["provider_id"]
    await db.execute("DELETE FROM bank_connections WHERE subject=$1 AND provider_id=$2", subject, provider_id)
    updated = await db.fetchrow(
        """UPDATE provider_links SET generation=generation+1,state='revoking',expires_at=NULL,
           applied_revision=NULL,updated_at=now() WHERE connection_id=$1 AND generation=$2 RETURNING *""",
        row["connection_id"], row["generation"],
    )
    await db.execute(
        """UPDATE provider_jobs SET completed_at=now() WHERE connection_id=$1
           AND generation=$2 AND kind='probe' AND completed_at IS NULL""",
        row["connection_id"], row["generation"],
    )
    await enqueue(db, row, "purge")
    await publish(db, updated)
    return updated


async def settle(db: asyncpg.Connection, connection: UUID) -> None:
    """Фиксирует отсутствие подключения только после очистки и подтверждения издателя."""
    await db.execute(
        """UPDATE provider_links SET state='absent',updated_at=now()
           WHERE connection_id=$1 AND state='revoking' AND NOT EXISTS (
             SELECT FROM provider_jobs WHERE connection_id=$1 AND kind IN ('purge','publish')
             AND completed_at IS NULL)""", connection,
    )
