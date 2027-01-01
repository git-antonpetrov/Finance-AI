"""Хранит выбор банков на соединении текущей транзакции владельца."""

from uuid import UUID

import asyncpg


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
    await db.execute(
        "INSERT INTO bank_connections(subject, provider_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        subject, provider_id,
    )
    await complete(db, subject)


async def remove(db: asyncpg.Connection, subject: UUID, provider_id: str) -> None:
    """Убирает банк из списка владельца, сохраняя отметку завершения."""
    await db.execute("DELETE FROM bank_connections WHERE subject=$1 AND provider_id=$2", subject, provider_id)
