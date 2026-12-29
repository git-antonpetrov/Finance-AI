"""Сохраняет расписания и рассчитывает следующий срок без запуска исполнителей."""

from collections.abc import Callable
from datetime import datetime, timedelta
import json
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..privacy.store import StateCipher
from ..storage import postgres

Activity = Literal["monitoring", "forecasting", "alerting", "proposals", "independent_strategy", "replanning"]
MAX_PRIORITY = 3


class Schedule(BaseModel):
    """Хранит параметры одного наблюдения и контрольную точку повторов в секундах."""

    model_config = ConfigDict(strict=True, extra="forbid")
    activity: Activity = "monitoring"
    interval: int | None = Field(default=None, ge=1, le=86400)
    adaptive: bool = False
    minimum: int = Field(default=1, ge=1, le=86400)
    attempts: int = Field(default=0, ge=0, le=3)
    event: str | None = None
    source_task: str | None = None
    last_value: float | None = None
    above: float | None = None
    action: str | None = None
    grant_id: str | None = None
    agent_id: str | None = None

    @model_validator(mode="after")
    def check_bounds(self) -> "Schedule":
        """Исключает несовместимые настройки повторов и неполные ссылки на полномочия."""
        if self.adaptive and (self.interval is None or self.interval < self.minimum):
            raise ValueError
        if self.event is not None and (self.interval is not None or self.source_task is not None):
            raise ValueError
        if self.above is not None and not self.source_task:
            raise ValueError
        scope = (self.grant_id, self.action, self.agent_id)
        if any(item is not None for item in scope) and not all(scope):
            raise ValueError
        return self

    def advance(self, due: datetime, now: datetime, *, changed: bool) -> datetime | None:
        """Пропускает пропущенные периоды и замедляет опрос без изменений."""
        self.attempts = 0
        if self.interval is None:
            return None
        if self.adaptive:
            self.interval = self.minimum if changed else min(86400, self.interval * 2)
        period = timedelta(seconds=self.interval)
        return due + max(1, (now - due) // period + 1) * period


class Scheduler:
    """Изменяет очередь только внутри транзакции вызывающего кода."""

    def __init__(
        self, db: postgres.Connection, cipher: StateCipher, clock: Callable[[], datetime] | None = None
    ) -> None:
        """Принимает часы с часовым поясом для воспроизводимых прогонов."""
        if not db.in_transaction or not db.entitlements_available:
            raise postgres.OperationalError("Требуется транзакция схемы 4.")
        self.db, self.cipher, self.clock = db, cipher, clock

    def now(self) -> datetime:
        """Возвращает момент по часам базы либо тестового сценария."""
        value = self.clock() if self.clock else self.db.execute("SELECT clock_timestamp()").fetchone()[0]
        if value.utcoffset() is None:
            raise ValueError
        return value

    def seal(self, owner: str, table: str, key: str, data: dict) -> bytes:
        """Связывает запись с владельцем, таблицей и ключом."""
        raw = json.dumps(data, allow_nan=False, sort_keys=True).encode()
        return self.cipher.encrypt_bytes(raw, table=table, row_key=key, client_id=owner)

    def read(self, owner: str, table: str, key: str, payload: bytes) -> dict:
        """Проверяет привязку записи перед разбором JSON."""
        return json.loads(self.cipher.decrypt_bytes(payload, table=table, row_key=key, client_id=owner))

    def enqueue(
        self, owner: str, plan: Schedule, *, due: datetime | None = None, priority: int = 0, key: str | None = None
    ) -> str:
        """Ставит разовую или периодическую задачу, сохраняя квитанцию при повторе."""
        if not self.db.in_transaction or not owner.strip() or (due is not None and due.utcoffset() is None):
            raise ValueError
        task = str(uuid4())
        dedup = "bg:" + (key or task)
        payload = self.seal(owner, "scheduled_tasks", task, plan.model_dump())
        row = self.db.execute(
            """INSERT INTO scheduled_tasks (client_id,task_id,dedup_key,priority,due_at,payload)
               VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT (client_id,dedup_key) DO NOTHING RETURNING task_id""",
            (owner, task, dedup, max(0, min(priority, MAX_PRIORITY)), due or self.now(), payload),
        ).fetchone()
        if row:
            self.notify()
            return task
        return self.db.execute(
            "SELECT task_id FROM scheduled_tasks WHERE client_id=%s AND dedup_key=%s FOR UPDATE", (owner, dedup)
        ).fetchone()[0]

    def latest(self, owner: str, source: str) -> dict | None:
        """Читает последнее обработанное значение потока того же владельца."""
        row = self.db.execute(
            """SELECT payload FROM scheduled_tasks WHERE client_id=%s AND task_id=%s
               AND status='done' AND starts_with(dedup_key,'bg:event:')""",
            (owner, source),
        ).fetchone()
        if row is None:
            return None
        event = Schedule.model_validate(self.read(owner, "scheduled_tasks", source, row[0])).event
        if not event:
            raise ValueError
        message = self.db.execute(
            "SELECT payload FROM outbox WHERE client_id=%s AND dedup_key=%s AND delivered_at IS NOT NULL",
            (owner, event),
        ).fetchone()
        return self.read(owner, "outbox", event, message[0]) if message else None

    def notify(self) -> None:
        """Будит очередь после фиксации без передачи данных владельца."""
        self.db.execute("SELECT pg_notify('runtime_jobs','')")

    def pending(self, owner: str) -> list[dict]:
        """Возвращает только открытые фоновые задачи владельца."""
        return [
            dict(row)
            for row in self.db.execute(
                """SELECT task_id, due_at, status, priority FROM scheduled_tasks
               WHERE client_id=%s AND starts_with(dedup_key,'bg:') AND status IN ('queued','running')
               ORDER BY due_at,task_id""",
                (owner,),
            )
        ]

    def cancel(self, owner: str, task: str) -> bool:
        """Отзывает аренду и закрывает ожидающее событие в той же транзакции."""
        if not self.db.in_transaction:
            raise ValueError
        row = self.db.execute(
            """UPDATE scheduled_tasks SET status='cancelled',fence=fence+1,lease_owner=NULL,lease_until=NULL
               WHERE client_id=%s AND task_id=%s AND starts_with(dedup_key,'bg:') AND status IN ('queued','running')
               RETURNING payload""",
            (owner, task),
        ).fetchone()
        if row:
            event = self.read(owner, "scheduled_tasks", task, row[0])["event"]
            if event:
                self.ack(owner, event)
        return bool(row)

    def ack(self, owner: str, event: str) -> None:
        """Отмечает ровно одно сообщение обработанным."""
        self.db.execute(
            """UPDATE outbox SET delivered_at=clock_timestamp()
               WHERE client_id=%s AND dedup_key=%s AND delivered_at IS NULL""",
            (owner, event),
        )
