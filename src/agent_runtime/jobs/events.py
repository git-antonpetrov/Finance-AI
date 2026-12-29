"""Принимает подписанные уведомления и внутренние сигналы в транзакции источника."""

from hashlib import sha256
import json
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..storage.goals import GoalNotFoundError
from .scheduler import MAX_PRIORITY, Schedule, Scheduler

Identifier = Annotated[str, Field(pattern=r"^[A-Za-z0-9_:.\-]{1,128}$")]


class Signal(BaseModel):
    """Описывает изменение показателя без исполняемых команд и параметров доступа."""

    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)
    event_id: Identifier
    topic: Identifier
    value: float
    previous: float | None = None
    threshold: float | None = None
    significance: float = Field(default=0, ge=0)
    priority: int = Field(default=0, ge=0, le=2**31 - 1)
    coalesce: bool = False
    trigger: Literal["always", "change", "above", "below"] = "always"

    @model_validator(mode="after")
    def check_trigger(self) -> "Signal":
        """Требует исходное значение для сравнения и порог для условия."""
        if (self.trigger == "change" or self.significance) and self.previous is None:
            raise ValueError
        if (self.trigger in ("above", "below")) != (self.threshold is not None):
            raise ValueError
        return self

    def significant(self) -> bool:
        """Проверяет условие и минимальную величину изменения."""
        if self.previous is not None and abs(self.value - self.previous) < self.significance:
            return False
        if self.threshold is not None:
            return self.value > self.threshold if self.trigger == "above" else self.value < self.threshold
        return self.trigger != "change" or self.value != self.previous


class ProviderSignal(Signal):
    """Принимает пару провайдера и подключения, заверенную подписью пользовательского сервера."""

    provider: Identifier
    connection_id: Identifier
    goal_id: Identifier | None = None


class AgentSignal(Signal):
    """Ограничивает источник внутреннего события идентификатором агента."""

    agent_id: Identifier


def _key(*parts: str) -> str:
    """Исключает неоднозначность составных ключей и открытый текст источника в индексе."""
    return sha256(json.dumps(parts).encode()).hexdigest()


def _normalize_event_payload(payload: dict) -> dict:
    """Убирает отсутствующий goal_id для совместимости повторов со старыми событиями."""
    if payload.get("goal_id") is None and "goal_id" in payload:
        normalized = dict(payload)
        normalized.pop("goal_id")
        return normalized
    return payload


def publish(store: Scheduler, owner: str, signal: ProviderSignal | AgentSignal) -> dict:
    """Атомарно сохраняет событие, задачу и уведомление с дедупликацией по источнику."""
    if not store.db.in_transaction:
        raise ValueError
    source = (
        ("provider", signal.provider, signal.connection_id)
        if isinstance(signal, ProviderSignal)
        else ("agent", signal.agent_id)
    )
    event = _key(owner, *source, signal.event_id)
    db = store.db
    db.execute("SELECT pg_advisory_xact_lock(hashtextextended(current_schema() || ':event:' || %s,0))", (event,))
    saved = db.execute(
        "SELECT task_id,payload FROM task_events WHERE client_id=%s AND event_id=%s", (owner, event)
    ).fetchone()
    data = _normalize_event_payload(signal.model_dump())
    if saved:
        if _normalize_event_payload(store.read(owner, "task_events", event, saved["payload"])) != data:
            raise ValueError
        return {"task_id": saved["task_id"], "accepted": True}
    goal_id = signal.goal_id if isinstance(signal, ProviderSignal) else None
    if goal_id is not None:
        if not db.execute(
            "SELECT 1 FROM goals WHERE goal_id=%s AND client_id=%s", (goal_id, owner)
        ).fetchone():
            raise GoalNotFoundError("Цель не найдена.")
    if not signal.significant():
        return {"accepted": False}
    group = _key("stream", owner, *source, signal.topic) if signal.coalesce else event
    if goal_id is not None:
        plan = Schedule(
            source_task=f"goal:{goal_id}",
            activity="alerting" if signal.threshold is not None else "forecasting",
        )
    else:
        plan = Schedule(event=event, activity="alerting" if signal.threshold is not None else "monitoring")
    task = store.enqueue(owner, plan, priority=signal.priority, key="event:" + group)
    row = db.execute(
        "SELECT payload,fence FROM scheduled_tasks WHERE client_id=%s AND task_id=%s FOR UPDATE", (owner, task)
    ).fetchone()
    previous = store.read(owner, "scheduled_tasks", task, row["payload"])["event"]
    now = store.now()
    if goal_id is not None:
        requeued = (
            db.execute(
                "SELECT 1 FROM task_events WHERE client_id=%s AND task_id=%s LIMIT 1", (owner, task)
            ).fetchone()
            is not None
        )
    else:
        requeued = previous != event
    if requeued:
        if previous is not None:
            store.ack(owner, previous)
        db.execute(
            """UPDATE scheduled_tasks SET payload=%s, status='queued', due_at=%s, priority=%s,
                      fence=fence+1,lease_owner=NULL,lease_until=NULL WHERE client_id=%s AND task_id=%s""",
            (
                store.seal(owner, "scheduled_tasks", task, plan.model_dump()),
                now,
                min(signal.priority, MAX_PRIORITY),
                owner,
                task,
            ),
        )
        store.notify()
    db.execute(
        """INSERT INTO task_events (client_id,event_id,task_id,fence,payload) VALUES (%s,%s,%s,%s,%s)""",
        (owner, event, task, row["fence"] + int(requeued), store.seal(owner, "task_events", event, data)),
    )
    if plan.event is not None:
        db.execute(
            """INSERT INTO outbox (client_id,dedup_key,event_id,available_at,payload) VALUES (%s,%s,%s,%s,%s)""",
            (owner, event, event, now, store.seal(owner, "outbox", event, data)),
        )
    return {"task_id": task, "accepted": True}
