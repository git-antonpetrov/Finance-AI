"""Оценивает одно наблюдение без вызова модели, инструментов и внешних сервисов."""

from datetime import datetime, timedelta

from ..storage import postgres
from ..storage.authority import AuthorityError, AuthorityStore
from ..storage.entitlements import EntitlementError, current_entitlements, execution_mode, permits_activity
from .events import AgentSignal, ProviderSignal
from .scheduler import Schedule, Scheduler


def evaluate(store: Scheduler, owner: str, plan: Schedule, signal: dict | None) -> dict:
    """Проверяет актуальные права под общей блокировкой с отзывом и сменой тарифа.

    Возвращает только решение о наблюдении. Даже положительная проверка полномочия
    не разрешает использовать результат как поручение на исполнение.
    """
    authority = AuthorityStore(store.db, store.cipher, owner)
    with authority.atomic():
        try:
            settings = current_entitlements(store.db, store.cipher, owner)
        except EntitlementError:
            return {"status": "denied"}
        if not permits_activity(settings, plan.activity):
            return {"status": "denied"}
        result = {"status": "observed", "activity": plan.activity, "version": settings.version}
        if signal:
            result.update(topic=signal["topic"], value=signal["value"])
        if plan.grant_id and plan.action:
            if execution_mode(settings, plan.action) != "automatic":
                return {"status": "denied"}
            try:
                grant = authority.active(plan.grant_id)
            except AuthorityError:
                return {"status": "denied"}
            if grant.action != plan.action or grant.agent_id != plan.agent_id:
                return {"status": "denied"}
        elif plan.activity in {"independent_strategy", "replanning"}:
            return {"status": "denied"}
        return result


def is_timeout(error: TimeoutError | postgres.OperationalError) -> bool:
    """Отличает тайм-аут блокировки или отмену запроса от разрыва соединения."""
    return isinstance(error, TimeoutError) or error.pgcode in {"55P03", "57014"}


def reschedule(store: Scheduler, row: postgres.Row, due: datetime | None) -> None:
    """Переносит шаг или закрывает повреждённое задание, сохраняя привязку аренды."""
    owner, task, fence = row["client_id"], row["task_id"], row["fence"]
    changed = store.db.execute(
        """UPDATE scheduled_tasks SET status=%s, due_at=%s, lease_owner=NULL, lease_until=NULL
           WHERE client_id=%s AND task_id=%s AND fence=%s AND status='running'
           AND lease_owner=%s AND lease_until>%s""",
        ("queued" if due else "failed", due or row["due_at"], owner, task, fence, row["lease_owner"], store.now()),
    ).rowcount
    if changed and due is None:
        receipt = f"step:{task}:{fence}"
        payload = store.seal(owner, "task_events", receipt, {"status": "failed"})
        store.db.execute(
            "INSERT INTO task_events (client_id,event_id,task_id,fence,payload) VALUES (%s,%s,%s,%s,%s)",
            (owner, receipt, task, fence, payload),
        )


def checkpoint(store: Scheduler, row: postgres.Row) -> None:
    """Завершает арендованный шаг с проверкой поколения и атомарной квитанцией."""
    db = store.db
    owner, task, fence = row["client_id"], row["task_id"], row["fence"]
    plan = Schedule.model_validate(store.read(owner, "scheduled_tasks", task, row["payload"]))
    signal = None
    if plan.event:
        message = db.execute(
            """SELECT payload,available_at FROM outbox WHERE client_id=%s AND dedup_key=%s
               AND delivered_at IS NULL FOR UPDATE""",
            (owner, plan.event),
        ).fetchone()
        if not message:
            raise ValueError
        if message["available_at"] > store.now():
            reschedule(store, row, message["available_at"])
            return
        signal = store.read(owner, "outbox", plan.event, message[0])
    elif plan.source_task:
        signal = store.latest(owner, plan.source_task)
    if signal is not None:
        model = ProviderSignal if isinstance(signal, dict) and "provider" in signal else AgentSignal
        signal = model.model_validate(signal).model_dump()
    now = store.now()
    try:
        result = evaluate(store, owner, plan, signal)
    except (TimeoutError, postgres.OperationalError):
        # Хранилище полномочий скрывает код ошибки после отката к своей точке сохранения.
        result = {"status": "retry" if plan.attempts < 3 else "failed"}
    due = None
    if result["status"] == "retry":
        due = now + timedelta(seconds=2**plan.attempts)
        plan.attempts += 1
    elif result["status"] == "observed":
        changed = bool(signal and plan.last_value != signal["value"])
        if plan.source_task:
            if not changed or (plan.above is not None and signal["value"] <= plan.above):
                result = {"status": "unchanged"}
            if signal:
                plan.last_value = signal["value"]
        due = plan.advance(row["due_at"], now, changed=changed)
    status = "done" if result["status"] in {"observed", "unchanged"} else "failed"
    if due:
        status = "queued"
    changed_rows = db.execute(
        """UPDATE scheduled_tasks SET payload=%s, due_at=%s, status=%s, lease_owner=NULL, lease_until=NULL
           WHERE client_id=%s AND task_id=%s AND fence=%s AND lease_owner=%s AND lease_until>%s
             AND status='running'""",
        (
            store.seal(owner, "scheduled_tasks", task, plan.model_dump()),
            due or row["due_at"],
            status,
            owner,
            task,
            fence,
            row["lease_owner"],
            store.now(),
        ),
    ).rowcount
    if not changed_rows:
        return
    receipt = f"step:{task}:{fence}"
    db.execute(
        "INSERT INTO task_events (client_id,event_id,task_id,fence,payload) VALUES (%s,%s,%s,%s,%s)",
        (owner, receipt, task, fence, store.seal(owner, "task_events", receipt, result)),
    )
    if plan.event and not due:
        store.ack(owner, plan.event)
