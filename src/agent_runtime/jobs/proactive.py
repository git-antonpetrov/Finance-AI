"""Оценивает одно наблюдение без вызова модели, инструментов и внешних сервисов."""

from datetime import datetime, timedelta
from decimal import Decimal, localcontext
from fractions import Fraction
from math import ceil
from uuid import uuid4

from ..storage import postgres
from ..storage.authority import AuthorityError, AuthorityStore, StrictRecord
from ..storage.entitlements import EntitlementError, current_entitlements, execution_mode, permits_activity
from ..storage.goals import GoalStatus, GoalStorageError, PostgresGoalStore
from .events import AgentSignal, ProviderSignal
from .scheduler import Schedule, Scheduler


class DelegatedDispatch(StrictRecord):
    """Передаёт расчёт на повторную авторизацию с неизменным ключом операции."""

    client_id: str
    operation_id: str
    source_task: str
    source_fence: int
    goal_id: str
    plan_version: int
    entitlement_version: int
    grant_id: str
    agent_id: str
    action: str
    amount: str
    currency: str


def _enqueue_dispatch(
    store: Scheduler, row: postgres.Row, plan: Schedule, goal_id: str, result: dict
) -> None:
    """Фиксирует одно поручение на версию расчёта в транзакции контрольной точки."""
    owner, task, fence = row["client_id"], row["task_id"], row["fence"]
    child = str(uuid4())
    dispatch = DelegatedDispatch(
        client_id=owner, operation_id=child, source_task=task, source_fence=fence,
        goal_id=goal_id, plan_version=result["plan_version"], entitlement_version=result["version"],
        grant_id=plan.grant_id, agent_id=plan.agent_id, action=plan.action,
        amount=result["alternatives"]["daily"], currency=result["measurement"]["currency"],
    )
    payload = store.seal(owner, "scheduled_tasks", child, dispatch.model_dump())
    store.db.execute(
        """INSERT INTO scheduled_tasks (client_id,task_id,dedup_key,status,due_at,payload)
           VALUES (%s,%s,%s,'queued',%s,%s) ON CONFLICT (client_id,dedup_key) DO NOTHING""",
        (owner, child, f"dispatch:{task}:{fence}", store.now(), payload),
    )
    store.notify()


def _last_measurement(store: Scheduler, owner: str, task: str) -> dict | None:
    """Ищет последнее измерение порциями, пропуская квитанции сбоев и отказов."""
    before = None
    while True:
        rows = store.db.execute(
            """SELECT event_id,payload,fence FROM task_events WHERE client_id=%s AND task_id=%s
               AND starts_with(event_id,'step:') AND (%s::bigint IS NULL OR fence < %s)
               ORDER BY fence DESC LIMIT 32""", (owner, task, before, before)
        ).fetchall()
        for key, payload, fence in rows:
            measurement = store.read(owner, "task_events", key, payload).get("measurement")
            if measurement:
                return measurement
            before = fence
        if len(rows) < 32:
            return None


def _forecast(store: Scheduler, owner: str, task: str, plan: Schedule, goal_id: str) -> dict:
    """Прогнозирует дефицит по двум последовательным измерениям одной цели.

    Возвращает варианты пополнения без распоряжений. Не использует сигналы с
    плавающей точкой как суммы и не экстраполирует устаревшие измерения.
    """
    now = store.now()
    store.db.execute("SELECT 1 FROM goals WHERE client_id=%s AND goal_id=%s FOR SHARE", (owner, goal_id))
    goals = PostgresGoalStore(conn=store.db, state_cipher=store.cipher)
    goal = goals.get_goal(owner, goal_id)
    if not goal or goal.payload.progress.status != GoalStatus.ACTIVE:
        return {"decision": "inactive"}
    progress = goal.payload.progress
    deadline = goal.payload.horizon.deadline if goal.payload.horizon else None
    amount, target = progress.current_amount, progress.target_amount
    if (
        not deadline or deadline <= now or not progress.currency or amount is None or target is None
        or not now - timedelta(days=1) <= progress.updated_at <= now
        or any(not 0 <= value < 10**18 or value.as_tuple().exponent < -2 for value in (amount, target))
    ):
        return {"decision": "refresh_required"}
    measurement = {
        "revision": goal.revision, "actual": str(amount), "target": str(target), "currency": progress.currency,
        "observed_at": progress.updated_at.isoformat(), "deadline": deadline.isoformat(),
    }
    prior = _last_measurement(store, owner, task)
    if amount >= target:
        return {"decision": "satisfied", "measurement": measurement}
    if not prior or any(prior[k] != measurement[k] for k in ("target", "currency", "deadline")) or (
        prior["revision"].split(":")[0] != goal.revision.split(":")[0]
    ):
        return {"decision": "baseline", "measurement": measurement}
    if prior["revision"] == goal.revision:
        return {"decision": "unchanged", "measurement": prior}
    elapsed = progress.updated_at - datetime.fromisoformat(prior["observed_at"])
    if not timedelta(0) < elapsed <= timedelta(days=1):
        return {"decision": "baseline", "measurement": measurement}
    with localcontext() as ctx:
        ctx.prec = 60
        remaining = deadline - progress.updated_at
        unit = timedelta(microseconds=1)
        rate = Fraction(amount - Decimal(prior["actual"])) / (elapsed // unit)
        predicted = max(0, Fraction(amount) + rate * (remaining // unit))
        deficit = Decimal(max(0, ceil((Fraction(target) - predicted) * 100))).scaleb(-2)
        result = {"measurement": measurement, "shortfall": str(deficit), "decision": "on_track"}
        if "expected" in prior:
            result["deviation"] = str(amount - Decimal(prior["expected"]))
        if not deficit:
            return result
        result["decision"] = "alert"
        if plan.activity not in {"proposals", "independent_strategy", "replanning"}:
            return result
        days = max(1, (deadline - now) // timedelta(days=1))
        daily = Decimal(ceil(Fraction(deficit) * 100 / days)).scaleb(-2)
        result.update(decision="proposal", alternatives={"single": str(deficit), "daily": str(daily), "days": days})
        if plan.activity == "proposals":
            return result
        authority = AuthorityStore(store.db, store.cipher, owner)
        grant = authority.active(plan.grant_id)
        limit = authority.headroom(plan.grant_id)
        if (
            any(not conflict.resolved for conflict in goal.payload.conflicts)
            or grant.currency != progress.currency or daily > limit
            or datetime.fromisoformat(grant.expires_at) < deadline
            or daily * min(days, 31) > Decimal(grant.per_month)
            or goal.payload.risk_constraints is not None
            or grant.action != plan.action or grant.agent_id != plan.agent_id
        ):
            result["decision"] = "manual_review"
            return result
        result["decision"] = "strategy"
        period = plan.minimum if plan.adaptive else plan.interval or 86400
        horizon = min(timedelta(seconds=period), remaining) // unit
        growth = rate + Fraction(daily) / (timedelta(days=1) // unit)
        expected = max(0, min(Fraction(target), Fraction(amount) + growth * horizon))
        measurement["expected"] = str(Decimal(round(expected * 100)).scaleb(-2))
        return result


def _record_strategy(store: Scheduler, owner: str, task: str, goal_id: str, result: dict) -> None:
    """Фиксирует версию расчёта после проверки аренды в транзакции квитанции."""
    goals = PostgresGoalStore(conn=store.db, state_cipher=store.cipher)
    key = "forecast:" + task
    prior = goals.get_latest_plan_version(owner, key)
    if prior and (prior.goal_id != goal_id or result["activity"] != "replanning"):
        result["decision"] = "manual_review"
        result["measurement"].pop("expected")
        return
    record = goals.create_plan_version(
        owner, key, goal_id,
        {
            "summary": "Расчёт ежедневного пополнения до срока цели",
            "steps": [{"daily": result["alternatives"]["daily"], "days": result["alternatives"]["days"]}],
            "metadata": result.copy(),
            "created_by": "jobs",
        },
        expected_version=prior.version if prior else 0,
    )
    result["plan_version"] = record.version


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
    goal_id = plan.source_task[5:] if plan.source_task and plan.source_task.startswith("goal:") else None
    signal = None
    if plan.event:
        # Соблюдает порядок блокировок Scheduler.cancel даже вне захвата задания очередью.
        if not db.execute(
            """SELECT 1 FROM scheduled_tasks WHERE client_id=%s AND task_id=%s AND fence=%s
               AND status='running' AND lease_owner=%s FOR UPDATE""",
            (owner, task, fence, row["lease_owner"]),
        ).fetchone():
            return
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
    elif plan.source_task and goal_id is None:
        signal = store.latest(owner, plan.source_task)
    if signal is not None:
        model = ProviderSignal if isinstance(signal, dict) and "provider" in signal else AgentSignal
        signal = model.model_validate(signal).model_dump()
    now = store.now()
    db.execute("SAVEPOINT observation")
    try:
        result = evaluate(store, owner, plan, signal)
        if result["status"] == "observed" and goal_id is not None:
            result.update(_forecast(store, owner, task, plan, goal_id))
    except AuthorityError:
        db.execute("ROLLBACK TO SAVEPOINT observation")
        result = {"status": "denied"}
    except (TimeoutError, postgres.OperationalError):
        db.execute("ROLLBACK TO SAVEPOINT observation")
        result = {"status": "retry" if plan.attempts < 3 else "failed"}
    except GoalStorageError as error:
        raise ValueError("Цель недоступна.") from error
    db.execute("RELEASE SAVEPOINT observation")
    due = None
    if result["status"] == "retry":
        due = now + timedelta(seconds=2**plan.attempts)
        plan.attempts += 1
    elif result["status"] == "observed":
        changed = bool(signal and plan.last_value != signal["value"])
        if goal_id is not None:
            changed = result["decision"] not in {"unchanged", "refresh_required", "inactive", "satisfied"}
        elif plan.source_task:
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
    if result.get("decision") == "strategy":
        try:
            _record_strategy(store, owner, task, goal_id, result)
            if result["decision"] == "strategy":
                _enqueue_dispatch(store, row, plan, goal_id, result)
        except GoalStorageError as error:
            raise ValueError("Не удалось сохранить расчёт.") from error
    receipt = f"step:{task}:{fence}"
    db.execute(
        "INSERT INTO task_events (client_id,event_id,task_id,fence,payload) VALUES (%s,%s,%s,%s,%s)",
        (owner, receipt, task, fence, store.seal(owner, "task_events", receipt, result)),
    )
    if plan.event and not due:
        store.ack(owner, plan.event)
