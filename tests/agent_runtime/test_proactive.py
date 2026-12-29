"""Проверяет транзакционные уведомления, контрольные точки и актуальность прав в PostgreSQL."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, datetime, timedelta
import time

import pytest

from src.agent_runtime.jobs import proactive
from src.agent_runtime.jobs.events import AgentSignal, ProviderSignal, publish
from src.agent_runtime.jobs.queue import Jobs
from src.agent_runtime.jobs.scheduler import Schedule, Scheduler
from src.agent_runtime.storage import postgres
from src.agent_runtime.storage.authority import AuthorityStore
from src.agent_runtime.storage.entitlements import Entitlements, save_trusted_entitlements
from tests.helpers import pg_support


@pytest.fixture
def state():
    """Открывает независимую от диспетчера сессию временной схемы."""
    path = postgres.state_locator()
    with closing(pg_support.connect(path)) as db:
        yield db, postgres.resolve_state_cipher(path)


def _settings(tier: str, version: int = 1, mode: str = "manual") -> Entitlements:
    """Возвращает снимок с режимом оплаты и явной датой окончания."""
    return Entitlements(str(version), version, datetime(2099, 1, 1, tzinfo=UTC), tier, {"payment": mode})


def test_atomic_delivery_and_coalescing(state) -> None:
    """Проверяет откат, повтор, объединение, фильтр, ограничение приоритета и изоляцию."""
    db, cipher = state
    signal = ProviderSignal(
        provider="bank",
        connection_id="private-account",
        event_id="a",
        topic="balance",
        value=20,
        priority=999,
        coalesce=True,
    )
    with pytest.raises(RuntimeError), db:
        publish(Scheduler(db, cipher), "alice", signal)
        raise RuntimeError
    assert db.execute("SELECT count(*) FROM outbox").fetchone()[0] == 0
    with db:
        store = Scheduler(db, cipher)
        first = publish(store, "alice", signal)
        assert publish(store, "alice", signal) == first
        with pytest.raises(ValueError):
            publish(store, "alice", signal.model_copy(update={"value": 19}))
        assert publish(store, "alice", signal.model_copy(update={"event_id": "b", "value": 22})) == first
        assert publish(store, "bob", signal) != first
        assert publish(store, "alice", signal.model_copy(update={"connection_id": "other"})) != first
        assert [row["priority"] for row in store.pending("alice")] == [3, 3]
        assert not store.cancel("bob", first["task_id"])
        assert store.cancel("alice", first["task_id"])
        assert not store.cancel("alice", first["task_id"])
        assert db.execute("SELECT count(*) FROM outbox WHERE delivered_at IS NULL").fetchone()[0] == 2
    assert b"private-account" not in pg_support.dump_bytes(postgres.state_locator())


def test_concurrent_publish_and_poll_recovery(state) -> None:
    """Доставляет записанное до запуска очереди событие один раз при конкуренции восьми сессий."""
    db, cipher = state
    path = postgres.state_locator()
    with db:
        save_trusted_entitlements(db, cipher, "alice", _settings("Max"))

    def submit(_: int) -> str:
        """Повторяет один сигнал в независимой транзакции."""
        with closing(pg_support.connect(path)) as conn, conn:
            signal = AgentSignal(agent_id="bank", event_id="one", topic="balance", value=4)
            return publish(Scheduler(conn, cipher), "alice", signal)["task_id"]

    with ThreadPoolExecutor(8) as pool:
        assert len(set(pool.map(submit, range(8)))) == 1
    with closing(Jobs(path, dict)) as jobs:
        jobs.start()
        deadline = time.monotonic() + 5
        while db.execute("SELECT delivered_at FROM outbox").fetchone()[0] is None:
            assert jobs.healthy() and time.monotonic() < deadline
            time.sleep(0.01)
    assert db.execute("SELECT count(*) FROM task_events WHERE starts_with(event_id,'step:')").fetchone()[0] == 1


@pytest.mark.parametrize(
    "trigger,value,expected",
    [
        ("change", 10, False),
        ("change", 11, False),
        ("change", 12, True),
        ("above", 15, False),
        ("above", 16, True),
        ("below", 7, True),
    ],
)
def test_thresholds(trigger: str, value: int, expected: bool) -> None:
    """Проверяет строгие границы условия и минимальную разницу."""
    signal = AgentSignal(
        agent_id="a",
        event_id="e",
        topic="t",
        value=value,
        previous=10,
        significance=2,
        trigger=trigger,
        threshold=None if trigger == "change" else 15,
    )
    assert signal.significant() is expected


@pytest.mark.parametrize("tier", ["Free", "Pro", "Max", "Ultra"])
@pytest.mark.parametrize("mode", ["manual", "disabled"])
def test_monitoring_and_downgrade(state, tier: str, mode: str) -> None:
    """Отделяет наблюдение от самостоятельной стратегии и смены тарифа."""
    db, cipher = state
    with db:
        store = Scheduler(db, cipher)
        assert proactive.evaluate(store, "a", Schedule(), None)["status"] == "denied"
        save_trusted_entitlements(db, cipher, "a", _settings(tier, mode=mode))
        for activity in ("monitoring", "forecasting", "alerting", "proposals"):
            result = proactive.evaluate(store, "a", Schedule(activity=activity), None)
            assert (result["status"] == "observed") == (tier in ("Max", "Ultra"))
        plan = Schedule(activity="replanning", grant_id="g", agent_id="bank", action="payment")
        assert proactive.evaluate(store, "a", plan, None)["status"] == "denied"
        save_trusted_entitlements(db, cipher, "a", _settings("Free", 2))
        assert proactive.evaluate(store, "a", Schedule(), None)["status"] == "denied"


def test_grant_revocation(state) -> None:
    """Перечитывает полномочие перед каждым решением без вызовов коннектора."""
    db, cipher = state
    with db:
        store = Scheduler(db, cipher)
        authority = AuthorityStore(db, cipher, "a")
        save_trusted_entitlements(db, cipher, "a", _settings("Ultra", mode="automatic"))
        authority.issue(
            dict(
                grant_id="g",
                agent_id="bank",
                action="payment",
                instrument="card",
                source=dict(provider="a", connection="c", account="b"),
                payee="p",
                risk="low",
                currency="RUB",
                valid_from="2020-01-01T00:00:00Z",
                expires_at="2099-01-01T00:00:00Z",
                per_operation="10",
                per_day="20",
                per_month="30",
            )
        )
        plan = Schedule(activity="replanning", grant_id="g", agent_id="bank", action="payment")
        assert proactive.evaluate(store, "a", plan, None)["status"] == "observed"
        authority.revoke("g")
        assert proactive.evaluate(store, "a", plan, None)["status"] == "denied"


def test_fake_clock_recurrence_retry_and_fence(state, monkeypatch: pytest.MonkeyPatch) -> None:
    """Сверяет пропуск периодов, замедление опроса, повторы и устаревшее поколение."""
    db, cipher = state
    now = datetime(2030, 1, 1, tzinfo=UTC)
    with db:
        store = Scheduler(db, cipher, lambda: now)
        save_trusted_entitlements(db, cipher, "a", _settings("Max"))
        task = store.enqueue("a", Schedule(interval=5, adaptive=True), due=now - timedelta(seconds=102))

        def claim():
            """Выдаёт очередное поколение в момент тестовых часов."""
            return db.execute(
                """UPDATE scheduled_tasks SET status='running', lease_owner='w', lease_until=%s, fence=fence+1
                   WHERE task_id=%s RETURNING *""",
                (now + timedelta(seconds=5), task),
            ).fetchone()

        stale = claim()
        current = claim()
        proactive.checkpoint(store, stale)
        assert not db.execute("SELECT 1 FROM task_events").fetchone()
        proactive.checkpoint(store, current)
        assert store.pending("a")[0]["due_at"] == now + timedelta(seconds=8)

        def timeout(*args):
            """Имитирует временный отказ чтения."""
            raise TimeoutError

        monkeypatch.setattr(proactive, "evaluate", timeout)
        now += timedelta(seconds=8)
        for delay in (1, 2, 4):
            proactive.checkpoint(store, claim())
            now += timedelta(seconds=delay)
            assert store.pending("a")[0]["due_at"] == now
        proactive.checkpoint(store, claim())
        assert not store.pending("a")


def test_adaptive_poll_reads_only_owner_changes(state) -> None:
    """Сокращает интервал при новом значении и сохраняет порог для следующего опроса."""
    db, cipher = state
    with db:
        store = Scheduler(db, cipher)
        save_trusted_entitlements(db, cipher, "alice", _settings("Max"))
        signal = AgentSignal(agent_id="bank", event_id="one", topic="balance", value=4, coalesce=True)
        source = publish(store, "alice", signal)["task_id"]
        poll = store.enqueue("alice", Schedule(interval=8, adaptive=True, minimum=2, source_task=source, above=5))

        def step(task: str) -> tuple[dict, Schedule]:
            """Проверяет зашифрованные квитанцию и состояние очередного шага."""
            row = db.execute(
                """UPDATE scheduled_tasks SET status='running',lease_owner='w',fence=fence+1,
                       lease_until=now()+interval '5 seconds' WHERE task_id=%s RETURNING *""",
                (task,),
            ).fetchone()
            proactive.checkpoint(store, row)
            key = f"step:{task}:{row['fence']}"
            receipt = db.execute("SELECT payload FROM task_events WHERE event_id=%s", (key,)).fetchone()[0]
            raw = db.execute("SELECT payload FROM scheduled_tasks WHERE task_id=%s", (task,)).fetchone()[0]
            return store.read("alice", "task_events", key, receipt), Schedule.model_validate(
                store.read("alice", "scheduled_tasks", task, raw)
            )

        step(source)
        assert store.latest("bob", source) is None
        assert step(poll)[0]["status"] == "unchanged"
        assert step(poll)[1].interval == 4
        publish(store, "alice", signal.model_copy(update={"event_id": "two", "value": 6}))
        step(source)
        receipt, plan = step(poll)
        assert receipt["value"] == 6 and plan.interval == 2


def test_downgrade_wins_before_checkpoint(state) -> None:
    """Проверяет смену версии из другой сессии после постановки события."""
    db, cipher = state
    path = postgres.state_locator()
    with db:
        save_trusted_entitlements(db, cipher, "a", _settings("Ultra", mode="automatic"))
        Scheduler(db, cipher).enqueue("a", Schedule())
    with closing(pg_support.connect(path)) as other, other:
        save_trusted_entitlements(other, cipher, "a", _settings("Free", version=2))
    with closing(Jobs(path, dict)) as jobs:
        jobs.start()
        deadline = time.monotonic() + 5
        while not (row := db.execute("SELECT status FROM scheduled_tasks WHERE status <> 'queued'").fetchone()):
            assert jobs.healthy() and time.monotonic() < deadline
            time.sleep(0.01)
        assert row[0] == "failed"


def test_expired_snapshot_fails_closed(state) -> None:
    """Проверяет отказ по истёкшей последней версии без отката на предыдущую."""
    db, cipher = state
    with db:
        store = Scheduler(db, cipher)
        save_trusted_entitlements(db, cipher, "alice", _settings("Ultra"))
        expiry = store.now() + timedelta(seconds=1)
        save_trusted_entitlements(db, cipher, "alice", Entitlements("2", 2, expiry, "Max", {}))
        db.execute("SELECT pg_sleep(1)")
        assert proactive.evaluate(store, "alice", Schedule(), None) == {"status": "denied"}


@pytest.mark.parametrize("reserved", [False, True])
def test_dispatch_checkpoint_atomicity_and_headroom(state, reserved: bool) -> None:
    """Проверяет остаток лимита и совместный откат расчёта и дочернего поручения."""
    from src.agent_runtime.storage.goals import PostgresGoalStore

    db, cipher = state
    now = db.execute("SELECT now()").fetchone()[0] - timedelta(days=2)
    deadline = now + timedelta(days=10)
    scope = dict(agent_id="bank", action="payment", grant_id="g")
    with db:
        store = Scheduler(db, cipher, lambda: now)
        goals = PostgresGoalStore(conn=db, state_cipher=cipher)
        authority = AuthorityStore(db, cipher, "alice")
        save_trusted_entitlements(db, cipher, "alice", _settings("Ultra", mode="automatic"))
        authority.issue(dict(
            **scope, instrument="card", source=dict(provider="a", connection="c", account="b"),
            payee="p", risk="low", currency="RUB", valid_from="2020-01-01T00:00:00Z",
            expires_at="2099-01-01T00:00:00Z", per_operation="50", per_day="50", per_month="500",
        ))
        if reserved:
            authority.reserve("g", "previous", "41")
        plan = Schedule(source_task="goal:reserve", interval=43200, activity="replanning", **scope)
        task = store.enqueue("alice", plan)

        def observe(amount: str) -> None:
            """Фиксирует измерение через штатный шаг с проверкой поколения."""
            save = goals.update_goal if goals.get_goal("alice", "reserve") else goals.create_goal
            save("alice", "reserve", {
                "title": "Резерв",
                "horizon": {"horizon_type": "short", "deadline": deadline},
                "progress": {"status": "active", "current_amount": amount, "target_amount": "200",
                             "currency": "RUB", "updated_at": now},
            })
            row = db.execute(
                """UPDATE scheduled_tasks SET status='running',lease_owner='w',fence=fence+1,
                   lease_until=now()+interval '5 seconds' WHERE task_id=%s RETURNING *""", (task,),
            ).fetchone()
            proactive.checkpoint(store, row)

        observe("100")
    now += timedelta(days=1)
    query = "SELECT * FROM scheduled_tasks WHERE starts_with(dedup_key,'dispatch:')"
    with pytest.raises(RuntimeError), db:
        observe("101")
        assert len(db.execute(query).fetchall()) == (0 if reserved else 1)
        raise RuntimeError
    assert not db.execute(query).fetchone()
    with db:
        assert goals.get_latest_plan_version("alice", "forecast:" + task) is None
        observe("101")
        child = db.execute(query).fetchone()
        key = f"step:{task}:2"
        receipt = db.execute("SELECT payload FROM task_events WHERE event_id=%s", (key,)).fetchone()[0]
        result = store.read("alice", "task_events", key, receipt)
        if reserved:
            assert child is None and result["decision"] == "manual_review"
            return
        assert child["dedup_key"] == f"dispatch:{task}:2" and child["status"] == "queued"
        request = proactive.DelegatedDispatch.model_validate(
            store.read("alice", "scheduled_tasks", child["task_id"], child["payload"])
        )
        assert request.plan_version == result["plan_version"] == 1
        assert request.amount == "10.00" and request.goal_id == "reserve" and request.source_fence == 2
        assert request.operation_id == child["task_id"] and child["due_at"] == now


def test_legacy_provider_event_replay_without_goal_id(state) -> None:
    """Проверяет идемпотентный повтор старого события без ключа goal_id в task_events."""
    from src.agent_runtime.jobs.events import _key

    db, cipher = state
    signal = ProviderSignal(
        provider="bank",
        connection_id="conn-legacy",
        event_id="ev-legacy-1",
        topic="balance",
        value=42.5,
    )
    legacy_payload = signal.model_dump()
    legacy_payload.pop("goal_id")
    assert "goal_id" not in legacy_payload

    with db:
        store = Scheduler(db, cipher)
        event = _key("alice", "provider", signal.provider, signal.connection_id, signal.event_id)
        task_id = store.enqueue("alice", Schedule(event=event, activity="monitoring"), key="event:" + event)
        db.execute(
            "INSERT INTO task_events (client_id,event_id,task_id,fence,payload) VALUES (%s,%s,%s,%s,%s)",
            ("alice", event, task_id, 0, store.seal("alice", "task_events", event, legacy_payload)),
        )
        # Идентичный повтор с goal_id=None обязан возвращать сохранённую квитанцию без 422.
        assert publish(store, "alice", signal) == {"task_id": task_id, "accepted": True}
        # Конфликт по goal_id или значению по-прежнему отклоняется.
        with pytest.raises(ValueError):
            publish(store, "alice", signal.model_copy(update={"goal_id": "reserve"}))
        with pytest.raises(ValueError):
            publish(store, "alice", signal.model_copy(update={"value": 43.0}))
