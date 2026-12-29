"""Проверяет прогноз по сохранённой цели через штатный шаг диспетчера."""

from contextlib import closing
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest

from src.agent_runtime.jobs.queue import Jobs
from src.agent_runtime.jobs.scheduler import Schedule, Scheduler
from src.agent_runtime.storage import postgres
from src.agent_runtime.storage.authority import AuthorityError, AuthorityStore
from src.agent_runtime.storage.entitlements import Entitlements, save_trusted_entitlements
from src.agent_runtime.storage.goals import PostgresGoalStore


@pytest.mark.parametrize("scenario", [
    "proposal", "disabled", "conflict", "strategy", "expired", "timeout", "decline", "exact", "satisfied", "monthly", "horizon",
])
def test_prediction_and_feedback(scenario: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет расчёт и повторы через захват задания и расшифрованную квитанцию очереди."""
    path = postgres.state_locator()
    cipher = postgres.resolve_state_cipher(path)
    tier = "Max" if scenario in {"proposal", "disabled"} else "Ultra"
    with closing(Jobs(path, dict, enabled=False)) as jobs:
        jobs.start()
        with jobs._db as db:
            _run_scenario(jobs, db, cipher, scenario, tier, monkeypatch)


def _run_scenario(jobs, db, cipher, scenario, tier, monkeypatch) -> None:
    """Сохраняет ревизии цели и управляет временем наблюдений независимо от часов аренды."""
    now = db.execute("SELECT now()").fetchone()[0] - timedelta(days=5)
    monkeypatch.setattr(Scheduler, "now", lambda self: now)
    deadline = now + (timedelta(seconds=303) if scenario == "exact" else timedelta(days=10))
    expiry = deadline - timedelta(days=1) if scenario == "horizon" else datetime(2099, 1, 1, tzinfo=UTC)
    store = Scheduler(db, cipher, lambda: now)
    goals = PostgresGoalStore(conn=db, state_cipher=cipher)
    authority = AuthorityStore(db, cipher, "alice")
    mode = {"proposal": "manual", "disabled": "disabled"}.get(scenario, "automatic")
    settings = Entitlements("1", 1, datetime(2099, 1, 1, tzinfo=UTC), tier, {"payment": mode})
    save_trusted_entitlements(db, cipher, "alice", settings)
    scope = dict(agent_id="bank", action="payment", grant_id="g")
    authority.issue(dict(
        **scope, instrument="card", source=dict(provider="a", connection="c", account="b"),
        payee="p", risk="low", currency="RUB", valid_from="2020-01-01T00:00:00Z",
        expires_at=expiry.isoformat(), per_operation="50", per_day="50",
        per_month="80" if scenario == "monthly" else "500",
    ))
    schedule = Schedule(
        source_task="goal:reserve", interval=43200, adaptive=scenario == "satisfied", minimum=60,
        activity="replanning" if tier == "Ultra" else "proposals",
        **(scope if tier == "Ultra" else {}),
    )
    task = store.enqueue("alice", schedule)

    def step(amount: str | None = None) -> dict:
        """Обновляет измерение и читает квитанцию конкретного поколения."""
        if amount is not None:
            payload = dict(
                title="Резерв",
                conflicts=[dict(conflict_id="c", conflicting_goal_id="other", kind="budget",
                                severity="high", description="Проверка", resolved=scenario != "conflict")],
                horizon=dict(horizon_type="short", deadline=deadline),
                progress=dict(status="active", current_amount=amount,
                              target_amount="201" if scenario == "exact" else "200",
                              currency="RUB", updated_at=now),
            )
            save = goals.update_goal if goals.get_goal("alice", "reserve") else goals.create_goal
            save("alice", "reserve", payload)
        db.execute("UPDATE scheduled_tasks SET due_at=%s WHERE task_id=%s", (now, task))
        assert jobs._background_step()
        row = db.execute("SELECT fence FROM scheduled_tasks WHERE task_id=%s", (task,)).fetchone()
        key = f"step:{task}:{row['fence']}"
        receipt = db.execute("SELECT payload FROM task_events WHERE event_id=%s", (key,)).fetchone()
        return store.read("alice", "task_events", key, receipt[0])

    assert step("100")["decision"] == "baseline"
    if scenario == "exact":
        now += timedelta(seconds=3)
        exact = step("101")
        assert exact["decision"] == "on_track" and exact["shortfall"] == "0.00"
        return
    if scenario == "decline":
        now += timedelta(seconds=1)
        assert step("99")["shortfall"] == "200.00"
        return
    now += timedelta(days=1)
    if scenario == "satisfied":
        assert step("200")["decision"] == "satisfied"
        payload = db.execute("SELECT payload FROM scheduled_tasks WHERE task_id=%s", (task,)).fetchone()[0]
        assert store.read("alice", "scheduled_tasks", task, payload)["interval"] == 120
        return
    if scenario in {"timeout", "expired"}:
        active = AuthorityStore.active
        calls = 0

        def fail_second_read(self, key):
            """Имитирует отказ на повторной проверке непосредственно перед записью стратегии."""
            nonlocal calls
            calls += 1
            if calls == 2:
                if scenario == "expired":
                    raise AuthorityError()
                raise postgres.OperationalError()
            return active(self, key)

        monkeypatch.setattr(AuthorityStore, "active", fail_second_read)
        assert step("101") == {"status": "denied" if scenario == "expired" else "retry"}
        if scenario == "expired":
            return
    first = step("101" if scenario != "timeout" else None)
    if scenario in {"monthly", "horizon", "conflict"}:
        assert first["decision"] == "manual_review"
        return
    assert first["shortfall"] == "90.00"
    assert first["alternatives"] == {"single": "90.00", "daily": "10.00", "days": 9}
    assert first["decision"] == ("strategy" if tier == "Ultra" else "proposal")
    assert step()["decision"] == "unchanged"
    if scenario == "timeout":
        calls = 0
        now += timedelta(days=1)
        assert step("102") == {"status": "retry"}
        second = step()
    else:
        now += timedelta(days=1)
        second = step("102")
    if tier == "Ultra":
        assert Decimal(first["measurement"]["expected"]) == Decimal("106.50")
        assert second["deviation"] == "-4.50"
        assert second["plan_version"] == 2
        assert len(goals.replay_plan_history("alice", "forecast:" + task)) == 2
        authority.revoke("g")
        assert step()["status"] == "denied"
    else:
        assert goals.get_latest_plan_version("alice", "forecast:" + task) is None
        now += timedelta(days=2)
        assert step()["decision"] == "refresh_required"
