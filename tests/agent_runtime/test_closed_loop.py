"""Проверяет прогноз по сохранённой цели через штатный шаг диспетчера."""

from contextlib import closing
from datetime import UTC, datetime, timedelta

import pytest

from src.agent_runtime.jobs.proactive import checkpoint
from src.agent_runtime.jobs.scheduler import Schedule, Scheduler
from src.agent_runtime.storage import postgres
from src.agent_runtime.storage.authority import AuthorityStore
from src.agent_runtime.storage.entitlements import Entitlements, save_trusted_entitlements
from src.agent_runtime.storage.goals import PostgresGoalStore
from tests.helpers import pg_support


@pytest.mark.parametrize("tier", ["Max", "Ultra"])
def test_prediction_and_feedback(tier: str) -> None:
    """Отличает предложение от версии стратегии и проверяет сходимость и отзыв."""
    path = postgres.state_locator()
    cipher = postgres.resolve_state_cipher(path)
    now = datetime(2032, 1, 1, tzinfo=UTC)
    deadline = now + timedelta(days=10)
    with closing(pg_support.connect(path)) as db, db:
        store = Scheduler(db, cipher, lambda: now)
        goals = PostgresGoalStore(conn=db, state_cipher=cipher)
        authority = AuthorityStore(db, cipher, "alice")
        settings = Entitlements("1", 1, datetime(2099, 1, 1, tzinfo=UTC), tier, {"payment": "automatic"})
        save_trusted_entitlements(db, cipher, "alice", settings)
        scope = dict(agent_id="bank", action="payment", grant_id="g")
        authority.issue(dict(
            **scope, instrument="card", source=dict(provider="a", connection="c", account="b"),
            payee="p", risk="low", currency="RUB", valid_from="2020-01-01T00:00:00Z",
            expires_at="2099-01-01T00:00:00Z", per_operation="50", per_day="50", per_month="500",
        ))
        schedule = Schedule(
            source_task="goal:reserve", interval=86400, activity="replanning" if tier == "Ultra" else "proposals",
            **(scope if tier == "Ultra" else {}),
        )
        task = store.enqueue("alice", schedule)

        def step(amount: str | None = None) -> dict:
            """Обновляет измерение и читает квитанцию конкретного поколения."""
            if amount is not None:
                payload = dict(
                    title="Резерв", horizon=dict(horizon_type="short", deadline=deadline),
                    progress=dict(status="active", current_amount=amount, target_amount="200",
                                  currency="RUB", updated_at=now),
                )
                save = goals.update_goal if goals.get_goal("alice", "reserve") else goals.create_goal
                save("alice", "reserve", payload)
            row = db.execute(
                """UPDATE scheduled_tasks SET status='running',lease_owner='w',fence=fence+1,
                       lease_until=%s WHERE task_id=%s RETURNING *""",
                (now + timedelta(seconds=5), task),
            ).fetchone()
            checkpoint(store, row)
            key = f"step:{task}:{row['fence']}"
            receipt = db.execute("SELECT payload FROM task_events WHERE event_id=%s", (key,)).fetchone()
            return store.read("alice", "task_events", key, receipt[0])

        assert step("100")["decision"] == "baseline"
        now += timedelta(days=1)
        first = step("101")
        assert first["shortfall"] == "90.00"
        assert first["alternatives"] == {"single": "90.00", "daily": "10.00", "days": 9}
        assert first["decision"] == ("strategy" if tier == "Ultra" else "proposal")
        assert step()["decision"] == "unchanged"
        now += timedelta(days=1)
        second = step("102")
        if tier == "Ultra":
            assert second["deviation"] == "-9.00"
            assert second["plan_version"] == 2
            assert len(goals.replay_plan_history("alice", "forecast:" + task)) == 2
            authority.revoke("g")
            assert step()["status"] == "denied"
        else:
            assert goals.get_latest_plan_version("alice", "forecast:" + task) is None
            now += timedelta(days=2)
            assert step()["decision"] == "refresh_required"
