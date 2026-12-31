"""Проверяет постоянную очередь API с реальными дочерними процессами и временными ключами."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
from pathlib import Path
from tests.helpers import pg_support
import time
from typing import Any, Iterator
from unittest.mock import MagicMock

import pytest

from src.agent_runtime.jobs.queue import JobError, Jobs
from src.agent_runtime.jobs.worker import _outcome
from src.common.wire.rag import REPORT_SUBGRAPHS


def _execute(**params: Any) -> dict[str, Any]:
    """Имитирует блокировку, ошибку или результат графа без сети."""
    if params["message"] == "wait":
        time.sleep(60)
    if params["message"] == "fail":
        raise PermissionError("never-expose")
    if params["message"] == "model":
        return {"status": "model_error", "route": "rag"}
    return {"status": "answer", "data": params}


@contextmanager
def _running(path: Path, **options: Any) -> Iterator[Jobs]:
    """Останавливает фоновые процессы, даже если проверка завершилась ошибкой."""
    jobs = Jobs(str(path), _execute, **options)
    jobs.start()
    try:
        yield jobs
    finally:
        jobs.close()
        assert not jobs.healthy()


def _wait(jobs: Jobs, task_id: str, expected: str) -> dict[str, Any]:
    """Ожидает наблюдаемый переход задачи с ограничением времени."""
    deadline = time.monotonic() + 30
    while True:
        task = jobs.get("client", task_id)
        if task["status"] == expected:
            return task
        assert task["status"] in ("queued", "running") and time.monotonic() < deadline, task
        time.sleep(0.02)


def test_jobs_idempotency_isolation_and_encryption(tmp_path: Path) -> None:
    """Проверяет конкурентный повтор, конфликт параметров и чтение только своим клиентом."""
    path = tmp_path / "runtime.db"
    text = "private-message-001"
    with _running(path) as jobs:
        assert jobs.healthy()
        thread = jobs.create("client", "create")["thread_id"]
        assert jobs.create("client", "create") == {"thread_id": thread}
        assert jobs.create("other", "create")["thread_id"] != thread
        with pytest.raises(JobError, match="not_found"):
            jobs.submit("other", "same", thread, message=text)
        with pytest.raises(JobError, match="idempotency_conflict"):
            jobs.submit("client", "create", thread, message=text)
        with ThreadPoolExecutor(max_workers=4) as pool:
            tasks = list(pool.map(lambda _: jobs.submit("client", "same", thread, message=text), range(8)))
        task_id = tasks[0]["task_id"]
        assert {task["task_id"] for task in tasks} == {task_id}
        with pytest.raises(JobError, match="idempotency_conflict"):
            jobs.submit("client", "same", thread, message="different")
        with pytest.raises(JobError, match="idempotency_conflict"):
            jobs.create("client", "same")
        with pytest.raises(JobError, match="not_found"):
            jobs.get("other", task_id)
        with pytest.raises(JobError, match="not_found"):
            jobs.cancel("other", task_id)
        done = _wait(jobs, task_id, "succeeded")
        assert done["result"]["data"]["message"] == text
        page = jobs.history_page("client", "history", thread=thread, limit=50, cursor=None)
        assert [item["text"] for item in page["items"]] == [text]
        assert text.encode() not in pg_support.dump_bytes(path)
        assert not path.exists()
    with _running(path) as jobs:
        assert jobs.submit("client", "same", thread, message=text) == done
    key = tmp_path / "runtime.db.jobs.key"
    key.write_bytes(bytes(32))
    with pytest.raises(ValueError, match="Ключ очереди"):
        Jobs(str(path), _execute).start()
    key.unlink()
    with pytest.raises(FileNotFoundError):
        Jobs(str(path), _execute).start()
    assert not key.exists()


def test_jobs_shutdown_recovery_and_limits(tmp_path: Path) -> None:
    """Не воспроизводит начатую задачу после рестарта и восстанавливает только ожидающую."""
    path = tmp_path / "state.db"
    with _running(path, workers=1, capacity=2) as jobs:
        with pytest.raises(pg_support.postgres.OperationalError):
            Jobs(str(path), _execute).start()
        first, second, third = [jobs.create("client", i)["thread_id"] for i in ("1", "2", "3")]
        running = jobs.submit("client", "run", first, message="wait")["task_id"]
        _wait(jobs, running, "running")
        with pytest.raises(JobError, match="not_cancellable"):
            jobs.cancel("client", running)
        with pytest.raises(JobError, match="thread_busy"):
            jobs.submit("client", "busy", first, message="any")
        queued = jobs.submit("client", "cancel", second, message="text")["task_id"]
        with pytest.raises(JobError, match="queue_full"):
            jobs.submit("client", "full", third, message="any")
        live = jobs.metrics()
        assert (live["running"], live["queued"], live["active_dialogs"]) == (1, 1, 2)
        assert live["authorized_api"] and live["processed"] == 0 and live["average_ms"] is None
        cancelled = jobs.cancel("client", queued)
        assert cancelled["status"] == "cancelled"
        assert jobs.cancel("client", queued) == cancelled
        decision = jobs.submit("client", "decision", second, message="after restart")["task_id"]
    with _running(path, enabled=False) as jobs:
        assert jobs.healthy()
        assert jobs.metrics()["authorized_api"] is False
        with pytest.raises(JobError, match="unavailable"):
            jobs.get("client", decision)
    # Воспроизводит дисковое состояние после аварии между отправкой и сохранением ответа.
    db = pg_support.connect(path)
    try:
        assert db.execute("SELECT status FROM job_tasks WHERE task_id=%s", (decision,)).fetchone() == ["queued"]
        assert db.execute("SELECT status FROM job_tasks WHERE task_id=%s", (running,)).fetchone() == ["interrupted"]
        db.execute("UPDATE job_tasks SET status='running', error=NULL WHERE task_id=%s", (running,))
        db.commit()
    finally:
        db.close()
    with _running(path) as jobs:
        assert jobs.get("client", queued) == cancelled
        interrupted = jobs.get("client", running)
        assert interrupted["status"] == "interrupted"
        assert interrupted["error"] == "reconciliation_required"
        item, = jobs.history_page("client", "history", thread=first, limit=50, cursor=None)["items"]
        assert (item["text"], item["task_id"], item["status"]) == ("wait", running, "interrupted")
        assert jobs.submit("client", "run", first, message="wait") == interrupted
        data = _wait(jobs, decision, "succeeded")["result"]["data"]
        assert data["client_id"] == "client" and data["message"] == "after restart"


def test_jobs_reject_modified_payload(tmp_path: Path) -> None:
    """Отклоняет перенос шифротекста в другую задачу того же клиента без исполнения."""
    path = tmp_path / "state.db"
    with _running(path, workers=1) as jobs:
        first, second = [jobs.create("client", item)["thread_id"] for item in ("a", "b")]
        running = jobs.submit("client", "active", first, message="wait")["task_id"]
        _wait(jobs, running, "running")
        queued = jobs.submit("client", "next", second, message="text")["task_id"]
    db = pg_support.connect(path)
    try:
        db.execute(
            "UPDATE job_tasks SET status='queued', payload=(SELECT payload FROM job_tasks WHERE task_id=%s) "
            "WHERE task_id=%s",
            (queued, running),
        )
        db.execute("UPDATE job_tasks SET payload=%s WHERE task_id=%s", (b"short", queued))
        db.commit()
    finally:
        db.close()
    with _running(path) as jobs:
        for task in (running, queued):
            assert _wait(jobs, task, "failed")["error"] == "invalid_payload"
        assert jobs.healthy()


def test_jobs_error_boundary(tmp_path: Path) -> None:
    """Различает ошибку модели, отказ полномочий и таймаут, не раскрывает текст исключения."""
    path = tmp_path / "state.db"
    with _running(path) as jobs:
        first = jobs.create("client", "one")["thread_id"]
        second = jobs.create("client", "two")["thread_id"]
        for args in (
            {},
            {"message": "msg", "approved": True},
            {"approved": True},
            {"approved": 1, "operation_id": "x"},
        ):
            with pytest.raises(JobError, match="invalid_request"):
                jobs.submit("client", "invalid", first, **args)
        denied = jobs.submit("client", "fail", first, message="fail")
        model = jobs.submit("client", "error", second, message="model")
        failure = _wait(jobs, denied["task_id"], "failed")
        assert failure["error"] == "access_denied" and failure["result"] is None
        assert _wait(jobs, model["task_id"], "failed")["error"] == "model_error"
        live = jobs.metrics()
        assert live["errors"] == live["processed"] == 2
        assert live["average_ms"] > 0 and live["active_dialogs"] == 0
        rag = next(item for item in live["subgraphs"] if item["name"] == "rag")
        assert rag["errors"] == rag["processed"] == 1 and rag["average_ms"] > 0
    with _running(path, timeout=0.2) as jobs:
        task = jobs.submit("client", "slow", first, message="wait")
        assert _wait(jobs, task["task_id"], "interrupted")["error"] == "execution_timeout"
        assert jobs.healthy()


@pytest.mark.parametrize("status", ["plan_completed", "plan_abstained", "clarify", "plan_error", "plan_limit"])
def test_worker_maps_plan_outcomes(status: str) -> None:
    """Сохраняет отказ от вывода и уточнение как успешные ответы, а сбои как ошибки."""
    raw = json.dumps({"route": "plan", "status": status}).encode()
    failed = status in {"plan_error", "plan_limit"}
    assert _outcome(raw) == ("failed" if failed else "succeeded", status if failed else None, raw)
    assert _outcome(b"reconciliation_required") == ("interrupted", "reconciliation_required", None)


def _reserve_and_reply(**params: Any) -> dict[str, Any]:
    """Резервирует консультацию Free по доверенному контексту и возвращает заданный статус."""
    from contextlib import closing

    from src.agent_runtime.storage import postgres
    from src.agent_runtime.storage.entitlements import ClaimedJobContext, reserve_free_consultation

    pg_support.use_worker_state()
    ctx = ClaimedJobContext.from_wire(params["job_context"])
    cipher = postgres.resolve_state_cipher(postgres.state_locator())
    with closing(postgres.open_postgres(postgres.state_locator(), require_entitlements=True)) as db, db:
        res = reserve_free_consultation(db, cipher, ctx.to_consultation())
        assert res.acquired
    if params["message"] == "slow":
        time.sleep(60)
    if params["message"] == "clarify":
        return {"status": "clarify", "route": "clarify", "message": "Уточни запрос."}
    return {"status": "answer", "route": "answer", "message": "Ответ."}


def test_jobs_atomic_commit_rollover_crash_and_stale_fencing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Проверяет освобождение при clarify и сбое, полуночный перенос и отклонение устаревшего поколения."""
    from contextlib import closing
    from datetime import UTC, datetime, timedelta

    from src.agent_runtime.storage import postgres
    from src.agent_runtime.storage.entitlements import (
        ClaimedJobContext,
        Entitlements,
        save_trusted_entitlements,
    )

    path = tmp_path / "quota_jobs"
    monkeypatch.setenv("TEST_RUNTIME_STATE", str(path))
    cipher = postgres.resolve_state_cipher(path)
    with closing(postgres.open_postgres(path, require_entitlements=True)) as db, db:
        save_trusted_entitlements(
            db, cipher, "client", Entitlements("s1", 1, datetime(2099, 1, 1, tzinfo=UTC), "Free", {})
        )

    # 1. Неконсультационный исход (clarify) освобождает резерв; answer списывает ровно 1 раз.
    with closing(Jobs(str(path), _reserve_and_reply, workers=1, timeout=10)) as jobs:
        jobs.start()
        thread = jobs.create("client", "t-1")["thread_id"]
        clarify_task = jobs.submit("client", "r-clarify", thread, message="clarify")["task_id"]
        assert _wait(jobs, clarify_task, "succeeded")["result"]["status"] == "clarify"
        with closing(pg_support.connect(path)) as db:
            assert tuple(db.execute("SELECT reserved, consumed FROM consultation_counters").fetchone()) == (0, 0)

        answer_task = jobs.submit("client", "r-answer", thread, message="answer")["task_id"]
        assert _wait(jobs, answer_task, "succeeded")["result"]["status"] == "answer"
        with closing(pg_support.connect(path)) as db:
            assert tuple(db.execute("SELECT reserved, consumed FROM consultation_counters").fetchone()) == (0, 1)

    # 2. После рестарта списанный результат доступен, повторное списание не происходит.
    with closing(Jobs(str(path), _reserve_and_reply, workers=1, timeout=0.3)) as jobs:
        jobs.start()
        assert jobs.get("client", answer_task)["status"] == "succeeded"
        with closing(pg_support.connect(path)) as db:
            assert tuple(db.execute("SELECT reserved, consumed FROM consultation_counters").fetchone()) == (0, 1)

        # 3. Прерывание по таймауту повышает fence и освобождает резерв без списания.
        slow_task = jobs.submit("client", "r-slow", thread, message="slow")["task_id"]
        assert _wait(jobs, slow_task, "interrupted")["error"] == "execution_timeout"
        with closing(pg_support.connect(path)) as db:
            assert tuple(db.execute("SELECT reserved, consumed FROM consultation_counters").fetchone()) == (0, 1)
            sched = db.execute("SELECT status, fence FROM scheduled_tasks WHERE task_id=%s", (slow_task,)).fetchone()
            assert sched["status"] == "failed" and sched["fence"] >= 2

    # 4. Перенос через московскую полночь: восстановление освобождает только вчерашний день.
    with closing(pg_support.connect(path)) as db, db:
        day = db.execute("SELECT (clock_timestamp() AT TIME ZONE 'Europe/Moscow')::date").fetchone()[0]
        yesterday = day - timedelta(days=1)
        db.execute(
            "INSERT INTO consultation_counters (client_id, quota_day, reserved) VALUES ('client', %s, 1)",
            (yesterday,),
        )
        old_tid = "yesterday-task"
        old_req = "aa" * 32
        old_fp = b"\x33" * 32
        sched_payload = cipher.encrypt_bytes(b"{}", table="scheduled_tasks", row_key=old_tid, client_id="client")
        db.execute(
            """INSERT INTO job_tasks (task_id, thread_id, owner, request_id, fingerprint, status, payload)
               VALUES (%s, %s, %s, %s, %s, 'running', NULL)""",
            (old_tid, thread, b"\x44" * 32, bytes.fromhex(old_req), old_fp),
        )
        db.execute(
            """INSERT INTO scheduled_tasks
               (client_id, task_id, dedup_key, due_at, status, lease_owner, lease_until, fence, payload)
               VALUES ('client', %s, %s, clock_timestamp(), 'running', 'crashed',
                       clock_timestamp() + interval '1 hour', 1, %s)""",
            (old_tid, old_req, sched_payload),
        )
        db.execute(
            """INSERT INTO consultation_reservations
               (client_id, request_id, fingerprint, task_id, quota_day, fence)
               VALUES ('client', %s, %s, %s, %s, 1)""",
            (old_req, old_fp, old_tid, yesterday),
        )
    with closing(Jobs(str(path), _reserve_and_reply, workers=1, timeout=5)) as jobs:
        jobs.start()
        with closing(pg_support.connect(path)) as db:
            rows = db.execute(
                "SELECT quota_day, reserved, consumed FROM consultation_counters ORDER BY quota_day"
            ).fetchall()
            assert [(r["quota_day"], r["reserved"], r["consumed"]) for r in rows] == [
                (yesterday, 0, 0),
                (day, 0, 1),
            ]
            fenced = db.execute("SELECT status, fence FROM scheduled_tasks WHERE task_id=%s", (old_tid,)).fetchone()
            assert fenced["status"] == "failed" and fenced["fence"] == 2

        # 5. Устаревшее завершение от воркера со старым fence отклоняется и не меняет статус/квоту.
        stale_row = {"task_id": old_tid, "owner": jobs._digest("owner", "client")}
        stale_ctx = ClaimedJobContext("client", old_tid, old_req, old_fp.hex(), 1)
        with jobs._condition:
            committed = jobs._commit_outcome(
                stale_row, stale_ctx, "succeeded", None, None, {"status": "answer"}, 0.1, "answer"
            )
        assert committed is False
        with closing(pg_support.connect(path)) as db:
            rows = db.execute(
                "SELECT quota_day, reserved, consumed FROM consultation_counters ORDER BY quota_day"
            ).fetchall()
            assert [(r["quota_day"], r["reserved"], r["consumed"]) for r in rows] == [
                (yesterday, 0, 0),
                (day, 0, 1),
            ]


def _reserve_then_sleep_and_reply(**params: Any) -> dict[str, Any]:
    """Резервирует квоту, ждёт истечения аренды и пытается вернуть ответ."""
    from contextlib import closing

    from src.agent_runtime.storage import postgres
    from src.agent_runtime.storage.entitlements import ClaimedJobContext, reserve_free_consultation

    pg_support.use_worker_state()
    ctx = ClaimedJobContext.from_wire(params["job_context"])
    cipher = postgres.resolve_state_cipher(postgres.state_locator())
    with closing(postgres.open_postgres(postgres.state_locator(), require_entitlements=True)) as db, db:
        res = reserve_free_consultation(db, cipher, ctx.to_consultation())
        assert res.acquired
    if params["message"] == "expire-lease":
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            with closing(postgres.open_postgres(postgres.state_locator(), require_entitlements=True)) as db:
                expired = db.execute(
                    "SELECT lease_until <= clock_timestamp() FROM scheduled_tasks WHERE task_id=%s",
                    (ctx.task_id,),
                ).fetchone()
                if expired and expired[0]:
                    break
            time.sleep(0.05)
    return {"status": "answer", "route": "answer", "message": "Устаревший ответ."}


def test_jobs_live_lease_expiry_reconciles_without_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Живое истечение аренды отклоняет устаревший результат, разблокирует диалог и освобождает резерв."""
    from contextlib import closing
    from datetime import UTC, datetime

    from src.agent_runtime.storage import postgres
    from src.agent_runtime.storage.entitlements import (
        ClaimedJobContext,
        Entitlements,
        save_trusted_entitlements,
    )

    path = tmp_path / "live_expiry"
    monkeypatch.setenv("TEST_RUNTIME_STATE", str(path))
    cipher = postgres.resolve_state_cipher(path)
    with closing(postgres.open_postgres(path, require_entitlements=True)) as db, db:
        save_trusted_entitlements(
            db, cipher, "client", Entitlements("s1", 1, datetime(2099, 1, 1, tzinfo=UTC), "Free", {})
        )

    with closing(Jobs(str(path), _reserve_then_sleep_and_reply, workers=1, timeout=15)) as jobs:
        jobs.start()
        thread = jobs.create("client", "t-exp")["thread_id"]
        task_id = jobs.submit("client", "r-exp", thread, message="expire-lease")["task_id"]
        _wait(jobs, task_id, "running")

        # Ждём появления резерва, затем принудительно истекаем аренду в PostgreSQL без рестарта очереди.
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            with closing(pg_support.connect(path)) as db:
                reserved = db.execute(
                    "SELECT status FROM consultation_reservations WHERE task_id=%s", (task_id,)
                ).fetchone()
                if reserved and reserved["status"] == "reserved":
                    break
            time.sleep(0.02)
        with closing(pg_support.connect(path)) as db, db:
            db.execute(
                "UPDATE scheduled_tasks SET lease_until = clock_timestamp() - interval '1 second' WHERE task_id=%s",
                (task_id,),
            )

        reconciled = _wait(jobs, task_id, "interrupted")
        assert reconciled["error"] == "lease_expired"
        assert reconciled["result"] is None
        with closing(pg_support.connect(path)) as db:
            sched = db.execute("SELECT status, fence FROM scheduled_tasks WHERE task_id=%s", (task_id,)).fetchone()
            assert sched["status"] == "failed" and sched["fence"] == 2
            res_row = db.execute(
                "SELECT status FROM consultation_reservations WHERE task_id=%s", (task_id,)
            ).fetchone()
            assert res_row["status"] == "released"
            assert tuple(db.execute("SELECT reserved, consumed FROM consultation_counters").fetchone()) == (0, 0)

        # Диалог разблокирован: новое сообщение в том же потоке принимается и успешно завершается.
        follow_up = jobs.submit("client", "r-after", thread, message="fresh")["task_id"]
        done = _wait(jobs, follow_up, "succeeded")
        assert done["result"]["status"] == "answer"
        with closing(pg_support.connect(path)) as db:
            assert tuple(db.execute("SELECT reserved, consumed FROM consultation_counters").fetchone()) == (0, 1)

        # Более новое поколение задачи не затрагивается устаревшим вызовом _commit_outcome.
        with closing(pg_support.connect(path)) as db, db:
            db.execute(
                """UPDATE scheduled_tasks
                   SET status='running', lease_owner='newer', lease_until=clock_timestamp() + interval '1 hour',
                       fence=3
                   WHERE task_id=%s""",
                (task_id,),
            )
        stale_row = {"task_id": task_id, "owner": jobs._digest("owner", "client")}
        stale_ctx = ClaimedJobContext("client", task_id, "bb" * 32, (b"\x11" * 32).hex(), 1)
        with jobs._condition:
            assert jobs._commit_outcome(
                stale_row, stale_ctx, "succeeded", None, None, {"status": "answer"}, 0.1, "answer"
            ) is False
        with closing(pg_support.connect(path)) as db:
            sched = db.execute("SELECT status, fence FROM scheduled_tasks WHERE task_id=%s", (task_id,)).fetchone()
            assert sched["status"] == "running" and sched["fence"] == 3

    # Рестарт очереди после исторического live lease expiry не должен фенсить новое работающее поколение.
    with closing(Jobs(str(path), _reserve_then_sleep_and_reply, workers=1, timeout=15)) as restarted:
        restarted.start()
        assert restarted.healthy()
        with closing(pg_support.connect(path)) as db:
            sched = db.execute(
                "SELECT status, fence, lease_owner, lease_until FROM scheduled_tasks WHERE task_id=%s",
                (task_id,),
            ).fetchone()
            assert sched["status"] == "running"
            assert sched["fence"] == 3
            assert sched["lease_owner"] == "newer"
            assert sched["lease_until"] is not None


def test_jobs_startup_recovery_preserves_unrelated_scheduled_tasks(tmp_path: Path) -> None:
    """Восстановление очереди при старте не затрагивает чужие строки scheduled_tasks без job_tasks."""
    from contextlib import closing

    from src.agent_runtime.storage import postgres

    path = tmp_path / "unrelated_sched"
    cipher = postgres.resolve_state_cipher(path)
    with closing(postgres.open_postgres(path, require_entitlements=True)) as db, db:
        payload = cipher.encrypt_bytes(
            b'{"kind":"monitor"}', table="scheduled_tasks", row_key="ext-monitor-1", client_id="alice"
        )
        db.execute(
            """INSERT INTO scheduled_tasks
               (client_id, task_id, dedup_key, due_at, status, lease_owner, lease_until, fence, payload)
               VALUES ('alice', 'ext-monitor-1', 'ext-dedup-1', clock_timestamp(), 'running', 'monitor-worker',
                       clock_timestamp() + interval '1 hour', 1, %s)""",
            (payload,),
        )
    with _running(path) as jobs:
        assert jobs.healthy()
        with closing(pg_support.connect(path)) as db:
            row = db.execute(
                "SELECT status, lease_owner, lease_until, fence FROM scheduled_tasks WHERE task_id='ext-monitor-1'"
            ).fetchone()
            assert row["status"] == "running"
            assert row["lease_owner"] == "monitor-worker"
            assert row["lease_until"] is not None
            assert row["fence"] == 1


def test_fair_background_quantum(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """После восьми ответов пропускает один фоновый шаг и сразу возвращается к диалогу."""
    from src.agent_runtime.jobs import proactive
    from src.agent_runtime.jobs.scheduler import Schedule, Scheduler
    from src.agent_runtime.jobs.worker import GramineWorker
    from unittest.mock import Mock

    order = []
    checkpoint = proactive.checkpoint

    def record(*args):
        """Отмечает фактическую запись контрольной точки."""
        checkpoint(*args)
        order.append("background")

    def send(*args, **kwargs):
        """Имитирует короткий ответ PAL."""
        order.append("interactive")
        return "succeeded", None, b'{"status":"answer"}'

    process = Mock(spec=GramineWorker)
    process.alive.return_value = True
    process.run.side_effect = send
    monkeypatch.setattr(proactive, "checkpoint", record)
    with pytest.raises(ValueError):
        Jobs(str(tmp_path / "runtime"), _execute, workers=2, process=process)
    with _running(tmp_path / "runtime", workers=1, process=process) as jobs:
        with jobs._condition:
            with jobs._db:
                store = Scheduler(jobs._db, jobs._state_cipher)
                for _ in range(2):
                    store.enqueue("client", Schedule())
            for i in range(9):
                thread = jobs.create("client", f"create-{i}")["thread_id"]
                jobs.submit("client", f"request-{i}", thread, message="hi")
        deadline = time.monotonic() + 5
        while len(order) < 11:
            assert jobs.healthy() and time.monotonic() < deadline
            time.sleep(0.01)
        assert order == ["interactive"] * 8 + ["background", "interactive", "background"]


@pytest.mark.parametrize("failure", ["partial", "eof", "malformed", "parallel"])
def test_pipe_exchange_exclusive_and_bounded(failure: str) -> None:
    """Воспроизводит зависший кадр, EOF и конкурентные вызовы одного канала."""
    from threading import Event, Lock
    from unittest.mock import Mock
    from src.agent_runtime.jobs.worker import GramineWorker

    worker = GramineWorker.__new__(GramineWorker)
    worker._broken = False
    worker._exchange_lock = Lock()
    worker._child = Mock()
    worker._pipe = Mock(closed=False)
    active = Lock()
    release = Event()
    worker._child.kill.side_effect = release.set

    def send(raw: bytes) -> None:
        """Отклоняет отправку до чтения предыдущего ответа."""
        assert active.acquire(False)

    def receive(limit: int) -> bytes:
        """Моделирует обрыв в середине чтения."""
        if failure == "partial":
            release.wait(2)
        if failure in ("partial", "eof"):
            raise EOFError
        time.sleep(0.01)
        active.release()
        return b"{" if failure == "malformed" else b'{"status":"answer"}'

    worker._pipe.send_bytes.side_effect = send
    worker._pipe.recv_bytes.side_effect = receive
    with ThreadPoolExecutor(4) as pool:
        answers = list(pool.map(lambda _: worker.run({}, 0.2, Event()), range(4)))
    if failure == "parallel":
        assert worker.alive() and all(answer[0] == "succeeded" for answer in answers)
    else:
        assert not worker.alive() and worker._pipe.send_bytes.call_count == 1
        assert answers[0][0] == "interrupted"
        if failure == "partial":
            assert answers[0][1] == "execution_timeout"

@pytest.mark.parametrize("failure", ["lock", "statement", "authority", "missing", "corrupt", "future", "delivered", "schema"])
def test_background_isolation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str) -> None:
    """Проверяет доступность диалога после ошибки фонового шага на PostgreSQL."""
    from contextlib import closing
    from threading import Event

    from src.agent_runtime.jobs import proactive
    from src.agent_runtime.jobs.events import AgentSignal, publish
    from src.agent_runtime.jobs.scheduler import Scheduler

    path = tmp_path / "runtime"
    attempted = Event()
    original = proactive.checkpoint

    def checkpoint(store, row):
        """Один раз задерживает запрос до срабатывания ограничения PostgreSQL."""
        if not attempted.is_set():
            attempted.set()
            if failure == "statement":
                store.db.execute("SELECT pg_sleep(1)")
        original(store, row)

    monkeypatch.setattr(proactive, "checkpoint", checkpoint)
    with _running(path, workers=1) as jobs, closing(pg_support.connect(path)) as other:
        with other:
            with jobs._condition:
                with jobs._db:
                    store = Scheduler(jobs._db, jobs._state_cipher)
                    signal = AgentSignal(agent_id="bank", event_id="one", topic="balance", value=1)
                    task = publish(store, "client", signal)["task_id"]
                    if failure == "missing":
                        jobs._db.execute("DELETE FROM outbox")
                    elif failure == "corrupt":
                        jobs._db.execute("UPDATE scheduled_tasks SET payload=(SELECT payload FROM outbox)")
                    elif failure == "schema":
                        key = jobs._db.execute("SELECT dedup_key FROM outbox").fetchone()[0]
                        payload = store.seal("client", "outbox", key, {"topic": "balance"})
                        jobs._db.execute("UPDATE outbox SET payload=%s", (payload,))
                    elif failure == "future":
                        jobs._db.execute("UPDATE outbox SET available_at=now()+interval '1 hour'")
                    elif failure == "delivered":
                        jobs._db.execute("UPDATE outbox SET delivered_at=now()")
                if failure == "lock":
                    other.execute("SELECT * FROM outbox FOR UPDATE")
                elif failure == "authority":
                    other.execute("SELECT pg_advisory_xact_lock(hashtextextended(current_schema() || ':entitlements:client', 0))")
            assert attempted.wait(5)
            thread = jobs.create("client", "create")["thread_id"]
            request = jobs.submit("client", "request", thread, message="hi")
            _wait(jobs, request["task_id"], "succeeded")
            assert jobs.healthy()
        deadline = time.monotonic() + 5
        while True:
            row = other.execute("SELECT status, fence, due_at FROM scheduled_tasks WHERE task_id=%s", (task,)).fetchone()
            if failure == "future":
                assert row["status"] == "queued"
                assert row["due_at"] == other.execute("SELECT available_at FROM outbox").fetchone()[0]
                break
            if row["status"] == "failed":
                # Без тарифа повторный шаг отклоняется штатной проверкой полномочий.
                if failure in ("lock", "statement", "authority"):
                    assert row["fence"] >= 2
                else:
                    assert row["fence"] == 1
                break
            assert jobs.healthy() and time.monotonic() < deadline
            time.sleep(0.02)


def _queue_dispatch(jobs: Jobs) -> str:
    """Создаёт одно защищённое поручение штатным методом планировщика."""
    from src.agent_runtime.jobs import proactive
    from src.agent_runtime.jobs.scheduler import Schedule, Scheduler

    with jobs._db as db:
        store = Scheduler(db, jobs._state_cipher)
        row = db.execute("SELECT 'client' AS client_id, 'parent' AS task_id, 1 AS fence").fetchone()
        plan = Schedule(activity="replanning", grant_id="g", agent_id="bank", action="payment")
        result = {"plan_version": 1, "version": 1, "alternatives": {"daily": "2.55"}, "measurement": {"currency": "RUB"}}
        for _ in range(2):
            proactive._enqueue_dispatch(store, row, plan, "private-goal", result)
        rows = db.execute("SELECT task_id,payload FROM scheduled_tasks WHERE dedup_key='dispatch:parent:1'").fetchall()
        assert len(rows) == 1 and b"private-goal" not in rows[0]["payload"]
        return rows[0]["task_id"]


@pytest.mark.parametrize("burst", [False, True])
def test_dispatch_after_claim_commit(tmp_path: Path, burst: bool) -> None:
    """Проверяет освобождение блокировки и видимость аренды другой сессии на обоих путях."""
    from contextlib import closing
    from threading import Event
    from src.agent_runtime.jobs.queue import _INTERACTIVE_BURST

    path = tmp_path / "runtime"
    calls = []
    entered, release = Event(), Event()

    def dispatch(request):
        """Остаётся в вызове до проверки состояния потоком теста."""
        calls.append((request, jobs._db.in_transaction))
        entered.set()
        release.wait(5)

    with _running(path, enabled=False) as disabled:
        task = _queue_dispatch(disabled)
        with disabled._db as db:
            assert disabled._background() is False
            assert list(db.execute("SELECT status,fence FROM scheduled_tasks").fetchone()) == ["queued", 0]
    with _running(path, enabled=False, delegated_executor=dispatch) as jobs, closing(pg_support.connect(path)) as other:
        jobs._interactive = _INTERACTIVE_BURST if burst else 0
        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(jobs._worker)
            try:
                assert entered.wait(5)
                assert jobs._condition.acquire(timeout=1)
                try:
                    assert jobs._interactive == 0
                    assert len(calls) == 1 and calls[0][1] is False
                    assert calls[0][0].operation_id == task and calls[0][0].amount == "2.55"
                    assert other.execute("SELECT status FROM scheduled_tasks").fetchone()[0] == "running"
                finally:
                    jobs._condition.release()
            finally:
                jobs._stop.set()
                release.set()
            future.result(timeout=5)
        assert not jobs.failed
        assert list(other.execute("SELECT status,lease_owner,lease_until FROM scheduled_tasks").fetchone()) == [
            "done", None, None,
        ]
        assert other.execute("SELECT count(*) FROM task_events").fetchone()[0] == 1


def test_dispatch_lost_lease_cannot_settle(tmp_path: Path) -> None:
    """Заменяет работающего исполнителя после истечения аренды и проверяет обе квитанции."""
    from threading import Event

    entered, release = Event(), Event()
    deliveries = []

    def dispatch(request):
        """Задерживает первый вызов до перехвата аренды."""
        deliveries.append(request)
        if len(deliveries) == 1:
            entered.set()
            release.wait(5)

    with _running(tmp_path / "runtime", enabled=False, delegated_executor=dispatch) as jobs:
        task = _queue_dispatch(jobs)
        with jobs._db as db:
            stale = jobs._background()
        with ThreadPoolExecutor(1) as pool:
            first = pool.submit(jobs._deliver, stale)
            try:
                assert entered.wait(5)
                with jobs._condition, jobs._db:
                    db.execute("UPDATE scheduled_tasks SET lease_until=now()-interval '1 second'")
                    current = jobs._background()
                    assert current.fence == stale.fence + 1 and current.lease_owner != stale.lease_owner
                    before = dict(db.execute("SELECT * FROM scheduled_tasks").fetchone())
            finally:
                release.set()
            first.result(timeout=5)
        assert dict(db.execute("SELECT * FROM scheduled_tasks").fetchone()) == before
        assert not db.execute("SELECT 1 FROM task_events").fetchone()
        jobs._deliver(current)
        assert deliveries == [stale.dispatch, stale.dispatch]
        assert list(db.execute("SELECT status,lease_owner,lease_until FROM scheduled_tasks").fetchone()) == [
            "done", None, None,
        ]
        assert [list(row) for row in db.execute("SELECT task_id,fence FROM task_events")] == [[task, current.fence]]


@pytest.mark.parametrize("crash", ["queued", "claimed", "delivered", "settled"])
def test_dispatch_restart(tmp_path: Path, crash: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет перезапуск на четырёх границах и откат незавершённой записи квитанции."""
    from src.agent_runtime.jobs.scheduler import Scheduler

    path = tmp_path / "runtime"
    calls = []

    def interrupt(*args):
        """Прерывает запись после смены статуса до фиксации квитанции."""
        raise RuntimeError

    with _running(path, enabled=False, delegated_executor=calls.append) as jobs:
        task = _queue_dispatch(jobs)
        if crash != "queued":
            with jobs._db as db:
                claim = jobs._background()
            if crash == "delivered":
                with monkeypatch.context() as patch, pytest.raises(RuntimeError):
                    patch.setattr(Scheduler, "seal", interrupt)
                    jobs._deliver(claim)
                assert not db.execute("SELECT 1 FROM task_events").fetchone()
            if crash == "settled":
                jobs._deliver(claim)
    with _running(path, enabled=False, delegated_executor=calls.append) as restarted:
        with restarted._db as db:
            if crash in {"claimed", "delivered"}:
                assert restarted._background() is False
                db.execute("UPDATE scheduled_tasks SET lease_until=now()-interval '1 second'")
            recovered = restarted._background()
        if crash == "settled":
            assert recovered is False
        else:
            restarted._deliver(recovered)
        assert [item.operation_id for item in calls] == [task] * (2 if crash == "delivered" else 1)
        assert db.execute("SELECT status FROM scheduled_tasks").fetchone()[0] == "done"
        assert db.execute("SELECT count(*) FROM task_events").fetchone()[0] == 1


def test_jobs_strategies_metrics(tmp_path: Path) -> None:
    """Проверяет учёт успеха и ошибки стратегии при имитации соединения с БД."""
    jobs = Jobs(str(tmp_path / "state.db"), _execute, enabled=False)
    jobs._db = MagicMock()
    jobs._db.execute.return_value.rowcount = 1
    jobs._db.execute.return_value.fetchone.return_value = (0, 0, 0)
    for status, duration in (("succeeded", 0.1), ("failed", 0.3)):
        row = {"owner": "private", "task_id": status}
        assert jobs._commit_outcome(row, None, status, None, None, None, duration, "strategies")
    routes = jobs.metrics()["subgraphs"]
    assert tuple(item["name"] for item in routes) == REPORT_SUBGRAPHS
    assert len(routes) == 6
    assert next(item for item in routes if item["name"] == "strategies") == {
        "name": "strategies", "processed": 2, "errors": 1, "average_ms": 200.0,
    }
