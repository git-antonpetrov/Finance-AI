"""Проверяет реальные транзакции настроек и консультаций в PostgreSQL."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from threading import Barrier

import pytest

from src.agent_runtime.privacy.errors import PrivacyStorageError
from src.agent_runtime.privacy.store import StateCipher
from src.agent_runtime.storage import postgres
from src.agent_runtime.storage.entitlements import (
    ClaimedJobContext,
    Consultation,
    EntitlementError,
    Entitlements,
    QuotaExceeded,
    Reservation,
    current_entitlements,
    finalize_consultation,
    reserve_free_consultation,
    save_trusted_entitlements,
    verify_claimed_job,
)

CIPHER = StateCipher(bytes(32))
ACTIONS = {
    "transfer_self": "automatic",
    "transfer_third_party": "manual",
    "payment": "disabled",
    "balance_distribution": "manual",
    "investment": "disabled",
    "future_action": "manual",
}
SETTINGS = Entitlements("sync|1", 2, datetime(2099, 1, 1, tzinfo=UTC), "Free", ACTIONS)
REQUEST = Consultation("alice", "request", bytes(32), "task", 1)


def _seed(db: postgres.Connection, request: Consultation = REQUEST) -> None:
    """Создаёт выполняемую задачу и доверенный снимок в тестовой схеме."""
    save_trusted_entitlements(db, CIPHER, request.client_id, SETTINGS)
    db.execute(
        """INSERT INTO scheduled_tasks
           (client_id, task_id, dedup_key, due_at, status, lease_owner, lease_until, fence, payload)
           VALUES (%s,%s,%s,now(),'running','worker',now()+interval '1 hour',1,%s)""",
        (
            request.client_id,
            request.task_id,
            request.request_id,
            CIPHER.encrypt_bytes(
                b"test", table="scheduled_tasks", row_key=request.task_id, client_id=request.client_id
            ),
        ),
    )


@pytest.mark.parametrize("version", [2, 3])
def test_old_schema(version: int) -> None:
    """Сохраняет прежнее чтение и отключает зависимые от версии 4 функции."""
    with closing(postgres.open_postgres()) as db:
        db.execute("DELETE FROM schema_migrations WHERE version>%s", (version,))
    with pytest.raises(postgres.OperationalError):
        postgres.open_postgres(require_entitlements=True)
    with closing(postgres.open_postgres()) as db, db:
        assert db.core_available == (version == 3)
        with pytest.raises(postgres.OperationalError):
            current_entitlements(db, CIPHER, "alice")
        with pytest.raises(postgres.OperationalError):
            reserve_free_consultation(db, CIPHER, REQUEST)
        with pytest.raises(postgres.OperationalError):
            finalize_consultation(db, REQUEST, delivered=False)


def test_snapshots() -> None:
    """Проверяет повторы, режимы, владельца, конфликт, откат и привязку шифротекста."""
    with closing(postgres.open_postgres(require_entitlements=True)) as db, db:
        for owner in ("", "  ", "unknown"):
            with pytest.raises(EntitlementError):
                current_entitlements(db, CIPHER, owner)
        assert save_trusted_entitlements(db, CIPHER, "alice", SETTINGS)
        assert not save_trusted_entitlements(
            db, CIPHER, "alice", replace(SETTINGS, modes=dict(reversed(ACTIONS.items())))
        )
        assert current_entitlements(db, CIPHER, "alice").mode("absent") == "disabled"
        for changes in (
            dict(version=1),
            dict(tier="Ultra"),
            dict(tier=[]),
            dict(modes={"payment": {}}),
            dict(snapshot_id="other"),
            dict(version=3),
            dict(snapshot_id="new", version=3, modes={"payment": "invalid"}),
            dict(snapshot_id="new", version=3, expires_at=datetime(2000, 1, 1, tzinfo=UTC)),
        ):
            with pytest.raises(EntitlementError):
                save_trusted_entitlements(db, CIPHER, "alice", replace(SETTINGS, **changes))
        for version, tier in enumerate(("Pro", "Max", "Ultra"), 3):
            updated = replace(SETTINGS, snapshot_id=str(version), version=version, tier=tier)
            assert save_trusted_entitlements(db, CIPHER, "alice", updated)
            assert current_entitlements(db, CIPHER, "alice") == updated
        payload = db.execute("SELECT payload FROM entitlement_versions WHERE version=5").fetchone()[0]
        assert b"Ultra" not in payload and b"future_action" not in payload
        db.execute("UPDATE entitlement_versions SET client_id='bob' WHERE version=5")
        with pytest.raises(PrivacyStorageError):
            current_entitlements(db, CIPHER, "bob")


@pytest.mark.parametrize("duplicate", [True, False])
def test_race(duplicate: bool) -> None:
    """Запускает шесть сеансов на одном запросе либо на шести разных запросах."""
    requests = [REQUEST] * 6 if duplicate else [replace(REQUEST, request_id=str(i), task_id=str(i)) for i in range(6)]
    with closing(postgres.open_postgres()) as db, db:
        for request in set(requests):
            _seed(db, request)
    barrier = Barrier(6)

    def run(request: Consultation) -> Reservation | QuotaExceeded:
        """Ожидает готовности всех подключений перед захватом задачи."""
        with closing(postgres.open_postgres()) as db:
            barrier.wait(timeout=15)
            try:
                with db:
                    return reserve_free_consultation(db, CIPHER, request)
            except QuotaExceeded as exc:
                return exc

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(run, requests))
    assert len({result.reset_at for result in results}) == 1
    assert sum(isinstance(r, QuotaExceeded) for r in results) == (0 if duplicate else 1)
    assert sum(isinstance(r, Reservation) and r.acquired for r in results) == (1 if duplicate else 5)
    with closing(postgres.open_postgres()) as db, db:
        assert db.execute("SELECT reserved FROM consultation_counters").fetchone()[0] == (1 if duplicate else 5)
        other = replace(REQUEST, client_id="bob")
        _seed(db, other)
        assert reserve_free_consultation(db, CIPHER, other).acquired


def test_fencing_and_result_commit() -> None:
    """Исключает повторную выдачу и откатывает списание вместе с результатом."""
    with closing(postgres.open_postgres()) as db:
        with pytest.raises(postgres.OperationalError):
            reserve_free_consultation(db, CIPHER, REQUEST)
        with db:
            _seed(db)
            assert reserve_free_consultation(db, CIPHER, REQUEST).acquired
            with pytest.raises(EntitlementError):
                reserve_free_consultation(db, CIPHER, replace(REQUEST, fingerprint=b"x" * 32))
            db.execute("UPDATE scheduled_tasks SET lease_until=now()-interval '1 minute'")
            with pytest.raises(EntitlementError):
                finalize_consultation(db, REQUEST, delivered=True)
            db.execute("UPDATE scheduled_tasks SET fence=2, lease_until=now()+interval '1 hour'")
            newer = replace(REQUEST, fence=2)
            with pytest.raises(EntitlementError):
                finalize_consultation(db, newer, delivered=True)
            assert reserve_free_consultation(db, CIPHER, newer).acquired
            with pytest.raises(EntitlementError):
                finalize_consultation(db, REQUEST, delivered=False)
        finish = "UPDATE scheduled_tasks SET status='done',lease_owner=NULL,lease_until=NULL"
        with pytest.raises(RuntimeError), db:
            assert finalize_consultation(db, newer, delivered=True)
            db.execute(finish)
            raise RuntimeError
        with db:
            assert tuple(db.execute("SELECT reserved, consumed FROM consultation_counters").fetchone()) == (1, 0)
            assert finalize_consultation(db, newer, delivered=True)
            db.execute(finish)
        with db:
            assert not finalize_consultation(db, newer, delivered=True)
            assert not reserve_free_consultation(db, CIPHER, newer).acquired
            with pytest.raises(EntitlementError):
                finalize_consultation(db, newer, delivered=False)
            assert tuple(db.execute("SELECT reserved, consumed FROM consultation_counters").fetchone()) == (0, 1)


def test_rollover() -> None:
    """Моделирует незавершённый вчерашний запрос и освобождает только его день."""
    with closing(postgres.open_postgres()) as db, db:
        _seed(db)
        db.execute("SET LOCAL TIME ZONE 'Pacific/Honolulu'")
        day = db.execute("SELECT (clock_timestamp() AT TIME ZONE 'Europe/Moscow')::date").fetchone()[0]
        yesterday = day - timedelta(days=1)
        db.execute(
            "INSERT INTO consultation_counters (client_id, quota_day, reserved) VALUES ('alice',%s,1)", (yesterday,)
        )
        db.execute(
            """INSERT INTO consultation_reservations (client_id,request_id,fingerprint,task_id,quota_day,fence)
                      VALUES ('alice','request',%s,'task',%s,1)""",
            (REQUEST.fingerprint, yesterday),
        )
        other = replace(REQUEST, task_id="other", request_id="other")
        _seed(db, other)
        today = reserve_free_consultation(db, CIPHER, other)
        replay = reserve_free_consultation(db, CIPHER, REQUEST)
        assert replay.quota_day == yesterday and today.quota_day == day
        assert replay.reset_at == today.reset_at - timedelta(days=1)
        assert replay.reset_at.astimezone(UTC).hour == 21
        assert finalize_consultation(db, REQUEST, delivered=False)
        assert not finalize_consultation(db, REQUEST, delivered=False)
        assert [r[0] for r in db.execute("SELECT reserved FROM consultation_counters ORDER BY quota_day")] == [0, 1]


@pytest.mark.parametrize("expired", [True, False])
def test_reclaim_for_reconciliation_only(expired: bool) -> None:
    """Сохраняет исходные сутки, но смена тарифа и истечение срока исключают повторную генерацию."""
    with closing(postgres.open_postgres()) as db, db:
        _seed(db)
        other = replace(REQUEST, request_id="other", task_id="other")
        _seed(db, other)
        original = reserve_free_consultation(db, CIPHER, REQUEST)
        updated = replace(SETTINGS, snapshot_id="v3", version=3, tier="Pro")
        if expired:
            expiry = db.execute("SELECT clock_timestamp() + interval '300 milliseconds'").fetchone()[0]
            updated = replace(updated, expires_at=expiry, tier="Free")
        save_trusted_entitlements(db, CIPHER, "alice", updated)
        if expired:
            db.execute("SELECT pg_sleep(0.35)")
            with pytest.raises(EntitlementError):
                current_entitlements(db, CIPHER, "alice")
        with pytest.raises(EntitlementError):
            reserve_free_consultation(db, CIPHER, other)
        db.execute("UPDATE scheduled_tasks SET fence=2 WHERE task_id='task'")
        newer = replace(REQUEST, fence=2)
        assert reserve_free_consultation(db, CIPHER, newer) == replace(original, acquired=False)
        with pytest.raises(EntitlementError):
            finalize_consultation(db, REQUEST, delivered=False)
        assert finalize_consultation(db, newer, delivered=True)
        assert tuple(db.execute("SELECT reserved, consumed FROM consultation_counters").fetchone()) == (0, 1)


@pytest.mark.parametrize("status", ["failed", "cancelled"])
def test_release_after_confirmed_failure(status: str) -> None:
    """Проверяет конфликт при полной квоте и выдачу шестого места после подтверждённой неудачи."""
    with closing(postgres.open_postgres()) as db, db:
        requests = [replace(REQUEST, request_id=str(i), task_id=str(i)) for i in range(6)]
        for request in requests:
            _seed(db, request)
        for request in requests[:5]:
            assert reserve_free_consultation(db, CIPHER, request).acquired
        for conflict in (replace(requests[0], request_id="new"), replace(requests[5], request_id="0")):
            with pytest.raises(EntitlementError) as error:
                reserve_free_consultation(db, CIPHER, conflict)
            assert not isinstance(error.value, QuotaExceeded)
        with pytest.raises(QuotaExceeded):
            reserve_free_consultation(db, CIPHER, requests[5])
        db.execute(
            "UPDATE scheduled_tasks SET status='queued', lease_owner=NULL, lease_until=NULL, fence=2 WHERE task_id='0'"
        )
        current = replace(requests[0], fence=2)
        with pytest.raises(EntitlementError):
            finalize_consultation(db, current, delivered=False)
        db.execute("UPDATE scheduled_tasks SET status=%s WHERE task_id='0'", (status,))
        with pytest.raises(EntitlementError):
            finalize_consultation(db, requests[0], delivered=False)
        assert finalize_consultation(db, current, delivered=False)
        assert not finalize_consultation(db, current, delivered=False)
        assert reserve_free_consultation(db, CIPHER, requests[5]).acquired


def test_concurrent_sync_and_request_binding() -> None:
    """Сериализует одинаковые снимки и конкурирующие задачи без аварийного завершения транзакции."""
    barrier = Barrier(2)

    def sync(_: int) -> bool:
        """Сохраняет одно и то же обновление в отдельном соединении."""
        with closing(postgres.open_postgres()) as db, db:
            barrier.wait(timeout=15)
            return save_trusted_entitlements(db, CIPHER, "alice", SETTINGS)

    def reserve(task: str) -> bool:
        """Проверяет доступность транзакции после конфликта."""
        with closing(postgres.open_postgres()) as db, db:
            barrier.wait(timeout=15)
            try:
                return reserve_free_consultation(db, CIPHER, replace(REQUEST, task_id=task)).acquired
            except EntitlementError as exc:
                assert not isinstance(exc, QuotaExceeded)
                assert db.execute("SELECT 1").fetchone()[0] == 1
                return False

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(sync, range(2))) == [False, True]
        with closing(postgres.open_postgres()) as db, db:
            _seed(db)
            _seed(db, replace(REQUEST, task_id="other", request_id="other"))
        assert sorted(pool.map(reserve, ["task", "other"])) == [False, True]


def test_claimed_job_context_validation_and_verification() -> None:
    """Проверяет строгий разбор контекста задачи и сверку аренды, поколения и отпечатка в PostgreSQL."""
    req_hex = (b"\x22" * 32).hex()
    fp_hex = (b"\x11" * 32).hex()
    valid = ClaimedJobContext("alice", "task", req_hex, fp_hex, 1)
    assert ClaimedJobContext.from_wire(valid.to_wire()) == valid
    for broken in (
        {"owner": "alice"},
        {**valid.to_wire(), "extra": 1},
        {**valid.to_wire(), "fingerprint": "zz" * 32},
        {**valid.to_wire(), "fingerprint": "00" * 16},
        {**valid.to_wire(), "fencing_generation": 0},
        {**valid.to_wire(), "fencing_generation": True},
    ):
        with pytest.raises(EntitlementError):
            ClaimedJobContext.from_wire(broken)
    with closing(postgres.open_postgres(require_entitlements=True)) as db, db:
        _seed(db, replace(REQUEST, request_id=req_hex, fingerprint=bytes.fromhex(fp_hex)))
        db.execute(
            """INSERT INTO job_tasks (task_id, thread_id, owner, request_id, fingerprint, status, payload)
               VALUES (%s, 'thread-1', %s, %s, %s, 'running', NULL)""",
            ("task", b"\xaa" * 32, bytes.fromhex(req_hex), bytes.fromhex(fp_hex)),
        )
        verify_claimed_job(db, valid)
        with pytest.raises(EntitlementError):
            verify_claimed_job(db, replace(valid, fencing_generation=2))
        with pytest.raises(EntitlementError):
            verify_claimed_job(db, replace(valid, request_digest=(b"\x33" * 32).hex()))
        with pytest.raises(EntitlementError):
            verify_claimed_job(db, replace(valid, fingerprint=(b"\x99" * 32).hex()))
        db.execute("UPDATE job_tasks SET status='queued' WHERE task_id='task'")
        with pytest.raises(EntitlementError):
            verify_claimed_job(db, valid)
        db.execute("UPDATE job_tasks SET status='running' WHERE task_id='task'")
        db.execute("UPDATE scheduled_tasks SET lease_until=clock_timestamp()-interval '1 minute'")
        with pytest.raises(EntitlementError):
            verify_claimed_job(db, valid)
