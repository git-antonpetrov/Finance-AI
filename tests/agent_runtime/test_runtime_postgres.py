"""Проверяет контракт хранилища рантайма на одноразовых схемах PostgreSQL."""

from contextlib import closing
from hashlib import sha256
from pathlib import Path

import pytest
from psycopg2.errors import CheckViolation, LockNotAvailable

from src.agent_runtime.privacy.errors import PrivacyStorageError
from src.agent_runtime.privacy.store import StateCipher
from src.agent_runtime.storage import postgres
from src.agent_runtime.storage.thread_lock import lock_postgres_thread


def test_old_data_requires_matching_import(monkeypatch, tmp_path: Path):
    """До импорта запрещены запись новых ключей и запуск с пустой очередью."""
    source = tmp_path / "legacy.db"
    monkeypatch.setenv("AGENT_RUNTIME_LEGACY_STATE", str(source))
    source.write_bytes(b"example")
    with pytest.raises(postgres.OperationalError, match="перенос"):
        postgres.open_postgres()
    with closing(postgres.open_postgres(for_import=True)) as db:
        assert not db.execute("SELECT * FROM privacy_keys").fetchone()
        db.execute("INSERT INTO sqlite_imports VALUES (%s, 0)", (sha256(source.read_bytes()).hexdigest(),))
    postgres.open_postgres().close()
    source.write_bytes(b"changed source")
    with pytest.raises(postgres.OperationalError, match="перенос"):
        postgres.open_postgres()


@pytest.mark.parametrize("suffix", ["-wal", "-journal"])
def test_unfinished_journal_prevents_start(suffix, monkeypatch, tmp_path):
    """Запрещает старт даже при отсутствии основного файла."""
    monkeypatch.setenv("AGENT_RUNTIME_LEGACY_STATE", str(tmp_path / "legacy.db"))
    (tmp_path / ("legacy.db" + suffix)).write_bytes(b"pending")
    with pytest.raises(postgres.OperationalError, match="журнал"):
        postgres.open_postgres()


@pytest.mark.parametrize(
    "change",
    [
        "INSERT INTO schema_migrations VALUES (6)",
        "DELETE FROM schema_migrations WHERE version=2",
        "DELETE FROM schema_migrations WHERE version=3",
    ],
)
def test_unsupported_schema_prevents_start(change: str) -> None:
    """Отклоняет неизвестную версию и пропуски в журнале миграций."""
    with closing(postgres.open_postgres()) as db:
        db.execute(change)
    with pytest.raises(postgres.OperationalError, match="версия"):
        postgres.open_postgres()


def test_core_requires_migration_marker() -> None:
    """Отключает новые возможности до регистрации миграции даже при наличии таблиц."""
    with closing(postgres.open_postgres(require_core=True)) as db:
        assert db.core_available
        assert db.entitlements_available
        assert db.dialog_history_available
        db.execute("DELETE FROM schema_migrations WHERE version=5")
    with pytest.raises(postgres.OperationalError, match="5"):
        postgres.open_postgres(require_dialog_history=True)
    with closing(postgres.open_postgres(require_entitlements=True)) as db:
        assert not db.dialog_history_available
        db.execute("DELETE FROM schema_migrations WHERE version=4")
    with closing(postgres.open_postgres(require_core=True)) as db:
        assert db.core_available and not db.entitlements_available
        db.execute("DELETE FROM schema_migrations WHERE version=3")
    with closing(postgres.open_postgres()) as db, db:
        assert not db.core_available
        assert db.execute("SELECT count(*) FROM thread_owners").fetchone()[0] == 0
        with pytest.raises(postgres.OperationalError, match="версии 3"):
            db.lock_limit_bucket("alice", "grant", "day")
    with pytest.raises(postgres.OperationalError, match="версия схемы 3"):
        postgres.open_postgres(require_core=True)


def _encrypted(table: str, key: str, client: str = "alice") -> bytes:
    """Формирует тестовый контейнер с привязкой к владельцу и записи."""
    return StateCipher(bytes(32)).encrypt_bytes(b"private", table=table, row_key=key, client_id=client)


def test_memory_scope_and_ciphertext() -> None:
    """Проверяет владельца потока, область видимости, срок и привязку шифротекста."""
    with closing(postgres.open_postgres(require_core=True)) as db:
        db.execute("INSERT INTO thread_owners (client_id, thread_id, created_at) VALUES ('alice', 't', '2026-01-01')")
        insert = """
            INSERT INTO memory_entries (client_id, memory_id, scope, thread_id, expires_at, provenance, payload)
            VALUES (%s, 'm', %s, 't', now() + interval '1 day', %s, %s)
        """
        provenance = _encrypted("memory_entries.provenance", "m")
        payload = _encrypted("memory_entries", "m")
        invalid = (("bob", "thread", payload), ("alice", "shared", payload), ("alice", "thread", b"x"))
        for client, scope, data in invalid:
            with pytest.raises(postgres.IntegrityError):
                db.execute(insert, (client, scope, provenance, data))
        db.execute(insert, ("alice", "thread", provenance, payload))
        with pytest.raises(postgres.IntegrityError):
            db.execute("UPDATE memory_entries SET expires_at = created_at")
        stored = db.execute("SELECT payload FROM memory_entries WHERE client_id='alice'").fetchone()[0]
        cipher = StateCipher(bytes(32))
        assert cipher.decrypt_bytes(stored, table="memory_entries", row_key="m", client_id="alice") == b"private"
        with pytest.raises(PrivacyStorageError):
            cipher.decrypt_bytes(stored, table="memory_entries", row_key="m", client_id="bob")


@pytest.mark.parametrize("blank", ["\t", "\n"])
def test_memory_owner_and_optional_scope_identifiers(blank: str) -> None:
    """Разрешает NULL вне области видимости и отклоняет пробельные идентификаторы даже у существующего потока."""
    with closing(postgres.open_postgres(require_core=True)) as db:
        db.execute(
            "INSERT INTO thread_owners (client_id, thread_id, created_at) VALUES ('alice', %s, '2026-01-01')",
            (blank,),
        )
        insert = """
            INSERT INTO memory_entries (client_id, memory_id, scope, agent_id, thread_id, provenance, payload)
            VALUES (%s, 'm', %s, %s, %s, %s, %s)
        """
        data = (_encrypted("memory_entries.provenance", "m"), _encrypted("memory_entries", "m"))
        for values in (
            (blank, "shared", None, None),
            ("alice", "agent", blank, None),
            ("alice", "thread", None, blank),
        ):
            with pytest.raises(CheckViolation):
                db.execute(insert, (*values, *data))
        db.execute(insert, ("alice", "shared", None, None, *data))


def test_limit_lock_precedes_first_reservation() -> None:
    """Сериализует конкурентные резервы и отклоняет повтор одного ключа."""
    with closing(postgres.open_postgres(require_core=True)) as db, closing(postgres.open_postgres()) as other:
        db.execute(
            """INSERT INTO authority_grants (client_id, grant_id, agent_id, payload, expires_at)
               VALUES ('alice', 'g', 'agent', %s, now() + interval '1 day')""",
            (_encrypted("authority_grants", "g"),),
        )
        bucket = _encrypted("limit_buckets", "g/day")
        db.execute(
            "INSERT INTO limit_buckets (client_id, grant_id, bucket_id, payload) VALUES ('alice', 'g', 'day', %s)",
            (bucket,),
        )
        with pytest.raises(postgres.OperationalError, match="транзакцию"):
            db.lock_limit_bucket("alice", "g", "day")
        with db:
            with pytest.raises(postgres.OperationalError, match="не найден"):
                db.lock_limit_bucket("bob", "g", "day")
            locked = db.lock_limit_bucket("alice", "g", "day")
            assert locked["agent_id"] == "agent"
            assert locked["bucket_payload"] == bucket
            with pytest.raises(LockNotAvailable), other:
                other.execute("SET LOCAL lock_timeout='100ms'")
                other.execute("UPDATE authority_grants SET revoked_at=now() WHERE client_id='alice' AND grant_id='g'")
            with pytest.raises(LockNotAvailable), other:
                other.execute("SET LOCAL lock_timeout='100ms'")
                other.lock_limit_bucket("alice", "g", "day")
            reserve = """
                INSERT INTO limit_reservations
                    (client_id, grant_id, bucket_id, reservation_id, idempotency_key, status, payload)
                VALUES ('alice', 'g', 'day', %s, 'once', 'reserved', %s)
            """
            db.execute(reserve, ("r1", _encrypted("limit_reservations", "r1")))
        with pytest.raises(postgres.IntegrityError), other:
            other.lock_limit_bucket("alice", "g", "day")
            other.execute(reserve, ("r2", _encrypted("limit_reservations", "r2")))
        assert db.execute("SELECT count(*) FROM limit_reservations").fetchone()[0] == 1


@pytest.mark.parametrize("terminal", ["committed", "released"])
def test_reservation_is_final_and_bound_to_original_request(terminal: str) -> None:
    """Отклоняет подмену реквизитов при завершении, повторный переход и повторное использование ключа."""
    with closing(postgres.open_postgres(require_core=True)) as db:
        db.execute(
            """INSERT INTO authority_grants (client_id, grant_id, agent_id, payload, expires_at)
               VALUES ('alice', 'g', 'bank', %s, now() + interval '1 day')""",
            (_encrypted("authority_grants", "g"),),
        )
        db.execute(
            "INSERT INTO limit_buckets (client_id, grant_id, bucket_id, payload) VALUES ('alice', 'g', 'day', %s)",
            (_encrypted("limit_buckets", "g/day"),),
        )
        insert = """
            INSERT INTO limit_reservations
                (client_id, grant_id, bucket_id, reservation_id, idempotency_key, status, payload)
            VALUES ('alice', 'g', 'day', %s, %s, %s, %s)
        """
        payload = _encrypted("limit_reservations", "r")
        for blank in ("\t", "\n"):
            with pytest.raises(CheckViolation):
                db.execute(insert, ("r", blank, "reserved", payload))
            with pytest.raises(CheckViolation):
                db.execute("UPDATE authority_grants SET agent_id=%s", (blank,))
        for key, status in (("r", terminal), (" ", "reserved"), ("\t", "reserved")):
            with pytest.raises(postgres.IntegrityError):
                db.execute(insert, (key, "once", status, payload))
        with pytest.raises(RuntimeError, match="откат"), db:
            db.lock_limit_bucket("alice", "g", "day")
            db.execute(insert, ("r", "once", "reserved", payload))
            raise RuntimeError("откат")
        db.execute(insert, ("r", "once", "reserved", payload))
        for mutation in ("reservation_id='other'", "idempotency_key='new'", "created_at=now() + interval '1 day'"):
            with pytest.raises(postgres.IntegrityError):
                db.execute(f"UPDATE limit_reservations SET status=%s, {mutation}", (terminal,))
        with pytest.raises(postgres.IntegrityError):
            db.execute("UPDATE limit_reservations SET status=%s, payload=%s", (terminal, _encrypted("other", "r")))
        db.execute("UPDATE limit_reservations SET status=%s", (terminal,))
        for status in ("reserved", "released", "committed"):
            with pytest.raises(postgres.IntegrityError):
                db.execute("UPDATE limit_reservations SET status=%s", (status,))
        with pytest.raises(postgres.IntegrityError):
            db.execute(insert, ("r2", "once", "reserved", _encrypted("limit_reservations", "r2")))
        assert db.execute("SELECT status FROM limit_reservations").fetchone()[0] == terminal


def test_task_lease_and_outbox() -> None:
    """Проверяет согласованность аренды, владельца события и дедупликацию доставки."""
    with closing(postgres.open_postgres(require_core=True)) as db:
        db.execute(
            """INSERT INTO scheduled_tasks (client_id, task_id, dedup_key, due_at, payload)
               VALUES ('alice', 'task', 'key', now(), %s)""",
            (_encrypted("scheduled_tasks", "task"),),
        )
        acquire = """
            UPDATE scheduled_tasks SET status='running', lease_owner='worker',
                lease_until=now() + interval '1 minute', fence=%s
            WHERE client_id='alice' AND task_id='task'
        """
        with pytest.raises(postgres.IntegrityError):
            db.execute(acquire, (0,))
        for blank in ("\t", "\n"):
            with pytest.raises(CheckViolation):
                db.execute("UPDATE scheduled_tasks SET dedup_key=%s", (blank,))
            with pytest.raises(CheckViolation):
                db.execute(
                    "UPDATE scheduled_tasks SET status='running', lease_owner=%s, lease_until=now(), fence=1",
                    (blank,),
                )
        db.execute(acquire, (1,))
        db.execute(
            """INSERT INTO task_events (client_id, event_id, task_id, fence, payload)
               VALUES ('alice', 'event', 'task', 1, %s)""",
            (_encrypted("task_events", "event"),),
        )
        send = "INSERT INTO outbox (client_id, dedup_key, event_id, payload) VALUES (%s, 'key', 'event', %s)"
        with pytest.raises(postgres.IntegrityError):
            db.execute(send, ("bob", _encrypted("outbox", "key", "bob")))
        db.execute(send, ("alice", _encrypted("outbox", "key")))
        for blank in ("\t", "\n"):
            with pytest.raises(CheckViolation):
                db.execute("UPDATE outbox SET dedup_key=%s", (blank,))
        with pytest.raises(postgres.IntegrityError):
            db.execute(send, ("alice", _encrypted("outbox", "key")))


def test_thread_lock_is_released_on_error(tmp_path):
    """Проверяет сериализацию двух сессий одного диалога и независимость остальных."""
    query = "SELECT pg_try_advisory_lock(hashtextextended(current_schema() || ':thread:' || %s, 0))"
    with closing(postgres.open_postgres(tmp_path)) as db:
        with pytest.raises(RuntimeError):
            with lock_postgres_thread(tmp_path, "first"):
                assert not db.execute(query, ("first",)).fetchone()[0]
                assert db.execute(query, ("second",)).fetchone()[0]
                raise RuntimeError
        assert db.execute(query, ("first",)).fetchone()[0]
