"""Проверяет чистый запуск, миграцию и повторный старт PostgreSQL в Docker без внешней сети."""

import asyncio
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
import os
from pathlib import Path
import runpy
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import yaml

ROOT = Path(__file__).resolve().parents[2]
DB = "admin_db"
USER_DB = "user_db"
LEGACY_DB = "financial_agent"
USER_SUBJECT = "00000000-0000-4000-8000-000000000001"
OWNER = "bootstrap_test"
LEGACY_DOCUMENTS = """
CREATE TABLE documents (
    id serial PRIMARY KEY, filename text, file_hash text, system_name text, short_name text,
    agent_name text, status text, message text, raw_content text, created_at timestamptz
);
INSERT INTO documents(filename, file_hash, system_name, short_name, agent_name, status, message, raw_content)
VALUES ('doc.md', 'sample', 'doc_01012026', 'doc', 'main', 'new', 'ok', 'private');
"""
APP_TABLES = """
CREATE TABLE agent_requests(id serial PRIMARY KEY, status text);
CREATE TABLE audit_logs(
    id serial PRIMARY KEY, timestamp timestamptz, actor text, action text, status text, details text
);
CREATE TABLE system_settings(id serial PRIMARY KEY, value text);
INSERT INTO system_settings(value) VALUES ('retained');
"""


def certificates(directory: Path) -> None:
    """Создаёт временную цепочку с именем postgres-db для проверки TLS verify-full."""
    now = datetime.now(UTC)
    root = rsa.generate_private_key(65537, 2048)
    authority = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Storage test")])
    pem = serialization.Encoding.PEM
    for name in ("ca", "postgres"):
        ca = name == "ca"
        key = root if ca else rsa.generate_private_key(65537, 2048)
        subject = authority if ca else x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "postgres-db")])
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(authority)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        )
        if not ca:
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName("postgres-db")]), critical=False)
            (directory / "postgres.key").write_bytes(
                key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
            )
        (directory / f"{name}.crt").write_bytes(builder.sign(root, hashes.SHA256()).public_bytes(pem))


def docker(*args: str, environment: dict[str, str] | None = None, failure: str = "") -> str:
    """Запускает Docker без вывода паролей. Отрицательные проверки требуют конкретного ответа PostgreSQL."""
    result = subprocess.run(
        ["docker", *args],
        capture_output=True,
        timeout=90,
        env={**os.environ, **(environment or {})},
    )
    if failure:
        if not result.returncode or failure not in result.stderr.decode(errors="replace"):
            raise RuntimeError(f"Не подтверждено ограничение PostgreSQL ({failure})")
    elif result.returncode:
        raise RuntimeError(f"Ошибка Docker {args[0]} при проверке хранилища")
    return result.stdout.decode().strip()


class Cluster:
    """Управляет кластером с отдельным одноразовым томом и случайными паролями ролей."""

    def __init__(self, stack: ExitStack, certs: Path, network: str = "none") -> None:
        self.service = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf8"))["services"][
            "postgres-db"
        ]
        self.volume = docker("volume", "create")
        stack.callback(docker, "volume", "rm", self.volume)
        self.network = network
        self.certs = certs
        roles = (OWNER, "admin_app", "vector_app", "document_app", "rag_api_app", "runtime_app", "user_app")
        self.passwords = {name: secrets.token_hex(32) for name in roles}
        self.container = ""
        stack.callback(self.stop)

    def stop(self) -> None:
        """Освобождает только созданный этим экземпляром контейнер."""
        if self.container:
            docker("stop", "-t", "10", self.container)
            docker("rm", self.container)
            self.container = ""

    def start(self, *, legacy: bool = False, users: bool = True, expected_error: str = "") -> None:
        """Поднимает исходный образ либо запускает штатную обёртку с параметрами из Compose."""
        env = {
            "POSTGRES_USER": OWNER,
            "POSTGRES_DB": LEGACY_DB if legacy else DB,
            "POSTGRES_PASSWORD": self.passwords[OWNER],
        }
        args = [
            "--network",
            self.network,
            "-v",
            f"{self.volume}:/var/lib/postgresql/data",
        ]
        if self.network != "none":
            args.extend(["--network-alias", "postgres-db"])
        else:
            args.extend(["--add-host", "postgres-db:127.0.0.1"])
        command = []
        if not legacy:
            env.update(
                ADMIN_DB_PASSWORD=self.passwords["admin_app"],
                VECTOR_DB_PASSWORD=self.passwords["vector_app"],
                RAG_API_DB_PASSWORD=self.passwords["rag_api_app"],
                DOCUMENT_DB_PASSWORD=self.passwords["document_app"],
                RUNTIME_DB_PASSWORD=self.passwords["runtime_app"],
                USER_API_ENABLED="true" if users else "false",
                USER_DB_PASSWORD=self.passwords["user_app"] if users else "",
            )
            for mount in self.service["volumes"]:
                if mount.startswith(("./src/infra/storage/postgres/", "./src/agent_runtime/storage/migrations:")):
                    args.extend(["-v", f"{ROOT / mount.split(':')[0]}:{mount.split(':')[1]}:ro"])
            entrypoint, *params = self.service["entrypoint"]
            args.extend(["-v", f"{self.certs}:/certs:ro", "--entrypoint", entrypoint])
            command = [*params, *self.service["command"]]
        for key in env:
            args.extend(["-e", key])
        self.container = docker("run", "-d", *args, self.service["image"], *command, environment=env)
        deadline = time.monotonic() + 65
        while time.monotonic() < deadline:
            if docker("inspect", "-f", "{{.State.Running}}", self.container) != "true":
                if expected_error:
                    logs = subprocess.run(
                        ["docker", "logs", self.container], capture_output=True, timeout=15, check=True
                    )
                    if expected_error.encode() in logs.stderr:
                        return
                raise RuntimeError("PostgreSQL остановился до готовности")
            # Временный сервер миграции доступен только через Unix-сокет.
            try:
                ready = docker("exec", self.container, "sh", "-c", "pg_isready -q -h 127.0.0.1 && echo ok || true")
            except RuntimeError:
                # При конфликте контейнер может остановиться между inspect и exec. Проверяет причину по журналу.
                if expected_error and docker("inspect", "-f", "{{.State.Running}}", self.container) == "false":
                    continue
                raise
            if ready == "ok":
                if expected_error:
                    raise RuntimeError("PostgreSQL открыл TCP при конфликте миграции")
                return
            time.sleep(0.5)
        raise TimeoutError("PostgreSQL не открыл порт в изолированном контейнере")

    def sql(
        self,
        statement: str,
        user: str = "admin_app",
        *,
        database: str = DB,
        mode: str = "verify-full",
        failure: str = "",
    ) -> str:
        """Выполняет проверку через psql и требует явного подтверждения ожидаемых ошибок."""
        address = [] if mode == "socket" else ["-h", "postgres-db"]
        return docker(
            "exec",
            "-e",
            "PGPASSWORD",
            "-e",
            "PGSSLMODE",
            "-e",
            "PGSSLROOTCERT=/certs/ca.crt",
            self.container,
            "psql",
            "-XqAt",
            "-v",
            "ON_ERROR_STOP=1",
            *address,
            "-U",
            user,
            "-d",
            database,
            "-c",
            statement,
            failure=failure,
            environment={"PGPASSWORD": self.passwords[user], "PGSSLMODE": "disable" if not address else mode},
        )

    async def exec_driver_sql(self, statement: str) -> None:
        """Исполняет штатный GRANT административного сервера от имени владельца таблицы."""
        self.sql(statement)

    def verify_upgrade_rollback(self) -> None:
        """Создаёт базу версии 2 и проверяет откат при конфликте в конце третьей миграции."""
        self.sql("CREATE DATABASE runtime_db", OWNER, database=LEGACY_DB, mode="socket")
        owner = {"user": OWNER, "database": "runtime_db", "mode": "socket"}
        self.sql(
            "CREATE SCHEMA conversations; CREATE SCHEMA checkpoints; CREATE SCHEMA jobs; "
            "CREATE SCHEMA privacy; CREATE SCHEMA operations; CREATE SCHEMA confirmations; "
            "CREATE SCHEMA connectors; CREATE SCHEMA analytics; CREATE SCHEMA security; "
            "CREATE TABLE security.schema_migrations (version int PRIMARY KEY)",
            **owner,
        )
        for filename in ("001_initial.sql", "002_domains.sql"):
            self.sql((ROOT / "src/agent_runtime/storage/migrations" / filename).read_text(encoding="utf-8"), **owner)
        self.sql(
            "INSERT INTO security.schema_migrations VALUES (1), (2); "
            "INSERT INTO operations.thread_owners VALUES ('retained', 'owner', '2026-01-01'); "
            "CREATE TABLE analytics.usage_records (id int)",
            **owner,
        )
        self.stop()
        self.start(expected_error='relation "usage_records" already exists')
        self.stop()
        # Запускает исходный образ без обёртки, чтобы проверить состояние до повторной миграции.
        self.start(legacy=True)
        assert self.sql("SELECT version FROM security.schema_migrations ORDER BY version", **owner) == "1\n2"
        assert self.sql("SELECT to_regclass('conversations.memory_entries') IS NULL", **owner) == "t"
        self.sql("ALTER TABLE analytics.usage_records RENAME TO legacy_usage", **owner)

    def verify_v3_upgrade(self) -> None:
        """Снимает схему 5, воспроизводит схему 3 и проверяет откат четвёртой миграции."""
        owner = {"user": OWNER, "database": "runtime_db", "mode": "socket"}
        self.sql(
            "DROP TABLE conversations.dialog_history, operations.unresolved_decisions, analytics.cards; "
            "ALTER TABLE conversations.job_threads DROP COLUMN created_at; "
            "DELETE FROM security.schema_migrations WHERE version=5; "
            "DROP TABLE analytics.consultation_reservations, analytics.consultation_counters, "
            "operations.entitlement_versions; DROP FUNCTION analytics.check_consultation_transition(); "
            "DROP FUNCTION analytics.check_consultation_counter(); DELETE FROM security.schema_migrations WHERE version=4; "
            "CREATE TABLE analytics.consultation_reservations (id int)",
            **owner,
        )
        self.stop()
        self.start(expected_error='relation "consultation_reservations" already exists')
        self.stop()
        self.start(legacy=True)
        assert self.sql("SELECT version FROM security.schema_migrations ORDER BY version", **owner) == "1\n2\n3"
        assert self.sql("SELECT to_regclass('operations.entitlement_versions') IS NULL", **owner) == "t"
        assert self.sql("SELECT to_regclass('analytics.consultation_counters') IS NULL", **owner) == "t"
        self.sql("ALTER TABLE analytics.consultation_reservations RENAME TO legacy_consultations", **owner)

    def verify_consultations(self) -> None:
        """Проверяет переходы квоты под ролью приложения без сохранения тестовых резервов."""
        runtime = {"user": "runtime_app", "database": "runtime_db"}
        setup = (
            "BEGIN; INSERT INTO jobs.scheduled_tasks (client_id, task_id, dedup_key, due_at, payload) "
            "VALUES ('owner','t','q',now(),decode('50454e433100' || repeat('00', 28), 'hex')); "
            "INSERT INTO analytics.consultation_counters (client_id, quota_day, reserved, consumed) "
            "VALUES ('owner',CURRENT_DATE,1,1); "
        )
        insert = (
            "INSERT INTO analytics.consultation_reservations "
            "(client_id, request_id, fingerprint, task_id, quota_day, fence, status) "
            "VALUES ('owner','q',decode(repeat('00',32),'hex'),'t',CURRENT_DATE,2,"
        )
        self.sql(setup + insert + "'consumed')", **runtime, failure="Invalid initial consultation status")
        self.sql(
            setup + "UPDATE analytics.consultation_counters SET consumed=0",
            **runtime,
            failure="Invalid consultation counter",
        )
        reserved = setup + insert + "'reserved'); "
        update = "UPDATE analytics.consultation_reservations SET "
        terminal = reserved + update + "fence=3; " + update + "status='consumed'; "
        self.sql(terminal + "ROLLBACK", **runtime)
        for statement in (
            reserved + update + "fence=1",
            terminal + update + "fence=4",
            terminal + update + "status='released'",
        ):
            self.sql(statement, **runtime, failure="Invalid consultation transition")

    def verify_reservations(self) -> None:
        """Проверяет права роли рантайма и неизменность завершённого резерва после перезапуска."""
        runtime = {"user": "runtime_app", "database": "runtime_db"}
        payload = "decode('50454e433100' || repeat('00', 28), 'hex')"
        self.sql(
            "INSERT INTO operations.authority_grants (client_id, grant_id, agent_id, payload, expires_at) "
            f"VALUES ('a', 'g', 'bank', {payload}, now() + interval '1 day') ON CONFLICT DO NOTHING; "
            "INSERT INTO operations.limit_buckets (client_id, grant_id, bucket_id, payload) "
            f"VALUES ('a', 'g', 'day', {payload}) ON CONFLICT DO NOTHING; "
            "INSERT INTO operations.limit_reservations "
            "(client_id, grant_id, bucket_id, reservation_id, idempotency_key, status, payload) "
            f"VALUES ('a', 'g', 'day', 'r', 'once', 'reserved', {payload}) ON CONFLICT DO NOTHING; "
            "UPDATE operations.limit_reservations SET status='committed' WHERE status='reserved'",
            **runtime,
        )
        for statement in (
            "DELETE FROM operations.authority_grants",
            "DELETE FROM operations.limit_buckets",
            "DELETE FROM operations.limit_reservations",
            "TRUNCATE operations.limit_reservations",
            "UPDATE operations.limit_reservations SET idempotency_key='new'",
            "UPDATE operations.limit_reservations SET payload=payload",
            "DELETE FROM operations.decision_records",
            "UPDATE conversations.plan_versions SET version=2",
            "DELETE FROM jobs.task_events",
            "UPDATE analytics.usage_records SET payload=payload",
            "UPDATE conversations.dialog_history SET kind=kind",
            "DELETE FROM conversations.dialog_history",
            "UPDATE analytics.cards SET payload=payload",
            "DELETE FROM analytics.cards",
            "DELETE FROM operations.unresolved_decisions",
            "UPDATE operations.unresolved_decisions SET revision=revision",
        ):
            self.sql(statement, **runtime, failure="permission denied")
        self.sql(
            "UPDATE operations.limit_reservations SET status='released'",
            **runtime,
            failure="Недопустимое изменение резерва",
        )
        assert self.sql("SELECT status FROM operations.limit_reservations", **runtime) == "committed"

    def verify(self) -> None:
        """Проверяет сохранённые данные, последовательности, TLS и границы роли индексатора."""
        assert self.sql("SELECT value FROM system_settings WHERE id=1") == "retained"
        assert self.sql("INSERT INTO system_settings(value) VALUES ('next') RETURNING id").isdigit()
        assert self.sql("SELECT count(*) FROM pg_database WHERE datname='financial_agent'") == "0"
        assert self.sql("SELECT to_regclass('public.documents') IS NULL") == "t"
        assert self.sql("SELECT to_regclass('public.agent_requests') IS NOT NULL") == "t"
        assert self.sql("SELECT to_regclass('public.audit_logs') IS NOT NULL") == "t"
        assert self.sql("SELECT to_regclass('public.system_settings') IS NOT NULL") == "t"
        self.sql("SELECT 1", "runtime_app", failure="rejects connection")
        self.sql("SELECT file_limit FROM document_registry.worker_settings", "document_app")
        self.sql("UPDATE document_registry.worker_settings SET file_limit=2", "document_app", failure="permission denied")
        self.sql("SELECT 1 FROM document_registry.revisions LIMIT 1", "rag_api_app")
        assert self.sql("SELECT count(*) FROM document_registry.revisions", "rag_api_app").isdigit()
        self.sql("SELECT count(*) FROM document_registry.publications", "rag_api_app")
        self.sql("SELECT * FROM document_registry.search_epoch", "rag_api_app")
        self.sql("INSERT INTO agent_requests(status) VALUES ('pending') RETURNING id", "rag_api_app")
        for statement in (
            "SELECT * FROM system_settings",
            "SELECT * FROM audit_logs",
            "INSERT INTO audit_logs(action) VALUES ('search')",
            "UPDATE agent_requests SET status='approved'",
            "DELETE FROM document_registry.revisions",
        ):
            self.sql(statement, "rag_api_app", failure="permission denied")
        for user in ("admin_app", "vector_app", "document_app", "rag_api_app"):
            self.sql("SELECT 1", user, database="runtime_db", failure="rejects connection")
        runtime = {"user": "runtime_app", "database": "runtime_db"}
        self.verify_reservations()
        self.verify_consultations()
        self.sql(
            "BEGIN; INSERT INTO analytics.consultation_counters (client_id, quota_day) VALUES ('owner', CURRENT_DATE); "
            "SELECT * FROM analytics.consultation_counters FOR UPDATE; "
            "UPDATE analytics.consultation_counters SET reserved=1, consumed=1; "
            "SELECT * FROM analytics.consultation_reservations FOR UPDATE; "
            "UPDATE analytics.consultation_reservations SET fence=fence, status=status; ROLLBACK",
            **runtime,
        )
        assert self.sql("SELECT version FROM security.schema_migrations ORDER BY version", **runtime) == "1\n2\n3\n4\n5"
        assert self.sql(
            "SELECT bool_and(has_table_privilege(tbl, 'SELECT') AND has_table_privilege(tbl, 'INSERT') "
            "AND NOT has_table_privilege(tbl, 'UPDATE, DELETE, TRUNCATE')) "
            "FROM (VALUES ('conversations.plan_versions'), ('operations.decision_records'), "
            "('jobs.task_events'), ('analytics.usage_records'), ('operations.entitlement_versions'), "
            "('conversations.dialog_history'), ('analytics.cards')) AS records(tbl)",
            **runtime,
        ) == "t"
        assert self.sql(
            "SELECT has_table_privilege('operations.unresolved_decisions', 'SELECT') "
            "AND has_table_privilege('operations.unresolved_decisions', 'INSERT') "
            "AND has_column_privilege('operations.unresolved_decisions', 'status', 'UPDATE') "
            "AND has_column_privilege('operations.unresolved_decisions', 'task_id', 'UPDATE') "
            "AND has_column_privilege('operations.unresolved_decisions', 'payload', 'UPDATE') "
            "AND NOT has_column_privilege('operations.unresolved_decisions', 'revision', 'UPDATE') "
            "AND NOT has_table_privilege('operations.unresolved_decisions', 'DELETE, TRUNCATE')",
            **runtime,
        ) == "t"
        assert self.sql(
            "SELECT bool_and(has_sequence_privilege(pg_get_serial_sequence(tbl, col), 'UPDATE')) "
            "FROM (VALUES ('operations.bank_operations', 'seq'), ('analytics.analytics_snapshots', 'id')) ids(tbl, col)",
            **runtime,
        ) == "t"
        assert self.sql(
            "BEGIN; LOCK TABLE runtime_nonces IN SHARE ROW EXCLUSIVE MODE; "
            "INSERT INTO runtime_nonces VALUES ('nonce', 1) RETURNING expires; ROLLBACK", **runtime
        ) == "1"
        for statement in (
            "CREATE TABLE security.unwanted(id int)",
            "CREATE TEMP TABLE unwanted(id int)",
            "CREATE SCHEMA unwanted",
            "DELETE FROM security.schema_migrations",
            "INSERT INTO security.schema_migrations VALUES (6)",
            "DELETE FROM security.sqlite_imports",
            "UPDATE operations.entitlement_versions SET payload=payload",
            "UPDATE analytics.consultation_reservations SET fingerprint=fingerprint",
            "UPDATE analytics.consultation_counters SET quota_day=quota_day",
            "DELETE FROM analytics.consultation_counters",
            "DELETE FROM analytics.consultation_reservations",
        ):
            self.sql(statement, **runtime, failure="permission denied")
        self.sql("SELECT 1", OWNER, failure="rejects connection")
        self.sql("SELECT 1", mode="disable", failure="rejects connection")
        self.sql("SELECT 1", database="postgres", failure="rejects connection")
        self.verify_user_storage()
        self.sql("SELECT file_limit FROM document_registry.worker_settings", "vector_app")
        for statement in (
            "SELECT * FROM public.system_settings",
            "CREATE TABLE public.unwanted(id int)",
        ):
            self.sql(statement, "vector_app", failure="permission denied")

    def user_sql(self, statement: str, user: str = "user_app", *, failure: str = "") -> str:
        """Обращается к user_db через сокет, поскольку TCP разрешён только из сети user_pg_net."""
        return self.sql(statement, user, database=USER_DB, mode="socket", failure=failure)

    def add_user_profile(self) -> None:
        """Сохраняет учебный профиль для проверки данных после перезапусков."""
        self.user_sql(
            "INSERT INTO user_service.profiles(subject, login_hash, password_salt, password_hash, profile_ciphertext) "
            f"VALUES ('{USER_SUBJECT}', decode(repeat('01', 32), 'hex'), "
            "decode(repeat('02', 16), 'hex'), decode(repeat('03', 32), 'hex'), decode(repeat('04', 16), 'hex'))"
        )

    def verify_user_storage(self) -> None:
        """Проверяет сохранённый профиль, версию схемы и взаимную изоляцию ролей."""
        assert self.user_sql("SELECT version FROM user_service.schema_migrations ORDER BY version") == "1\n2\n3\n4"
        for table, allowed in (
            ("bank_connections", {"SELECT", "INSERT", "DELETE"}),
            ("bank_onboarding", {"SELECT", "INSERT"}),
            ("provider_links", {"SELECT", "INSERT"}),
            ("provider_jobs", {"SELECT", "INSERT"}),
            ("provider_publication_epochs", {"SELECT", "INSERT"}),
        ):
            for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
                actual = self.user_sql(f"SELECT has_table_privilege('user_service.{table}', '{privilege}')")
                assert actual == ("t" if privilege in allowed else "f"), (table, privilege, actual)
        for table, writable in (
            ("provider_links", "connection_id,generation,state,expires_at,applied_revision,updated_at"),
            ("provider_jobs", "attempts,next_attempt_at,completed_at"),
            ("provider_publication_epochs", "epoch,applied_epoch,applied_revision,applied_digest,expires_at,updated_at"),
        ):
            assert self.user_sql(
                "SELECT string_agg(attname, ',' ORDER BY attnum) FROM pg_attribute "
                f"WHERE attrelid='user_service.{table}'::regclass AND attnum>0 "
                "AND has_column_privilege(attrelid,attnum,'UPDATE')"
            ) == writable
        assert self.user_sql("SELECT subject FROM user_service.profiles") == USER_SUBJECT
        for role in ("admin_app", "runtime_app", "vector_app", "document_app", "rag_api_app"):
            self.user_sql("SELECT 1", role, failure="permission denied for database")
        for database in (DB, "runtime_db"):
            self.sql(
                "SELECT 1", "user_app", database=database, mode="socket", failure="permission denied for database",
            )
        # Даже с верным паролем роль не подключается по TCP с адреса вне user_pg_net.
        self.sql("SELECT 1", "user_app", database=USER_DB, failure="rejects connection")
        for statement in (
            "CREATE TABLE user_service.unwanted(id int)",
            "CREATE TEMP TABLE unwanted(id int)",
            "CREATE SCHEMA unwanted",
            "INSERT INTO user_service.schema_migrations VALUES (5)",
            "DELETE FROM user_service.profiles",
            "DELETE FROM user_service.outbox",
        ):
            self.user_sql(statement, failure="permission denied")

    def verify_user_restarts(self) -> None:
        """Отключает и включает user API, затем отклоняет неизвестную версию без потери профиля."""
        self.stop()
        self.start(users=False)
        self.user_sql("SELECT 1", failure="is not permitted to log in")
        self.stop()
        self.start()
        self.verify_user_storage()
        self.user_sql("INSERT INTO user_service.schema_migrations VALUES (5)", OWNER)
        self.stop()
        self.start(expected_error="Несовместимая версия схемы user_db")
        self.stop()
        self.start(legacy=True)
        self.user_sql("DELETE FROM user_service.schema_migrations WHERE version=5", OWNER)
        self.stop()
        self.start()
        self.verify_user_storage()


def main() -> None:
    """Сравнивает пустой том и том с ранее созданными данными, включая повторную миграцию."""
    if not __debug__:
        raise RuntimeError("Для проверки требуется Python без -O")
    with TemporaryDirectory() as temporary, ExitStack() as stack:
        # PostgreSQL читает сертификаты под своим UID. Родительский каталог хоста остаётся приватным.
        certs = Path(temporary) / "certs"
        certs.mkdir()
        certs.chmod(0o755)
        certificates(certs)
        sys.path.insert(0, str(ROOT))
        environment = {"POSTGRES_USER": "admin_app", "SSL_CERT_FILE": str(certs / "ca.crt")}
        if os.name == "nt":
            # OpenSSL при первом создании контекста TLS обращается к системному каталогу Windows.
            environment["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        with patch.dict(os.environ, environment, clear=True):
            database = runpy.run_path(str(ROOT / "src/admin/servers/app/db/database.py"))

        for legacy in (False, True):
            cluster = Cluster(stack, certs)
            if legacy:
                cluster.start(legacy=True)
                cluster.sql(LEGACY_DOCUMENTS + APP_TABLES, OWNER, database=LEGACY_DB, mode="socket")
                cluster.sql("CREATE ROLE bank_app LOGIN", OWNER, database=LEGACY_DB, mode="socket")
                cluster.sql("CREATE DATABASE bank_db", OWNER, database=LEGACY_DB, mode="socket")
                cluster.sql(
                    "CREATE TABLE archive(id int); INSERT INTO archive VALUES (42)",
                    OWNER,
                    database="bank_db",
                    mode="socket",
                )
                cluster.verify_upgrade_rollback()
                absent = "SELECT count(*) FROM pg_database WHERE datname='user_db'"
                assert cluster.sql(absent, OWNER, database="postgres", mode="socket") == "0"
                cluster.stop()
            cluster.start()
            if not legacy:
                assert cluster.sql("SELECT count(*) FROM pg_database WHERE datname LIKE '%_db'") == "3"
                cluster.sql(APP_TABLES)
            cluster.add_user_profile()
            asyncio.run(database["grant_vector_access"](cluster))
            asyncio.run(database["grant_rag_api_access"](cluster))
            cluster.verify()
            if not legacy:
                cluster.verify_v3_upgrade()
            cluster.sql(
                "GRANT TRUNCATE, DELETE, UPDATE (payload) ON operations.limit_reservations TO runtime_app",
                OWNER,
                database="runtime_db",
                mode="socket",
            )
            cluster.stop()
            cluster.passwords["runtime_app"] = secrets.token_hex(32)
            cluster.passwords["vector_app"] = secrets.token_hex(32)
            cluster.passwords["user_app"] = secrets.token_hex(32)
            cluster.start()
            cluster.verify()
            cluster.verify_user_restarts()
            if legacy:
                assert cluster.sql(
                    "SELECT client_id FROM operations.thread_owners WHERE thread_id='retained'",
                    "runtime_app",
                    database="runtime_db",
                ) == "owner"
                assert (
                    cluster.sql("SELECT rolcanlogin FROM pg_roles WHERE rolname='bank_app'", OWNER, mode="socket")
                    == "f"
                )
                assert cluster.sql("SELECT id FROM archive", OWNER, database="bank_db", mode="socket") == "42"
                cluster.sql("SELECT 1", database="bank_db", failure="rejects connection")
            if legacy:
                cluster.sql(
                    "DELETE FROM security.schema_migrations WHERE version=3", OWNER, database="runtime_db", mode="socket"
                )
                cluster.stop()
                cluster.start(expected_error="Несовместимая версия схемы runtime_db")
                cluster.stop()
                cluster.start(legacy=True)
                cluster.sql(
                    "INSERT INTO security.schema_migrations VALUES (3)", OWNER, database="runtime_db", mode="socket"
                )
                cluster.sql("CREATE DATABASE financial_agent", OWNER, mode="socket")
                error = "Проверь исходную и целевую административные базы"
            else:
                cluster.sql(
                    "INSERT INTO security.schema_migrations VALUES (6)", OWNER, database="runtime_db", mode="socket"
                )
                error = "Несовместимая версия схемы runtime_db"
            cluster.stop()
            cluster.start(expected_error=error)
            cluster.stop()
            print("PASS", "migration" if legacy else "clean", "and restart, rejected conflict", flush=True)


if __name__ == "__main__":
    main()
