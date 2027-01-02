"""Проверяет транзакционную миграцию user_db через psql на одноразовом PostgreSQL 15."""

from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import secrets
import subprocess
from uuid import uuid4

import psycopg2
import pytest

SQL = (Path(__file__).resolve().parents[2] / "src/infra/storage/postgres/user_server.sql").read_text("utf-8")
Run = Callable[..., str]


@pytest.fixture
def migrate() -> Iterator[Run]:
    """Изолирует имена базы и ролей, сохраняя команды psql и проверки миграции."""
    dsn = os.getenv("TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("requires disposable PostgreSQL 15 via TEST_POSTGRES_DSN")
    suffix = uuid4().hex
    database, role, other = ("bank_" + name + suffix for name in ("db", "app", "other"))
    connection = psycopg2.connect(dsn)
    connection.autocommit = True
    assert connection.info.dbname == "postgres" and 150000 <= connection.server_version < 160000
    params = psycopg2.extensions.parse_dsn(dsn)
    env = {**os.environ, "USER_DB_PASSWORD": secrets.token_hex(24)}
    for key in ("user", "password", "host", "port"):
        if key in params:
            env["PG" + key.upper()] = params[key]

    def run(script: str = SQL, *, fails: bool = False) -> str:
        """Выполняет сценарий с остановкой при первой ошибке и проверяет код завершения."""
        script = script.replace("admin_db, runtime_db", database)
        script = script.replace("user_db", database).replace("user_app", role)
        for name in ("admin_app", "vector_app", "document_app", "rag_api_app", "runtime_app"):
            script = script.replace(name, other)
        initial_database = "postgres" if "CREATE DATABASE " in script else database
        result = subprocess.run(
            ["psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-d", initial_database],
            input=script, capture_output=True, text=True, encoding="utf-8", env=env, timeout=30,
        )
        assert result.returncode == (3 if fails else 0), result.stderr
        return result.stdout.strip()

    try:
        with connection.cursor() as cursor:
            cursor.execute(f"CREATE ROLE {other}")
        yield run
    finally:
        with connection.cursor() as cursor:
            cursor.execute(f"DROP DATABASE IF EXISTS {database}")
            cursor.execute(f"DROP ROLE IF EXISTS {role}, {other}")
        connection.close()


def _prefix(version: int) -> str:
    """Оставляет только исходные блоки миграции до нужной версии."""
    step = {1: "apply_identity", 2: "apply_banks", 3: "apply_providers"}[version]
    return SQL.split(f"AS {step}")[0].rsplit("SELECT NOT EXISTS", 1)[0] + "COMMIT;"


@pytest.mark.parametrize("version", [0, 1, 2, 3])
def test_upgrade_and_rerun(migrate: Run, version: int) -> None:
    """Проверяет историю, сохранность профиля и каждое эффективное право после обоих запусков."""
    subject = uuid4()
    if version:
        migrate(_prefix(version))
        migrate(f"""INSERT INTO user_service.profiles
                    (subject, login_hash, password_salt, password_hash, profile_ciphertext)
                    VALUES ('{subject}', repeat('a',32)::bytea, repeat('b',16)::bytea,
                            repeat('c',32)::bytea, 'old')""")
    if version == 3:
        migrate(f"INSERT INTO user_service.bank_connections VALUES ('{subject}', 'sber_web'), ('{subject}', 'vtb_web')")
    previous = None
    for _ in range(2):
        migrate()
        assert migrate("SELECT version FROM user_service.schema_migrations ORDER BY version") == "1\n2\n3\n4"
        if version:
            assert migrate("SELECT subject FROM user_service.profiles WHERE profile_ciphertext='old'") == str(subject)
        assert migrate("SELECT kind FROM user_service.provider_publication_epochs ORDER BY kind") == "browser\nmcp"
        if version == 3:
            links = migrate(f"""
                SELECT connection_id FROM user_service.provider_links
                WHERE subject='{subject}' AND generation=1 AND state='saved'
                    AND expires_at IS NULL AND applied_revision IS NULL ORDER BY provider_id
            """)
            assert len(set(links.splitlines())) == 2
            assert previous is None or previous == links
            previous = links
        for table, expected in (
            ("bank_connections", "SELECT,INSERT,DELETE"), ("bank_onboarding", "SELECT,INSERT"),
            ("provider_links", "SELECT,INSERT"), ("provider_jobs", "SELECT,INSERT"),
            ("provider_publication_epochs", "SELECT,INSERT"),
        ):
            assert migrate(f"""
                SELECT string_agg(privilege, ',' ORDER BY n)
                FROM unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'])
                     WITH ORDINALITY AS rights(privilege,n)
                WHERE has_table_privilege('user_app','user_service.{table}',privilege)
            """) == expected


def test_reject_partial_history_and_rollback_ddl(migrate: Run) -> None:
    """Проверяет отказ при разрыве истории, чужой таблице и сбое до фиксации версии."""
    migrate(_prefix(2))
    migrate("INSERT INTO user_service.schema_migrations VALUES (4)")
    migrate(fails=True)
    migrate("DELETE FROM user_service.schema_migrations WHERE version=4")
    marker = "CREATE TABLE user_service.bank_onboarding"
    migrate(SQL.replace(marker, "SELECT 1/0; " + marker), fails=True)
    assert migrate("SELECT to_regclass('user_service.bank_connections') IS NULL") == "t"
    assert migrate("SELECT version FROM user_service.schema_migrations ORDER BY version") == "1\n2"
    migrate("CREATE TABLE user_service.bank_connections(bogus int)")
    migrate(fails=True)
    migrate("DROP TABLE user_service.bank_connections")
    with ThreadPoolExecutor(max_workers=2) as executor:
        runs = [executor.submit(migrate) for _ in range(2)]
        for run in runs:
            run.result()
    assert migrate("SELECT version FROM user_service.schema_migrations ORDER BY version") == "1\n2\n3\n4"
    migrate("ALTER TABLE user_service.bank_connections ADD COLUMN unexpected text")
    migrate(fails=True)
    migrate("ALTER TABLE user_service.bank_connections DROP COLUMN unexpected")
    migrate("DELETE FROM user_service.schema_migrations WHERE version=2")
    migrate(fails=True)


@pytest.mark.parametrize("drift", [
    "ALTER TABLE provider_links ALTER COLUMN generation DROP NOT NULL",
    "ALTER TABLE provider_links DROP CONSTRAINT provider_links_provider_id_check",
    "ALTER TABLE provider_jobs DROP CONSTRAINT provider_jobs_connection_id_generation_kind_key",
    "DROP INDEX provider_jobs_due",
    "GRANT UPDATE (subject) ON provider_links TO user_app",
    "GRANT DELETE ON provider_publication_epochs TO user_app",
    "REVOKE UPDATE (attempts) ON provider_jobs FROM user_app",
    "DELETE FROM provider_publication_epochs WHERE kind='mcp'",
])
def test_reject_provider_drift(migrate: Run, drift: str) -> None:
    """Отклоняет несовместимую схему, неполные эпохи и изменения прав при повторном запуске."""
    migrate()
    migrate("SET search_path=user_service; " + drift)
    migrate(fails=True)


def test_provider_rollback_and_cleanup(migrate: Run) -> None:
    """Проверяет откат перед маркером и сохранение задания очистки после удаления профиля."""
    migrate(_prefix(3))
    marker = "INSERT INTO user_service.schema_migrations (version) VALUES (4)"
    migrate(SQL.replace(marker, "SELECT 1/0; " + marker), fails=True)
    assert migrate("SELECT to_regclass('user_service.provider_links') IS NULL") == "t"
    assert migrate("SELECT max(version) FROM user_service.schema_migrations") == "3"
    migrate()
    subject, connection = uuid4(), uuid4()
    assert migrate(f"""
        SET search_path=user_service;
        INSERT INTO profiles(subject,login_hash,password_salt,password_hash,profile_ciphertext)
        VALUES ('{subject}', repeat('a',32)::bytea, repeat('b',16)::bytea, repeat('c',32)::bytea, 'old');
        SET ROLE user_app;
        INSERT INTO provider_links(subject,provider_id,connection_id,generation,state)
        VALUES ('{subject}','tinvest_mcp','{connection}',1,'saved');
        INSERT INTO provider_jobs(job_id,subject,provider_id,connection_id,generation,kind)
        VALUES (gen_random_uuid(),'{subject}','tinvest_mcp','{connection}',1,'purge');
        UPDATE provider_jobs SET attempts=attempts+1;
        RESET ROLE;
        DELETE FROM profiles WHERE subject='{subject}';
        SELECT attempts FROM provider_jobs WHERE NOT EXISTS (SELECT FROM provider_links)
    """) == "1"
