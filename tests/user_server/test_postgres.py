"""Проверяет мобильный API с отдельной схемой PostgreSQL и настоящими сертификатами."""

from base64 import b64encode
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
import os
from pathlib import Path
import secrets
from uuid import uuid4

import asyncpg
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
import psycopg2
import pytest

from src.pki.core import CertificateIssuer, RootCAEngine
from src.user_server import storage
from src.user_server.app import create_app
from src.user_server.identity import IdentityError
from src.user_server.sessions import token_hash
from src.user_server.settings import Settings


@pytest.fixture
def database(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Применяет DDL из миграции в случайной схеме только тестовой базы."""
    dsn = os.getenv("TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("requires disposable PostgreSQL 15 via TEST_POSTGRES_DSN")
    schema = "users_" + uuid4().hex
    migration = Path(__file__).resolve().parents[2] / "src/infra/storage/postgres/user_server.sql"
    ddl = migration.read_text(encoding="utf-8").split("\\if :apply_users")[1].split("\\endif")[0]
    connection = psycopg2.connect(dsn)
    try:
        assert connection.info.dbname == "postgres" and 150000 <= connection.server_version < 160000
        with connection, connection.cursor() as cursor:
            cursor.execute(f"CREATE SCHEMA {schema}")
            cursor.execute(f"CREATE TABLE {schema}.schema_migrations(version integer PRIMARY KEY)")
            cursor.execute(ddl.replace("user_service.", schema + "."))

        async def open_test_pool(settings: Settings) -> asyncpg.Pool:
            """Подменяет только адрес и контекст соединения с одноразовой БД."""
            return await asyncpg.create_pool(dsn, server_settings={"search_path": schema}, min_size=1, max_size=8)

        monkeypatch.setattr(storage, "open_pool", open_test_pool)
        yield
    finally:
        connection.rollback()
        with connection, connection.cursor() as cursor:
            cursor.execute(f"DROP SCHEMA IF EXISTS {schema} CASCADE")
        connection.close()


@pytest.fixture
def service(database: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple]:
    """Открывает приложение в его стандартном жизненном цикле с двумя устройствами."""
    monkeypatch.setenv("ROOT_CA_PASSPHRASE", secrets.token_hex(20))
    engine = RootCAEngine(tmp_path, key_size=2048)
    root, _ = engine.initialize()
    ca = tmp_path / "test-ca.crt"
    ca.write_bytes(root.public_bytes(serialization.Encoding.PEM))
    settings = Settings(ca, secrets.token_hex(20), secrets.token_bytes(32))
    server = create_app(settings=settings)
    with TestClient(server) as client:
        devices = []
        for _ in range(2):
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
            leaf = CertificateIssuer(engine).issue_user_device_certificate(key, datetime.now(UTC))
            headers = {"X-Client-Cert-DER": b64encode(leaf.public_bytes(serialization.Encoding.DER)).decode()}
            devices.append((headers, leaf.fingerprint(hashes.SHA256())))
        yield client, server.state.user_store, devices


def test_registration_and_rotation_are_atomic(service: tuple) -> None:
    """Проверяет гонки регистрации и обмена, привязку, выход и необратимость отзыва."""
    client, store, ((headers, fp), (other, other_fp)) = service
    call = client.portal.call
    login = {"login": "test-user", "password": secrets.token_hex(20)}
    registration = {**login, "consent": True, "profile": {"name": "private sample"}}
    assert client.post("/user/v1/register", headers=headers, json=registration).status_code == 401
    call(store.enroll_device, fp)
    call(store.enroll_device, other_fp)
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(
            lambda _: client.post("/user/v1/register", headers=headers, json=registration), range(2)
        ))
    assert sorted(response.status_code for response in results) == [201, 409]
    tokens = next(response.json() for response in results if response.status_code == 201)
    assert client.post("/user/v1/register", headers=other, json=registration).status_code == 409
    second = client.post("/user/v1/register", headers=other, json={**registration, "login": "another"})
    assert second.status_code == 201
    first_auth = {"Authorization": "Bearer " + tokens["access_token"]}
    assert client.get("/user/v1/profile", headers={**other, **first_auth}).status_code == 401
    result = client.get("/user/v1/profile", headers={**headers, **first_auth})
    assert result.json()["profile"] == registration["profile"]
    assert result.headers["cache-control"] == "no-store"
    row = call(store.pool.fetchrow, "SELECT * FROM profiles JOIN sessions USING(subject) WHERE fingerprint=$1", fp)
    assert b"private sample" not in row["profile_ciphertext"]
    assert row["access_hash"] == token_hash(tokens["access_token"])
    assert row["refresh_hash"] == token_hash(tokens["refresh_token"])
    with pytest.raises(InvalidTag):
        store.unseal(row["profile_ciphertext"], b"profile:" + uuid4().bytes)
    payload = {"refresh_token": tokens["refresh_token"]}
    assert client.post("/user/v1/refresh", headers=other, json=payload).status_code == 401
    with ThreadPoolExecutor(max_workers=2) as executor:
        rotations = list(executor.map(lambda _: client.post("/user/v1/refresh", headers=headers, json=payload), range(2)))
    assert sorted(response.status_code for response in rotations) == [200, 401]
    assert client.get("/user/v1/profile", headers={**headers, **first_auth}).status_code == 401
    pair = next(response.json() for response in rotations if response.status_code == 200)
    auth = {**headers, "Authorization": "Bearer " + pair["access_token"]}
    assert client.post("/user/v1/logout", headers=auth).status_code == 200
    assert client.get("/user/v1/profile", headers=auth).status_code == 401
    assert client.post("/user/v1/refresh", headers=headers, json={"refresh_token": pair["refresh_token"]}).status_code == 401
    assert client.post("/user/v1/login", headers=other, json=login).status_code == 401
    session = client.post("/user/v1/login", headers=headers, json=login)
    assert session.status_code == 200
    call(store.revoke_device, fp)
    auth = {**headers, "Authorization": "Bearer " + session.json()["access_token"]}
    assert client.get("/user/v1/profile", headers=auth).status_code == 401
    assert not call(store.pool.fetchval, "SELECT 1 FROM sessions WHERE fingerprint=$1 AND revoked_at IS NULL", fp)
    with pytest.raises(IdentityError):
        call(store.enroll_device, fp)


def test_strict_payload_and_throttling(service: tuple) -> None:
    """Отвергает подмену полей и ограничивает попытки независимо от имени."""
    client, store, ((headers, fp), _) = service
    call = client.portal.call
    call(store.enroll_device, fp)
    payload = {"login": "owner", "password": secrets.token_hex(20), "consent": True}
    for extra in ({"consent": 1}, {"consent": False}, {"subject": str(uuid4())}, {"tier": "premium"}):
        result = client.post("/user/v1/register", headers=headers, json={**payload, **extra})
        assert result.status_code == 422 and payload["password"] not in result.text
    json_headers = {**headers, "Content-Type": "application/json"}
    assert client.post("/user/v1/login", headers=json_headers, content=b'{"a":1,"a":2}').status_code == 400
    assert client.post("/user/v1/login", headers=json_headers, content=b"a" * 65537).status_code == 413
    assert client.get("/user/v1/profile?subject=a", headers=headers).status_code == 400
    assert client.get("/user/v1/profile", headers={**headers, "X-Owner": "other"}).status_code == 400
    for _ in range(10):
        call(store.count_attempt, fp)
    assert client.post("/user/v1/register", headers=headers, json=payload).status_code == 429


def test_new_instance_and_expiry(service: tuple) -> None:
    """Проверяет чтение сессии новым процессом и независимые сроки пары токенов."""
    client, store, ((headers, fp), _) = service
    call = client.portal.call
    call(store.enroll_device, fp)
    registration = {"login": "owner", "password": secrets.token_hex(20), "consent": True}
    result = client.post("/user/v1/register", headers=headers, json=registration)
    assert result.status_code == 201
    pair = result.json()
    auth = {**headers, "Authorization": "Bearer " + pair["access_token"]}
    with TestClient(create_app(settings=store.settings)) as restarted:
        assert restarted.get("/user/v1/profile", headers=auth).status_code == 200
        call(store.pool.execute, "UPDATE sessions SET access_expires_at=now() WHERE fingerprint=$1", fp)
        assert restarted.get("/user/v1/profile", headers=auth).status_code == 401
        payload = {"refresh_token": pair["refresh_token"]}
        rotated = restarted.post("/user/v1/refresh", headers=headers, json=payload)
        assert rotated.status_code == 200
        call(
            store.pool.execute,
            "UPDATE sessions SET access_expires_at=now(), refresh_expires_at=now() WHERE fingerprint=$1", fp,
        )
        payload = {"refresh_token": rotated.json()["refresh_token"]}
        assert restarted.post("/user/v1/refresh", headers=headers, json=payload).status_code == 401
