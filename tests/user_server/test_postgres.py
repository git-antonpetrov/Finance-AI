"""Проверяет мобильный API с отдельной схемой PostgreSQL и настоящими сертификатами."""

from base64 import b64encode
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import replace
from datetime import UTC, datetime
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import time
from uuid import UUID, uuid4

import asyncpg
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.responses import StreamingResponse
from fastapi.testclient import TestClient
import psycopg2
import pytest
import uvicorn

from src.agent_runtime.api.auth import RequestVerifier
from src.agent_runtime.api.server import _create_app
from src.agent_runtime.jobs.queue import Jobs
from src.agent_runtime.storage import postgres
from src.pki.core import CertificateIssuer, RootCAEngine
from src.user_edge.app import EdgeSettings, create_edge_app
from src.user_server import entitlements, storage
from src.user_server.app import create_app
from src.user_server.identity import IdentityError
from src.user_server.runtime_client import RuntimeClient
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
    revoked = client.post("/user/v1/refresh", headers=headers, json={"refresh_token": pair["refresh_token"]})
    assert revoked.status_code == 401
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


@contextmanager
def _serve_uds(client: TestClient, application: FastAPI, path: Path) -> Iterator[None]:
    """Запускает HTTP на цикле уже инициализированного приложения без повторного запуска lifespan."""
    server = uvicorn.Server(uvicorn.Config(
        application, uds=str(path), lifespan="off", ws="none", access_log=False, log_config=None,
    ))
    future = client.portal.start_task_soon(server.serve)
    try:
        deadline = time.monotonic() + 5
        while not server.started:
            if future.done():
                future.result()
                pytest.fail("Сервер завершился до открытия сокета")
            if time.monotonic() >= deadline:
                pytest.fail("Истекло время запуска UDS")
            time.sleep(0.01)
        yield
    finally:
        server.should_exit = True
        future.result(timeout=5)


class _PausedJobs(Jobs):
    """Оставляет задания в очереди до проверки отмены без обращения к модели."""

    def _worker(self) -> None:
        """Ждёт остановки очереди, не захватывая задания."""
        self._stop.wait()


@pytest.fixture
def mobile_chain(service: tuple, tmp_path: Path) -> Iterator[tuple]:
    """Соединяет оба сокета с проверкой JWT и очередью с приостановленным исполнителем."""
    private, store, devices = service
    key = Ed25519PrivateKey.generate()
    key_file = tmp_path / "issuer"
    key_file.write_bytes(key.private_bytes_raw())
    key_file.chmod(0o400)
    public = b64encode(key.public_key().public_bytes_raw()).decode()
    runtime = _create_app()
    state = postgres.state_locator()
    runtime.state.verifier = RequestVerifier(state, public)
    secret = secrets.token_hex(32)
    with TemporaryDirectory() as directory, closing(_PausedJobs(state, dict, workers=1)) as jobs:
        jobs.start()
        runtime.state.jobs = jobs
        mobile_path = Path(directory) / "mobile.sock"
        runtime_path = Path(directory) / "runtime.sock"
        settings = replace(store.settings, runtime_key_file=key_file, runtime_socket=str(runtime_path))
        private.app.state.settings = settings
        edge = create_edge_app(settings=EdgeSettings(secret, str(mobile_path)))
        with (
            _serve_uds(private, runtime, runtime_path),
            _serve_uds(private, private.app, mobile_path),
            TestClient(edge) as client,
        ):
            owners = []
            for index, (der, fingerprint) in enumerate(devices):
                private.portal.call(store.enroll_device, fingerprint)
                headers = {**der, "X-Proxy-Secret": secret}
                registration = {"login": f"owner-{index}", "password": secrets.token_hex(20), "consent": True}
                result = client.post("/user/v1/register", headers=headers, json=registration)
                assert result.status_code == 201
                headers["Authorization"] = "Bearer " + result.json()["access_token"]
                assert client.get("/user/v1/profile", headers=headers).status_code == 200
                owners.append(headers)
            yield client, private, owners


def test_owner_retries_over_both_sockets(mobile_chain: tuple) -> None:
    """Проверяет идемпотентность, разделение владельцев и статусы на реальном API."""
    client, _, (first, second) = mobile_chain
    dialogs = "/user/v1/dialogs"
    request_id = str(uuid4())
    headers = {**first, "X-Request-ID": request_id}
    other = {**second, "X-Request-ID": request_id}
    created = client.post(dialogs, headers=headers)
    assert created.status_code == 201
    assert client.post(dialogs, headers=headers).json() == created.json()
    thread = created.json()["thread_id"]
    assert client.post(dialogs, headers=other).json()["thread_id"] != thread
    message_path = f"{dialogs}/{thread}/messages"
    message = {"message": "Проверка канала"}
    assert client.post(message_path, headers=other, json=message).status_code == 404
    assert client.post(message_path, headers=headers, json=message).status_code == 409
    headers["X-Request-ID"] = str(uuid4())
    accepted = client.post(message_path, headers=headers, json=message)
    assert accepted.status_code == 202
    assert client.post(message_path, headers=headers, json=message).json() == accepted.json()
    assert client.post(message_path, headers=headers, json={"message": "другое"}).status_code == 409
    task = "/user/v1/tasks/" + accepted.json()["task_id"]
    assert client.get(task, headers=other).status_code == 404
    assert client.post(task + "/cancel", headers=other).status_code == 404
    assert client.get(task, headers=headers).json()["status"] == "queued"
    assert client.post(task + "/cancel", headers=headers).json()["status"] == "cancelled"
    headers["X-Request-ID"] = str(uuid4())
    decision = {"operation_id": "sample", "draft_hash": "0" * 64, "approved": False}
    assert client.post(f"{dialogs}/{thread}/decisions", headers=headers, json=decision).status_code == 202
    assert client.post("/user/v1/logout", headers=first).status_code == 200
    assert client.get(task, headers=headers).status_code == 401


def test_trusted_snapshot_and_outage(mobile_chain: tuple, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет Free при регистрации, недоступность ядра, точный повтор и продление эпохи."""
    client, private, (headers, _) = mobile_chain
    subject = UUID(client.get("/user/v1/profile", headers=headers).json()["subject"])
    store = private.app.state.user_store
    settings = private.app.state.settings
    call = private.portal.call
    latest = call(entitlements.current, store.pool, store, subject)
    assert latest["tier"] == "Free" and latest["modes"] == {} and latest["version"] == 1
    modes = {"transfer": "manual"}
    with ThreadPoolExecutor(max_workers=2) as executor:
        attempts = [executor.submit(call, entitlements.prepare, store, subject, "Pro", modes) for _ in range(2)]
        rid, retry = [future.result() for future in attempts]
    assert rid == retry
    assert not call(entitlements.deliver, store, store.settings, rid)
    with pytest.raises(ValueError):
        call(entitlements.current, store.pool, store, subject)
    restarted = storage.UserStore(store.pool, settings)
    assert call(entitlements.prepare, restarted, subject) == rid
    assert call(entitlements.deliver, restarted, settings, rid)
    upgraded = call(entitlements.current, store.pool, restarted, subject)
    assert upgraded["epoch"] == 2 and upgraded["version"] == 2 and upgraded["modes"] == modes
    monkeypatch.setattr(entitlements, "_RENEW", entitlements._LIFETIME)
    renewed = call(entitlements.prepare, restarted, subject)
    assert renewed != rid and call(entitlements.deliver, restarted, settings, renewed)
    snapshot = call(entitlements.current, store.pool, restarted, subject)
    assert snapshot["epoch"] == 2 and snapshot["version"] == 3
    assert call(entitlements.prepare, restarted, subject, "Free", {}) != renewed
    with pytest.raises(ValueError):
        call(entitlements.current, store.pool, restarted, subject)


def test_mobile_state_routes_and_denials(mobile_chain: tuple) -> None:
    """Проверяет маршруты состояния, закрытые права, подмену контекста и служебные пути."""
    client, private, (first, second) = mobile_chain
    headers = {**first, "X-Request-ID": str(uuid4())}
    direct = {name: value for name, value in headers.items() if name != "X-Proxy-Secret"}
    for route in ("events/ingest", "entitlements/sync"):
        for prefix in ("/user/v1/", "/v1/"):
            assert client.post(prefix + route, headers=headers, json={}).status_code == 404
            assert private.post(prefix + route, headers=direct, json={}).status_code == 404
    for action in ("grants", "revoke", "stop"):
        assert client.post("/user/v1/authority/" + action, headers=headers, json={}).status_code == 422
    for domain in ("schedules", "authority", "activity", "goals"):
        response = client.post(f"/user/v1/{domain}/list", headers=headers, json={})
        assert response.status_code == 200, domain
    for route in ("schedules/cancel", "goals/upsert", "goals/archive", "memory/list", "memory/upsert", "memory/delete"):
        response = client.post("/user/v1/" + route, headers=headers, json={})
        assert response.status_code == 422, route
    dialogs = "/user/v1/dialogs"
    swapped = {**headers, "Authorization": second["Authorization"]}
    assert client.post(dialogs, headers=swapped).status_code == 401
    assert client.post(dialogs, headers=headers, json={}).status_code == 400
    assert client.post(dialogs + "?scope=admin", headers=headers).status_code == 400
    for name in ("X-Owner", "X-Subject", "X-Scope", "X-User-ID"):
        assert client.post(dialogs, headers={**headers, name: "other"}).status_code == 400
    for name in ("Authorization", "X-Request-ID", "X-Client-Cert-DER", "X-Proxy-Secret"):
        duplicate = [*headers.items(), (name, headers[name])]
        assert client.post(dialogs, headers=duplicate).status_code in {400, 401, 403}
    assert client.post(dialogs, headers=first).status_code == 400
    for invalid in ("bad", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", "00000000-0000-0000-0000-000000000000"):
        assert client.post(dialogs, headers={**first, "X-Request-ID": invalid}).status_code == 400
    assert client.post("/user/v1/login", headers=first, content=b"x" * 65537).status_code == 413
    chunks = iter([b"a" * 32768, b"b" * 32769])
    assert client.post("/user/v1/login", headers=first, content=chunks).status_code == 413


def test_runtime_nonce_and_response_framing(mobile_chain: tuple) -> None:
    """Различает повтор JWT и повтор операции, затем проверяет границы потоковых ответов."""
    client, private, (first, _) = mobile_chain
    settings = private.app.state.settings
    runtime = RuntimeClient(settings.runtime_socket, settings.runtime_key)
    args = ("POST", "/v1/dialogs", b"", uuid4(), "dialogs:create", str(uuid4()))
    signed = runtime.build(*args)
    send = private.portal.call
    created = send(runtime.send, signed)
    assert created.status_code == 201
    assert send(runtime.send, signed).status_code == 401
    retry = runtime.build(*args)
    assert retry.jti != signed.jti and retry.request_id == signed.request_id
    assert send(runtime.send, retry).json() == created.json()

    upstream = FastAPI()
    responses = iter([
        (201, [b'{"value":"', b"x" * 100000, b'"}']),
        (409, [b'{"detail":"sensitive sample"}']),
        (200, [b'{"value":"', b"x" * (4 * 1024 * 1024), b'"}']),
    ])

    @upstream.post("/v1/dialogs")
    async def streamed() -> StreamingResponse:
        """Имитирует фрагментированные ответы ядра без известной длины."""
        status, parts = next(responses)
        return StreamingResponse(iter(parts), status_code=status, media_type="application/json")

    path = Path(settings.runtime_socket).with_name("stream.sock")
    private.app.state.settings = replace(settings, runtime_socket=str(path))
    headers = {**first, "X-Request-ID": str(uuid4())}
    with _serve_uds(private, upstream, path):
        large = client.post("/user/v1/dialogs", headers=headers)
        assert large.status_code == 201 and large.json() == {"value": "x" * 100000}
        error = client.post("/user/v1/dialogs", headers=headers)
        assert error.status_code == 409 and error.json() == {"detail": "runtime_error"}
        assert client.post("/user/v1/dialogs", headers=headers).status_code == 502
