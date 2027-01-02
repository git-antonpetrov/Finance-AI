"""Проверяет мобильный API с отдельной схемой PostgreSQL и настоящими сертификатами."""

from base64 import b64encode
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, nullcontext
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from io import BytesIO, TextIOWrapper
import os
from pathlib import Path
import secrets
import sys
from tempfile import TemporaryDirectory
import time
from uuid import UUID, uuid4

import asyncpg
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, Request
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
from src.user.edge.app import EdgeSettings, create_edge_app
from src.user.server import entitlements, mobile, operator, storage
from src.user.server.app import create_app
from src.user.server.identity import IdentityError
from src.user.server.runtime_client import RuntimeClient
from src.user.server.sessions import SessionContext, token_hash
from src.user.server.settings import Settings


@pytest.fixture
def database(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Применяет DDL из миграции в случайной схеме только тестовой базы."""
    dsn = os.getenv("TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("requires disposable PostgreSQL 15 via TEST_POSTGRES_DSN")
    schema = "users_" + uuid4().hex
    migration = Path(__file__).resolve().parents[2] / "src/infra/storage/postgres/user_server.sql"
    sql = migration.read_text(encoding="utf-8")
    steps = ("apply_users", "apply_identity", "apply_banks", "apply_providers")
    ddl = "\n".join(sql.split(f"\\if :{step}")[1].split("\\endif")[0].split("\\else")[0] for step in steps)
    ddl += "\n" + sql.rsplit("\\if :apply_providers", 1)[1].split("\\endif")[0]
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
    # Схема истории диалогов отклоняет решение без открытого черновика той же редакции.
    rejected = client.post(f"{dialogs}/{thread}/decisions", headers=headers, json=decision)
    assert rejected.status_code == 409
    other_decision = {**second, "X-Request-ID": str(uuid4())}
    assert client.post(f"{dialogs}/{thread}/decisions", headers=other_decision, json=decision).status_code == 404
    headers["X-Request-ID"] = str(uuid4())
    follow = client.post(message_path, headers=headers, json={"message": "После отмены"})
    assert follow.status_code == 202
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


def test_schema_history(service: tuple, monkeypatch: pytest.MonkeyPatch) -> None:
    """Принимает только полную историю независимо от физического порядка строк."""
    client, store, _ = service
    call = client.portal.call
    monkeypatch.setattr(Settings, "from_env", lambda: store.settings)
    monkeypatch.setattr(Settings, "verified_proof_key", lambda self: Ed25519PrivateKey.generate())
    for versions in ([], [1], [2], [1, 3], [1, 2], [1, 2, 3], [1, 2, 4], [1, 2, 3, 4, 5], [3, 1, 2, 4]):
        call(store.pool.execute, "DELETE FROM schema_migrations")
        call(store.pool.execute, "INSERT INTO schema_migrations SELECT unnest($1::int[])", versions)
        assert call(storage.supported_schema, store.pool) is (versions == [3, 1, 2, 4])
        monkeypatch.setattr(sys, "stdin", TextIOWrapper(BytesIO(b"{}")))
        if versions != [3, 1, 2, 4]:
            with pytest.raises(ValueError, match="unsupported user schema"):
                call(operator._run, "invalid")
            with (
                pytest.raises(RuntimeError, match="unsupported user schema"),
                TestClient(create_app(settings=store.settings)),
            ):
                pytest.fail("Приложение открыло несовместимую схему")
        else:
            with pytest.raises(ValueError, match="unsupported command"):
                call(operator._run, "invalid")


def test_enrollment_receipts_and_renewal(service: tuple) -> None:
    """Проверяет привязки к CSR, защиту доставки, повтор квитанции и атомарность выдачи."""
    client, store, _ = service
    attempt_id, subject, request_id = uuid4(), uuid4(), uuid4()
    login, csr, key = (secrets.token_bytes(32) for _ in range(3))
    destination = {"channel": "email", "value": "synthetic@example.invalid"}
    contact = store.digest("contact:email", destination["value"].encode())
    scope = storage.ProofScope("register", attempt_id=attempt_id, csr_sha256=csr, contact_hash=contact)
    code = secrets.token_hex(8)
    leaf = secrets.token_bytes(48)
    expires = datetime.now(UTC) + timedelta(days=2)

    async def scenario() -> None:
        """Разделяет допуск, запись ответа и привязку по границам транзакций."""
        async with store.pool.acquire() as db:
            async with db.transaction():
                tx = storage.IdentityTransaction(store, db)
                await tx.start(attempt_id, "register", login, csr, key, destination, contact_hash=contact)
                challenge = await tx.challenge(scope, {}, code=code, delivery=destination)
                encrypted = await db.fetchval("SELECT payload_ciphertext FROM delivery_outbox")
                assert code.encode() not in encrypted and destination["value"].encode() not in encrypted
                delivery = await tx.take_delivery()
                assert delivery["code"] == code
                await tx.delivery_result(delivery["delivery_id"], "unknown")
                assert await tx.take_delivery() is None
                await tx.expire()
                with pytest.raises(storage.Throttled):
                    await tx.challenge(scope, {}, code=code, delivery=destination)
                with pytest.raises(IdentityError):
                    await tx.consume(challenge, replace(scope, csr_sha256=key), code=code)
                assert await tx.consume(challenge, scope, code="invalid") is None
                assert await tx.consume(challenge, scope, code=code) == {}
                with pytest.raises(IdentityError):
                    await tx.consume(challenge, scope, code=code)
                assert await db.fetchval("SELECT payload_ciphertext IS NULL FROM delivery_outbox")
                await tx.advance(attempt_id, csr, "contact", "ready")
                await tx.admit(attempt_id, csr, request_id, "first", {})
            async with db.transaction():
                tx = storage.IdentityTransaction(store, db)
                fp = await tx.record_leaf(attempt_id, csr, leaf, expires)
                assert await tx.record_leaf(attempt_id, csr, leaf, expires) == fp
                with pytest.raises(IdentityError):
                    await tx.record_leaf(attempt_id, csr, key, expires)
            for interrupt in (True, False):
                with pytest.raises(InterruptedError) if interrupt else nullcontext():
                    async with db.transaction():
                        tx = storage.IdentityTransaction(store, db)
                        await db.execute(
                            """INSERT INTO profiles(subject,login_hash,password_salt,password_hash,profile_ciphertext,
                           consent_version,consent_at) VALUES ($1,$2,$3,$4,$5,'v1',now())""",
                            subject,
                            login,
                            secrets.token_bytes(16),
                            secrets.token_bytes(32),
                            store.seal({}, b"profile:" + subject.bytes),
                        )
                        await tx.verified_contact(subject, "email", destination["value"])
                        device = await tx.bind(attempt_id, csr, subject)
                        if interrupt:
                            raise InterruptedError
            assert await db.fetchval("SELECT device_id FROM devices WHERE fingerprint=$1", fp) == device
            renewal, new_csr = uuid4(), secrets.token_bytes(32)
            async with db.transaction():
                tx = storage.IdentityTransaction(store, db)
                await tx.start(
                    renewal, "renew", login, new_csr, secrets.token_bytes(32), {}, subject=subject, version=1, source=fp
                )
                await tx.admit(renewal, new_csr, uuid4(), "renew", {})
                await tx.record_leaf(renewal, new_csr, secrets.token_bytes(48), expires)
                assert await tx.bind(renewal, new_csr, subject) == device
                assert await db.fetchval("SELECT count(*) FROM devices WHERE device_id=$1", device) == 2
                await tx.revoke(subject, device)
                assert not await db.fetchval("SELECT 1 FROM devices WHERE revoked_at IS NULL")
                with pytest.raises(IdentityError):
                    await tx.bind(renewal, new_csr, subject)

    client.portal.call(scenario)


def test_backup_race_and_owner_decisions(service: tuple) -> None:
    """Проверяет одноразовость резервного кода и сохранность решений после отзыва сессии."""
    client, store, ((headers, fp), _) = service
    call = client.portal.call
    call(store.enroll_device, fp)
    response = client.post(
        "/user/v1/register",
        headers=headers,
        json={
            "login": "synthetic",
            "password": secrets.token_hex(16),
            "consent": True,
            "profile": {},
        },
    )
    assert response.status_code == 201
    access = token_hash(response.json()["access_token"])
    subject, login = call(store.pool.fetchrow, "SELECT subject,login_hash FROM profiles")
    contact = store.digest("contact:email", b"test@example.invalid")
    setup = storage.ProofScope("setup", subject, 1, fingerprint=fp, access_hash=access)
    backup = replace(setup, purpose="backup")
    codes = [secrets.token_hex(16) for _ in range(10)]
    attempts = [(uuid4(), secrets.token_bytes(32)) for _ in range(2)]

    async def prepare() -> str:
        """Подтверждает первый фактор и подготавливает конкурирующие попытки восстановления."""
        async with store.pool.acquire() as db, db.transaction():
            tx = storage.IdentityTransaction(store, db)
            await tx.verified_contact(subject, "email", "test@example.invalid")
            limited = await tx.challenge(setup, {})
            for _ in range(5):
                assert await tx.consume(limited, setup) is None
            with pytest.raises(IdentityError):
                await tx.consume(limited, setup, verified=True)
            identifier = await tx.challenge(setup, {})
            assert await tx.consume(identifier, setup, verified=True) == {}
            factor = await tx.stage_factor(identifier, subject, "totp", {"seed": secrets.token_hex(16)})
            set_id, number = await tx.stage_codes(backup, codes, factor)
            assert not await tx.confirm_codes(set_id, backup, number, "invalid")
            assert await tx.confirm_codes(set_id, backup, number, codes[number - 1])
            assert await db.fetchval("SELECT count(*) FROM backup_codes WHERE consumed_at IS NULL") == 9
            assert await db.fetchval("SELECT activated_at IS NOT NULL FROM factors")
            for attempt_id, csr in attempts:
                await tx.start(
                    attempt_id,
                    "recover",
                    login,
                    csr,
                    secrets.token_bytes(32),
                    {},
                    subject=subject,
                    version=2,
                    contact_hash=contact,
                )
                scope = storage.ProofScope("recover", subject, 2, attempt_id, csr, contact_hash=contact)
                with pytest.raises(IdentityError):
                    await tx.advance(attempt_id, csr, "contact", "factor")
                proof = secrets.token_hex(8)
                challenge = await tx.challenge(scope, {}, code=proof)
                assert await tx.consume(challenge, scope, code=proof) == {}
                await tx.advance(attempt_id, csr, "contact", "factor")
            return codes[number % 10]

    code = call(prepare)

    async def consume(attempt_id: UUID, csr: bytes) -> bool:
        """Пытается использовать тот же код на независимом соединении."""
        async with store.pool.acquire() as db, db.transaction():
            return await storage.IdentityTransaction(store, db).recover_code(attempt_id, csr, code)

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda pair: call(consume, *pair), attempts))
        assert sorted(results) == [False, True]

    async def replace_lost_factor() -> None:
        """Оставляет прежнюю защиту до привязки нового сертификата и затем меняет её атомарно."""
        attempt_id, csr = attempts[results.index(True)]
        scope = storage.ProofScope("setup", subject, 2, attempt_id, csr)
        pending = replace(scope, purpose="backup")
        new_codes = [secrets.token_hex(16) for _ in range(10)]
        password = secrets.token_bytes(16), secrets.token_bytes(32)
        async with store.pool.acquire() as db:
            async with db.transaction():
                tx = storage.IdentityTransaction(store, db)
                await tx.advance(attempt_id, csr, "replacement", "setup")
                identifier = await tx.challenge(scope, {})
                assert await tx.consume(identifier, scope, verified=True) == {}
                factor = await tx.stage_factor(identifier, subject, "passkey", {}, secrets.token_bytes(32))
                await tx.advance(attempt_id, csr, "setup", "backup_pending")
                set_id, number = await tx.stage_codes(pending, new_codes, factor)
                assert await tx.confirm_codes(set_id, pending, number, new_codes[number - 1])
                await tx.admit(attempt_id, csr, uuid4(), "recover", {}, new_password=password)
            async with db.transaction():
                tx = storage.IdentityTransaction(store, db)
                assert await db.fetchval("SELECT method FROM factors WHERE activated_at IS NOT NULL") == "totp"
                with pytest.raises(IdentityError):
                    await tx.bind(attempt_id, csr, subject)
                await tx.record_leaf(attempt_id, csr, secrets.token_bytes(64), datetime.now(UTC) + timedelta(days=1))
            async with db.transaction():
                tx = storage.IdentityTransaction(store, db)
                await tx.bind(attempt_id, csr, subject)
                assert await db.fetchval("SELECT security_version FROM profiles WHERE subject=$1", subject) == 3
                assert await db.fetchval("SELECT password_hash FROM profiles WHERE subject=$1", subject) == password[1]
                assert await db.fetchval("SELECT revoked_at IS NOT NULL FROM devices WHERE fingerprint=$1", fp)
                assert await db.fetchval("SELECT factor_id FROM factors WHERE revoked_at IS NULL") == factor
                assert await db.fetchval("SELECT set_id FROM backup_sets WHERE revoked_at IS NULL") == set_id

    call(replace_lost_factor)

    async def decisions() -> None:
        """Проверяет повтор запроса и независимость решения от текущей сессии."""
        request_id, task_id = uuid4(), uuid4()
        payload = {"choice": "synthetic-private-choice"}
        revision, digest = secrets.token_bytes(32), secrets.token_bytes(32)
        async with store.pool.acquire() as db, db.transaction():
            tx = storage.IdentityTransaction(store, db)
            assert await tx.request(request_id, digest) is None
            await tx.finish_request(request_id, digest, None)
            with pytest.raises(IdentityError, match="secret_already_issued"):
                await tx.request(request_id, digest)
            with pytest.raises(IdentityError, match="request_conflict"):
                await tx.request(request_id, revision)
            assert await tx.submit_decision(subject, revision, request_id, digest, payload)
            assert not await tx.submit_decision(subject, revision, request_id, digest, payload)
            assert payload["choice"].encode() not in await db.fetchval(
                "SELECT payload_ciphertext FROM decision_submissions"
            )
            assert await db.fetchval("SELECT revoked_at IS NOT NULL FROM sessions WHERE access_hash=$1", access)
            with pytest.raises(IdentityError):
                await tx.challenge(setup, {})
        async with store.pool.acquire() as db, db.transaction():
            tx = storage.IdentityTransaction(store, db)
            assert not await tx.decisions(uuid4())
            assert (await tx.decisions(subject))[0]["payload"] == payload
            await tx.reconcile(subject, request_id, task_id, {}, final=False)
            assert (await tx.decisions(subject))[0]["task_id"] == task_id
            await tx.reconcile(subject, request_id, task_id, {}, final=True)
            assert not await tx.decisions(subject)

    call(decisions)
    for _ in range(2):
        call(store.throttle, {"ip": b"127.0.0.1", "login": login}, 2, timedelta(minutes=1))
    with pytest.raises(storage.Throttled):
        call(store.throttle, {"login": login}, 2, timedelta(minutes=1))


def test_bank_owner_receipts_over_mobile_socket(mobile_chain: tuple) -> None:
    """Изолирует выбор, завершение приглашения и повторы двух владельцев за шлюзом."""
    client, _, (first, second) = mobile_chain
    base = "/user/v1/banks/"
    headers = {**first, "X-Request-ID": str(uuid4())}
    empty = {"banks": [], "prompt_first_bank": True}
    assert client.post(base + "list", headers=headers, json={}).json() == empty
    conflict = client.post(base + "list", headers={**second, "X-Request-ID": headers["X-Request-ID"]}, json={})
    assert conflict.status_code == 409 and conflict.json() == {"detail": "request_conflict"}
    for _ in range(2):
        dismiss = {**first, "X-Request-ID": str(uuid4())}
        assert client.post(base + "onboarding/dismiss", headers=dismiss, json={}).json() == {"prompt_first_bank": False}
    assert client.post(base + "list", headers=headers, json={}).json() == empty
    fresh = {**first, "X-Request-ID": str(uuid4())}
    assert client.post(base + "list", headers=fresh, json={}).json() == {**empty, "prompt_first_bank": False}
    other = {**second, "X-Request-ID": str(uuid4())}
    assert client.post(base + "list", headers=other, json={}).json() == empty


@pytest.fixture
def bank_session(service: tuple) -> tuple:
    """Открывает сессию для проверки конкурирующих операций."""
    client, store, ((headers, fingerprint), _) = service
    client.portal.call(store.enroll_device, fingerprint)
    credentials = {"login": "bank-race", "password": secrets.token_hex(20)}
    tokens = client.post("/user/v1/register", headers=headers, json={**credentials, "consent": True}).json()
    return client, store, {**headers, "Authorization": "Bearer " + tokens["access_token"]}, tokens, fingerprint, credentials


def test_concurrent_bank_writes_and_lost_reply(bank_session: tuple, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет откат при обрыве до фиксации и повтор после потери ответа."""
    client, store, auth, _, _, _ = bank_session
    call = client.portal.call
    base = "/user/v1/banks/"
    body = {"provider_id": "vtb_web"}
    headers = {**auth, "X-Request-ID": str(uuid4())}
    finish = storage.IdentityTransaction.finish_request

    async def disconnect(tx: storage.IdentityTransaction, *args: object) -> None:
        """Прерывает операцию после записи квитанции до выхода из транзакции."""
        await finish(tx, *args)
        raise ConnectionResetError

    with monkeypatch.context() as patch:
        patch.setattr(storage.IdentityTransaction, "finish_request", disconnect)
        assert client.post(base + "add", headers=headers, json=body).status_code == 503
    assert not call(store.pool.fetchval, "SELECT 1 FROM bank_connections")
    assert not call(store.pool.fetchval, "SELECT 1 FROM bank_onboarding")
    assert not call(store.pool.fetchval, "SELECT 1 FROM request_receipts WHERE request_id=$1",
                    UUID(headers["X-Request-ID"]))
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: client.post(base + "add", headers=headers, json=body), range(2)))
        assert all(result.json() == {**body, "present": True} for result in results)
        assert call(store.pool.fetchval, "SELECT count(*) FROM bank_connections") == 1
        opposite = list(executor.map(
            lambda path: client.post(base + path, headers={**auth, "X-Request-ID": str(uuid4())}, json=body),
            ("add", "remove"),
        ))
        assert [result.json() for result in opposite] == [{**body, "present": True}, {**body, "present": False}]
    assert client.post(base + "remove", headers=headers, json=body).status_code == 409
    changed = {**headers, "Content-Type": "application/json"}
    assert client.post(base + "add", headers=changed, content=b'{ "provider_id": "vtb_web" } ').status_code == 409
    for _ in range(2):
        removed = client.post(base + "remove", headers={**auth, "X-Request-ID": str(uuid4())}, json=body)
        assert removed.json() == {**body, "present": False}
    assert client.post(base + "add", headers=headers, json=body).json() == {**body, "present": True}
    assert not call(store.pool.fetchval, "SELECT 1 FROM bank_connections")
    assert call(store.pool.fetchval, "SELECT count(*) FROM bank_onboarding") == 1


@pytest.mark.parametrize("change", ["logout", "rotate", "device", "expiry", "version"])
def test_bank_revalidates_session_before_replay(bank_session: tuple, monkeypatch: pytest.MonkeyPatch, change: str) -> None:
    """Меняет сессию между входной проверкой и транзакцией выдачи сохранённого ответа."""
    client, store, auth, tokens, fingerprint, _ = bank_session
    path = "/user/v1/banks/list"
    headers = {**auth, "X-Request-ID": str(uuid4())}
    assert client.post(path, headers=headers, json={}).status_code == 200
    current = mobile.current_context
    renewed = {}

    async def invalidate(request: Request) -> SessionContext:
        """Завершает конкурентное изменение сразу после успешной проверки токена."""
        ctx = await current(request)
        sessions = request.app.state.sessions
        if change == "logout":
            await sessions.authenticate_context(fingerprint, tokens["access_token"], logout=True)
        elif change == "rotate":
            renewed.update(await sessions.rotate(fingerprint, tokens["refresh_token"]))
        elif change == "device":
            await store.pool.execute("UPDATE devices SET revoked_at=now() WHERE fingerprint=$1", fingerprint)
        elif change == "expiry":
            await store.pool.execute("UPDATE sessions SET access_expires_at=clock_timestamp()")
        else:
            await store.pool.execute("UPDATE profiles SET security_version=security_version+1")
        return ctx

    with monkeypatch.context() as patch:
        patch.setattr(mobile, "current_context", invalidate)
        assert client.post(path, headers=headers, json={}).status_code == 401
    if renewed:
        headers["Authorization"] = "Bearer " + renewed["access_token"]
        assert client.post(path, headers=headers, json={}).status_code == 409
        headers["X-Request-ID"] = str(uuid4())
        assert client.post(path, headers=headers, json={}).status_code == 200


def test_bank_renewal_closes_old_device(service: tuple, bank_session: tuple, monkeypatch: pytest.MonkeyPatch) -> None:
    """Завершает смену сертификата после авторизации и проверяет выбор на новом устройстве."""
    client, store, auth, _, fingerprint, credentials = bank_session
    _, _, (_, (new_headers, new_fp)) = service
    call = client.portal.call
    base = "/user/v1/banks/"
    body = {"provider_id": "sber_web"}
    headers = {**auth, "X-Request-ID": str(uuid4())}
    assert client.post(base + "add", headers=headers, json=body).status_code == 200
    call(store.pool.execute, """UPDATE devices SET overlap_until=now()+interval '1 hour' WHERE fingerprint=$1""",
         fingerprint)
    call(store.pool.execute, """INSERT INTO devices(fingerprint, subject, device_id)
                                SELECT $1, subject, device_id FROM devices WHERE fingerprint=$2""", new_fp, fingerprint)
    current = mobile.current_context
    renewed = {}

    async def switch(request: Request) -> SessionContext:
        """Завершает перекрытие сертификатов настоящим входом с новым отпечатком."""
        ctx = await current(request)
        renewed.update(await request.app.state.sessions.login(new_fp, **credentials))
        return ctx

    with monkeypatch.context() as patch:
        patch.setattr(mobile, "current_context", switch)
        stale = {**auth, "X-Request-ID": str(uuid4())}
        assert client.post(base + "remove", headers=stale, json=body).status_code == 401
    fresh = {**new_headers, "Authorization": "Bearer " + renewed["access_token"], "X-Request-ID": str(uuid4())}
    assert client.post(base + "list", headers=fresh, json={}).json() == {
        "banks": [{**body, "label": "Сбер", "status": "saved"}], "prompt_first_bank": False,
    }
