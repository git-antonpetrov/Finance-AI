"""Проверяет HTTP-границу рантайма с временным издателем и реальным исполнением Supervisor."""

import asyncio
import base64
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
from tests.helpers import pg_support
import time
from unittest.mock import patch
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import fastapi
from fastapi.testclient import TestClient
import jwt
import pytest
import uvicorn

from src.agent_runtime.agents.supervisor import execution
from src.agent_runtime.api import server as service
from src.agent_runtime.storage.thread_owners import PostgresThreadOwnerStore

_DIALOGS = "/v1/dialogs"


def _offline(**kwargs: object) -> dict:
    """Запускает общий исполнитель, заменяя в дочернем процессе только платную модель."""
    calls_dir = os.environ.get("TEST_MODEL_CALLS_DIR")

    def _generate(instruction: str, message: str) -> str:
        """Фиксирует реальный вызов модели в каталоге теста и возвращает учебный ответ."""
        if calls_dir:
            (Path(calls_dir) / uuid4().hex).write_text("1", encoding="utf-8")
        return '{"route":"answer","text":"Учебный ответ."}'

    with patch.object(execution, "VertexModel") as model:
        model.return_value.generate.side_effect = _generate
        pg_support.use_worker_state()
        return execution.execute(**kwargs)


def _sync_entitlements(
    client: TestClient,
    issuer: Ed25519PrivateKey,
    *,
    tier: str = "Free",
    sub: str = "alice",
    version: int = 1,
    modes: dict[str, str] | None = None,
) -> None:
    """Синхронизирует доверенный снимок тарифа через подписанный HTTP API."""
    body = json.dumps({
        "snapshot_id": f"snap-{sub}-{version}",
        "version": version,
        "tier": tier,
        "expires_at": "2099-01-01T00:00:00Z",
        "modes": modes or {},
    }).encode()
    response = client.post(
        "/v1/entitlements/sync",
        headers=_signed(issuer, "/v1/entitlements/sync", "entitlements:sync", body, sub=sub),
        content=body,
    )
    assert response.status_code == 200, response.text


@pytest.fixture
def issuer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Ed25519PrivateKey:
    """Отделяет очередь, ключ и параметры внешних подключений от рабочего окружения."""
    key = Ed25519PrivateKey.generate()
    # Тесты admin_server добавляют в sys.path одноимённый каталог, наследуемый через spawn.
    monkeypatch.syspath_prepend(str(Path(fastapi.__file__).resolve().parent.parent))
    for name in tuple(os.environ):
        if name.startswith("AGENT_RUNTIME_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("AGENT_RUNTIME_ISSUER_KEY", base64.b64encode(key.public_key().public_bytes_raw()).decode())
    monkeypatch.setenv("TEST_RUNTIME_STATE", str(tmp_path / "runtime.db"))
    monkeypatch.setenv("AGENT_RUNTIME_JOBS_KEY_FILE", str(tmp_path / "keys" / "queue"))
    monkeypatch.setenv("AGENT_RUNTIME_CLIENT_ID", "cli-only")
    monkeypatch.setenv("VERTEX_PROJECT", "example")
    monkeypatch.setattr(service, "execute", _offline)
    return key


def _signed(
    key: Ed25519PrivateKey, path: str = _DIALOGS, scope: str = "dialogs:create",
    body: bytes = b"", **claims: object,
) -> dict[str, str]:
    """Подписывает конкретный метод, адрес и тело одним ключом тестового сервера."""
    now = int(time.time())
    values = {
        "iss": "user-server", "aud": "agent-runtime", "sub": "alice", "scope": scope,
        "method": "GET" if scope == "tasks:read" else "POST", "path": path,
        "body_sha256": hashlib.sha256(body).hexdigest(), "iat": now, "exp": now + 30,
        "jti": str(uuid4()), "request_id": str(uuid4()), **claims,
    }
    token = jwt.encode(values, key, algorithm="EdDSA")
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def test_service_without_issuer_denies_requests(issuer: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch) -> None:
    """Контейнер в ожидании подключения не подставляет клиента CLI."""
    monkeypatch.delenv("AGENT_RUNTIME_ISSUER_KEY")
    monkeypatch.delenv("VERTEX_PROJECT")
    with TestClient(service._create_app()) as client:
        assert client.get("/health").json() == {"status": "ok", "authorized_api": False}
        assert client.get("/ready").status_code == 503
        assert client.post(_DIALOGS, headers=_signed(issuer)).status_code == 503
    monkeypatch.setenv("AGENT_RUNTIME_ISSUER_KEY", "short")
    monkeypatch.setenv("VERTEX_PROJECT", "example")
    with pytest.raises(ValueError), TestClient(service._create_app()):
        pytest.fail("Неожиданный запуск с неверным ключом")


def test_signed_context_replay_and_retry_across_restart(issuer: Ed25519PrivateKey) -> None:
    """Повтор JWT запрещён и после перезапуска, свежая подпись того же запроса восстанавливает диалог."""
    request_id = str(uuid4())
    headers = _signed(issuer, request_id=request_id)
    with TestClient(service._create_app()) as client:
        assert client.get("/ready").json() == {"status": "ok", "authorized_api": True}
        assert client.post(_DIALOGS).status_code == 401
        assert client.post(_DIALOGS, headers=_signed(Ed25519PrivateKey.generate())).status_code == 401
        assert client.post(_DIALOGS, headers=_signed(issuer, scope="operations:decide")).status_code == 403
        for claim in (
            {"aud": "other"}, {"iss": "other"}, {"exp": 1}, {"iat": 1}, {"sub": " alice"},
            {"method": "GET"}, {"path": "/other"}, {"body_sha256": "invalid"}, {"request_id": "x"},
        ):
            signed = _signed(issuer, **claim) if "path" not in claim else _signed(issuer, "/other")
            assert client.post(_DIALOGS, headers=signed).status_code == 401
        original = client.post(_DIALOGS, headers=headers)
        assert original.status_code == 201
    with TestClient(service._create_app()) as client:
        assert client.post(_DIALOGS, headers=headers).status_code == 401
        assert client.post(_DIALOGS, headers=_signed(issuer, request_id=request_id)).json() == original.json()


def test_request_limits_and_approval_shape(issuer: Ed25519PrivateKey) -> None:
    """Никакие входные данные не попадают в ошибки валидации и не заменяют идентичность или согласие."""
    with TestClient(service._create_app()) as client:
        thread = client.post(_DIALOGS, headers=_signed(issuer)).json()["thread_id"]
        path = f"{_DIALOGS}/{thread}/messages"
        for body, status in (
            (b'{"client_id":"eve","message":"hidden"}', 422),
            (b'{"message":"hidden","message":"text"}', 422),
            (b'{"message":" "}', 422),
            (b"x" * 65537, 413),
            (b'{"message":"' + b"x" * 8193 + b'"}', 422),
        ):
            response = client.post(path, content=body, headers=_signed(issuer, path, "messages:send", body))
            assert response.status_code == status
            assert "hidden" not in response.text
        path = f"{_DIALOGS}/{thread}/decisions"
        for body in (
            b'{"operation_id":"op","approved":true}',
            b'{"operation_id":"op","approved":"true","draft_hash":"' + b"a" * 64 + b'"}',
        ):
            assert client.post(path, content=body, headers=_signed(issuer, path, "operations:decide", body)).status_code == 422


@pytest.mark.parametrize("target", ["job_tasks", "dialog_history"])
def test_worker_failure_stops_http_server(issuer: Ed25519PrivateKey, target: str) -> None:
    """Сбой финальной записи прерывает сервер, а при старте задача требует сверки без повтора."""
    app = service._create_app()
    server = service.RuntimeServer(uvicorn.Config(app, log_config=None))
    with TestClient(app) as client:
        _sync_entitlements(client, issuer, tier="Free")
        thread = client.post(_DIALOGS, headers=_signed(issuer)).json()["thread_id"]
        path = f"{_DIALOGS}/{thread}/messages"
        body = b'{"message":"hello"}'
        assert not asyncio.run(server.on_tick(1))
        with closing(pg_support.connect(os.environ["TEST_RUNTIME_STATE"])) as db:
            db.execute("""
                CREATE FUNCTION refuse_update() RETURNS trigger LANGUAGE plpgsql AS $$
                    BEGIN RAISE EXCEPTION 'test storage failure'; END;
                $$;
            """)
            if target == "job_tasks":
                db.execute("""CREATE TRIGGER refuse_result BEFORE UPDATE ON job_tasks FOR EACH ROW
                              WHEN (NEW.status = 'succeeded') EXECUTE FUNCTION refuse_update()""")
            else:
                db.execute("""CREATE TRIGGER refuse_result BEFORE INSERT ON dialog_history FOR EACH ROW
                              WHEN (NEW.kind = 'result') EXECUTE FUNCTION refuse_update()""")
            receipt = client.post(path, headers=_signed(issuer, path, "messages:send", body), content=body)
            assert receipt.status_code == 202
            deadline = time.monotonic() + 40
            while not app.state.jobs.failed:
                assert time.monotonic() < deadline
                time.sleep(0.05)
            assert asyncio.run(server.on_tick(1))
            assert client.get("/health").status_code == 503
            db.execute(f"DROP TRIGGER refuse_result ON {target}")
    with TestClient(service._create_app()) as client:
        task = f"/v1/tasks/{receipt.json()['task_id']}"
        recovered = client.get(task, headers=_signed(issuer, task, "tasks:read")).json()
        assert recovered["status"] == "interrupted"
        assert recovered["error"] == "reconciliation_required"
        item, = client.app.state.jobs.history_page("alice", "history", thread=thread, limit=10, cursor=None)["items"]
        assert item["text"] == "hello" and item["status"] == "interrupted"


def _result(client: TestClient, issuer: Ed25519PrivateKey, task_id: str) -> dict:
    """Ожидает завершения фоновой задачи по HTTP и проверяет успешность графа."""
    path = f"/v1/tasks/{task_id}"
    deadline = time.monotonic() + 40
    while True:
        task = client.get(path, headers=_signed(issuer, path, "tasks:read")).json()
        if task["status"] not in ("running", "queued"):
            assert task["status"] == "succeeded", task
            return task["result"]
        assert time.monotonic() < deadline
        time.sleep(0.1)


def test_service_supervisor_and_owner(issuer: Ed25519PrivateKey) -> None:
    """Обрабатывает сообщение через граф и постоянную очередь, изолирует результат и повторную отправку."""
    with TestClient(service._create_app()) as client:
        _sync_entitlements(client, issuer, tier="Free")
        thread = client.post(_DIALOGS, headers=_signed(issuer)).json()["thread_id"]
        path = f"{_DIALOGS}/{thread}/messages"
        body = b'{"message":"hello"}'
        request_id = str(uuid4())
        foreign = _signed(issuer, path, "messages:send", body, sub="bob")
        assert client.post(path, headers=foreign, content=body).status_code == 404
        sent = client.post(path, headers=_signed(issuer, path, "messages:send", body, request_id=request_id), content=body)
        assert sent.status_code == 202
        task = f"/v1/tasks/{sent.json()['task_id']}"
        assert client.get(task, headers=_signed(issuer, task, "tasks:read", sub="bob")).status_code == 404
        cancel = f"{task}/cancel"
        assert client.post(cancel, headers=_signed(issuer, cancel, "tasks:cancel", sub="bob")).status_code == 404
        result = _result(client, issuer, sent.json()["task_id"])
        assert result["model_text"] == "Учебный ответ."
        assert result["thread_id"] == thread
        history = client.app.state.jobs.history_page("alice", "history", thread=thread, limit=2, cursor=None)
        answer, question = history["items"]
        assert answer["text"] == result["model_text"] + "\n\n" + result["message"]
        assert question["text"] == "hello"
        retry = client.post(path, headers=_signed(issuer, path, "messages:send", body, request_id=request_id), content=body)
        assert retry.json()["task_id"] == sent.json()["task_id"]
        assert "result" not in retry.json()
        assert client.post(cancel, headers=_signed(issuer, cancel, "tasks:cancel")).status_code == 409


def _unconnected_execution(**kwargs: object) -> dict:
    """Выбирает банковскую ветку без подключённых внешних провайдеров внутри worker."""
    with patch.object(execution, "VertexModel") as model:
        model.return_value.generate.return_value = '{"route":"bank"}'
        pg_support.use_worker_state()
        return execution.execute(**kwargs)


def test_service_without_financial_providers(issuer: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет доступность подписанного API без внешних провайдеров."""
    monkeypatch.setattr(service, "execute", _unconnected_execution)
    with TestClient(service._create_app()) as client:
        _sync_entitlements(client, issuer, tier="Free")
        assert client.get("/ready").status_code == 200
        thread = client.post(_DIALOGS, headers=_signed(issuer)).json()["thread_id"]
        path = f"{_DIALOGS}/{thread}/messages"
        body = json.dumps({"message": "Какой баланс на счетах?"}).encode()
        sent = client.post(path, headers=_signed(issuer, path, "messages:send", body), content=body)
        result = _result(client, issuer, sent.json()["task_id"])
        assert result["status"] == "branch_unavailable"
        assert result["route"] == "bank"
        assert result["bank_data"] is None
        assert not result["requires_confirmation"]


@pytest.mark.parametrize("probe", ["idle", "health", "request"])
def test_queue_session_loss_stops_server(issuer: Ed25519PrivateKey, probe: str) -> None:
    """Потеря сессии с блокировкой останавливает даже полностью простаивающую очередь."""
    app = service._create_app()
    server = service.RuntimeServer(uvicorn.Config(app, log_config=None))
    with TestClient(app) as client:
        jobs = app.state.jobs
        assert jobs.healthy()
        with jobs._condition, closing(pg_support.connect(os.environ["TEST_RUNTIME_STATE"])) as db:
            pid = jobs._db.execute("SELECT pg_backend_pid()").fetchone()[0]
            assert db.execute("SELECT pg_terminate_backend(%s, 5000)", (pid,)).fetchone()[0]
        if probe == "health":
            assert client.get("/health").status_code == 503
        elif probe == "request":
            assert client.post(_DIALOGS, headers=_signed(issuer)).status_code == 503
        if probe != "idle":
            assert jobs.failed
        assert asyncio.run(server.on_tick(50))
        assert jobs.failed and not jobs.healthy()
        for worker in jobs._threads:
            worker.join(2)
            assert not worker.is_alive()


_ROUTES = {
    "events/ingest": "events:ingest",
    "schedules/list": "schedules:read",
    "schedules/cancel": "schedules:cancel",
    "authority/grants": "authority:grant",
    "authority/revoke": "authority:revoke",
    "authority/stop": "authority:stop",
    "authority/list": "authority:read",
    "activity/list": "activity:read",
    "entitlements/sync": "entitlements:sync",
    "goals/list": "goals:read",
    "goals/upsert": "goals:write",
    "goals/archive": "goals:archive",
    "memory/list": "memory:read",
    "memory/upsert": "memory:write",
    "memory/delete": "memory:delete",
}


def _post_state(
    client: TestClient, issuer: Ed25519PrivateKey, route: str, data: dict, status: int = 200, **claims: object,
) -> dict:
    """Подписывает исходное тело и проверяет отсутствие тестового маркера в ошибке."""
    path = "/v1/" + route
    body = json.dumps(data).encode()
    response = client.post(path, content=body, headers=_signed(issuer, path, _ROUTES[route], body, **claims))
    assert response.status_code == status, response.text
    if status >= 400:
        assert "confidential" not in response.text
        assert isinstance(response.json()["detail"], str)
    return response.json()


def test_state_perimeter(issuer: Ed25519PrivateKey) -> None:
    """Проверяет точные полномочия, подпись до разбора JSON и ограничения потока."""
    with TestClient(service._create_app()) as client:
        for route, scope in _ROUTES.items():
            path = "/v1/" + route
            body = b'{"client_id":"confidential"}'
            wrong = _signed(issuer, path, "dialogs:create", body)
            assert client.post(path, headers=wrong, content=body).status_code == 403
            _post_state(client, issuer, route, {"client_id": "confidential"}, 422)
            _post_state(client, issuer, route, {"confidential": 1}, 422)
        path, scope = "/v1/goals/list", "goals:read"
        for claims in ({"iss": "other"}, {"aud": "other"}, {"method": "GET"}, {"sub": " alice"}):
            headers = _signed(issuer, path, scope, b"{}", **claims)
            assert client.post(path, headers=headers, content=b"{}").status_code == 401
        headers = _signed(issuer, "/v1/memory/list", scope, b"{}")
        assert client.post(path, headers=headers, content=b"{}").status_code == 401
        headers = _signed(issuer, path, scope, b"{}")
        assert client.post(path, headers=headers, content=b"bad json").status_code == 401
        assert client.post(path + "?x=1", headers=headers, content=b"{}").status_code == 400
        assert client.post("/v1/goals/%6cist", headers=headers, content=b"{}").status_code == 401
        for encoding in ("gzip", ""):
            encoded = {**headers, "Content-Encoding": encoding}
            assert client.post(path, headers=encoded, content=b"{}").status_code == 400
        assert client.post(path, headers=headers, content=b"{}").status_code == 200
        assert client.post(path, headers=headers, content=b"{}").status_code == 401
        for size, status in ((65536, 200), (65537, 413)):
            body = b"{}".ljust(size)
            headers = _signed(issuer, path, scope, body)
            response = client.post(path, headers=headers, content=iter([body[:32768], body[32768:]]))
            assert "content-length" not in response.request.headers
            assert response.status_code == status
        for body in (b'{"limit":1,"limit":2}', b'{"limit":NaN}', b'{"limit":Infinity}', b'{"limit":1e400}'):
            headers = _signed(issuer, path, scope, body)
            assert client.post(path, headers=headers, content=body).status_code == 422
            assert client.post(path, headers=headers, content=body).status_code == 401


def test_signed_entitlements(issuer: Ed25519PrivateKey) -> None:
    """Проверяет доверенный снимок, идемпотентность, конфликт, откат и срок действия."""
    route = "entitlements/sync"
    data = {
        "snapshot_id": "snapshot", "version": 2, "tier": "Free", "expires_at": "2099-01-01T00:00:00Z",
        "modes": {"payment": "manual", "investment": "disabled", "transfer_self": "automatic"},
    }
    request_id = str(uuid4())
    with TestClient(service._create_app()) as client:
        for _ in range(2):
            assert _post_state(client, issuer, route, data, request_id=request_id) == {
                "snapshot_id": "snapshot", "version": 2,
            }
        for change in ({"tier": "Pro"}, {"snapshot_id": "other", "version": 1}, {"version": 3}):
            _post_state(client, issuer, route, data | change, 409, request_id=request_id)
        for change in ({"sub": "bob"}, {"authority": "model"}, {"version": True}, {"modes": {"x": "confidential"}}):
            _post_state(client, issuer, route, data | change, 422)
        expired = data | {"snapshot_id": "next", "version": 3, "expires_at": "2000-01-01T00:00:00Z"}
        _post_state(client, issuer, route, expired, 409)
        with closing(pg_support.connect(os.environ["TEST_RUNTIME_STATE"])) as db:
            assert db.execute("SELECT client_id, version FROM entitlement_versions").fetchall() == [["alice", 2]]


def test_signed_goal_lifecycle(issuer: Ed25519PrivateKey) -> None:
    """Проверяет точность сумм, ревизии, переносы, циклы и архивирование."""
    route = "goals/upsert"
    progress = {"current_amount": "25.00000000000000000001", "target_amount": "100.00"}
    data = {"goal_id": "goal", "payload": {"title": "Goal", "progress": progress}}
    with TestClient(service._create_app()) as client:
        for value in (True, 1.25):
            payload = {"title": "Goal", "progress": {"target_amount": value}}
            _post_state(client, issuer, route, data | {"payload": payload}, 422)
        goal = _post_state(client, issuer, route, data)
        assert goal["payload"]["progress"]["current_amount"] == progress["current_amount"]
        assert goal["payload"]["progress"]["completion_pct"] == "25.00"
        assert goal["payload"]["feasibility"]["status"] == "unknown"
        pending = {
            "scope": "shared", "kind": "pending_task", "content": {"title": "Check", "goal_id": "goal"},
            "provenance": {"source": "user"},
        }
        _post_state(client, issuer, "memory/upsert", pending, 404, sub="bob")
        _post_state(client, issuer, "memory/upsert", pending)
        _post_state(client, issuer, route, data, 409)
        update = data | {"expected_revision": goal["revision"], "payload": {"title": "Updated"}}
        updated = _post_state(client, issuer, route, update)
        assert updated["revision"] != goal["revision"]
        _post_state(client, issuer, route, update, 409)
        _post_state(client, issuer, route, update, 404, sub="bob")
        _post_state(client, issuer, route, data | {"goal_id": "child", "parent_id": "goal"}, 404, sub="bob")
        child = _post_state(client, issuer, route, data | {"goal_id": "child", "parent_id": "goal"})
        move = {"goal_id": "goal", "expected_revision": updated["revision"], "parent_id": "child"}
        _post_state(client, issuer, route, move, 422)
        detach = {"goal_id": "child", "expected_revision": child["revision"], "parent_id": None}
        assert _post_state(client, issuer, route, detach)["parent_id"] is None
        _post_state(client, issuer, route, detach, 409)
        archive = {"goal_id": "goal", "expected_revision": updated["revision"]}
        saved = _post_state(client, issuer, "goals/archive", archive)
        assert saved["payload"]["progress"]["status"] == "cancelled"
        _post_state(client, issuer, "goals/archive", archive, 409)
        assert _post_state(client, issuer, "goals/list", {"status": "cancelled"})["goals"] == [saved]
        assert _post_state(client, issuer, "goals/list", {}, sub="bob")["goals"] == []


def test_signed_memory_scopes(issuer: Ed25519PrivateKey) -> None:
    """Проверяет жизненный цикл, происхождение, срок и привязки памяти."""
    with TestClient(service._create_app()) as client:
        with PostgresThreadOwnerStore() as owners:
            assert owners.claim_thread_owner("thread", "alice")
        for scope in ({"scope": "shared"}, {"scope": "agent", "agent_id": "a"}, {"scope": "thread", "thread_id": "thread"}):
            key = scope | {"memory_id": "record"}
            data = key | {
                "kind": "episode", "content": {"summary": "First"}, "provenance": {"source": "user"}, "ttl_seconds": 60,
            }
            record = _post_state(client, issuer, "memory/upsert", data)
            assert record["expires_at"] and record["provenance"]["source"] == "user"
            updated = _post_state(client, issuer, "memory/upsert", data | {"content": {"summary": "Second"}})
            result = _post_state(client, issuer, "memory/list", scope | {"summarize": True})
            assert result["memories"] == [updated] and result["summary"]
            if scope["scope"] == "thread":
                _post_state(client, issuer, "memory/list", scope, 404, sub="bob")
                _post_state(client, issuer, "memory/upsert", data, 404, sub="bob")
            else:
                assert _post_state(client, issuer, "memory/list", scope, sub="bob")["memories"] == []
            _post_state(client, issuer, "memory/delete", key, 404, sub="bob")
            other = {"memory_id": "record", "scope": "agent", "agent_id": "other"}
            _post_state(client, issuer, "memory/delete", other, 404)
            _post_state(client, issuer, "memory/delete", other | {"thread_id": "thread"}, 422)
            foreign = data | {"provenance": {"source": "user", "thread_id": "confidential"}}
            _post_state(client, issuer, "memory/upsert", foreign, 404)
            _post_state(client, issuer, "memory/upsert", data | {"content": {"confidential": 1}}, 422)
            assert _post_state(client, issuer, "memory/delete", key) == {"deleted": True}
            assert _post_state(client, issuer, "memory/list", scope)["memories"] == []


def test_signed_state_missing_schema(issuer: Ed25519PrivateKey) -> None:
    """Закрывает доступ к операциям при отсутствии нужной версии схемы."""
    with TestClient(service._create_app()) as client, closing(pg_support.connect(os.environ["TEST_RUNTIME_STATE"])) as db:
        db.execute("DELETE FROM schema_migrations WHERE version = 5")
        path = "/v1/decisions/unresolved"
        body = b'{"limit":10,"cursor":null}'
        response = client.post(path, headers=_signed(issuer, path, "decisions:read", body), content=body)
        assert response.status_code == 503 and response.json() == {"detail": "unavailable"}
        db.execute("DELETE FROM schema_migrations WHERE version >= 4")
        _post_state(client, issuer, "schedules/list", {}, 503)
        _post_state(client, issuer, "schedules/cancel", {"task_id": str(uuid4())}, 503)
        _post_state(client, issuer, "events/ingest", _SIGNAL, 503)
        data = {"snapshot_id": "s", "version": 1, "expires_at": "2099-01-01T00:00:00Z", "tier": "Free", "modes": {}}
        _post_state(client, issuer, "entitlements/sync", data, 503)
        db.execute("DELETE FROM schema_migrations WHERE version = 3")
        _post_state(client, issuer, "memory/list", {"scope": "shared"}, 503)
        _post_state(client, issuer, "goals/list", {}, 503)


def test_memory_content_and_strict_json(issuer: Ed25519PrivateKey) -> None:
    """Проверяет типы содержимого и отклоняет неоднозначные вложенные данные."""
    route = "memory/upsert"
    base = {"scope": "shared", "provenance": {"source": "user"}}
    with TestClient(service._create_app()) as client:
        for kind, content in (
            ("preference", {"key": "currency", "value": "RUB"}),
            ("action", {"action_type": "read"}),
            ("decision", {"summary": "Save"}),
            ("pending_task", {"title": "Check"}),
            ("outcome", {"summary": "Done", "result_status": "ok"}),
            ("general", {"summary": "Note"}),
        ):
            data = base | {"kind": kind, "content": content}
            assert _post_state(client, issuer, route, data)["kind"] == kind
        path = "/v1/" + route
        for token in ("NaN", "Infinity", "-Infinity", "1e500", '1,"x":2'):
            body = json.dumps(base | {"kind": "general", "content": {"data": {"x": 123}}}).replace("123", token)
            raw = body.encode()
            headers = _signed(issuer, path, _ROUTES[route], raw)
            assert client.post(path, headers=headers, content=raw).status_code == 422
        with patch.object(service.memory.PostgresMemoryStore, "list_memories",
                          side_effect=service.memory.MemoryStorageError("confidential")):
            _post_state(client, issuer, "memory/list", {"scope": "shared"}, 503)


def test_state_stream_cumulative_limit() -> None:
    """Проверяет суммарный размер отдельных событий ASGI без Content-Length."""
    async def read(extra: bytes) -> bytes:
        """Передаёт последнее событие отдельно после достижения границы."""
        chunks = iter((b" " * 32768, b" " * 32768, extra))

        async def receive() -> dict:
            """Возвращает очередную часть тела запроса."""
            chunk = next(chunks)
            return {"type": "http.request", "body": chunk, "more_body": len(chunk) > 1}

        scope = {"type": "http", "headers": [], "query_string": b""}
        return await service._read_body(fastapi.Request(scope, receive))

    assert len(asyncio.run(read(b""))) == 65536
    with pytest.raises(fastapi.HTTPException) as error:
        asyncio.run(read(b"x"))
    assert error.value.status_code == 413


def test_signed_authority(issuer: Ed25519PrivateKey) -> None:
    """Проверяет точную подпись, владельца и повтор JWT для каждой команды полномочий."""
    grant = {
        "grant_id": "g", "agent_id": "agent", "action": "payment", "instrument": "card",
        "source": {"provider": "bank", "connection": "online", "account": "a"},
        "payee": "confidential", "risk": "low", "currency": "RUB",
        "valid_from": "2020-01-01T00:00:00Z", "expires_at": "2099-01-01T00:00:00Z",
        "per_operation": "10", "per_day": "20", "per_month": "30",
    }
    stop = {"stop_id": "s", "active": True, "action": "payment"}
    requests = {
        "authority/grants": grant, "authority/stop": stop,
        "authority/revoke": {"grant_id": "g"}, "authority/list": {},
    }
    with TestClient(service._create_app()) as client:
        for route, data in requests.items():
            path = "/v1/" + route
            scope = _ROUTES[route]
            body = json.dumps(data).encode()
            _post_state(client, issuer, route, {**data, "client_id": "bob"}, 422)
            wrong = "authority:grant" if scope != "authority:grant" else "authority:stop"
            assert client.post(path, content=body, headers=_signed(issuer, path, wrong, body)).status_code == 403
            for invalid, status in ((b'{"x":"confidential","x":1}', 422), (body.ljust(65537), 413)):
                headers = _signed(issuer, path, scope, invalid)
                response = client.post(path, content=invalid, headers=headers)
                assert response.status_code == status and "confidential" not in response.text
            headers = _signed(issuer, path, scope, body)
            assert client.post(path, content=body + b" ", headers=headers).status_code == 401
            headers = _signed(issuer, path, scope, body)
            assert client.post(path, content=body, headers=headers).status_code == 200
            assert client.post(path, content=body, headers=headers).status_code == 401
        assert _post_state(client, issuer, "authority/list", {}, sub="bob") == {"records": []}
        _post_state(client, issuer, "authority/revoke", {"grant_id": "g"}, 422, sub="bob")
        _post_state(client, issuer, "authority/grants", {**grant, "per_day": 1.5}, 422)
        _post_state(client, issuer, "authority/grants", grant)
        records = _post_state(client, issuer, "authority/list", {})["records"]
        assert records[0]["grant_id"] == "g" and records[0]["revoked"]
        assert records[1]["stop_id"] == "s" and not records[1]["revoked"]
        _post_state(client, issuer, "authority/stop", {**stop, "active": False})
        with closing(pg_support.connect(os.environ["TEST_RUNTIME_STATE"])) as db:
            db.execute("DELETE FROM schema_migrations WHERE version >= 3")
        for route, data in requests.items():
            _post_state(client, issuer, route, data, 503)


def test_six_parallel_free_consultations_across_threads_and_api_envelopes(
    issuer: Ed25519PrivateKey, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Шесть параллельных запросов Free: ровно 5 списаний, 6-й отказ без вызова модели, аналитика доступна."""
    from concurrent.futures import ThreadPoolExecutor
    from datetime import UTC, datetime

    from tests.agent_runtime.test_agent_runtime_analytics import _seed_bank_snapshot

    calls_dir = tmp_path / "model_calls"
    calls_dir.mkdir()
    monkeypatch.setenv("TEST_MODEL_CALLS_DIR", str(calls_dir))
    store = execution.AnalyticsStore(os.environ["TEST_RUNTIME_STATE"])
    try:
        _seed_bank_snapshot(store, "alice", "55.00")
    finally:
        store.close()

    with TestClient(service._create_app()) as client:
        _sync_entitlements(client, issuer, tier="Free")
        threads = [client.post(_DIALOGS, headers=_signed(issuer)).json()["thread_id"] for _ in range(7)]
        req_ids = [str(uuid4()) for _ in range(6)]
        bodies = [json.dumps({"message": f"Дай совет #{i}"}).encode() for i in range(6)]

        def _submit(index: int) -> dict:
            """Отправляет сообщение в отдельный поток и проверяет точный формат 202 Receipt."""
            path = f"{_DIALOGS}/{threads[index]}/messages"
            resp = client.post(
                path,
                headers=_signed(issuer, path, "messages:send", bodies[index], request_id=req_ids[index]),
                content=bodies[index],
            )
            assert resp.status_code == 202, resp.text
            data = resp.json()
            assert set(data.keys()) == {"task_id", "thread_id", "status"}
            return data

        with ThreadPoolExecutor(max_workers=6) as pool:
            receipts = list(pool.map(_submit, range(6)))

        # Повтор того же request_id с тем же телом возвращает 202 Receipt, с иным телом — 409.
        dup_path = f"{_DIALOGS}/{threads[0]}/messages"
        dup = client.post(
            dup_path,
            headers=_signed(issuer, dup_path, "messages:send", bodies[0], request_id=req_ids[0]),
            content=bodies[0],
        )
        assert dup.status_code == 202
        assert set(dup.json().keys()) == {"task_id", "thread_id", "status"}
        assert dup.json()["task_id"] == receipts[0]["task_id"]

        changed_body = b'{"message":"Changed fingerprint"}'
        conflict = client.post(
            dup_path,
            headers=_signed(issuer, dup_path, "messages:send", changed_body, request_id=req_ids[0]),
            content=changed_body,
        )
        assert conflict.status_code == 409
        assert conflict.json() == {"detail": "idempotency_conflict"}

        # Ожидаем завершения всех шести задач.
        tasks = []
        deadline = time.monotonic() + 45
        for receipt in receipts:
            task_path = f"/v1/tasks/{receipt['task_id']}"
            while True:
                task = client.get(task_path, headers=_signed(issuer, task_path, "tasks:read")).json()
                if task["status"] not in ("queued", "running"):
                    tasks.append(task)
                    break
                assert time.monotonic() < deadline, task
                time.sleep(0.05)

        succeeded = [t for t in tasks if t["status"] == "succeeded"]
        failed = [t for t in tasks if t["status"] == "failed"]
        assert len(succeeded) == 5, tasks
        assert len(failed) == 1, tasks
        exhausted = failed[0]
        assert exhausted["error"] == "consultation_quota_exhausted"
        assert exhausted["result"]["code"] == "consultation_quota_exhausted"
        reset_dt = datetime.fromisoformat(exhausted["result"]["reset_at"])
        assert reset_dt.astimezone(UTC).hour == 21
        assert len(list(calls_dir.iterdir())) == 5

        with closing(pg_support.connect(os.environ["TEST_RUNTIME_STATE"])) as db:
            row = db.execute(
                "SELECT reserved, consumed FROM consultation_counters WHERE client_id='alice'"
            ).fetchone()
            assert tuple(row) == (0, 5)

        # Исчерпанный пользователь Free всё ещё получает детерминированную базовую аналитику.
        analytics_path = f"{_DIALOGS}/{threads[6]}/messages"
        analytics_body = json.dumps({"message": "Покажи сводку"}).encode()
        analytics_receipt = client.post(
            analytics_path,
            headers=_signed(issuer, analytics_path, "messages:send", analytics_body),
            content=analytics_body,
        )
        assert analytics_receipt.status_code == 202
        analytics_res = _result(client, issuer, analytics_receipt.json()["task_id"])
        assert analytics_res["status"] == "analytics_read"
        assert analytics_res["analytics_data"]["totals_by_currency"]["RUB"]["total"] == "55.00"
        assert len(list(calls_dir.iterdir())) == 5


def test_loopback_transport_passes_claimed_job_context_and_consumes_quota(
    issuer: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Проверяет передачу контекста задачи и списание квоты через loopback-транспорт GramineWorker."""
    from src.agent_runtime.jobs.worker import GramineWorker

    monkeypatch.setenv("AGENT_RUNTIME_TRANSPORT", "loopback")
    with closing(pg_support.connect(os.environ["TEST_RUNTIME_STATE"])):
        pass
    with closing(GramineWorker(_offline)) as worker, TestClient(service._create_app(worker)) as client:
        _sync_entitlements(client, issuer, tier="Free")
        thread = client.post(_DIALOGS, headers=_signed(issuer)).json()["thread_id"]
        path = f"{_DIALOGS}/{thread}/messages"
        body = b'{"message":"hello loopback"}'
        sent = client.post(path, headers=_signed(issuer, path, "messages:send", body), content=body)
        assert sent.status_code == 202
        result = _result(client, issuer, sent.json()["task_id"])
        assert result["status"] == "answer"
        assert result["model_text"] == "Учебный ответ."
        with closing(pg_support.connect(os.environ["TEST_RUNTIME_STATE"])) as db:
            row = db.execute(
                "SELECT reserved, consumed FROM consultation_counters WHERE client_id='alice'"
            ).fetchone()
            assert tuple(row) == (0, 1)


_SIGNAL = dict(provider="bank", event_id="ev1", connection_id="account", topic="balance", value=2)


def test_signed_event_and_schedules(issuer: Ed25519PrivateKey) -> None:
    """Проверяет подпись подключения, повтор, строгий JSON, чтение и отзыв только своих задач."""
    with patch.object(service.Jobs, "_background", return_value=False), TestClient(service._create_app()) as client:
        route = "events/ingest"
        receipt = _post_state(client, issuer, route, _SIGNAL)
        assert receipt["accepted"] and _post_state(client, issuer, route, _SIGNAL) == receipt
        for change in ({"value": True}, {"value": 3}, {"connection_id": ""}, {"agent_id": "confidential"}):
            _post_state(client, issuer, route, _SIGNAL | change, 422)
        path = "/v1/events/ingest"
        headers = _signed(issuer, path, "events:ingest", json.dumps(_SIGNAL).encode())
        altered = json.dumps(_SIGNAL | {"connection_id": "other"}).encode()
        assert client.post(path, content=altered, headers=headers).status_code == 401
        key = {"task_id": receipt["task_id"]}
        assert _post_state(client, issuer, "schedules/list", {})["schedules"][0]["task_id"] == key["task_id"]
        assert not _post_state(client, issuer, "schedules/list", {}, sub="bob")["schedules"]
        assert not _post_state(client, issuer, "schedules/cancel", key, sub="bob")["cancelled"]
        assert _post_state(client, issuer, "schedules/cancel", key)["cancelled"]
        assert not _post_state(client, issuer, "schedules/list", {})["schedules"]
        for name in ("events/ingest", "schedules/list", "schedules/cancel"):
            path = "/v1/" + name
            for body, status in ((b'{"value":1,"value":2}', 422), (b" " * 65537, 413)):
                headers = _signed(issuer, path, _ROUTES[name], body)
                assert client.post(path, headers=headers, content=body).status_code == status
                if status == 422:
                    assert client.post(path, headers=headers, content=body).status_code == 401


def test_signed_activity_list_and_isolation(issuer: Ed25519PrivateKey) -> None:
    """Проверяет подписанное чтение активности, изоляцию владельца и граничные отказы."""
    from src.agent_runtime.storage import postgres
    from src.agent_runtime.storage.activity import Activity
    from src.common.wire.rag import REPORT_SUBGRAPHS

    with TestClient(service._create_app()) as client:
        _sync_entitlements(client, issuer, tier="Free", modes={"payment": "manual"})
        thread = client.post(_DIALOGS, headers=_signed(issuer)).json()["thread_id"]
        msg_path = f"{_DIALOGS}/{thread}/messages"
        raw_query = "Секретный вопрос клиента про перевод"
        msg_body = json.dumps({"message": raw_query}).encode()
        sent = client.post(msg_path, headers=_signed(issuer, msg_path, "messages:send", msg_body), content=msg_body)
        assert sent.status_code == 202
        task_id = sent.json()["task_id"]
        _result(client, issuer, task_id)

        state_path = postgres.state_locator()
        cipher = postgres.resolve_state_cipher(state_path)
        with closing(postgres.open_postgres(state_path, require_core=True)) as db, db:
            log = Activity(db, cipher, "alice")
            call_id = log.reserve(None, "L2", "strategies", "vertex_ai/gemini-main", 10)
            assert call_id is not None
            log.finish(
                None,
                call_id,
                "ok",
                {"input_tokens": 15, "output_tokens": 7, "cost": "0.0002", "currency": "USD"},
                cache_key="hidden-cache-key",
                label="other",
            )
            db.execute("DELETE FROM usage_records WHERE client_id = 'alice' AND usage_id = %s", ("terminal:" + task_id,))
            log.terminal(task_id, "answer", "answer", route="strategies")
            db.execute(
                """UPDATE consultation_counters SET reserved = 1
                   WHERE client_id = 'alice' AND quota_day = (clock_timestamp() AT TIME ZONE 'Europe/Moscow')::date"""
            )

        alice = _post_state(client, issuer, "activity/list", {})
        assert set(alice.keys()) == {"events", "aggregates", "quota", "entitlements"}
        assert set(alice["aggregates"].keys()) == {*REPORT_SUBGRAPHS, "supervisor"}
        assert alice["aggregates"]["strategies"] == {
            "calls": 1,
            "unknown_cost": 0,
            "costs": {"USD": "0.0002"},
            "input_tokens": 15,
            "output_tokens": 7,
        }
        assert any(event["agent"] == "strategies" and event["kind"] == "terminal" for event in alice["events"])
        assert alice["quota"]["consumed"] == 1
        assert alice["quota"]["reserved"] == 1
        assert alice["quota"]["remaining"] == 3
        assert alice["quota"]["reset_at"]
        assert alice["entitlements"] == {"tier": "Free", "modes": {"payment": "manual"}}
        serialized = json.dumps(alice, ensure_ascii=False)
        assert raw_query not in serialized and "hidden-cache-key" not in serialized

        limited = _post_state(client, issuer, "activity/list", {"limit": 1})
        assert len(limited["events"]) == 1

        bob = _post_state(client, issuer, "activity/list", {}, sub="bob")
        assert bob["events"] == []
        assert all(group["calls"] == 0 for group in bob["aggregates"].values())
        assert bob["quota"] is None
        assert bob["entitlements"] is None

        path = "/v1/activity/list"
        scope = "activity:read"
        # Неверная область доступа.
        assert client.post(path, content=b"{}", headers=_signed(issuer, path, "goals:read", b"{}")).status_code == 403
        # Подмена метода, пути и тела.
        assert client.post(path, content=b"{}", headers=_signed(issuer, path, scope, b"{}", method="GET")).status_code == 401
        assert client.post(path, content=b"{}", headers=_signed(issuer, "/v1/goals/list", scope, b"{}")).status_code == 401
        assert client.post(path, content=b'{"limit":1}', headers=_signed(issuer, path, scope, b"{}")).status_code == 401
        # Повтор одноразового токена.
        once = _signed(issuer, path, scope, b"{}")
        assert client.post(path, content=b"{}", headers=once).status_code == 200
        assert client.post(path, content=b"{}", headers=once).status_code == 401
        # Запрещённые поля и невалидный limit.
        for bad in ({"owner_id": "alice"}, {"client_id": "alice"}, {"limit": 0}, {"limit": 1001}, {"limit": True}, {"limit": "10"}):
            _post_state(client, issuer, "activity/list", bad, 422)
        # Повторённый ключ JSON.
        dup_body = b'{"limit":1,"limit":2}'
        assert client.post(path, content=dup_body, headers=_signed(issuer, path, scope, dup_body)).status_code == 422
        # Параметры URL и Content-Encoding.
        headers = _signed(issuer, path, scope, b"{}")
        assert client.post(path + "?x=1", content=b"{}", headers=headers).status_code == 400
        assert client.post(path, content=b"{}", headers={**headers, "Content-Encoding": "gzip"}).status_code == 400
        # Превышение лимита 65536 байт.
        oversized = b"{}".ljust(65537)
        assert client.post(path, content=oversized, headers=_signed(issuer, path, scope, oversized)).status_code == 413

        with closing(pg_support.connect(os.environ["TEST_RUNTIME_STATE"])) as db:
            db.execute("DELETE FROM schema_migrations WHERE version >= 4")
        degraded = _post_state(client, issuer, "activity/list", {})
        assert degraded["quota"] is None and degraded["entitlements"] is None
        with closing(pg_support.connect(os.environ["TEST_RUNTIME_STATE"])) as db:
            db.execute("DELETE FROM schema_migrations WHERE version = 3")
        _post_state(client, issuer, "activity/list", {}, 503)
