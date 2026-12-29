"""Проверяет сквозной контур M1-P1 на PostgreSQL 15 без внешней сети и реальных денег."""

from __future__ import annotations

import base64
from contextlib import asynccontextmanager, closing
from datetime import UTC, datetime, timedelta
from decimal import Decimal
import hashlib
from importlib import import_module
import json
import os
from pathlib import Path
import ssl
import time
from typing import Any
from unittest.mock import AsyncMock, patch
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import fastapi
from fastapi.testclient import TestClient
import httpx
import jwt
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from src.agent_runtime.agents.knowledge.rag.reporting import PendingKnowledgeGapStore, RagReportingClient
from src.agent_runtime.agents.supervisor import execution
from src.agent_runtime.api import server as service
from src.agent_runtime.jobs.proactive import DelegatedDispatch
from src.agent_runtime.jobs.queue import Jobs
from src.agent_runtime.jobs.scheduler import Schedule, Scheduler
from src.agent_runtime.privacy import PrivacyEngine, PrivacyPrincipal, PrivacyScope
from src.agent_runtime.storage import postgres
from src.agent_runtime.storage.activity import Activity
from src.agent_runtime.storage.authority import AuthorityStore
from src.agent_runtime.storage.entitlements import Entitlements, save_trusted_entitlements
from src.agent_runtime.storage.goals import PostgresGoalStore
from src.agent_runtime.tools.connectors.gateway import ExternalUncertain
from src.agent_runtime.tools.connectors.runtime import DynamicRuntime
from src.common.wire.connector import ExternalTool, WireResult
from src.common.wire.rag import (
    GAP_PROTOCOL_VERSION,
    GAP_REQUEST_PATH,
    REPORT_PATH,
    REPORT_SUBGRAPHS,
)
from tests.helpers import pg_support
from tests.helpers.crypto_material import create_test_ca_and_client_cert
from tests.helpers.memory_redis import MemoryRedis

_DIALOGS = "/v1/dialogs"
_RAG_ORIGIN = "https://rag.e2e.test:8443"
_OWNER_PRIMARY = "alice"
_OWNER_FREE = "carol"
_OWNER_FOREIGN = "bob"
_GRANT_ID = "grant-reserve-e2e-1"
_REPORT_MAX_BYTES = 4096


def _offline_execute(**kwargs: object) -> dict[str, Any]:
    """Запускает штатный исполнитель с локальной заглушкой модели в процессе воркера."""

    def _generate(instruction: str, message: str) -> str:
        """Возвращает учебный диалоговый ответ без обращения к внешней LLM."""
        return '{"route":"answer","text":"Учебная консультация."}'

    with patch.object(execution, "VertexModel") as model:
        model.return_value.generate.side_effect = _generate
        pg_support.use_worker_state()
        return execution.execute(**kwargs)


def _signed_headers(
    key: Ed25519PrivateKey,
    path: str,
    scope: str,
    body: bytes = b"",
    *,
    sub: str = _OWNER_PRIMARY,
    method: str | None = None,
) -> dict[str, str]:
    """Формирует подписанный EdDSA заголовок для HTTP API рантайма."""
    now = int(time.time())
    resolved_method = method or ("GET" if scope == "tasks:read" else "POST")
    claims = {
        "iss": "user-server",
        "aud": "agent-runtime",
        "sub": sub,
        "scope": scope,
        "method": resolved_method,
        "path": path,
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "iat": now,
        "exp": now + 60,
        "jti": str(uuid4()),
        "request_id": str(uuid4()),
    }
    token = jwt.encode(claims, key, algorithm="EdDSA")
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def _wait_task_result(
    client: TestClient, issuer: Ed25519PrivateKey, task_id: str, *, sub: str
) -> dict[str, Any]:
    """Ожидает завершения асинхронной задачи рантайма и возвращает её результат."""
    task_path = f"/v1/tasks/{task_id}"
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        response = client.get(task_path, headers=_signed_headers(issuer, task_path, "tasks:read", sub=sub))
        assert response.status_code == 200, response.text
        payload = response.json()
        if payload["status"] == "succeeded":
            return payload["result"]
        if payload["status"] in {"failed", "interrupted"}:
            pytest.fail(f"Неожиданное завершение задачи: {payload}")
        time.sleep(0.05)
    pytest.fail(f"Истекло время ожидания задачи {task_id}")


class _SimulatedProviderConnector:
    """Имитирует внешнего платёжного провайдера с идемпотентной сверкой статуса."""

    def __init__(self) -> None:
        """Создаёт журнал вызовов и реестр исполненных операций провайдера."""
        self.calls: list[tuple[str, str]] = []
        self.effects: dict[str, dict[str, Any]] = {}

    def dispatch(self, request: DelegatedDispatch) -> None:
        """Исполняет делегированное поручение один раз и сверяет статус при повторе."""
        op_id = request.operation_id
        if op_id in self.effects:
            self.calls.append(("get_status", op_id))
            return
        self.calls.append(("execute", op_id))
        self.effects[op_id] = {
            "amount": request.amount,
            "currency": request.currency,
            "grant_id": request.grant_id,
            "status": "completed",
        }


class _SimulatedUncertainGateway:
    """Имитирует коннектор DynamicRuntime с неопределённым исходом и последующей сверкой."""

    def __init__(self) -> None:
        """Готовит один инструмент записи и журнал обращений к провайдеру."""
        schema = {
            "type": "object",
            "properties": {"amount": {"type": "string"}, "currency": {"type": "string"}},
            "required": ["amount", "currency"],
            "additionalProperties": False,
        }
        self.tool = ExternalTool(
            tool_id="bank.payment",
            domain="bank",
            version=1,
            description="Учебный перевод резерва",
            effect="write",
            input_schema=schema,
            output_schema={
                "type": "object",
                "properties": {"status": {"type": "string"}, "provider_ref": {"type": "string"}},
                "required": ["status", "provider_ref"],
                "additionalProperties": False,
            },
            connection_id="conn-1",
            provider_id="bank-sim",
            owners=[_OWNER_PRIMARY],
            kind="api",
            digest="a" * 64,
            supports_status=True,
            supports_cancel=True,
        )
        self.calls: list[tuple[str, str]] = []
        self.effects: dict[str, str] = {}

    def available(self, client_id: str) -> dict[str, ExternalTool]:
        """Возвращает каталог доступных инструментов владельца."""
        assert client_id == _OWNER_PRIMARY
        return {self.tool.tool_id: self.tool}

    def call(
        self,
        tool: ExternalTool,
        *,
        client_id: str,
        arguments: dict[str, Any],
        operation_id: str,
        method: str = "execute",
        confirmed: bool = False,
    ) -> WireResult:
        """На первом execute фиксирует эффект и возвращает ExternalUncertain; на get_status подтверждает успех."""
        assert tool == self.tool and client_id == _OWNER_PRIMARY
        assert confirmed == (method != "get_status")
        self.calls.append((method, operation_id))
        if method == "execute":
            assert operation_id not in self.effects, "Повторная отправка execute запрещена после неопределённого исхода"
            self.effects[operation_id] = "completed"
            raise ExternalUncertain("Имитация обрыва связи после отправки провайдеру.")
        if method == "get_status":
            assert operation_id in self.effects
            return WireResult(
                operation_id=operation_id,
                status="succeeded",
                data={"status": "completed", "provider_ref": f"sim-{operation_id[:8]}"},
            )
        raise AssertionError(f"Неожиданный метод коннектора: {method}")


class _RagDatabase:
    """Адаптирует учебную SQLite-базу к интерфейсу зависимостей rag-api."""

    def __init__(self, engine: Any) -> None:
        """Сохраняет общий движок SQLAlchemy."""
        self.engine = engine

    @asynccontextmanager
    async def begin(self):
        """Открывает транзакцию для сохранения заявки на пополнение базы знаний."""
        with Session(self.engine) as session, session.begin():
            self.session = session
            yield

    def get_bind(self) -> Any:
        """Возвращает движок для проверки диалекта."""
        return self.engine

    def add(self, row: Any) -> None:
        """Добавляет ORM-объект в активную транзакцию."""
        self.session.add(row)

    async def execute(self, statement: Any) -> Any:
        """Выполняет запрос и возвращает замороженный результат."""
        if hasattr(self, "session"):
            return self.session.execute(statement)
        with Session(self.engine) as session:
            frozen = session.execute(statement).freeze()
        return frozen()


def test_m1_end_to_end_closed_loop_reconciliation_activity_and_monitoring(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Проверяет сквозной цикл M1-P1 от цели и стратегии до сверки, журнала активности и мониторинга."""
    # Изолируем окружение рантайма и путь PostgreSQL-состояния.
    issuer = Ed25519PrivateKey.generate()
    monkeypatch.syspath_prepend(str(Path(fastapi.__file__).resolve().parent.parent))
    for name in tuple(os.environ):
        if name.startswith("AGENT_RUNTIME_"):
            monkeypatch.delenv(name)
    state_path = tmp_path / "m1_e2e_runtime.db"
    jobs_key_path = tmp_path / "keys" / "queue"
    monkeypatch.setenv("TEST_RUNTIME_STATE", str(state_path))
    monkeypatch.setenv("AGENT_RUNTIME_ISSUER_KEY", base64.b64encode(issuer.public_key().public_bytes_raw()).decode())
    monkeypatch.setenv("AGENT_RUNTIME_JOBS_KEY_FILE", str(jobs_key_path))
    monkeypatch.setenv("AGENT_RUNTIME_CLIENT_ID", "cli-only")
    monkeypatch.setenv("VERTEX_PROJECT", "e2e-demo")
    monkeypatch.setattr(service, "execute", _offline_execute)

    # ------------------------------------------------------------------
    # 1. Predictive goal -> proactive trigger / strategy / policy / entitlements
    # ------------------------------------------------------------------
    cipher = postgres.resolve_state_cipher(state_path)
    connector = _SimulatedProviderConnector()

    with closing(
        Jobs(state_path, dict, key_path=jobs_key_path, enabled=False, delegated_executor=connector.dispatch)
    ) as jobs:
        jobs.start()
        with jobs._db as db:
            now = db.execute("SELECT now()").fetchone()[0] - timedelta(days=5)
            monkeypatch.setattr(Scheduler, "now", lambda self: now)
            deadline = now + timedelta(days=10)
            scheduler = Scheduler(db, cipher, lambda: now)
            goals = PostgresGoalStore(conn=db, state_cipher=cipher)
            authority = AuthorityStore(db, cipher, _OWNER_PRIMARY)

            ultra_settings = Entitlements(
                "snap-alice-1", 1, datetime(2099, 1, 1, tzinfo=UTC), "Ultra", {"payment": "automatic"}
            )
            save_trusted_entitlements(db, cipher, _OWNER_PRIMARY, ultra_settings)
            authority.issue(
                dict(
                    grant_id=_GRANT_ID,
                    agent_id="bank",
                    action="payment",
                    instrument="card",
                    source=dict(provider="bank-sim", connection="conn-1", account="acc-1"),
                    payee="reserve-account",
                    risk="low",
                    currency="RUB",
                    valid_from="2020-01-01T00:00:00Z",
                    expires_at="2099-01-01T00:00:00Z",
                    per_operation="50",
                    per_day="50",
                    per_month="500",
                )
            )
            schedule = Schedule(
                source_task="goal:reserve",
                interval=43200,
                minimum=60,
                activity="replanning",
                agent_id="bank",
                action="payment",
                grant_id=_GRANT_ID,
            )
            goal_task_id = scheduler.enqueue(_OWNER_PRIMARY, schedule)

            def _advance_goal(amount: str) -> dict[str, Any]:
                """Обновляет прогресс цели и выполняет штатный фоновый шаг планировщика."""
                payload = dict(
                    title="secret-goal-title",
                    horizon=dict(horizon_type="short", deadline=deadline),
                    progress=dict(
                        status="active",
                        current_amount=amount,
                        target_amount="200",
                        currency="RUB",
                        updated_at=now,
                    ),
                )
                save_fn = goals.update_goal if goals.get_goal(_OWNER_PRIMARY, "reserve") else goals.create_goal
                save_fn(_OWNER_PRIMARY, "reserve", payload)
                db.execute("UPDATE scheduled_tasks SET due_at=%s WHERE task_id=%s", (now, goal_task_id))
                assert jobs._background_step()
                fence = db.execute("SELECT fence FROM scheduled_tasks WHERE task_id=%s", (goal_task_id,)).fetchone()[
                    "fence"
                ]
                event_id = f"step:{goal_task_id}:{fence}"
                raw_receipt = db.execute("SELECT payload FROM task_events WHERE event_id=%s", (event_id,)).fetchone()[0]
                return scheduler.read(_OWNER_PRIMARY, "task_events", event_id, raw_receipt)

            baseline = _advance_goal("100")
            assert baseline["decision"] == "baseline"

            now += timedelta(days=1)
            strategy = _advance_goal("101")
            assert strategy["decision"] == "strategy"
            assert strategy["shortfall"] == "90.00"
            assert strategy["alternatives"] == {"single": "90.00", "daily": "10.00", "days": 9}
            assert strategy["plan_version"] == 1
            assert Decimal(strategy["measurement"]["expected"]) == Decimal("106.50")

            # Проверяем, что делегированное поручение поставлено в очередь атомарно и зашифровано.
            dispatch_rows = db.execute(
                "SELECT task_id, status, payload FROM scheduled_tasks WHERE starts_with(dedup_key, 'dispatch:')"
            ).fetchall()
            assert len(dispatch_rows) == 1
            dispatch_task_id = dispatch_rows[0]["task_id"]
            assert dispatch_rows[0]["status"] == "queued"
            assert b"secret-goal-title" not in dispatch_rows[0]["payload"]

        # ------------------------------------------------------------------
        # 2a. Delegated dispatch: provider send -> crash before settle -> restart & reconcile
        # ------------------------------------------------------------------
        with jobs._db as db:
            db.execute("UPDATE scheduled_tasks SET due_at=now()+interval '1 hour' WHERE task_id=%s", (goal_task_id,))
            db.execute("UPDATE scheduled_tasks SET due_at=now() WHERE task_id=%s", (dispatch_task_id,))
            claimed = jobs._background()
        assert claimed is not False and claimed is not True
        assert claimed.dispatch.operation_id == dispatch_task_id

        def _crash_before_settle(*args: object) -> bytes:
            """Имитирует обрыв процесса после отправки провайдеру до фиксации квитанции."""
            raise RuntimeError("simulated crash after provider send")

        with monkeypatch.context() as patch_ctx, pytest.raises(RuntimeError, match="simulated crash"):
            patch_ctx.setattr(Scheduler, "seal", _crash_before_settle)
            jobs._deliver(claimed)

        # Провайдер получил ровно один execute, но квитанция в PostgreSQL ещё не зафиксирована.
        assert connector.calls == [("execute", dispatch_task_id)]
        assert len(connector.effects) == 1
        with jobs._db as db:
            assert (
                db.execute("SELECT count(*) FROM task_events WHERE task_id=%s", (dispatch_task_id,)).fetchone()[0] == 0
            )

    # Перезапускаем Jobs и восстанавливаем незавершённую аренду без дублирующей отправки.
    with closing(
        Jobs(state_path, dict, key_path=jobs_key_path, enabled=False, delegated_executor=connector.dispatch)
    ) as restarted:
        restarted.start()
        with restarted._db as db:
            db.execute(
                "UPDATE scheduled_tasks SET lease_until=now()-interval '1 second' WHERE task_id=%s",
                (dispatch_task_id,),
            )
            recovered = restarted._background()
        assert recovered is not False
        restarted._deliver(recovered)
        assert connector.calls == [("execute", dispatch_task_id), ("get_status", dispatch_task_id)]
        assert len(connector.effects) == 1
        with restarted._db as db:
            status_row = db.execute(
                "SELECT status, lease_owner, lease_until FROM scheduled_tasks WHERE task_id=%s",
                (dispatch_task_id,),
            ).fetchone()
            assert list(status_row) == ["done", None, None]
            assert (
                db.execute("SELECT count(*) FROM task_events WHERE task_id=%s", (dispatch_task_id,)).fetchone()[0] == 1
            )
        runtime_metrics = restarted.metrics()

    # ------------------------------------------------------------------
    # 2b. DynamicRuntime: ExternalUncertain -> restart -> get_status reconciliation
    # ------------------------------------------------------------------
    uncertain_gateway = _SimulatedUncertainGateway()
    principal = PrivacyPrincipal(_OWNER_PRIMARY, PrivacyScope.DIALOG, "e2e-reconcile-thread")
    with PrivacyEngine.for_runtime() as privacy_first:
        dyn_first = DynamicRuntime(uncertain_gateway, privacy_first, str(state_path))
        draft = dyn_first.run(
            uncertain_gateway.tool,
            arguments={"amount": "10.00", "currency": "RUB"},
            principal=principal,
            allowed_tokens=(),
        )
        assert draft["status"] == "awaiting_confirmation"
        refs = {k: draft["confirmation"][k] for k in ("operation_id", "draft_hash")}
        uncertain_res = dyn_first.resume(**refs, principal=principal, approved=True)
        assert uncertain_res["status"] == "operation_uncertain"

    # Новый экземпляр DynamicRuntime после перезапуска вызывает только get_status.
    with PrivacyEngine.for_runtime() as privacy_second:
        dyn_second = DynamicRuntime(uncertain_gateway, privacy_second, str(state_path))
        reconciled = dyn_second.resume(**refs, principal=principal, approved=True)
        assert reconciled["status"] == "operation_completed"

    assert uncertain_gateway.calls == [
        ("execute", refs["operation_id"]),
        ("get_status", refs["operation_id"]),
    ]
    assert len(uncertain_gateway.effects) == 1

    # ------------------------------------------------------------------
    # 3. Signed owner activity journal (POST /v1/activity/list) & cross-owner isolation
    # ------------------------------------------------------------------
    with closing(postgres.open_postgres(state_path, require_core=True)) as db, db:
        log = Activity(db, cipher, _OWNER_PRIMARY)
        call_id = log.reserve(None, "L2", "strategies", "vertex_ai/gemini-main", 10)
        assert call_id is not None
        log.finish(
            None,
            call_id,
            "ok",
            {"input_tokens": 24, "output_tokens": 11, "cost": "0.0004", "currency": "USD"},
            cache_key="secret-e2e-cache-key",
            label="e2e-strategy",
        )
        log.terminal(dispatch_task_id, "operation_completed", "operation_completed", route="strategies")

    with TestClient(service._create_app()) as runtime_client:
        # Создаём Free-пользователя carol и расходуем 1 консультацию для проверки quota.
        sync_body = json.dumps({
            "snapshot_id": "snap-carol-1",
            "version": 1,
            "tier": "Free",
            "expires_at": "2099-01-01T00:00:00Z",
            "modes": {},
        }).encode()
        sync_resp = runtime_client.post(
            "/v1/entitlements/sync",
            headers=_signed_headers(issuer, "/v1/entitlements/sync", "entitlements:sync", sync_body, sub=_OWNER_FREE),
            content=sync_body,
        )
        assert sync_resp.status_code == 200, sync_resp.text
        thread_resp = runtime_client.post(
            _DIALOGS, headers=_signed_headers(issuer, _DIALOGS, "dialogs:create", sub=_OWNER_FREE)
        )
        assert thread_resp.status_code == 201
        carol_thread = thread_resp.json()["thread_id"]
        msg_path = f"{_DIALOGS}/{carol_thread}/messages"
        msg_body = json.dumps({"message": "Секретный запрос carol про тарифы"}).encode()
        msg_resp = runtime_client.post(
            msg_path,
            headers=_signed_headers(issuer, msg_path, "messages:send", msg_body, sub=_OWNER_FREE),
            content=msg_body,
        )
        assert msg_resp.status_code == 202
        _wait_task_result(runtime_client, issuer, msg_resp.json()["task_id"], sub=_OWNER_FREE)

        # Проверяем журнал активности alice (Ultra: трассы, вызовы strategies, тариф).
        act_path = "/v1/activity/list"
        alice_resp = runtime_client.post(
            act_path,
            headers=_signed_headers(issuer, act_path, "activity:read", b"{}", sub=_OWNER_PRIMARY),
            content=b"{}",
        )
        assert alice_resp.status_code == 200, alice_resp.text
        alice_activity = alice_resp.json()
        assert set(alice_activity.keys()) == {"events", "aggregates", "quota", "entitlements"}
        assert set(alice_activity["aggregates"].keys()) == {*REPORT_SUBGRAPHS, "supervisor"}
        assert alice_activity["aggregates"]["strategies"] == {
            "calls": 1,
            "unknown_cost": 0,
            "costs": {"USD": "0.0004"},
            "input_tokens": 24,
            "output_tokens": 11,
        }
        assert any(e["agent"] == "strategies" and e["kind"] == "terminal" for e in alice_activity["events"])
        assert alice_activity["entitlements"] == {"tier": "Ultra", "modes": {"payment": "automatic"}}
        assert alice_activity["quota"] is None
        alice_serialized = json.dumps(alice_activity, ensure_ascii=False)
        assert "secret-e2e-cache-key" not in alice_serialized
        assert "Секретный запрос carol" not in alice_serialized

        # Проверяем журнал активности carol (Free: квота и тариф).
        carol_resp = runtime_client.post(
            act_path,
            headers=_signed_headers(issuer, act_path, "activity:read", b"{}", sub=_OWNER_FREE),
            content=b"{}",
        )
        assert carol_resp.status_code == 200, carol_resp.text
        carol_activity = carol_resp.json()
        assert carol_activity["entitlements"] == {"tier": "Free", "modes": {}}
        assert carol_activity["quota"] is not None
        assert carol_activity["quota"]["consumed"] == 1
        assert carol_activity["quota"]["remaining"] == 4
        assert carol_activity["quota"]["reset_at"]
        assert "secret-goal-title" not in json.dumps(carol_activity, ensure_ascii=False)

        # Проверяем изоляцию постороннего владельца bob.
        bob_resp = runtime_client.post(
            act_path,
            headers=_signed_headers(issuer, act_path, "activity:read", b"{}", sub=_OWNER_FOREIGN),
            content=b"{}",
        )
        assert bob_resp.status_code == 200, bob_resp.text
        bob_activity = bob_resp.json()
        assert bob_activity["events"] == []
        assert all(group["calls"] == 0 for group in bob_activity["aggregates"].values())
        assert bob_activity["quota"] is None
        assert bob_activity["entitlements"] is None

    # ------------------------------------------------------------------
    # 4. Admin redacted monitoring (REPORT_PATH 6 subgraphs <= 4096B, GAP_REQUEST_PATH, GET /api/monitoring)
    # ------------------------------------------------------------------
    rag_server = import_module("src.admin.servers.rag.api.app")
    admin_server = import_module("src.admin.servers.app.app")
    dashboard = import_module("src.admin.servers.app.routers.dashboard")
    shared_db = import_module("src.admin.servers.shared.db.database")
    security_cfg = import_module("src.admin.servers.app.security.config")
    models = import_module("src.admin.servers.shared.db.models")
    rag_schemas = import_module("src.admin.servers.shared.db.rag_schemas")
    app_security = import_module("src.admin.servers.app.security")

    ca_pem, client_pem, client_key = create_test_ca_and_client_cert(cn="agent-runtime-e2e")
    client_cert = x509.load_pem_x509_certificate(client_pem.encode())
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_pem = server_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    ca_cert = x509.load_pem_x509_certificate(ca_pem.encode())
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "rag-api-e2e")]))
        .issuer_name(ca_cert.subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=1))
        .sign(server_key, hashes.SHA256())
    )

    memory_redis = MemoryRedis()
    monkeypatch.setattr("src.admin.servers.shared.security.x509._trusted_root_ca_cache", ca_cert)
    monkeypatch.setattr(security_cfg, "redis_blacklist", memory_redis)
    monkeypatch.setitem(rag_server.app.state._state, "redis", memory_redis)
    rag_key_path = tmp_path / "rag_api_e2e.key"
    rag_key_path.write_text(server_pem, encoding="utf-8")
    monkeypatch.setenv("RAG_API_KEY_PATH", str(rag_key_path))
    monkeypatch.setattr(security_cfg.settings, "PRIVATE_KEY", server_pem)
    monkeypatch.setattr(
        security_cfg.settings,
        "PUBLIC_KEY",
        server_key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode(),
    )
    monkeypatch.setenv("PROXY_RAG_SECRET", "synthetic-e2e-proxy")
    monkeypatch.setenv("RAG_DRIVER_CERT_SHA256", "2" * 64)
    monkeypatch.setenv("RAG_CLIENT_CERT_SHA256", client_cert.fingerprint(hashes.SHA256()).hex())
    monkeypatch.setattr("src.common.security.crl.client_serial_is_revoked", lambda serial: False)

    sqlite_engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    try:
        with sqlite_engine.begin() as conn:
            conn.exec_driver_sql("ATTACH DATABASE ':memory:' AS document_registry")
            conn.exec_driver_sql("CREATE TABLE document_registry.revisions (revision_id TEXT PRIMARY KEY)")
        models.AgentRequest.__table__.create(sqlite_engine)
        models.AuditLog.__table__.create(sqlite_engine)
        monkeypatch.setitem(rag_server.app.dependency_overrides, shared_db.get_db, lambda: _RagDatabase(sqlite_engine))

        rag_test_client = TestClient(rag_server.app)
        forwarded_requests: list[tuple[str, bytes]] = []

        def _bridge_to_rag_api(request: httpx.Request) -> httpx.Response:
            """Пробрасывает подписанный запрос RagReportingClient в реальный rag-api с заголовками Caddy."""
            forwarded_requests.append((request.url.path, request.content))
            caddy_headers = {
                "X-Proxy-Secret": "synthetic-e2e-proxy",
                "X-Client-Cert-Verify": "SUCCESS",
                "X-Client-Cert-Serial": str(client_cert.serial_number),
                "X-Client-Cert-Fingerprint": client_cert.fingerprint(hashes.SHA256()).hex(),
                "X-Client-Cert-Der": base64.b64encode(client_cert.public_bytes(serialization.Encoding.DER)).decode(),
                "X-Nonce": request.headers["x-nonce"],
                "X-Timestamp": request.headers["x-timestamp"],
                "X-Signature": request.headers["x-signature"],
                "Content-Type": "application/json",
            }
            resp = rag_test_client.post(request.url.path, content=request.content, headers=caddy_headers)
            return httpx.Response(
                resp.status_code,
                headers=dict(resp.headers),
                stream=httpx.ByteStream(resp.content),
            )

        orig_httpx_client = httpx.Client

        def _build_mock_httpx(**kwargs: object) -> httpx.Client:
            """Сохраняет проверку TLS 1.3 и направляет запрос в локальный rag-api."""
            tls_ctx = kwargs["verify"]
            assert isinstance(tls_ctx, ssl.SSLContext)
            assert tls_ctx.minimum_version == ssl.TLSVersion.TLSv1_3
            assert kwargs["trust_env"] is False
            assert kwargs["follow_redirects"] is False
            return orig_httpx_client(transport=httpx.MockTransport(_bridge_to_rag_api), **kwargs)

        monkeypatch.setattr("src.agent_runtime.agents.knowledge.rag.reporting.httpx.Client", _build_mock_httpx)

        tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        reporting_client = RagReportingClient(
            _RAG_ORIGIN,
            tls_ctx,
            client_key=client_key,
            server_certificate=server_cert,
            gap_store=PendingKnowledgeGapStore(),
        )

        # Отправляем отчёт с намеренно подмешанными приватными полями — клиент обязан их вырезать.
        dirty_metrics = dict(
            runtime_metrics,
            owner_id=_OWNER_PRIMARY,
            grant=_GRANT_ID,
            individual_quota=5,
            email="alice@example.test",
        )
        dirty_metrics["subgraphs"] = [
            dict(item, owner_id=_OWNER_PRIMARY, grant=_GRANT_ID, individual_quota=5)
            for item in runtime_metrics["subgraphs"]
        ]
        reporting_client.report(dirty_metrics)

        # Отправляем обезличенный пробел знаний с ПДн в исходной фразе.
        reporting_client.suggest_topic(
            f"Какая комиссия за перевод СБП по карте 4276 1234 5678 9012 для {_OWNER_PRIMARY}@example.test"
        )

        assert len(forwarded_requests) == 2
        report_path, report_body = forwarded_requests[0]
        gap_path, gap_body = forwarded_requests[1]
        assert report_path == REPORT_PATH
        assert len(report_body) <= _REPORT_MAX_BYTES
        assert gap_path == GAP_REQUEST_PATH
        assert json.loads(gap_body) == {
            "version": GAP_PROTOCOL_VERSION,
            "category": "banking_tariff",
            "source": "knowledge",
            "reason_code": "rag.empty",
        }

        # Проверяем сохранённый отчёт в Redis и сохранённый пробел в БД rag-api.
        stored_core = rag_schemas.Core.model_validate_json(memory_redis.get(rag_schemas.REPORT_KEY))
        assert tuple(item.name for item in stored_core.subgraphs) == REPORT_SUBGRAPHS
        with Session(sqlite_engine) as session:
            gap_row = session.query(models.AgentRequest).one()
            assert gap_row.document_name_ru == "gap:banking_tariff:knowledge:rag.empty"
            assert GAP_PROTOCOL_VERSION in gap_row.justification_ru
            assert "4276" not in gap_row.justification_ru
            assert _OWNER_PRIMARY not in gap_row.justification_ru

        # Проверяем GET /api/monitoring на админ-сервере: 6 подграфов из Redis и ноль утечек.
        monkeypatch.setattr(dashboard, "diagnostics", AsyncMock(return_value=([], [])))
        monkeypatch.setattr(dashboard, "read_snapshot", lambda: ("unavailable", None))
        auditor_token = app_security.create_access_token({"sub": "auditor"}, role="auditor")
        admin_client = TestClient(admin_server.app)
        mon_resp = admin_client.get("/api/monitoring", headers={"Authorization": f"Bearer {auditor_token}"})
        assert mon_resp.status_code == 200, mon_resp.text
        monitoring_payload = mon_resp.json()

        rag_check = next(check for check in monitoring_payload["checks"] if check["name"] == "RAG")
        assert rag_check["status"] == "ok"
        assert rag_check["checked_at"] is not None
        assert tuple(item["name"] for item in monitoring_payload["core"]["subgraphs"]) == REPORT_SUBGRAPHS

        mon_serialized = json.dumps(monitoring_payload, ensure_ascii=False)
        for forbidden in (
            _OWNER_PRIMARY,
            _OWNER_FREE,
            _GRANT_ID,
            "individual_quota",
            "alice@example.test",
            "4276",
            "secret-goal-title",
            "secret-e2e-cache-key",
        ):
            assert forbidden not in mon_serialized
    finally:
        sqlite_engine.dispose()


def test_events_ingest_goal_id_and_fail_closed_vs_configured_delegated_executor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Проверяет goal_id в POST /v1/events/ingest и fail-closed/настроенный _build_delegated_executor."""
    from src.agent_runtime.agents.supervisor.policy import Capability, Operation
    from src.agent_runtime.jobs import proactive
    from src.common.wire.connector import (
        DelegationClaims,
        DelegationProof,
        ExternalToolV2,
        canonical_json,
        intent_digest,
    )

    issuer = Ed25519PrivateKey.generate()
    monkeypatch.syspath_prepend(str(Path(fastapi.__file__).resolve().parent.parent))
    for name in tuple(os.environ):
        if name.startswith("AGENT_RUNTIME_"):
            monkeypatch.delenv(name)
    state_path = tmp_path / "m1_b1_runtime.db"
    jobs_key_path = tmp_path / "keys" / "queue"
    monkeypatch.setenv("TEST_RUNTIME_STATE", str(state_path))
    monkeypatch.setenv("AGENT_RUNTIME_ISSUER_KEY", base64.b64encode(issuer.public_key().public_bytes_raw()).decode())
    monkeypatch.setenv("AGENT_RUNTIME_JOBS_KEY_FILE", str(jobs_key_path))
    monkeypatch.setenv("VERTEX_PROJECT", "e2e-demo")
    monkeypatch.setattr(service, "execute", _offline_execute)

    # 1. POST /v1/events/ingest с goal_id и проверка fail-closed delegated_executor в _create_app.
    with TestClient(service._create_app()) as client:
        assert client.app.state.jobs._delegated_executor is not None
        sync_body = json.dumps({
            "snapshot_id": "snap-alice-b1",
            "version": 1,
            "tier": "Ultra",
            "expires_at": "2099-01-01T00:00:00Z",
            "modes": {"payment": "automatic"},
        }).encode()
        assert client.post(
            "/v1/entitlements/sync",
            headers=_signed_headers(issuer, "/v1/entitlements/sync", "entitlements:sync", sync_body),
            content=sync_body,
        ).status_code == 200

        # Отсутствующая цель -> 404 (в том числе для сигнала ниже порога значимости).
        missing_goal_body = json.dumps({
            "provider": "bank-sim",
            "connection_id": "conn-1",
            "event_id": "ev-missing",
            "topic": "balance",
            "value": 100,
            "goal_id": "unknown-goal",
        }).encode()
        assert client.post(
            "/v1/events/ingest",
            headers=_signed_headers(issuer, "/v1/events/ingest", "events:ingest", missing_goal_body),
            content=missing_goal_body,
        ).status_code == 404

        below_threshold_missing_goal = json.dumps({
            "provider": "bank-sim",
            "connection_id": "conn-1",
            "event_id": "ev-missing-below",
            "topic": "balance",
            "value": 100,
            "previous": 100,
            "significance": 10,
            "trigger": "change",
            "goal_id": "unknown-goal",
        }).encode()
        assert client.post(
            "/v1/events/ingest",
            headers=_signed_headers(issuer, "/v1/events/ingest", "events:ingest", below_threshold_missing_goal),
            content=below_threshold_missing_goal,
        ).status_code == 404

        # Создаём цель владельца через подписанный API.
        now = datetime.now(UTC)
        goal_body = json.dumps({
            "goal_id": "reserve",
            "payload": {
                "title": "Резервный фонд",
                "horizon": {"horizon_type": "short", "deadline": (now + timedelta(days=10)).isoformat()},
                "progress": {
                    "status": "active",
                    "current_amount": "100",
                    "target_amount": "200",
                    "currency": "RUB",
                    "updated_at": now.isoformat(),
                },
            },
        }).encode()
        assert client.post(
            "/v1/goals/upsert",
            headers=_signed_headers(issuer, "/v1/goals/upsert", "goals:write", goal_body),
            content=goal_body,
        ).status_code == 200

        # Принимаем сигнал с goal_id -> расписание привязано к goal:reserve.
        ingest_body = json.dumps({
            "provider": "bank-sim",
            "connection_id": "conn-1",
            "event_id": "ev-goal-1",
            "topic": "balance",
            "value": 100,
            "goal_id": "reserve",
        }).encode()
        ingest_resp = client.post(
            "/v1/events/ingest",
            headers=_signed_headers(issuer, "/v1/events/ingest", "events:ingest", ingest_body),
            content=ingest_body,
        )
        assert ingest_resp.status_code == 200, ingest_resp.text
        task_id = ingest_resp.json()["task_id"]

        cipher = postgres.resolve_state_cipher(state_path)
        with closing(postgres.open_postgres(state_path, require_entitlements=True)) as db, db:
            row = db.execute(
                "SELECT payload FROM scheduled_tasks WHERE client_id=%s AND task_id=%s",
                (_OWNER_PRIMARY, task_id),
            ).fetchone()
            assert row is not None
            stored_plan = Scheduler(db, cipher).read(_OWNER_PRIMARY, "scheduled_tasks", task_id, row["payload"])
            assert stored_plan["source_task"] == "goal:reserve"
            assert stored_plan["event"] is None

            # Выдаём полномочие и ставим dispatch:-задачу: default fail-closed executor обязан отклонить её без вызовов шлюза.
            AuthorityStore(db, cipher, _OWNER_PRIMARY).issue(dict(
                grant_id=_GRANT_ID,
                agent_id="bank",
                action="payment",
                instrument="card",
                source=dict(provider="bank-sim", connection="conn-1", account="acc-1"),
                payee="reserve-account",
                risk="low",
                currency="RUB",
                valid_from="2020-01-01T00:00:00Z",
                expires_at="2099-01-01T00:00:00Z",
                per_operation="50",
                per_day="50",
                per_month="500",
            ))
            sched = Scheduler(db, cipher)
            parent_row = {"client_id": _OWNER_PRIMARY, "task_id": "parent-fc", "fence": 1}
            plan_fc = Schedule(activity="replanning", grant_id=_GRANT_ID, agent_id="bank", action="payment")
            proactive._enqueue_dispatch(
                sched,
                parent_row,
                plan_fc,
                "reserve",
                {"plan_version": 1, "version": 1, "alternatives": {"daily": "10.00"}, "measurement": {"currency": "RUB"}},
            )
            fc_task_id = db.execute(
                "SELECT task_id FROM scheduled_tasks WHERE dedup_key='dispatch:parent-fc:1'"
            ).fetchone()[0]

        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with closing(postgres.open_postgres(state_path, require_entitlements=True)) as db:
                goal_task_status = db.execute(
                    "SELECT status FROM scheduled_tasks WHERE task_id=%s", (task_id,)
                ).fetchone()[0]
                fc_status = db.execute(
                    "SELECT status FROM scheduled_tasks WHERE task_id=%s", (fc_task_id,)
                ).fetchone()[0]
                if goal_task_status == "done" and fc_status == "failed":
                    break
            time.sleep(0.05)
        assert goal_task_status == "done"
        assert fc_status == "failed"
        with closing(postgres.open_postgres(state_path, require_entitlements=True)) as db:
            assert db.execute("SELECT count(*) FROM outbox WHERE delivered_at IS NULL").fetchone()[0] == 0

    # 2. Настроенный _build_delegated_executor (шлюз + evidence + proof issuer) завершает отправку и сверку.
    text = {"type": "string"}
    account = {
        "type": "object",
        "additionalProperties": False,
        "properties": dict.fromkeys(("provider", "connection", "account"), text),
    }
    tool_v2 = ExternalToolV2(
        tool_id="bank.payment.v2",
        domain="bank",
        version=1,
        description="Делегированный перевод резерва",
        effect="write",
        delegated_write=True,
        input_schema={
            "type": "object",
            "additionalProperties": False,
            "properties": dict(
                action=text, instrument=text, amount=text, currency=text, payee=text, source=account,
            ),
        },
        output_schema={
            "type": "object",
            "additionalProperties": False,
            "properties": {"status": text},
            "required": ["status"],
        },
        connection_id="conn-1",
        provider_id="bank-sim",
        owners=[_OWNER_PRIMARY],
        kind="api",
        digest="b" * 64,
        supports_status=True,
        supports_cancel=True,
    )

    class _DelegatedGateway:
        """Имитирует шлюз v2: первый execute даёт ExternalUncertain, повторный get_status подтверждает успех."""

        def __init__(self) -> None:
            self.calls: list[tuple[str, str]] = []
            self.effects: set[str] = set()

        def available(self, client_id: str) -> dict[str, ExternalToolV2]:
            return {tool_v2.tool_id: tool_v2} if client_id == _OWNER_PRIMARY else {}

        def call(
            self,
            tool: ExternalToolV2,
            *,
            client_id: str,
            arguments: dict[str, Any],
            operation_id: str,
            method: str = "execute",
            confirmed: bool = False,
            proof: DelegationProof | None = None,
        ) -> WireResult:
            self.calls.append((method, operation_id))
            if method == "execute":
                assert proof is not None and not confirmed
                assert operation_id not in self.effects
                self.effects.add(operation_id)
                raise ExternalUncertain("transient timeout after provider accepted")
            assert method == "get_status" and proof is None
            return WireResult(operation_id=operation_id, status="succeeded", data={"status": "completed"})

    class _Evidence:
        """Возвращает доверенное подтверждение поддержки автоматического платежа."""

        def lookup(self, owner: str, operation: Operation, index: int) -> Capability:
            return Capability(
                subject=owner,
                leg=operation.legs[index],
                expires_at=datetime(2099, 1, 1, tzinfo=UTC),
                supported=True,
                automatic=True,
                externally_enabled=True,
                approved_plan=True,
            )

    proof_key = Ed25519PrivateKey.generate()

    def _issue_proof(request: Any, grant: Any) -> DelegationProof:
        claims = DelegationClaims(
            sub=request.client_id,
            provider_id=request.provider_id,
            connection_id=request.connection_id,
            tool_id=request.tool_id,
            instrument=grant.instrument,
            action=grant.action,
            grant_id=grant.grant_id,
            grant_version=grant.grant_version,
            expires_at=int(time.time()) + 60,
            intent_digest=intent_digest(request),
        )
        sig = base64.b64encode(proof_key.sign(canonical_json(claims.model_dump()))).decode()
        return DelegationProof(claims=claims, signature=sig)

    gateway = _DelegatedGateway()
    configured_executor = service._build_delegated_executor(
        str(state_path),
        gateway_factory=lambda: gateway,
        evidence_factory=_Evidence,
        proof_issuer=_issue_proof,
    )
    with closing(postgres.open_postgres(state_path, require_entitlements=True)) as db, db:
        sched = Scheduler(db, cipher)
        parent_row_ok = {"client_id": _OWNER_PRIMARY, "task_id": "parent-ok", "fence": 1}
        plan_ok = Schedule(activity="replanning", grant_id=_GRANT_ID, agent_id="bank", action="payment")
        proactive._enqueue_dispatch(
            sched,
            parent_row_ok,
            plan_ok,
            "reserve",
            {"plan_version": 1, "version": 1, "alternatives": {"daily": "10.00"}, "measurement": {"currency": "RUB"}},
        )
        dispatch_id = db.execute(
            "SELECT task_id FROM scheduled_tasks WHERE dedup_key='dispatch:parent-ok:1'"
        ).fetchone()[0]

    with closing(
        Jobs(
            str(state_path),
            _offline_execute,
            key_path=jobs_key_path,
            enabled=False,
            delegated_executor=configured_executor,
        )
    ) as jobs:
        jobs.start()

        # Первая попытка через Jobs._background_step(): execute -> ExternalUncertain -> перенос в queued для сверки.
        with jobs._db:
            claim1 = jobs._background_step()
        assert isinstance(claim1, Jobs._DispatchClaim)
        assert claim1.dispatch.operation_id == dispatch_id and claim1.fence == 1
        jobs._deliver(claim1)
        assert gateway.calls == [("execute", dispatch_id)]
        assert len(gateway.effects) == 1
        with jobs._db:
            row1 = jobs._db.execute(
                "SELECT status, fence, lease_owner, due_at FROM scheduled_tasks WHERE task_id=%s",
                (dispatch_id,),
            ).fetchone()
            assert row1["status"] == "queued" and row1["fence"] == 1 and row1["lease_owner"] is None
            ev1 = jobs._db.execute(
                "SELECT payload FROM task_events WHERE client_id=%s AND event_id=%s",
                (_OWNER_PRIMARY, f"dispatch:{dispatch_id}:1"),
            ).fetchone()
            assert Scheduler(jobs._db, cipher).read(
                _OWNER_PRIMARY, "task_events", f"dispatch:{dispatch_id}:1", ev1["payload"]
            ) == {"status": "reconciliation_required", "attempt": 1}

            # Подвигаем due_at, чтобы _background_step() немедленно передоставил ту же задачу.
            jobs._db.execute("UPDATE scheduled_tasks SET due_at=now() WHERE task_id=%s", (dispatch_id,))
            claim2 = jobs._background_step()

        assert isinstance(claim2, Jobs._DispatchClaim)
        assert claim2.dispatch.operation_id == dispatch_id and claim2.fence == 2
        jobs._deliver(claim2)
        assert gateway.calls == [("execute", dispatch_id), ("get_status", dispatch_id)]
        assert len(gateway.effects) == 1
        with jobs._db:
            row2 = jobs._db.execute(
                "SELECT status, fence, lease_owner FROM scheduled_tasks WHERE task_id=%s",
                (dispatch_id,),
            ).fetchone()
            assert row2["status"] == "done" and row2["fence"] == 2 and row2["lease_owner"] is None
            assert jobs._db.execute(
                "SELECT status FROM limit_reservations WHERE reservation_id=%s", (f"{dispatch_id}:0",)
            ).fetchone()[0] == "committed"

    # 3. Ограничение числа сверок: при бесконечном ExternalUncertain задача переходит в failed + requires_manual_review.
    class _AlwaysUncertainGateway(_DelegatedGateway):
        """Всегда отвечает ExternalUncertain на execute и get_status."""

        def call(
            self,
            tool: ExternalToolV2,
            *,
            client_id: str,
            arguments: dict[str, Any],
            operation_id: str,
            method: str = "execute",
            confirmed: bool = False,
            proof: DelegationProof | None = None,
        ) -> WireResult:
            self.calls.append((method, operation_id))
            if method == "execute":
                self.effects.add(operation_id)
            raise ExternalUncertain("persistent provider timeout")

    stuck_gateway = _AlwaysUncertainGateway()
    stuck_executor = service._build_delegated_executor(
        str(state_path),
        gateway_factory=lambda: stuck_gateway,
        evidence_factory=_Evidence,
        proof_issuer=_issue_proof,
    )
    with closing(postgres.open_postgres(state_path, require_entitlements=True)) as db, db:
        sched = Scheduler(db, cipher)
        parent_row_stuck = {"client_id": _OWNER_PRIMARY, "task_id": "parent-stuck", "fence": 1}
        plan_stuck = Schedule(activity="replanning", grant_id=_GRANT_ID, agent_id="bank", action="payment")
        proactive._enqueue_dispatch(
            sched,
            parent_row_stuck,
            plan_stuck,
            "reserve",
            {"plan_version": 1, "version": 1, "alternatives": {"daily": "10.00"}, "measurement": {"currency": "RUB"}},
        )
        stuck_id = db.execute(
            "SELECT task_id FROM scheduled_tasks WHERE dedup_key='dispatch:parent-stuck:1'"
        ).fetchone()[0]

    with closing(
        Jobs(
            str(state_path),
            _offline_execute,
            key_path=jobs_key_path,
            enabled=False,
            delegated_executor=stuck_executor,
        )
    ) as jobs:
        jobs.start()
        for expected_fence in range(1, 5):
            with jobs._db:
                jobs._db.execute("UPDATE scheduled_tasks SET due_at=now() WHERE task_id=%s", (stuck_id,))
                claim = jobs._background_step()
            assert isinstance(claim, Jobs._DispatchClaim)
            assert claim.dispatch.operation_id == stuck_id and claim.fence == expected_fence
            jobs._deliver(claim)

        with jobs._db:
            final_row = jobs._db.execute(
                "SELECT status, fence FROM scheduled_tasks WHERE task_id=%s", (stuck_id,)
            ).fetchone()
            assert final_row["status"] == "failed" and final_row["fence"] == 4
            final_ev = jobs._db.execute(
                "SELECT payload FROM task_events WHERE client_id=%s AND event_id=%s",
                (_OWNER_PRIMARY, f"dispatch:{stuck_id}:4"),
            ).fetchone()
            assert Scheduler(jobs._db, cipher).read(
                _OWNER_PRIMARY, "task_events", f"dispatch:{stuck_id}:4", final_ev["payload"]
            ) == {"status": "failed", "requires_manual_review": True}
            assert jobs._background_step() is False
        assert stuck_gateway.calls == [
            ("execute", stuck_id),
            ("get_status", stuck_id),
            ("get_status", stuck_id),
            ("get_status", stuck_id),
        ]
        assert len(stuck_gateway.effects) == 1


def test_delegated_dispatch_immediate_manual_review_without_extra_retries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Проверяет немедленный переход в failed + requires_manual_review без лишних автоповторов."""
    from src.agent_runtime.agents.supervisor.policy import Capability, Operation
    from src.agent_runtime.jobs import proactive
    from src.agent_runtime.tools.connectors.gateway import ExternalDenied
    from src.common.wire.connector import (
        DelegationClaims,
        DelegationProof,
        ExternalToolV2,
        canonical_json,
        intent_digest,
    )

    for name in tuple(os.environ):
        if name.startswith("AGENT_RUNTIME_"):
            monkeypatch.delenv(name)
    state_path = tmp_path / "m1_manual_review_runtime.db"
    jobs_key_path = tmp_path / "keys" / "queue"
    monkeypatch.setenv("TEST_RUNTIME_STATE", str(state_path))
    monkeypatch.setenv("AGENT_RUNTIME_JOBS_KEY_FILE", str(jobs_key_path))

    text = {"type": "string"}
    account = {
        "type": "object",
        "additionalProperties": False,
        "properties": dict.fromkeys(("provider", "connection", "account"), text),
    }
    tool_v2 = ExternalToolV2(
        tool_id="bank.payment.v2",
        domain="bank",
        version=1,
        description="Делегированный перевод резерва",
        effect="write",
        delegated_write=True,
        input_schema={
            "type": "object",
            "additionalProperties": False,
            "properties": dict(
                action=text, instrument=text, amount=text, currency=text, payee=text, source=account,
            ),
        },
        output_schema={
            "type": "object",
            "additionalProperties": False,
            "properties": {"status": text},
            "required": ["status"],
        },
        connection_id="conn-1",
        provider_id="bank-sim",
        owners=[_OWNER_PRIMARY],
        kind="api",
        digest="c" * 64,
        supports_status=True,
        supports_cancel=True,
    )

    class _Evidence:
        """Возвращает доверенное подтверждение поддержки автоматического платежа."""

        def lookup(self, owner: str, operation: Operation, index: int) -> Capability:
            return Capability(
                subject=owner,
                leg=operation.legs[index],
                expires_at=datetime(2099, 1, 1, tzinfo=UTC),
                supported=True,
                automatic=True,
                externally_enabled=True,
                approved_plan=True,
            )

    proof_key = Ed25519PrivateKey.generate()

    def _issue_proof(request: Any, grant: Any) -> DelegationProof:
        claims = DelegationClaims(
            sub=request.client_id,
            provider_id=request.provider_id,
            connection_id=request.connection_id,
            tool_id=request.tool_id,
            instrument=grant.instrument,
            action=grant.action,
            grant_id=grant.grant_id,
            grant_version=grant.grant_version,
            expires_at=int(time.time()) + 60,
            intent_digest=intent_digest(request),
        )
        sig = base64.b64encode(proof_key.sign(canonical_json(claims.model_dump()))).decode()
        return DelegationProof(claims=claims, signature=sig)

    class _MismatchedReplyGateway:
        """Возвращает ответ с чужим operation_id на первой попытке (немедленный ручной разбор)."""

        def __init__(self) -> None:
            self.calls: list[tuple[str, str]] = []

        def available(self, client_id: str) -> dict[str, ExternalToolV2]:
            return {tool_v2.tool_id: tool_v2} if client_id == _OWNER_PRIMARY else {}

        def call(
            self,
            tool: ExternalToolV2,
            *,
            client_id: str,
            arguments: dict[str, Any],
            operation_id: str,
            method: str = "execute",
            confirmed: bool = False,
            proof: DelegationProof | None = None,
        ) -> WireResult:
            self.calls.append((method, operation_id))
            return WireResult(operation_id="wrong-op-id", status="succeeded", data={"status": "completed"})

    class _StatusDeniedGateway(_MismatchedReplyGateway):
        """Даёт ExternalUncertain на execute и ExternalDenied на первом get_status."""

        def call(
            self,
            tool: ExternalToolV2,
            *,
            client_id: str,
            arguments: dict[str, Any],
            operation_id: str,
            method: str = "execute",
            confirmed: bool = False,
            proof: DelegationProof | None = None,
        ) -> WireResult:
            self.calls.append((method, operation_id))
            if method == "execute":
                raise ExternalUncertain("transient timeout after provider accepted")
            raise ExternalDenied("status check forbidden")

    cipher = postgres.resolve_state_cipher(state_path)
    with closing(postgres.open_postgres(state_path, require_entitlements=True)) as db, db:
        save_trusted_entitlements(
            db,
            cipher,
            _OWNER_PRIMARY,
            Entitlements("snap-mr-1", 1, datetime(2099, 1, 1, tzinfo=UTC), "Ultra", {"payment": "automatic"}),
        )
        AuthorityStore(db, cipher, _OWNER_PRIMARY).issue(
            dict(
                grant_id=_GRANT_ID,
                agent_id="bank",
                action="payment",
                instrument="card",
                source=dict(provider="bank-sim", connection="conn-1", account="acc-1"),
                payee="reserve-account",
                risk="low",
                currency="RUB",
                valid_from="2020-01-01T00:00:00Z",
                expires_at="2099-01-01T00:00:00Z",
                per_operation="50",
                per_day="50",
                per_month="500",
            )
        )
        sched = Scheduler(db, cipher)
        plan = Schedule(activity="replanning", grant_id=_GRANT_ID, agent_id="bank", action="payment")
        proactive._enqueue_dispatch(
            sched,
            {"client_id": _OWNER_PRIMARY, "task_id": "parent-mr-1", "fence": 1},
            plan,
            "reserve",
            {"plan_version": 1, "version": 1, "alternatives": {"daily": "10.00"}, "measurement": {"currency": "RUB"}},
        )
        immediate_id = db.execute(
            "SELECT task_id FROM scheduled_tasks WHERE dedup_key='dispatch:parent-mr-1:1'"
        ).fetchone()[0]

    # 1. Невосстановимый исход на попытке 1 -> немедленный failed + requires_manual_review (0 автоповторов).
    mismatch_gateway = _MismatchedReplyGateway()
    mismatch_executor = service._build_delegated_executor(
        str(state_path),
        gateway_factory=lambda: mismatch_gateway,
        evidence_factory=_Evidence,
        proof_issuer=_issue_proof,
    )
    with closing(
        Jobs(
            str(state_path),
            _offline_execute,
            key_path=jobs_key_path,
            enabled=False,
            delegated_executor=mismatch_executor,
        )
    ) as jobs:
        jobs.start()
        with jobs._db:
            jobs._db.execute("UPDATE scheduled_tasks SET due_at=now() WHERE task_id=%s", (immediate_id,))
            claim = jobs._background_step()
        assert isinstance(claim, Jobs._DispatchClaim)
        assert claim.dispatch.operation_id == immediate_id and claim.fence == 1
        jobs._deliver(claim)

        assert mismatch_gateway.calls == [("execute", immediate_id)]
        with jobs._db:
            row = jobs._db.execute(
                "SELECT status, fence, lease_owner FROM scheduled_tasks WHERE task_id=%s",
                (immediate_id,),
            ).fetchone()
            assert row["status"] == "failed" and row["fence"] == 1 and row["lease_owner"] is None
            ev = jobs._db.execute(
                "SELECT payload FROM task_events WHERE client_id=%s AND event_id=%s",
                (_OWNER_PRIMARY, f"dispatch:{immediate_id}:1"),
            ).fetchone()
            assert Scheduler(jobs._db, cipher).read(
                _OWNER_PRIMARY, "task_events", f"dispatch:{immediate_id}:1", ev["payload"]
            ) == {"status": "failed", "requires_manual_review": True}
            assert jobs._background_step() is False

    # 2. ExternalUncertain на execute -> 1 get_status получает ExternalDenied -> немедленный failed без повторов 2 и 3.
    with closing(postgres.open_postgres(state_path, require_entitlements=True)) as db, db:
        sched = Scheduler(db, cipher)
        plan = Schedule(activity="replanning", grant_id=_GRANT_ID, agent_id="bank", action="payment")
        proactive._enqueue_dispatch(
            sched,
            {"client_id": _OWNER_PRIMARY, "task_id": "parent-mr-2", "fence": 1},
            plan,
            "reserve",
            {"plan_version": 1, "version": 1, "alternatives": {"daily": "10.00"}, "measurement": {"currency": "RUB"}},
        )
        denied_id = db.execute(
            "SELECT task_id FROM scheduled_tasks WHERE dedup_key='dispatch:parent-mr-2:1'"
        ).fetchone()[0]

    denied_gateway = _StatusDeniedGateway()
    denied_executor = service._build_delegated_executor(
        str(state_path),
        gateway_factory=lambda: denied_gateway,
        evidence_factory=_Evidence,
        proof_issuer=_issue_proof,
    )
    with closing(
        Jobs(
            str(state_path),
            _offline_execute,
            key_path=jobs_key_path,
            enabled=False,
            delegated_executor=denied_executor,
        )
    ) as jobs:
        jobs.start()
        with jobs._db:
            jobs._db.execute("UPDATE scheduled_tasks SET due_at=now() WHERE task_id=%s", (denied_id,))
            claim1 = jobs._background_step()
        assert isinstance(claim1, Jobs._DispatchClaim) and claim1.fence == 1
        jobs._deliver(claim1)

        with jobs._db:
            jobs._db.execute("UPDATE scheduled_tasks SET due_at=now() WHERE task_id=%s", (denied_id,))
            claim2 = jobs._background_step()
        assert isinstance(claim2, Jobs._DispatchClaim) and claim2.fence == 2
        jobs._deliver(claim2)

        assert denied_gateway.calls == [("execute", denied_id), ("get_status", denied_id)]
        with jobs._db:
            row = jobs._db.execute(
                "SELECT status, fence, lease_owner FROM scheduled_tasks WHERE task_id=%s",
                (denied_id,),
            ).fetchone()
            assert row["status"] == "failed" and row["fence"] == 2 and row["lease_owner"] is None
            ev = jobs._db.execute(
                "SELECT payload FROM task_events WHERE client_id=%s AND event_id=%s",
                (_OWNER_PRIMARY, f"dispatch:{denied_id}:2"),
            ).fetchone()
            assert Scheduler(jobs._db, cipher).read(
                _OWNER_PRIMARY, "task_events", f"dispatch:{denied_id}:2", ev["payload"]
            ) == {"status": "failed", "requires_manual_review": True}
            assert jobs._background_step() is False
