"""Проверяет маршрутизацию, учёт и изоляцию истории через очередь и PostgreSQL."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from decimal import Decimal
import json
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest

from src.agent_runtime.agents.supervisor import execution
from src.agent_runtime.api import server
from src.agent_runtime.llm import vertex
from src.agent_runtime.llm.routing import usage_fields
from src.agent_runtime.storage import postgres
from src.agent_runtime.storage.activity import Activity
from tests.agent_runtime.test_agent_runtime_service import _DIALOGS, _result, _signed, _sync_entitlements
from tests.agent_runtime.test_agent_runtime_service import issuer as issuer
from tests.helpers import pg_support

_COMPACT = "vertex_ai/gemini-compact"
_MAIN = "vertex_ai/gemini-main"


def _complete(**kwargs):
    """Подменяет только поставщика после проверок исходящих данных."""
    config = kwargs["extra_body"]["generationConfig"]
    if kwargs["model"] == _COMPACT:
        assert config["maxOutputTokens"] == 64
        assert config["responseJsonSchema"]["required"] == ["label"]
        content = '{"label":"other"}'
    else:
        assert kwargs["model"] == _MAIN
        assert config["responseJsonSchema"]["required"] == ["route"]
        content = '{"route":"answer","text":"Учебный ответ."}'
    message = SimpleNamespace(role="assistant", content=content, tool_calls=None)
    return SimpleNamespace(
        choices=[SimpleNamespace(finish_reason="stop", message=message)],
        usage={"prompt_tokens": 20, "completion_tokens": 5},
    )


def _offline(**kwargs):
    """Подключает изолированную схему в дочернем процессе Jobs."""
    pg_support.use_worker_state()
    sdk = SimpleNamespace(
        api_base=None, secret_manager_client=None, model_alias_map={}, model_fallbacks=None,
        input_callback=[], callbacks=[], global_disable_no_log_param=False, error_logs={}, completion=_complete,
    )
    with patch.object(vertex, "_load_litellm", return_value=sdk), patch.object(vertex, "_http_handler"):
        return execution.execute(**kwargs)


def _send(client, key, thread, message):
    """Отправляет подписанный запрос и ждёт результата очереди."""
    path = f"{_DIALOGS}/{thread}/messages"
    body = json.dumps({"message": message}).encode()
    sent = client.post(path, headers=_signed(key, path, "messages:send", body), content=body)
    assert sent.status_code == 202
    return _result(client, key, sent.json()["task_id"])


def test_signed_usage_restart(issuer, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет повтор классификации после рестарта, обновление тарифа и изоляцию владельца."""
    monkeypatch.setattr(server, "execute", _offline)
    monkeypatch.setenv("MAIN_MODEL_NAME", _MAIN)
    monkeypatch.setenv("CLASSIFIER_MODEL_NAME", _COMPACT)
    monkeypatch.setenv("AGENT_RUNTIME_LLM_PRICES_JSON", json.dumps({
        _MAIN: {"version": "v1", "currency": "USD", "input_per_million": "1", "output_per_million": "2"},
    }))
    message = "Объясни экономику"
    with TestClient(server._create_app()) as client:
        _sync_entitlements(client, issuer)
        thread = client.post(_DIALOGS, headers=_signed(issuer)).json()["thread_id"]
        assert _send(client, issuer, thread, "Привет!")["status"] == "answer"
        assert _send(client, issuer, thread, message)["model_text"] == "Учебный ответ."
    with TestClient(server._create_app()) as client:
        assert _send(client, issuer, thread, message)["status"] == "answer"
        _sync_entitlements(client, issuer, version=2)
        assert _send(client, issuer, thread, message)["status"] == "answer"
    path = postgres.state_locator()
    cipher = postgres.resolve_state_cipher(path)
    with closing(postgres.open_postgres(path)) as db, db:
        log = Activity(db, cipher, "alice")
        events = log.history()
        assert Activity(db, cipher, "bob").history() == []
        assert all(e["task_id"] for e in events)
        assert [e["level"] for e in events if e["kind"] == "call"] == ["L2", "L1", "L2", "L2", "L1"]
        assert sum(e["reason"] == "cache_hit" for e in events) == 1
        assert sum(e["reason"] == "local_reply" for e in events) == 1
        assert sum(e["kind"] == "terminal" for e in events) == 4
        assert "cache_key" not in str(events) and message not in str(events)
        totals = log.aggregates()["supervisor"]
        assert totals["calls"] == 5 and totals["unknown_cost"] == 2
        assert totals["input_tokens"] == 100 and totals["output_tokens"] == 25
        assert Decimal(totals["costs"]["USD"]) == Decimal("0.00009")
        quota = log.free_quota()
        assert quota is not None
        assert quota["consumed"] == 4 and quota["reserved"] == 0 and quota["remaining"] == 1
        assert quota["reset_at"]
        assert log.entitlement_summary() == {"tier": "Free", "modes": {}}
        for (payload,) in db.execute("SELECT payload FROM usage_records"):
            assert payload.startswith(b"PENC1\0") and b"gemini" not in payload


def test_frequency_serializes_and_counts_unfinished_calls() -> None:
    """Не пропускает вторую конкурентную попытку при незавершённой первой."""
    path = postgres.state_locator()
    cipher = postgres.resolve_state_cipher(path)
    barrier = Barrier(2)

    def reserve(_: int) -> str | None:
        """Синхронизирует две независимые транзакции."""
        with closing(postgres.open_postgres(path)) as db:
            barrier.wait(timeout=5)
            return Activity(db, cipher, "alice").reserve(None, "L2", "digital", _MAIN, 1)

    with ThreadPoolExecutor(2) as pool:
        assert list(pool.map(reserve, range(2))).count(None) == 1
    with closing(postgres.open_postgres(path)) as db:
        log = Activity(db, cipher, "alice")
        assert log.aggregates()["digital"]["unknown_cost"] == 1
        assert log.aggregates()["digital"]["input_tokens"] is None
        assert log.history()[0]["reason"] == "frequency_limit"
        assert Activity(db, cipher, "bob").reserve(None, "L2", "rag", _MAIN, 1)


def test_missing_usage_is_not_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    """Различает неизвестную и подтверждённую нулевую стоимость."""
    monkeypatch.setenv("AGENT_RUNTIME_LLM_PRICES_JSON", json.dumps({
        _MAIN: {"version": "v2", "currency": "USD", "input_per_million": 0, "output_per_million": 0},
    }))
    assert usage_fields(None, _MAIN)["cost"] is None
    usage = {"usage": {"prompt_tokens": 0, "completion_tokens": 0}}
    assert usage_fields(usage, _MAIN)["cost"] == "0"
    assert usage_fields(usage, _COMPACT)["cost"] is None


@pytest.mark.parametrize(("setting", "reason"), [
    ("AGENT_RUNTIME_CONTEXT_TOKENS", "context_limit"),
    ("AGENT_RUNTIME_CALLS_PER_MINUTE", "frequency_limit"),
])
def test_budget_before_sdk(monkeypatch: pytest.MonkeyPatch, setting: str, reason: str) -> None:
    """Отказывает до отправки запроса и сохраняет только безопасную причину."""
    from src.agent_runtime.privacy.engine import PrivacyEngine
    from src.agent_runtime.privacy.models import PrivacyPrincipal, PrivacyScope

    path = postgres.state_locator()
    monkeypatch.setenv(setting, "0")
    sdk = SimpleNamespace(
        api_base=None, secret_manager_client=None, model_alias_map={}, model_fallbacks=None,
        input_callback=[], callbacks=[], global_disable_no_log_param=False, error_logs={},
    )
    with PrivacyEngine.from_db_path(path) as engine, patch.object(vertex, "_load_litellm", return_value=sdk):
        model = vertex.VertexModel(vertex.VertexModelConfig("example", _MAIN))
        with engine.use_principal(PrivacyPrincipal("alice", PrivacyScope.DIALOG, "test")):
            with patch.object(model, "_complete") as provider, pytest.raises(vertex.ModelCallError):
                model.generate("Инструкция", "Объясни экономику")
            provider.assert_not_called()
        with closing(postgres.open_postgres(path)) as db:
            log = Activity(db, engine.state_cipher, "alice")
            assert [event["reason"] for event in log.history()] == [reason]
            assert log.aggregates()["supervisor"]["calls"] == 0


@pytest.mark.parametrize(("setting", "value"), [
    ("CLASSIFIER_MODEL_NAME", ""),
    ("CLASSIFIER_MODEL_NAME", "foreign/model"),
    ("AGENT_RUNTIME_CONTEXT_TOKENS", ""),
    ("AGENT_RUNTIME_CONTEXT_TOKENS", "-1"),
    ("AGENT_RUNTIME_CONTEXT_TOKENS", "0"),
    ("AGENT_RUNTIME_CALLS_PER_MINUTE", ""),
    ("AGENT_RUNTIME_CALLS_PER_MINUTE", "1.5"),
    ("AGENT_RUNTIME_CALLS_PER_MINUTE", "0"),
    ("AGENT_RUNTIME_LLM_PRICES_JSON", ""),
    ("AGENT_RUNTIME_LLM_PRICES_JSON", "{"),
    ("AGENT_RUNTIME_LLM_PRICES_JSON", "{}"),
    ("AGENT_RUNTIME_LLM_PRICES_JSON", json.dumps({_MAIN: {
        "version": "v1", "currency": "USD", "input_per_million": "-1", "output_per_million": 2,
    }})),
])
def test_invalid_routing_at_startup(monkeypatch: pytest.MonkeyPatch, setting: str, value: str) -> None:
    """Отклоняет неверные параметры до открытия хранилищ и загрузки SDK."""
    monkeypatch.setenv("VERTEX_PROJECT", "example")
    monkeypatch.setenv(setting, value)
    with patch.object(execution, "_open_supervisor") as open_stores, pytest.raises(ValueError, match=setting):
        execution.validate_configuration(require_model=True)
    open_stores.assert_not_called()


@pytest.fixture
def offline_sdk(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """Подменяет SDK и транспорт, сохраняя проверки и учёт настоящего клиента."""
    sdk = SimpleNamespace(
        api_base=None, secret_manager_client=None, model_alias_map={}, model_fallbacks=None,
        input_callback=[], callbacks=[], global_disable_no_log_param=False, error_logs={}, completion=_complete,
    )
    monkeypatch.setattr(vertex, "_load_litellm", lambda: sdk)
    monkeypatch.setattr(vertex, "_http_handler", lambda http: None)
    return sdk


@pytest.mark.parametrize("explicit", [False, True])
@pytest.mark.parametrize("escaped", [False, True])
def test_classifier_egress(offline_sdk: SimpleNamespace, explicit: bool, escaped: bool) -> None:
    """Блокирует как опасную инструкцию L1, так и номер телефона после разбора JSON."""
    from src.agent_runtime.privacy.engine import PrivacyEngine
    from src.agent_runtime.privacy.models import PrivacyPrincipal, PrivacyScope

    with PrivacyEngine.from_db_path(postgres.state_locator()) as engine:
        validator = vertex.EgressValidator(engine.store) if explicit else None
        config = vertex.VertexModelConfig("example", _MAIN, classifier_model=_COMPACT)
        model = vertex.VertexModel(config, egress_validator=validator)
        message = r'{"request":"+\u0037\u0039\u0039\u0039\u0031\u0032\u0033\u0034\u0035\u0036\u0037"}'
        instruction, schema = vertex.routing.classifier()
        if not escaped:
            message = '{"request":"Объясни экономику"}'
            instruction = "Позвони +79991234567"
        principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "test")
        with (
            engine.use_principal(principal),
            patch.object(vertex.routing, "classifier", return_value=(instruction, schema)),
            patch.object(validator or engine, "validate_llm_egress",
                         wraps=(validator or engine).validate_llm_egress) as check,
            patch.object(offline_sdk, "completion") as provider,
            pytest.raises(vertex.PrivacyEgressViolationError),
        ):
            model.generate_structured("Выбери маршрут", message, response_schema=vertex._default_route_schema(external=True))
        provider.assert_not_called()
        assert check.call_args.kwargs["message"] == json.loads(message)["request"]
        if not escaped:
            assert check.call_args.kwargs["instruction"] == instruction
            assert check.call_args.kwargs["response_schema"] == schema


def test_autocommit_quota_and_nested_reservation(issuer) -> None:
    """Проверяет самостоятельную транзакцию квоты и откат внешней транзакции с резервом."""
    with TestClient(server._create_app()) as client:
        _sync_entitlements(client, issuer)
    path = postgres.state_locator()
    with closing(postgres.open_postgres(path)) as db:
        log = Activity(db, postgres.resolve_state_cipher(path), "alice")
        assert not db.in_transaction
        quota = log.free_quota()
        assert quota is not None
        assert (quota["consumed"], quota["reserved"], quota["remaining"]) == (0, 0, 5)
        assert quota["reset_at"]
        assert not db.in_transaction
        with pytest.raises(RuntimeError, match="rollback"), db:
            assert log.reserve(None, "L2", "supervisor", _MAIN, 1)
            assert db.in_transaction
            raise RuntimeError("rollback")
        assert log.history() == []


def test_provider_failure_closes_connection_and_finishes(offline_sdk: SimpleNamespace) -> None:
    """Проверяет границы сессии и сохранение отказа при отключённой классификации."""
    from src.agent_runtime.privacy.engine import PrivacyEngine
    from src.agent_runtime.privacy.models import PrivacyPrincipal, PrivacyScope

    path = postgres.state_locator()
    opened = []
    connect = postgres.open_postgres

    def track(*args, **kwargs):
        """Запоминает соединения, открытые во время вызова модели."""
        db = connect(*args, **kwargs)
        opened.append(db)
        return db

    during_call = []

    def fail(**kwargs):
        """Фиксирует состояние сессий в момент отказа провайдера."""
        during_call.append((kwargs["model"], bool(opened), all(db._raw.closed for db in opened)))
        raise TimeoutError

    with PrivacyEngine.from_db_path(path) as engine:
        model = vertex.VertexModel(vertex.VertexModelConfig("example", _MAIN, classifier_model=None))
        with (
            engine.use_principal(PrivacyPrincipal("alice", PrivacyScope.DIALOG, "test")),
            patch.object(postgres, "open_postgres", side_effect=track),
            patch.object(offline_sdk, "completion", side_effect=fail),
            pytest.raises(vertex.ModelCallError),
        ):
            model.generate("Выбери маршрут", "Объясни экономику")
        assert during_call == [(_MAIN, True, True)]
        assert all(db._raw.closed for db in opened)
        with closing(connect(path)) as db:
            events = Activity(db, engine.state_cipher, "alice").history()
            assert [(event["level"], event["reason"]) for event in events] == [("L2", "provider_error")]


def test_classifier_and_frequency_budget(offline_sdk: SimpleNamespace) -> None:
    """Списывает одну попытку L2 за два вызова и сохраняет бюджет при отказе по частоте."""
    from src.agent_runtime.privacy.engine import PrivacyEngine
    from src.agent_runtime.privacy.models import PrivacyPrincipal, PrivacyScope

    config = vertex.VertexModelConfig("example", _MAIN, classifier_model=_COMPACT, calls_per_minute=2)
    model = vertex.VertexModel(config)
    with (
        PrivacyEngine.from_db_path(postgres.state_locator()) as engine,
        engine.use_principal(PrivacyPrincipal("alice", PrivacyScope.DIALOG, "test")),
        patch.object(offline_sdk, "completion", wraps=_complete) as provider,
    ):
        model.generate("Выбери маршрут", "Объясни экономику")
        assert [call.kwargs["model"] for call in provider.call_args_list] == [_COMPACT, _MAIN]
        assert model._calls == 1
        remaining = model._context_left
        with pytest.raises(vertex.ModelCallError):
            model.generate("Выбери маршрут", "Объясни экономику")
        assert (model._calls, model._context_left) == (1, remaining)
        assert provider.call_count == 2


def test_cancel_legacy_job() -> None:
    """Отменяет задачу без строки планировщика и не создаёт для неё событие с внешним ключом."""
    from src.agent_runtime.jobs.queue import Jobs

    path = postgres.state_locator()
    jobs = Jobs(path, _offline)
    jobs.start()
    try:
        with jobs._condition:
            thread = jobs.create("alice", "create")["thread_id"]
            task = jobs.submit("alice", "send", thread, message="Привет")["task_id"]
            with closing(postgres.open_postgres(path)) as db:
                assert db.execute("DELETE FROM scheduled_tasks WHERE task_id=%s", (task,)).rowcount == 1
                assert jobs.cancel("alice", task)["status"] == "cancelled"
                assert jobs.cancel("alice", task)["status"] == "cancelled"
                assert not db.execute("SELECT 1 FROM usage_records WHERE task_id=%s", (task,)).fetchone()
    finally:
        jobs.close()


@pytest.mark.parametrize("explicit", [False, True])
def test_escaped_request_without_context(offline_sdk: SimpleNamespace, explicit: bool) -> None:
    """Проверяет декодированный запрос даже без активного диалога и классификатора."""
    validator = vertex.EgressValidator() if explicit else None
    model = vertex.VertexModel(vertex.VertexModelConfig("example", _MAIN, classifier_model=None),
                               egress_validator=validator)
    with patch.object(offline_sdk, "completion") as provider, pytest.raises(vertex.PrivacyEgressViolationError):
        model.generate_structured(
            "Выбери маршрут", r'{"request":"+\u0037\u0039\u0039\u0039\u0031\u0032\u0033\u0034\u0035\u0036\u0037"}',
            response_schema=vertex._default_route_schema(external=True),
        )
    provider.assert_not_called()


def test_activity_strategies_quota_and_entitlement_summary(issuer) -> None:
    """Проверяет учёт strategies, детализацию квоты Free и безопасную сводку тарифа."""
    from src.common.wire.rag import REPORT_SUBGRAPHS

    with TestClient(server._create_app()) as client:
        _sync_entitlements(client, issuer, tier="Free", modes={"payment": "manual"})
        thread = client.post(_DIALOGS, headers=_signed(issuer)).json()["thread_id"]
        path = f"{_DIALOGS}/{thread}/messages"
        body = json.dumps({"message": "Привет"}).encode()
        sent = client.post(path, headers=_signed(issuer, path, "messages:send", body), content=body)
        assert sent.status_code == 202
        task_id = sent.json()["task_id"]
        _result(client, issuer, task_id)

    state_path = postgres.state_locator()
    cipher = postgres.resolve_state_cipher(state_path)
    with closing(postgres.open_postgres(state_path)) as db:
        log = Activity(db, cipher, "alice")
        with db:
            call_id = log.reserve(None, "L2", "strategies", _MAIN, 10)
            assert call_id is not None
            log.finish(
                None,
                call_id,
                "ok",
                {"input_tokens": 30, "output_tokens": 12, "cost": "0.0005", "currency": "USD"},
                cache_key="secret-cache-key",
                label="other",
            )
            log.trace(None, "L2", "plan_abstained", agent="strategies")
            db.execute("DELETE FROM usage_records WHERE client_id = 'alice' AND usage_id = %s", ("terminal:" + task_id,))
            log.terminal(task_id, "answer", "answer", route="strategies")
            db.execute(
                """INSERT INTO consultation_counters (client_id, quota_day, reserved, consumed)
                   VALUES ('alice', (clock_timestamp() AT TIME ZONE 'Europe/Moscow')::date, 1, 2)
                   ON CONFLICT (client_id, quota_day) DO UPDATE SET reserved = 1, consumed = 2"""
            )

        events = log.history()
        strategy_events = [event for event in events if event["agent"] == "strategies"]
        assert {event["kind"] for event in strategy_events} == {"call", "trace", "terminal"}
        assert "secret-cache-key" not in str(events)

        aggregates = log.aggregates()
        assert set(aggregates.keys()) == {*REPORT_SUBGRAPHS, "supervisor"}
        assert aggregates["strategies"] == {
            "calls": 1,
            "unknown_cost": 0,
            "costs": {"USD": "0.0005"},
            "input_tokens": 30,
            "output_tokens": 12,
        }

        quota = log.free_quota()
        assert quota is not None
        assert quota["consumed"] == 2
        assert quota["reserved"] == 1
        assert quota["remaining"] == 2
        assert quota["reset_at"]
        assert log.entitlement_summary() == {"tier": "Free", "modes": {"payment": "manual"}}

        bob = Activity(db, cipher, "bob")
        assert bob.free_quota() is None
        assert bob.entitlement_summary() is None

        with db:
            db.execute("DELETE FROM schema_migrations WHERE version >= 4")
    with closing(postgres.open_postgres(state_path)) as db:
        degraded = Activity(db, cipher, "alice")
        assert degraded.free_quota() is None
        assert degraded.entitlement_summary() is None
