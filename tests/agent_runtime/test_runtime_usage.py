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
        assert log.free_quota()["remaining"] == 1 and log.free_quota()["reset_at"]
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
