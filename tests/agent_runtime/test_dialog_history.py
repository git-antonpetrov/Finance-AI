"""Проверяет выдачу переписки и карточек по подписанному контракту клиента."""

from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import pytest

from src.agent_runtime.agents.analytics.cards import normalize_card
from src.agent_runtime.agents.analytics.engine import DomainDataset, compute_period_report, compute_summary
from src.agent_runtime.api import server as service
from src.agent_runtime.jobs.dialog_history import DialogHistoryStore, HistoryError, _terms
from src.agent_runtime.jobs.queue import JobError, Jobs
from src.agent_runtime.storage import postgres
from src.common.wire.connector import canonical_json, preview_digest
from tests.agent_runtime.test_agent_runtime_jobs import _wait
from tests.agent_runtime.test_agent_runtime_analytics import _NOW, _PERIOD, _completed
from tests.agent_runtime.test_agent_runtime_service import _DIALOGS, _result, _signed, issuer as issuer
from tests.helpers import pg_support


_WIRE = json.loads((Path(__file__).parents[1] / "contracts/user-client/wire.json").read_text(encoding="utf-8"))
_READS = {entry["scope"]: entry for entry in _WIRE if entry.get("scope", "").endswith(":read")}
_CARDS = _READS["analytics:read"]["response"]["items"]


def _report(period: bool) -> dict:
    """Считает настоящий отчёт по синтетической выписке."""
    bank = DomainDataset(
        "bank", "stale_snapshot", _NOW.isoformat(), connection_id="private-connection",
        history_from="2026-10-01T00:00:00Z", history_to=_NOW.isoformat(),
        payload={
            "accounts": [{"id": "acc-1", "client_id": "client-1", "currency": "RUB",
                          "balance": "0.00", "status": "active"}],
            "transactions": [_completed("salary")],
        },
    )
    if period:
        return compute_period_report(client_id="client-1", period=_PERIOD, requested_domains=["bank"],
                                     now_utc=_NOW, datasets={"bank": bank})
    return compute_summary(datasets={"bank": bank}, requested_domains=["bank"])


@pytest.mark.parametrize("period", [False, True])
def test_engine_projection(period: bool) -> None:
    """Сохраняет точность, время, источник и неполноту без реквизитов подключения."""
    report = normalize_card(_report(period))
    expected = _CARDS[int(period)]["report"]
    assert report.keys() == expected.keys()
    assert report["sources"] == [{"source": "bank", "status": "stale", "as_of": "2026-12-04T12:00:00Z"}]
    assert report["is_partial"] and "private-connection" not in json.dumps(report)
    group = "flows_by_currency" if period else "totals_by_currency"
    assert report[group]["RUB"].keys() == expected[group]["RUB"].keys()
    if period:
        assert report[group]["RUB"]["income"] == "15.00"
        assert report["period"]["timezone"] == "Europe/Moscow"
    else:
        assert report[group]["RUB"]["total"] == "0.00"
        empty = compute_summary(datasets={}, requested_domains=["bank"])
        assert normalize_card(empty)["totals_by_currency"] == {}


def _analytics(**params: object) -> dict:
    """Подставляет отчёт движка вместо сетевого вызова."""
    return dict(route="analytics", status="analytics_read", message="Summary", analytics_data=_report(False))


def test_signed_pages(issuer: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет подписи, границы среза, фильтры и ссылки между историей и лентой."""
    monkeypatch.setattr(service, "execute", _analytics)
    with TestClient(service._create_app()) as client:
        thread = client.post(_DIALOGS, headers=_signed(issuer)).json()["thread_id"]

        def read(scope: str, status: int = 200, sub: str = "alice", **changes: object) -> dict:
            entry = _READS[scope + ":read"]
            path = entry["path"].removeprefix("/user").replace("00000000-0000-4000-8000-000000000003", thread)
            body = json.dumps({**entry["body"], **changes}).encode()
            headers = _signed(issuer, path, entry["scope"], body, sub=sub)
            response = client.post(path, headers=headers, content=body)
            assert response.status_code == status, response.text
            return response.json()

        assert read("decisions") == {"items": [], "next_cursor": None}
        path = "/v1/dialogs/list"
        headers = _signed(issuer, path, "history:read", b"{}")
        assert client.post(path, headers=headers, content=b"{}").status_code == 403
        assert client.post(path, headers=headers, content=b"{ }").status_code == 401
        assert read("dialogs")["items"][0]["thread_id"] == thread
        read("history", 404, sub="bob")
        read("dialogs", 422, limit=True)
        read("history", 422, cursor="tampered")
        read("analytics", 422, currency="rub")
        path = f"{_DIALOGS}/{thread}/messages"
        private = json.dumps({"message": json.dumps({"password": "synthetic-input"})}).encode()
        rejected = client.post(path, headers=_signed(issuer, path, "messages:send", private), content=private)
        assert rejected.status_code == 422 and "synthetic-input" not in rejected.text
        assert read("history")["items"] == []
        body = b'{"message":"Show summary"}'
        receipt = client.post(path, headers=_signed(issuer, path, "messages:send", body), content=body)
        _result(client, issuer, receipt.json()["task_id"])
        page = read("history", limit=1)
        cursor = page["next_cursor"]
        assert 0 < len(cursor) <= 512
        read("dialogs", 404, cursor=cursor)
        read("history", 404, sub="bob", cursor=cursor)
        assert read("history", cursor=cursor)["items"][0]["text"] == "Show summary"
        message = page["items"][0]
        assert message.keys() == _READS["history:read"]["response"]["items"][0].keys()
        card, = message["cards"]
        assert card.keys() == _CARDS[0].keys() and card["message_id"] == message["message_id"]
        assert read("analytics", from_at=card["generated_at"])["items"] == [card]
        assert not read("analytics", to_at=card["generated_at"])["items"]
        assert not read("analytics", sub="bob")["items"]
        assert not read("analytics", currency="USD")["items"]
        jobs = client.app.state.jobs
        with closing(pg_support.connect(jobs._path)) as db, db:
            store = DialogHistoryStore(db, jobs._state_cipher, "alice")
            future = dict(card, version=2, report={"unsafe": "untrusted"})
            db.execute("UPDATE cards SET payload=%s WHERE card_id=%s",
                       (store._seal("cards", card["card_id"], future), card["card_id"]))
        assert read("analytics", currency=None)["items"] == [dict(card, version=2, report=None)]
        jobs.submit("alice", str(uuid4()), thread, message="Next")
        assert read("history", 409, cursor=cursor)["detail"] == "cursor_stale"


def _decision_worker(**params: object) -> dict:
    """Возвращает ссылку на проект или ответ без подтверждённого финансового результата."""
    if params["approved"] is not None:
        return dict(message="Done", status="answer")
    return dict(message="Confirm", status="awaiting_confirmation", requires_confirmation=True,
                confirmation={"operation_id": "demo", "draft_hash": params["message"]})


def test_reconcile_after_restart(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Исключает повторную отправку до сверки с предметным журналом даже после рестарта."""
    path = str(tmp_path / "decision")
    draft = dict(operation_id="demo", tool_id="payment", expires_at="2099-01-01T00:00:00Z",
                 arguments=dict(recipient="Demo", amount="2.30", fee="0.00", currency="RUB",
                                conditions="Once", risk="Debit"))
    revision = sha256(canonical_json(draft)).hexdigest()
    choice = dict(approved=True, operation_id="demo", draft_hash=revision)
    page = dict(limit=10, cursor=None)
    cipher = postgres.resolve_state_cipher(path)

    def journal(status: str) -> None:
        owner = sha256(canonical_json({"owner": "client", "thread": thread})).hexdigest()
        payload = cipher.encrypt_bytes(canonical_json(dict(status=status, draft=draft)),
                                       table="runtime_connector_operations", row_key="demo", client_id=owner)
        with closing(pg_support.connect(path)) as db, db:
            db.execute("""INSERT INTO runtime_connector_operations VALUES ('demo',%s,%s)
                          ON CONFLICT (operation_id) DO UPDATE SET payload=excluded.payload""", (owner, payload))

    with closing(Jobs(path, _decision_worker)) as jobs:
        jobs.start()
        thread = jobs.create("client", "create")["thread_id"]
        journal("draft")
        task = jobs.submit("client", "draft", thread, message=revision)
        _wait(jobs, task["task_id"], "succeeded")
        decision, = jobs.history_page("client", "unresolved", **page)["items"]
        assert decision.keys() == _READS["decisions:read"]["response"]["items"][0].keys()
        assert decision["state"] == "open" and decision["terms"]["amount"] == "2.30"
        assert jobs.history_page("another", "unresolved", **page)["items"] == []
        with monkeypatch.context() as patch:
            def interrupt(*args: object) -> None:
                raise RuntimeError("interrupted")

            patch.setattr(DialogHistoryStore, "append", interrupt)
            with pytest.raises(RuntimeError, match="interrupted"):
                jobs.submit("client", "approve", thread, **choice)
        assert jobs.history_page("client", "unresolved", **page)["items"] == [decision]
        receipt = jobs.submit("client", "approve", thread, **choice)
        _wait(jobs, receipt["task_id"], "succeeded")
        assert jobs.history_page("client", "unresolved", **page)["items"][0]["state"] == "unknown"
    with closing(Jobs(path, _decision_worker)) as jobs:
        jobs.start()
        pending, = jobs.history_page("client", "unresolved", **page)["items"]
        assert pending["state"] == "unknown" and pending["outcome"] is None
        assert jobs.submit("client", "approve", thread, **choice)["task_id"] == receipt["task_id"]
        with pytest.raises(JobError, match="idempotency_conflict"):
            jobs.submit("client", "approve", thread, **dict(choice, approved=False))
        with pytest.raises(HistoryError, match="decision_conflict"):
            jobs.submit("client", "repeat", thread, **choice)
        journal("succeeded")
        assert not jobs.history_page("client", "unresolved", **page)["items"]
        items = jobs.history_page("client", "history", thread=thread, **page)["items"]
        assert len(items) == 4
        resolved = items[2]["decision"]
        assert resolved["message_id"] == decision["message_id"]
        assert resolved["state"] == "resolved" and resolved["outcome"]["status"] == "succeeded"


def _cancel_worker(**params: object) -> dict:
    """Возвращает ответ без поля message и черновик отмены для проверки регрессий."""
    if params.get("approved") is not None:
        return {"message": "выполнено", "status": "answer"}
    if params.get("message") == "model-only":
        return {"model_text": "Ответ без поля message", "message": "", "status": "answer", "analytics_data": None}
    return {
        "message": "",
        "model_text": "Подтвердите отмену",
        "status": "awaiting_confirmation",
        "requires_confirmation": True,
        "confirmation": {"operation_id": "cancel-op", "draft_hash": params["message"]},
    }


def test_cancellation_draft_and_startup_fencing_preserve_queued_decisions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Разрешает подтверждение отмены, сохраняет ответ без message и не портит queued-решения при fencing."""
    path = str(tmp_path / "cancel_fence")
    monkeypatch.setenv("APP_CRYPTO_KEY", "test-runtime-key")
    cancel_draft = {
        "operation_id": "cancel-op", "tool_id": "bank.transfer", "version": 1, "digest": "d" * 64,
        "connection_id": "c1", "provider_id": "p1", "kind": "api", "domain": "bank",
        "arguments": {}, "expires_at": "2099-01-01T00:00:00+00:00", "cancel_operation_id": "orig-op",
    }
    revision = sha256(canonical_json(cancel_draft)).hexdigest()
    choice = {"approved": True, "operation_id": "cancel-op", "draft_hash": revision}
    page = {"limit": 10, "cursor": None}
    cipher = postgres.resolve_state_cipher(path)

    with closing(Jobs(path, _cancel_worker)) as jobs:
        jobs.start()
        thread = jobs.create("client", "create-cancel")["thread_id"]
        owner = sha256(canonical_json({"owner": "client", "thread": thread})).hexdigest()
        encrypted = cipher.encrypt_bytes(
            canonical_json({"status": "draft", "draft": cancel_draft}),
            table="runtime_connector_operations", row_key="cancel-op", client_id=owner,
        )
        with closing(pg_support.connect(path)) as db, db:
            db.execute(
                "INSERT INTO runtime_connector_operations VALUES ('cancel-op', %s, %s)",
                (owner, encrypted),
            )
        t_model = jobs.submit("client", "model-only", thread, message="model-only")
        _wait(jobs, t_model["task_id"], "succeeded")
        t_draft = jobs.submit("client", "cancel-draft", thread, message=revision)
        _wait(jobs, t_draft["task_id"], "succeeded")
        items = jobs.history_page("client", "history", thread=thread, **page)["items"]
        assert any(item["text"] == "Ответ без поля message" for item in items)
        decision, = jobs.history_page("client", "unresolved", **page)["items"]
        assert decision["state"] == "open" and decision["operation_id"] == "cancel-op"

        # Подтверждение отмены с пустыми arguments не должно падать с 409 incomplete_terms.
        receipt = jobs.submit("client", "approve-cancel", thread, **choice)
        with closing(pg_support.connect(path)) as db, db:
            # Имитируем состояние, когда решение ещё queued, а другая задача была running при рестарте.
            db.execute("UPDATE job_tasks SET status='queued' WHERE task_id=%s", (receipt["task_id"],))
            fenced_payload = cipher.encrypt_bytes(
                b"{}", table="scheduled_tasks", row_key="fenced-task", client_id="client",
            )
            db.execute(
                """INSERT INTO scheduled_tasks
                   (task_id, client_id, dedup_key, due_at, status, lease_owner, lease_until, fence, payload)
                   VALUES ('fenced-task', 'client', 'dedup-fenced', now(), 'running', 'worker-1', now(), 1, %s)""",
                (fenced_payload,),
            )
        jobs._fence_running_tasks([("fenced-task", "dedup-fenced")])
        after_fence, = jobs.history_page("client", "unresolved", **page)["items"]
        assert after_fence["state"] == "submitted"


@pytest.mark.parametrize("target", ["recipient", "destination"])
def test_verified_browser_terms(target: str) -> None:
    """Переносит точные условия и источник из проверенного проекта с явной нулевой комиссией."""
    fields = {target: "Merchant", "source_account": "Account A", "amount": "12.30", "currency": "RUB", "fee": "0"}
    args = dict(snapshot="a" * 64, ref="pay",
                preview=canonical_json(dict(action="transfer_third_party", fields=fields)).decode())
    args["intent_digest_value"] = preview_digest(**args)
    draft = dict(provider_id="alfa_web", tool_id="alfa_web.commit.test", arguments=args)
    assert _terms(draft)["amount"] is None
    draft["verified_preparation"] = True
    assert _terms(draft) == dict(action="transfer_third_party", recipient="Merchant", amount="12.30", currency="RUB",
                                 fee="0", conditions="Источник: Account A", risk=None)
    args["intent_digest_value"] = "0" * 64
    with pytest.raises(HistoryError):
        _terms(draft)
