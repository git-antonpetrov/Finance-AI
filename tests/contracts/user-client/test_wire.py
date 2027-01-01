"""Проверяет синтетический обмен клиента и действующую подпись команд."""

from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import re
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import jwt
import pytest

from src.user.server.runtime_client import RuntimeClient, RuntimeProtocolError


WIRE = json.loads(Path(__file__).with_name("wire.json").read_text(encoding="utf-8"))
DOCS = Path(__file__).resolve().parents[3] / "docs" / "architecture"


def _exchange(suffix: str) -> dict:
    """Выбирает единственный обмен по окончанию пути."""
    (exchange,) = [row for row in WIRE if row["path"].endswith(suffix)]
    return exchange


def test_recovery_requires_independent_proof_and_confirmed_replacement() -> None:
    """Сверяет этапы восстановления, подтверждение набора и привязку сертификата."""
    steps = [row for row in WIRE if row["channel"] == "bootstrap"]
    start = steps[0]["body"]
    assert start["purpose"] == "recover"
    assert [row["response"]["state"] for row in steps] == [
        "contact",
        "factor",
        "replacement",
        "replacement",
        "setup",
        "backup_pending",
        "ready",
        "issuing",
        "bound",
    ]
    assert [row["body"]["proof"]["kind"] for row in steps if "proof" in row["body"]] == [
        "contact",
        "backup",
        "setup",
        "activate",
        "confirm",
    ]
    for row in steps:
        assert row["path"] in {f"/enroll/v1/{action}" for action in ("start", "verify", "complete", "recover")}
        assert row["body"]["attempt_id"] == row["response"]["attempt_id"] == start["attempt_id"]
        assert not {"access_token", "refresh_token", "subject", "owner"} & row["response"].keys()
    assert steps[3]["body"]["action"] == steps[-1]["body"]["action"] == "status"
    assert steps[2]["response"] == steps[3]["response"]
    pending = steps[5]["response"]["data"]
    codes = {item["number"]: item["code"] for item in pending["codes"]}
    assert set(codes) == set(range(1, 11))
    assert len(set(codes.values())) == 10
    number = pending["verify_number"]
    assert steps[6]["body"]["proof"] == {
        "kind": "confirm",
        "set_id": pending["set_id"],
        "number": number,
        "code": codes[number],
    }
    assert _exchange("/account/get")["response"]["backup_remaining"] == len(codes) - 1
    issue = _exchange("/v1/issue")
    assert issue["channel"] == "signer"
    assert issue["body"]["csr"] == start["csr"]
    assert issue["body"]["csr_sha256"] == issue["response"]["csr_sha256"]
    for key in ("attempt_id", "fingerprint", "certificate", "not_after"):
        assert issue["response"][key] == steps[-1]["response"][key]
    send = _exchange("/v1/send")
    assert send["channel"] == "delivery"
    assert send["body"].items() >= start["contact"].items()
    assert send["response"] == {"delivery_id": send["body"]["delivery_id"], "state": "unknown"}
    assert send["status"] == 202


def test_session_requires_bound_device_and_second_factor() -> None:
    """Проверяет границу выдачи сессии после восстановления."""
    start = _exchange("/session/start")
    verify = _exchange("/session/verify")
    assert start["channel"] == verify["channel"] == "mtls"
    assert start["status"] == 202
    assert set(start["response"]) == {"challenge_id", "methods", "expires_at"}
    assert verify["body"]["challenge_id"] == start["response"]["challenge_id"]
    assert verify["body"]["proof"]["kind"] in start["response"]["methods"]
    assert [row for row in WIRE if "access_token" in row["response"]] == [verify]
    assert set(verify["response"]) == {"access_token", "refresh_token", "token_type"}
    assert verify["response"]["token_type"] == "bearer"
    (device,) = _exchange("/account/get")["response"]["devices"]
    (bound,) = [row for row in WIRE if row["response"].get("state") == "bound"]
    assert device["current"] and device["device_id"] == bound["response"]["device_id"]
    assert WIRE.index(bound) < WIRE.index(start) < WIRE.index(verify)


@pytest.mark.parametrize("suffix", ["/messages", "/decisions"])
def test_signed_command_preserves_owner_body_and_request_id(suffix: str) -> None:
    """Проверяет действующий JWT и новую подпись повтора без сетевой отправки."""
    row = _exchange(suffix)
    key = Ed25519PrivateKey.generate()
    client = RuntimeClient("unused.sock", key)
    subject = UUID(_exchange("/account/get")["response"]["subject"])
    body = json.dumps(row["body"], ensure_ascii=False).encode()
    path = row["path"].removeprefix("/user")
    request_id = str(uuid4())
    args = ("POST", path, body, subject, row["scope"], request_id)
    attempts = [client.build(*args) for _ in range(2)]
    assert attempts[0].jti != attempts[1].jti
    for attempt in attempts:
        claims = jwt.decode(attempt.token, key.public_key(), algorithms=["EdDSA"], audience="agent-runtime")
        assert claims["sub"] == str(subject)
        assert claims["path"] == path and claims["scope"] == row["scope"]
        assert claims["request_id"] == request_id
        assert claims["body_sha256"] == sha256(body).hexdigest()
    with pytest.raises(RuntimeProtocolError):
        client.build("POST", path, body, subject, "tasks:read", request_id)


def test_signed_pages_match_documented_scopes_and_owner_routes() -> None:
    """Сопоставляет запросы выборок с таблицей контракта и закрытым списком полей."""
    contract = (DOCS / "runtime-api.md").read_text(encoding="utf-8")
    pages = [row for row in WIRE if row.get("scope", "").endswith(":read")]
    assert {row["scope"] for row in pages} == {"dialogs:read", "history:read", "decisions:read", "analytics:read"}
    thread = _exchange("/dialogs/list")["response"]["items"][0]["thread_id"]
    for page in pages:
        assert page["channel"] == "owner" and page["path"].startswith("/user/v1/")
        path = page["path"].removeprefix("/user").replace(thread, "{thread_id}")
        fields = ",".join(page["body"])
        assert f"| `{path}` | `{page['scope']}` | `{{{fields}}}` |" in contract
        assert type(page["body"]["limit"]) is int and 1 <= page["body"]["limit"] <= 50
        assert page["body"]["cursor"] is None
        assert page["status"] == 200 and set(page["response"]) == {"items", "next_cursor"}
        assert len(page["response"]["items"]) <= page["body"]["limit"]


def test_unresolved_decision_retains_original_revision() -> None:
    """Связывает независимую выборку с проектом в истории и принятой задачей."""
    (decision,) = _exchange("/unresolved")["response"]["items"]
    (message,) = _exchange("/history")["response"]["items"]
    submission = _exchange("/decisions")
    assert decision == message["decision"]
    assert decision["message_id"] == message["message_id"]
    assert decision["thread_id"] == message["thread_id"] == submission["response"]["thread_id"]
    assert decision["state"] == "unknown" and decision["outcome"] is None
    assert decision["task_id"] == submission["response"]["task_id"]
    assert UUID(decision["request_id"]).version == 4
    assert re.fullmatch("[0-9a-f]{64}", decision["draft_hash"])
    assert submission["body"] == {
        "operation_id": decision["operation_id"],
        "draft_hash": decision["draft_hash"],
        "approved": False,
    }
    assert submission["body"]["approved"] is False


def test_cards_preserve_money_and_partial_coverage() -> None:
    """Проверяет совпадение данных чата и ленты и отдельный учёт внутренних переводов."""
    (message,) = _exchange("/history")["response"]["items"]
    cards = _exchange("/analytics/list")["response"]["items"]
    assert cards == message["cards"]
    for card in cards:
        assert card["version"] == 1 and card["fallback"]
        assert card["message_id"] == message["message_id"] and card["thread_id"] == message["thread_id"]
        report = card["report"]
        assert report["is_partial"] and report["warnings"] and report["coverage_note"]
        assert report["sources"][0]["status"] == "partial"
    summary, period = [card["report"] for card in cards]
    totals = summary["totals_by_currency"]["RUB"]
    assert all(isinstance(value, str) for value in totals.values())
    assert Decimal(totals["total"]) == sum(Decimal(value) for key, value in totals.items() if key != "total")
    flows = period["flows_by_currency"]["RUB"]
    assert Decimal(flows["internal_transfers"]) > 0
    assert Decimal(flows["net_cash_flow"]) == (
        Decimal(flows["income"]) - Decimal(flows["expense"]) - Decimal(flows["commissions"])
    )
