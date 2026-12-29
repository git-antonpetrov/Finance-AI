"""Проверяет воспроизводимость демонстрации, денежные инварианты и подписанный доступ."""

import base64
from datetime import UTC, datetime
from decimal import Decimal
import hashlib
from pathlib import Path
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import pytest

from scripts.security.build_provider_catalog import declarations
from src.agent_runtime.agents.digital_ruble.compiler import compile_and_simulate
from src.agent_runtime.agents.digital_ruble.models import DeclarativeContractSpec, DigitalAdapterCapabilities
from src.common.wire.connector import CatalogV2, canonical_json, decode_json
from src.connectors.sandbox.driver import create_app
from src.connectors.sandbox.interpreter import run_program
from src.connectors.sandbox.simulation import simulate

_NOW = "2030-01-01T00:00:00Z"
_END = "2030-01-02T00:00:00Z"
_DELIVERY = {"event_id": "first", "type": "delivered", "oracle": "delivery_oracle", "occurred_at": _NOW}


def _inputs(**changes) -> dict:
    """Отделяет неизменяемый артефакт от событий и часов исполнения."""
    terms = {
        "version": 1, "condition": "delivered", "amount": "10.01", "beneficiary": "merchant",
        "oracle": "delivery_oracle", "expires_at": _END, **changes,
    }
    return {
        **terms, "artifact_hash": hashlib.sha256(canonical_json(terms)).hexdigest(),
        "wallet_balance": "30.02", "as_of": _NOW, "events": [],
    }


@pytest.mark.parametrize(("context", "expected"), [
    ({}, "locked"),
    ({"events": [_DELIVERY, _DELIVERY]}, "released"),
    ({"events": [_DELIVERY | {"oracle": "foreign"}]}, "locked"),
    ({"events": [_DELIVERY | {"occurred_at": _END}]}, "locked"),
    ({"events": [_DELIVERY | {"occurred_at": _END}], "as_of": _END}, "refunded"),
    ({"events": [_DELIVERY | {"type": "cancelled"}]}, "refunded"),
    ({"events": [_DELIVERY], "as_of": _END}, "released"),
    ({"wallet_balance": "10.00", "events": [_DELIVERY]}, "insufficient"),
])
def test_conservation(context: dict, expected: str) -> None:
    """Повторный прогон не создаёт вторую выплату и не меняет общую сумму."""
    data = _inputs() | context
    result = simulate(data)
    assert result == simulate(data)
    assert result["outcome"] == expected and result["simulated"]
    assert len(result["transfers"]) == int(expected == "released")
    balances = (Decimal(result[key]) for key in ("locked", "wallet_balance", "beneficiary_balance"))
    assert sum(balances) == Decimal(data["wallet_balance"])
    assert result["locked"] == ("10.01" if expected == "locked" else "0.00")
    assert result["beneficiary_balance"] == ("10.01" if expected == "released" else "0.00")


def test_invalid_contract() -> None:
    """Отклоняет подмену байтов, точности, источника, даты и конфликт идентификаторов."""
    for data in (
        _inputs() | {"oracle": "rogue"}, _inputs(amount="1.001"), _inputs(amount="0.00"), _inputs(amount="-1.00"),
        _inputs(beneficiary="payer"), _inputs(expires_at="2030-02-30T00:00:00Z"), _inputs() | {"extra": True},
        _inputs() | {"events": [_DELIVERY, _DELIVERY | {"type": "cancelled"}]},
        _inputs() | {"events": [_DELIVERY] * 65},
    ):
        with pytest.raises(ValueError):
            simulate(data)


def test_legacy_dsl_parity() -> None:
    """Сравнивает одинаковые исходы доставки в двух независимых исполнителях только в тесте."""
    spec = DeclarativeContractSpec(
        template_id="delivery", template_version="1", condition_type="event", source="contract_author",
        amount=Decimal("10.01"), timezone="UTC", expires_at=datetime.fromisoformat(_END),
        required_events=("delivery_confirmed",), allowed_events=("delivery_confirmed",),
        trusted_oracles=("delivery_oracle",), event_oracles={"delivery_confirmed": ("delivery_oracle",)},
    )
    compiled = compile_and_simulate(
        spec, creator_wallet_id="payer", receiver_wallet_id="merchant", capabilities=DigitalAdapterCapabilities(),
        now=datetime(2030, 1, 1, tzinfo=UTC),
    )
    cases = {case.name: case.outcome for case in compiled.simulation.scenarios}
    assert compiled.simulation.passed
    for name, context, legacy, current in (
        ("before_trigger", {}, "pending_reserved", "locked"),
        ("on_trigger", {"events": [_DELIVERY]}, "executed", "released"),
        ("missed_deadline", {"as_of": _END}, "expired_refund", "refunded"),
        ("duplicate_event", {"events": [_DELIVERY] * 2}, "idempotent_single_transfer", "released"),
    ):
        assert cases[name] == legacy and simulate(_inputs() | context)["outcome"] == current


def test_signed_simulation(tmp_path: Path) -> None:
    """Повторно проверяет подпись, владельца и актуальный отзыв в самом драйвере."""
    signer = Ed25519PrivateKey.generate()
    public = base64.b64encode(signer.public_key().public_bytes_raw()).decode()
    path = tmp_path / "catalog.json"
    tools = declarations("owner", "digital_demo", "link")
    tools.extend(declarations("owner", "digital_demo", "link", action="run_program"))

    def publish(revision: int) -> str:
        catalog = CatalogV2(
            kind="sandbox", protocol=2, revision=revision, expires_at=int(time.time()) + 600,
            tools=tools if revision == 1 else [],
        )
        raw = canonical_json(catalog.model_dump())
        path.write_bytes(canonical_json({
            "catalog": catalog.model_dump(), "signature": base64.b64encode(signer.sign(raw)).decode(),
        }))
        return hashlib.sha256(raw).hexdigest()

    command = {
        "protocol": 2, "mode": "read", "tool_id": tools[0].tool_id, "provider_id": "digital_demo",
        "connection_id": "link", "client_id": "owner", "operation_id": "op", "digest": publish(1),
        "arguments": _inputs(),
    }
    with TestClient(create_app(public, path)) as client:
        route = "/v2/execute"
        assert client.post(route, json=command).json()["data"] == simulate(_inputs())
        request = command | {"tool_id": tools[1].tool_id, "arguments": _wire()}
        assert client.post(route, json=request).json()["data"] == run_program(_wire())
        invalid = request | {"arguments": _wire(init=[["exec", "bad"]])}
        assert client.post(route, json=invalid).json()["status"] == "rejected"
        assert client.post(route, json=request | {"client_id": "foreign"}).status_code == 403
        assert client.post(route, json=command | {"client_id": "other"}).status_code == 403
        assert client.post(route, json=command | {"mode": "delegated"}).status_code == 403
        publish(2)
        assert client.post(route, json=request).status_code == 403
        assert client.post(route, json=command).status_code == 403


_FIRST = {"name": "prototype", "timestamp": 5, "id": "a"}
_LAST = {"name": "audit", "timestamp": 8, "id": "b"}


def _wire(*, events: list | None = None, balance: int = 101, **changes) -> dict:
    """Собирает вход независимо от компилятора, включая частичную выплату и возврат остатка."""
    source = canonical_json({
        "version": 2, "init": [["reserve", ["balance"]]],
        "each": [["if", ["and", ["event", "prototype"], ["==", ["released"], 0]],
                  [["release", "maker", 21]],
                  ["elif", ["and", ["event", "audit"], ["<", ["timestamp"], 10]],
                   [["split", "maker", ["//", ["locked"], 2], "expert", ["//", ["locked"], 2]]]]]],
        "finish": [["if", [">=", ["as_of"], 10],
                    [["if", [">", ["locked"], 0], [["refund", ["locked"]]]]], ["else", []]]],
        **changes,
    })
    context = {"balance": balance, "as_of": 10, "events": [_FIRST, _LAST] if events is None else events}
    return {"artifact_hash": hashlib.sha256(source).hexdigest(), "program": source.decode(),
            "context": canonical_json(context).decode()}


def test_milestone_ledger() -> None:
    """Сохраняет остатки по этапам, устраняет повторы и возвращает невыплаченную часть."""
    result = run_program(_wire())
    assert result == run_program(_wire(events=[_LAST, _FIRST, _FIRST]))
    assert decode_json(result["outcome"].encode()) == {
        "emulated": True, "locked": 0, "balance": 0, "paid": {"maker": 61, "expert": 40}, "refunded": 0,
    }
    assert [row["amount"] for row in decode_json(result["trace"].encode())["entries"]] == [101, 21, 80]
    partial = run_program(_wire(events=[_FIRST, _LAST | {"timestamp": 10}]))
    assert decode_json(partial["outcome"].encode()) == {
        "emulated": True, "locked": 0, "balance": 80, "paid": {"maker": 21}, "refunded": 80,
    }
    with pytest.raises(ValueError):
        run_program(_wire(events=[_FIRST, _LAST | {"id": "a"}]))


@pytest.mark.parametrize("statement", [
    ["reserve", True], ["reserve", 0], ["reserve", -1], ["reserve", 102], ["reserve", 2**63],
    ["reserve", ["+", 2**63 - 1, 1]], ["reserve", ["-", -(2**63), 1]],
    ["reserve", ["*", 2**62, 2]], ["reserve", ["//", -(2**63), -1]],
    ["reserve", ["%", 5, 0]], ["reserve", ["//", 2, 0]],
    ["release", "seller", 1], ["refund", 1], ["split", "a", 1, "b", 1],
    ["reserve", 1, "extra"], ["import", "os"], ["release", "__import__('os')", 1],
    ["if", ["event", "missing"], [["exec", "bad"]]], ["if", 1, []],
])
def test_reject_unsafe_statement(statement: list) -> None:
    """Отклоняет неизвестные инструкции, ошибки типов, переполнение и необеспеченные выплаты."""
    with pytest.raises(ValueError):
        run_program(_wire(init=[statement], each=[], finish=[]))


def test_closed_fields_and_conservation() -> None:
    """Проверяет каноничность, закрытые поля и отсутствие повторного расходования резерва."""
    args = _wire()
    for invalid in (
        args | {"artifact_hash": "a" * 64}, args | {"context": args["context"] + " "},
        args | {"context": '{"balance":1,"balance":1}'}, args | {"extra": 1},
        _wire(extra="code"), _wire(events=[_FIRST | {"extra": 2}]),
        _wire(init=[["reserve", 1], ["refund", 1], ["release", "seller", 1]], each=[], finish=[]),
        _wire(init=[["reserve", 3], ["split", "a", 4, "b", -1]], each=[], finish=[]),
        _wire(init=[["reserve", 3], ["split", "a", 2, "b", 2]], each=[], finish=[]),
    ):
        with pytest.raises(ValueError):
            run_program(invalid)


def test_execution_limits() -> None:
    """Проверяет отдельные ограничения дерева, событий, шагов и рабочих данных."""
    events = [_FIRST | {"id": f"e{i}"} for i in range(64)]
    deep = 1
    for _ in range(12):
        deep = ["+", deep, 1]
    with pytest.raises(ValueError):
        run_program(_wire(events=events + [_FIRST]))
    with pytest.raises(ValueError, match="дерева"):
        run_program(_wire(init=[["reserve", deep]]))
    with pytest.raises(ValueError, match="дерева"):
        run_program(_wire(init=[["reserve", 1]] * 128))
    with pytest.raises(ValueError, match="шагов"):
        run_program(_wire(events=events, each=[["if", ["event", "absent"], []]] * 34))
    with pytest.raises(ValueError, match="рабочих"):
        run_program(_wire(events=events, init=[], each=[["reserve", 1], ["refund", 1]] * 4))
    with pytest.raises(ValueError):
        run_program(_wire(events=events, init=[], each=[["reserve", 1], ["refund", 1], ["reserve", 1], ["refund", 1], ["reserve", 1]], finish=[]))


@pytest.mark.parametrize("clock", ["monotonic", "thread_time"])
def test_execution_timeout(clock: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Прерывает исполнение при исчерпании любого из двух бюджетов времени."""
    from unittest.mock import Mock

    from src.connectors.sandbox import interpreter

    ticks = iter([0, 0, 0, 3])
    monkeypatch.setattr(interpreter, "time", Mock(wraps=time))
    getattr(interpreter.time, clock).side_effect = ticks
    with pytest.raises(ValueError, match="время"):
        run_program(_wire())


def test_signed_boundaries_and_boolean_operators() -> None:
    """Принимает крайние значения int64 и направляет остаток в ветвь возврата."""
    maximum = 2**63 - 1
    condition = ["and", ["<=", -(2**63), 0], ["not", ["!=", ["%", maximum, 2], 1]]]
    program = _wire(
        balance=maximum, events=[], each=[],
        finish=[
            ["if", ["or", ["event", "absent"], condition],
             [["release", "expert", ["-", ["locked"], ["*", 2, 3]]]]],
            ["if", ["==", ["locked"], 0], [], ["else", [["refund", ["locked"]]]]],
        ],
    )
    assert decode_json(run_program(program)["outcome"].encode()) == {
        "emulated": True, "locked": 0, "balance": 6, "paid": {"expert": maximum - 6}, "refunded": 6,
    }


def test_field_limits_before_execution() -> None:
    """Отсекает слишком большие вложенные сообщения и чрезмерное число контейнеров до исполнения."""
    for raw in ('{"x":"' + "я" * 8192 + '"}', '{"x":[' + ",".join(["[]"] * 257) + "]}"):
        with pytest.raises(ValueError):
            run_program(_wire() | {"program": raw, "artifact_hash": hashlib.sha256(raw.encode()).hexdigest()})
