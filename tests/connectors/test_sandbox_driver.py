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
from src.common.wire.connector import CatalogV2, canonical_json
from src.connectors.sandbox.driver import create_app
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
        assert client.post(route, json=command | {"client_id": "other"}).status_code == 403
        assert client.post(route, json=command | {"mode": "delegated"}).status_code == 403
        publish(2)
        assert client.post(route, json=command).status_code == 403
