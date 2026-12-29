"""Проверяет политику, журнал и конкурентные резервы в изолированной схеме PostgreSQL."""

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from hashlib import sha256
from threading import Barrier

import pytest

from src.agent_runtime.agents.supervisor.graph import EntitlementGuard
from src.agent_runtime.agents.supervisor.policy import Capability, Leg, Operation, Ownership, PolicyEngine
from src.agent_runtime.privacy.store import StateCipher
from src.agent_runtime.storage import postgres
from src.agent_runtime.storage.authority import AuthorityError, AuthorityStore
from src.agent_runtime.storage.entitlements import (
    ACTIONS,
    Entitlements,
    execution_mode,
    permits_activity,
    save_trusted_entitlements,
)

CIPHER = StateCipher(bytes(32))
EXPIRY = datetime(2099, 1, 1, tzinfo=UTC)
TERMS = dict(
    valid_from="2020-01-01T00:00:00Z",
    expires_at=EXPIRY.isoformat(),
    per_operation="1.00",
    per_day="2.00",
    per_month="3.00",
)
SCOPE = dict(
    agent_id="agent",
    instrument="card",
    payee="confidential",
    risk="low",
    currency="RUB",
    source=dict(provider="bank", connection="primary", account="one"),
    destination=dict(provider="bank", connection="secondary", account="two"),
)


@pytest.fixture
def store() -> Iterator[AuthorityStore]:
    """Изолирует владельца и временный ключ."""
    with closing(postgres.open_postgres()) as db:
        yield AuthorityStore(db, CIPHER, "alice")


class Provider:
    """Имитирует только доверенную границу получения доказательств."""

    def __init__(self, failure: str = "") -> None:
        """Задаёт один дефект ответа."""
        self.failure = failure

    def lookup(self, owner: str, operation: Operation, index: int) -> Capability:
        """Возвращает привязанные к части распоряжения данные."""
        leg = operation.legs[index]
        records = [
            Ownership(
                account=account,
                subject=owner,
                authenticated=True,
                observed_at=datetime.now(UTC) - timedelta(seconds=2),
                expires_at=EXPIRY,
            )
            for account in (leg.source, leg.destination)
        ]
        if self.failure == "missing":
            records.pop()
        if self.failure == "conflict":
            records.append(records[0].model_copy(update={"subject": "bob"}))
        if self.failure == "stale":
            records[1] = records[1].model_copy(update={"observed_at": datetime(2000, 1, 1, tzinfo=UTC)})
        if self.failure == "unauthenticated":
            records[0] = records[0].model_copy(update={"authenticated": False})
        if self.failure == "connection":
            records[1] = records[1].model_copy(update={"account": leg.source})
        return Capability(
            subject=owner,
            leg=leg,
            expires_at=EXPIRY,
            supported=self.failure != "unsupported",
            automatic=self.failure != "manual_only",
            externally_enabled=self.failure != "off",
            approved_plan=self.failure != "unapproved",
            ownership=tuple(records),
        )


def _prepare(store: AuthorityStore, action: str = "payment", tier: str = "Ultra", mode: str = "automatic") -> Operation:
    """Создаёт доверенную версию и по одному полномочию для каждого типа действия."""
    settings = Entitlements("snapshot", 1, EXPIRY, tier, dict.fromkeys(ACTIONS.actions | {action}, mode))
    with store.db:
        save_trusted_entitlements(store.db, store.cipher, store.owner, settings)
    distribution = action == "balance_distribution"
    kind = "transfer_self" if distribution else action
    leg = Leg(
        **SCOPE,
        action=kind,
        grant_id="g",
        amount="0.40",
        entitlement_version=1,
        distribution_grant_id="d" if distribution else None,
    )
    store.issue(dict(**SCOPE, **TERMS, action=kind if kind in ACTIONS.actions else "payment", grant_id="g"))
    if distribution:
        store.issue(dict(**SCOPE, **TERMS, action=action, grant_id="d"))
    return Operation(action=action, operation_id="op", registry_version=1, legs=(leg, leg) if distribution else (leg,))


@pytest.mark.parametrize("tier", ["Free", "Pro", "Max", "Ultra"])
@pytest.mark.parametrize("mode", ["disabled", "manual", "automatic"])
@pytest.mark.parametrize("action", [*sorted(ACTIONS.actions), "unknown"])
def test_policy_matrix(store: AuthorityStore, tier: str, mode: str, action: str) -> None:
    """Проверяет пересечение тарифа и режима через полный путь до журнала."""
    operation = _prepare(store, action, tier, mode)
    expected = "reserved"
    if tier == "Free" or mode == "disabled" or action == "unknown":
        expected = "denied"
    elif mode == "manual" or tier == "Pro":
        expected = "confirmation_required"
    result = PolicyEngine(store, Provider()).evaluate(operation)
    assert result.status == expected
    assert bool(result.reservations) == (expected == "reserved")
    assert store.db.execute("SELECT count(*) FROM limit_reservations").fetchone()[0] == len(result.reservations)
    row = store.db.execute(
        "SELECT payload FROM decision_records WHERE decision_id=%s", (result.decision_id,)
    ).fetchone()
    assert b"confidential" not in row[0]
    assert store._read("decision_records", result.decision_id, row[0])["status"] == expected


def test_registry_and_proactive_modes() -> None:
    """Сохраняет раздельные права на мониторинг и на исполнение."""
    extended = ACTIONS.register("new")
    assert extended.version == 2
    for tier in ("Free", "Pro", "Max", "Ultra"):
        settings = Entitlements("s", 1, EXPIRY, tier, {"new": "manual"})
        assert execution_mode(settings, "new") == "disabled"
        assert execution_mode(settings, "new", extended) == ("disabled" if tier == "Free" else "manual")
        for activity in ("forecasting", "alerting", "monitoring", "proposals"):
            assert permits_activity(settings, activity) == (tier in {"Max", "Ultra"})
        assert permits_activity(settings, "replanning") == (tier == "Ultra")
        assert permits_activity(settings, "requested_planning") == (tier != "Free")


@pytest.mark.parametrize(
    "failure",
    [
        "missing",
        "conflict",
        "stale",
        "unauthenticated",
        "connection",
        "unsupported",
        "off",
        "manual_only",
        "unapproved",
    ],
)
def test_evidence(store: AuthorityStore, failure: str) -> None:
    """Запрещает подмену владения и автоматизацию без данных провайдера или согласованного плана."""
    operation = _prepare(store, "transfer_self", "Max")
    assert PolicyEngine(store).evaluate(operation).status == "denied"
    assert PolicyEngine(store, Provider(failure)).evaluate(operation).status == "denied"


@pytest.mark.parametrize("change", ["version", "limit", "scope", "stop", "revoke"])
def test_distribution_rollback(store: AuthorityStore, change: str) -> None:
    """Не оставляет частичного резерва при отказе на одной части распределения."""
    op = _prepare(store, "balance_distribution")
    first, second = op.legs
    store.issue(
        dict(**SCOPE, **TERMS, action="transfer_self", grant_id="z")
        | {"per_operation": "0.30" if change == "limit" else "1"}
    )
    second = second.model_copy(update={"grant_id": "z"})
    if change == "version":
        second = second.model_copy(update={"entitlement_version": 2})
    if change == "scope":
        second = second.model_copy(update={"risk": "high"})
    if change == "stop":
        store.stop({"stop_id": "s", "action": "balance_distribution"}, active=True)
    if change == "revoke":
        store.revoke("z")
    result = PolicyEngine(store, Provider()).evaluate(op.model_copy(update={"legs": (first, second)}))
    assert result.status == "denied"
    assert store.db.execute("SELECT count(*) FROM limit_reservations").fetchone()[0] == 0


def test_stop_revoke_and_retry(store: AuthorityStore) -> None:
    """Проверяет изоляцию, одноразовое снятие запрета и неизменность исходного запроса."""
    op = _prepare(store)
    engine = PolicyEngine(store, Provider())
    other = AuthorityStore(store.db, CIPHER, "bob")
    assert other.records() == []
    other.stop({"stop_id": "global"}, active=True)
    store.stop({"stop_id": "other", "agent_id": "other"}, active=True)
    assert engine.evaluate(op).status == "reserved"
    assert engine.evaluate(op).status == "reserved"
    changed = op.legs[0].model_copy(update={"amount": "0.5"})
    assert engine.evaluate(op.model_copy(update={"legs": (changed,)})).status == "denied"
    store.stop({"stop_id": "global"}, active=True)
    assert engine.evaluate(op).status == "denied"
    with pytest.raises(AuthorityError):
        store.revoke("stop:global")
    store.stop({"stop_id": "global"}, active=False)
    assert engine.evaluate(op).status == "reserved"
    store.revoke("g")
    store.revoke("g")
    assert engine.evaluate(op).status == "denied"


@pytest.mark.parametrize(("field", "expected"), [("per_operation", 0), ("per_day", 2), ("per_month", 2)])
def test_limit_race(store: AuthorityStore, field: str, expected: int) -> None:
    """Проверяет конкуренцию шести транзакций вплоть до последнего десятичного знака."""
    limits = dict.fromkeys(("per_operation", "per_day", "per_month"), "100")
    limits[field] = "0.10000000" if not expected else "0.20000002"
    store.issue(dict(**SCOPE, **TERMS, action="payment", grant_id="g") | limits)
    barrier = Barrier(6)

    def run(index: int) -> int:
        """Открывает отдельную сессию до старта гонки."""
        with closing(postgres.open_postgres()) as db:
            session = AuthorityStore(db, CIPHER, "alice")
            barrier.wait(timeout=10)
            try:
                assert session.reserve("g", str(index), Decimal("0.10000001")) == "reserved"
                return 1
            except AuthorityError:
                return 0

    with ThreadPoolExecutor(6) as pool:
        assert sum(pool.map(run, range(6))) == expected
    assert store.db.execute("SELECT count(*) FROM limit_reservations").fetchone()[0] == expected


def test_reservation_transitions(store: AuthorityStore) -> None:
    """Учитывает подтверждённый расход и освобождает только отменённый резерв."""
    _prepare(store)
    for key in ("a", "b"):
        assert store.reserve("g", key, "1") == store.reserve("g", key, Decimal("1.00")) == "reserved"
    assert store.finalize("a", committed=True)
    assert not store.finalize("a", committed=True)
    with pytest.raises(AuthorityError):
        store.finalize("a", committed=False)
    with pytest.raises(AuthorityError):
        store.reserve("g", "c", "0.01")
    assert store.finalize("b", committed=False)
    assert not store.finalize("b", committed=False)
    assert store.reserve("g", "b", "1") == "released"
    assert store.reserve("g", "c", "1") == "reserved"


def test_sanitization_and_savepoint(store: AuthorityStore) -> None:
    """Проверяет отсутствие цепочки исключений и сохранность работы вызывающего кода."""
    db = store.db
    db.execute("BEGIN")
    store.issue(dict(**SCOPE, **TERMS, grant_id="g", action="payment"))
    for amount in (True, 0.5, Decimal("NaN"), Decimal("Infinity"), "confidential", "-1", "0"):
        with pytest.raises(AuthorityError) as error:
            store.reserve("g", "key", amount)
        assert error.value.__context__ is error.value.__cause__ is None
        assert "confidential" not in str(error.value)
    with pytest.raises(AuthorityError) as error:
        store.issue({"valid_from": "confidential"})
    assert error.value.__context__ is error.value.__cause__ is None
    assert db.in_transaction and len(store.records()) == 1
    payload = CIPHER.encrypt_bytes(b"confidential", table="authority_grants", row_key="g", client_id="alice")
    db.execute("UPDATE authority_grants SET payload=%s", (payload,))
    with pytest.raises(postgres.OperationalError) as error:
        store.records()
    assert error.value.__context__ is error.value.__cause__ is None
    assert db.in_transaction and db.execute("SELECT 1").fetchone()[0] == 1
    db.rollback()
    assert not store.records()
    db.core_available = False
    with pytest.raises(postgres.OperationalError):
        store.records()


def test_stops_without_grants(store: AuthorityStore) -> None:
    """Применяет остановку к ручному подтверждению даже без полномочия."""
    settings = Entitlements("snapshot", 1, EXPIRY, "Pro", {"payment": "manual"})
    with store.db:
        save_trusted_entitlements(store.db, store.cipher, store.owner, settings)
    guard = EntitlementGuard("runtime", store.cipher)
    stop = dict(stop_id="pause", action="payment", agent_id="bank")
    store.stop(stop, active=True)
    store.check_stops(action="transfer_self")
    store.check_stops(action="payment", agent_id="other")
    with pytest.raises(PermissionError):
        guard.authorize_write_action(store.owner, "test.payment", "bank")
    store.stop(stop, active=False)
    guard.authorize_write_action(store.owner, "test.payment", "bank")


def test_reserve_once_after_revocation(store: AuthorityStore) -> None:
    """Повтор читает прежнее состояние без повторного допуска и сверяет все параметры."""
    _prepare(store)
    assert store.headroom("g") == Decimal("1.00")
    assert store.reserve_once("g", "key", "1", "hash") == ("reserved", True)
    assert store.reserve("g", "other", "0.75") == "reserved"
    assert store.headroom("g") == Decimal("0.25")
    store.revoke("g")
    assert store.reserve_once("g", "key", "1.00", "hash") == ("reserved", False)
    for args in [("other", "key", "1", "hash"), ("g", "key", "2", "hash"), ("g", "key", "1", "other")]:
        with pytest.raises(AuthorityError):
            store.reserve_once(*args)
    with pytest.raises(AuthorityError):
        store.reserve("g", "new", "0.01")


@pytest.mark.parametrize("scenario", ["mixed", "committed", "released"])
def test_policy_reuse_and_atomic_denial(store: AuthorityStore, scenario: str) -> None:
    """Не оставляет новых резервов при смешанном или уже закрытом наборе."""
    op = _prepare(store, "balance_distribution")
    policy = PolicyEngine(store, Provider())
    if scenario == "mixed":
        store.reserve("g", "op:1", "0.80", sha256(op.model_dump_json().encode()).hexdigest())
    else:
        fresh = policy.evaluate(op)
        assert fresh.status == "reserved" and not fresh.reused
        duplicate = policy.evaluate(op)
        assert duplicate.reused and duplicate.reservations == fresh.reservations
        store.finalize("op:1", committed=scenario == "committed")
    assert policy.evaluate(op).status == "denied"
    assert store.db.execute("SELECT count(*) FROM limit_reservations").fetchone()[0] == (
        1 if scenario == "mixed" else 2
    )
