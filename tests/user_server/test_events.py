"""Проверяет привязку источника и доставку на рабочем маршруте ядра."""

from base64 import b64encode
import time
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest
from test_postgres import database, mobile_chain, service  # noqa: F401

from src.user_server import connections, entitlements, events, operator, storage


def test_authenticated_event_delivery(mobile_chain: tuple) -> None:  # noqa: F811
    """Проверяет отказы до отправки, повтор после сбоя, конфликт и отзыв подключения."""
    client, private, (first, second) = mobile_chain
    owners = [UUID(client.get("/user/v1/profile", headers=h).json()["subject"]) for h in (first, second)]
    owner, other = owners
    call = private.portal.call
    settings = private.app.state.settings
    store = storage.UserStore(private.app.state.user_store.pool, settings)
    key = Ed25519PrivateKey.generate()
    public = b64encode(key.public_key().public_bytes_raw()).decode()
    source = {"provider": "demo", "connection_id": "test-1"}
    params = {"subject": str(owner), **source, "public_key": public}
    assert call(operator.execute, store, "bind", params)
    with pytest.raises(ValueError):
        call(operator.execute, store, "bind", {**params, "subject": str(other)})

    def signed(subject: UUID = owner, age: int = 0, value: float = 1.0) -> dict:
        """Подписывает синтетический сигнал независимо от кода проверки."""
        event = {**source, "event_id": "event-1", "topic": "balance", "value": value}
        payload = {"event": event, "subject": str(subject), "issued_at": int(time.time()) - age}
        signature = key.sign(b"finance-ai:event:v1:" + connections.canonical(payload))
        return {**payload, "signature": b64encode(signature).decode()}

    with pytest.raises(ValueError):
        call(events.ingest, store, signed(other))
    with pytest.raises(ValueError):
        call(events.ingest, store, signed(age=360))
    with pytest.raises(InvalidSignature):
        call(events.ingest, store, {**signed(), "signature": signed(value=2.0)["signature"]})
    assert call(store.pool.fetchval, "SELECT count(*) FROM outbox WHERE kind='event'") == 0
    envelope = signed()
    rid = call(events.ingest, store, envelope)
    assert call(events.ingest, store, envelope) == rid
    with pytest.raises(ValueError):
        call(events.ingest, store, signed(value=3.0))
    assert call(operator.execute, store, "event", envelope)
    assert call(store.pool.fetchval, "SELECT completed_at FROM outbox WHERE request_id=$1", rid)
    assert call(operator.execute, store, "unbind", {"subject": str(owner), **source})
    with pytest.raises(ValueError):
        call(events.ingest, store, envelope)
    with pytest.raises(ValueError):
        call(operator.execute, store, "bind", params)
    assert call(entitlements.deliver, store, settings, rid)
