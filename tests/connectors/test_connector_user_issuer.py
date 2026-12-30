"""Проверяет независимую проверку отзыва в двух процессах перед передачей команды."""

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
import socketserver
from threading import Thread
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import pytest

from src.agent_runtime.shared import transport
from src.agent_runtime.tools.connectors.gateway import ExternalDenied, ExternalGateway
from src.common.wire.connector import DelegationProof, canonical_json, decode_json
from src.common.wire.user_issuer import Check, frame
from src.connectors import service
from tests.connectors.test_connectors import _delegate, _public, _publish


@contextmanager
def _respond(path: Path, reply: bytes) -> Iterator[list[Check]]:
    """Отвечает на запросы проверки через настоящий сокет от имени тестового издателя."""
    calls = []

    class Handler(socketserver.StreamRequestHandler):
        """Записывает привязку проверяемой операции."""

        def handle(self) -> None:
            """Разбирает ровно один кадр с сетевой длиной."""
            size = int.from_bytes(self.rfile.read(4), "big")
            calls.append(Check.model_validate(decode_json(self.rfile.read(size))))
            self.wfile.write(reply)

    with socketserver.UnixStreamServer(str(path), Handler) as server:
        path.chmod(0o600)
        thread = Thread(target=server.serve_forever, args=(0.02,))
        thread.start()
        try:
            yield calls
        finally:
            server.shutdown()
            thread.join(timeout=2)
            assert not thread.is_alive()


@pytest.mark.parametrize("reply", [
    frame({"active": False}), frame({"active": 1}), frame({"active": True, "other": False}),
    frame({"active": True})[:-1], (524289).to_bytes(4, "big"), b"",
])
def test_both_reject_unverified_grant(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reply: bytes) -> None:
    """Проверяет запрет отправки и запрет вызова драйвера при отказе или сбое издателя."""
    catalog, proof = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    path, check = tmp_path / "catalog", tmp_path / "check"
    tmp_path.chmod(0o700)
    data = _delegate(_publish(path, catalog, "api", protocol=2, effect="write"), proof)
    signed = DelegationProof.model_validate(data["authorization"]["proof"])
    monkeypatch.setattr(transport, "USER_CHECK_SOCKET", check)
    monkeypatch.setattr(service, "_CHECK_SOCKET", check)
    monkeypatch.setenv("AGENT_RUNTIME_ISSUER_KEY", _public(Ed25519PrivateKey.generate()))
    monkeypatch.setenv("AGENT_RUNTIME_CONNECTOR_KEY", _public(catalog))
    monkeypatch.setenv("AGENT_RUNTIME_PROOF_KEY", _public(proof))
    monkeypatch.setenv("AGENT_RUNTIME_CONNECTOR_WRITES", "true")
    monkeypatch.setenv("CONNECTOR_KIND", "api")
    monkeypatch.setenv("CONNECTOR_CATALOG", str(path))
    gateway = ExternalGateway.from_env()

    def exchange(kind: str, method: str, body: bytes | None = None) -> bytes:
        """Предоставляет каталог без возможности отправить команду."""
        assert method == "list_tools" and body is None
        if kind != "api":
            raise FileNotFoundError
        return path.read_bytes()

    with patch.object(service, "serve") as serve:
        service.main()
    with (
        _respond(check, reply) as calls,
        patch.object(gateway, "_exchange", side_effect=exchange),
        patch.object(service, "call_driver") as driver,
        TestClient(serve.call_args.args[0]) as client,
    ):
        tool = gateway.available("owner")[data["tool_id"]]
        with pytest.raises(ExternalDenied):
            gateway.call(tool, client_id="owner", arguments=data["arguments"], operation_id="ticket", proof=signed)
        assert len(calls) == 1
        assert client.post("/v1/execute", content=canonical_json(data)).status_code == 403
        assert [item.claims for item in calls] == [signed.claims, signed.claims]
        driver.assert_not_called()
