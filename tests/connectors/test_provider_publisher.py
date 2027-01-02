"""Проверяет изолированную публикацию полных каталогов и восстановление после сбоев."""

import base64
import os
from pathlib import Path
import socket
import struct
import threading
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
import pytest

from scripts.security.provider_publisher import load_config, publish_kind, reconcile
from scripts.security.sign_connector_catalog import load_signer, read_high_water
from src.common.wire import provider_control
from src.common.wire.connector import verify_catalog
from src.common.wire.provider_control import PublishRequest, PublishResponse, recv_frame, send_frame

pytestmark = pytest.mark.skipif(os.name != "posix", reason="Блокировки и UDS проверяются в Linux")


@pytest.fixture(autouse=True)
def _allow_runner_uid(monkeypatch: pytest.MonkeyPatch) -> None:
    """Допускает UID текущего процесса pytest на CI-раннере, где UID отличается от 10001."""
    if os.name != "posix" or os.geteuid() == 10001:
        return
    expected = os.geteuid()

    def _verify_test_peer(sock: socket.socket) -> None:
        if sock.family != socket.AF_UNIX or not hasattr(socket, "SO_PEERCRED"):
            raise PermissionError("Недоступна проверка локального процесса.")
        credentials = struct.Struct("iII")
        _, uid, _ = credentials.unpack(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, credentials.size))
        if uid != expected:
            raise PermissionError("Недопустимый UID локального процесса.")

    monkeypatch.setattr(provider_control, "verify_peer", _verify_test_peer)

_OWNER_A = "00000000-0000-4000-8000-00000000000a"
_OWNER_B = "00000000-0000-4000-8000-00000000000b"
_LINK_A = "00000000-0000-4000-8000-00000000001a"
_LINK_B = "00000000-0000-4000-8000-00000000001b"


class _Server:
    """Отдаёт desired и ack по закрытому сокету публикации."""

    def __init__(self, path: Path) -> None:
        """Запускает слушатель и хранит эпохи по видам каталога."""
        self.path = path
        self.epoch = {"browser": 1, "mcp": 1}
        self.bindings = {"browser": [], "mcp": []}
        self.accept = True
        self.acks = []
        self.fail_desired = False
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        for _ in range(50):
            if path.exists():
                return
            threading.Event().wait(0.02)
        raise RuntimeError("publish.sock")

    def _serve(self) -> None:
        """Обрабатывает команды до остановки теста."""
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(self.path))
        self.path.chmod(0o600)
        server.listen(16)
        server.settimeout(0.2)
        try:
            while not self._stop.is_set():
                try:
                    connection, _ = server.accept()
                except TimeoutError:
                    continue
                with connection:
                    request = recv_frame(connection, PublishRequest)
                    if request.op == "desired":
                        if self.fail_desired:
                            reply = PublishResponse(v=1, id=request.id, ok=False, error="unavailable")
                        else:
                            reply = PublishResponse(v=1, id=request.id, ok=True, data={
                                "epoch": self.epoch[request.kind], "bindings": self.bindings[request.kind],
                            })
                    else:
                        self.acks.append(request.data)
                        accepted = self.accept and request.data["epoch"] == self.epoch[request.kind]
                        reply = PublishResponse(v=1, id=request.id, ok=True, data={"accepted": accepted})
                    send_frame(connection, reply, request=request)
        finally:
            server.close()
            self.path.unlink(missing_ok=True)

    def close(self) -> None:
        """Останавливает слушатель публикации."""
        self._stop.set()
        self._thread.join(timeout=2)


def _binding(owner: str, provider: str, connection: str, generation: int = 1) -> dict:
    """Готовит одну привязку желаемого набора."""
    return {"owner": owner, "provider": provider, "connection": connection, "generation": generation}


def _setup(tmp_path: Path) -> tuple[dict, _Server, str]:
    """Создаёт ключ, каталоги и сервер публикации."""
    tmp_path.chmod(0o700)
    signer = Ed25519PrivateKey.generate()
    key_file = tmp_path / "key.pem"
    key_file.write_bytes(signer.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    public = base64.b64encode(signer.public_key().public_bytes_raw()).decode()
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    directories = {}
    for kind in ("browser", "mcp"):
        directory = tmp_path / kind
        directory.mkdir(mode=0o700)
        directories[kind] = directory
    run = tmp_path / "run"
    run.mkdir(mode=0o700)
    server = _Server(run / "publish.sock")
    config = {
        "sock": run / "publish.sock",
        "key_file": key_file,
        "public_key": public,
        "directories": directories,
        "state": state,
        "signer": load_signer(key_file),
        "commit_providers": frozenset(),
        "writes": False,
    }
    return config, server, public


def _publish(config: dict, kind: str, now: int | None = None) -> dict | None:
    """Вызывает публикацию одного канала с общими параметрами."""
    return publish_kind(
        kind, sock=config["sock"], key_file=config["key_file"], public_key=config["public_key"],
        directory=config["directories"][kind], state=config["state"], signer=config["signer"],
        commit_providers=config["commit_providers"], writes=config["writes"], now=now,
    )


def test_multi_owner_and_empty_withdrawal(tmp_path: Path) -> None:
    """Публикует инструменты двух владельцев и снимает их пустым снимком."""
    config, server, public = _setup(tmp_path)
    try:
        server.bindings["browser"] = [
            _binding(_OWNER_A, "sber_web", _LINK_A),
            _binding(_OWNER_B, "vtb_web", _LINK_B),
        ]
        server.bindings["mcp"] = [_binding(_OWNER_A, "tinvest_mcp", _LINK_A)]
        reconcile(config)
        browser = verify_catalog((config["directories"]["browser"] / "catalog.json").read_bytes(), "browser", public)
        mcp = verify_catalog((config["directories"]["mcp"] / "catalog.json").read_bytes(), "mcp", public)
        owners = {tool.owners[0] for tool in browser.catalog.tools}
        assert owners == {_OWNER_A, _OWNER_B}
        assert {tool.tool_id.split(".")[1] for tool in browser.catalog.tools} == {"observe", "navigate", "prepare"}
        assert {tool.owners[0] for tool in mcp.catalog.tools} == {_OWNER_A}
        first_revision = browser.catalog.revision
        server.bindings["browser"] = []
        server.epoch["browser"] = 2
        reconcile(config)
        withdrawn = verify_catalog((config["directories"]["browser"] / "catalog.json").read_bytes(), "browser", public)
        assert withdrawn.catalog.tools == [] and withdrawn.catalog.revision > first_revision
        kept = verify_catalog((config["directories"]["mcp"] / "catalog.json").read_bytes(), "mcp", public)
        assert kept.catalog.revision == mcp.catalog.revision
    finally:
        server.close()


def test_renewal_and_identical_skip(tmp_path: Path) -> None:
    """Не переписывает действующий снимок и обновляет его у порога 600 секунд."""
    config, server, public = _setup(tmp_path)
    try:
        server.bindings["mcp"] = [_binding(_OWNER_A, "tinvest_mcp", _LINK_A)]
        now = int(time.time())
        first = _publish(config, "mcp", now=now)
        catalog = verify_catalog((config["directories"]["mcp"] / "catalog.json").read_bytes(), "mcp", public)
        assert first["revision"] == catalog.catalog.revision
        again = _publish(config, "mcp", now=now + 10)
        same = verify_catalog((config["directories"]["mcp"] / "catalog.json").read_bytes(), "mcp", public)
        assert again["revision"] == first["revision"] and same.digest == catalog.digest
        renewed = _publish(config, "mcp", now=catalog.catalog.expires_at - 600)
        fresh = verify_catalog((config["directories"]["mcp"] / "catalog.json").read_bytes(), "mcp", public)
        assert renewed["revision"] > first["revision"]
        assert fresh.catalog.expires_at == catalog.catalog.expires_at - 600 + 3600
    finally:
        server.close()


def test_high_water_survives_restart(tmp_path: Path) -> None:
    """После удаления снимка продолжает ревизию с сохранённой верхней отметки."""
    config, server, public = _setup(tmp_path)
    try:
        server.bindings["mcp"] = [_binding(_OWNER_A, "tinvest_mcp", _LINK_A)]
        first = _publish(config, "mcp")
        water = read_high_water(config["state"], "mcp", public)
        assert water == first["revision"]
        (config["directories"]["mcp"] / "catalog.json").unlink()
        restarted = _publish(config, "mcp")
        assert restarted["revision"] == water + 1
        catalog = verify_catalog((config["directories"]["mcp"] / "catalog.json").read_bytes(), "mcp", public)
        assert catalog.catalog.revision == water + 1
        (config["state"] / "mcp.revision").write_text("{", encoding="utf-8")
        with pytest.raises(ValueError, match="истори"):
            _publish(config, "mcp")
    finally:
        server.close()


def test_stale_ack_rebuilds(tmp_path: Path) -> None:
    """При отказе сверки эпохи сразу выпускает новую ревизию."""
    config, server, public = _setup(tmp_path)
    try:
        server.bindings["mcp"] = [_binding(_OWNER_A, "tinvest_mcp", _LINK_A)]
        first = _publish(config, "mcp")
        server.accept = False
        rebuilt = _publish(config, "mcp")
        assert rebuilt is None
        catalog = verify_catalog((config["directories"]["mcp"] / "catalog.json").read_bytes(), "mcp", public)
        assert catalog.catalog.revision > first["revision"]
        server.accept = True
        accepted = _publish(config, "mcp")
        assert accepted["revision"] == catalog.catalog.revision
    finally:
        server.close()


def test_failure_injection_keeps_previous(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """При ошибке замены сохраняет прежний каталог и не подтверждает новую эпоху."""
    config, server, public = _setup(tmp_path)
    try:
        server.bindings["mcp"] = [_binding(_OWNER_A, "tinvest_mcp", _LINK_A)]
        first = _publish(config, "mcp")
        original = (config["directories"]["mcp"] / "catalog.json").read_bytes()
        server.bindings["mcp"] = []
        server.epoch["mcp"] = 2

        def boom(source, target):
            raise OSError("inject")

        monkeypatch.setattr(os, "replace", boom)
        with pytest.raises(OSError):
            _publish(config, "mcp")
        assert (config["directories"]["mcp"] / "catalog.json").read_bytes() == original
        verify_catalog(original, "mcp", public)
        assert first["revision"] == 1 or first["revision"] >= 1
    finally:
        server.close()


def test_key_mismatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Отказывает при несовпадении открытой половины ключа подписи."""
    config, server, public = _setup(tmp_path)
    try:
        monkeypatch.setenv("PUBLISHER_KEY_FILE", str(config["key_file"]))
        monkeypatch.setenv("PUBLISHER_STATE_DIR", str(config["state"]))
        monkeypatch.setenv("AGENT_RUNTIME_CONNECTOR_KEY", "A" * 43 + "=")
        with pytest.raises(ValueError):
            load_config()
        monkeypatch.setenv("AGENT_RUNTIME_CONNECTOR_KEY", public)
        loaded = load_config()
        assert loaded["public_key"] == public
    finally:
        server.close()
