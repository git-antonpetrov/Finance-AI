"""Проверяет ограничения нативного моста между UDS и процессом Gramine."""

import asyncio
import hashlib
import os
from pathlib import Path
import socket
import stat
import struct
import sys
import tomllib

import pytest
import yaml

from src.agent_runtime.api import healthcheck as probe
from src.agent_runtime.enclave import bridge


def test_health_manifest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Сверяет объявленные каналы и обнаруживает изменение даже в списке доверенных файлов."""
    template = Path(bridge.__file__).with_name("runtime.manifest").read_bytes()
    config = tomllib.loads(template.decode())
    assert config["loader"]["env"]["AGENT_RUNTIME_PROOF_KEY"] == {"passthrough": True}
    assert not any(mount["path"].startswith("/app/user-") for mount in config["fs"]["mounts"])
    manifest = tmp_path / "runtime.manifest"
    start = tmp_path / "start"
    monkeypatch.setattr(probe, "_MANIFEST", manifest)
    monkeypatch.setattr(probe, "_START_HASH", start)
    monkeypatch.setenv("VERTEX_LOCATION", "global")
    manifest.write_bytes(template + b"\nsgx.trusted_files = []\n")
    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    start.write_text(digest, encoding="ascii")
    assert probe._manifest_report() == {
        "verified": True, "sha256": digest,
        "connections": [
            "postgres-db:5432", "admin-server.internal:443", "oauth2.googleapis.com:443",
            "aiplatform.googleapis.com:443", "127.0.0.1:17000", "127.0.0.1:17001",
            "127.0.0.1:17002", "127.0.0.1:17003", "127.0.0.1:17004",
            "127.0.0.1:17005", "127.0.0.1:17006",
        ],
    }
    monkeypatch.setenv("VERTEX_LOCATION", "us-east1")
    assert "us-east1-aiplatform.googleapis.com:443" in probe._manifest_report()["connections"]
    manifest.write_bytes(template + b"\nsgx.trusted_files = [\"file:/tmp\"]\n")
    assert probe._manifest_report() == {"verified": False}
    manifest.write_bytes(template.replace(b"postgres-db:5432", b"unexpected:5432"))
    start.write_text(hashlib.sha256(manifest.read_bytes()).hexdigest(), encoding="ascii")
    with pytest.raises(ValueError, match="Неизвестный канал"):
        probe._manifest_report()
    manifest.write_bytes(template.replace(b" 127.0.0.1:17006", b""))
    start.write_text(hashlib.sha256(manifest.read_bytes()).hexdigest(), encoding="ascii")
    with pytest.raises(ValueError, match="неполный набор"):
        probe._manifest_report()


def test_compose_bounds_gramine() -> None:
    """Фиксирует закрытый контур и ограничения процесса с нестандартным профилем seccomp."""
    path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    runtime = yaml.safe_load(path.read_bytes())["services"]["agent-runtime"]
    assert runtime["platform"] == "linux/amd64"
    assert runtime["init"] is True and runtime["read_only"] is True
    assert runtime["security_opt"] == ["no-new-privileges:true", "seccomp=./src/agent_runtime/enclave/seccomp.json"]
    assert runtime["cap_drop"] == ["ALL"]
    assert runtime["user"] == "10001:10001"
    assert runtime["cpus"] == 2.0 and runtime["mem_limit"] == "2048m" and runtime["pids_limit"] == 100
    assert runtime["deploy"]["resources"]["limits"] == {"cpus": "2.0", "memory": "2048M", "pids": 100}
    assert not {"privileged", "ports", "cap_add", "network_mode", "command", "entrypoint"}.intersection(runtime)
    assert runtime["healthcheck"]["test"] == ["CMD", "python", "/app/src/agent_runtime/api/healthcheck.py"]


def test_knowledge_driver_isolation() -> None:
    """Ядру доступен сокет API, а секреты и каналы драйверов остаются за мостом."""
    path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    services = yaml.safe_load(path.read_bytes())["services"]
    runtime = services["agent-runtime"]
    volumes = {mount.split(":")[0] for mount in runtime["volumes"]}
    assert "connector_api_socket:/app/connectors/api:ro" in runtime["volumes"]
    assert "agent_runtime_rag_certs:/app/certs:ro" in runtime["volumes"]
    assert "TAVILY_API_KEY" not in {item.split("=")[0] for item in runtime["environment"]}
    for name in ("rag-connector", "tavily-driver"):
        driver = services[name]
        assert volumes.isdisjoint(mount.split(":")[0] for mount in driver["volumes"])
        assert set(runtime["networks"]).isdisjoint(driver["networks"])


@pytest.mark.skipif(sys.platform != "linux", reason="Проверка реальных UID и режимов Linux.")
def test_key_preflight(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет права ключей до запуска виртуальной файловой системы LibOS."""
    root = tmp_path / "private"
    root.mkdir(mode=0o700)
    keys = root / "jobs-key"
    keys.mkdir(mode=0o700)
    monkeypatch.setattr(bridge, "_KEYS", keys)
    monkeypatch.setattr(bridge, "_API", root / "runtime.sock")
    key = keys / "jobs.key"
    key.touch(mode=0o600)
    bridge._preflight()
    key.chmod(0o640)
    with pytest.raises(PermissionError):
        bridge._preflight()
    key.chmod(0o600)
    (keys / "privacy.key").symlink_to(key)
    with pytest.raises(PermissionError):
        bridge._preflight()


@pytest.mark.skipif(sys.platform != "linux", reason="Требуется SO_PEERCRED в Linux.")
def test_connector_socket_checks(tmp_path: Path) -> None:
    """Запрещает подмену сокета ссылкой, чужого владельца и доступ другим пользователям."""
    path = tmp_path / "tool.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(str(path))
        server.listen()
        path.chmod(0o666)
        with pytest.raises(PermissionError):
            asyncio.run(bridge._connector(path))
        path.chmod(0o600)
        link = tmp_path / "alias"
        link.symlink_to(path)
        with pytest.raises(PermissionError):
            asyncio.run(bridge._connector(link))

        async def connect() -> None:
            """Проверяет успешное открытие до изменения проверяемого владельца."""
            _, writer = await bridge._connector(path)
            writer.close()
            await writer.wait_closed()

        asyncio.run(connect())
        with pytest.MonkeyPatch.context() as patch:
            owner = os.geteuid()
            patch.setattr(os, "geteuid", lambda: owner + 1)
            with pytest.raises(PermissionError):
                bridge._private(path, stat.S_IFSOCK)


@pytest.mark.skipif(sys.platform != "linux", reason="Требуется SO_PEERCRED в Linux.")
@pytest.mark.parametrize("port", [17005, 17006])
def test_issuer_relay(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, port: int) -> None:
    """Передаёт кадр через мост и проверяет отказ при подмене прав, UID или отсутствии сокета."""
    path = tmp_path / bridge._USER_ROUTES[port].name
    monkeypatch.setitem(bridge._USER_ROUTES, port, path)
    payload = b"\x00\x00\x00\x02{}"
    closed = asyncio.Event()

    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Возвращает полученный кадр и закрывает соединение."""
        try:
            if data := await reader.read():
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()
            closed.set()

    async def exercise() -> None:
        """Проверяет реальный транспорт на свободном порту в пределах одного цикла событий."""
        with pytest.raises(FileNotFoundError):
            await bridge._connector(path)
        async with await asyncio.start_unix_server(echo, path):
            path.chmod(0o700)
            with pytest.raises(PermissionError):
                await bridge._connector(path)
            path.chmod(0o600)
            tmp_path.chmod(0o750)
            with pytest.raises(PermissionError):
                await bridge._connector(path)
            tmp_path.chmod(0o700)
            async with await asyncio.start_server(bridge.Relay(path).handle, bridge.HOST, 0) as server:
                reader, writer = await asyncio.open_connection(*server.sockets[0].getsockname())
                try:
                    writer.write(payload)
                    writer.write_eof()
                    assert await asyncio.wait_for(reader.read(), timeout=3) == payload
                finally:
                    writer.close()
                    await writer.wait_closed()
            await asyncio.wait_for(closed.wait(), timeout=3)
            closed.clear()
            original = socket.socket.getsockopt

            def foreign_peer(sock: socket.socket, level: int, option: int, *args: int) -> bytes | int:
                """Подменяет только учётные данные процесса на другом конце реального сокета."""
                if (level, option) == (socket.SOL_SOCKET, socket.SO_PEERCRED):
                    return struct.pack("iII", os.getpid(), os.geteuid() + 1, os.getegid())
                return original(sock, level, option, *args)

            monkeypatch.setattr(socket.socket, "getsockopt", foreign_peer)
            with pytest.raises(PermissionError, match="владелец соединения"):
                await bridge._connector(path)
            await asyncio.wait_for(closed.wait(), timeout=3)

    asyncio.run(exercise())
