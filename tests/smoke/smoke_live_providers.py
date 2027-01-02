"""Проверяет локальную публикацию, отзыв и допуск через UDS без внешней сети (Linux, UID 10001)."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import time

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests/connectors")]

import test_provider_publisher as publisher  # noqa: E402
import test_tinvest_driver as broker  # noqa: E402
from src.common.wire.connector import verify_catalog  # noqa: E402
from src.connectors.browser.banks import ORIGINS  # noqa: E402
from src.connectors.mcp.tinvest_driver import exchange, serve_probe  # noqa: E402


def _wait(path: Path, process: subprocess.Popen | None = None) -> None:
    """Ждёт привязки сокета, отклоняет преждевременный выход и неверные права."""
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if path.is_socket() and path.stat().st_mode & 0o777 == 0o600 and path.stat().st_uid == 10001:
            return
        if process and process.poll() is not None:
            raise RuntimeError(f"Процесс завершился до создания {path.name}")
        time.sleep(0.02)
    raise TimeoutError(path.name)


def _start(stack: ExitStack, module: str, path: Path, env: dict, *args: str) -> None:
    """Запускает настоящий процесс и останавливает его до удаления временных файлов."""
    process = stack.enter_context(subprocess.Popen(
        [sys.executable, "-m", "src.connectors." + module, *args], cwd=ROOT,
        env={**env, "PYTHONDONTWRITEBYTECODE": "1", "PATH": os.environ["PATH"]},
    ))
    stack.callback(process.terminate)
    _wait(path, process)


def _run(root: Path, stack: ExitStack) -> None:
    """Использует имитации пользовательского сервера и внешнего MCP на границах процессов."""
    config, server, public = publisher._setup(root)
    stack.callback(server.close)
    check = broker._Check(root / "check.sock")
    stack.callback(check.close)
    tokens = broker._private(root / "tokens")
    probe = root / "probe.sock"
    threading.Thread(
        target=serve_probe, args=(probe, tokens, ssl.create_default_context()),
        kwargs={"check_socket": check.path, "transport": httpx.MockTransport(broker._broker_handler())},
        daemon=True,
    ).start()
    _wait(probe)
    control = root / "control.sock"
    _start(stack, "mcp.token_store", control, {
        "TINVEST_TOKEN_DIR": str(tokens), "PROVIDER_CHECK_SOCKET": str(check.path),
        "TINVEST_PROBE_SOCKET": str(probe), "TINVEST_CONTROL_SOCKET": str(control),
    })
    assert exchange(control, broker._control("install", {"token": broker._TOKEN})).ok
    assert exchange(control, broker._control("probe", {})).data["state"] == "ready"
    clients = {}
    for kind in ("browser", "mcp"):
        path = root / f"{kind}.sock"
        catalog = config["directories"][kind] / "catalog.json"
        env = {"CONNECTOR_SOCKET": str(path), "CONNECTOR_KIND": kind, "AGENT_RUNTIME_CONNECTOR_KEY": public,
               "CONNECTOR_CATALOG": str(catalog), "CONNECTOR_BROWSER_ORIGINS": json.dumps(ORIGINS)}
        _start(stack, "service", path, env)
        clients[kind] = stack.enter_context(httpx.Client(
            transport=httpx.HTTPTransport(uds=str(path), retries=3), base_url="http://localhost",
        ))
        for provider in (ORIGINS if kind == "browser" else ("tinvest_mcp",)):
            driver = root / f"{provider}.sock"
            settings = dict(env, CONNECTOR_SOCKET=str(driver), CONNECTOR_KIND=provider)
            if kind == "browser":
                channel = root / f"{provider}-control.sock"
                settings.update(BROWSER_CONTROL_SOCKET=str(channel), BROWSER_CHECK_SOCKET=str(check.path))
                _start(stack, "browser.bank_driver", driver, settings, provider)
                _wait(channel)
            else:
                settings.update(PROVIDER_CHECK_SOCKET=str(check.path), TINVEST_TOKEN_DIR=str(tokens))
                _start(stack, "mcp.tinvest_driver", driver, settings)
            with httpx.Client(transport=httpx.HTTPTransport(uds=str(driver), retries=3)) as client:
                assert client.get("http://localhost/health").json() == {"kind": provider, "status": "ok"}
    for active in (False, True, False):
        for kind, client in clients.items():
            server.epoch[kind] += 1
            provider = "tbank_web" if kind == "browser" else "tinvest_mcp"
            server.bindings[kind] = [publisher._binding(broker._OWNER, provider, broker._LINK)] if active else []
            ack = publisher._publish(config, kind)
            raw = client.get("/v1/list_tools").raise_for_status().content
            snapshot = verify_catalog(raw, kind, public)
            assert ack and snapshot.digest == ack["digest"] and bool(snapshot.catalog.tools) == active
    assert exchange(control, broker._control("purge", {})).ok
    assert not list(tokens.glob("*.token"))


if __name__ == "__main__":
    if os.getuid() != 10001 or not __debug__:
        sys.exit("Запустите без -O в изолированном контейнере с UID 10001")
    with TemporaryDirectory() as directory, ExitStack() as resources:
        _run(Path(directory), resources)
    print("PASS: private sockets, token install/probe/purge, five driver health checks, signed catalogs and withdrawal")
