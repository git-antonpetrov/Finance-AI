"""Задаёт фиксированные адреса связи ядра с локальным мостом Unix-сокетов."""

import os
from pathlib import Path

HOST = "127.0.0.1"
API_PORT = 17000
CONNECTOR_PORTS = {"api": 17001, "mcp": 17002, "browser": 17003, "sandbox": 17004}
USER_ISSUE_PORT = 17005
USER_CHECK_PORT = 17006
USER_ISSUE_SOCKET = Path("/app/user-issue/issue.sock")
USER_CHECK_SOCKET = Path("/app/user-check/check.sock")


def uses_loopback() -> bool:
    """Выбирает транспорт по конфигурации процесса и отклоняет неизвестный режим."""
    transport = os.getenv("AGENT_RUNTIME_TRANSPORT", "uds")
    if transport not in {"uds", "loopback"}:
        raise ValueError("AGENT_RUNTIME_TRANSPORT принимает только uds или loopback.")
    return transport == "loopback"
