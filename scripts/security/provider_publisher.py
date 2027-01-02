"""Публикует полные подписанные каталоги поставщиков по закрытому сокету без сети."""

from __future__ import annotations

import os
from pathlib import Path
import socket
import time
from uuid import uuid4

from scripts.security.build_provider_catalog import live_commit_providers, managed_tools, writes_enabled
from scripts.security.sign_connector_catalog import (
    catalog_body, load_signer, next_revision, public_half, publish_bytes, read_high_water,
)
from src.common.wire.connector import (
    MAX_WIRE_BYTES, PROVIDER_KINDS, VerifiedCatalog, canonical_json, provider_action, published_revision,
    verify_catalog,
)
from src.common.wire.provider_control import (
    PublishRequest, PublishResponse, recv_frame, send_frame,
)

_INTERVAL = 2
_TTL = 3600
_RENEW = 600
_KINDS = ("browser", "mcp")
_MANAGED_ACTIONS = {
    "tbank_web": {"observe", "navigate", "prepare", "commit"},
    "sber_web": {"observe", "navigate", "prepare", "commit"},
    "alfa_web": {"observe", "navigate", "prepare", "commit"},
    "vtb_web": {"observe", "navigate", "prepare", "commit"},
    "tinvest_mcp": {"accounts", "portfolio"},
}


def _passphrase(path: Path) -> bytes | None:
    """Читает необязательный пароль ключа из отдельного защищённого файла."""
    if not path.exists():
        return None
    raw = path.read_bytes()
    if raw.endswith(b"\n"):
        raw = raw[:-1]
    return raw


def exchange(path: Path, request: PublishRequest) -> PublishResponse:
    """Обменивается одной командой публикации с пользовательским сервером."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(10)
        channel.connect(str(path))
        send_frame(channel, request)
        reply = recv_frame(channel, request)
    if not isinstance(reply, PublishResponse):
        raise ValueError("Ожидался ответ публикации.")
    return reply


def _request(op: str, kind: str, data: dict) -> PublishRequest:
    """Собирает запрос desired или ack с новым идентификатором."""
    return PublishRequest(v=1, id=str(uuid4()), op=op, kind=kind, data=data)


def _read_published(directory: Path, kind: str, public_key: str) -> tuple[VerifiedCatalog | None, int | None]:
    """Читает текущий снимок и его ревизию даже после истечения срока."""
    target = directory / "catalog.json"
    if not target.exists():
        return None, None
    raw = target.read_bytes()
    revision = published_revision(raw, kind, public_key)
    try:
        return verify_catalog(raw, kind, public_key), revision
    except ValueError:
        return None, revision


def _managed(tool) -> bool:
    """Отличает инструмент фиксированной политики от чужой записи каталога."""
    if tool.mcp_method is not None or tool.provider_id not in _MANAGED_ACTIONS:
        return False
    try:
        action = provider_action(tool.provider_id, tool.tool_id, tool.owners[0], tool.connection_id)
    except (ValueError, IndexError):
        return False
    return action in _MANAGED_ACTIONS[tool.provider_id]


def _baseline(state: Path) -> set[str]:
    """Читает необязательный список сохранённых статических инструментов."""
    path = state / "baseline.json"
    if not path.exists():
        return set()
    import json
    body = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(body, list) or any(not isinstance(item, str) for item in body):
        raise ValueError("Повреждён базовый манифест.")
    return set(body)


def _inventory(snapshot: VerifiedCatalog | None, baseline: set[str]) -> list:
    """Сохраняет только явно разрешённые статические записи и отвергает неизвестные."""
    if snapshot is None:
        return []
    preserved = []
    for tool in snapshot.catalog.tools:
        if _managed(tool):
            continue
        if tool.tool_id not in baseline:
            raise ValueError("Неизвестная запись каталога.")
        preserved.append(tool)
    return preserved


def _desired_tools(bindings: list, kind: str, commit_providers: frozenset[str], writes: bool) -> list:
    """Строит инструменты только из текущего желаемого набора и фиксированной политики."""
    triples = []
    for item in bindings:
        if PROVIDER_KINDS[item["provider"]] != kind:
            raise ValueError("Подключение другого вида.")
        triples.append((item["owner"], item["provider"], item["connection"]))
    return managed_tools(triples, commit_providers=commit_providers, writes=writes)


def _same_tools(snapshot: VerifiedCatalog | None, tools: list) -> bool:
    """Сравнивает набор инструментов без учёта ревизии и срока."""
    if snapshot is None:
        return False
    current = [tool.model_dump(exclude_defaults=True) for tool in snapshot.catalog.tools]
    wanted = [tool.model_dump(exclude_defaults=True) for tool in tools]
    return current == wanted


def publish_kind(
    kind: str, *, sock: Path, key_file: Path, public_key: str, directory: Path, state: Path,
    signer, commit_providers: frozenset[str], writes: bool, now: int | None = None,
    rebuild: bool = False,
) -> dict | None:
    """Сверяет один канал, публикует полный снимок и подтверждает эпоху."""
    read_high_water(state, kind, public_key)
    desired = exchange(sock, _request("desired", kind, {}))
    if not desired.ok or desired.data is None:
        raise ValueError("Желаемый набор недоступен.")
    epoch = desired.data["epoch"]
    bindings = desired.data["bindings"]
    tools = _desired_tools(bindings, kind, commit_providers, writes)
    current, published = _read_published(directory, kind, public_key)
    tools = _inventory(current, _baseline(state)) + tools
    if len(tools) > 256:
        raise ValueError("Превышен размер каталога.")
    clock = int(time.time() if now is None else now)
    renew = current is None or current.catalog.expires_at - clock <= _RENEW
    identical = _same_tools(current, tools) and not renew and not rebuild
    if identical and current is not None:
        verified = current
    else:
        revision = next_revision(state, kind, public_key, published)
        expires = clock + _TTL
        body = catalog_body(kind, revision, expires, tools)
        raw = canonical_json(body)
        if len(raw) > MAX_WIRE_BYTES:
            raise ValueError("Превышен размер каталога.")
        verified = publish_bytes(
            raw, key_file, directory, kind, public_key, state=state, signer=signer,
        )
    ack = exchange(sock, _request("ack", kind, {
        "epoch": epoch, "revision": verified.catalog.revision,
        "digest": verified.digest, "expires_at": verified.catalog.expires_at,
    }))
    if ack.ok and ack.data and ack.data.get("accepted") is True:
        return {"revision": verified.catalog.revision, "digest": verified.digest, "epoch": epoch}
    if identical:
        return publish_kind(
            kind, sock=sock, key_file=key_file, public_key=public_key, directory=directory, state=state,
            signer=signer, commit_providers=commit_providers, writes=writes, now=now, rebuild=True,
        )
    return None


def reconcile(config: dict) -> None:
    """Публикует browser и mcp независимо друг от друга."""
    shared = {key: value for key, value in config.items() if key != "directories"}
    for kind in _KINDS:
        try:
            result = publish_kind(kind, directory=config["directories"][kind], **shared)
            if result is None:
                publish_kind(kind, directory=config["directories"][kind], **shared)
        except (OSError, ValueError, TimeoutError):
            continue


def load_config() -> dict:
    """Собирает пути издателя и сверяет открытую половину ключа."""
    key_file = Path(os.environ.get("PUBLISHER_KEY_FILE", "/app/publisher/key.pem"))
    passphrase = Path(os.environ.get("PUBLISHER_PASSPHRASE_FILE", "/app/publisher/passphrase"))
    state = Path(os.environ.get("PUBLISHER_STATE_DIR", "/app/publisher/state"))
    public_key = os.environ["AGENT_RUNTIME_CONNECTOR_KEY"]
    signer = load_signer(key_file, _passphrase(passphrase))
    if public_half(signer) != public_key:
        raise ValueError("Открытый ключ не соответствует ключу подписи.")
    state.mkdir(mode=0o700, exist_ok=True)
    return {
        "sock": Path(os.environ.get("PUBLISH_SOCKET", "/app/live/publisher/publish.sock")),
        "key_file": key_file,
        "public_key": public_key,
        "directories": {
            "browser": Path(os.environ.get("BROWSER_CATALOG_DIR", "/app/catalog/browser")),
            "mcp": Path(os.environ.get("MCP_CATALOG_DIR", "/app/catalog/mcp")),
        },
        "state": state,
        "signer": signer,
        "commit_providers": live_commit_providers(),
        "writes": writes_enabled(),
    }


def main() -> None:
    """Опрашивает желаемый набор при старте и каждые две секунды."""
    config = load_config()
    while True:
        reconcile(config)
        time.sleep(_INTERVAL)


if __name__ == "__main__":
    main()
