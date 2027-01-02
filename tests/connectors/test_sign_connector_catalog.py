"""Проверяет публикацию каталога с отдельным ключом и сохранение прежней версии при ошибках."""

import base64
import json
from pathlib import Path
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
import pytest

from scripts.security.build_provider_catalog import declarations, main, managed_bundle, mapped_method
from scripts.security.sign_connector_catalog import publish_catalog
from src.common.wire.connector import verify_catalog
import os


def test_publish_catalog(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Подписывает отзыв каталога и исключает замену при недопустимом вводе или неверном ключе."""
    signer = Ed25519PrivateKey.generate()
    key_file = tmp_path / "authority.pem"
    key_file.write_bytes(signer.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    public = base64.b64encode(signer.public_key().public_bytes_raw()).decode()
    directory = tmp_path / "api"
    directory.mkdir()
    target = directory / "catalog.json"
    source = tmp_path / "approved.json"
    body = dict(protocol=1, kind="api", revision=5, expires_at=int(time.time()) + 300, tools=[])
    source.write_text(json.dumps(body))
    digest = publish_catalog(source, key_file, directory, "api", public)
    original = target.read_bytes()
    verified = verify_catalog(original, "api", public)
    assert digest == verified.digest and verified.catalog.revision == 5
    other = base64.b64encode(Ed25519PrivateKey.generate().public_key().public_bytes_raw()).decode()
    for kind, pin in (("mcp", public), ("api", other)):
        with pytest.raises(ValueError):
            publish_catalog(source, key_file, directory, kind, pin)
    for raw in ('{"kind":"api","kind":"mcp"}', json.dumps(dict(body, expires_at=1))):
        source.write_text(raw)
        with pytest.raises(ValueError):
            publish_catalog(source, key_file, directory, "api", public)
    published = {path.name for path in directory.iterdir()}
    assert "catalog.json" in published and target.read_bytes() == original
    for revision in (4, 5):
        source.write_text(json.dumps(dict(body, revision=revision, expires_at=body["expires_at"] + 1)))
        with pytest.raises(ValueError, match="ревизия"):
            publish_catalog(source, key_file, directory, "api", public)
        assert target.read_bytes() == original
    monkeypatch.setattr(time, "time", lambda: body["expires_at"] + 10)
    source.write_text(json.dumps(dict(body, revision=4, expires_at=body["expires_at"] + 60)))
    with pytest.raises(ValueError, match="ревизия"):
        publish_catalog(source, key_file, directory, "api", public)
    source.write_text(json.dumps(dict(body, revision=6, expires_at=body["expires_at"] + 60)))
    lock = directory / ".publish.lock"
    if os.name == "posix":
        import fcntl
        descriptor = os.open(lock, os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            with pytest.raises(FileExistsError):
                publish_catalog(source, key_file, directory, "api", public)
            assert target.read_bytes() == original
        finally:
            os.close(descriptor)
    else:
        lock.mkdir()
        with pytest.raises(FileExistsError):
            publish_catalog(source, key_file, directory, "api", public)
        assert target.read_bytes() == original and lock.is_dir()
        lock.rmdir()
    publish_catalog(source, key_file, directory, "api", public)
    assert verify_catalog(target.read_bytes(), "api", public).catalog.revision == 6
    upgraded = dict(body, protocol=2, revision=7, expires_at=body["expires_at"] + 60)
    source.write_text(json.dumps(upgraded))
    publish_catalog(source, key_file, directory, "api", public)
    signed_v2 = target.read_bytes()
    assert verify_catalog(signed_v2, "api", public).catalog.protocol == 2
    source.write_text(json.dumps(dict(upgraded, protocol=1, revision=8)))
    with pytest.raises(ValueError, match="понижение"):
        publish_catalog(source, key_file, directory, "api", public)
    assert target.read_bytes() == signed_v2


@pytest.mark.parametrize(("provider", "actions"), [
    ("sber_web", ["observe", "navigate", "commit"]),
    ("digital_demo", ["run_program"]),
])
def test_optional_actions(provider: str, actions: list[str]) -> None:
    """Сохраняет прежний набор чтения до явного выбора дополнительных возможностей."""
    legacy = declarations("alice", provider, "one")
    assert len(legacy) == 1 and legacy[0].effect == "read"
    for action in actions:
        tool, = declarations("alice", provider, "one", action=action)
        assert tool.tool_id.split(".")[1] == action
        assert (tool.effect == "write") == tool.supports_status == (action == "commit")
    with pytest.raises(ValueError):
        declarations("alice", provider, "one", action="unclassified")


def test_build_mapped_catalog(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsysbinary: pytest.CaptureFixture[bytes],
) -> None:
    """Сверяет привязку произвольного метода после сборки, подписи и чтения каталога."""
    schema = {"type": "object", "properties": {"mode": {"type": "integer"}}, "additionalProperties": False}
    mapping = dict(name="Schedule.Change", input_schema=schema, output_schema=schema, effect="write",
                   supports_status=True, supports_cancel=True, description="Изменить расписание")
    path = tmp_path / "method.json"
    path.write_text(json.dumps(mapping))
    argv = ["builder", "mcp", "--revision", "1", "--expires-at", str(int(time.time()) + 600),
            "--mcp-method", "alice", "one", str(path)]
    monkeypatch.setattr(sys, "argv", argv)
    main()
    source = tmp_path / "unsigned.json"
    source.write_bytes(capsysbinary.readouterr().out)
    signer = Ed25519PrivateKey.generate()
    key = tmp_path / "authority.pem"
    key.write_bytes(signer.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    public = base64.b64encode(signer.public_key().public_bytes_raw()).decode()
    directory = tmp_path / "mcp"
    directory.mkdir()
    publish_catalog(source, key, directory, "mcp", public)
    tool, = verify_catalog((directory / "catalog.json").read_bytes(), "mcp", public).catalog.tools
    assert tool == mapped_method("alice", "one", mapping)
    assert tool.tool_id.startswith("tinvest_mcp.m_") and tool.mcp_method.name == mapping["name"]
    assert tool.input_schema["properties"] == {"arg_mode": {"type": "integer"}}
    for change in ({"effect": "unknown"}, {"owner": "mallory"}, {"supports_status": False}):
        path.write_text(json.dumps(mapping | change))
        with pytest.raises(SystemExit) as error:
            main()
        assert error.value.code == 2 and not capsysbinary.readouterr().out
    monkeypatch.setattr(sys, "argv", argv + ["--revoke-all"])
    with pytest.raises(SystemExit):
        main()


def test_managed_bundle_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Собирает управляемый набор без CLI-умолчаний и включает запись только по allowlist."""
    monkeypatch.delenv("LIVE_COMMIT_PROVIDERS", raising=False)
    monkeypatch.setenv("AGENT_RUNTIME_CONNECTOR_WRITES", "false")
    browser = managed_bundle("alice", "sber_web", "one")
    assert [tool.tool_id.split(".")[1] for tool in browser] == ["observe", "navigate", "prepare"]
    mcp = managed_bundle("alice", "tinvest_mcp", "one")
    assert [tool.tool_id.split(".")[1] for tool in mcp] == ["accounts", "portfolio"]
    monkeypatch.setenv("LIVE_COMMIT_PROVIDERS", "sber_web")
    monkeypatch.setenv("AGENT_RUNTIME_CONNECTOR_WRITES", "true")
    committed = managed_bundle("alice", "sber_web", "one")
    assert [tool.tool_id.split(".")[1] for tool in committed] == ["observe", "navigate", "prepare", "commit"]
    other = managed_bundle("alice", "vtb_web", "one")
    assert [tool.tool_id.split(".")[1] for tool in other] == ["observe", "navigate", "prepare"]
    from scripts.security.build_provider_catalog import live_commit_providers
    with pytest.raises(ValueError):
        live_commit_providers("sber_web,sber_web")
    with pytest.raises(ValueError):
        live_commit_providers("digital_demo")
