"""Проверяет согласованность ролей, права и безопасное обновление профилей."""

import json
import re
import tomllib
from pathlib import Path

import pytest
import yaml

from scripts.agents.sync_agents import ROOT, sync

REVIEWERS = {
    "ui-designer", "ux-designer", "design-reviewer",
    "architect", "plan-reviewer", "bank-auditor", "deploy-auditor", "security-auditor", "code-reviewer",
}
LEADS = {"design-lead", "manager", "strategist", "dev-lead", "qa-lead"}
WRITERS = {
    "backend-developer", "desktop-developer", "enclave-developer", "mobile-developer", "platform-developer", "test-author",
}


def read_markdown(path: Path) -> tuple[dict, str]:
    """Разбирает заголовок и текст профиля средствами YAML."""
    opening, header, body = path.read_text(encoding="utf-8").split("---\n", 2)
    assert not opening
    return yaml.safe_load(header), body.strip()


def test_role_discovery_and_permissions() -> None:
    """Сверяет состав команд, единые тексты и границы прав в трёх средах."""
    assert sync(ROOT) == 0
    manifest = json.loads((ROOT / ".agents/agents.json").read_bytes())
    assert {"path": ".gemini/agents"} in manifest["entries"]
    assert tomllib.loads((ROOT / ".codex/config.toml").read_text(encoding="utf-8"))["agents"]["max_depth"] >= 2
    names = {path.stem for path in (ROOT / ".agents/roles").glob("*.md")}
    assert names == REVIEWERS | LEADS | WRITERS
    for name in names:
        source = (ROOT / f".agents/roles/{name}.md").read_text(encoding="utf-8")
        _, metadata, body = source.split("+++\n", 2)
        description = tomllib.loads(metadata)["description"]
        codex = tomllib.loads((ROOT / f".codex/agents/{name}.toml").read_text(encoding="utf-8"))
        cursor, cursor_body = read_markdown(ROOT / f".cursor/agents/{name}.md")
        gemini, gemini_body = read_markdown(ROOT / f".gemini/agents/{name}.md")
        assert codex["developer_instructions"].strip() == cursor_body == gemini_body == body.strip()
        for profile in (codex, cursor, gemini):
            assert profile["name"] == name
            assert profile["description"] == description
        assert cursor.get("readonly", False) is (name in REVIEWERS | {"manager", "strategist", "design-lead"})
        assert cursor["model"] == gemini["model"] == "inherit"
        assert gemini["subagent"] and not gemini["mainAgent"]
        tools = set(gemini["tools"])
        assert {"read_file", "manage_task", "search_web", "send_message"} <= tools
        for tool in ("edit_file", "write_file"):
            assert (tool in tools) == (name in WRITERS or name == "dev-lead")
        for tool in ("invoke_subagent", "manage_subagents"):
            assert (tool in tools) == (name in LEADS)
        assert ("run_command" in tools) == (name not in REVIEWERS)
        if name in REVIEWERS:
            assert "commandExecutionPolicy" not in gemini
        else:
            assert gemini["commandExecutionPolicy"] == "sandbox"


def test_sync_preserves_unexpected_files_and_detects_drift(tmp_path: Path) -> None:
    """Проверяет восстановление, экранирование и отсутствие лишней записи."""
    roles = tmp_path / ".agents/roles"
    roles.mkdir(parents=True)
    source = roles / "example.md"
    body = r'Read "C:\new" and """quoted""" instructions.'
    source.write_text(
        f'+++\ndescription = "Example — UTF-8"\naccess = "reviewer"\n+++\n{body}', newline="\r\n", encoding="utf-8"
    )
    assert sync(tmp_path) == 1
    assert sync(tmp_path, write=True) == 0
    profile = tmp_path / ".codex/agents/example.toml"
    assert tomllib.loads(profile.read_text(encoding="utf-8"))["developer_instructions"].strip() == body
    stamp = profile.stat().st_mtime_ns
    assert sync(tmp_path, write=True) == 0
    assert profile.stat().st_mtime_ns == stamp
    profile.write_text("drift", encoding="utf-8")
    extra = profile.with_name("extra.toml")
    extra.write_text("preserve", encoding="utf-8")
    assert sync(tmp_path) == 1
    assert profile.read_text(encoding="utf-8") == "drift"
    assert sync(tmp_path, write=True) == 1
    assert extra.read_text(encoding="utf-8") == "preserve"
    assert tomllib.loads(profile.read_text(encoding="utf-8"))["developer_instructions"].strip() == body
    source.write_text(source.read_text(encoding="utf-8").replace("reviewer", "unknown"), encoding="utf-8")
    with pytest.raises(ValueError, match="invalid access"):
        sync(tmp_path, write=True)


@pytest.mark.parametrize(
    ("name", "metadata"),
    [
        ("Bad_Name", 'description = "Role"'),
        ("example", "+++"),
        ("example", 'access = "developer"'),
        ("example", 'description = "Role"\naccess = "developer"\nextra = true'),
    ],
)
def test_invalid_sources_do_not_write(tmp_path: Path, name: str, metadata: str) -> None:
    """Отклоняет пустой набор и ошибочный исходник до записи профилей."""
    folder = tmp_path / ".agents/roles"
    folder.mkdir(parents=True)
    with pytest.raises(ValueError, match="No role sources"):
        sync(tmp_path, write=True)
    (folder / f"{name}.md").write_text(f"+++\n{metadata}\n+++\nBody", encoding="utf-8")
    with pytest.raises(ValueError):
        sync(tmp_path, write=True)
    assert not (tmp_path / ".codex").exists()


def test_linked_provider_is_rejected_before_writes(tmp_path: Path) -> None:
    """Не допускает запись через ссылку на каталог другой среды."""
    folder = tmp_path / ".agents/roles"
    folder.mkdir(parents=True)
    (folder / "role.md").write_text('+++\ndescription = "Role"\naccess = "reviewer"\n+++\nBody', encoding="utf-8")
    target = tmp_path / "outside"
    target.mkdir()
    try:
        (tmp_path / ".gemini").symlink_to(target, target_is_directory=True)
    except OSError as error:
        if getattr(error, "winerror", None) != 1314:
            raise
        import _winapi

        _winapi.CreateJunction(str(target), str(tmp_path / ".gemini"))
    with pytest.raises(ValueError, match="profile link"):
        sync(tmp_path, write=True)
    assert not (tmp_path / ".codex").exists()
    assert not list(target.iterdir())


def test_coordination_skill_routes() -> None:
    """Проверяет доступность общих навыков из инструкций ролей и путей проекта."""
    routes = {
        "manager": {"project-management", "resource-management"},
        "strategist": {"strategic-planning"},
        "architect": {"software-architect"},
        "plan-reviewer": {"plan-review"},
    }
    instructions = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    for role in (ROOT / ".agents/roles").glob("*.md"):
        body = role.read_text(encoding="utf-8")
        for skill in routes.get(role.stem, set()) | {"task-handoff"}:
            relative = f".agents/skills/{skill}/SKILL.md"
            assert relative in body, role
            assert f"]({relative})" in instructions
    for skill in set().union(*routes.values(), {"task-handoff"}):
        path = ROOT / ".agents/skills" / skill / "SKILL.md"
        meta, body = read_markdown(path)
        assert meta["name"] == skill
        assert isinstance(meta["description"], str) and meta["description"].strip()
        assert body
        for target in re.findall(r"\]\(([^)]+)\)", body):
            if "://" not in target:
                resolved = (path.parent / target.split("#")[0]).resolve()
                assert resolved.is_relative_to(ROOT) and resolved.is_file(), (path, target)
