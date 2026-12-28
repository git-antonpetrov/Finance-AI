"""Проверяет владение задачами и рабочими деревьями в изолированных репозиториях Git."""

import argparse
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts.agents import coordination

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/agents/coordination.py"
MANAGER = ("--manager", "run-1")
CONFIRM = "--confirmed-stopped"


def invoke(repo: Path, *args: str, overrides: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    """Запускает процесс без привязок Git и конфигурации текущего пользователя."""
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    env.update(overrides or {})
    return subprocess.run(args, cwd=repo, env=env, capture_output=True, text=True, timeout=30)


def git(repo: Path, *args: str) -> str:
    """Проверяет успешное выполнение локальной команды Git и возвращает вывод."""
    result = invoke(repo, "git", *args)
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def cli(repo: Path, *args: str, reject: bool = False) -> dict:
    """Проверяет код возврата инструмента и читает состояние после успешной операции."""
    result = invoke(repo, sys.executable, str(SCRIPT), *args)
    if reject:
        assert result.returncode != 0
        assert "Traceback" not in result.stderr
        return {}
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """Создаёт одноразовый репозиторий с локальной веткой интеграции."""
    root = tmp_path / "repository"
    root.mkdir()
    git(root, "init", "-b", "main")
    (root / "sample.txt").write_text("baseline", encoding="utf-8")
    git(root, "add", "sample.txt")
    git(root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "Fixture")
    git(root, "branch", "agents")
    return root


def start(repo: Path, task: str, *paths: str, owner: str = "worker", target: Path | None = None) -> list[str]:
    """Формирует запрос выделения отдельного рабочего дерева от точной ревизии."""
    args = ["start", *MANAGER, "--task", task, "--slug", "check", "--owner", owner]
    args.extend(["--base", git(repo, "rev-parse", "HEAD"), "--worktree", str(target or repo.parent / task)])
    for path in paths:
        args.extend(["--path", path])
    return args


def test_exclusive_manager_and_shared_state(repo: Path) -> None:
    """Проверяет исключительность запуска, общую запись и сохранность дерева после освобождения."""
    assert cli(repo, "status") == {"manager": None, "tasks": {}}
    assert not list((repo / ".git").glob("finance-ai-coordination.*"))
    cli(repo, "claim", *MANAGER)
    cli(repo, "claim", *MANAGER, reject=True)
    cli(repo, "claim", "--manager", "run-2", reject=True)
    cli(repo, "release", "--manager", "run-2", CONFIRM, reject=True)
    (repo / "sample.txt").write_text("unsaved", encoding="utf-8")
    state = cli(repo, *start(repo, "t1", "src/admin", "docs/New File.md"))
    tree = repo.parent / "t1"
    assert (tree / "sample.txt").read_text(encoding="utf-8") == "baseline"
    assert git(tree, "branch", "--show-current") == "task/t1-check"
    assert git(tree, "rev-parse", "HEAD") == state["tasks"]["t1"]["base"]
    assert state["tasks"]["t1"]["state"] == "active"
    assert cli(tree, "status") == state
    cli(repo, "release", *MANAGER, CONFIRM, reject=True)
    cli(repo, "release", *MANAGER, "--task", "t1", reject=True)
    cli(tree, "release", *MANAGER, "--task", "t1", CONFIRM)
    assert cli(repo, "release", *MANAGER, CONFIRM) == {"manager": None, "tasks": {}}
    assert git(tree, "branch", "--show-current") == "task/t1-check"
    assert (repo / "sample.txt").read_text(encoding="utf-8") == "unsaved"


def test_claim_race_has_one_winner(repo: Path) -> None:
    """Проверяет, что конкурирующие процессы не перезаписывают владельца."""
    with ThreadPoolExecutor(max_workers=3) as pool:
        pending = {
            name: pool.submit(invoke, repo, sys.executable, str(SCRIPT), "claim", "--manager", name)
            for name in ("run-1", "run-2", "run-3")
        }
    assert [name for name, job in pending.items() if job.result().returncode == 0] == [cli(repo, "status")["manager"]]


def test_overlapping_paths_and_busy_owner(repo: Path) -> None:
    """Отличает совпадения каталогов от совпадений текстового префикса."""
    cli(repo, "claim", *MANAGER)
    state = cli(repo, *start(repo, "t1", "src/admin"))
    for path in ("SRC", "Src/Admin", "src/ADMIN/client/file.py"):
        cli(repo, *start(repo, "t2", path, owner="other"), reject=True)
    cli(repo, *start(repo, "t2", "src/admin2"), reject=True)
    assert cli(repo, "status") == state
    cli(repo, *start(repo, "t2", "src/admin2", owner="other"))
    assert set(cli(repo, "status")["tasks"]) == {"t1", "t2"}


def test_invalid_paths_and_wrong_base_have_no_effect(repo: Path) -> None:
    """Проверяет отказ до резервирования при некорректных путях и базе интеграции."""
    state = cli(repo, "claim", *MANAGER)
    args = start(repo, "t1", "src")
    for path in ("../src", "src/../docs", "C:/other", "/etc", "a\\b", "a//b", ".GiT/config", "src./file", "NUL.txt"):
        cli(repo, *args[:-1], path, reject=True)
    for target in (repo / "child", Path("relative"), repo.parent):
        cli(repo, *start(repo, "t1", "src", target=target), reject=True)
    wrong = args.copy()
    wrong[wrong.index("--base") + 1] = "0" * 40
    cli(repo, *wrong, reject=True)
    git(repo, "branch", "-d", "agents")
    cli(repo, *args, reject=True)
    assert cli(repo, "status") == state
    assert not git(repo, "branch", "--list", "task/*")


def test_failed_git_add_keeps_reservation(repo: Path) -> None:
    """Воспроизводит конфликт пространства имён Git после резервирования и проверяет ручное снятие."""
    cli(repo, "claim", *MANAGER)
    git(repo, "branch", "task")
    args = start(repo, "t1", "src")
    cli(repo, *args, reject=True)
    assert cli(repo, "status")["tasks"]["t1"]["state"] == "reserved"
    cli(repo, *args, reject=True)
    cli(repo, *start(repo, "t2", "src/file", owner="other"), reject=True)
    assert cli(repo, "release", *MANAGER, "--task", "t1", CONFIRM)["tasks"] == {}


def test_malformed_registry_cannot_silently_free_ownership(repo: Path) -> None:
    """Отклоняет изменение реестра с повреждённой записью владельца."""
    cli(repo, "claim", *MANAGER)
    registry = repo / ".git" / "finance-ai-coordination.json"
    damaged = b'{"manager":"run-1","tasks":{"t1":{"paths":[]}}}'
    registry.write_bytes(damaged)
    cli(repo, "release", *MANAGER, "--task", "t1", CONFIRM, reject=True)
    assert registry.read_bytes() == damaged


def test_symlink_in_base_blocks_aliased_paths(repo: Path) -> None:
    """Вносит ссылку прямо в индекс, чтобы проверка работала без разрешения Windows на создание ссылок."""
    git(repo, "switch", "agents")
    blob = git(repo, "rev-parse", "HEAD:sample.txt")
    git(repo, "update-index", "--add", "--cacheinfo", f"120000,{blob},src/alias")
    git(repo, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "Link")
    state = cli(repo, "claim", *MANAGER)
    for path in ("src/alias/file", "SRC/ALIAS", "src"):
        cli(repo, *start(repo, "t1", path), reject=True)
    assert cli(repo, "status") == state


def test_main_uses_advanced_agents_despite_inherited_git_settings(repo: Path) -> None:
    """Проверяет независимость базы от текущей ветки и переменных родительского процесса."""
    git(repo, "switch", "agents")
    (repo / "sample.txt").write_text("advanced", encoding="utf-8")
    git(repo, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-am", "Advance")
    revision = git(repo, "rev-parse", "HEAD")
    git(repo, "switch", "main")
    main = git(repo, "rev-parse", "HEAD")
    assert main != revision
    cli(repo, "claim", *MANAGER)
    args = start(repo, "t1", "src")
    cli(repo, *args, reject=True)
    args[args.index("--base") + 1] = revision
    overrides = {
        "GIT_DIR": str(repo.parent / "wrong.git"),
        "GIT_WORK_TREE": str(repo.parent),
        "GIT_COMMON_DIR": str(repo.parent),
        "GIT_INDEX_FILE": str(repo.parent / "wrong-index"),
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "invalid-key",
        "GIT_CONFIG_VALUE_0": "ignored",
    }
    result = invoke(repo, sys.executable, str(SCRIPT), *args, overrides=overrides)
    assert result.returncode == 0, result.stderr
    tree = repo.parent / "t1"
    assert git(tree, "rev-parse", "HEAD") == revision
    assert (tree / "sample.txt").read_text(encoding="utf-8") == "advanced"
    assert git(repo, "rev-parse", "HEAD") == main
    assert not (repo.parent / "wrong-index").exists()


def test_status_uses_existing_read_only_lock(repo: Path) -> None:
    """Проверяет чтение реестра с правами только на чтение."""
    state = cli(repo, "claim", *MANAGER)
    lock = repo / ".git" / "finance-ai-coordination.lock"
    mode = lock.stat().st_mode
    lock.chmod(0o444)
    try:
        assert cli(repo, "status") == state
    finally:
        lock.chmod(mode)


def test_status_reports_lock_timeout(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Удерживает реальную блокировку и перемещает тестовые часы за предел ожидания."""
    cli(repo, "claim", *MANAGER)
    lock = repo / ".git" / "finance-ai-coordination.lock"
    ticks = iter((0, 11))
    with coordination.locked(lock, create=False):
        monkeypatch.setattr(coordination, "time", SimpleNamespace(monotonic=ticks.__next__))
        with pytest.raises(coordination.CoordinationError, match="Coordination lock busy"):
            coordination.coordinate(argparse.Namespace(command="status"), lock.with_suffix(".json"))
