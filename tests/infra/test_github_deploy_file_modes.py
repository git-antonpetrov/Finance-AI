"""Проверяет восстановление режимов отслеживаемых файлов обработчиком GitHub-выпуска."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
HANDLER = ROOT / "scripts" / "deploy" / "deploy_github.sh"


def _handler_text() -> str:
    """Читает установленный обработчик выпуска из дерева репозитория."""
    return HANDLER.read_text(encoding="utf-8")


def _extract_restore_helpers(script: str) -> str:
    """Вырезает функции восстановления режимов, чтобы прогнать их вне полного выпуска."""
    start = script.index("is_protected_release_path() {")
    restore_at = script.index("restore_tracked_file_modes() {", start)
    end = script.index("\n}\n", restore_at)
    return script[start : end + 2]


def _mode(path: Path) -> int:
    """Возвращает POSIX-режим без типа файла."""
    return stat.S_IMODE(path.stat().st_mode)


def test_github_handler_restores_tracked_modes_after_merge_and_rollback() -> None:
    """Проверяет umask, источник режимов из индекса и точки вызова восстановления."""
    content = _handler_text()
    rollback = content.split("rollback() {", 1)[1].split("\n}\n", 1)[0]

    assert content.startswith("#!/usr/bin/env bash\n")
    assert "set -Eeuo pipefail" in content
    assert "umask 077" in content
    assert "git_site ls-files -s -z" in content
    assert "chmod -R" not in content
    assert "100644" in content
    assert "100755" in content
    assert "chmod 0644" in content
    assert "chmod 0755" in content
    assert "chmod a+rX" in content
    restore_body = content.split("restore_tracked_file_modes() {", 1)[1].split("\n}\n", 1)[0]
    assert "100644" in restore_body
    assert "100755" in restore_body
    assert "continue" in restore_body
    assert 'chmod 600 -- "$project/.env"' in content
    assert ".secrets" in content
    assert ".monitoring" in content
    assert ".venv" in content
    assert 'source "$project/' not in content
    assert "scripts/deploy/" not in restore_body

    merge_at = content.index('git_site merge --ff-only "$revision"')
    restore_after_merge = content.index("restore_tracked_file_modes", merge_at)
    deploy_at = content.index("scripts/deploy/deploy_prod.py")
    monitoring_at = content.index('systemctl start "financial-monitoring@')
    trap_clear_at = content.rindex("trap - EXIT")
    assert merge_at < restore_after_merge < deploy_at < trap_clear_at < monitoring_at
    assert "Выпуск не откатывается" in content
    assert "install_env_before" in content
    assert "env_before_must_keep" in content
    assert "release_deploy_stage" in content
    assert "github-deploy-env.before" not in content
    assert "preserve_changed_env_before || true" not in content
    assert "release_deploy_stage || true" not in content

    reset_at = rollback.index('git_site reset --keep "$old"')
    env_restore_at = rollback.index('"$stage/env.before"')
    restore_at = rollback.index("restore_tracked_file_modes")
    compose_at = rollback.index('"${live[@]}" up -d --no-build --pull never')
    assert reset_at < env_restore_at < restore_at < compose_at
    assert "restore_tracked_file_modes || true" not in rollback


def _init_repo(repo: Path) -> None:
    """Создаёт временный git-репозиторий с учебной конфигурацией автора."""
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "deploy-test@example.invalid"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Deploy Test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "core.filemode", "true"], cwd=repo, check=True)
    subprocess.run(["git", "config", "commit.gpgsign", "false"], cwd=repo, check=True)


def _git(repo: Path, *args: str) -> None:
    """Выполняет git во временном репозитории без пользовательских хуков."""
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def _extract_stage_helpers(script: str) -> str:
    """Вырезает функции сохранения исходного .env и освобождения каталога выпуска."""
    start = script.index("install_env_before() {")
    end = script.index("trap cleanup_ephemeral_stage EXIT")
    return script[start:end]


def _write_restore_runner(path: Path, helpers: str) -> None:
    """Собирает изолированный запуск восстановления с тем же umask, что у обработчика."""
    path.write_text(
        "\n".join(
            [
                "#!/usr/bin/env bash",
                "set -Eeuo pipefail",
                "umask 077",
                'project=$1',
                'stage=$2',
                'git_site() { git -C "$project" "$@"; }',
                helpers,
                "restore_tracked_file_modes",
                "",
            ]
        ),
        encoding="utf-8",
        newline="\n",
    )


def _close_worktree(repo: Path) -> None:
    """Имитирует checkout при umask 077: файлы 0600, каталоги 0700."""
    protected = {".git", ".secrets", "data", ".monitoring", ".venv"}
    for current, dirnames, filenames in os.walk(repo):
        current_path = Path(current)
        relative = current_path.relative_to(repo)
        if relative.parts and relative.parts[0] in protected:
            dirnames[:] = []
            continue
        dirnames[:] = [name for name in dirnames if name not in protected]
        if current_path != repo:
            current_path.chmod(0o700)
        for name in filenames:
            if current_path == repo and name == ".env":
                continue
            target = current_path / name
            if target.is_symlink():
                continue
            target.chmod(0o600)


@pytest.mark.skipif(os.name != "posix", reason="Нужны POSIX-режимы и umask")
def test_restore_tracked_file_modes_after_umask_and_rollback(tmp_path: Path) -> None:
    """Проверяет 0644, 0755, закрытый .env и восстановление режимов после отката."""
    bash = os.environ.get("BASH") or "bash"
    repo = tmp_path / "repo"
    stage = tmp_path / "stage"
    repo.mkdir()
    stage.mkdir()
    _init_repo(repo)

    tracked = repo / "src" / "infra" / "storage" / "minio" / "document-user.sh"
    executable = repo / "scripts" / "monitoring" / "collect_metrics.py"
    spaced = repo / "src" / "file with space.txt"
    tracked.parent.mkdir(parents=True)
    executable.parent.mkdir(parents=True)
    tracked.write_text("#!/bin/sh\n", encoding="utf-8")
    executable.write_text("print('metrics')\n", encoding="utf-8")
    executable.chmod(0o755)
    spaced.write_text("space\n", encoding="utf-8")
    (repo / "README").write_text("v1\n", encoding="utf-8")
    _git(repo, "add", "src", "scripts", "README")
    _git(repo, "update-index", "--chmod=+x", "scripts/monitoring/collect_metrics.py")
    _git(repo, "commit", "-m", "base")
    listed = subprocess.check_output(
        ["git", "-C", str(repo), "ls-files", "-s", "scripts/monitoring/collect_metrics.py"],
        text=True,
    )
    assert listed.startswith("100755 "), listed
    first = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

    (repo / "README").write_text("v2\n", encoding="utf-8")
    _git(repo, "commit", "-am", "next")
    listed = subprocess.check_output(
        ["git", "-C", str(repo), "ls-files", "-s", "scripts/monitoring/collect_metrics.py"],
        text=True,
    )
    assert listed.startswith("100755 "), listed

    env_file = repo / ".env"
    secret = repo / ".secrets" / "token"
    data_key = repo / "data" / "gcp-service-account.json"
    monitoring = repo / ".monitoring" / "snapshot.json"
    untracked = repo / "notes.txt"
    secret.parent.mkdir()
    data_key.parent.mkdir()
    monitoring.parent.mkdir()
    env_file.write_text("TOKEN=fixture\n", encoding="utf-8")
    secret.write_text("fixture\n", encoding="utf-8")
    data_key.write_text("{}\n", encoding="utf-8")
    monitoring.write_text("{}\n", encoding="utf-8")
    untracked.write_text("keep\n", encoding="utf-8")
    env_file.chmod(0o600)
    secret.chmod(0o600)
    data_key.chmod(0o400)
    monitoring.chmod(0o600)
    untracked.chmod(0o600)
    secret.parent.chmod(0o700)
    data_key.parent.chmod(0o755)
    monitoring.parent.chmod(0o750)

    runner = tmp_path / "restore.sh"
    _write_restore_runner(runner, _extract_restore_helpers(_handler_text()))
    _close_worktree(repo)
    env_file.chmod(0o640)
    subprocess.run([bash, str(runner), str(repo), str(stage)], check=True)

    assert _mode(tracked) == 0o644
    assert _mode(executable) == 0o755
    assert _mode(spaced) == 0o644
    assert _mode(repo / "README") == 0o644
    assert _mode(tracked.parent) & 0o055 == 0o055
    assert _mode(executable.parent) & 0o055 == 0o055
    assert _mode(env_file) == 0o600
    assert _mode(secret) == 0o600
    assert _mode(secret.parent) == 0o700
    assert _mode(data_key) == 0o400
    assert _mode(data_key.parent) == 0o755
    assert _mode(monitoring) == 0o600
    assert _mode(untracked) == 0o600

    _git(repo, "reset", "--keep", first)
    _close_worktree(repo)
    env_file.chmod(0o600)
    subprocess.run([bash, str(runner), str(repo), str(stage)], check=True)

    assert (repo / "README").read_text(encoding="utf-8") == "v1\n"
    assert _mode(tracked) == 0o644
    assert _mode(executable) == 0o755
    assert _mode(spaced) == 0o644
    assert _mode(env_file) == 0o600
    assert _mode(secret) == 0o600
    assert _mode(data_key) == 0o400


@pytest.mark.skipif(os.name != "posix", reason="Проверяет обработчик Bash на Linux")
def test_release_replay_and_rollback(tmp_path: Path) -> None:
    """Имитирует выпуск с профилем, повтор, отказ проверки и отсутствие предыдущего образа."""
    import json
    import sys

    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "source").symlink_to(ROOT)
    tools = tmp_path / ".venv/bin"
    tools.mkdir(parents=True)
    env = tmp_path / ".env"
    initial = "COMPOSE_PROFILES=connectors,web\nUSER_API_ENABLED=false\n"
    revision = "a" * 40
    services = ["root-ca", "document-storage-init", "document-worker", "agent-runtime",
                "caddy-app", "caddy-rag", "connector-api", "tavily-driver"]
    config = {"name": "demo", "services": {name: {"build": {}} for name in services}}
    config["services"]["document-storage-init"] = {"image": "storage:test"}
    config["services"]["caddy-app"]["environment"] = {"USER_API_ENABLED": "false"}
    (tmp_path / "config").write_text(json.dumps(config), encoding="utf-8")
    (tools / "python").write_text(
        '#!/bin/bash\nif [[ "$1" == -I ]]; then exec "' + sys.executable + '" "$@"; fi\n'
        'echo "$*" >> trace\necho changed > .env\ntouch deployed\n', encoding="utf-8")
    (tools / "docker").write_text(r"""#!/bin/bash
set -eu
echo "$*" >> trace
case "$*" in
  info*) echo "{\"root\":\"/docker\",\"status\":$DRIVER}" ;;
  "ps "*) printf "%s\n" document-worker agent-runtime caddy-app caddy-rag connector-api tavily-driver ;;
  *"config --format json") cat config ;;
  *"ps --all --quiet "*)
      if [[ "$MODE" != missing || "${!#}" != tavily-driver ]]; then echo "${!#}"; fi ;;
  "inspect "*) if [[ -e deployed ]]; then echo new; else echo old; fi ;;
  "image inspect "*revision*) if [[ "$MODE" == bad ]]; then echo bad; else echo "$SHA"; fi ;;
  "image inspect "*storage:test) echo old ;;
  "image inspect "*) echo new ;;
  *" up -d "*) grep -q '^COMPOSE_PROFILES=connectors,web$' .env ;;
esac
""", encoding="utf-8")
    for tool in tools.iterdir():
        tool.chmod(0o755)
    handler = _handler_text()
    helpers = _extract_stage_helpers(handler)
    script = r"""set -Eeuo pipefail
project=$PWD
volume=$PWD
stage=$PWD/stage
docker_root=/docker
old=$(cat head)
revision=$SHA
cp .env "$stage/env.before"
chmod 600 "$stage/env.before"
git_site() {
    echo "$*" >> trace
    case "$1" in
        rev-parse) cat head ;;
        merge|reset) echo "$3" > head ;;
    esac
}
restore_tracked_file_modes() { chmod 600 .env; echo modes >> trace; }
systemctl() { echo monitoring >> trace; [[ "${MONITOR:-ok}" == ok ]]; }
""" + helpers + "trap cleanup_ephemeral_stage EXIT\n" + handler[handler.index("unset USER_API_ENABLED"):]
    head = tmp_path / "head"
    head.write_text("b" * 40, encoding="utf-8")
    leftover = tmp_path / "github-deploy-env.before"
    leftover.write_text("KEEP-EXISTING-BACKUP\n", encoding="utf-8")
    leftover.chmod(0o600)
    for mode in ("missing", "snapshotter", "bad", "ok", "monitor", "ok"):
        if stage.exists():
            source_link = stage / "source"
            if source_link.is_symlink() or source_link.exists():
                source_link.unlink()
            shutil.rmtree(stage)
        stage.mkdir()
        (stage / "source").symlink_to(ROOT)
        env.write_text(initial, encoding="utf-8")
        (tmp_path / "deployed").unlink(missing_ok=True)
        trace = tmp_path / "trace"
        trace.write_text("", encoding="utf-8")
        driver = [["driver-type", "io.containerd.snapshotter.v1"]] if mode == "snapshotter" else []
        monitor = "fail" if mode == "monitor" else "ok"
        result = subprocess.run(
            ["bash", "-c", script], cwd=tmp_path, capture_output=True, text=True, timeout=30,
            env={"PATH": f"{tools}:{os.environ['PATH']}", "SHA": revision, "MODE": mode,
                 "MONITOR": monitor, "DRIVER": json.dumps(driver)},
        )
        commands = trace.read_text(encoding="utf-8")
        assert leftover.read_text(encoding="utf-8") == "KEEP-EXISTING-BACKUP\n"
        assert (result.returncode == 0) == (mode in {"ok", "monitor"}), result.stderr
        if mode in {"missing", "snapshotter"}:
            assert "image tag" not in commands and " build " not in commands and "merge" not in commands
            assert not stage.exists()
            continue
        assert all("--profile connectors --profile web" in line for line in commands.splitlines()
                   if line.startswith("compose "))
        if mode == "bad":
            assert head.read_text().strip() == "b" * 40
            assert env.read_text() == initial and _mode(env) == 0o600
            assert "image tag demo-tavily-driver:previous-vps-deploy demo-tavily-driver" in commands
            assert "up -d --no-build --pull never" in commands and "monitoring" not in commands
            assert not stage.exists()
            continue
        kept = stage / "env.before"
        assert kept.is_file() and kept.read_text(encoding="utf-8") == initial
        assert _mode(kept) == 0o600 and _mode(stage) == 0o700
        assert not (stage / "source").exists()
        assert head.read_text().strip() == revision
        assert "monitoring" in commands and "reset" not in commands
        assert f"VPS_DEPLOYED_SHA={revision}" in result.stdout
        assert env.read_text() != initial
        if mode == "monitor":
            assert "не откатывается" in result.stderr


@pytest.mark.parametrize("field,value", [
    ("event", "workflow_dispatch"), ("head_branch", "feature"), ("head_sha", "b" * 40),
    ("status", "in_progress"), ("conclusion", "failure"),
])
def test_ci_gate_ignores_older_success(field: str, value: str) -> None:
    """Проверяет отказ при неподходящем последнем запуске даже после прежнего успеха."""
    import json
    import sys

    workflow = (ROOT / ".github/workflows/cd.yml").read_text(encoding="utf-8")
    assert '-f branch=main -f event=push -f head_sha="$GITHUB_SHA" -F per_page=1' in workflow
    assert ".workflow_runs[0]" in workflow and "any(.workflow_runs" not in workflow
    code = _handler_text().split("python3 -c '", 1)[1].split("' \"$revision\"", 1)[0]
    run = {"event": "push", "head_branch": "main", "head_sha": "a" * 40, "status": "completed", "conclusion": "success"}
    for latest, accepted in [(run, True), ({**run, field: value}, False)]:
        result = subprocess.run(
            [sys.executable, "-c", code, run["head_sha"]], text=True, capture_output=True,
            input=json.dumps({"workflow_runs": [latest, run]}), check=False,
        )
        assert (result.returncode == 0) == accepted


def _write_stage_helper_runner(path: Path, helpers: str, body: str) -> None:
    """Собирает изолированный запуск функций сохранения и освобождения каталога выпуска."""
    path.write_text(
        "\n".join(
            [
                "#!/usr/bin/env bash",
                "set -Eeuo pipefail",
                "umask 077",
                'project=$1',
                'volume=$2',
                'stage=$3',
                helpers,
                body,
                "",
            ]
        ),
        encoding="utf-8",
        newline="\n",
    )


@pytest.mark.skipif(os.name != "posix", reason="Проверяет обработчик Bash на Linux")
def test_env_before_kept_when_working_env_changed_or_missing(tmp_path: Path) -> None:
    """Проверяет сохранение исходного env.before при изменённом или пропавшем .env."""
    bash = os.environ.get("BASH") or "bash"
    helpers = _extract_stage_helpers(_handler_text())
    runner = tmp_path / "keep.sh"
    _write_stage_helper_runner(
        runner,
        helpers,
        "\n".join(
            [
                "trap cleanup_ephemeral_stage EXIT",
                'printf "TOKEN=original\\n" > "$project/.env"',
                "install_env_before",
                'mkdir "$stage/source"',
                'printf "TOKEN=changed\\n" > "$project/.env"',
                "release_deploy_stage",
            ]
        ),
    )
    project = tmp_path / "project"
    stage = tmp_path / "github-deploy.changed"
    project.mkdir()
    stage.mkdir()
    subprocess.run([bash, str(runner), str(project), str(tmp_path), str(stage)], check=True)
    kept = stage / "env.before"
    assert kept.read_text(encoding="utf-8") == "TOKEN=original\n"
    assert _mode(kept) == 0o600 and _mode(stage) == 0o700
    assert not (stage / "source").exists()

    missing_runner = tmp_path / "missing.sh"
    _write_stage_helper_runner(
        missing_runner,
        helpers,
        "\n".join(
            [
                "trap cleanup_ephemeral_stage EXIT",
                'printf "TOKEN=original\\n" > "$project/.env"',
                "install_env_before",
                'rm -f -- "$project/.env"',
                "release_deploy_stage",
            ]
        ),
    )
    missing_stage = tmp_path / "github-deploy.missing"
    missing_stage.mkdir()
    subprocess.run([bash, str(missing_runner), str(project), str(tmp_path), str(missing_stage)], check=True)
    missing_kept = missing_stage / "env.before"
    assert missing_kept.read_text(encoding="utf-8") == "TOKEN=original\n"
    assert _mode(missing_kept) == 0o600


@pytest.mark.skipif(os.name != "posix", reason="Проверяет обработчик Bash на Linux")
def test_env_before_copy_failure_leaves_no_partial_backup(tmp_path: Path) -> None:
    """Проверяет отказ начального копирования без частичной копии и без ложного успеха."""
    bash = os.environ.get("BASH") or "bash"
    helpers = _extract_stage_helpers(_handler_text())
    tools = tmp_path / "bin"
    tools.mkdir()
    fake_cp = tools / "cp"
    fake_cp.write_text(
        "#!/bin/bash\n"
        "dest=${!#}\n"
        'printf "partial\\n" > "$dest"\n'
        "exit 1\n",
        encoding="utf-8",
        newline="\n",
    )
    fake_cp.chmod(0o755)
    runner = tmp_path / "copy-fail.sh"
    _write_stage_helper_runner(
        runner,
        helpers,
        "\n".join(
            [
                "trap cleanup_ephemeral_stage EXIT",
                'printf "TOKEN=original\\n" > "$project/.env"',
                "install_env_before",
                "printf 'VPS_DEPLOYED_SHA=should-not-print\\n'",
            ]
        ),
    )
    project = tmp_path / "project"
    stage = tmp_path / "github-deploy.copyfail"
    project.mkdir()
    stage.mkdir()
    leftover = tmp_path / "github-deploy-env.before"
    leftover.write_text("KEEP-EXISTING-BACKUP\n", encoding="utf-8")
    result = subprocess.run(
        [bash, str(runner), str(project), str(tmp_path), str(stage)],
        capture_output=True,
        text=True,
        env={"PATH": f"{tools}:{os.environ['PATH']}"},
        check=False,
    )
    assert result.returncode != 0
    assert "VPS_DEPLOYED_SHA=" not in result.stdout
    assert leftover.read_text(encoding="utf-8") == "KEEP-EXISTING-BACKUP\n"
    assert not (stage / "env.before").exists()
    if stage.exists():
        assert not any(stage.glob("env.before.part.*"))
    assert (project / ".env").read_text(encoding="utf-8") == "TOKEN=original\n"


@pytest.mark.skipif(os.name != "posix", reason="Проверяет обработчик Bash на Linux")
def test_release_keeps_env_before_when_stage_cleanup_cannot_drop_original(tmp_path: Path) -> None:
    """Проверяет, что отказ освобождения каталога не удаляет исходный env.before."""
    bash = os.environ.get("BASH") or "bash"
    helpers = _extract_stage_helpers(_handler_text())
    tools = tmp_path / "bin"
    tools.mkdir()
    fake_rm = tools / "rm"
    fake_rm.write_text(
        "#!/bin/bash\n"
        'for arg in "$@"; do\n'
        '  if [[ "$arg" == *github-deploy* && "$arg" != *env.before* ]]; then\n'
        "    exit 1\n"
        "  fi\n"
        "done\n"
        'exec /bin/rm "$@"\n',
        encoding="utf-8",
        newline="\n",
    )
    fake_rm.chmod(0o755)
    runner = tmp_path / "release-fail.sh"
    _write_stage_helper_runner(
        runner,
        helpers,
        "\n".join(
            [
                "trap cleanup_ephemeral_stage EXIT",
                'printf "TOKEN=original\\n" > "$project/.env"',
                "install_env_before",
                'printf "TOKEN=changed\\n" > "$project/.env"',
                "release_deploy_stage",
                "printf 'VPS_DEPLOYED_SHA=should-not-print\\n'",
            ]
        ),
    )
    project = tmp_path / "project"
    stage = tmp_path / "github-deploy.releasefail"
    project.mkdir()
    stage.mkdir()
    (stage / "source").mkdir()
    result = subprocess.run(
        [bash, str(runner), str(project), str(tmp_path), str(stage)],
        capture_output=True,
        text=True,
        env={"PATH": f"{tools}:{os.environ['PATH']}"},
        check=False,
    )
    kept = stage / "env.before"
    assert result.returncode != 0
    assert "VPS_DEPLOYED_SHA=" not in result.stdout
    assert kept.is_file() and kept.read_text(encoding="utf-8") == "TOKEN=original\n"
    assert _mode(kept) == 0o600


@pytest.mark.skipif(os.name != "posix", reason="Проверяет обработчик Bash на Linux")
def test_failed_rollback_keeps_stage_evidence(tmp_path: Path) -> None:
    """Проверяет, что неудачный откат оставляет каталог выпуска и env.before."""
    bash = os.environ.get("BASH") or "bash"
    handler = _handler_text()
    helpers = _extract_stage_helpers(handler)
    rollback = "rollback() {" + handler.split("rollback() {", 1)[1].split("\n}\n", 1)[0] + "\n}\n"
    script = tmp_path / "rollback-fail.sh"
    script.write_text(
        "\n".join(
            [
                "#!/usr/bin/env bash",
                "set -Eeuo pipefail",
                "umask 077",
                f"project={tmp_path.as_posix()!r}",
                f"volume={tmp_path.as_posix()!r}",
                f"stage={(tmp_path / 'stage').as_posix()!r}",
                'cd "$project"',
                "old=" + ("b" * 40),
                "revision=" + ("a" * 40),
                'git_site() {',
                '    case "$1" in',
                "        rev-parse) printf '%s\\n' \"$old\" ;;",
                "        reset) return 0 ;;",
                "    esac",
                "}",
                "restore_tracked_file_modes() { :; }",
                "live=(false)",
                "docker() { return 0; }",
                helpers,
                rollback,
                'mkdir -p "$stage"',
                'printf "TOKEN=original\\n" > "$project/.env"',
                'printf "TOKEN=original\\n" > "$stage/env.before"',
                'chmod 600 "$stage/env.before"',
                'printf "service\\ttarget\\timage\\tbackup\\n" > "$stage/images.tsv"',
                "trap rollback EXIT",
                "exit 1",
                "",
            ]
        ),
        encoding="utf-8",
        newline="\n",
    )
    result = subprocess.run([bash, str(script)], capture_output=True, text=True, check=False)
    kept = tmp_path / "stage" / "env.before"
    assert result.returncode != 0
    assert kept.is_file() and kept.read_text(encoding="utf-8") == "TOKEN=original\n"
    assert (tmp_path / "stage").is_dir()
