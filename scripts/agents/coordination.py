"""Координирует локальные рабочие деревья и закрепляет пути за единственным исполнителем."""

import argparse
import errno
import json
import os
import re
import stat
import subprocess
import sys
import time
import unicodedata
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

Registry = dict[str, Any]
IDENTIFIER = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
INVALID_PART = re.compile(r'[<>:"|?*\\\x00-\x1f]|~[0-9]')
DEVICE = re.compile(r"(?:aux|prn|con|nul|conin\$|conout\$|(?:com|lpt)[0-9¹²³])")


class CoordinationError(ValueError):
    """Обозначает отказ с фиксированным сообщением без вывода данных Git."""


def require(condition: bool, message: str) -> None:
    """Останавливает операцию при нарушении условия владения."""
    if not condition:
        raise CoordinationError(message)


def check_identifier(value: str) -> None:
    """Проверяет короткое имя задачи, запуска или исполнителя."""
    require(isinstance(value, str) and len(value) <= 64 and bool(IDENTIFIER.fullmatch(value)), "Invalid identifier")


def git(*args: str, cwd: Path | None = None) -> str:
    """Выполняет локальную команду Git без автоматической загрузки объектов и запуска хуков."""
    result = subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "-c", "submodule.recurse=false", *args],
        cwd=cwd,
        capture_output=True,
        env={
            **{key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")},
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_ALLOW_PROTOCOL": "",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_LFS_SKIP_SMUDGE": "1",
        },
        check=True,
    )
    return result.stdout.decode("utf-8").rstrip("\n")


@contextmanager
def locked(path: Path, *, create: bool) -> Iterator[None]:
    """Сериализует чтение и запись реестра и ограничивает ожидание десятью секундами."""
    if os.name == "nt":
        import msvcrt
    else:
        import fcntl

    with path.open("a+b" if create else "rb") as stream:
        stream.seek(0)
        deadline = time.monotonic() + 10
        while True:
            try:
                if os.name == "nt":
                    msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as error:
                if error.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                    raise
                if time.monotonic() >= deadline:
                    raise CoordinationError("Coordination lock busy") from error
                time.sleep(0.05)
        try:
            yield
        finally:
            if os.name == "nt":
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(stream, fcntl.LOCK_UN)


def save(path: Path, registry: Registry) -> None:
    """Фиксирует состояние заменой файла в том же каталоге после сброса буфера на диск."""
    stream = NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            json.dump(registry, stream, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def load(path: Path) -> Registry:
    """Читает общее состояние либо возвращает пустой реестр до первого запуска."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"manager": None, "tasks": {}}
    require(isinstance(data, dict) and data.keys() == {"manager", "tasks"}, "Invalid registry")
    require(isinstance(data["tasks"], dict), "Invalid task register")
    if data["manager"] is not None:
        check_identifier(data["manager"])
    else:
        require(not data["tasks"], "Missing manager")
    for task_id, task in data["tasks"].items():
        check_identifier(task_id)
        fields = {"owner", "branch", "base", "worktree", "paths", "state"}
        require(isinstance(task, dict) and task.keys() == fields, "Invalid task record")
        check_identifier(task["owner"])
        require(task["state"] in ("active", "reserved"), "Invalid task state")
        require(isinstance(task["paths"], list) and len(task["paths"]) > 0, "Missing paths")
        for item in task["paths"]:
            require(isinstance(item, str), "Invalid path")
            for part in item.split("/"):
                check_part(part)
        require(isinstance(task["worktree"], str) and Path(task["worktree"]).is_absolute(), "Invalid worktree")
        require(bool(re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", task["base"])), "Invalid revision")
        prefix = f"task/{task_id}-"
        require(isinstance(task["branch"], str) and task["branch"].startswith(prefix), "Invalid branch")
        check_identifier(task["branch"][len(prefix) :])
    return data


def key(value: str) -> str:
    """Нормализует регистр и форму Юникода для сравнения путей."""
    return unicodedata.normalize("NFC", value).casefold()


def overlaps(first: str, second: str) -> bool:
    """Проверяет совпадение путей либо вложенность по границе компонента."""
    left, right = key(first).rstrip("/") + "/", key(second).rstrip("/") + "/"
    return left.startswith(right) or right.startswith(left)


def check_part(part: str) -> None:
    """Исключает выход из каталога, имена устройств и неоднозначные компоненты Windows."""
    require(bool(part) and not part.endswith((" ", ".")) and not INVALID_PART.search(part), "Invalid path")
    require(key(part) != ".git" and not DEVICE.fullmatch(key(part).split(".")[0].rstrip()), "Reserved name")


def check_links(path: Path) -> None:
    """Отклоняет ссылки и точки повторной обработки по всей цепочке каталогов."""
    for entry in (path, *path.parents):
        try:
            info = entry.lstat()
        except FileNotFoundError:
            continue
        require(not stat.S_ISLNK(info.st_mode), "Symlink in path")
        require(not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT, "Reparse point")


def check_paths(paths: list[str], tasks: Registry, base: str) -> None:
    """Сверяет относительные пути с реестром, рабочим каталогом и ссылками в исходной ревизии."""
    occupied = [item for task in tasks.values() for item in task["paths"]]
    tree = git("ls-tree", "-rz", base)
    links = [key(item.split("\t", 1)[1]) for item in tree.split("\0") if item.startswith("120000 ")]
    for path in paths:
        for part in path.split("/"):
            check_part(part)
        check_links(Path(path))
        require(not any(overlaps(path, link) for link in links), "Tracked symlink")
        require(not any(overlaps(path, other) for other in occupied), "Path already reserved")
        occupied.append(path)


def destination(value: str, tasks: Registry, common: Path) -> Path:
    """Проверяет новый каталог вне зарегистрированных и зарезервированных рабочих деревьев."""
    target = Path(value)
    require(target.is_absolute() and ".." not in target.parts and not target.drive.startswith("\\"), "Unsafe target")
    for part in target.parts[1:]:
        check_part(part)
    check_links(target)
    require(not target.exists(), "Target already exists")
    target = target.resolve()
    trees = git("worktree", "list", "--porcelain", "-z").split("\0")
    directories = [Path(line[9:]) for line in trees if line.startswith("worktree ")]
    directories.extend(Path(task["worktree"]) for task in tasks.values())
    for directory in [common, *directories]:
        require(not overlaps(target.as_posix(), directory.resolve().as_posix()), "Overlapping worktree")
    return target


def start(args: argparse.Namespace, registry: Registry, path: Path) -> None:
    """Резервирует задачу до создания дерева и сохраняет резерв при любой ошибке Git."""
    tasks = registry["tasks"]
    require(args.task not in tasks and all(t["owner"] != args.owner for t in tasks.values()), "Task or owner busy")
    require(git("rev-parse", "--verify", "refs/heads/agents^{commit}") == args.base, "Stale base")
    branch = f"task/{args.task}-{args.slug}"
    ref = "refs/heads/" + branch
    require(not git("for-each-ref", "--format=%(refname)", ref), "Existing branch")
    require(all(t["branch"] != branch for t in tasks.values()), "Reserved branch")
    check_paths(args.path, tasks, args.base)
    target = destination(args.worktree, tasks, path.parent)
    task = {
        "owner": args.owner,
        "branch": branch,
        "base": args.base,
        "worktree": str(target),
        "paths": args.path,
        "state": "reserved",
    }
    tasks[args.task] = task
    save(path, registry)
    git("worktree", "add", "-b", branch, str(target), args.base)
    require(git("symbolic-ref", "HEAD", cwd=target) == ref, "Unexpected branch")
    require(git("rev-parse", "HEAD", cwd=target) == args.base, "Unexpected revision")
    require(git("rev-parse", "--verify", "refs/heads/agents^{commit}") == args.base, "Base changed")
    task["state"] = "active"


def coordinate(args: argparse.Namespace, path: Path) -> Registry:
    """Согласует чтение и изменения реестра, не создавая файлы при запросе статуса."""
    for name in ("manager", "task", "owner", "slug"):
        value = getattr(args, name, None)
        if value is not None:
            check_identifier(value)
    lock = path.with_suffix(".lock")
    create = False
    if path.exists():
        require(lock.exists(), "Missing coordination lock")
    elif not lock.exists():
        if args.command == "status":
            return {"manager": None, "tasks": {}}
        require(args.command == "claim", "No manager claimed")
        create = True
    with locked(lock, create=create):
        registry = load(path)
        if args.command == "status":
            return registry
        tasks = registry["tasks"]
        if args.command == "claim":
            require(registry["manager"] is None, "Manager already claimed")
            registry["manager"] = args.manager
        else:
            require(registry["manager"] == args.manager, "Wrong manager")
            if args.command == "start":
                start(args, registry, path)
            elif args.task:
                require(args.task in tasks, "Unknown task")
                del tasks[args.task]
            else:
                require(not tasks, "Release tasks first")
                registry["manager"] = None
        save(path, registry)
        return registry


def main() -> int:
    """Запускает команду из корня рабочего дерева и выводит состояние в JSON."""
    parser = argparse.ArgumentParser(allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("status")
    claim = commands.add_parser("claim", allow_abbrev=False)
    claim.add_argument("--manager", required=True)
    begin = commands.add_parser("start", allow_abbrev=False)
    for name in ("manager", "task", "slug", "owner", "base", "worktree"):
        begin.add_argument("--" + name, required=True)
    begin.add_argument("--path", required=True, action="append")
    release = commands.add_parser("release", allow_abbrev=False)
    release.add_argument("--manager", required=True)
    release.add_argument("--task")
    release.add_argument("--confirmed-stopped", action="store_true", required=True)
    args = parser.parse_args()
    try:
        require(Path(git("rev-parse", "--show-toplevel")).resolve() == Path.cwd().resolve(), "Run at root")
        common = Path(git("rev-parse", "--path-format=absolute", "--git-common-dir"))
        path = common / "finance-ai-coordination.json"
        check_links(path)
        check_links(path.with_suffix(".lock"))
        registry = coordinate(args, path)
        print(json.dumps(registry))
    except CoordinationError as error:
        print(f"{args.command} failed: {error}", file=sys.stderr)
        return 1
    except (OSError, subprocess.CalledProcessError, KeyError, TypeError, RuntimeError, ValueError):
        print(f"{args.command} failed. Check Git and registry status before retrying.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
