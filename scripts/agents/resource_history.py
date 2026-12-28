"""Сохраняет локальную историю попыток менеджера и оценивает расход по сопоставимым окнам."""

import argparse
import hashlib
import json
import math
import os
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from statistics import mean, median
from tempfile import NamedTemporaryFile
from typing import Any

Row = dict[str, Any]
GROUP = ("task_type", "scope", "profile", "model", "effort")
ATTEMPT = {*GROUP, "attempt_id", "started_at", "ended_at", "qa", "defects", "retries", "rework", "interrupted"}
WINDOW = {"window", "unit", "estimate", "before", "after", "reset_before", "reset_after", "fresh", "shared"}
USAGE = "usage-history.jsonl"
PERFORMANCE = "performance-history.jsonl"
POLICY = "resource-policy.json"


def require(condition: bool, message: str) -> None:
    """Отклоняет некорректные данные без вывода исходных значений."""
    if not condition:
        raise ValueError(message)


def timestamp(value: str) -> datetime:
    """Преобразует метку с явным часовым поясом в UTC."""
    require(isinstance(value, str), "Expected timestamp")
    stamp = datetime.fromisoformat(value)
    require(stamp.tzinfo is not None, "Expected timezone")
    return stamp.astimezone(UTC)


def alias(value: str) -> None:
    """Проверяет формат короткого технического идентификатора."""
    require(isinstance(value, str) and bool(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}", value)), "Invalid alias")
    require(not value.startswith(("ghp_", "gho_", "github_pat_", "sk-", "eyJ")), "Expected alias")


def exclusion(window: Row, end: datetime, interrupted: bool) -> str | None:
    """Проверяет измерение и возвращает причину исключения из прогноза."""
    require(isinstance(window, dict) and window.keys() == WINDOW, "Invalid window fields")
    alias(window["window"])
    alias(window["unit"])
    for key in ("fresh", "shared"):
        require(type(window[key]) is bool, "Invalid snapshot flag")
    for key in ("before", "after", "estimate"):
        value = window[key]
        if value is not None:
            require(type(value) in (int, float) and math.isfinite(value) and value >= 0, "Invalid quantity")
            require(window["unit"] != "pp" or value <= 100, "Percentage out of range")
    resets = [timestamp(window[k]) if window[k] is not None else None for k in ("reset_before", "reset_after")]
    if interrupted:
        return "interrupted"
    if not window["fresh"]:
        return "stale"
    if window["shared"]:
        return "shared"
    if None in resets or window["before"] is None or window["after"] is None:
        return "unknown"
    if resets[0] != resets[1] or resets[0] <= end:
        return "reset"
    if window["before"] < window["after"]:
        return "negative"
    return None


def observations(data: Row) -> tuple[Row, list[Row]]:
    """Проверяет попытку и выделяет результат в секундах и измерения в единицах каждого окна."""
    require(isinstance(data, dict) and data.keys() == ATTEMPT | {"windows"}, "Invalid attempt fields")
    for key in (*GROUP, "attempt_id"):
        alias(data[key])
    for key in ("defects", "retries"):
        require(type(data[key]) is int and data[key] >= 0, "Invalid count")
    for key in ("interrupted", "rework"):
        require(type(data[key]) is bool, "Invalid flag")
    require(data["qa"] in ("PASS", "FAIL", "BLOCKED", "UNKNOWN"), "Invalid QA result")
    end = timestamp(data["ended_at"])
    seconds = (end - timestamp(data["started_at"])).total_seconds()
    require(seconds >= 0, "Negative duration")
    require(isinstance(data["windows"], list), "Expected windows array")
    result = dict(data)
    windows = result.pop("windows")
    result["seconds"] = seconds
    usage = []
    keys = {key: data[key] for key in (*GROUP, "attempt_id")}
    seen = set()
    for window in windows:
        reason = exclusion(window, end, data["interrupted"])
        require(window["window"] not in seen, "Repeated window")
        seen.add(window["window"])
        actual = None if reason else window["before"] - window["after"]
        usage.append(dict(keys, **window, actual=actual, excluded=reason))
    digest = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
    for row in [result, *usage]:
        row["attempt_digest"] = digest
    return result, usage


@contextmanager
def locked(root: Path, command: str) -> Iterator[None]:
    """Создаёт файл блокировки только при инициализации и исключает одновременную запись.

    В Windows последовательно обслуживает все команды и при исчерпании попыток
    захвата блокировки завершает ожидающую команду с ошибкой.
    """
    with (root / ".history.lock").open("a+b" if command == "init" else "rb") as lock:
        if os.name == "nt":
            import msvcrt

            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(lock, fcntl.LOCK_SH if command == "report" else fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)


def replace(path: Path, rows: list[Row]) -> None:
    """Атомарно заменяет файл UTF-8 после записи всех строк во временный файл в том же каталоге."""
    stream = NamedTemporaryFile(mode="w", dir=path.parent, delete=False, encoding="utf-8")
    temporary = Path(stream.name)
    try:
        with stream:
            for row in rows:
                stream.write(json.dumps(row, allow_nan=False) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def initialize(root: Path, source: Path) -> None:
    """Создаёт только недостающие файлы и сохраняет пользовательскую политику без изменений."""
    policy = root / POLICY
    value = json.loads((policy if policy.exists() else source).read_text(encoding="utf-8-sig"))
    require(isinstance(value, dict) and bool(value), "Expected nonempty policy")
    if not policy.exists():
        replace(policy, [value])
    for filename in (USAGE, PERFORMANCE):
        if not (root / filename).exists():
            (root / filename).touch(exist_ok=False)


def read_rows(path: Path) -> list[Row]:
    """Загружает журнал целиком и отклоняет повреждённые строки."""
    with path.open(encoding="utf-8") as stream:
        rows = [json.loads(line) for line in stream]
    require(all(isinstance(row, dict) and "attempt_id" in row for row in rows), "Invalid history")
    return rows


def check_history(results: list[Row], usage: list[Row]) -> None:
    """Сверяет производные значения завершённых попыток с исходными измерениями обоих журналов."""
    samples = defaultdict(list)
    for row in usage:
        samples[row["attempt_id"]].append(row)
    completed = set()
    for result in results:
        attempt_id = result["attempt_id"]
        require(attempt_id not in completed, "Repeated attempt")
        completed.add(attempt_id)
        rows = samples[attempt_id]
        data = {key: result[key] for key in ATTEMPT}
        data["windows"] = [{key: row[key] for key in WINDOW} for row in rows]
        require(observations(data) == (result, rows), "Inconsistent history")


def record(root: Path, data: Row, results: list[Row], usage: list[Row]) -> None:
    """Фиксирует попытку записью результата после расхода и допускает повтор после прерывания."""
    result, samples = observations(data)
    previous = [row for row in results if row["attempt_id"] == result["attempt_id"]]
    existing = [row for row in usage if row["attempt_id"] == result["attempt_id"]]
    if previous:
        require(previous == [result] and existing == samples, "Conflicting attempt")
        return
    if existing:
        require(existing == samples, "Conflicting pending attempt")
    elif samples:
        replace(root / USAGE, usage + samples)
    replace(root / PERFORMANCE, results + [result])


def groups(rows: list[Row], fields: tuple[str, ...]) -> Iterator[tuple[Row, list[Row]]]:
    """Группирует однородные наблюдения по указанным полям."""
    grouped = defaultdict(list)
    for row in rows:
        grouped[tuple(row[key] for key in fields)].append(row)
    for key, members in grouped.items():
        yield dict(zip(fields, key)), members


def report(results: list[Row], usage: list[Row]) -> Row:
    """Вычисляет статистику попыток и расход без неподтверждённых или несопоставимых измерений."""
    committed = {row["attempt_id"]: row["attempt_digest"] for row in results}
    valid = [
        row for row in usage if row["actual"] is not None and committed.get(row["attempt_id"]) == row["attempt_digest"]
    ]
    costs = []
    for key, rows in groups(valid, (*GROUP, "window", "unit")):
        values = [row["actual"] for row in rows]
        errors = [abs(row["actual"] - row["estimate"]) for row in rows if row["estimate"] is not None]
        costs.append(
            dict(
                key,
                samples=len(rows),
                mean=mean(values),
                median=median(values),
                upper=max(values),
                mae=mean(errors) if errors else None,
            )
        )
    performance = []
    for key, rows in groups(results, GROUP):
        performance.append(
            dict(
                key,
                attempts=len(rows),
                mean_seconds=mean(row["seconds"] for row in rows),
                defects=sum(row["defects"] for row in rows),
                rework_rate=mean(int(row["rework"]) for row in rows),
                qa=Counter(row["qa"] for row in rows),
            )
        )
    return {"usage": costs, "performance": performance}


def main() -> int:
    """Выполняет одну команду под блокировкой, читает попытку из stdin и выводит результат в JSON."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init").add_argument("--policy", type=Path, required=True)
    commands.add_parser("record")
    commands.add_parser("report")
    args = parser.parse_args()
    try:
        root = args.root or Path(os.environ["LOCALAPPDATA"]) / "AgentManagement" / "Finance-AI"
        data = json.load(sys.stdin.buffer) if args.command == "record" else None
        if args.command == "init":
            root.mkdir(parents=True, exist_ok=True)
        output = {"status": "ok"}
        with locked(root, args.command):
            if args.command == "init":
                initialize(root, args.policy)
            else:
                require((root / POLICY).is_file(), "Missing policy")
                results = read_rows(root / PERFORMANCE)
                usage = read_rows(root / USAGE)
                check_history(results, usage)
                if args.command == "record":
                    record(root, data, results, usage)
                else:
                    output = report(results, usage)
        print(json.dumps(output, allow_nan=False))
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        print(f"{args.command} failed: check history access, input schema and attempt identity", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
