"""Проверяет локальную статистику менеджера через отдельные процессы CLI."""

import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/agents/resource_history.py"


def run_cli(root: Path, *args: str, record: dict | None = None, reject: bool = False) -> str:
    """Запускает команду с изолированным хранилищем и проверяет код возврата."""
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root), *args],
        input=json.dumps(record) if record is not None else "",
        text=True,
        capture_output=True,
        timeout=30,
        env={**os.environ, "LOCALAPPDATA": str(root.parent)},
    )
    if reject:
        assert result.returncode != 0
        assert "Traceback" not in result.stderr
    else:
        assert result.returncode == 0, result.stderr
    return result.stdout + result.stderr


@pytest.fixture
def history(tmp_path: Path) -> Path:
    """Создаёт чистый журнал с вымышленной политикой."""
    root = tmp_path / "manager"
    policy = tmp_path / "source.json"
    policy.write_text('{"profiles":["worker"]}', encoding="utf-8")
    run_cli(root, "init", "--policy", str(policy))
    return root


def attempt(number: int = 1) -> dict:
    """Возвращает замер расхода двух процентных пунктов за десять минут."""
    return {
        "attempt_id": f"task-{number}",
        "task_type": "review",
        "scope": "infra",
        "profile": "worker",
        "model": "example-1",
        "effort": "high",
        "started_at": "2026-01-02T01:00:00Z",
        "ended_at": "2026-01-02T01:10:00Z",
        "qa": "PASS",
        "defects": 0,
        "retries": 0,
        "rework": False,
        "interrupted": False,
        "windows": [
            {
                "window": "5h",
                "unit": "pp",
                "estimate": 3,
                "before": 70,
                "after": 68,
                "reset_before": "2026-01-02T05:00:00Z",
                "reset_after": "2026-01-02T05:00:00Z",
                "fresh": True,
                "shared": False,
            }
        ],
    }


def test_uninitialized_commands_leave_no_files(tmp_path: Path) -> None:
    """Проверяет, что до инициализации команды не оставляют файл блокировки."""
    root = tmp_path / "empty"
    root.mkdir()
    run_cli(root, "record", record=attempt(), reject=True)
    run_cli(root, "report", reject=True)
    assert not list(root.iterdir())


def test_init_preserves_policy_and_existing_history(history: Path) -> None:
    """Проверяет сохранение пользовательской политики и записей при повторной настройке."""
    run_cli(history, "record", record=attempt())
    source = history.parent / "source.json"
    source.write_text('{"profiles":[]}', encoding="utf-8")
    run_cli(history, "init", "--policy", str(source))
    assert json.loads((history / "resource-policy.json").read_bytes()) == {"profiles": ["worker"]}
    report = json.loads(run_cli(history, "report"))
    assert report["usage"][0]["samples"] == report["performance"][0]["attempts"] == 1


def test_report_accepts_read_only_lock(history: Path) -> None:
    """Проверяет доступ к отчёту при запрете записи в файл блокировки."""
    lock = history / ".history.lock"
    mode = lock.stat().st_mode
    lock.chmod(0o444)
    try:
        assert json.loads(run_cli(history, "report")) == {"usage": [], "performance": []}
    finally:
        lock.chmod(mode)


def test_report_groups_comparable_attempts_and_counts_rework(history: Path) -> None:
    """Разделяет модели и окна, учитывает повторную работу и ошибку прогноза."""
    first = attempt()
    first["windows"].append({**first["windows"][0], "window": "weekly", "after": 69, "estimate": None})
    second = dict(attempt(2), rework=True, defects=2, retries=1, qa="FAIL", ended_at="2026-01-02T01:20:00Z")
    second["windows"][0].update(after=66, estimate=1)
    for row in [first, second, dict(attempt(3), model="example-2")]:
        run_cli(history, "record", record=row)
    report = json.loads(run_cli(history, "report"))
    costs = {(row["model"], row["window"]): row for row in report["usage"]}
    assert len(costs) == 3
    assert costs["example-1", "weekly"]["mae"] is None
    assert costs["example-2", "5h"]["samples"] == 1
    short = costs["example-1", "5h"]
    assert [short[key] for key in ("samples", "mean", "median", "upper", "mae")] == [2, 3, 3, 4, 2]
    quality = next(row for row in report["performance"] if row["model"] == "example-1")
    assert quality["attempts"] == 2 and quality["mean_seconds"] == 900
    assert quality["defects"] == 2 and quality["rework_rate"] == 0.5
    assert quality["qa"]["PASS"] == quality["qa"]["FAIL"] == 1


def test_invalid_deltas_never_influence_estimates(history: Path) -> None:
    """Исключает несопоставимые замеры и сохраняет фактический нулевой расход."""
    changes = [
        {"fresh": False},
        {"shared": True},
        {"before": None},
        {"after": 80},
        {"reset_after": "2026-01-02T10:00:00Z"},
        {"reset_before": "2026-01-02T01:05:00Z", "reset_after": "2026-01-02T01:05:00Z"},
        {"reset_before": None, "reset_after": None},
        {"before": 68},
    ]
    for index, change in enumerate(changes):
        row = attempt(index)
        row["windows"][0].update(change)
        run_cli(history, "record", record=row)
    run_cli(history, "record", record=dict(attempt(8), interrupted=True, qa="UNKNOWN"))
    run_cli(history, "record", record=dict(attempt(9), windows=[]))
    report = json.loads(run_cli(history, "report"))
    assert report["usage"][0]["samples"] == 1 and report["usage"][0]["mean"] == 0
    assert report["performance"][0]["attempts"] == len(changes) + 2


def test_concurrent_writers_and_partial_retry(history: Path) -> None:
    """Проверяет конкуренцию процессов, восстановление пары файлов и конфликт идентификатора."""
    usage = history / "usage-history.jsonl"
    performance = history / "performance-history.jsonl"
    run_cli(history, "record", record=attempt())
    performance.write_bytes(b"")
    assert json.loads(run_cli(history, "report")) == {"usage": [], "performance": []}
    run_cli(history, "record", record=dict(attempt(), retries=2), reject=True)
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(run_cli, history, "record", record=attempt(i)) for i in (1, 1, 2)]
        snapshot = pool.submit(run_cli, history, "report")
        futures.extend(pool.submit(run_cli, history, "record", record=attempt(i)) for i in (3, 4, 2))
        for future in futures:
            future.result()
        report = json.loads(snapshot.result())
        assert sum(row["samples"] for row in report["usage"]) == sum(row["attempts"] for row in report["performance"])
    previous = (usage.read_bytes(), performance.read_bytes())
    for data in previous:
        assert len(data.splitlines()) == 4
        assert {json.loads(line)["attempt_id"] for line in data.splitlines()} == {f"task-{i}" for i in range(1, 5)}
    run_cli(history, "record", record=dict(attempt(), defects=1), reject=True)
    assert (usage.read_bytes(), performance.read_bytes()) == previous


def test_rejects_bad_records_without_persisting_input(history: Path) -> None:
    """Проверяет отказ при лишних полях, личных данных, неверных типах и повторах окна."""
    windows = attempt()["windows"]
    for invalid in (
        {"profile": "private-value@example.invalid"},
        {"payload": "private-value"},
        {"defects": True},
        {"ended_at": "2026-01-02T00:10:00Z"},
        {"ended_at": "2026-01-02T03:10:00"},
        {"windows": windows * 2},
        {"windows": [dict(windows[0], before=101)]},
        {"windows": [dict(windows[0], before=float("nan"))]},
        {"windows": [dict(windows[0], fresh="false")]},
    ):
        output = run_cli(history, "record", record={**attempt(), **invalid}, reject=True)
        assert "private-value" not in output
    assert (history / "usage-history.jsonl").read_bytes() == b""
    assert (history / "performance-history.jsonl").read_bytes() == b""


def test_corrupted_measurement_blocks_subsequent_writes(history: Path) -> None:
    """Проверяет, что повреждённое измерение не попадёт в расчёт и не будет затёрто."""
    run_cli(history, "record", record=attempt())
    path = history / "usage-history.jsonl"
    row = json.loads(path.read_bytes())
    row["actual"] = 15
    damaged = json.dumps(row).encode() + b"\n"
    path.write_bytes(damaged)
    run_cli(history, "report", reject=True)
    run_cli(history, "record", record=attempt(2), reject=True)
    assert path.read_bytes() == damaged
