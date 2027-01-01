"""Проверяет задания CI пользовательского клиента .NET MAUI и сохранение прежних job."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
CI_PATH = ROOT / ".github" / "workflows" / "ci.yml"
PROJECT_PATH = ROOT / "src" / "user" / "client" / "FinanceAI.csproj"
CORE_PROJECT_PATH = ROOT / "src" / "user" / "client" / "Core" / "FinanceAI.Core.csproj"
TEST_PROJECT_PATH = ROOT / "tests" / "user_client" / "FinanceAI.Tests.csproj"

EXISTING_JOBS = (
    "test-backend",
    "test-bank-browser",
    "build-desktop-macos",
    "build-desktop",
    "build-desktop-linux",
)
EXISTING_JOB_MARKERS = {
    "test-backend": (
        "python -m pytest --ignore=tests/connectors/test_bank_driver.py",
        "python scripts/check_solutions.py",
    ),
    "test-bank-browser": ("tests/connectors/test_bank_driver.py",),
    "build-desktop-macos": (
        "dotnet build src/admin/client/frontend/desktop/FinancialAdmin.csproj -c Release",
        "dotnet test tests/desktop/FinancialAdmin.Tests.csproj -c Release",
    ),
    "build-desktop": (
        "dotnet build src/admin/client/frontend/desktop/FinancialAdmin.csproj -c Release",
        "dotnet test tests/desktop/FinancialAdmin.Tests.csproj -c Release",
    ),
    "build-desktop-linux": (
        "dotnet build src/admin/client/frontend/desktop/FinancialAdmin.csproj -c Release",
        "dotnet test tests/desktop/FinancialAdmin.Tests.csproj -c Release",
    ),
}
USER_CLIENT_MARKERS = (
    "src/user/client/FinanceAI.csproj",
    "tests/user_client/FinanceAI.Tests.csproj",
)
TFM_PATTERN = re.compile(r"net11\.0-[A-Za-z0-9.]+")
WORKLOAD_BY_PLATFORM = {
    "android": "maui-android",
    "ios": "maui-ios",
    "maccatalyst": "maui-maccatalyst",
    "windows": "maui-windows",
}


def _load_workflow() -> dict[str, Any]:
    """Читает CI workflow как словарь заданий."""
    loaded = yaml.safe_load(CI_PATH.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def _jobs(workflow: dict[str, Any]) -> dict[str, Any]:
    """Возвращает словарь job из workflow."""
    jobs = workflow["jobs"]
    assert isinstance(jobs, dict)
    return jobs


def _job_text(job: dict[str, Any]) -> str:
    """Сериализует одно задание, чтобы искать команды, секреты и флаги."""
    return yaml.safe_dump(job, sort_keys=False)


def _steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    """Возвращает шаги задания."""
    steps = job.get("steps", [])
    assert isinstance(steps, list)
    return [step for step in steps if isinstance(step, dict)]


def _run_commands(job: dict[str, Any]) -> str:
    """Собирает shell-команды задания в один текст."""
    commands: list[str] = []
    for step in _steps(job):
        run = step.get("run")
        if isinstance(run, str):
            commands.append(run)
    return "\n".join(commands)


def _setup_dotnet_versions(job: dict[str, Any]) -> list[str]:
    """Собирает версии SDK из шагов actions/setup-dotnet."""
    versions: list[str] = []
    for step in _steps(job):
        uses = str(step.get("uses", ""))
        if not uses.startswith("actions/setup-dotnet@"):
            continue
        with_block = step.get("with", {})
        if isinstance(with_block, dict) and "dotnet-version" in with_block:
            versions.append(str(with_block["dotnet-version"]))
    return versions


def _project_target_frameworks() -> set[str]:
    """Извлекает TFM Android, iOS, Mac Catalyst и Windows из FinanceAI.csproj."""
    tree = ET.parse(PROJECT_PATH)
    frameworks: set[str] = set()
    for node in tree.findall(".//TargetFrameworks"):
        if node.text:
            frameworks.update(TFM_PATTERN.findall(node.text))
    return frameworks


def _platform_of(tfm: str) -> str:
    """Определяет платформу по суффиксу TFM."""
    if tfm.endswith("-android"):
        return "android"
    if tfm.endswith("-ios"):
        return "ios"
    if tfm.endswith("-maccatalyst"):
        return "maccatalyst"
    if "-windows" in tfm:
        return "windows"
    raise AssertionError(f"Неизвестная платформа TFM: {tfm}")


def _user_client_jobs(jobs: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Отбирает job, которые собирают или тестируют пользовательский клиент."""
    selected: dict[str, dict[str, Any]] = {}
    for name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        text = _job_text(job)
        if any(marker in text for marker in USER_CLIENT_MARKERS):
            selected[name] = job
    return selected


def test_existing_ci_jobs_are_preserved() -> None:
    """Проверяет, что прежние job Python, bank-browser и Avalonia остаются в CI."""
    workflow = _load_workflow()
    jobs = _jobs(workflow)
    raw = CI_PATH.read_text(encoding="utf-8")

    assert workflow["permissions"] == {"contents": "read"}
    for name in EXISTING_JOBS:
        assert name in jobs
        job_text = _job_text(jobs[name])
        for marker in EXISTING_JOB_MARKERS[name]:
            assert marker in job_text
            assert marker in raw
    assert 'dotnet-version: "10.0.x"' in raw
    assert "runs-on: macos-15" in raw
    assert "runs-on: windows-latest" in raw
    assert "runs-on: ubuntu-latest" in raw


def test_user_client_project_declares_four_release_targets() -> None:
    """Проверяет четыре платформенных TFM приложения и net11.0 у ядра и тестов."""
    frameworks = _project_target_frameworks()
    platforms = {_platform_of(tfm) for tfm in frameworks}

    assert platforms == {"android", "ios", "maccatalyst", "windows"}
    assert "net11.0-android" in frameworks
    assert "net11.0-ios" in frameworks
    assert "net11.0-maccatalyst" in frameworks
    assert "net11.0-windows10.0.19041.0" in frameworks

    core = ET.parse(CORE_PROJECT_PATH).findtext(".//TargetFramework")
    tests = ET.parse(TEST_PROJECT_PATH).findtext(".//TargetFramework")
    assert core == "net11.0"
    assert tests == "net11.0"


def test_ci_builds_every_user_client_tfm_and_runs_core_tests() -> None:
    """Проверяет Release-сборку каждого TFM и запуск платформенно-нейтральных тестов."""
    jobs = _user_client_jobs(_jobs(_load_workflow()))
    commands = "\n".join(_run_commands(job) for job in jobs.values())
    frameworks = _project_target_frameworks()

    assert "dotnet test tests/user_client/FinanceAI.Tests.csproj -c Release" in commands
    for tfm in sorted(frameworks):
        matching = [
            command
            for command in commands.splitlines()
            if "dotnet build src/user/client/FinanceAI.csproj" in command
            and "-c Release" in command
            and f"-f {tfm}" in command
        ]
        assert matching, f"В CI нет Release-сборки для {tfm}"
        if _platform_of(tfm) == "ios":
            assert any("iossimulator" in command for command in matching)


def test_user_client_jobs_install_sdk_workloads_and_select_xcode() -> None:
    """Проверяет явный SDK 11.0.101, workload MAUI и выбор Xcode на macOS."""
    jobs = _user_client_jobs(_jobs(_load_workflow()))
    frameworks = _project_target_frameworks()
    platforms_seen: set[str] = set()

    assert jobs
    for job in jobs.values():
        versions = _setup_dotnet_versions(job)
        assert versions, "Задание пользовательского клиента должно явно ставить .NET SDK"
        assert all(version == "11.0.101" for version in versions)
        commands = _run_commands(job)
        assert "dotnet --version" in commands

        for tfm in frameworks:
            if f"-f {tfm}" not in commands:
                continue
            platform = _platform_of(tfm)
            platforms_seen.add(platform)
            workload = WORKLOAD_BY_PLATFORM[platform]
            assert "dotnet workload install" in commands
            assert workload in commands
            assert "--version 11.0.101.1" in commands
            if platform == "android":
                assert "setup-java@" in _job_text(job)
                assert "ANDROID_HOME" in commands or "ANDROID_SDK_ROOT" in commands
            if platform in {"ios", "maccatalyst"}:
                assert job.get("runs-on") == "xcode-27"
                assert "xcode-select" in commands
                assert "MD_APPLE_SDK_ROOT" in commands
                assert "Xcode 27.2" in commands
            if platform == "windows":
                assert job.get("runs-on") == "windows-latest"

    assert platforms_seen == {"android", "ios", "maccatalyst", "windows"}
    core_jobs = [
        job
        for job in jobs.values()
        if "dotnet test tests/user_client/FinanceAI.Tests.csproj -c Release" in _run_commands(job)
    ]
    assert core_jobs
    for job in core_jobs:
        assert _setup_dotnet_versions(job) == ["11.0.101"]


def test_user_client_jobs_do_not_use_secrets_or_continue_on_error() -> None:
    """Проверяет отсутствие секретов PR и маскировки ошибок в заданиях клиента."""
    jobs = _user_client_jobs(_jobs(_load_workflow()))
    assert jobs
    for name, job in jobs.items():
        text = _job_text(job)
        assert "secrets." not in text, name
        assert job.get("continue-on-error") not in {True, "true"}
        for step in _steps(job):
            assert step.get("continue-on-error") not in {True, "true"}
            assert "secrets." not in yaml.safe_dump(step, sort_keys=False)


def test_android_credentials_and_asset_statements_are_android_only() -> None:
    raw = PROJECT_PATH.read_text(encoding="utf-8")
    assert '<FinanceEnrollmentOrigin Condition="\'$(FinanceEnrollmentOrigin)\' == \'\'">https://enroll.finance-ai.site</FinanceEnrollmentOrigin>' in raw
    assert '<FinanceUserOrigin Condition="\'$(FinanceUserOrigin)\' == \'\'">https://user.finance-ai.site</FinanceUserOrigin>' in raw
    assert 'Xamarin.AndroidX.Credentials" Version="1.6.0.1" Condition="$([MSBuild]::GetTargetPlatformIdentifier(\'$(TargetFramework)\')) == \'android\'"' in raw
    assert 'Xamarin.AndroidX.Credentials.PlayServicesAuth" Version="1.6.0.3" Condition="$([MSBuild]::GetTargetPlatformIdentifier(\'$(TargetFramework)\')) == \'android\'"' in raw
    manifest = (ROOT / "src/user/client/Platforms/Android/AndroidManifest.xml").read_text(encoding="utf-8")
    assert 'android:name="asset_statements" android:resource="@string/asset_statements"' in manifest
    assert "FinanceEnrollmentOrigin" in raw and "FinanceUserOrigin" in raw
