"""Проверяет ручной workflow доверенной подписи клиентов и CLI проверки артефактов."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
from types import ModuleType
from typing import Any
import xml.etree.ElementTree as ET

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "sign-clients.yml"
PLATFORM_WORKFLOW_PATH = ROOT / ".github" / "workflows" / "client-platforms.yml"
CI_PATH = ROOT / ".github" / "workflows" / "ci.yml"
USER_CLIENT_PROJECT = ROOT / "src" / "user" / "client" / "FinanceAI.csproj"
VERIFY_SCRIPT = ROOT / "scripts" / "workstation" / "verify_client_signatures.py"
SIGNING_TARGETS = (
    "admin-windows",
    "admin-macos",
    "user-android",
    "user-ios",
    "user-maccatalyst",
    "user-windows",
)
JOB_BY_TARGET = {
    "admin-windows": "sign-admin-windows",
    "admin-macos": "sign-admin-macos",
    "user-android": "sign-user-android",
    "user-ios": "sign-user-ios",
    "user-maccatalyst": "sign-user-maccatalyst",
    "user-windows": "sign-user-windows",
}
ANDROID_PIN = "ab" * 32
TRUSTED_ANDROID_ENV = {
    "FINANCE_AI_REQUIRE_TRUSTED_SIGNING": "true",
    "ANDROID_KEYSTORE_PATH": "/tmp/release.keystore",
    "ANDROID_KEY_ALIAS": "financeai-release",
    "ANDROID_KEYSTORE_PASSWORD": "store-secret-value",
    "ANDROID_KEY_PASSWORD": "key-secret-value",
    "ANDROID_EXPECTED_CERT_SHA256": ANDROID_PIN,
}
TRUSTED_APPLE_ENV = {
    "FINANCE_AI_REQUIRE_TRUSTED_SIGNING": "true",
    "APPLE_CERTIFICATE_PATH": "/tmp/apple.p12",
    "APPLE_CERTIFICATE_PASSWORD": "apple-secret-value",
    "APPLE_PROVISIONING_PROFILE_PATH": "/tmp/profile.provisionprofile",
    "APPLE_CODESIGN_IDENTITY": "Developer ID Application: Finance AI LLC (TEAMID12)",
    "APPLE_NOTARY_KEY_PATH": "/tmp/notary.p8",
    "APPLE_NOTARY_KEY_ID": "ABC123KEY",
    "APPLE_NOTARY_ISSUER_ID": "11111111-2222-3333-4444-555555555555",
}
TRUSTED_WINDOWS_ENV = {
    "FINANCE_AI_REQUIRE_TRUSTED_SIGNING": "true",
    "WINDOWS_SIGNING_PFX_PATH": "/tmp/authenticode.pfx",
    "WINDOWS_SIGNING_PFX_PASSWORD": "windows-secret-value",
    "WINDOWS_TIMESTAMP_URL": "https://timestamp.digicert.com",
    "WINDOWS_SIGNING_CERT_SUBJECT": "CN=Finance AI LLC",
    "WINDOWS_SIGNING_CERT_ISSUER": "CN=Trusted Publisher CA",
}


def _load_module(module_name: str, path: Path) -> ModuleType:
    """Загружает CLI проверки подписей без установки пакета."""
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


verify = _load_module("verify_client_signatures", VERIFY_SCRIPT)


def _load_workflow(path: Path) -> dict[str, Any]:
    """Читает GitHub workflow как словарь."""
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def _jobs(workflow: dict[str, Any]) -> dict[str, Any]:
    """Возвращает словарь заданий workflow."""
    jobs = workflow["jobs"]
    assert isinstance(jobs, dict)
    return jobs


def _steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    """Возвращает шаги задания."""
    steps = job.get("steps", [])
    assert isinstance(steps, list)
    return [step for step in steps if isinstance(step, dict)]


def _run_commands(job: dict[str, Any]) -> str:
    """Собирает shell-команды задания."""
    commands: list[str] = []
    for step in _steps(job):
        run = step.get("run")
        if isinstance(run, str):
            commands.append(run)
    return "\n".join(commands)


def _completed(argv: list[str], returncode: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    """Создаёт синтетический результат внешней команды проверки."""
    return subprocess.CompletedProcess(argv, returncode, stdout, stderr)


def test_sign_clients_workflow_is_manual_and_fail_closed() -> None:
    """Проверяет workflow_dispatch, минимальные права, preflight и очистку секретов."""
    raw = WORKFLOW_PATH.read_text(encoding="utf-8")
    workflow = _load_workflow(WORKFLOW_PATH)
    trigger = workflow.get("on", workflow.get(True))
    assert isinstance(trigger, dict)
    assert set(trigger) == {"workflow_dispatch"}
    assert "pull_request" not in trigger
    assert "\npull_request:" not in raw
    assert workflow["permissions"] == {"contents": "read"}
    inputs = trigger["workflow_dispatch"]["inputs"]["target"]["options"]
    assert inputs == [*SIGNING_TARGETS, "all"]

    jobs = _jobs(workflow)
    assert "preflight" in jobs
    preflight_commands = _run_commands(jobs["preflight"])
    assert "verify_client_signatures.py preflight" in preflight_commands
    assert "--trusted" in preflight_commands

    for target, job_name in JOB_BY_TARGET.items():
        assert job_name in jobs
        job = jobs[job_name]
        assert job.get("needs") == "preflight" or job.get("needs") == ["preflight"]
        condition = str(job.get("if", ""))
        assert target in condition
        assert "all" in condition
        assert job.get("continue-on-error") not in {True, "true"}
        commands = _run_commands(job)
        assert "verify_client_signatures.py preflight" in commands
        preflight_at = commands.index("verify_client_signatures.py preflight")
        build_markers = ("dotnet publish", "build.ps1", "build.sh", "dotnet build")
        build_positions = [commands.index(marker) for marker in build_markers if marker in commands]
        assert build_positions, job_name
        assert preflight_at < min(build_positions)
        cleanup_steps = [step for step in _steps(job) if str(step.get("if", "")).replace(" ", "") == "always()"]
        assert cleanup_steps, job_name
        assert any("signing" in str(step.get("run", "")).lower() or "remove-item" in str(step.get("run", "")).lower()
                   or "rm -rf" in str(step.get("run", "")) for step in cleanup_steps)
        for step in _steps(job):
            name = str(step.get("name", "")).lower()
            if any(token in name for token in ("sign", "verify", "preflight", "notar")):
                assert step.get("continue-on-error") not in {True, "true"}
        lowered = yaml.safe_dump(job, sort_keys=False).lower()
        assert "echo $" not in lowered
        assert "printenv" not in lowered


def test_unsigned_ci_and_platform_workflows_keep_zero_publisher_secrets() -> None:
    """Проверяет, что PR CI и платформенный smoke не получают секреты издателя."""
    ci_raw = CI_PATH.read_text(encoding="utf-8")
    platform_raw = PLATFORM_WORKFLOW_PATH.read_text(encoding="utf-8")
    for secret_name in (
        "ANDROID_RELEASE_KEYSTORE_BASE64",
        "APPLE_CERTIFICATE_BASE64",
        "WINDOWS_SIGNING_PFX_BASE64",
        "WINDOWS_SIGNING_PFX_PASSWORD",
    ):
        assert secret_name not in ci_raw
        assert secret_name not in platform_raw
    platform = _load_workflow(PLATFORM_WORKFLOW_PATH)
    trigger = platform.get("on", platform.get(True))
    assert trigger == "workflow_dispatch" or (isinstance(trigger, dict) and set(trigger) == {"workflow_dispatch"})
    assert platform["permissions"] == {"contents": "read"}
    assert "secrets." not in platform_raw


def test_preflight_allows_unsigned_local_builds() -> None:
    """Проверяет, что без доверенного режима пустая среда не блокирует локальную сборку."""
    verify.preflight("all", {}, trusted=False)


@pytest.mark.parametrize(
    ("target", "environ"),
    [
        ("user-android", {"FINANCE_AI_REQUIRE_TRUSTED_SIGNING": "true"}),
        ("admin-macos", {"FINANCE_AI_REQUIRE_TRUSTED_SIGNING": "true"}),
        ("admin-windows", {"FINANCE_AI_REQUIRE_TRUSTED_SIGNING": "true"}),
        (
            "user-android",
            {
                **TRUSTED_ANDROID_ENV,
                "ANDROID_KEY_ALIAS": "androiddebugkey",
            },
        ),
        (
            "user-android",
            {
                **TRUSTED_ANDROID_ENV,
                "ANDROID_KEYSTORE_PATH": "/tmp/debug.keystore",
            },
        ),
        (
            "admin-windows",
            {
                **TRUSTED_WINDOWS_ENV,
                "WINDOWS_SIGNING_CERT_SUBJECT": "CN=Self-Signed Test",
                "WINDOWS_SIGNING_CERT_ISSUER": "CN=Self-Signed Test",
            },
        ),
        (
            "admin-macos",
            {
                **TRUSTED_APPLE_ENV,
                "APPLE_CODESIGN_IDENTITY": "-",
            },
        ),
        (
            "user-windows",
            {
                **TRUSTED_WINDOWS_ENV,
                "WINDOWS_SIGNING_PFX_PASSWORD": "placeholder",
            },
        ),
    ],
)
def test_preflight_fail_closed_on_missing_placeholder_or_debug_material(
    target: str,
    environ: dict[str, str],
) -> None:
    """Проверяет отказ preflight при пустых, шаблонных и отладочных материалах."""
    with pytest.raises(verify.SigningError):
        verify.preflight(target, environ, trusted=True)


def test_preflight_accepts_complete_trusted_environment() -> None:
    """Проверяет успешный preflight для полной доверенной среды всех целей."""
    environ = {**TRUSTED_ANDROID_ENV, **TRUSTED_APPLE_ENV, **TRUSTED_WINDOWS_ENV}
    verify.preflight("all", environ, trusted=True)


def test_android_fingerprint_continuity_match_and_mismatch(tmp_path: Path) -> None:
    """Проверяет совпадение и отказ закреплённого SHA-256 сертификата Android."""
    artifact = tmp_path / "client.apk"
    artifact.write_bytes(b"apk")
    digest = ":".join(ANDROID_PIN[index : index + 2] for index in range(0, 64, 2))

    def matching_runner(argv: list[str] | tuple[str, ...]) -> subprocess.CompletedProcess[str]:
        return _completed(list(argv), stdout=f"Signer #1 certificate SHA-256 digest: {digest}\n")

    assert verify.verify_android_artifact(artifact, ANDROID_PIN, runner=matching_runner) == ANDROID_PIN

    def mismatch_runner(argv: list[str] | tuple[str, ...]) -> subprocess.CompletedProcess[str]:
        other = "cd" * 32
        return _completed(list(argv), stdout=f"SHA-256 digest: {other}\n")

    with pytest.raises(verify.SigningError, match="не совпадает"):
        verify.verify_android_artifact(artifact, ANDROID_PIN, runner=mismatch_runner)


def test_windows_authenticode_requires_rfc3161_timestamp(tmp_path: Path) -> None:
    """Проверяет Authenticode verify и обязательную метку времени RFC 3161."""
    artifact = tmp_path / "FinancialAdmin.exe"
    artifact.write_bytes(b"exe")
    seen: list[list[str]] = []

    def runner(argv: list[str] | tuple[str, ...]) -> subprocess.CompletedProcess[str]:
        command = list(argv)
        seen.append(command)
        return _completed(command, stdout="Successfully verified\nThe signature is timestamped: 2026-12-31\n")

    verify.verify_windows_artifact(artifact, runner=runner)
    assert seen[0][1:5] == ["verify", "/pa", "/all", "/v"]

    def missing_timestamp(argv: list[str] | tuple[str, ...]) -> subprocess.CompletedProcess[str]:
        return _completed(list(argv), stdout="Successfully verified\n")

    with pytest.raises(verify.SigningError, match="RFC 3161"):
        verify.verify_windows_artifact(artifact, runner=missing_timestamp)


def test_apple_verification_runs_codesign_spctl_and_stapler(tmp_path: Path) -> None:
    """Проверяет обязательные команды codesign, spctl и stapler для Apple-артефакта."""
    artifact = tmp_path / "Finance AI Admin.app"
    artifact.mkdir()
    seen: list[list[str]] = []

    def runner(argv: list[str] | tuple[str, ...]) -> subprocess.CompletedProcess[str]:
        command = list(argv)
        seen.append(command)
        return _completed(command)

    verify.verify_apple_artifact(artifact, runner=runner)
    flattened = [" ".join(command) for command in seen]
    assert any(command[:4] == ["codesign", "--verify", "--deep", "--strict"] for command in seen)
    assert any(command[0] == "spctl" for command in seen)
    assert any(command[:3] == ["xcrun", "stapler", "validate"] for command in seen)
    assert flattened

    def failing_codesign(argv: list[str] | tuple[str, ...]) -> subprocess.CompletedProcess[str]:
        command = list(argv)
        code = 1 if command[0] == "codesign" else 0
        return _completed(command, returncode=code)

    with pytest.raises(verify.SigningError, match="codesign"):
        verify.verify_apple_artifact(artifact, runner=failing_codesign)


def test_release_manifest_generation_and_verification(tmp_path: Path) -> None:
    """Проверяет запись SHA-256 манифеста и отказ при подмене файла."""
    root = tmp_path / "release"
    root.mkdir()
    payload = root / "client.bin"
    payload.write_bytes(b"release-bytes")
    manifest_path = root / "release-manifest.json"
    written = verify.write_release_manifest(root, manifest_path)
    assert written["files"]["client.bin"] == verify.sha256_file(payload)
    verify.verify_release_manifest(root, manifest_path)

    payload.write_bytes(b"tampered")
    with pytest.raises(verify.SigningError, match="не совпадает"):
        verify.verify_release_manifest(root, manifest_path)


def test_cli_preflight_and_manifest_roundtrip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет CLI preflight и verify-manifest без живых сертификатов издателя."""
    for key, value in TRUSTED_WINDOWS_ENV.items():
        monkeypatch.setenv(key, value)
    assert verify.main(["preflight", "--target", "admin-windows", "--trusted"]) == 0

    root = tmp_path / "bundle"
    root.mkdir()
    (root / "setup.bin").write_bytes(b"setup")
    manifest = root / "manifest.json"
    assert verify.main(["verify-manifest", "--root", str(root), "--manifest", str(manifest), "--write"]) == 0
    loaded = json.loads(manifest.read_text(encoding="utf-8"))
    assert loaded["algorithm"] == "sha256"


def test_preflight_errors_do_not_include_secret_values() -> None:
    """Проверяет, что отказ preflight не возвращает значения паролей."""
    environ = {
        **TRUSTED_ANDROID_ENV,
        "ANDROID_KEY_ALIAS": "androiddebugkey",
    }
    with pytest.raises(verify.SigningError) as exc_info:
        verify.preflight("user-android", environ, trusted=True)
    message = str(exc_info.value)
    assert "store-secret-value" not in message
    assert "key-secret-value" not in message


def test_workflow_run_blocks_do_not_interpolate_inputs() -> None:
    """Проверяет, что цель подписи передаётся через env, а не через inputs в run."""
    workflow = _load_workflow(WORKFLOW_PATH)
    raw = WORKFLOW_PATH.read_text(encoding="utf-8")
    assert "SIGNING_TARGET: ${{ inputs.target }}" in raw
    for job in _jobs(workflow).values():
        if not isinstance(job, dict):
            continue
        for step in _steps(job):
            run = step.get("run")
            if isinstance(run, str):
                assert "${{ inputs." not in run
                assert "${{inputs." not in run
    preflight_env = None
    for step in _steps(_jobs(workflow)["preflight"]):
        if step.get("name") == "Validate trusted signing environment":
            preflight_env = step.get("env", {})
    assert isinstance(preflight_env, dict)
    assert preflight_env.get("SIGNING_TARGET") == "${{ inputs.target }}"
    assert '"$SIGNING_TARGET"' in _run_commands(_jobs(workflow)["preflight"])


def test_windows_pwsh_steps_fail_closed_on_native_exit_codes() -> None:
    """Проверяет fail-closed обработку кодов возврата в pwsh-шагах Windows."""
    jobs = _jobs(_load_workflow(WORKFLOW_PATH))
    for job_name in ("sign-admin-windows", "sign-user-windows"):
        job = jobs[job_name]
        for step in _steps(job):
            run = step.get("run")
            if not isinstance(run, str):
                continue
            shell = str(step.get("shell", "pwsh" if job.get("runs-on") == "windows-latest" else ""))
            if shell != "pwsh" and step.get("shell") != "pwsh":
                if job.get("runs-on") != "windows-latest" or step.get("shell") == "bash":
                    continue
            if "python " in run or "choco " in run or "dotnet " in run or "build.ps1" in run:
                assert "$PSNativeCommandUseErrorActionPreference = $true" in run or "if ($LASTEXITCODE" in run
                native_lines = [
                    line.strip()
                    for line in run.splitlines()
                    if line.strip().startswith(("python ", "choco ", "dotnet ", "./src/"))
                ]
                if native_lines:
                    assert "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }" in run
    verify_commands = _run_commands(jobs["sign-admin-windows"])
    assert "bundle/backend/FinancialAdmin.exe" in verify_commands
    install_step = next(step for step in _steps(jobs["sign-admin-windows"]) if step.get("name") == "Install packaging tools")
    assert "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }" in str(install_step.get("run"))


def test_macos_admin_build_step_receives_certificate_password() -> None:
    """Проверяет, что сборка admin-macos получает APPLE_CERTIFICATE_PASSWORD."""
    job = _jobs(_load_workflow(WORKFLOW_PATH))["sign-admin-macos"]
    build_step = next(step for step in _steps(job) if step.get("name") == "Build and sign macOS admin package")
    env = build_step.get("env", {})
    assert isinstance(env, dict)
    assert env.get("APPLE_CERTIFICATE_PASSWORD") == "${{ secrets.APPLE_CERTIFICATE_PASSWORD }}"
    import_step = next(step for step in _steps(job) if step.get("name") == "Import Apple signing materials")
    assert "-T /usr/bin/productsign" in str(import_step.get("run"))


def test_apple_pkg_ios_and_macos_verification_paths(tmp_path: Path) -> None:
    """Проверяет раздельные команды pkgutil, iOS codesign и macOS stapler."""
    pkg = tmp_path / "FinancialAdmin-arm64.pkg"
    pkg.write_bytes(b"pkg")
    ios_app = tmp_path / "FinanceAI.app"
    ios_app.mkdir()
    mac_app = tmp_path / "Finance AI Admin.app"
    mac_app.mkdir()
    catalyst_app = tmp_path / "FinanceAI-catalyst.app"
    catalyst_app.mkdir()

    pkg_seen: list[list[str]] = []
    ios_seen: list[list[str]] = []
    mac_seen: list[list[str]] = []
    catalyst_seen: list[list[str]] = []

    def collector(bucket: list[list[str]]):
        def runner(argv: list[str] | tuple[str, ...]) -> subprocess.CompletedProcess[str]:
            command = list(argv)
            bucket.append(command)
            return _completed(command)

        return runner

    verify.verify_apple_artifact(pkg, runner=collector(pkg_seen), apple_kind="macos")
    assert pkg_seen[0][:2] == ["pkgutil", "--check-signature"]
    assert all(command[0] != "codesign" for command in pkg_seen)
    assert any(command[:4] == ["spctl", "--assess", "--type", "install"] for command in pkg_seen)
    assert any(command[:3] == ["xcrun", "stapler", "validate"] for command in pkg_seen)

    verify.verify_apple_artifact(ios_app, runner=collector(ios_seen), apple_kind="ios")
    assert ios_seen == [["codesign", "--verify", "--deep", "--strict", str(ios_app)]]

    verify.verify_apple_artifact(mac_app, runner=collector(mac_seen), apple_kind="macos")
    assert any(command[0] == "codesign" for command in mac_seen)
    assert any(command[0] == "spctl" for command in mac_seen)
    assert any(command[:3] == ["xcrun", "stapler", "validate"] for command in mac_seen)

    verify.verify_apple_artifact(catalyst_app, runner=collector(catalyst_seen), apple_kind="maccatalyst")
    assert any(command[0] == "codesign" for command in catalyst_seen)
    assert all(command[:3] != ["xcrun", "stapler", "validate"] for command in catalyst_seen)

    stapled: list[list[str]] = []
    verify.verify_apple_artifact(
        catalyst_app,
        runner=collector(stapled),
        apple_kind="maccatalyst",
        require_stapled=True,
    )
    assert any(command[:3] == ["xcrun", "stapler", "validate"] for command in stapled)

    workflow = _load_workflow(WORKFLOW_PATH)
    ios_verify = _run_commands(_jobs(workflow)["sign-user-ios"])
    catalyst_verify = _run_commands(_jobs(workflow)["sign-user-maccatalyst"])
    macos_verify = _run_commands(_jobs(workflow)["sign-admin-macos"])
    assert "--platform ios" in ios_verify
    assert "--platform maccatalyst" in catalyst_verify
    assert "--require-stapled" in catalyst_verify
    assert "notarytool submit" in catalyst_verify
    assert "--platform macos" in macos_verify
    assert "FinancialAdmin-arm64.pkg" in macos_verify


@pytest.mark.parametrize(
    ("target", "environ"),
    [
        (
            "user-android",
            {
                **{key: value for key, value in TRUSTED_ANDROID_ENV.items() if key != "ANDROID_KEYSTORE_PATH"},
                "ANDROID_KEYSTORE_BASE64": "placeholder",
            },
        ),
        (
            "admin-windows",
            {
                **{key: value for key, value in TRUSTED_WINDOWS_ENV.items() if key != "WINDOWS_SIGNING_PFX_PATH"},
                "WINDOWS_SIGNING_PFX_BASE64": "changeme",
            },
        ),
        (
            "admin-macos",
            {
                **{key: value for key, value in TRUSTED_APPLE_ENV.items() if key != "APPLE_CERTIFICATE_PATH"},
                "APPLE_CERTIFICATE_BASE64": "placeholder",
            },
        ),
        (
            "user-ios",
            {
                **TRUSTED_APPLE_ENV,
                "APPLE_PROVISIONING_PROFILE_PATH": "",
                "APPLE_PROVISIONING_PROFILE_BASE64": "todo",
            },
        ),
        (
            "admin-macos",
            {
                **TRUSTED_APPLE_ENV,
                "APPLE_NOTARY_KEY_ID": "placeholder",
            },
        ),
        (
            "user-maccatalyst",
            {
                **TRUSTED_APPLE_ENV,
                "APPLE_NOTARY_ISSUER_ID": "example",
            },
        ),
        (
            "admin-macos",
            {
                **{key: value for key, value in TRUSTED_APPLE_ENV.items() if not key.startswith("APPLE_NOTARY_")},
                "APPLE_ID": "release@financeai.test",
                "APPLE_TEAM_ID": "TEAMID12",
                "APPLE_APP_SPECIFIC_PASSWORD": "dummy",
            },
        ),
    ],
)
def test_preflight_rejects_placeholder_certificate_and_notary_values(
    target: str,
    environ: dict[str, str],
) -> None:
    """Проверяет fail-closed отказ на шаблонные сертификаты, профили и notary-переменные."""
    with pytest.raises(verify.SigningError):
        verify.preflight(target, environ, trusted=True)


MSBUILD_PROPERTY_PATTERN = re.compile(r"-p:([A-Za-z][A-Za-z0-9_]*)=")
SECRET_ASSIGNMENT_PROPERTIES = (
    "AndroidSigningKeyStore",
    "AndroidSigningKeyAlias",
    "AndroidSigningStorePass",
    "AndroidSigningKeyPass",
    "CodesignKey",
    "CodesignProvision",
    "CodesignKeychain",
    "PackageCertificateKeyFile",
    "PackageCertificatePassword",
    "PackageCertificateThumbprint",
    "PackageCertificateKeyFilePassword",
)
HARDCODED_SECRET_MARKERS = (
    ".keystore",
    ".jks",
    ".pfx",
    ".p12",
    ".mobileprovision",
    ".provisionprofile",
    "store-secret",
    "key-secret",
    "apple-secret",
    "windows-secret",
)


def _project_property_nodes() -> list[ET.Element]:
    """Возвращает узлы свойств FinanceAI.csproj без пространств имён."""
    tree = ET.parse(USER_CLIENT_PROJECT)
    return [node for node in tree.findall(".//PropertyGroup/*") if isinstance(node.tag, str)]


def _project_property_map() -> dict[str, list[tuple[str, str]]]:
    """Собирает значения и условия свойств MAUI-проекта."""
    collected: dict[str, list[tuple[str, str]]] = {}
    for node in _project_property_nodes():
        collected.setdefault(node.tag, []).append(((node.text or "").strip(), node.attrib.get("Condition", "")))
    return collected


def _workflow_msbuild_properties(job_name: str) -> set[str]:
    """Извлекает имена свойств MSBuild, которые workflow передаёт через -p:."""
    commands = _run_commands(_jobs(_load_workflow(WORKFLOW_PATH))[job_name])
    return set(MSBUILD_PROPERTY_PATTERN.findall(commands))


def test_user_client_csproj_has_no_hardcoded_signing_secrets() -> None:
    """Проверяет, что FinanceAI.csproj не содержит хранилища, пароли и удостоверения издателя."""
    raw = USER_CLIENT_PROJECT.read_text(encoding="utf-8")
    lowered = raw.lower()
    for marker in HARDCODED_SECRET_MARKERS:
        assert marker not in lowered
    properties = _project_property_map()
    for name in SECRET_ASSIGNMENT_PROPERTIES:
        assert name not in properties
    assert "AndroidSigning" not in raw
    assert "<PackageCertificate" not in raw


def test_user_client_csproj_keeps_unsigned_ci_defaults() -> None:
    """Проверяет неподписанные значения по умолчанию для локальной сборки и PR CI."""
    properties = _project_property_map()
    android_keystore = properties["AndroidKeyStore"]
    assert android_keystore
    assert all(value.lower() == "false" for value, _condition in android_keystore)
    assert any("AndroidKeyStore" in condition and "== ''" in condition for _value, condition in android_keystore)

    package_format = properties["AndroidPackageFormat"]
    assert any(value.lower() == "apk" for value, _condition in package_format)
    package_formats = properties["AndroidPackageFormats"]
    assert any("AndroidPackageFormat" in value or value.lower() == "apk" for value, _condition in package_formats)

    ready_to_run = properties["PublishReadyToRun"]
    assert any(value.lower() == "false" and "net11.0-android" in condition for value, condition in ready_to_run)

    windows_package = properties["WindowsPackageType"]
    assert any(value == "None" for value, _condition in windows_package)
    appx_signing = properties["AppxPackageSigningEnabled"]
    assert all(value.lower() == "false" for value, _condition in appx_signing)

    enable_signing = properties["EnableCodeSigning"]
    assert any(value.lower() == "false" and "CodesignKey" in condition for value, condition in enable_signing)
    assert any(value.lower() == "true" and "CodesignKey" in condition for value, condition in enable_signing)

    ci_raw = CI_PATH.read_text(encoding="utf-8")
    for token in (
        "AndroidKeyStore=true",
        "AndroidSigningKeyStore",
        "AndroidSigningStorePass",
        "CodesignKey",
        "CodesignProvision",
        "EnableCodeSigning=true",
        "PackageCertificate",
        "AppxPackageSigningEnabled=true",
    ):
        assert token not in ci_raw


def test_user_client_csproj_accepts_sign_clients_msbuild_properties() -> None:
    """Проверяет совместимость свойств проекта с -p: ручного workflow доверенной подписи."""
    properties = _project_property_map()
    android_props = _workflow_msbuild_properties("sign-user-android")
    ios_props = _workflow_msbuild_properties("sign-user-ios")
    catalyst_props = _workflow_msbuild_properties("sign-user-maccatalyst")
    windows_commands = _run_commands(_jobs(_load_workflow(WORKFLOW_PATH))["sign-user-windows"])

    assert {
        "AndroidKeyStore",
        "AndroidSigningKeyStore",
        "AndroidSigningKeyAlias",
        "AndroidSigningStorePass",
        "AndroidSigningKeyPass",
    } <= android_props
    assert {"CodesignKey", "CodesignProvision"} <= ios_props
    assert {"CodesignKey", "CodesignProvision"} <= catalyst_props
    assert "dotnet publish src/user/client/FinanceAI.csproj" in windows_commands

    # Значение false по умолчанию не блокирует -p:AndroidKeyStore=true из workflow.
    assert any(value.lower() == "false" for value, _condition in properties["AndroidKeyStore"])
    assert "AndroidSigningKeyStore" not in properties
    assert "CodesignKey" not in properties
    assert "CodesignProvision" not in properties

    entitlements = properties["CodesignEntitlements"]
    assert any(
        value.replace("\\", "/") == "Platforms/MacCatalyst/Entitlements.plist" and "EnableCodeSigning" in condition
        for value, condition in entitlements
    )
    hardened = properties["UseHardenedRuntime"]
    assert any(value.lower() == "true" and "EnableCodeSigning" in condition for value, condition in hardened)
    assert (ROOT / "src" / "user" / "client" / "Platforms" / "MacCatalyst" / "Entitlements.plist").is_file()

    # Windows сохраняет unpackaged-путь CI и допускает packaged-свойства только с CLI.
    assert any(value == "None" for value, _condition in properties["WindowsPackageType"])
    assert "PackageCertificateKeyFile" not in properties
    enable_signing = properties["EnableCodeSigning"]
    assert any("PackageCertificateKeyFile" in condition for _value, condition in enable_signing)


def test_sign_user_jobs_install_profiles_prefer_signed_apk_and_upload_artifacts() -> None:
    """Проверяет выбор *-Signed.apk, установку профилей Apple по UUID и загрузку артефактов sign-user-*."""
    jobs = _jobs(_load_workflow(WORKFLOW_PATH))

    android_commands = _run_commands(jobs["sign-user-android"])
    assert "*-Signed.apk" in android_commands

    for name, extension in (("sign-user-ios", ".mobileprovision"), ("sign-user-maccatalyst", ".provisionprofile")):
        commands = _run_commands(jobs[name])
        assert "Library/MobileDevice/Provisioning Profiles" in commands
        assert f"$profile_uuid{extension}" in commands
        assert '-p:CodesignProvision="$APPLE_PROVISIONING_PROFILE_UUID"' in commands
        assert "APPLE_PROVISIONING_PROFILE_INSTALLED" in commands
        assert "rm -f \"$APPLE_PROVISIONING_PROFILE_INSTALLED\"" in commands

    for name in ("sign-user-android", "sign-user-ios", "sign-user-maccatalyst", "sign-user-windows"):
        upload_steps = [
            step for step in _steps(jobs[name]) if str(step.get("uses", "")).startswith("actions/upload-artifact@")
        ]
        assert upload_steps, f"{name} должен публиковать подписанный артефакт"
        assert upload_steps[0].get("with", {}).get("if-no-files-found") == "error"
