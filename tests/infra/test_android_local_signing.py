"""Проверяет локальную подпись Android, закрытые пути и отсутствие утечки секретов."""

from __future__ import annotations

from base64 import urlsafe_b64encode
from collections.abc import Callable, Mapping, Sequence
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "workstation" / "sign_android_local.py"
PASSWORD = "Release-Key-12!"
MARKER = "SYNTHETIC-SECRET-MARKER-9f3a"
DER = b"finance-ai-android-release-cert"
DIGEST = sha256(DER).digest()
FINGERPRINT = ":".join(f"{byte:02X}" for byte in DIGEST)
APK_HASH = urlsafe_b64encode(DIGEST).decode("ascii").rstrip("=")
ASSETLINKS = (
    '[{"relation":["delegate_permission/common.get_login_creds"],'
    '"target":{"namespace":"android_app","package_name":"org.financeai.client",'
    f'"sha256_cert_fingerprints":["{FINGERPRINT}"]}}}}]'
)


def _load_module() -> ModuleType:
    """Загружает CLI локальной подписи без установки пакета."""
    spec = importlib.util.spec_from_file_location("sign_android_local", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


signer = _load_module()


def _private_dir(path: Path) -> Path:
    """Создаёт каталог и закрывает его права доступа для текущей ОС."""
    path.mkdir(parents=True, exist_ok=True)
    signer.apply_private_permissions(path)
    return path


def _password_reader(password: str = PASSWORD, confirm: str | None = None) -> Callable[[str], str]:
    """Возвращает источник пароля без обращения к терминалу."""
    values = [password, password if confirm is None else confirm]
    iterator = iter(values)

    def reader(_prompt: str) -> str:
        """Отдаёт очередное заранее заданное значение пароля."""
        return next(iterator)

    return reader


def _completed(argv: Sequence[str], returncode: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    """Собирает завершённый процесс для подмены внешней команды."""
    return subprocess.CompletedProcess(list(argv), returncode, stdout, stderr)


class FakeTools:
    """Имитирует keytool, dotnet, apksigner и aapt и запоминает аргументы."""

    def __init__(self, directory: Path) -> None:
        """Готовит журнал вызовов и каталог хранилища."""
        self.directory = directory
        self.calls: list[list[str]] = []
        self.envs: list[Mapping[str, str] | None] = []
        self.fail_publish = False
        self.package_name = "org.financeai.client"
        self.version_code = "2"
        self.signer_fingerprint = FINGERPRINT
        self.extra_signer = False
        self.debug_signer = False
        self.stale_apk = False
        self.apk_name = "org.financeai.client-Signed.apk"
        self.export_alias = signer.KEY_ALIAS

    def resolve(self, name: str) -> str:
        """Возвращает устойчивое имя утилиты без поиска в PATH."""
        return name

    def __call__(
        self,
        argv: Sequence[str],
        cwd: Path | None,
        env: Mapping[str, str] | None,
    ) -> subprocess.CompletedProcess[str]:
        """Выполняет одну подменённую команду и записывает её аргументы."""
        del cwd
        command = list(argv)
        self.calls.append(command)
        self.envs.append(env)
        joined = " ".join(command)
        if MARKER in joined or PASSWORD in joined:
            raise AssertionError("Секрет попал в аргументы команды")
        if env:
            leaked = [value for value in env.values() if MARKER in value or PASSWORD in value]
            if leaked:
                raise AssertionError("Секрет попал в окружение команды")
        tool = Path(command[0]).name.lower()
        if tool.startswith("keytool") and "-genkeypair" in command:
            store = Path(command[command.index("-keystore") + 1])
            store.write_bytes(b"pkcs12-store")
            signer.apply_private_permissions(store)
            return _completed(command)
        if tool.startswith("keytool") and "-exportcert" in command:
            alias = command[command.index("-alias") + 1]
            if alias != self.export_alias:
                return _completed(command, 1, stderr="alias missing")
            target = Path(command[command.index("-file") + 1])
            target.write_bytes(DER)
            return _completed(command)
        if tool.startswith("dotnet"):
            if self.fail_publish:
                return _completed(command, 1, stderr=f"publish failed {MARKER}")
            output = Path(command[command.index("-o") + 1])
            apk = output / self.apk_name
            apk.write_bytes(b"signed-apk")
            if self.stale_apk:
                os.utime(apk, (1, 1))
            return _completed(command, stdout="published")
        if tool.startswith("apksigner"):
            digest = self.signer_fingerprint.replace(":", "").lower()
            lines = [f"Signer #1 certificate SHA-256 digest: {digest}"]
            if self.extra_signer:
                lines.append("Signer #2 certificate SHA-256 digest: " + ("ab" * 32))
            if self.debug_signer:
                lines.append("CN=Android Debug")
            return _completed(command, stdout="\n".join(lines))
        if tool.startswith("aapt"):
            stdout = f"package: name='{self.package_name}' versionCode='{self.version_code}' versionName='1.0'\n"
            return _completed(command, stdout=stdout)
        return _completed(command, 1, stderr="unexpected command")


def test_default_private_root_is_outside_repository(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Держит каталог по умолчанию вне checkout и под пользовательскими данными."""
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "LocalApp"))
    root = signer.default_private_root()
    assert root == tmp_path / "LocalApp" / "FinanceAI" / "AndroidRelease"
    assert ROOT not in root.parents and root != ROOT


def test_rejects_repository_and_symlink_paths(tmp_path: Path) -> None:
    """Отклоняет каталог внутри репозитория и путь через символическую ссылку."""
    with pytest.raises(signer.SigningError, match="репозитор"):
        signer.ensure_private_directory(ROOT / "scripts" / "workstation" / "android-release")
    real = _private_dir(tmp_path / "real-store")
    link = tmp_path / "link-store"
    try:
        link.symlink_to(real, target_is_directory=True)
    except OSError:
        pytest.skip("Создание символической ссылки недоступно в этой среде")
    with pytest.raises(signer.SigningError, match="ссылк|junction|reparse"):
        signer.ensure_private_directory(link)


def test_rejects_windows_junction(tmp_path: Path) -> None:
    """Отклоняет junction Windows как выход за пределы закрытого каталога."""
    if os.name != "nt":
        pytest.skip("Junction проверяется только на Windows")
    real = _private_dir(tmp_path / "real-junction-store")
    junction = tmp_path / "junction-store"
    created = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(junction), str(real)],
        check=False, capture_output=True, text=True,
    )
    if created.returncode != 0 or not junction.exists():
        pytest.skip("Создание junction недоступно в этой среде")
    with pytest.raises(signer.SigningError, match="ссылк|junction|reparse"):
        signer.ensure_private_directory(junction)


def test_rejects_permissive_directory(tmp_path: Path) -> None:
    """Отклоняет существующий каталог с широкими правами."""
    directory = tmp_path / "open-store"
    directory.mkdir()
    if os.name == "nt":
        subprocess.run(
            ["icacls", str(directory), "/grant", "Everyone:(OI)(CI)F"],
            check=False, capture_output=True, text=True,
        )
        if signer.permissions_are_private(directory):
            pytest.skip("Не удалось выдать широкие права Everyone")
    else:
        directory.chmod(0o755)
    with pytest.raises(signer.SigningError, match="прав"):
        signer.ensure_private_directory(directory)


def test_init_creates_keystore_once_and_cleans_password_file(tmp_path: Path) -> None:
    """Создаёт хранилище один раз, чистит файл пароля и не перезаписывает ключ."""
    directory = tmp_path / "store"
    tools = FakeTools(directory)
    stale = directory
    path = signer.initialize_keystore(
        directory, password_reader=_password_reader(), runner=tools, tool_resolver=tools.resolve,
    )
    assert path == directory / signer.KEYSTORE_NAME
    assert path.is_file()
    leftovers = [item.name for item in directory.iterdir() if item.name.startswith(signer.PASSWORD_PREFIX)]
    assert leftovers == []
    gen = next(call for call in tools.calls if "-genkeypair" in call)
    assert "-storetype" in gen and "PKCS12" in gen
    assert gen[gen.index("-alias") + 1] == "financeai-release"
    assert gen[gen.index("-keysize") + 1] == "3072"
    assert gen[gen.index("-sigalg") + 1] == "SHA256withRSA"
    assert gen[gen.index("-validity") + 1] == "10000"
    assert "-storepass:file" in gen and "-keypass:file" in gen
    assert PASSWORD not in "".join(gen)
    with pytest.raises(signer.SigningError, match="уже существует"):
        signer.initialize_keystore(
            directory, password_reader=_password_reader(), runner=tools, tool_resolver=tools.resolve,
        )
    assert path.read_bytes() == b"pkcs12-store"
    del stale


@pytest.mark.parametrize(("password", "confirm"), [
    ("short", "short"),
    ("alllowercase1!", "alllowercase1!"),
    (PASSWORD, "Release-Key-12?"),
])
def test_init_rejects_weak_or_unconfirmed_password(tmp_path: Path, password: str, confirm: str) -> None:
    """Не создаёт хранилище при слабом пароле или несовпавшем подтверждении."""
    directory = tmp_path / "store"
    tools = FakeTools(directory)
    with pytest.raises(signer.SigningError):
        signer.initialize_keystore(
            directory,
            password_reader=_password_reader(password, confirm),
            runner=tools,
            tool_resolver=tools.resolve,
        )
    assert not (directory / signer.KEYSTORE_NAME).exists()
    if directory.exists():
        leftovers = [item.name for item in directory.iterdir() if item.name.startswith(signer.PASSWORD_PREFIX)]
        assert leftovers == []


def test_publish_emits_consistent_public_values(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Сверяет DER, DAL и Android origin и печатает только публичный результат."""
    directory = tmp_path / "store"
    output = tmp_path / "out"
    tools = FakeTools(directory)
    signer.initialize_keystore(
        directory, password_reader=_password_reader(), runner=tools, tool_resolver=tools.resolve,
    )
    result = signer.publish_signed_apk(
        directory,
        output,
        2,
        password_reader=_password_reader(),
        runner=tools,
        tool_resolver=tools.resolve,
    )
    expected = signer.certificate_digests(DER)
    assert result.fingerprint == expected.fingerprint == FINGERPRINT
    assert result.assetlinks == ASSETLINKS
    assert result.webauthn_origins == f"https://enroll.finance-ai.site,android:apk-key-hash:{APK_HASH}"
    parsed = json.loads(result.assetlinks)
    assert parsed[0]["target"]["sha256_cert_fingerprints"] == [FINGERPRINT]
    assert " " not in result.assetlinks
    publish = next(call for call in tools.calls if call[1] == "publish")
    assert "-p:AndroidKeyStore=true" in publish
    assert "-p:AndroidPackageFormat=apk" in publish
    assert "-p:AndroidPackageFormats=apk" in publish
    assert "-p:AndroidSigningKeyAlias=financeai-release" in publish
    assert "-p:ApplicationVersion=2" in publish
    assert any(item.startswith("-p:AndroidSigningStorePass=file:") for item in publish)
    assert any(item.startswith("-p:AndroidSigningKeyPass=file:") for item in publish)
    assert PASSWORD not in "".join(publish)
    env = next(item for call, item in zip(tools.calls, tools.envs) if call[1] == "publish")
    assert env is not None
    assert PASSWORD not in "".join(env.values())
    leftovers = [item.name for item in directory.iterdir() if item.name.startswith(signer.PASSWORD_PREFIX)]
    assert leftovers == []
    signer.emit_publish_result(result)
    printed = capsys.readouterr().out
    assert str(result.apk_path) in printed
    assert FINGERPRINT in printed
    assert f"USER_ASSOCIATION_ASSETLINKS={ASSETLINKS}" in printed
    assert PASSWORD not in printed


def test_publish_rejects_output_collision_and_keeps_keystore(tmp_path: Path) -> None:
    """Отклоняет занятый каталог вывода и сохраняет уже созданный ключ."""
    directory = tmp_path / "store"
    output = tmp_path / "out"
    tools = FakeTools(directory)
    signer.initialize_keystore(
        directory, password_reader=_password_reader(), runner=tools, tool_resolver=tools.resolve,
    )
    _private_dir(output)
    (output / "leftover.txt").write_text("busy", encoding="utf-8")
    with pytest.raises(signer.SigningError, match="уже содержит"):
        signer.publish_signed_apk(
            directory, output, 2,
            password_reader=_password_reader(), runner=tools, tool_resolver=tools.resolve,
        )
    assert (directory / signer.KEYSTORE_NAME).is_file()


@pytest.mark.parametrize("mutate", ["package", "signer", "alias", "stale", "publish", "debug", "multi"])
def test_publish_rejects_bad_artifacts_and_cleans_secrets(tmp_path: Path, mutate: str) -> None:
    """Отклоняет чужой пакет, подписанта, alias, устаревший APK и сбой публикации."""
    directory = tmp_path / "store"
    output = tmp_path / "out"
    tools = FakeTools(directory)
    signer.initialize_keystore(
        directory, password_reader=_password_reader(), runner=tools, tool_resolver=tools.resolve,
    )
    if mutate == "package":
        tools.package_name = "com.other.app"
    elif mutate == "signer":
        tools.signer_fingerprint = ":".join(["AB"] * 32)
    elif mutate == "alias":
        tools.export_alias = "other-alias"
    elif mutate == "stale":
        tools.stale_apk = True
    elif mutate == "publish":
        tools.fail_publish = True
    elif mutate == "debug":
        tools.debug_signer = True
    elif mutate == "multi":
        tools.extra_signer = True
    with pytest.raises(signer.SigningError):
        signer.publish_signed_apk(
            directory, output, 2,
            password_reader=_password_reader(), runner=tools, tool_resolver=tools.resolve,
        )
    assert (directory / signer.KEYSTORE_NAME).read_bytes() == b"pkcs12-store"
    leftovers = [item.name for item in directory.iterdir() if item.name.startswith(signer.PASSWORD_PREFIX)]
    assert leftovers == []


def test_main_redacts_secret_marker_from_failed_publish(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    """Не печатает синтетический маркер секрета при отказе публикации."""
    directory = tmp_path / "store"
    output = tmp_path / "out"
    tools = FakeTools(directory)
    signer.initialize_keystore(
        directory, password_reader=_password_reader(), runner=tools, tool_resolver=tools.resolve,
    )
    tools.fail_publish = True
    code = signer.main(
        ["publish", "--version-code", "2", "--keystore-dir", str(directory), "--output-dir", str(output)],
        password_reader=_password_reader(),
        runner=tools,
        tool_resolver=tools.resolve,
    )
    captured = capsys.readouterr()
    assert code == 1
    assert MARKER not in captured.out
    assert MARKER not in captured.err
    assert PASSWORD not in captured.out
    assert PASSWORD not in captured.err
    leftovers = [item.name for item in directory.iterdir() if item.name.startswith(signer.PASSWORD_PREFIX)]
    assert leftovers == []


def test_cleanup_removes_stale_password_files(tmp_path: Path) -> None:
    """Удаляет временный файл пароля, оставшийся после прерывания."""
    directory = _private_dir(tmp_path / "store")
    stale = directory / f"{signer.PASSWORD_PREFIX}old"
    stale.write_text(PASSWORD, encoding="utf-8")
    signer.apply_private_permissions(stale)
    signer.cleanup_stale_password_files(directory)
    assert not stale.exists()


def test_password_file_has_no_bom_or_newline(tmp_path: Path) -> None:
    """Пишет пароль одной строкой без BOM и перевода строки."""
    directory = _private_dir(tmp_path / "store")
    path = signer.write_password_file(directory, PASSWORD)
    try:
        payload = path.read_bytes()
        assert payload == PASSWORD.encode("utf-8")
        assert not payload.startswith(b"\xef\xbb\xbf")
        if os.name != "nt":
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
    finally:
        signer.remove_password_file(path)


def test_digests_match_independent_sha256() -> None:
    """Сверяет hex-отпечаток и unpadded base64url с независимым SHA-256."""
    digest = sha256(DER).digest()
    result = signer.certificate_digests(DER)
    assert result.raw == digest
    assert result.fingerprint == ":".join(f"{byte:02X}" for byte in digest)
    assert result.apk_key_hash == urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    assert "=" not in result.apk_key_hash
    origins = signer.webauthn_origins(result.apk_key_hash)
    assert origins.endswith(result.apk_key_hash)
    links = json.loads(signer.compact_assetlinks(result.fingerprint))
    recovered = bytes(int(part, 16) for part in links[0]["target"]["sha256_cert_fingerprints"][0].split(":"))
    assert recovered == digest
