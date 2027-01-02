import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from scripts.deploy.setup_env import setup_vps
from scripts.deploy.deploy_prod import find_docker_compose_cmd


def test_setup_vps_security_env_creates_and_hardens_env(tmp_path):
    """
    Проверяет корректность инициализации переменных окружения и ключей:
    - генерация RSA пары для JWT подписи в оперативной памяти и запись в .env;
    - отсутствие утечки незашифрованных ключей в certs/ на хосте;
    - замена плейсхолдеров на криптостойкие секреты;
    - принудительное включение параметров сквозного Zero-Trust шифрования.
    """
    root_dir = Path(__file__).resolve().parents[2]
    example_env = root_dir / ".env.example"
    assert example_env.exists(), ".env.example должен существовать"

    # Копируем .env.example во временную директорию
    shutil.copy(example_env, tmp_path / ".env.example")

    info = setup_vps(str(tmp_path))
    assert isinstance(info, dict)

    # 1. Проверяем генерацию RSA ключей в .env и отсутствие создания certs/ на хосте
    assert not (tmp_path / "certs").exists(), "Папка certs/ не должна создаваться на хосте (Strict Only-Docker Mode)"
    env_file = tmp_path / ".env"
    assert env_file.exists(), ".env должен быть создан"
    env_content = env_file.read_text(encoding="utf-8")
    assert "JWT_PRIVATE_KEY=" in env_content
    assert "JWT_PUBLIC_KEY=" in env_content
    assert "-----BEGIN PRIVATE KEY-----" in env_content
    assert "-----BEGIN PUBLIC KEY-----" in env_content

    # 2. Zero-Trust TLS параметры
    assert "POSTGRES_SSLMODE=verify-full" in env_content
    assert "REDIS_SSL=true" in env_content
    assert "MINIO_SECURE=true" in env_content
    assert "MINIO_SSE_ENABLED=true" in env_content

    # Проверяем замену плейсхолдеров
    assert "change_this_strong_password_in_production" not in env_content
    assert "change_this_redis_password" not in env_content
    assert "DATA_ENCRYPTION_KEY=0123456789abcdef" not in env_content
    assert "MINIO_KMS_SECRET_KEY=financial-kms-key:0123456789abcdef" not in env_content
    assert "ADMIN_TOTP_SECRET=JBSWY3DPEHPK3PXP" not in env_content
    assert "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=" not in env_content
    assert "ALLOWED_MTLS_SUBJECTS=superadmin-workstation" in env_content
    assert "minio_secret_key_placeholder" not in env_content


def test_deploy_vps_prod_bash_script_structure():
    """Проверяет, что shell-вход только готовит интерпретатор и вызывает один оркестратор."""
    root_dir = Path(__file__).resolve().parents[2]
    shell_path = root_dir / "scripts" / "deploy" / "deploy_prod.sh"
    python_path = root_dir / "scripts" / "deploy" / "deploy_prod.py"
    content = shell_path.read_text(encoding="utf-8")
    program = python_path.read_text(encoding="utf-8")

    assert content.startswith("#!/usr/bin/env bash\n")
    assert "set -euo pipefail" in content
    assert "requirements.txt" in content
    assert 'exec "${VENV}/bin/python" "${SCRIPT_DIR}/deploy_prod.py" "$@"' in content
    assert "cryptsetup" not in content
    assert "aes-xts" in program
    assert "512" in program
    assert "--build" in program
    assert "--remove-orphans" in program
    assert "verify_host_private_key_modes" in program
    assert "ещё не создан" in program
    assert "encrypted_docker_volumes" not in program
    assert "sys.exit(1)" in program


def test_deploy_vps_prod_python_orchestrator_no_docker(tmp_path, monkeypatch):
    """
    Проверяет выполнение сценария развертывания через Python скрипт deploy_prod.py
    в режиме --no-docker без запуска контейнеров (Strict Only-Docker Mode).
    """
    root_dir = Path(__file__).resolve().parents[2]
    example_env = root_dir / ".env.example"
    shutil.copy(example_env, tmp_path / ".env.example")

    import scripts.deploy.deploy_prod as deploy_mod
    monkeypatch.setattr(deploy_mod, "PROJECT_ROOT", tmp_path)

    # Запуск этапов подготовки без вызова Docker
    deploy_mod.run_deployment(skip_build=True, no_docker=True)

    # Проверяем, что .env успешно создан и настроен, а папка certs на хосте отсутствует
    assert (tmp_path / ".env").exists()
    assert not (tmp_path / "certs").exists(), "Хостовая папка certs/ не должна существовать"


def test_find_docker_compose_cmd():
    """Проверяет функцию поиска утилиты Docker Compose."""
    cmd = find_docker_compose_cmd()
    assert isinstance(cmd, list)


def _env_value(content: str, key: str) -> str:
    """Возвращает значение ключа из текста .env."""
    prefix = f"{key}="
    for line in content.splitlines():
        if line.startswith(prefix):
            return line[len(prefix):]
    raise AssertionError(f"Ключ {key} отсутствует")


def test_setup_vps_quotes_new_bcrypt_hash_and_keeps_the_initial_password(tmp_path: Path) -> None:
    """Сохраняет сгенерированный bcrypt буквально и оставляет его при повторном запуске."""
    import bcrypt

    setup_vps(str(tmp_path))
    env_path = tmp_path / ".env"
    initial_file = tmp_path / ".secrets" / "initial_admin_password"
    password = initial_file.read_text(encoding="utf-8").strip()
    value = _env_value(env_path.read_text(encoding="utf-8"), "ADMIN_PASSWORD_HASH")
    assert value.startswith("'$2b$") and value.endswith("'")
    assert bcrypt.checkpw(password.encode(), value[1:-1].encode())

    report = setup_vps(str(tmp_path))
    assert _env_value(env_path.read_text(encoding="utf-8"), "ADMIN_PASSWORD_HASH") == value
    assert initial_file.read_text(encoding="utf-8").strip() == password
    assert "INITIAL_ADMIN_PASSWORD" not in report


def test_setup_vps_preserves_existing_bcrypt_hashes_as_compose_literals(tmp_path: Path) -> None:
    """Сохраняет хеши трёх ролей при переводе прежних форматов к литералу Compose."""
    values = {
        "ADMIN_PASSWORD_HASH": "$2b$04$" + "A" * 53,
        "OPERATOR_PASSWORD_HASH": "$2a$05$" + "B" * 53,
        "AUDITOR_PASSWORD_HASH": "$2y$06$" + "C" * 53,
    }
    env_path = tmp_path / ".env"
    env_path.write_text(
        f"ADMIN_PASSWORD_HASH={values['ADMIN_PASSWORD_HASH']}\n"
        f'AUDITOR_PASSWORD_HASH="{values["AUDITOR_PASSWORD_HASH"]}"\n'
        f"OPERATOR_PASSWORD_HASH={values['OPERATOR_PASSWORD_HASH'].replace('$', '$$')}\n"
        "CUSTOM_VALUE=prefix-${REFERENCED_VALUE}\n",
        encoding="utf-8",
    )

    for _ in range(2):
        report = setup_vps(str(tmp_path))
        content = env_path.read_text(encoding="utf-8")
        for key, hash_value in values.items():
            assert _env_value(content, key) == f"'{hash_value}'"
        assert _env_value(content, "CUSTOM_VALUE") == "prefix-${REFERENCED_VALUE}"
        assert "INITIAL_ADMIN_PASSWORD" not in report


def test_setup_keeps_random_secrets_and_fills_empty_mtls_subjects(tmp_path):
    """Проверяет замену известных плейсхолдеров и сохранение уже случайных секретов."""
    import base64

    good_kms = "financial-kms-key:" + base64.b64encode(b"R" * 32).decode("ascii")
    (tmp_path / ".env").write_text(
        "\n".join(
            [
                f"MINIO_KMS_SECRET_KEY={good_kms}",
                "ALLOWED_MTLS_SUBJECTS=",
                "POSTGRES_PASSWORD=change_this_strong_password_in_production",
                "REDIS_PASSWORD=already-random-redis-password-value",
                "DATA_ENCRYPTION_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "ADMIN_TOTP_SECRET=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
                "MINIO_ACCESS_KEY=minio_access_key_placeholder",
                "MINIO_SECRET_KEY=minio_secret_key_placeholder",
                'JWT_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\\nabc\\n-----END PRIVATE KEY-----"',
                'JWT_PUBLIC_KEY="-----BEGIN PUBLIC KEY-----\\nabc\\n-----END PUBLIC KEY-----"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    setup_vps(str(tmp_path))
    first = (tmp_path / ".env").read_text(encoding="utf-8")
    assert f"MINIO_KMS_SECRET_KEY={good_kms}" in first
    assert "ALLOWED_MTLS_SUBJECTS=superadmin-workstation" in first
    assert "change_this_strong_password_in_production" not in first
    assert "REDIS_PASSWORD=already-random-redis-password-value" in first
    assert "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" not in first
    assert "JBSWY3DPEHPK3PXP" not in first
    assert "minio_access_key_placeholder" not in first
    assert "minio_secret_key_placeholder" not in first
    postgres_password = _env_value(first, "POSTGRES_PASSWORD")
    encryption_key = _env_value(first, "DATA_ENCRYPTION_KEY")

    setup_vps(str(tmp_path))
    second = (tmp_path / ".env").read_text(encoding="utf-8")
    assert f"MINIO_KMS_SECRET_KEY={good_kms}" in second
    assert _env_value(second, "POSTGRES_PASSWORD") == postgres_password
    assert _env_value(second, "DATA_ENCRYPTION_KEY") == encryption_key
    assert "REDIS_PASSWORD=already-random-redis-password-value" in second


def test_allowed_mtls_subjects_use_issued_client_cn(tmp_path):
    """Проверяет, что пустой список субъектов берёт CN из выпущенного клиентского сертификата."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    import datetime

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "desk-workstation")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    certs = tmp_path / "certs"
    certs.mkdir()
    (certs / "admin_client.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / ".env").write_text(
        "\n".join(
            [
                "ALLOWED_MTLS_SUBJECTS=",
                "MINIO_KMS_SECRET_KEY=financial-kms-key:" + __import__("base64").b64encode(b"Q" * 32).decode("ascii"),
                'JWT_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\\nabc\\n-----END PRIVATE KEY-----"',
                'JWT_PUBLIC_KEY="-----BEGIN PUBLIC KEY-----\\nabc\\n-----END PUBLIC KEY-----"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    setup_vps(str(tmp_path))
    content = (tmp_path / ".env").read_text(encoding="utf-8")
    assert "ALLOWED_MTLS_SUBJECTS=desk-workstation" in content


def test_custom_mtls_subjects_stay_untouched(tmp_path):
    """Проверяет, что непустой список субъектов не затирается."""
    (tmp_path / ".env").write_text(
        "\n".join(
            [
                "ALLOWED_MTLS_SUBJECTS=custom-operator",
                'JWT_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\\nabc\\n-----END PRIVATE KEY-----"',
                'JWT_PUBLIC_KEY="-----BEGIN PUBLIC KEY-----\\nabc\\n-----END PUBLIC KEY-----"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    setup_vps(str(tmp_path))
    content = (tmp_path / ".env").read_text(encoding="utf-8")
    assert "ALLOWED_MTLS_SUBJECTS=custom-operator" in content
    assert "ALLOWED_MTLS_SUBJECTS=superadmin-workstation" not in content


def test_luks_gate_rejects_plain_disk(monkeypatch):
    """Проверяет отказ запуска, если корень Docker лежит не на mapper LUKS."""
    import scripts.deploy.deploy_prod as deploy_mod

    def fake_command(args):
        if args[0] == "docker":
            return 0, '{"root":"/var/lib/docker","status":[["Backing Filesystem","extfs"]]}'
        if args[0] == "findmnt":
            return 0, "/dev/sda1\n"
        return 1, ""

    original_exists = deploy_mod.os.path.exists

    def fake_exists(path):
        if path == "/var/lib/docker":
            return True
        return original_exists(path)

    monkeypatch.setattr(deploy_mod, "command_output", fake_command)
    monkeypatch.setattr(deploy_mod.os.path, "exists", fake_exists)
    with pytest.raises(SystemExit) as exc:
        deploy_mod.assert_docker_root_on_open_luks()
    assert exc.value.code == 1


def test_luks_gate_accepts_open_mapper(monkeypatch):
    """Проверяет пропуск запуска, когда cryptsetup видит открытый LUKS."""
    import scripts.deploy.deploy_prod as deploy_mod

    def fake_command(args):
        if args[0] == "docker":
            return 0, '{"root":"/var/lib/docker","status":[["Backing Filesystem","extfs"]]}'
        if args[0] == "findmnt":
            return 1, ""
        if args[0] == "df":
            return 0, "Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/mapper/docker_crypt 1 1 1 1% /\n"
        if args[0] == "cryptsetup":
            assert args == ["cryptsetup", "status", "docker_crypt"]
            assert args[2] != "encrypted_docker_volumes"
            return 0, (
                "/dev/mapper/docker_crypt is active.\n"
                "  type:    LUKS2\n"
                "  cipher:  aes-xts-plain64\n"
                "  keysize: 512 bits\n"
            )
        return 1, ""

    original_exists = deploy_mod.os.path.exists

    def fake_exists(path):
        if path == "/var/lib/docker":
            return True
        return original_exists(path)

    monkeypatch.setattr(deploy_mod, "command_output", fake_command)
    monkeypatch.setattr(deploy_mod.os.path, "exists", fake_exists)
    deploy_mod.assert_docker_root_on_open_luks()


def test_luks_gate_accepts_other_mapper_name(monkeypatch):
    """Проверяет, что политика смотрит на шифр, а не на имя encrypted_docker_volumes."""
    import scripts.deploy.deploy_prod as deploy_mod

    def fake_command(args):
        if args[0] == "docker":
            return 0, '{"root":"/var/lib/docker","status":[["Backing Filesystem","extfs"]]}'
        if args[0] == "findmnt":
            return 0, "/dev/mapper/dm_fin_agent_secure_data\n"
        if args[0] == "cryptsetup":
            assert args[2] == "dm_fin_agent_secure_data"
            return 0, (
                "/dev/mapper/dm_fin_agent_secure_data is active.\n"
                "  type:    LUKS2\n"
                "  cipher:  aes-xts-plain64\n"
                "  keysize: 512 bits\n"
            )
        return 1, ""

    original_exists = deploy_mod.os.path.exists

    def fake_exists(path):
        if path == "/var/lib/docker":
            return True
        return original_exists(path)

    monkeypatch.setattr(deploy_mod, "command_output", fake_command)
    monkeypatch.setattr(deploy_mod.os.path, "exists", fake_exists)
    deploy_mod.assert_docker_root_on_open_luks()


def test_luks_gate_rejects_weak_cipher(monkeypatch):
    """Проверяет отказ, если открытый LUKS использует не aes-xts или ключ короче 512 бит."""
    import scripts.deploy.deploy_prod as deploy_mod

    def fake_command(args):
        if args[0] == "docker":
            return 0, '{"root":"/var/lib/docker","status":[["Backing Filesystem","extfs"]]}'
        if args[0] == "findmnt":
            return 0, "/dev/mapper/docker_crypt\n"
        if args[0] == "cryptsetup":
            return 0, (
                "/dev/mapper/docker_crypt is active.\n"
                "  type:    LUKS2\n"
                "  cipher:  aes-xts-plain64\n"
                "  keysize: 256 bits\n"
            )
        return 1, ""

    original_exists = deploy_mod.os.path.exists

    def fake_exists(path):
        if path == "/var/lib/docker":
            return True
        return original_exists(path)

    monkeypatch.setattr(deploy_mod, "command_output", fake_command)
    monkeypatch.setattr(deploy_mod.os.path, "exists", fake_exists)
    with pytest.raises(SystemExit) as exc:
        deploy_mod.assert_docker_root_on_open_luks()
    assert exc.value.code == 1


def test_luks_status_rejects_non_luks_and_non_xts():
    """Проверяет разбор текста cryptsetup без привязки к имени mapper."""
    from scripts.deploy.deploy_prod import evaluate_luks_status

    accepted, reason = evaluate_luks_status(
        "type: LUKS1\ncipher: aes-xts-plain\nkeysize: 512 bits\n"
    )
    assert accepted is True
    assert reason == ""

    plain_ok, plain_reason = evaluate_luks_status(
        "type: PLAIN\ncipher: aes-xts-plain64\nkeysize: 512 bits\n"
    )
    assert plain_ok is False
    assert "LUKS" in plain_reason

    cbc_ok, cbc_reason = evaluate_luks_status(
        "type: LUKS2\ncipher: aes-cbc-essiv:sha256\nkeysize: 256 bits\n"
    )
    assert cbc_ok is False
    assert "aes-xts" in cbc_reason


def test_encrypted_volume_script_refuses_live_docker_and_prints_move():
    """Проверяет, что подготовка тома не хранит ключ и не трогает живой Docker."""
    root_dir = Path(__file__).resolve().parents[2]
    content = (root_dir / "scripts" / "deploy" / "setup_volumes.sh").read_text(encoding="utf-8")
    unlock = (root_dir / "scripts" / "deploy" / "unlock_volumes.sh").read_text(encoding="utf-8")
    assert "docker_daemon_is_running" in content
    assert "нельзя монтировать том поверх живого каталога Docker" in content
    assert "rsync -aHAX /var/lib/docker/" in content
    assert "data-root" in content
    assert "encrypted_docker_volumes" not in content
    assert "--key-file=-" in content
    assert "unset PASSPHRASE" in content
    assert "luks,noauto" in content
    assert "/etc/security/luks_keys" not in content
    assert "unset PASSPHRASE" in unlock
    assert "noauto" not in unlock


@pytest.mark.skipif(os.name != "posix", reason="Требуется Bash для Linux-хоста")
@pytest.mark.parametrize("flags", [(), ("--fresh-docker",)])
def test_luks_docker_config_places_fresh_image_store_under_data_root(tmp_path, flags):
    """Проверяет создание daemon.json во временном каталоге без запуска Docker и LUKS."""
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("Bash не установлен")
    script_path = Path(__file__).resolve().parents[2] / "scripts" / "deploy" / "setup_volumes.sh"
    script = script_path.read_text(encoding="utf-8")
    function_body = script.split("write_docker_config() {", 1)[1].split("\n}\n", 1)[0]
    data_root = "/mnt/fin_agent_encrypted_volumes/docker"
    daemon_config = tmp_path / "docker" / "daemon.json"
    test_script = tmp_path / "generate_config.sh"
    test_script.write_text(
        f'write_docker_config() {{{function_body}\n}}\nDOCKER_DIR="$1"; shift\nwrite_docker_config "$@"\n',
        encoding="utf-8",
        newline="\n",
    )

    subprocess.run(
        [bash, "-eu", test_script.as_posix(), data_root, daemon_config.as_posix(), *flags],
        check=True,
    )
    expected = {"data-root": data_root}
    if flags:
        expected["features"] = {"containerd-snapshotter": False}
    assert json.loads(daemon_config.read_text(encoding="utf-8")) == expected


def test_luks_gate_rejects_closed_mapper(monkeypatch):
    """Проверяет отказ, если mapper есть, но cryptsetup не подтверждает открытый том."""
    import scripts.deploy.deploy_prod as deploy_mod

    def fake_command(args):
        if args[0] == "docker":
            return 0, '{"root":"/mnt/docker","status":[["Backing Filesystem","extfs"]]}'
        if args[0] == "findmnt":
            return 0, "/dev/mapper/docker_crypt\n"
        if args[0] == "cryptsetup":
            return 1, ""
        return 1, ""

    original_exists = deploy_mod.os.path.exists

    def fake_exists(path):
        if path == "/mnt/docker":
            return True
        return original_exists(path)

    monkeypatch.setattr(deploy_mod, "command_output", fake_command)
    monkeypatch.setattr(deploy_mod.os.path, "exists", fake_exists)
    with pytest.raises(SystemExit):
        deploy_mod.assert_docker_root_on_open_luks()


@pytest.mark.parametrize(
    ("docker_info", "reason"),
    [
        (
            (0, '{"root":"/mnt/fin_agent_encrypted_volumes/docker",'
                '"status":[["driver-type","io.containerd.snapshotter.v1"]]}'),
            "отдельное хранилище образов containerd",
        ),
        ((0, '{"root":"/mnt/fin_agent_encrypted_volumes/docker"}'), "docker info не подтвердил"),
        ((1, ""), "docker info не подтвердил"),
    ],
)
def test_run_deployment_requires_a_confirmed_classic_docker_store(tmp_path, monkeypatch, capsys, docker_info, reason):
    """Прерывает выпуск до записи окружения, если каталог слоёв Docker не подтверждён."""
    import scripts.deploy.deploy_prod as deploy_mod

    def fake_command(args):
        """Возвращает ответ Docker и фиксирует преждевременный переход к проверке LUKS."""
        assert args[:3] == ["docker", "info", "--format"]
        assert ".DockerRootDir" in args[3] and ".DriverStatus" in args[3]
        return docker_info

    monkeypatch.setattr(deploy_mod, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(deploy_mod, "command_output", fake_command)
    with pytest.raises(SystemExit) as exc:
        deploy_mod.run_deployment(skip_build=True, no_docker=False)
    assert exc.value.code == 1
    assert reason in capsys.readouterr().out
    assert not (tmp_path / ".env").exists()


def test_run_deployment_stops_before_compose_up_without_luks(tmp_path, monkeypatch):
    """Проверяет, что docker compose up не стартует без открытого LUKS."""
    root_dir = Path(__file__).resolve().parents[2]
    shutil.copy(root_dir / ".env.example", tmp_path / ".env.example")
    import scripts.deploy.deploy_prod as deploy_mod

    monkeypatch.setattr(deploy_mod, "PROJECT_ROOT", tmp_path)

    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list) and "up" in cmd:
            raise AssertionError("compose up не должен стартовать")

        class Result:
            returncode = 0
            stdout = ""
            stderr = ""

        return Result()

    original_exists = deploy_mod.os.path.exists

    def fake_exists(path):
        if path == "/var/lib/docker":
            return False
        return original_exists(path)

    monkeypatch.setattr(deploy_mod.subprocess, "run", fake_run)
    monkeypatch.setattr(deploy_mod.os.path, "exists", fake_exists)
    with pytest.raises(SystemExit) as exc:
        deploy_mod.run_deployment(skip_build=True, no_docker=False)
    assert exc.value.code == 1


def test_container_ready_requires_healthy_when_healthcheck_exists():
    """Проверяет, что running не подменяет неготовый healthcheck."""
    from scripts.deploy.deploy_prod import container_is_ready, deployment_succeeded

    assert container_is_ready("health:healthy") is True
    assert container_is_ready("health:starting") is False
    assert container_is_ready("state:running") is True
    assert container_is_ready("state:restarting") is False
    assert container_is_ready("running") is False
    assert deployment_succeeded({"api": "health:healthy"}, edge_ok=False) is False
    assert deployment_succeeded({"api": "health:healthy", "worker": "state:running"}, edge_ok=True) is True


def test_setup_vps_does_not_print_admin_password(tmp_path, capsys):
    """Проверяет, что первичный пароль попадает в файл и не попадает в журнал."""
    pytest.importorskip("bcrypt")
    pytest.importorskip("cryptography")
    root_dir = Path(__file__).resolve().parents[2]
    shutil.copy(root_dir / ".env.example", tmp_path / ".env.example")

    setup_vps(str(tmp_path))
    captured = capsys.readouterr()
    secret_file = tmp_path / ".secrets" / "initial_admin_password"
    assert secret_file.is_file()
    password = secret_file.read_text(encoding="utf-8").strip()
    assert password
    assert password not in captured.out
    assert password not in captured.err
    assert "Пароль:" not in captured.out
    if os.name == "posix":
        assert secret_file.stat().st_mode & 0o777 == 0o600


def test_qr_html_stays_out_of_tracked_tree(tmp_path):
    """Проверяет отказ писать секрет TOTP в отслеживаемый каталог."""
    from scripts.security.setup_2fa import assert_qr_html_path

    with pytest.raises(SystemExit):
        assert_qr_html_path(tmp_path / "admin_2fa_qr.html", tmp_path)
    assert_qr_html_path(tmp_path / ".secrets" / "admin_2fa_qr.html", tmp_path)
    outside = tmp_path.parent / "qr-outside.html"
    assert_qr_html_path(outside, tmp_path)


def test_project_must_share_mount_with_docker(monkeypatch):
    """Проверяет отказ, если репозиторий лежит не на томе Docker."""
    import scripts.deploy.deploy_prod as deploy_mod

    def fake_mount(path: str) -> str:
        if path.endswith("repo"):
            return "/var"
        return "/mnt/fin_agent_encrypted_volumes"

    monkeypatch.setattr(deploy_mod, "mount_target", fake_mount)
    with pytest.raises(SystemExit):
        deploy_mod.assert_project_on_mount("/srv/repo", "/mnt/fin_agent_encrypted_volumes")


def test_setup_vps_populates_runtime_defaults_and_rag_sha_without_worker_secrets(tmp_path):
    """Проверяет параметры рантайма, отпечаток RAG и отсутствие секретов Workers в новом окружении."""
    pytest.importorskip("bcrypt")
    pytest.importorskip("cryptography")
    root_dir = Path(__file__).resolve().parents[2]
    shutil.copy(root_dir / ".env.example", tmp_path / ".env.example")

    sha_value = "a" * 64
    info = setup_vps(str(tmp_path), rag_client_cert_sha256=sha_value)
    content = (tmp_path / ".env").read_text(encoding="utf-8")

    for variable in ("VERTEX_BASE_URL", "GATEWAY_SECRET", "TAVILY_API_KEY", "TAVILY_BASE_URL"):
        assert f"{variable}=" not in content
    assert info["RAG_CLIENT_CERT_SHA256"]
    assert _env_value(content, "RAG_CLIENT_CERT_SHA256") == sha_value
    assert "AGENT_RUNTIME_STATE_DB=" not in content
    assert _env_value(content, "POSTGRES_DB") == "admin_db"
    assert _env_value(content, "POSTGRES_PREVIOUS_DB") == "financial_agent"
    assert _env_value(content, "AGENT_RUNTIME_RAG_URL") == "https://admin-server.internal"
    assert "AGENT_RUNTIME_BANK_URL=" not in content
    assert "AGENT_RUNTIME_INVEST_CLIENT_CERT=" not in content
    assert "AGENT_RUNTIME_DIGITAL_CLIENT_KEY=" not in content
    db_keys = (
        "ADMIN_DB_PASSWORD", "VECTOR_DB_PASSWORD", "RAG_API_DB_PASSWORD",
        "RUNTIME_DB_PASSWORD", "POSTGRES_PASSWORD", "PROXY_APP_SECRET", "PROXY_RAG_SECRET",
    )
    passwords = [_env_value(content, key) for key in db_keys]
    assert all(passwords) and len(set(passwords)) == len(db_keys)

    # Имитирует обновление существующего окружения без выделенных паролей приложений.
    added = (
        "ADMIN_DB_PASSWORD", "VECTOR_DB_PASSWORD", "RUNTIME_DB_PASSWORD",
        "RAG_API_DB_PASSWORD", "REDIS_RAG_PASSWORD", "PROXY_APP_SECRET", "PROXY_RAG_SECRET",
    )
    env_file = tmp_path / ".env"
    old = [line for line in content.splitlines() if line.partition("=")[0] not in (*added, "POSTGRES_DB")]
    old = [line for line in old if not line.startswith("CADDY_CLIENT_AUTH_MODE=")]
    old.append("CADDY_CLIENT_AUTH_MODE=request")
    old.append("PROXY_INTERNAL_SECRET=legacy-test-value")
    old.extend(("POSTGRES_DB=custom_admin", "AGENT_RUNTIME_STATE_DB=/app/var/agent_runtime.db"))
    env_file.write_text("\n".join(old) + "\n", encoding="utf-8")
    setup_vps(str(tmp_path), rag_client_cert_sha256=sha_value)
    migrated = env_file.read_text(encoding="utf-8")
    for key in ("POSTGRES_PASSWORD", "REDIS_PASSWORD"):
        assert _env_value(migrated, key) == _env_value(content, key)
    assert "PROXY_INTERNAL_SECRET=" not in migrated
    assert _env_value(migrated, "CADDY_CLIENT_AUTH_MODE") == "require_and_verify"
    keys = (*added, "POSTGRES_PASSWORD", "REDIS_PASSWORD")
    values = [_env_value(migrated, key) for key in keys]
    assert all(values) and len(set(values)) == len(keys)
    setup_vps(str(tmp_path), rag_client_cert_sha256=sha_value)
    restarted = env_file.read_text(encoding="utf-8")
    assert [_env_value(restarted, key) for key in keys] == values
    assert "AGENT_RUNTIME_STATE_DB=" not in restarted
    assert _env_value(restarted, "POSTGRES_DB") == "admin_db"
    assert _env_value(restarted, "POSTGRES_PREVIOUS_DB") == "custom_admin"

    custom_state = restarted + "\nAGENT_RUNTIME_STATE_DB=/custom/runtime.db\n"
    env_file.write_text(custom_state, encoding="utf-8")
    with pytest.raises(ValueError, match="AGENT_RUNTIME_STATE_DB"):
        setup_vps(str(tmp_path), rag_client_cert_sha256=sha_value)
    assert env_file.read_text(encoding="utf-8") == custom_state


def test_luks_gate_accepts_non_root_open_mapper_via_sysfs(monkeypatch):
    """Проверяет fallback через sysfs, если cryptsetup недоступен без прав root."""
    import scripts.deploy.deploy_prod as deploy_mod

    def fake_command(args):
        if args[0] == "docker":
            return 0, '{"root":"/mnt/fin_agent_encrypted_volumes/docker","status":[["Backing Filesystem","extfs"]]}'
        if args[0] == "findmnt" and args[2] == "SOURCE":
            return 0, "/dev/mapper/dm_fin_agent_secure_data\n"
        if args[0] == "findmnt" and args[2] == "TARGET":
            return 0, "/mnt/fin_agent_encrypted_volumes\n"
        return 1, ""

    monkeypatch.setattr(deploy_mod, "command_output", fake_command)
    monkeypatch.setattr(deploy_mod.os.path, "exists", lambda p: True)
    monkeypatch.setattr(deploy_mod.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(deploy_mod, "_query_cryptsetup_status", lambda *_args: (1, ""))
    monkeypatch.setattr(deploy_mod, "_verify_open_luks_via_sysfs", lambda *_args: "CRYPT-LUKS2")

    assert deploy_mod.assert_docker_root_on_open_luks() == "/mnt/fin_agent_encrypted_volumes"


def test_require_gcp_service_account_posix_uid_10001_rules(tmp_path, monkeypatch):
    """Проверяет правила владельца и прав ключа GCP для контейнеров uid/gid 10001."""
    import stat
    import scripts.deploy.deploy_prod as deploy_mod

    data_dir = tmp_path / "data"
    data_dir.mkdir()
    key_file = data_dir / "gcp-service-account.json"
    key_file.write_text('{"type": "service_account"}', encoding="utf-8")

    class FakeStat:
        def __init__(self, mode: int, uid: int, gid: int):
            self.st_mode = mode
            self.st_uid = uid
            self.st_gid = gid

    orig_stat = Path.stat
    state = {"key": FakeStat(stat.S_IFREG | 0o400, 10001, 10001), "dir": FakeStat(stat.S_IFDIR | 0o755, 0, 0)}

    def fake_stat(self, *args, **kwargs):
        if self == key_file:
            return state["key"]
        if self == data_dir:
            return state["dir"]
        return orig_stat(self, *args, **kwargs)

    monkeypatch.setattr(deploy_mod.os, "name", "posix")
    monkeypatch.setattr(Path, "stat", fake_stat)
    monkeypatch.setattr(Path, "is_file", lambda self: self == key_file)
    monkeypatch.setattr(Path, "is_symlink", lambda _self: False)

    deploy_mod.require_gcp_service_account(tmp_path)

    state["key"] = FakeStat(stat.S_IFREG | 0o640, 0, 10001)
    deploy_mod.require_gcp_service_account(tmp_path)

    state["key"] = FakeStat(stat.S_IFREG | 0o600, 0, 0)
    with pytest.raises(SystemExit):
        deploy_mod.require_gcp_service_account(tmp_path)

    state["key"] = FakeStat(stat.S_IFREG | 0o644, 10001, 10001)
    with pytest.raises(SystemExit):
        deploy_mod.require_gcp_service_account(tmp_path)

    state["key"] = FakeStat(stat.S_IFREG | 0o400, 10001, 10001)
    state["dir"] = FakeStat(stat.S_IFDIR | 0o700, 0, 0)
    with pytest.raises(SystemExit):
        deploy_mod.require_gcp_service_account(tmp_path)


def test_critical_services_and_sync_rag_client_cert_sha256(tmp_path, monkeypatch):
    """Проверяет отказ при неготовности и повторную синхронизацию отпечатка RAG."""
    import scripts.deploy.deploy_prod as deploy_mod

    assert not deploy_mod.deployment_succeeded(
        {"agent-runtime": "health:healthy", "vertex-egress": "health:unhealthy"}, edge_ok=True
    )

    env_path = tmp_path / ".env"
    old_sha = "1" * 64
    new_sha = "2" * 64
    env_path.write_text(f"RAG_CLIENT_CERT_SHA256={old_sha}\n", encoding="utf-8")

    monkeypatch.setattr(deploy_mod, "read_rag_client_cert_sha256", lambda *_args: new_sha)
    commands: list[list[str]] = []

    class Result:
        returncode = 0

    def fake_run(cmd, **_kwargs):
        commands.append(cmd)
        return Result()

    monkeypatch.setattr(deploy_mod.subprocess, "run", fake_run)
    resolved, restarted = deploy_mod.sync_rag_client_cert_sha256(tmp_path, "docker", ["docker", "compose"])

    assert resolved == new_sha
    assert restarted is True
    assert commands == [["docker", "compose", "up", "-d", "--no-build", "--pull", "never", "--no-deps", "rag-api", "app-server"]]
    assert f"RAG_CLIENT_CERT_SHA256={new_sha}" in env_path.read_text(encoding="utf-8")

    resolved_again, restarted_again = deploy_mod.sync_rag_client_cert_sha256(
        tmp_path, "docker", ["docker", "compose"]
    )
    assert resolved_again == new_sha
    assert restarted_again is False
    assert commands == [["docker", "compose", "up", "-d", "--no-build", "--pull", "never", "--no-deps", "rag-api", "app-server"]]


def test_query_cryptsetup_status_tries_sbin_after_sudo_name_fails(monkeypatch):
    """Проверяет, что при ошибке sudo -n cryptsetup проверяются пути /usr/sbin/cryptsetup и /sbin/cryptsetup."""
    import scripts.deploy.deploy_prod as deploy_mod

    attempted: list[list[str]] = []

    def fake_command(args):
        attempted.append(args)
        if args == ["sudo", "-n", "/usr/sbin/cryptsetup", "status", "dm_fin_agent_secure_data"]:
            return 0, (
                "/dev/mapper/dm_fin_agent_secure_data is active.\n"
                "  type:    LUKS2\n"
                "  cipher:  aes-xts-plain64\n"
                "  keysize: 512 bits\n"
            )
        return 1, ""

    monkeypatch.setattr(deploy_mod, "command_output", fake_command)
    monkeypatch.setattr(deploy_mod.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(deploy_mod.os.path, "exists", lambda p: p == "/dev/mapper/dm_fin_agent_secure_data")
    monkeypatch.setattr(deploy_mod.os.path, "isfile", lambda p: p == "/usr/sbin/cryptsetup")
    monkeypatch.setattr(deploy_mod.shutil, "which", lambda cmd: "/usr/bin/sudo" if cmd == "sudo" else None)

    code, text = deploy_mod._query_cryptsetup_status(
        "dm_fin_agent_secure_data",
        "/dev/mapper/dm_fin_agent_secure_data",
    )
    assert code == 0
    assert "LUKS2" in text
    assert ["sudo", "-n", "cryptsetup", "status", "dm_fin_agent_secure_data"] in attempted
    assert ["sudo", "-n", "/usr/sbin/cryptsetup", "status", "dm_fin_agent_secure_data"] in attempted


def test_gcp_install_hint_uses_dash_d_and_matches_host_bootstrap_and_docs(tmp_path, monkeypatch, capsys):
    """Проверяет согласованность флага install -D и прав 10001:10001 в оркестраторе, bootstrap_host.sh и vps.md."""
    import stat
    import scripts.deploy.deploy_prod as deploy_mod

    root_dir = Path(__file__).resolve().parents[2]
    host_bootstrap = (root_dir / "scripts" / "deploy" / "bootstrap_host.sh").read_text(encoding="utf-8")
    vps_doc = (root_dir / "docs" / "deploy" / "vps.md").read_text(encoding="utf-8")

    expected_cmd = "sudo install -D -o 10001 -g 10001 -m 0400"
    assert expected_cmd in host_bootstrap
    assert vps_doc.count(expected_cmd) >= 2
    assert "chown 10001:10001" in host_bootstrap
    assert "chmod 0400" in host_bootstrap
    assert "chmod 755" in host_bootstrap
    chown_recursive_idx = host_bootstrap.index('chown -R "${SUDO_USER}:${FIN_AGENT_GROUP}"')
    assert chown_recursive_idx < host_bootstrap.rindex(
        'chown 10001:10001 "${FIN_AGENT_APP_DIR}/data/gcp-service-account.json"'
    )
    assert chown_recursive_idx < host_bootstrap.rindex(
        'chmod 0400 "${FIN_AGENT_APP_DIR}/data/gcp-service-account.json"'
    )
    assert chown_recursive_idx < host_bootstrap.rindex('chmod 755 "${FIN_AGENT_APP_DIR}/data"')

    data_dir = tmp_path / "data"
    data_dir.mkdir()
    key_file = data_dir / "gcp-service-account.json"
    key_file.write_text('{"type": "service_account"}', encoding="utf-8")

    class FakeStat:
        def __init__(self, mode: int, uid: int, gid: int):
            self.st_mode = mode
            self.st_uid = uid
            self.st_gid = gid

    orig_stat = Path.stat

    def fake_stat(self, *args, **kwargs):
        if self == key_file:
            return FakeStat(stat.S_IFREG | 0o600, 0, 0)
        return orig_stat(self, *args, **kwargs)

    monkeypatch.setattr(deploy_mod.os, "name", "posix")
    monkeypatch.setattr(Path, "stat", fake_stat)
    monkeypatch.setattr(Path, "is_file", lambda self: self == key_file)
    monkeypatch.setattr(Path, "is_symlink", lambda _self: False)

    with pytest.raises(SystemExit):
        deploy_mod.require_gcp_service_account(tmp_path)
    out = capsys.readouterr().out
    assert expected_cmd in out


def test_setup_vps_fills_empty_admin_domains_and_preserves_custom_domains(tmp_path: Path) -> None:
    """Проверяет заполнение пустых доменов дефолтами и сохранение уже заданных доменов."""
    pytest.importorskip("bcrypt")
    pytest.importorskip("cryptography")

    env_path = tmp_path / ".env"
    env_path.write_text(
        "\n".join(
            [
                "ADMIN_DOMAIN=",
                "ADMIN_LOCAL_DOMAIN=   ",
                'JWT_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\\nabc\\n-----END PRIVATE KEY-----"',
                'JWT_PUBLIC_KEY="-----BEGIN PUBLIC KEY-----\\nabc\\n-----END PUBLIC KEY-----"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    setup_vps(str(tmp_path))
    content_default = env_path.read_text(encoding="utf-8")
    assert _env_value(content_default, "ADMIN_DOMAIN") == "admin.fin-ai-agent.ru"
    assert _env_value(content_default, "ADMIN_LOCAL_DOMAIN") == "admin.fin-ai-agent.local"

    custom_dir = tmp_path / "custom"
    custom_dir.mkdir()
    custom_env = custom_dir / ".env"
    custom_env.write_text(
        "\n".join(
            [
                "ADMIN_DOMAIN= Admin.Finance-AI.Site ",
                "ADMIN_LOCAL_DOMAIN= Intranet.Finance-AI.Local ",
                'JWT_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\\nabc\\n-----END PRIVATE KEY-----"',
                'JWT_PUBLIC_KEY="-----BEGIN PUBLIC KEY-----\\nabc\\n-----END PUBLIC KEY-----"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    setup_vps(str(custom_dir))
    setup_vps(str(custom_dir))
    content_custom = custom_env.read_text(encoding="utf-8")
    assert _env_value(content_custom, "ADMIN_DOMAIN") == "admin.finance-ai.site"
    assert _env_value(content_custom, "ADMIN_LOCAL_DOMAIN") == "intranet.finance-ai.local"


@pytest.mark.parametrize("setting", ["ADMIN_DOMAIN=https://admin.example.com", "CORS_ALLOWED_ORIGINS=*"])
def test_setup_vps_rejects_invalid_admin_origins_before_writing(tmp_path: Path, setting: str) -> None:
    """Отклоняет неверное имя или CORS origin до записи окружения."""
    env_path = tmp_path / ".env"
    env_path.write_text(f"{setting}\n", encoding="utf-8")
    with pytest.raises(ValueError):
        setup_vps(str(tmp_path))
    assert env_path.read_text(encoding="utf-8") == f"{setting}\n"
    assert not (tmp_path / ".secrets").exists()


@pytest.mark.parametrize("settings", [
    "POSTGRES_USER=rag_api_app",
    "RAG_API_DB_PASSWORD=change_this_unknown",
    "RAG_API_DB_PASSWORD=test-same\nDOCUMENT_DB_PASSWORD=test-same",
    "POSTGRES_USER=user_app",
    "USER_DB_PASSWORD=change_this_unknown",
    "USER_DB_PASSWORD=test-same\nRUNTIME_DB_PASSWORD=test-same",
])
def test_setup_vps_rejects_unsafe_rag_database_settings(tmp_path: Path, settings: str) -> None:
    """Проверяет отказ до перезаписи ошибочной конфигурации ролей поиска и пользовательского сервера."""
    env_path = tmp_path / ".env"
    env_path.write_text(settings, encoding="utf-8")
    with pytest.raises(ValueError, match="PostgreSQL"):
        setup_vps(str(tmp_path))
    assert env_path.read_text(encoding="utf-8") == settings


@pytest.mark.parametrize(("settings", "message"), [
    ("PROXY_APP_SECRET=test-same\nPROXY_RAG_SECRET=test-same", "PROXY_APP_SECRET"),
    ("PROXY_APP_SECRET=test-same\nPROXY_USER_SECRET=test-same", "PROXY_USER_SECRET"),
    ("PROXY_RAG_SECRET=test-same\nPROXY_USER_SECRET=test-same", "PROXY_USER_SECRET"),
    ("USER_API_ENABLED=True", "USER_API_ENABLED"),
    ("USER_API_ENABLED=1", "USER_API_ENABLED"),
])
def test_setup_vps_rejects_unsafe_user_api_settings(tmp_path: Path, settings: str, message: str) -> None:
    """Отклоняет общий секрет прокси и неоднозначный флаг мобильного API до перезаписи файла."""
    path = tmp_path / ".env"
    path.write_text(settings, encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        setup_vps(str(tmp_path))
    assert path.read_text(encoding="utf-8") == settings


@pytest.mark.parametrize("flag", ["", "true", "false"])
def test_setup_vps_accepts_user_api_flag_and_generates_secrets(tmp_path: Path, flag: str) -> None:
    """Сохраняет допустимый флаг и создаёт отдельные секреты пользовательского контура."""
    path = tmp_path / ".env"
    path.write_text(f"USER_API_ENABLED={flag}\nPROXY_USER_SECRET=\nUSER_DB_PASSWORD=\n", encoding="utf-8")
    setup_vps(str(tmp_path))
    content = path.read_text(encoding="utf-8")
    assert _env_value(content, "USER_API_ENABLED") == flag
    assert len(_env_value(content, "PROXY_USER_SECRET")) >= 32 and len(_env_value(content, "USER_DB_PASSWORD")) == 48
    delivery = _env_value(content, "USER_DELIVERY_SECRET")
    signer = _env_value(content, "USER_SIGNER_SECRET")
    assert len(delivery) >= 32 and delivery != signer and delivery != _env_value(content, "PROXY_USER_SECRET")


@pytest.mark.parametrize("other", ["REDIS_PASSWORD", "REDIS_DOCUMENT_PASSWORD"])
def test_setup_vps_rejects_shared_rag_redis_password(tmp_path: Path, other: str) -> None:
    """Отклоняет повтор пароля Redis до перезаписи конфигурации."""
    path = tmp_path / ".env"
    settings = f"REDIS_RAG_PASSWORD=test-same\n{other}=test-same"
    path.write_text(settings, encoding="utf-8")
    with pytest.raises(ValueError, match="Redis"):
        setup_vps(str(tmp_path))
    assert path.read_text(encoding="utf-8") == settings


def test_setup_vps_migrates_legacy_env_and_prunes_deprecated_keys(tmp_path: Path) -> None:
    """Удаляет устаревшие ключи, обновляет модель эмбеддингов и сохраняет пользовательский TAVILY_API_KEY."""
    pytest.importorskip("bcrypt")
    pytest.importorskip("cryptography")
    root_dir = Path(__file__).resolve().parents[2]
    shutil.copy(root_dir / ".env.example", tmp_path / ".env.example")

    env_path = tmp_path / ".env"
    env_path.write_text(
        "\n".join(
            [
                "ADMIN_DOMAIN=admin.finance-ai.site",
                "EMBEDDING_MODEL_NAME=gemini-embedding-2",
                "VERTEX_BASE_URL=https://old-worker.example",
                "TAVILY_BASE_URL=https://old-tavily.example",
                "TAVILY_API_KEY=tvly-test-key-value",
                "BANK_DB_PASSWORD=old-bank-secret",
                "CONTENTAI_USERNAME=legacy-user",
                "AGENT_RUNTIME_BANK_URL=https://bank.internal",
                "REQUIRE_ENCLAVE_SIGNATURE=true",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    info = setup_vps(str(tmp_path))
    migrated = env_path.read_text(encoding="utf-8")

    assert info["REMOVED_DEPRECATED_KEYS"] == "6"
    for removed in (
        "VERTEX_BASE_URL",
        "TAVILY_BASE_URL",
        "BANK_DB_PASSWORD",
        "CONTENTAI_USERNAME",
        "AGENT_RUNTIME_BANK_URL",
        "REQUIRE_ENCLAVE_SIGNATURE",
    ):
        assert f"{removed}=" not in migrated

    assert _env_value(migrated, "EMBEDDING_MODEL_NAME") == "vertex_ai/gemini-embedding-2"
    assert _env_value(migrated, "TAVILY_API_KEY") == "tvly-test-key-value"
    assert _env_value(migrated, "DOCUMENT_MODELS_DIR") == "./data/document-models"
    assert _env_value(migrated, "DOCUMENT_TIMEOUT_SECONDS") == "1800"
    assert _env_value(migrated, "DOCUMENT_MAX_ATTEMPTS") == "3"
    assert _env_value(migrated, "AGENT_RUNTIME_PRIVACY_KEY_FILE") == "/app/jobs-key/privacy.key"
    assert _env_value(migrated, "DOCUMENT_DB_PASSWORD") != "change_this_document_db_password"
    assert _env_value(migrated, "DOCUMENT_MINIO_PASSWORD") != "change_this_document_minio_password"
    assert _env_value(migrated, "REDIS_DOCUMENT_PASSWORD") != "change_this_redis_document_password"


@pytest.mark.parametrize("settings", [
    "COMPOSE_PROFILES=user", "COMPOSE_PROFILES=web", "COMPOSE_PROFILES=connectors,*",
    "COMPOSE_PROFILES=other", "USER_API_ENABLED=yes", "USER_API_ENABLED=true\nUSER_API_ENABLED=false",
])
def test_release_rejects_invalid_profiles(tmp_path: Path, settings: str) -> None:
    """Отклоняет несовместимые флаги и неявное подключение поставщиков."""
    from scripts.deploy.deploy_prod import release_profiles

    path = tmp_path / ".env"
    path.write_text(settings, encoding="utf-8")
    with pytest.raises(SystemExit):
        release_profiles(path)


@pytest.mark.parametrize("skip_build", [True, False])
@pytest.mark.parametrize("live", [True, False])
def test_release_trace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, skip_build: bool, live: bool) -> None:
    """Проверяет единый состав команд от валидации до повторной проверки после перезапуска."""
    import scripts.deploy.deploy_prod as deploy

    monkeypatch.setattr(deploy, "PROJECT_ROOT", tmp_path)
    monkeypatch.setenv("COMPOSE_PROFILES", "alfa")
    monkeypatch.setenv("USER_API_ENABLED", "false")
    selected = sorted(deploy.LIVE_PROFILES) if live else ["connectors", "user", "web"]
    flag = str(live).lower()
    monkeypatch.setenv("USER_LIVE_PROVIDERS", str(not live).lower())
    (tmp_path / ".env").write_text(
        f"COMPOSE_PROFILES={','.join(selected)}\nUSER_API_ENABLED=true\nUSER_LIVE_PROVIDERS={flag}\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(deploy, "_live_services", lambda *_: None)
    monkeypatch.setattr(deploy, "assert_docker_root_on_open_luks", lambda: "/test")
    monkeypatch.setattr(deploy, "assert_project_on_mount", lambda *_: None)
    monkeypatch.setattr(deploy, "setup_vps", lambda *_: {})
    monkeypatch.setattr(deploy, "require_gcp_service_account", lambda *_: None)
    monkeypatch.setattr(deploy, "find_docker_compose_cmd", lambda: ["docker", "compose"])
    monkeypatch.setattr(deploy, "sync_rag_client_cert_sha256", lambda *_: ("", True))
    calls = []
    services = {
        "root-ca", "document-storage-init", "caddy-app", "caddy-rag", "agent-runtime", "document-worker",
        "user-signer", "user-delivery", "user-server", "user-edge", "connector-api", "tavily-driver",
    }
    if live:
        services.update(deploy.LIVE_ONLY)
    monkeypatch.setattr(deploy, "check_operator_keys", lambda _: calls.append(["keys"]))

    def run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess:
        """Имитирует ответы Compose и проверку состояния по идентификатору."""
        calls.append(cmd)
        if "config" in cmd:
            env = {"USER_API_ENABLED": "true", "USER_LIVE_PROVIDERS": flag}
            output = json.dumps({"services": dict.fromkeys(services, {"environment": env})})
        elif "ps" in cmd:
            output = "id-" + cmd[-1]
        elif "inspect" in cmd:
            output = "exited:0" if cmd[-1] in {"id-root-ca", "id-document-storage-init"} else "health:healthy"
        else:
            output = "OK"
        return subprocess.CompletedProcess(cmd, 0, output)

    monkeypatch.setattr(subprocess, "run", run)
    deploy.run_deployment(skip_build=skip_build)
    prefix = [
        "docker", "compose", "--env-file", str(tmp_path / ".env"), "-f", str(tmp_path / "docker-compose.yml"),
    ]
    if live:
        prefix.extend(["-f", str(tmp_path / "docker-compose.live.yml")])
    for profile in selected:
        prefix.extend(["--profile", profile])
    flags = ["--no-build", "--pull", "never"] if skip_build else ["--build"]
    assert calls[:3] == [prefix + ["config", "--format", "json"], ["keys"],
                         prefix + ["up", "-d", *flags, "--remove-orphans"]]
    for service in services:
        assert calls.count(prefix + ["ps", "--all", "--quiet", service]) == 2
    assert [cmd[2] for cmd in calls if cmd[:2] == ["docker", "exec"]] == ["caddy-app", "caddy-rag"] * 2
    assert sum(cmd[:len(prefix) + 3] == prefix + ["exec", "-T", "user-server"] for cmd in calls) == int(live)


@pytest.mark.parametrize(("name", "status"), [
    ("document-worker", "health:starting"), ("root-ca", "state:running"),
    ("document-storage-init", "exited:1"), ("user-edge", ""), ("connector-api", "exited:0"),
])
def test_readiness_timeout(monkeypatch: pytest.MonkeyPatch, name: str, status: str) -> None:
    """Проверяет отказ по таймауту для отсутствующего или неготового сервиса."""
    import scripts.deploy.deploy_prod as deploy

    from types import SimpleNamespace

    times = iter([0, 1, 10])
    monkeypatch.setattr(deploy, "time", SimpleNamespace(monotonic=lambda: next(times), sleep=lambda _: None))
    monkeypatch.setattr(deploy, "collect_service_status", lambda *_: {name: status})
    monkeypatch.setattr(deploy, "edge_health_ok", lambda _: True)
    with pytest.raises(SystemExit, match=name):
        deploy.wait_ready(["docker", "compose"], [name], 10)


@pytest.mark.skipif(os.name != "posix", reason="Проверяет POSIX-права и символьные ссылки")
def test_operator_volume_preflight(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет сырые и кодированные ключи, отсутствие тома, права и несовпадение пары."""
    from base64 import b64encode
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    import scripts.deploy.deploy_prod as deploy

    assert deploy.CONTAINER_UID == 10001
    monkeypatch.setattr(deploy, "CONTAINER_UID", os.getuid())
    volumes = {"user_server_keys": "/app/keys", "user_state": "/app/state"}
    server = {"environment": {}, "volumes": []}
    config = {"services": {"user-server": server}, "volumes": {}}
    for source, target in volumes.items():
        server["volumes"].append({"source": source, "type": "volume", "target": target, "read_only": True})
        config["volumes"][source] = {"name": "demo_" + source}
    monkeypatch.setattr(deploy, "command_output", lambda cmd: (0, str(tmp_path / cmd[-1])))
    with pytest.raises(SystemExit):
        deploy.check_operator_keys(config)
    assert not list(tmp_path.iterdir())
    keys = tmp_path / "demo_user_server_keys"
    state = tmp_path / "demo_user_state"
    keys.mkdir()
    state.mkdir()
    for name, filename in zip(deploy.PUBLIC_KEYS, ["api.key", "proof.key", None], strict=True):
        key = Ed25519PrivateKey.generate()
        server["environment"][name] = b64encode(key.public_key().public_bytes_raw()).decode()
        if filename:
            raw = key.private_bytes_raw()
            (keys / filename).write_bytes(raw if filename == "api.key" else b64encode(raw))
            (keys / filename).chmod(0o400)
    path = state / "user.key"
    path.write_bytes(bytes(range(32)))
    path.chmod(0o400)
    deploy.check_operator_keys(config)
    path.chmod(0o600)
    with pytest.raises(SystemExit):
        deploy.check_operator_keys(config)
    path.unlink()
    path.symlink_to(keys / "api.key")
    with pytest.raises(SystemExit):
        deploy.check_operator_keys(config)
    path.unlink()
    path.write_bytes(b"short")
    path.chmod(0o400)
    with pytest.raises(SystemExit):
        deploy.check_operator_keys(config)
    path.unlink()
    path.write_bytes(bytes(range(32)))
    path.chmod(0o400)
    server["environment"]["AGENT_RUNTIME_PROOF_KEY"] = b64encode(bytes(range(32))).decode()
    with pytest.raises(SystemExit):
        deploy.check_operator_keys(config)


def _unquoted_env_value(content: str, key: str) -> str:
    """Возвращает значение ключа без внешних кавычек dotenv."""
    value = _env_value(content, key)
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


_SYNTHETIC_FINGERPRINT = ":".join(["CD"] * 32)
_SYNTHETIC_ASSETLINKS = (
    '[{"relation":["delegate_permission/common.get_login_creds"],'
    '"target":{"namespace":"android_app","package_name":"org.financeai.client",'
    f'"sha256_cert_fingerprints":["{_SYNTHETIC_FINGERPRINT}"]}}}}]'
)
_SYNTHETIC_APK_HASH = "A" * 43


def test_setup_vps_preserves_compact_association_and_webauthn_overrides(tmp_path: Path) -> None:
    """Сохраняет явный компактный DAL и список origin, включая Android hash."""
    pytest.importorskip("bcrypt")
    pytest.importorskip("cryptography")
    path = tmp_path / ".env"
    origins = f"https://enroll.finance-ai.site,android:apk-key-hash:{_SYNTHETIC_APK_HASH}"
    path.write_text(
        "\n".join(
            [
                f"USER_ASSOCIATION_ASSETLINKS='{_SYNTHETIC_ASSETLINKS}'",
                "USER_WEBAUTHN_RP_ID=enroll.finance-ai.site",
                f"USER_WEBAUTHN_ORIGINS={origins}",
                'JWT_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\\nabc\\n-----END PRIVATE KEY-----"',
                'JWT_PUBLIC_KEY="-----BEGIN PUBLIC KEY-----\\nabc\\n-----END PUBLIC KEY-----"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    setup_vps(str(tmp_path))
    setup_vps(str(tmp_path))
    content = path.read_text(encoding="utf-8")
    assert _unquoted_env_value(content, "USER_ASSOCIATION_ASSETLINKS") == _SYNTHETIC_ASSETLINKS
    assert " " not in _unquoted_env_value(content, "USER_ASSOCIATION_ASSETLINKS")
    assert _unquoted_env_value(content, "USER_WEBAUTHN_RP_ID") == "enroll.finance-ai.site"
    assert _unquoted_env_value(content, "USER_WEBAUTHN_ORIGINS") == origins


def test_setup_vps_fills_webauthn_defaults_and_compacts_assetlinks(tmp_path: Path) -> None:
    """Подставляет RP из ENROLL_DOMAIN и уплотняет JSON ассоциации."""
    pytest.importorskip("bcrypt")
    pytest.importorskip("cryptography")
    pretty = json.dumps(json.loads(_SYNTHETIC_ASSETLINKS))
    path = tmp_path / ".env"
    path.write_text(
        "ENROLL_DOMAIN=enroll.example.org\nUSER_DOMAIN=user.example.org\n"
        f"USER_ASSOCIATION_ASSETLINKS={pretty}\nUSER_WEBAUTHN_RP_ID=\nUSER_WEBAUTHN_ORIGINS=\n",
        encoding="utf-8",
    )
    setup_vps(str(tmp_path))
    content = path.read_text(encoding="utf-8")
    assert _unquoted_env_value(content, "USER_ASSOCIATION_ASSETLINKS") == _SYNTHETIC_ASSETLINKS
    assert _unquoted_env_value(content, "USER_WEBAUTHN_RP_ID") == "enroll.example.org"
    assert _unquoted_env_value(content, "USER_WEBAUTHN_ORIGINS") == "https://enroll.example.org"


@pytest.mark.parametrize("settings", [
    "USER_ASSOCIATION_ASSETLINKS=not-json",
    'USER_ASSOCIATION_ASSETLINKS=[{"relation":["delegate_permission/common.get_login_creds"]}]',
    "USER_WEBAUTHN_ORIGINS=*",
    "USER_WEBAUTHN_ORIGINS=http://enroll.finance-ai.site",
    "USER_WEBAUTHN_RP_ID=https://enroll.finance-ai.site",
    "USER_WEBAUTHN_ORIGINS=https://enroll.finance-ai.site,android:apk-key-hash:debug",
])
def test_setup_vps_rejects_unsafe_association_and_webauthn(tmp_path: Path, settings: str) -> None:
    """Отклоняет повреждённый DAL, маску origin и небезопасный RP до записи файла."""
    path = tmp_path / ".env"
    path.write_text(settings + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="USER_ASSOCIATION_ASSETLINKS|USER_WEBAUTHN"):
        setup_vps(str(tmp_path))
    assert path.read_text(encoding="utf-8") == settings + "\n"


@pytest.mark.parametrize("missing", ["user", "connectors", "tinvest", "tbank", "sber", "alfa", "vtb"])
def test_live_requires_all_profiles(tmp_path: Path, missing: str) -> None:
    """Отклоняет частичную конфигурацию до обращения к Docker."""
    from scripts.deploy.deploy_prod import LIVE_PROFILES, release_profiles

    path = tmp_path / ".env"
    profiles = ",".join(sorted(LIVE_PROFILES - {missing}))
    path.write_text(f"USER_API_ENABLED=true\nUSER_LIVE_PROVIDERS=true\nCOMPOSE_PROFILES={profiles}\n", encoding="utf8")
    with pytest.raises(SystemExit):
        release_profiles(path)


def test_registration_defaults_survive_setup(tmp_path: Path) -> None:
    """Сохраняет кавычки JSON при повторной подготовке окружения."""
    path = tmp_path / ".env"
    text = """USER_LIVE_PROVIDERS=true
USER_DEFAULT_TIER=Ultra
USER_DEFAULT_MODES='{"transfer_self":"manual","investment":"disabled"}'
LIVE_COMMIT_PROVIDERS=tbank_web
"""
    path.write_text(text, encoding="utf8")
    for _ in range(2):
        setup_vps(str(tmp_path))
        assert path.read_text(encoding="utf8").startswith(text)


@pytest.mark.skipif(os.name != "posix", reason="Проверяет права Linux")
def test_live_key_preflight(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Отклоняет пропуск, подмену и небезопасные права ключа до запуска сервисов."""
    from base64 import b64encode
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
    import scripts.deploy.deploy_prod as deploy

    monkeypatch.setattr(deploy, "CONTAINER_UID", os.getuid())
    for directory in ("publisher/state", "connectors/browser", "connectors/mcp", "tinvest/ca", "tinvest/tokens"):
        (tmp_path / directory).mkdir(mode=0o700, parents=True)
    (tmp_path / "publisher").chmod(0o700)
    for provider in deploy.ORIGINS:
        home = tmp_path / "banks" / provider
        for role in ("keys", "profiles"):
            (home / role).mkdir(mode=0o700, parents=True)
        profile = home / "keys/profile.key"
        profile.write_bytes(os.urandom(32))
        profile.chmod(0o600)
    key = Ed25519PrivateKey.generate()
    public = b64encode(key.public_key().public_bytes_raw()).decode()
    path = tmp_path / "publisher/key.pem"
    with pytest.raises(FileNotFoundError):
        deploy._live_keys(tmp_path, public, "")
    path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    path.chmod(0o600)
    deploy._live_keys(tmp_path, public, "")
    with pytest.raises(ValueError):
        deploy._live_keys(tmp_path, b64encode(os.urandom(32)).decode(), "")
    with pytest.raises(ValueError):
        deploy._live_keys(tmp_path, public, "/app/ca/../tokens/example")
    path.chmod(0o644)
    with pytest.raises(ValueError):
        deploy._live_keys(tmp_path, public, "")
    path.chmod(0o600)
    profile.unlink()
    profile.symlink_to(path)
    with pytest.raises(ValueError):
        deploy._live_keys(tmp_path, public, "")


@pytest.mark.skipif(os.name != "posix", reason="Проверяет обработчик Bash на Linux")
@pytest.mark.parametrize("live", [True, False])
def test_release_overlay_arrays(live: bool) -> None:
    """Сверяет наборы файлов кандидата и текущего проекта вплоть до отката."""
    script = Path("scripts/deploy/deploy_github.sh").read_text(encoding="utf8")
    section = script[script.index("providers=${selection%%:*}"):script.index('"${candidate[@]}" config')]
    result = subprocess.run(
        ["bash", "-ec", """set -uo pipefail
project=/srv/test
stage=/srv/stage
docker() { echo '{"name":"test"}'; }
""" + section + """
echo "${live[@]}"
echo "${candidate[@]}"
"""], env={"PATH": os.environ["PATH"], "selection": str(live).lower() + ":user,tinvest"},
        text=True, capture_output=True, check=True,
    )
    for command, source in zip(result.stdout.splitlines(), ["/srv/test", "/srv/stage/source"], strict=True):
        assert f"-f {source}/docker-compose.yml" in command
        assert (f"-f {source}/docker-compose.live.yml" in command) == live
        assert command.endswith("--profile user --profile tinvest")
    assert '"${candidate[@]}" -f "$stage/release.json" build' in script
    assert '"${live[@]}" up -d --no-build --pull never' in script


def test_live_candidate_separates_staged_paths_from_host_keys(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет источники привязок в архиве, читает ключи только из рабочего проекта."""
    import yaml
    import scripts.deploy.deploy_prod as deploy

    stage = tmp_path / "stage/source"
    project = tmp_path / "current"
    base = yaml.safe_load(Path("docker-compose.yml").read_text(encoding="utf8"))["services"]
    extra = yaml.safe_load(Path("docker-compose.live.yml").read_text(encoding="utf8"))["services"]
    services = {}
    for name, overlay in extra.items():
        original = base.get(name, {})
        env = original.get("environment", {})
        if isinstance(env, list):
            env = dict(entry.split("=", 1) for entry in env)
        env.update(overlay.get("environment", {}))
        env["AGENT_RUNTIME_CONNECTOR_KEY"] = "fixture"
        mounts = []
        for entry in original.get("volumes", []) + overlay.get("volumes", []):
            if isinstance(entry, str):
                source, target, *mode = entry.split(":")
                entry = {"type": "bind" if source.startswith(".") else "volume", "source": source,
                         "target": target, "read_only": mode == ["ro"]}
            if entry["type"] == "bind":
                entry["source"] = str(stage / entry["source"])
            mounts.append(entry)
        services[name] = {**original, **overlay, "environment": env, "volumes": mounts}
    services["tinvest-mcp-driver"]["environment"]["TINVEST_CA_FILE"] = ""
    services["connector-browser"]["environment"]["CONNECTOR_BROWSER_ORIGINS"] = json.dumps(deploy.ORIGINS)
    publisher = services["provider-publisher"]
    publisher["environment"].update(AGENT_RUNTIME_CONNECTOR_WRITES="false", LIVE_COMMIT_PROVIDERS="")
    services["agent-runtime"] = {"environment": {"AGENT_RUNTIME_CONNECTOR_WRITES": "false"}}
    reads = []
    monkeypatch.setattr(deploy, "_live_keys", lambda *args: reads.append(args))
    args = (services, list(deploy.LIVE_PROFILES), stage, project)
    deploy._live_services(*args)
    assert reads == [(project / ".secrets", "fixture", "")]
    leaked = {"type": "bind", "target": "/app/other", "source": str(stage / ".secrets/publisher")}
    services["agent-runtime"]["volumes"] = [leaked]
    with pytest.raises(ValueError):
        deploy._live_services(*args)
    services["agent-runtime"].pop("volumes")
    publisher["volumes"][-1]["source"] = str(project / ".secrets/connectors/mcp")
    with pytest.raises(ValueError):
        deploy._live_services(*args)
    assert len(reads) == 1
