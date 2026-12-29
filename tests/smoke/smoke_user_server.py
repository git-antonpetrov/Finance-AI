"""Проверяет изолированный запуск user-сервисов и границу Caddy в Docker."""

from __future__ import annotations

from contextlib import suppress
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.smoke.smoke_core import CoreStack  # noqa: E402


_HIGH_ENTROPY_SECRET = "ci-user-proxy-secret-6f4d0e9a2b7c8d1e"


def docker(*args: str, cwd: Path = ROOT, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    """Запускает Docker с ограниченным выводом, не раскрывая переменные окружения."""
    return subprocess.run(
        ["docker", *args], cwd=cwd, env={"PATH": os.environ.get("PATH", "")},
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=check, timeout=180,
    )


def verify_edge_secret_boundary() -> None:
    """Проверяет отказ user-edge при пустом и слабом секрете."""
    image = "faa-user-edge:local"
    for secret in ("", "weak-secret"):
        result = docker(
            "run", "--rm", "--network", "none", "-e", "USER_API_ENABLED=true",
            "-e", f"PROXY_USER_SECRET={secret}", image, check=False,
        )
        if result.returncode == 0:
            raise RuntimeError("user-edge accepted a missing or weak PROXY_USER_SECRET")
    result = docker(
        "run", "-d", "--network", "none", "-e", "USER_API_ENABLED=true",
        "-e", f"PROXY_USER_SECRET={_HIGH_ENTROPY_SECRET}", image,
    )
    container = result.stdout.decode().strip()
    try:
        state = docker("inspect", "-f", "{{.State.Running}}", container).stdout.decode().strip()
        if state != "true":
            raise RuntimeError("user-edge did not stay running with a strong secret")
    finally:
        docker("rm", "-f", container, check=False)
    print("PASS user-edge secret boundary", flush=True)


def run_stack(user_enabled: bool) -> None:
    """Поднимает отдельный Compose-проект и проверяет его perimeter-сервисы."""
    with TemporaryDirectory(prefix="faa-user-smoke-") as directory:
        stack = CoreStack(Path(directory))
        try:
            stack.prepare()
            env_file = Path(directory) / ".env"
            with env_file.open("a", encoding="utf-8") as stream:
                stream.write(f"\nUSER_API_ENABLED={'true' if user_enabled else 'false'}\n")
                stream.write(f"PROXY_USER_SECRET={_HIGH_ENTROPY_SECRET}\n")
            stack.compose("--profile", "user", "build", "--quiet", timeout=1200)
            profiles = ("--profile", "user") if user_enabled else ()
            stack.compose(*profiles, "up", "-d", "--no-build", "--wait", "--wait-timeout", "300", timeout=360)
            status = stack.compose(*profiles, "ps", "--format", "json")
            if user_enabled and ('"Service":"user-server"' not in status or '"Service":"user-edge"' not in status):
                raise RuntimeError("user services are absent from the Compose project")
            if not user_enabled:
                try:
                    stack.compose("exec", "-T", "caddy-app", "wget", "-qO-", "http://localhost:80/user/v1/register")
                except subprocess.CalledProcessError:
                    pass
                else:
                    raise RuntimeError("disabled user prefix returned success")
            else:
                rendered = stack.compose("config")
                if "ports:" in rendered:
                    raise RuntimeError("isolated Caddy unexpectedly publishes host ports")
            print(f"PASS user stack {'enabled' if user_enabled else 'disabled'}", flush=True)
        finally:
            with suppress(Exception):
                stack.compose("--profile", "user", "down", "--volumes", "--timeout", "15", timeout=180)


def main() -> None:
    """Запускает проверки границы секрета и два режима user API."""
    if not __debug__:
        raise RuntimeError("smoke requires Python without -O")
    verify_edge_secret_boundary()
    run_stack(False)
    run_stack(True)
    print("PASS user-server live smoke", flush=True)


if __name__ == "__main__":
    main()
