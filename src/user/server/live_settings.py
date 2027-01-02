"""Проверяет отдельные тома частных каналов поставщиков."""

from dataclasses import dataclass
import os
from pathlib import Path
import socket
import stat
from typing import get_args

from src.common.wire.provider_control import Provider


@dataclass(frozen=True)
class LiveSettings:
    """Задаёт пути закрытых сокетов и ожидаемого владельца процесса."""

    enabled: bool = False
    root: Path = Path("/app/live")
    peer_uid: int = 10001

    @classmethod
    def from_env(cls) -> "LiveSettings":
        """Включает управление только по явному флагу."""
        flag = os.getenv("USER_LIVE_PROVIDERS", "false")
        if flag not in ("true", "false"):
            raise ValueError("invalid USER_LIVE_PROVIDERS")
        return cls(enabled=flag == "true")

    def path(self, provider: str, role: str) -> Path:
        """Возвращает путь фиксированной роли в отдельном томе."""
        if provider not in get_args(Provider) or role not in ("control", "check"):
            raise ValueError("invalid endpoint")
        directory = "writer" if provider == "tinvest_mcp" and role == "control" else role
        return self.root / provider / directory / f"{role}.sock"

    @property
    def publisher(self) -> Path:
        """Возвращает адрес издателя."""
        return self.root / "publisher" / "publish.sock"

    def validate(self) -> None:
        """Отвергает подменённые каталоги и небезопасные права до запуска."""
        if type(self.enabled) is not bool:
            raise ValueError("invalid live flag")
        if not self.enabled:
            return
        if (not hasattr(socket, "SO_PEERCRED") or type(self.peer_uid) is not int
                or self.peer_uid != os.geteuid() or not self.root.is_absolute()):
            raise ValueError("invalid live configuration")
        paths = [self.path(p, role) for p in get_args(Provider) for role in ("control", "check")]
        for path in [*paths, self.publisher]:
            info = path.parent.lstat()
            if (path.parent.resolve() != path.parent or len(os.fsencode(path)) >= 108
                    or not stat.S_ISDIR(info.st_mode) or info.st_uid != self.peer_uid
                    or stat.S_IMODE(info.st_mode) != 0o700):
                raise PermissionError("unsafe live directory")
            if path.exists() or path.is_symlink():
                self.check_socket(path)

    def check_socket(self, path: Path) -> None:
        """Проверяет тип и режим файла перед подключением."""
        info = path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != self.peer_uid or stat.S_IMODE(info.st_mode) != 0o600:
            raise PermissionError("unsafe live socket")
