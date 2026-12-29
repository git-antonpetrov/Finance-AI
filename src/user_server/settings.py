"""Загружает настройки закрытого user-server."""
from base64 import b64decode
from dataclasses import dataclass, field
import os
from pathlib import Path
from cryptography import x509

@dataclass(frozen=True)
class Settings:
    """Хранит параметры хранилища, сессий и внутреннего runtime."""
    ca_file: Path
    password: str = field(repr=False)
    state_key: bytes = field(repr=False)
    access_ttl_seconds: int = 900
    refresh_ttl_seconds: int = 30 * 86400
    max_body_bytes: int = 65536
    runtime_socket: str = "/app/run/runtime.sock"
    runtime_key_file: Path | None = None

    def __post_init__(self) -> None:
        """Отклоняет пустые секреты и несовместимые сроки."""
        if not self.password.strip() or self.password.startswith("change_this_"):
            raise ValueError("USER_DB_PASSWORD is required")
        if len(self.state_key) != 32 or len(set(self.state_key)) < 2:
            raise ValueError("invalid user state key")
        if not 0 < self.access_ttl_seconds < self.refresh_ttl_seconds:
            raise ValueError("invalid session lifetime")

    @property
    def root(self) -> x509.Certificate:
        """Читает закреплённый корневой сертификат платформы."""
        root, = x509.load_pem_x509_certificates(self.ca_file.read_bytes())
        return root

    @property
    def runtime_key(self) -> object | None:
        """Загружает закрытый Ed25519 ключ runtime, если он задан."""
        if self.runtime_key_file is None:
            return None
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            raw = self.runtime_key_file.read_bytes()
            if len(raw) != 32:
                raw = b64decode(raw.strip(), validate=True)
            return Ed25519PrivateKey.from_private_bytes(raw)
        except (OSError, ValueError):
            return None

    @classmethod
    def from_env(cls) -> "Settings":
        """Читает настройки и ключ состояния из окружения."""
        key = Path(os.environ["USER_STATE_KEY_FILE"]).read_bytes()
        return cls(Path(os.getenv("USER_CA_FILE", "/app/certs/ca.crt")), os.environ["USER_DB_PASSWORD"], key if len(key) == 32 else b64decode(key.strip(), validate=True), runtime_socket=os.getenv("AGENT_RUNTIME_SOCKET", "/app/run/runtime.sock"), runtime_key_file=Path(os.environ["USER_API_KEY_FILE"]) if os.getenv("USER_API_KEY_FILE") else None)
