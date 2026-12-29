"""Загружает закрытые настройки пользовательского сервера."""

from base64 import b64decode
from dataclasses import dataclass, field
import os
from pathlib import Path

from cryptography import x509


@dataclass(frozen=True)
class Settings:
    """Хранит параметры подключения и ключ шифрования вне журналов."""

    ca_file: Path
    password: str = field(repr=False)
    state_key: bytes = field(repr=False)
    access_ttl_seconds: int = 900
    refresh_ttl_seconds: int = 30 * 86400
    max_body_bytes: int = 65536

    def __post_init__(self) -> None:
        """Отклоняет пустые секреты и несовместимые сроки действия."""
        if not self.password.strip() or self.password.startswith("change_this_"):
            raise ValueError("USER_DB_PASSWORD is required")
        if len(self.state_key) != 32 or len(set(self.state_key)) < 2:
            raise ValueError("invalid user state key")
        if not 0 < self.access_ttl_seconds < self.refresh_ttl_seconds:
            raise ValueError("invalid session lifetime")

    @property
    def root(self) -> x509.Certificate:
        """Читает один закреплённый корневой сертификат платформы."""
        root, = x509.load_pem_x509_certificates(self.ca_file.read_bytes())
        root.verify_directly_issued_by(root)
        if not root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca or not (
            root.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign
        ):
            raise ValueError("invalid platform root")
        return root

    @classmethod
    def from_env(cls) -> "Settings":
        """Читает ключ AES-256 в бинарном формате или стандартном Base64."""
        key = Path(os.environ["USER_STATE_KEY_FILE"]).read_bytes()
        return cls(
            Path(os.getenv("USER_CA_FILE", "/app/certs/ca.crt")),
            os.environ["USER_DB_PASSWORD"],
            key if len(key) == 32 else b64decode(key.strip(), validate=True),
        )
