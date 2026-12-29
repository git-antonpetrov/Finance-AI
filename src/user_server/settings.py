"""Загружает закрытые настройки пользовательского сервера."""

from base64 import b64decode
from dataclasses import dataclass, field
from functools import cached_property
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


@dataclass(frozen=True)
class Settings:
    """Хранит параметры подключения и ключ шифрования вне журналов."""

    ca_file: Path
    password: str = field(repr=False)
    state_key: bytes = field(repr=False)
    access_ttl_seconds: int = 900
    refresh_ttl_seconds: int = 30 * 86400
    max_body_bytes: int = 65536
    runtime_socket: str = "/app/run/runtime.sock"
    runtime_key_file: Path | None = None
    proof_key_file: Path | None = None
    issue_socket: Path = Path("/app/user-issue/issue.sock")
    check_socket: Path = Path("/app/user-check/check.sock")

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

    @cached_property
    def runtime_key(self) -> Ed25519PrivateKey | None:
        """Загружает закрытый Ed25519 ключ runtime, если он задан."""
        if self.runtime_key_file is None:
            return None
        try:
            raw = self.runtime_key_file.read_bytes()
            if len(raw) != 32:
                raw = b64decode(raw.strip(), validate=True)
            return Ed25519PrivateKey.from_private_bytes(raw)
        except (OSError, ValueError):
            return None

    def verified_proof_key(self) -> Ed25519PrivateKey:
        """Сверяет обе пары Ed25519 и отделяет их от ключа каталога."""
        if self.proof_key_file is None or self.runtime_key is None:
            raise ValueError("missing signing key")
        raw = self.proof_key_file.read_bytes()
        proof = Ed25519PrivateKey.from_private_bytes(raw if len(raw) == 32 else b64decode(raw.strip(), validate=True))
        api, issuer, catalog = (
            b64decode(os.environ[name], validate=True)
            for name in ("AGENT_RUNTIME_ISSUER_KEY", "AGENT_RUNTIME_PROOF_KEY", "AGENT_RUNTIME_CONNECTOR_KEY")
        )
        if (
            self.runtime_key.public_key().public_bytes_raw() != api or proof.public_key().public_bytes_raw() != issuer
            or len(catalog) != 32 or len({api, issuer, catalog}) != 3
        ):
            raise ValueError("invalid signing key configuration")
        return proof

    @classmethod
    def from_env(cls) -> "Settings":
        """Читает ключ AES-256 в бинарном формате или стандартном Base64."""
        key = Path(os.environ["USER_STATE_KEY_FILE"]).read_bytes()
        return cls(
            Path(os.getenv("USER_CA_FILE", "/app/certs/ca.crt")),
            os.environ["USER_DB_PASSWORD"],
            key if len(key) == 32 else b64decode(key.strip(), validate=True),
            runtime_socket=os.getenv("AGENT_RUNTIME_SOCKET", "/app/run/runtime.sock"),
            runtime_key_file=Path(os.environ["USER_API_KEY_FILE"]),
            proof_key_file=Path(os.environ["USER_PROOF_KEY_FILE"]),
        )
