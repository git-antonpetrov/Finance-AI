"""Загружает закрытые настройки пользовательского сервера."""

from base64 import b64decode
from dataclasses import dataclass, field
from functools import cached_property
import hmac
import json
import os
from pathlib import Path
import stat

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


_ACTIONS = frozenset({"transfer_self", "transfer_third_party", "payment", "balance_distribution", "investment"})


def _default_modes(raw: str) -> dict[str, str]:
    """Разбирает объект JSON и отклоняет повторяющиеся ключи до преобразования в словарь."""
    def unique(pairs: list[tuple[str, object]]) -> dict:
        """Проверяет уникальность имён после декодирования JSON."""
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate USER_DEFAULT_MODES key")
        return result

    try:
        return json.loads(raw or "{}", object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise ValueError("invalid USER_DEFAULT_MODES") from None


def _read_key(path: Path) -> bytes:
    """Читает 32 байта ключа в исходном виде или в Base64.

    В POSIX принимает только обычный файл текущего пользователя без прав группы и остальных.
    Символическая ссылка отклоняется.
    """
    if hasattr(os, "geteuid"):
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise PermissionError(f"unsafe key file: {path}")
    raw = path.read_bytes()
    return raw if len(raw) == 32 else b64decode(raw.strip(), validate=True)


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
    enroll_socket: Path = Path("/app/user-enroll/enroll.sock")
    delivery_socket: str | None = "/app/user-delivery/delivery.sock"
    signer_socket: str = "/app/user-signer/signer.sock"
    signer_secret: str | None = field(default=None, repr=False)
    delivery_secret: str | None = field(default=None, repr=False)
    trusted_ca_files: tuple[Path, ...] = ()
    device_ca_file: Path | None = None
    default_tier: str = "Free"
    default_modes: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Отклоняет пустые секреты и несовместимые сроки действия."""
        if self.default_tier not in ("Free", "Pro", "Max", "Ultra"):
            raise ValueError("invalid USER_DEFAULT_TIER")
        if not isinstance(self.default_modes, dict) or any(
            action not in _ACTIONS or mode not in ("manual", "disabled")
            for action, mode in self.default_modes.items()
        ):
            raise ValueError("invalid USER_DEFAULT_MODES")
        if not self.password.strip() or self.password.startswith("change_this_"):
            raise ValueError("USER_DB_PASSWORD is required")
        if len(self.state_key) != 32 or len(set(self.state_key)) < 2:
            raise ValueError("invalid user state key")
        if not 0 < self.access_ttl_seconds < self.refresh_ttl_seconds:
            raise ValueError("invalid session lifetime")

    @cached_property
    def verifier_key(self) -> bytes:
        """Выводит отдельный ключ для проверочных значений и индексов пользовательского сервера."""
        return hmac.digest(self.state_key, b"user-service:v2:verifiers", "sha256")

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
    def trusted_issuers(self) -> tuple[x509.Certificate, ...]:
        """Загружает явно перечисленные удостоверяющие центры устройств."""
        extra = list(self.trusted_ca_files)
        if self.device_ca_file is not None:
            extra.append(self.device_ca_file)
        paths = (self.ca_file, *extra)
        result: list[x509.Certificate] = []
        seen: set[bytes] = set()
        for path in paths:
            for certificate in x509.load_pem_x509_certificates(path.read_bytes()):
                try:
                    is_ca = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                    can_sign = certificate.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign
                except x509.ExtensionNotFound as exc:
                    raise ValueError("invalid trusted issuer") from exc
                if not is_ca or not can_sign:
                    raise ValueError("invalid trusted issuer")
                marker = certificate.fingerprint(hashes.SHA256())
                if marker not in seen:
                    result.append(certificate)
                    seen.add(marker)
        if not result:
            raise ValueError("missing trusted issuer")
        return tuple(result)

    @cached_property
    def runtime_key(self) -> Ed25519PrivateKey | None:
        """Загружает закрытый Ed25519 ключ runtime, если он задан."""
        if self.runtime_key_file is None:
            return None
        try:
            return Ed25519PrivateKey.from_private_bytes(_read_key(self.runtime_key_file))
        except (OSError, ValueError):
            return None

    def verified_proof_key(self) -> Ed25519PrivateKey:
        """Сверяет обе пары Ed25519 и отделяет их от ключа каталога."""
        if self.proof_key_file is None or self.runtime_key is None:
            raise ValueError("missing signing key")
        proof = Ed25519PrivateKey.from_private_bytes(_read_key(self.proof_key_file))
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
        """Загружает ключ AES-256 и проверяет файлы обоих ключей подписи до запуска."""
        api, proof = (Path(os.environ[name]) for name in ("USER_API_KEY_FILE", "USER_PROOF_KEY_FILE"))
        for path in (api, proof):
            _read_key(path)
        return cls(
            Path(os.getenv("USER_CA_FILE", "/app/certs/ca.crt")),
            os.environ["USER_DB_PASSWORD"],
            _read_key(Path(os.environ["USER_STATE_KEY_FILE"])),
            default_tier=os.getenv("USER_DEFAULT_TIER", "Free"),
            default_modes=_default_modes(os.getenv("USER_DEFAULT_MODES", "")),
            runtime_socket=os.getenv("AGENT_RUNTIME_SOCKET", "/app/run/runtime.sock"),
            runtime_key_file=api,
            proof_key_file=proof,
            enroll_socket=Path(os.getenv("USER_ENROLL_SOCKET", "/app/user-enroll/enroll.sock")),
            delivery_socket=os.getenv("USER_DELIVERY_SOCKET", "/app/user-delivery/delivery.sock") or None,
            signer_socket=os.getenv("USER_SIGNER_SOCKET", "/app/user-signer/signer.sock"),
            signer_secret=os.getenv("USER_SIGNER_SECRET"),
            delivery_secret=os.getenv("USER_DELIVERY_SECRET"),
            device_ca_file=Path(device_ca) if (device_ca := os.getenv("USER_DEVICE_CA_FILE", "").strip()) else None,
        )
