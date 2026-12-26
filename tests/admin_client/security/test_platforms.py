"""Проверяет выбор платформы и безопасный запуск без аппаратных ключей."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import requests
from fastapi.testclient import TestClient

from src.admin.client.backend.app import create_app
from src.admin.client.backend.platforms import security
from src.admin.client.backend.platforms.windows import keys, schannel, tpm
from src.admin.client.backend.security.identity import EnrollmentError, WindowsIdentity
from src.admin.client.backend.security.mtls import WindowsMtlsSession
from src.admin.client.backend.security.signing.signer import ZeroTrustClientSigner


@pytest.mark.parametrize("system", ["darwin", "linux", "other"])
def test_unsupported_security_preserves_ipc(monkeypatch: pytest.MonkeyPatch, system: str) -> None:
    """Запуск и снимок доступны, регистрация, подпись и mTLS закрыты до обращения в сеть."""
    monkeypatch.setattr(security, "sys", SimpleNamespace(platform=system))
    info = security.capabilities()
    assert not info["supported"] and info["reason"] and info["platform"] == system
    with TestClient(create_app("test-credential"), headers={"X-Local-Secret": "test-credential"}) as client:
        assert client.get("/ipc/state").status_code == 200
        status = client.get("/api/local/security/enrollment").json()
        assert status["reason"] == info["reason"] and not status["active"]
        assert client.post("/api/local/security/enrollment/request").status_code == 422
    with pytest.raises(EnrollmentError) as error:
        ZeroTrustClientSigner()
    assert str(error.value) == info["reason"]
    with WindowsMtlsSession() as session, pytest.raises(requests.exceptions.SSLError) as tls:
        session.cert = ("client.crt", "client.key")
        session.get("https://example.invalid/")
    assert str(tls.value) == info["reason"]


def test_windows_without_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    """Отсутствие TPM исключает создание CSR и подмену аппаратного ключа."""
    monkeypatch.setattr(security, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(tpm.HardwareSigningBridge, "is_tpm_available", lambda: False)
    assert not security.capabilities()["supported"]
    with pytest.raises(EnrollmentError, match="TPM"):
        keys.create_request("test")
    with pytest.raises(requests.exceptions.SSLError, match="TPM"):
        schannel.send(requests.Request("GET", "https://example.invalid/").prepare(),
                       WindowsIdentity("A" * 40, "", "", ""), 1.0)


def test_default_tpm_key_reuses_existing_container() -> None:
    """Проверяет выбор прежнего контейнера только при отсутствии нового ключа по умолчанию."""
    open_key = Mock(side_effect=[0x80090016, 0])
    assert tpm._open_signing_key(None, open_key) == ("FinancialAI_Admin_TPM_Key", 0)
    assert [call.args[0] for call in open_key.call_args_list] == [
        "FinanceAI_Admin_TPM_Key", "FinancialAI_Admin_TPM_Key",
    ]
    open_key = Mock(return_value=0x80090016)
    assert tpm._open_signing_key("custom", open_key) == ("custom", 0x80090016)
    open_key.assert_called_once_with("custom")
    open_key = Mock(return_value=5)
    assert tpm._open_signing_key(None, open_key) == ("FinanceAI_Admin_TPM_Key", 5)
    open_key.assert_called_once_with("FinanceAI_Admin_TPM_Key")


def test_hardware_rsa_lengths() -> None:
    """Использует 3072 при наличии и разрешённые политикой 2048 на ограниченном TPM."""
    assert tpm._choose_rsa_bits(1024, 4096, 1024) == 3072
    assert tpm._choose_rsa_bits(1024, 2048, 1024) == 2048
    assert tpm._choose_rsa_bits(2048, 2048, 0) == 2048
    with pytest.raises(EnrollmentError, match="RSA"):
        tpm._choose_rsa_bits(512, 1024, 512)
