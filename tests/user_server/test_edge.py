"""Проверяет границу user-edge."""
from src.user_edge.device import verify_edge_request

def test_proxy_secret_fail_closed():
    """Пустая конфигурация и неверный секрет запрещают запрос."""
    assert not verify_edge_request("secret", "")
    assert verify_edge_request("secret", "secret")
    assert not verify_edge_request("other", "secret")
