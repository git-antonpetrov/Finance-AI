"""????????? identity ? ?????????? ?????????? user-server."""
from uuid import uuid4
from src.user_server.identity import validate_consent
from src.user_server.sessions import password_hash, verify_password

def test_consent_rejects_integer():
    try:
        validate_consent(1)
    except ValueError:
        return
    raise AssertionError("integer consent accepted")

def test_scrypt_roundtrip():
    salt, digest = password_hash("correct horse battery staple")
    assert verify_password("correct horse battery staple", salt, digest)
    assert not verify_password("wrong password", salt, digest)
