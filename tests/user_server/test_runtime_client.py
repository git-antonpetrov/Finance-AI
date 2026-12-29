"""????????? replay ? ??????? runtime-???????."""
from uuid import uuid4
import pytest
from src.user_server.runtime_client import RuntimeClient, RuntimeProtocolError

def test_runtime_requires_signing_key():
    with pytest.raises(RuntimeProtocolError):
        RuntimeClient("/tmp/user.sock", object()).build("POST", "/user/v1/profile", b"{}", uuid4(), "profile:read")
