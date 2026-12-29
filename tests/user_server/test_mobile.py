"""????????? ????????? ???????? ?? ??????? in-memory ???????."""
from fastapi.testclient import TestClient
from src.user_server.app import create_app
from src.user_server.storage import UserStore

def test_server_is_fail_closed_without_device_identity():
    client = TestClient(create_app(store=UserStore()))
    response = client.post("/user/v1/register", json={"login":"owner","password":"a"*12,"consent":True,"profile":{}})
    assert response.status_code == 503
