"""Проверяет закрытый протокол управления подключениями и публикации."""

import base64
import os
import socket
from unittest.mock import Mock
from uuid import uuid4

import pytest

from src.common.wire.connector import MAX_WIRE_BYTES, canonical_json
from src.common.wire.provider_control import (
    MAX_FRAME_BYTES, ControlRequest, ControlResponse, PublishRequest, decode_frame, encode_frame,
    recv_frame, send_frame, verify_peer,
)

ID = "01020304-0506-4708-890a-0b0c0d0e0f10"
BASE = {"v": 1, "id": ID}
BINDING = {
    "owner": "00000000-0000-0000-0000-000000000001", "provider": "sber_web",
    "connection": "00000000-0000-0000-0000-000000000002", "generation": 1,
}
LOGIN = {"login_id": ID}
UTC = "2027-01-01T00:00:00Z"
PROBE = BASE | BINDING | {"op": "probe", "data": {}}
ACK = {"epoch": 0, "revision": 1, "digest": "a" * 64, "expires_at": 1800000000}
DESIRED = BASE | {"kind": "browser", "op": "desired", "data": {}}


@pytest.mark.parametrize(("op", "data", "result"), [
    ("start", {}, LOGIN | {"expires_at": UTC}),
    ("frame", LOGIN, {"seq": 1, "origin": "https://example.org", "frame": None, "state": "verifying"}),
    ("install", {"token": "A._~+/-=="}, {}),
    ("probe", {}, {"state": "ready", "expires_at": None}),
    ("purge", {}, {}),
    ("lookup", {}, {"generation": 1}),
    *(("admit", {"phase": phase}, {"allowed": False}) for phase in ("provision", "use", "submit", "return")),
    *(("input", LOGIN | {"seq": 1, "event": event}, {"seq": 2, "state": "login_required"}) for event in (
        {"type": "tap", "x": 719, "y": 1279}, {"type": "text", "text": "я" * 512}, {"type": "enter"},
        {"type": "cancel"},
    )),
    ("desired", {}, {"epoch": 0, "bindings": [BINDING]}),
    ("ack", ACK, {"accepted": True}),
])
def test_operations(op: str, data: dict, result: dict) -> None:
    """Сверяет каждую пару запроса и ответа, включая отказ при добавлении полей."""
    if op in ("desired", "ack"):
        model = PublishRequest
        body = DESIRED | {"op": op, "data": data}
    else:
        model = ControlRequest
        body = PROBE | {"op": op, "data": data}
        if op == "lookup":
            body["generation"] = 0
        if op == "install":
            body["provider"] = "tinvest_mcp"
    request = model.model_validate(body)
    assert decode_frame(encode_frame(request), model) == request
    success = BASE | {"ok": True, "data": result}
    response = ControlResponse.model_validate(success)
    assert decode_frame(encode_frame(response, request=request), request) == response
    for invalid in (body | {"extra": 1}, body | {"data": data | {"extra": 1}}):
        with pytest.raises(ValueError):
            model.model_validate(invalid)
    for invalid in (success | {"data": result | {"extra": 1}}, success | {"id": str(uuid4())}, success | {"error": None}):
        with pytest.raises(ValueError):
            decode_frame(canonical_json(invalid) + b"\n", request)


@pytest.mark.parametrize("code", ["invalid", "denied", "expired", "busy", "unavailable"])
def test_error(code: str) -> None:
    """Проверяет точный состав ветви отказа."""
    request = ControlRequest(**PROBE)
    body = BASE | {"ok": False, "error": code}
    assert encode_frame(ControlResponse(**body), request=request) == canonical_json(body) + b"\n"
    for change in ({"data": None}, {"data": {}}, {"error": None}, {"error": "secret"}, {"ok": 0}):
        with pytest.raises(ValueError):
            ControlResponse.model_validate(body | change)


@pytest.mark.parametrize("change", [
    {"v": True}, {"v": 1.0}, {"v": 2}, {"id": BINDING["owner"]}, {"id": ID.upper()}, {"owner": "unknown"},
    {"connection": None}, {"provider": "other"}, {"generation": 0}, {"generation": -1}, {"generation": True},
    {"op": "lookup"}, {"op": "install", "data": {"token": "a"}}, {"op": "start", "provider": "tinvest_mcp"},
    {"op": "admit", "data": {"phase": "unknown"}}, {"op": "frame"}, {"op": "unknown"},
])
def test_invalid_request(change: dict) -> None:
    """Отклоняет ошибку версии, привязки или команды."""
    with pytest.raises(ValueError):
        ControlRequest.model_validate(PROBE | change)


@pytest.mark.parametrize("event", [
    {"type": "tap", "x": -1, "y": 0}, {"type": "tap", "x": 720, "y": 0}, {"type": "tap", "x": 0, "y": 1280},
    {"type": "tap", "x": True, "y": 0}, {"type": "text", "text": ""}, {"type": "text", "text": "a" * 513},
    {"type": "enter", "text": "x"}, {"type": "cancel", "x": 1}, {"type": "script"},
])
def test_invalid_event(event: dict) -> None:
    """Проверяет границы и точный набор полей событий."""
    with pytest.raises(ValueError):
        ControlRequest.model_validate(PROBE | {"op": "input", "data": LOGIN | {"seq": 0, "event": event}})


@pytest.mark.parametrize("token", ["", "a" * 4097, "!", "ab=c", "====", " ", "a b", "a\n", "\ta", "я", "a\0"])
def test_invalid_token(token: str) -> None:
    """Отклоняет ошибочную длину, символ или расположение заполнителя."""
    with pytest.raises(ValueError) as error:
        ControlRequest.model_validate(PROBE | {"op": "install", "provider": "tinvest_mcp", "data": {"token": token}})
    assert "input_value" not in str(error.value)


@pytest.mark.parametrize("size", [1, 4096])
def test_token_bounds(size: int) -> None:
    """Принимает обе допустимые границы длины и скрывает токен в представлении команды."""
    body = PROBE | {"op": "install", "provider": "tinvest_mcp", "data": {"token": "X" * size}}
    assert "X" not in repr(ControlRequest(**body))


@pytest.mark.parametrize("raw", [
    b"", b"{}\n", b"{\n", b"[]\n", b"\xff\n", b'{"v":NaN}\n', b'{"v":1,"v":1}\n',
    canonical_json(PROBE), canonical_json(PROBE) + b"\r\n", canonical_json(PROBE) + b"\n{}\n",
    b" " + canonical_json(PROBE) + b"\n", canonical_json(PROBE) + b"\n\n",
])
def test_bad_frame(raw: bytes) -> None:
    """Отклоняет повреждённое или неканоническое сообщение."""
    with pytest.raises(ValueError):
        decode_frame(raw, ControlRequest)


def test_frame_limit() -> None:
    """Учитывает завершающий LF и отдельный предел размера JPEG."""
    request = ControlRequest.model_validate(PROBE | {"op": "frame", "data": LOGIN})
    image = b"\xff\xd8" + bytes(MAX_FRAME_BYTES - 4) + b"\xff\xd9"
    data = {"seq": 0, "state": "login_required", "frame": base64.b64encode(image).decode(), "origin": "https://x"}
    body = BASE | {"ok": True, "data": data}
    data["origin"] += "a" * (MAX_WIRE_BYTES - len(canonical_json(body)) - 1)
    raw = encode_frame(ControlResponse(**body), request=request)
    assert len(raw) == 512 * 1024
    assert decode_frame(raw, request).data == data
    data["origin"] += "x"
    with pytest.raises(ValueError):
        encode_frame(ControlResponse(**body), request=request)
    with pytest.raises(ValueError):
        decode_frame(canonical_json(body) + b"\n", request)
    data["origin"] = "https://x"
    data["frame"] = base64.b64encode(image[:2] + b"x" + image[2:]).decode()
    with pytest.raises(ValueError):
        encode_frame(ControlResponse(**body), request=request)


def test_publisher_binding() -> None:
    """Не смешивает виды каталога и отвергает повторы, лишние данные и неверные ревизии."""
    request = PublishRequest(**DESIRED)
    for bindings in ([BINDING, BINDING], [BINDING | {"provider": "tinvest_mcp"}], [BINDING | {"token": "a"}]):
        with pytest.raises(ValueError):
            ControlResponse(**BASE, ok=True, data={"epoch": 0, "bindings": bindings}).validate_for(request)
    for change in ({"epoch": -1}, {"revision": False}, {"digest": "g" * 64}, {"expires_at": 1.5}):
        with pytest.raises(ValueError):
            PublishRequest.model_validate(DESIRED | {"op": "ack", "data": ACK | change})


def test_read_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    """Останавливает чтение без LF на границе размера или по общему сроку, даже при поступлении данных."""
    sock = Mock(spec=socket.socket)
    monkeypatch.setattr("src.common.wire.provider_control.verify_peer", lambda peer: None)
    sock.recv.side_effect = lambda size: b"x" * size
    with pytest.raises(ValueError):
        recv_frame(sock, PublishRequest)
    assert sum(call.args[0] for call in sock.recv.call_args_list) == 512 * 1024
    clock = iter([0, 1, 9, 10])
    monkeypatch.setattr("src.common.wire.provider_control.monotonic", lambda: next(clock))
    sock.recv.side_effect = lambda size: b"x"
    with pytest.raises(TimeoutError):
        recv_frame(sock, PublishRequest)
    assert [call.args[0] for call in sock.settimeout.call_args_list[-2:]] == [9, 1]


@pytest.mark.skipif(not hasattr(socket, "SO_PEERCRED"), reason="Требует Linux SO_PEERCRED")
def test_socket_pair(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет UID, двусторонний обмен, привязку сокета и обрыв чтения."""
    left, right = socket.socketpair()
    with left, right:
        if os.getuid() != 10001:
            with pytest.raises(PermissionError):
                verify_peer(left)
            monkeypatch.setattr("src.common.wire.provider_control.verify_peer", lambda sock: None)
        request = ControlRequest(**PROBE)
        send_frame(left, request)
        assert recv_frame(right, ControlRequest, provider="sber_web") == request
        reply = ControlResponse(**BASE, ok=True, data={"state": "ready", "expires_at": UTC})
        send_frame(right, reply, request=request)
        assert recv_frame(left, request) == reply
        send_frame(left, request)
        with pytest.raises(PermissionError):
            recv_frame(right, ControlRequest, provider="vtb_web")
        left.sendall(b"{")
        left.shutdown(socket.SHUT_WR)
        with pytest.raises(ValueError):
            recv_frame(right, ControlRequest, provider="sber_web")
