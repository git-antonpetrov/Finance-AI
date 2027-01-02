"""Задаёт закрытый протокол управления подключениями и публикации через локальные сокеты."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta
import socket
import struct
from time import monotonic
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator, model_validator

from .connector import MAX_WIRE_BYTES, PROVIDER_KINDS, Digest, Revision, canonical_json, decode_json

TIMEOUT_SECONDS = 10
MAX_FRAME_BYTES = 320 * 1024
Provider = Literal["tbank_web", "sber_web", "alfa_web", "vtb_web", "tinvest_mcp"]
State = Literal[
    "absent", "saved", "login_required", "token_required", "verifying", "publishing",
    "ready", "revoking", "unavailable",
]
Counter = Annotated[int, Field(ge=0, le=2**63 - 1)]


def _uuid(value: str) -> str:
    """Проверяет каноническую запись UUID."""
    if str(UUID(value)) != value:
        raise ValueError("Неканонический UUID.")
    return value


def _utc(value: str) -> str:
    """Проверяет дату и время с явным нулевым смещением."""
    if "T" not in value or datetime.fromisoformat(value).utcoffset() != timedelta(0):
        raise ValueError("Ожидалось время UTC.")
    return value


UuidString = Annotated[str, AfterValidator(_uuid)]
UtcTime = Annotated[str, AfterValidator(_utc)]


class _Strict(BaseModel):
    """Исключает преобразования типов, лишние поля и вывод входных данных в тексте ошибки."""

    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class Tap(_Strict):
    """Ограничивает координаты областью экрана входа."""

    type: Literal["tap"]
    x: int = Field(ge=0, le=719)
    y: int = Field(ge=0, le=1279)


class Text(_Strict):
    """Передаёт текст только для текущего поля входа."""

    type: Literal["text"]
    text: str = Field(min_length=1, max_length=512, repr=False)


class Key(_Strict):
    """Передаёт подтверждение или отмену без параметров."""

    type: Literal["enter", "cancel"]


LoginEvent = Annotated[Tap | Text | Key, Field(discriminator="type")]


class Frame(_Strict):
    """Запрашивает кадр текущего входа."""

    login_id: UuidString


class Input(Frame):
    """Связывает событие с номером кадра."""

    seq: Counter
    event: LoginEvent


class Install(_Strict):
    """Ограничивает токен разрешёнными символами ASCII."""

    token: str = Field(min_length=1, max_length=4096, pattern=r"^[A-Za-z0-9._~+/-]+=*$", repr=False)


class Admit(_Strict):
    """Указывает этап проверки подключения."""

    phase: Literal["provision", "use", "submit", "return"]


class StartResult(Frame):
    """Возвращает срок действия входа."""

    expires_at: UtcTime


class InputResult(_Strict):
    """Сообщает номер кадра и состояние подключения."""

    seq: Counter
    state: State


class FrameResult(InputResult):
    """Ограничивает размер передаваемого изображения входа."""

    origin: str = Field(min_length=1)
    frame: str | None = Field(repr=False)

    @field_validator("frame")
    @classmethod
    def check_frame(cls, value: str | None) -> str | None:
        """Проверяет кодировку, границы JPEG и размер в байтах."""
        if value is not None:
            raw = base64.b64decode(value, validate=True)
            if (
                len(raw) > MAX_FRAME_BYTES or not raw.startswith(b"\xff\xd8") or not raw.endswith(b"\xff\xd9")
                or base64.b64encode(raw).decode("ascii") != value
            ):
                raise ValueError("Недопустимый кадр входа.")
        return value


class ProbeResult(_Strict):
    """Возвращает состояние без учётных данных."""

    state: State
    expires_at: UtcTime | None


class AdmitResult(_Strict):
    """Передаёт решение о допуске."""

    allowed: bool


class LookupResult(_Strict):
    """Возвращает действующее поколение."""

    generation: Revision


class Binding(LookupResult):
    """Связывает владельца с подключением в каталоге."""

    owner: UuidString
    provider: Provider
    connection: UuidString


class DesiredResult(_Strict):
    """Описывает полный упорядоченный набор подключений."""

    epoch: Counter
    bindings: list[Binding]

    @model_validator(mode="after")
    def check_order(self) -> Self:
        """Отклоняет повторы и неоднозначный порядок подключений владельца."""
        keys = [(item.owner, item.provider) for item in self.bindings]
        if keys != sorted(set(keys)):
            raise ValueError("Нарушен порядок подключений.")
        return self


class Ack(_Strict):
    """Подтверждает публикацию конкретной ревизии."""

    epoch: Counter
    revision: Revision
    digest: Digest
    expires_at: Revision


class AckResult(_Strict):
    """Сообщает результат сверки эпохи."""

    accepted: bool


class _Envelope(_Strict):
    """Проверяет версию и идентификатор обмена."""

    v: Literal[1]
    id: UuidString

    @field_validator("v", mode="before")
    @classmethod
    def check_version(cls, value: object) -> int:
        """Исключает логическое значение и дробное представление единицы."""
        if type(value) is not int:
            raise ValueError("Ожидалась целочисленная версия.")
        return value

    @field_validator("id")
    @classmethod
    def check_id(cls, value: str) -> str:
        """Принимает только UUID четвёртой версии."""
        if UUID(value).version != 4:
            raise ValueError("Ожидался UUIDv4.")
        return value


_CONTROL = {
    "start": (_Strict, StartResult), "frame": (Frame, FrameResult), "input": (Input, InputResult),
    "install": (Install, _Strict), "probe": (_Strict, ProbeResult), "purge": (_Strict, _Strict),
    "admit": (Admit, AdmitResult), "lookup": (_Strict, LookupResult),
}
_PUBLISH = {"desired": (_Strict, DesiredResult), "ack": (Ack, AckResult)}


class ControlRequest(_Envelope):
    """Проверяет команду драйвера с учётом поставщика и поколения."""

    op: Literal["start", "frame", "input", "install", "probe", "purge", "admit", "lookup"]
    owner: UuidString
    provider: Provider
    connection: UuidString
    generation: Counter
    data: dict = Field(repr=False)

    @model_validator(mode="after")
    def check_command(self) -> Self:
        """Резервирует поколение ноль для поиска и разделяет способы входа."""
        if (self.generation == 0) != (self.op == "lookup"):
            raise ValueError("Недопустимое поколение.")
        broker = self.provider == "tinvest_mcp"
        if (broker and self.op in ("start", "frame", "input")) or (not broker and self.op == "install"):
            raise ValueError("Команда недоступна поставщику.")
        _CONTROL[self.op][0].model_validate(self.data)
        return self


class PublishRequest(_Envelope):
    """Проверяет запрос издателя одного вида каталога."""

    op: Literal["desired", "ack"]
    kind: Literal["browser", "mcp"]
    data: dict

    @model_validator(mode="after")
    def check_command(self) -> Self:
        """Проверяет параметры операции публикации."""
        _PUBLISH[self.op][0].model_validate(self.data)
        return self


Request = ControlRequest | PublishRequest
Expected = type[ControlRequest] | type[PublishRequest] | Request


class ControlResponse(_Envelope):
    """Разделяет успешные данные и закрытый набор ошибок."""

    ok: bool
    data: dict | None = Field(default=None, repr=False)
    error: Literal["invalid", "denied", "expired", "busy", "unavailable"] | None = None

    @model_validator(mode="after")
    def check_shape(self) -> Self:
        """Запрещает даже пустое поле противоположной ветви ответа."""
        if self.ok:
            if self.data is None or "error" in self.model_fields_set:
                raise ValueError("Ожидались только данные ответа.")
        elif self.error is None or "data" in self.model_fields_set:
            raise ValueError("Ожидался только код ошибки.")
        return self

    def validate_for(self, request: Request) -> Self:
        """Сверяет идентификатор, схему результата и вид публикуемых подключений."""
        if self.id != request.id:
            raise ValueError("Ответ на другой запрос.")
        if self.ok:
            schemas = _CONTROL if isinstance(request, ControlRequest) else _PUBLISH
            result = schemas[request.op][1].model_validate(self.data)
            if isinstance(request, PublishRequest) and isinstance(result, DesiredResult):
                if any(PROVIDER_KINDS[item.provider] != request.kind for item in result.bindings):
                    raise ValueError("Подключение другого вида.")
        return self


PublishResponse = ControlResponse


def verify_peer(sock: socket.socket) -> None:
    """Проверяет UID другого конца локального сокета Linux до передачи данных."""
    if sock.family != socket.AF_UNIX or not hasattr(socket, "SO_PEERCRED"):
        raise PermissionError("Недоступна проверка локального процесса.")
    credentials = struct.Struct("iII")
    _, uid, _ = credentials.unpack(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, credentials.size))
    if uid != 10001:
        raise PermissionError("Недопустимый UID локального процесса.")


def encode_frame(message: Request | ControlResponse, *, request: Request | None = None) -> bytes:
    """Проверяет сообщение перед отправкой и учитывает LF в пределе размера."""
    body = message.model_dump(exclude_unset=True)
    checked = type(message).model_validate(body)
    if isinstance(checked, ControlResponse):
        if request is None:
            raise ValueError("Для проверки ответа нужен запрос.")
        checked.validate_for(request)
    raw = canonical_json(body) + b"\n"
    if len(raw) > MAX_WIRE_BYTES:
        raise ValueError("Слишком длинное сообщение.")
    return raw


def decode_frame(raw: bytes, expected: Expected) -> Request | ControlResponse:
    """Разбирает запрос заданного типа либо ответ на конкретный запрос."""
    if len(raw) > MAX_WIRE_BYTES or not raw.endswith(b"\n"):
        raise ValueError("Нарушены границы сообщения.")
    body = decode_json(raw[:-1])
    if canonical_json(body) != raw[:-1]:
        raise ValueError("Неканоническое сообщение.")
    if isinstance(expected, (ControlRequest, PublishRequest)):
        return ControlResponse.model_validate(body).validate_for(expected)
    return expected.model_validate(body)


def send_frame(sock: socket.socket, message: Request | ControlResponse, *, request: Request | None = None) -> None:
    """Отправляет одно проверенное сообщение за десять секунд."""
    verify_peer(sock)
    sock.settimeout(TIMEOUT_SECONDS)
    sock.sendall(encode_frame(message, request=request))


def recv_frame(
    sock: socket.socket, expected: Expected, *, provider: Provider | None = None,
) -> Request | ControlResponse:
    """Читает одно сообщение с общим сроком чтения и проверяет поставщика сокета управления."""
    verify_peer(sock)
    deadline = monotonic() + TIMEOUT_SECONDS
    raw = bytearray()
    while len(raw) < MAX_WIRE_BYTES:
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError("Истекло время чтения сообщения.")
        sock.settimeout(remaining)
        chunk = sock.recv(min(65536, MAX_WIRE_BYTES - len(raw)))
        if not chunk:
            break
        raw.extend(chunk)
        if b"\n" in chunk:
            message = decode_frame(bytes(raw), expected)
            if isinstance(message, ControlRequest) and message.provider != provider:
                raise PermissionError("Запрос для другого поставщика.")
            return message
    raise ValueError("Незавершённое или слишком длинное сообщение.")
