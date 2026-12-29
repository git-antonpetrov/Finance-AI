"""Задаёт закрытые команды издателя для каналов issue и check."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from .connector import MAX_WIRE_BYTES, DelegationClaims, DriverRequestV2, Identifier, Revision, canonical_json


def frame(data: dict) -> bytes:
    """Кодирует один запрос или ответ с длиной тела в сетевом порядке."""
    raw = canonical_json(data)
    if len(raw) > MAX_WIRE_BYTES:
        raise ValueError("issuer frame too large")
    return len(raw).to_bytes(4, "big") + raw


class Record(BaseModel):
    """Запрещает расширение протокола и неявное преобразование значений."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True, hide_input_in_errors=True)


class Account(Record):
    """Однозначно определяет счёт у поставщика."""

    provider: Identifier
    connection: Identifier
    account: Identifier


class Scope(Record):
    """Задаёт область одного поручения."""

    action: Literal["transfer_self", "transfer_third_party", "investment", "payment", "balance_distribution"]
    agent_id: Identifier
    instrument: Identifier
    source: Account
    destination: Account | None = None
    payee: Identifier
    risk: Identifier
    currency: str = Field(pattern="^[A-Z]{3}$")
    grant_id: Identifier


Amount = Annotated[str, Field(pattern=r"^[0-9]{1,20}(?:\.[0-9]{1,8})?$")]


class Leg(Scope):
    """Фиксирует сумму и версию настроек для одного вызова."""

    distribution_grant_id: None = None
    amount: Amount
    entitlement_version: Revision


class Operation(Record):
    """Принимает только одночастные операции текущего исполнителя."""

    operation_id: Identifier
    registry_version: int = Field(ge=1, le=1)
    action: Identifier
    legs: list[Leg] = Field(min_length=1, max_length=1)


class Plan(Record):
    """Связывает операцию с конкретной версией плана цели из задания ядра."""

    goal_id: Identifier
    plan_version: Revision
    source_task: Identifier
    source_fence: Revision


class Lookup(Plan):
    """Запрашивает подтверждение для точного поручения."""

    command: Literal["evidence"]
    subject: Identifier
    operation: Operation
    index: int = Field(ge=0, le=0)


class Issue(Plan):
    """Запрашивает доказательство для конкретного вызова драйвера."""

    command: Literal["issue"]
    request: DriverRequestV2
    grant_id: Identifier
    grant_version: Revision


class Check(Record):
    """Проверяет ранее выданное доказательство непосредственно перед записью."""

    command: Literal["active"]
    claims: DelegationClaims
