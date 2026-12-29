"""Проверяет полномочия независимо от модели и не отправляет распоряжения провайдеру."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal, localcontext
from hashlib import sha256
from typing import Literal, Protocol

from pydantic import Field

from ...storage.authority import Account, AuthorityError, AuthorityStore, Identifier, Scope, StrictRecord, money
from ...storage.entitlements import current_entitlements, execution_mode


class Leg(Scope):
    """Описывает одну часть операции без заявлений о правах и принадлежности счетов."""

    grant_id: Identifier
    distribution_grant_id: Identifier | None = None
    amount: str
    entitlement_version: int = Field(gt=0)


class Operation(StrictRecord):
    """Связывает все части с единым ключом повтора и версией реестра."""

    operation_id: Identifier
    registry_version: int = Field(gt=0)
    action: Identifier
    legs: tuple[Leg, ...] = Field(min_length=1, max_length=100)


class Ownership(StrictRecord):
    """Содержит результат аутентифицированного чтения у провайдера."""

    account: Account
    subject: Identifier
    authenticated: bool
    observed_at: datetime
    expires_at: datetime


class Capability(StrictRecord):
    """Подтверждает поддержку точных условий операции доверенным адаптером."""

    subject: Identifier
    leg: Leg
    expires_at: datetime
    supported: bool
    automatic: bool
    externally_enabled: bool
    approved_plan: bool
    ownership: tuple[Ownership, ...] = ()


class EvidenceSource(Protocol):
    """Предоставляет проверенные данные из инфраструктуры, недоступной модели."""

    def lookup(self, owner: str, operation: Operation, index: int) -> Capability | None:
        """Проверяет провайдера, настройки и одобрение плана для всего запроса и данной части."""
        ...


@dataclass(frozen=True)
class Decision:
    """Возвращает результат проверки без разрешения на отправку."""

    status: Literal["denied", "confirmation_required", "reserved"]
    decision_id: str
    reservations: tuple[str, ...] = ()
    reused: bool = False
    evidence_expires_at: datetime | None = None


class _Pause(Exception):
    """Отменяет пробное резервирование до явного подтверждения."""


def _utc(value: datetime) -> datetime:
    """Приводит отметку времени к UTC и отклоняет значения без часового пояса."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise AuthorityError()
    return value.astimezone(UTC)


def _verify_ownership(owner: str, leg: Leg, proof: Capability, now: datetime) -> None:
    """Требует однозначного подтверждения обоих счетов за последние пять минут."""
    if leg.destination is None or leg.source == leg.destination:
        raise AuthorityError()
    for account in (leg.source, leg.destination):
        records = [item for item in proof.ownership if item.account == account]
        if not records or any(
            item.authenticated is not True
            or item.subject != owner
            or not now - timedelta(minutes=5) <= _utc(item.observed_at) <= now < _utc(item.expires_at)
            for item in records
        ):
            raise AuthorityError()


class PolicyEngine:
    """Использует только доверенные зависимости, установленные при сборке сервиса."""

    def __init__(self, store: AuthorityStore, evidence: EvidenceSource | None = None) -> None:
        """Без адаптера подтверждений оставляет исполнение закрытым."""
        self.store = store
        self.evidence = evidence

    def evaluate(self, operation: Operation) -> Decision:
        """Сохраняет решение и все резервы атомарно. Отказ отменяет резервы всех частей."""
        store = self.store
        with store.atomic():
            keys = ()
            reused = False
            evidence_expires_at: datetime | None = None
            try:
                with store.atomic(), localcontext() as ctx:
                    ctx.prec = 60
                    keys, reused, evidence_expires_at = self._check(operation)
                status = "reserved"
            except _Pause:
                status = "confirmation_required"
                evidence_expires_at = None
            except AuthorityError:
                status = "denied"
                evidence_expires_at = None
            decision_id = store.record(
                {"operation": operation.model_dump(mode="json"), "status": status, "reservations": keys}
            )
            return Decision(status, decision_id, keys, reused, evidence_expires_at)

    def _check(self, operation: Operation) -> tuple[tuple[str, ...], bool, datetime | None]:
        """Сверяет версию, режим, область каждого полномочия и суммарные лимиты."""
        store = self.store
        if self.evidence is None or operation.registry_version != store.registry.version:
            raise AuthorityError()
        settings = current_entitlements(store.db, store.cipher, store.owner)
        distribution = operation.action == "balance_distribution"
        if not distribution and len(operation.legs) != 1:
            raise AuthorityError()
        totals = defaultdict(Decimal)
        manual = False
        automatic = True
        expires = _utc(settings.expires_at)
        evidence_expires: datetime | None = None
        for index, leg in enumerate(operation.legs):
            if leg.entitlement_version != settings.version:
                raise AuthorityError()
            grants = [(leg.action, leg.grant_id)]
            if distribution:
                if leg.action not in {"transfer_self", "transfer_third_party"} or not leg.distribution_grant_id:
                    raise AuthorityError()
                grants.append((operation.action, leg.distribution_grant_id))
            elif operation.action != leg.action or leg.distribution_grant_id is not None:
                raise AuthorityError()
            for action, key in grants:
                mode = execution_mode(settings, action, store.registry)
                grant = store.active(key)
                if (
                    mode == "disabled"
                    or grant.action != action
                    or any(
                        getattr(grant, field) != getattr(leg, field)
                        for field in Scope.model_fields
                        if field != "action"
                    )
                ):
                    raise AuthorityError()
                expires = min(expires, _utc(datetime.fromisoformat(grant.expires_at)))
                manual |= mode == "manual"
                totals[key] += money(leg.amount)
            try:
                proof = self.evidence.lookup(store.owner, operation, index)
            except (OSError, TimeoutError):
                proof = None
            now = _utc(store.now())
            if (
                not isinstance(proof, Capability)
                or proof.subject != store.owner
                or proof.leg != leg
                or proof.supported is not True
                or _utc(proof.expires_at) <= now
            ):
                raise AuthorityError()
            proof_expires = _utc(proof.expires_at)
            evidence_expires = proof_expires if evidence_expires is None else min(evidence_expires, proof_expires)
            expires = min(expires, proof_expires)
            if leg.action == "transfer_self":
                _verify_ownership(store.owner, leg, proof, now)
                for item in proof.ownership:
                    if item.account in (leg.source, leg.destination):
                        ownership_deadline = min(_utc(item.expires_at), _utc(item.observed_at) + timedelta(minutes=5))
                        evidence_expires = min(evidence_expires, ownership_deadline)
                        expires = min(expires, ownership_deadline)
            automatic &= (
                proof.automatic is True
                and proof.externally_enabled is True
                and (settings.tier != "Max" or proof.approved_plan is True)
            )
        if not manual and not automatic:
            raise AuthorityError()
        digest = sha256(operation.model_dump_json().encode()).hexdigest()
        keys = []
        creation = set()
        for index, (grant_id, total) in enumerate(sorted(totals.items())):
            key = f"{operation.operation_id}:{index}"
            status, created = store.reserve_once(grant_id, key, total, digest)
            creation.add(created)
            if status != "reserved" or len(creation) != 1:
                raise AuthorityError()
            keys.append(key)
        if _utc(store.now()) >= expires:
            raise AuthorityError()
        if manual:
            raise _Pause()
        return tuple(keys), False in creation, evidence_expires
