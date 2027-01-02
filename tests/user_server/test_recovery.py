"""Проверяет постановку доставки, резервный код восстановления и подготовку замены факторов."""

import secrets
import time
from urllib.parse import parse_qs, urlparse
from uuid import uuid4

import pytest

from src.user.server.factors import WebAuthnConfig, totp_code_for_step
from src.user.server.identity import IdentityError
from src.user.server.recovery import (
    admit_factor_preserving_recovery,
    build_recovery_factor_options,
    confirm_recovery_backup_set,
    consume_backup_code,
    enqueue_contact_challenge,
    prepare_password_reset,
    start_recovery_replacement_setup,
    verify_contact_challenge,
    verify_recovery_factor,
)
from src.user.server.recovery import activate_recovery_replacement_setup
from src.user.server.storage import IdentityTransaction, ProofScope
from tests.user_server.test_postgres import database, service

__all__ = ["database", "service"]


def _rid() -> dict[str, str]:
    """Создаёт канонический заголовок X-Request-ID."""
    return {"X-Request-ID": str(uuid4())}


def test_contact_outbox_hides_code_and_address(service: tuple) -> None:
    """Ставит зашифрованную доставку и не возвращает код или адрес в открытом виде."""
    client, store, _ = service
    call = client.portal.call
    attempt_id, csr = uuid4(), secrets.token_bytes(32)
    contact = {"channel": "email", "value": "recover@example.org"}
    contact_hash = store.digest("contact:email", contact["value"].encode())

    async def scenario() -> None:
        """Создаёт попытку регистрации и challenge контакта в одной транзакции."""
        async with store.pool.acquire() as db, db.transaction():
            tx = IdentityTransaction(store, db)
            await tx.start(
                attempt_id,
                "register",
                secrets.token_bytes(32),
                csr,
                secrets.token_bytes(32),
                contact,
                contact_hash=contact_hash,
            )
            scope = ProofScope("register", attempt_id=attempt_id, csr_sha256=csr, contact_hash=contact_hash)
            challenge_id, expires_at, resend_at = await enqueue_contact_challenge(
                tx, scope, contact["channel"], contact["value"]
            )
            assert resend_at <= expires_at
            encrypted = await db.fetchval("SELECT payload_ciphertext FROM delivery_outbox")
            assert contact["value"].encode() not in encrypted
            delivery = await tx.take_delivery()
            assert delivery["value"] == contact["value"]
            assert await verify_contact_challenge(tx, challenge_id, scope, delivery["code"]) is not None
            assert await tx.take_delivery() is None

    call(scenario)
    leftover = call(store.pool.fetchval, "SELECT payload_ciphertext FROM delivery_outbox")
    assert leftover is None


def test_recovery_backup_code_is_exclusive_and_prepares_replacement(service: tuple) -> None:
    """Расходует резервный код один раз и готовит замену фактора без активации до bind."""
    client, store, ((headers, fingerprint), _) = service
    call = client.portal.call
    password = secrets.token_hex(20)
    call(store.enroll_device, fingerprint)
    tokens = client.post(
        "/user/v1/register",
        headers=headers,
        json={"login": "recover-owner", "password": password, "consent": True},
    ).json()
    auth = {**headers, "Authorization": "Bearer " + tokens["access_token"]}
    grant = client.post(
        "/user/v1/account/reauth",
        headers={**auth, **_rid()},
        json={"action": "/account/factors/start", "password": password},
    ).json()["grant_id"]
    setup = client.post(
        "/user/v1/account/factors/start",
        headers={**auth, **_rid()},
        json={"grant_id": grant, "method": "totp"},
    ).json()
    secret = parse_qs(urlparse(setup["uri"]).query)["secret"][0]
    backup = client.post(
        "/user/v1/account/factors/verify",
        headers={**auth, **_rid()},
        json={"setup_id": setup["setup_id"], "code": totp_code_for_step(secret, int(time.time()) // 30)},
    ).json()
    confirmed = client.post(
        "/user/v1/account/backup/confirm",
        headers={**auth, **_rid()},
        json={
            "set_id": backup["set_id"],
            "number": backup["verify_number"],
            "code": backup["codes"][backup["verify_number"] - 1]["code"],
        },
    )
    assert confirmed.status_code == 200
    unused = next(item["code"] for item in backup["codes"] if item["number"] != backup["verify_number"])
    subject = call(store.pool.fetchval, "SELECT subject FROM profiles")
    version = call(store.pool.fetchval, "SELECT security_version FROM profiles")
    contact = "recover@example.org"
    contact_hash = store.digest("contact:email", contact.encode())
    login_hash = call(store.pool.fetchval, "SELECT login_hash FROM profiles WHERE subject=$1", subject)

    async def save_contact() -> None:
        """Сохраняет подтверждённый контакт для попытки восстановления."""
        async with store.pool.acquire() as db, db.transaction():
            await IdentityTransaction(store, db).verified_contact(subject, "email", contact)

    call(save_contact)
    attempts = [(uuid4(), secrets.token_bytes(32)), (uuid4(), secrets.token_bytes(32))]

    async def open_recover(attempt_id, csr) -> None:
        """Открывает попытку восстановления в состоянии factor."""
        async with store.pool.acquire() as db, db.transaction():
            tx = IdentityTransaction(store, db)
            await tx.start(
                attempt_id,
                "recover",
                login_hash,
                csr,
                secrets.token_bytes(32),
                {},
                subject=subject,
                version=version,
                contact_hash=contact_hash,
            )
            scope = ProofScope("recover", subject, version, attempt_id, csr, contact_hash=contact_hash)
            proof = secrets.token_hex(8)
            challenge = await tx.challenge(scope, {}, code=proof, delivery={"channel": "email", "value": contact})
            assert await tx.consume(challenge, scope, code=proof) is not None
            await tx.advance(attempt_id, csr, "contact", "factor")

    for attempt_id, csr in attempts:
        call(open_recover, attempt_id, csr)

    async def consume(attempt_id, csr) -> bool:
        """Пытается израсходовать один и тот же резервный код."""
        async with store.pool.acquire() as db, db.transaction():
            return await consume_backup_code(IdentityTransaction(store, db), attempt_id, csr, unused)

    results = [call(consume, *pair) for pair in attempts]
    assert sorted(results) == [False, True]
    winner = attempts[results.index(True)]

    async def replace() -> None:
        """Готовит новый TOTP и подтверждает набор, оставляя активацию до bind."""
        async with store.pool.acquire() as db, db.transaction():
            tx = IdentityTransaction(store, db)
            methods, _, _ = await build_recovery_factor_options(db, store, subject, WebAuthnConfig.from_env())
            assert "backup" in methods and "totp" in methods
            setup_data = await start_recovery_replacement_setup(
                tx, winner[0], winner[1], "totp", WebAuthnConfig.from_env(), "recover-owner"
            )
            new_secret = setup_data["uri"].split("secret=")[1].split("&")[0]
            pending = await activate_recovery_replacement_setup(
                tx,
                winner[0],
                winner[1],
                setup_data["setup_id"],
                code=totp_code_for_step(new_secret, int(time.time()) // 30),
                webauthn=WebAuthnConfig.from_env(),
            )
            assert pending is not None and len(pending["codes"]) == 10
            number = pending["verify_number"]
            assert await confirm_recovery_backup_set(
                tx, winner[0], winner[1], pending["set_id"], number, pending["codes"][number - 1]["code"]
            )
            salt_hash = await prepare_password_reset(password, client.app.state.sessions.derive_password)
            await admit_factor_preserving_recovery(tx, winner[0], winner[1], uuid4(), salt_hash)
            assert await db.fetchval("SELECT state FROM enrollments WHERE attempt_id=$1", winner[0]) == "issuing"
            assert await db.fetchval("SELECT method FROM factors WHERE activated_at IS NOT NULL") == "totp"

    call(replace)


def test_recovery_rejects_contact_code_without_factor(service: tuple) -> None:
    """Не принимает доказательство контакта на шаге фактора восстановления."""
    client, store, _ = service
    call = client.portal.call

    async def scenario() -> None:
        """Проверяет отказ доказательства неизвестного вида."""
        async with store.pool.acquire() as db, db.transaction():
            tx = IdentityTransaction(store, db)
            with pytest.raises(IdentityError):
                await verify_recovery_factor(
                    tx, uuid4(), secrets.token_bytes(32), {"kind": "contact", "code": "123456"}, WebAuthnConfig.from_env()
                )

    call(scenario)
