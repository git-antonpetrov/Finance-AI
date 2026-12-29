"""Интеграционные тесты долговременной памяти, целей и истории планов на PostgreSQL 15 (схема v3)."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import threading
import time

from langgraph.store.base import GetOp, ListNamespacesOp, MatchCondition, PutOp, SearchOp
from pydantic import ValidationError
import pytest

from src.agent_runtime.privacy.errors import PrivacyStorageError
from src.agent_runtime.privacy.store import StateCipher
from src.agent_runtime.storage import postgres
from src.agent_runtime.storage.goals import (
    GoalConflict,
    GoalConflictError,
    GoalCycleError,
    GoalDeadline,
    GoalFeasibility,
    GoalHorizon,
    GoalNotFoundError,
    GoalPayload,
    GoalPriority,
    GoalProgress,
    GoalRecord,
    GoalRevisionConflictError,
    GoalRiskConstraints,
    GoalStatus,
    GoalValidationError,
    PlanHistoryIntegrityError,
    PlanVersionConflictError,
    PlanVersionPayload,
    PostgresGoalStore,
    ProposedSubgoal,
    assess_goal_feasibility,
    calculate_goal_progress,
    detect_goal_conflicts,
)
from src.agent_runtime.storage.memory import (
    ActionMemoryPayload,
    DecisionMemoryPayload,
    EpisodeMemoryPayload,
    LangGraphMemoryStore,
    MemoryAccessError,
    MemoryAccessPolicy,
    MemoryFreshness,
    MemoryKind,
    MemoryProvenance,
    MemoryScope,
    MemoryValidationError,
    OutcomeMemoryPayload,
    PendingTaskMemoryPayload,
    PostgresMemoryStore,
    PreferenceMemoryPayload,
)
from src.agent_runtime.storage.thread_owners import PostgresThreadOwnerStore
from tests.helpers.pg_support import dump_bytes


def _make_cipher() -> StateCipher:
    """Создаёт детерминированный тестовый ``StateCipher`` на фиктивном 32-байтном ключе."""
    return StateCipher(bytes(range(1, 33)))


def _prov(source: str = "test_suite") -> MemoryProvenance:
    """Формирует типовые метаданные происхождения для тестов памяти."""
    return MemoryProvenance(
        source=source,
        actor_id="actor-1",
        confidence=0.9,
        observed_at=datetime(2026, 3, 1, 10, 0, tzinfo=UTC),
    )


def test_schema_v3_fail_closed_for_memory_and_goals() -> None:
    """Проверяет fail-closed отказ ``PostgresMemoryStore`` и ``PostgresGoalStore`` без схемы v3."""
    state = postgres.state_locator()
    with closing(postgres.open_postgres(state, require_core=True)) as db:
        db.execute("DELETE FROM schema_migrations WHERE version >= 3")

    with pytest.raises(postgres.OperationalError, match="версия схемы 3"):
        PostgresMemoryStore(state_cipher=_make_cipher())
    with pytest.raises(postgres.OperationalError, match="версия схемы 3"):
        PostgresGoalStore(state_cipher=_make_cipher())

    with closing(postgres.open_postgres(state)) as legacy_conn:
        assert not legacy_conn.core_available
        with pytest.raises(postgres.OperationalError, match="версия схемы"):
            PostgresMemoryStore(conn=legacy_conn, state_cipher=_make_cipher())
        with pytest.raises(postgres.OperationalError, match="версия схемы"):
            PostgresGoalStore(conn=legacy_conn, state_cipher=_make_cipher())


@pytest.mark.parametrize("blank", ["", " ", "\t", "\n", "   \r\n  "])
def test_rejects_empty_and_whitespace_identifiers(blank: str) -> None:
    """Отклоняет пустые и пробельные идентификаторы во всех операциях памяти и целей."""
    cipher = _make_cipher()
    with PostgresMemoryStore(state_cipher=cipher) as mem, PostgresGoalStore(state_cipher=cipher) as goals:
        with pytest.raises(MemoryValidationError):
            mem.put_preference(blank, {"key": "lang", "value": "ru"}, provenance=_prov())
        with pytest.raises(MemoryValidationError):
            mem.put_preference("alice", {"key": "lang", "value": "ru"}, provenance=_prov(), memory_id=blank)
        with pytest.raises(MemoryValidationError):
            mem.put_preference(
                "alice",
                {"key": "lang", "value": "ru"},
                provenance=_prov(),
                scope=MemoryScope.AGENT,
                agent_id=blank,
            )
        with pytest.raises(MemoryValidationError):
            mem.put_preference(
                "alice",
                {"key": "lang", "value": "ru"},
                provenance=_prov(),
                scope=MemoryScope.THREAD,
                thread_id=blank,
            )
        with pytest.raises(MemoryValidationError):
            mem.get_memory(blank, "m1")
        with pytest.raises(MemoryValidationError):
            mem.get_memory("alice", blank)
        with pytest.raises(MemoryValidationError):
            mem.list_memories(blank, scope=MemoryScope.SHARED)
        with pytest.raises(MemoryValidationError):
            mem.summarize_memory(blank, scope=MemoryScope.SHARED)
        with pytest.raises(MemoryValidationError):
            mem.delete_memory(blank, "m1")
        with pytest.raises(MemoryValidationError):
            mem.purge_expired(blank)

        with pytest.raises(GoalValidationError):
            goals.create_goal(blank, "g1", {"title": "Цель"})
        with pytest.raises(GoalValidationError):
            goals.create_goal("alice", blank, {"title": "Цель"})
        with pytest.raises(GoalValidationError):
            goals.get_goal(blank, "g1")
        with pytest.raises(GoalValidationError):
            goals.create_plan_version(blank, "p1", "g1", {"summary": "План"})
        with pytest.raises(GoalValidationError):
            goals.create_plan_version("alice", blank, "g1", {"summary": "План"})
        with pytest.raises(GoalValidationError):
            goals.create_plan_version("alice", "p1", blank, {"summary": "План"})


def test_memory_scope_owner_and_thread_isolation() -> None:
    """Проверяет изоляцию клиентов, областей и обязательную проверку владельца ``thread_owners``."""
    cipher = _make_cipher()
    with PostgresThreadOwnerStore() as owners:
        assert owners.claim_thread_owner("thread-alice", "alice")
        assert owners.claim_thread_owner("thread-bob", "bob")

    with PostgresMemoryStore(state_cipher=cipher) as mem:
        rec_shared = mem.put_preference(
            "alice",
            PreferenceMemoryPayload(key="currency", value="RUB"),
            provenance=_prov(),
            scope=MemoryScope.SHARED,
            memory_id="m-shared",
        )
        rec_agent = mem.put_action(
            "alice",
            ActionMemoryPayload(action_type="rebalance_preview", domain="investments", status="ok"),
            provenance=_prov(),
            scope=MemoryScope.AGENT,
            agent_id="invest-agent",
            memory_id="m-agent",
        )
        rec_thread = mem.put_episode(
            "alice",
            EpisodeMemoryPayload(summary="Обсудили бюджет на квартал"),
            provenance=_prov(),
            scope=MemoryScope.THREAD,
            thread_id="thread-alice",
            memory_id="m-thread",
        )
        assert rec_shared.scope is MemoryScope.SHARED
        assert rec_agent.agent_id == "invest-agent"
        assert rec_thread.thread_id == "thread-alice"

        # Другой клиент не видит записи alice и не может их удалить.
        assert mem.get_memory("bob", "m-shared") is None
        assert mem.list_memories("bob", scope=MemoryScope.SHARED) == []
        assert mem.delete_memory("bob", "m-shared") is False

        # Незарегистрированный или чужой поток отклоняется на всех операциях.
        for bad_thread in ("thread-missing", "thread-bob"):
            with pytest.raises(MemoryAccessError):
                mem.put_episode(
                    "alice",
                    EpisodeMemoryPayload(summary="Запрещённая запись"),
                    provenance=_prov(),
                    scope=MemoryScope.THREAD,
                    thread_id=bad_thread,
                )
            with pytest.raises(MemoryAccessError):
                mem.get_memory("alice", "m-thread", scope=MemoryScope.THREAD, thread_id=bad_thread)
            with pytest.raises(MemoryAccessError):
                mem.list_memories("alice", scope=MemoryScope.THREAD, thread_id=bad_thread)
            with pytest.raises(MemoryAccessError):
                mem.summarize_memory("alice", scope=MemoryScope.THREAD, thread_id=bad_thread)
            with pytest.raises(MemoryAccessError):
                mem.delete_memory("alice", "m-thread", scope=MemoryScope.THREAD, thread_id=bad_thread)

        # Запрещено перезаписывать существующую запись с другой областью.
        with pytest.raises(MemoryAccessError):
            mem.put_preference(
                "alice",
                PreferenceMemoryPayload(key="currency", value="USD"),
                provenance=_prov(),
                scope=MemoryScope.AGENT,
                agent_id="invest-agent",
                memory_id="m-shared",
            )


def test_memory_and_goals_encryption_aad_tamper_and_pipe_collision(tmp_path: Path) -> None:
    """Проверяет отсутствие открытого текста в БД, обнаружение подмены AAD и отсутствие коллизий с ``|``."""
    cipher = _make_cipher()
    secret_marker = "SECRET_INCOME_987654321_RUB"
    goal_secret = "SECRET_GOAL_MORTGAGE_4200000"
    plan_secret = "SECRET_PLAN_STEP_BUY_OFZ"

    with PostgresMemoryStore(state_cipher=cipher) as mem, PostgresGoalStore(state_cipher=cipher) as goals:
        mem.put_episode(
            "alice",
            EpisodeMemoryPayload(summary=secret_marker, details="Секретная деталь"),
            provenance=_prov(source="voice_secret_channel"),
            scope=MemoryScope.AGENT,
            agent_id="a|b",
            memory_id="c",
        )
        mem.put_episode(
            "alice",
            EpisodeMemoryPayload(summary="Другая запись без коллизии"),
            provenance=_prov(),
            scope=MemoryScope.AGENT,
            agent_id="a",
            memory_id="b|c",
        )
        goals.create_goal("alice", "g|1", GoalPayload(title=goal_secret))
        goals.create_plan_version("alice", "p|1", "g|1", PlanVersionPayload(summary=plan_secret))

        raw_dump = dump_bytes(postgres.state_locator())
        assert secret_marker.encode("utf-8") not in raw_dump
        assert b"voice_secret_channel" not in raw_dump
        assert goal_secret.encode("utf-8") not in raw_dump
        assert plan_secret.encode("utf-8") not in raw_dump

        # Обе записи с символом '|' в разных позициях корректно расшифровываются.
        r1 = mem.get_memory("alice", "c", scope=MemoryScope.AGENT, agent_id="a|b")
        r2 = mem.get_memory("alice", "b|c", scope=MemoryScope.AGENT, agent_id="a")
        assert r1 is not None and isinstance(r1.content, EpisodeMemoryPayload)
        assert r1.content.summary == secret_marker
        assert r2 is not None and isinstance(r2.content, EpisodeMemoryPayload)
        assert r2.content.summary == "Другая запись без коллизии"

        # Перестановка колонок provenance и payload должна вызывать PrivacyStorageError.
        with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as db:
            row = db.execute(
                "SELECT provenance, payload FROM memory_entries WHERE client_id='alice' AND memory_id='c'"
            ).fetchone()
            assert row is not None
            db.execute(
                "UPDATE memory_entries SET provenance = %s, payload = %s WHERE client_id='alice' AND memory_id='c'",
                (row["payload"], row["provenance"]),
            )
            with pytest.raises(PrivacyStorageError):
                mem.get_memory("alice", "c", scope=MemoryScope.AGENT, agent_id="a|b")

            # Восстанавливаем запись и проверяем подмену memory_id / client_id.
            db.execute(
                "UPDATE memory_entries SET provenance = %s, payload = %s WHERE client_id='alice' AND memory_id='c'",
                (row["provenance"], row["payload"]),
            )
            db.execute(
                "UPDATE memory_entries SET memory_id = 'c-tampered' WHERE client_id='alice' AND memory_id='c'"
            )
            with pytest.raises(PrivacyStorageError):
                mem.get_memory("alice", "c-tampered", scope=MemoryScope.AGENT, agent_id="a|b")

            # Подмена goal_id в таблице goals ломает AAD.
            db.execute("UPDATE plan_versions SET version = 2 WHERE client_id='alice' AND plan_id='p|1'")
            with pytest.raises(PrivacyStorageError):
                goals.get_plan_version("alice", "p|1", 2)

            db.execute("DELETE FROM plan_versions WHERE client_id='alice' AND plan_id='p|1'")
            db.execute("UPDATE goals SET goal_id = 'g|tampered' WHERE client_id='alice' AND goal_id='g|1'")
            with pytest.raises(PrivacyStorageError):
                goals.get_goal("alice", "g|tampered")


def test_memory_ttl_freshness_and_client_scoped_purge() -> None:
    """Проверяет статусы свежести, скрытие истёкших записей и очистку ``purge_expired`` строго по клиенту."""
    cipher = _make_cipher()
    t0 = datetime(2026, 4, 1, 12, 0, tzinfo=UTC)
    t_stale = t0 + timedelta(minutes=30)
    t_expire = t0 + timedelta(hours=1)
    t_after = t0 + timedelta(hours=2)

    with PostgresMemoryStore(state_cipher=cipher) as mem:
        mem.put_preference(
            "alice",
            PreferenceMemoryPayload(key="risk", value="moderate"),
            provenance=_prov(),
            memory_id="m-ttl",
            expires_at=t_expire,
            stale_after=t_stale,
            now=t0,
        )
        mem.put_preference(
            "bob",
            PreferenceMemoryPayload(key="risk", value="conservative"),
            provenance=_prov(),
            memory_id="m-bob-ttl",
            expires_at=t_expire,
            now=t0,
        )

        # Свежая запись.
        fresh = mem.get_memory("alice", "m-ttl", now=t0 + timedelta(minutes=10))
        assert fresh is not None and fresh.freshness is MemoryFreshness.FRESH

        # Устаревшая (stale), но ещё не истёкшая запись.
        stale = mem.get_memory("alice", "m-ttl", now=t0 + timedelta(minutes=45))
        assert stale is not None and stale.freshness is MemoryFreshness.STALE
        assert len(mem.list_memories("alice", scope=MemoryScope.SHARED, include_stale=False, now=t0 + timedelta(minutes=45))) == 0
        assert len(mem.list_memories("alice", scope=MemoryScope.SHARED, include_stale=True, now=t0 + timedelta(minutes=45))) == 1

        # После истечения скрыта из чтения, списка и сводки.
        assert mem.get_memory("alice", "m-ttl", now=t_after) is None
        assert mem.list_memories("alice", scope=MemoryScope.SHARED, now=t_after) == []
        summary = mem.summarize_memory("alice", scope=MemoryScope.SHARED, now=t_after)
        assert summary.items == ()
        assert summary.total_matched == 0

        # purge_expired удаляет только истёкшие записи указанного клиента.
        removed_alice = mem.purge_expired("alice", now=t_after)
        assert removed_alice == 1
        with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as db:
            bob_count = db.execute("SELECT count(*) FROM memory_entries WHERE client_id = 'bob'").fetchone()[0]
            assert bob_count == 1
        assert mem.purge_expired("bob", now=t_after) == 1

        # Ограничение expires_at > created_at проверяется при записи.
        with pytest.raises(MemoryValidationError):
            mem.put_preference(
                "alice",
                PreferenceMemoryPayload(key="bad", value=1),
                provenance=_prov(),
                expires_at=t0,
                now=t0,
            )


def test_memory_all_six_typed_kinds_and_bounded_summary() -> None:
    """Проверяет CRUD всех 6 доменных видов памяти и жёсткие лимиты ``summarize_memory``."""
    cipher = _make_cipher()
    base_time = datetime(2026, 5, 1, 9, 0, tzinfo=UTC)

    with PostgresMemoryStore(state_cipher=cipher) as mem:
        mem.put_preference(
            "alice",
            PreferenceMemoryPayload(key="horizon", value="5y", category="investing", priority=1),
            provenance=_prov(),
            memory_id="m1",
            now=base_time,
        )
        mem.put_episode(
            "alice",
            EpisodeMemoryPayload(summary="Согласовали резерв ликвидности", tags=("cash", "budget")),
            provenance=_prov(),
            memory_id="m2",
            now=base_time + timedelta(minutes=1),
        )
        mem.put_action(
            "alice",
            ActionMemoryPayload(action_type="check_balance", domain="bank", target="main", status="done"),
            provenance=_prov(),
            scope=MemoryScope.SHARED,
            memory_id="m3",
            now=base_time + timedelta(minutes=2),
        )
        mem.put_decision(
            "alice",
            DecisionMemoryPayload(
                summary="Оставить подушку 300000 RUB",
                rationale="Покрытие 6 месяцев расходов",
                alternatives=("200000 RUB", "500000 RUB"),
            ),
            provenance=_prov(),
            memory_id="m4",
            now=base_time + timedelta(minutes=3),
        )
        mem.put_pending_task(
            "alice",
            PendingTaskMemoryPayload(title="Проверить ставку вклада", priority=2, due_at=base_time + timedelta(days=3)),
            provenance=_prov(),
            memory_id="m5",
            now=base_time + timedelta(minutes=4),
        )
        mem.put_outcome(
            "alice",
            OutcomeMemoryPayload(summary="Ставка подтверждена", result_status="success", metrics={"rate": "16.5"}),
            provenance=_prov(),
            memory_id="m6",
            now=base_time + timedelta(minutes=5),
        )

        all_items = mem.list_memories("alice", scope=MemoryScope.SHARED, limit=20, now=base_time + timedelta(minutes=10))
        assert len(all_items) == 6
        assert {item.kind for item in all_items} == {
            MemoryKind.PREFERENCE,
            MemoryKind.EPISODE,
            MemoryKind.ACTION,
            MemoryKind.DECISION,
            MemoryKind.PENDING_TASK,
            MemoryKind.OUTCOME,
        }

        # Проверка жёсткого ограничения по max_items и max_chars.
        bounded_items = mem.summarize_memory(
            "alice",
            scope=MemoryScope.SHARED,
            max_items=3,
            max_chars=500,
            now=base_time + timedelta(minutes=10),
        )
        assert len(bounded_items.items) == 3
        assert bounded_items.total_matched == 6
        assert bounded_items.truncated is True
        assert bounded_items.used_chars <= 500

        bounded_chars = mem.summarize_memory(
            "alice",
            scope=MemoryScope.SHARED,
            max_items=10,
            max_chars=45,
            now=base_time + timedelta(minutes=10),
        )
        assert bounded_chars.used_chars <= 45
        assert sum(len(item.text) for item in bounded_chars.items) == bounded_chars.used_chars
        assert bounded_chars.truncated is True


def test_langgraph_memory_store_sync_async_ttl_and_policy() -> None:
    """Проверяет адаптер ``LangGraphMemoryStore``: sync/async операции, TTL, фильтры и политику доступа."""
    cipher = _make_cipher()
    with PostgresThreadOwnerStore() as owners:
        assert owners.claim_thread_owner("t-alice", "alice")
        assert owners.claim_thread_owner("t-bob", "bob")

    with PostgresMemoryStore(state_cipher=cipher) as raw_store:
        policy = MemoryAccessPolicy(
            client_id="alice",
            scopes={MemoryScope.SHARED, MemoryScope.AGENT, MemoryScope.THREAD},
            allowed_agent_ids={"planner"},
            allowed_thread_ids={"t-alice"},
        )
        lg = LangGraphMemoryStore(raw_store, policy)

        # Запись в разрешённые области.
        lg.put(("shared", "prefs"), "risk", {"level": "moderate", "score": 5, "note": "Долгосрочный портфель"})
        lg.put(("agent", "planner", "cache"), "step1", {"status": "ready", "score": 9})
        lg.put(("thread", "t-alice", "notes"), "n1", {"topic": "mortgage", "score": 3})

        # Открытые ключи в БД не содержат пользовательский текст namespace/key.
        with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as db:
            mem_ids = [row[0] for row in db.execute("SELECT memory_id FROM memory_entries WHERE client_id='alice'")]
            assert len(mem_ids) == 3
            assert all(mid.startswith("lg:") and len(mid) == 67 for mid in mem_ids)

        # Чтение, поиск с фильтром и подстрокой, перечисление пространств имён.
        item = lg.get(("shared", "prefs"), "risk")
        assert item is not None and item.value["level"] == "moderate"

        found = lg.search(("shared",), filter={"score": {"$gte": 5}}, query="портфель")
        assert len(found) == 1 and found[0].key == "risk" and found[0].score == 1.0

        namespaces = lg.list_namespaces(prefix=("agent",), max_depth=2)
        assert namespaces == [("agent", "planner")]

        # Запрещённые корни, агенты и чужие потоки отклоняются.
        with pytest.raises(MemoryAccessError):
            lg.put(("users", "alice"), "k", {"v": 1})
        with pytest.raises(MemoryAccessError):
            lg.put(("agent", "other-agent"), "k", {"v": 1})
        with pytest.raises(MemoryAccessError):
            lg.put(("thread", "t-bob"), "k", {"v": 1})

        # Проверка TTL через PutOp (в минутах) и скрытие после истечения.
        lg.put(("shared", "temp"), "ephemeral", {"v": "soon"}, ttl=1.0 / 600.0)
        past_item = lg._exec_get(GetOp(("shared", "temp"), "ephemeral"), now=datetime.now(UTC) + timedelta(minutes=5))
        assert past_item is None

        # Проверка batch и async abatch / aget / aput / asearch / alist_namespaces / adelete.
        batch_res = lg.batch(
            [
                PutOp(("shared", "batch"), "k1", {"tag": "alpha"}),
                GetOp(("shared", "batch"), "k1"),
                SearchOp(("shared", "batch"), filter={"tag": "alpha"}),
                ListNamespacesOp(match_conditions=(MatchCondition("suffix", ("batch",)),)),
            ]
        )
        assert batch_res[0] is None
        assert batch_res[1] is not None and batch_res[1].value == {"tag": "alpha"}
        assert len(batch_res[2]) == 1
        assert batch_res[3] == [("shared", "batch")]

        async def _run_async_checks() -> None:
            await lg.aput(("shared", "async"), "k2", {"kind": "async_test"})
            got = await lg.aget(("shared", "async"), "k2")
            assert got is not None and got.value["kind"] == "async_test"
            searched = await lg.asearch(("shared", "async"), query="async_test")
            assert len(searched) == 1
            listed = await lg.alist_namespaces(prefix=("shared", "async"))
            assert listed == [("shared", "async")]
            await lg.adelete(("shared", "async"), "k2")
            assert await lg.aget(("shared", "async"), "k2") is None

        asyncio.run(_run_async_checks())


def test_goals_hierarchy_decimal_precision_and_delete_protection() -> None:
    """Проверяет CRUD иерархии целей, точность ``Decimal``, обходы дерева и защиту удаления."""
    cipher = _make_cipher()
    due_dt = datetime(2027, 12, 31, 20, 0, tzinfo=UTC)
    payload = GoalPayload(
        title="Накопить на квартиру",
        description="Первоначальный взнос",
        horizon=GoalHorizon(
            horizon_type="long",
            start_date=date(2026, 1, 1),
            target_date=date(2028, 1, 1),
            deadline=due_dt,
            timezone="Europe/Moscow",
        ),
        priority=GoalPriority(rank=95, label="critical", rationale="Основная цель семьи"),
        risk_constraints=GoalRiskConstraints(
            risk_tolerance="conservative",
            max_drawdown_pct=Decimal("7.25"),
            liquidity_floor=Decimal("500000.50"),
            currency="RUB",
            constraints=("Без плеча", "Только ликвидные инструменты"),
        ),
        progress=GoalProgress(
            status=GoalStatus.ACTIVE,
            completion_pct=Decimal("33.3333"),
            current_amount=Decimal("1000000.01"),
            target_amount=Decimal("3000000.03"),
            currency="RUB",
        ),
        feasibility=GoalFeasibility(
            status="feasible",
            score=Decimal("0.875"),
            summary="Достижимо при текущем темпе сбережений",
            assumptions=("Инфляция 6%",),
            evaluated_at=datetime(2026, 3, 1, 12, 0, tzinfo=UTC),
        ),
        conflicts=(
            GoalConflict(
                conflict_id="c1",
                conflicting_goal_id="g-car",
                kind="budget",
                severity="medium",
                description="Пересечение по свободному денежному потоку",
            ),
        ),
        deadlines=(
            GoalDeadline(deadline_id="d1", label="Первый миллион", due_at=due_dt, hard=True),
        ),
        proposed_subgoals=(
            ProposedSubgoal(proposal_id="ps1", title="Открыть накопительный счёт", priority=80),
        ),
    )

    with PostgresGoalStore(state_cipher=cipher) as goals:
        root = goals.create_goal("alice", "g-root", payload)
        child = goals.create_goal("alice", "g-child", GoalPayload(title="Вклад 2026"), parent_id="g-root")
        grandchild = goals.create_goal("alice", "g-grand", GoalPayload(title="Пополнение Q2"), parent_id="g-child")

        loaded = goals.get_goal("alice", "g-root")
        assert loaded is not None
        assert loaded.payload.risk_constraints is not None
        assert loaded.payload.risk_constraints.max_drawdown_pct == Decimal("7.25")
        assert loaded.payload.risk_constraints.liquidity_floor == Decimal("500000.50")
        assert loaded.payload.progress.completion_pct == Decimal("33.3333")
        assert loaded.payload.progress.current_amount == Decimal("1000000.01")
        assert loaded.payload.progress.target_amount == Decimal("3000000.03")
        assert loaded.payload.feasibility is not None
        assert loaded.payload.feasibility.score == Decimal("0.875")
        assert len(loaded.payload.conflicts) == 1
        assert len(loaded.payload.deadlines) == 1
        assert len(loaded.payload.proposed_subgoals) == 1

        # Иерархические запросы.
        assert [g.goal_id for g in goals.get_children("alice", "g-root")] == ["g-child"]
        assert [g.goal_id for g in goals.get_ancestors("alice", "g-grand")] == ["g-child", "g-root"]
        assert [g.goal_id for g in goals.get_subtree("alice", "g-root")] == ["g-root", "g-child", "g-grand"]

        # Запрет циклов и самоссылок.
        with pytest.raises(GoalCycleError):
            goals.reparent_goal("alice", "g-root", "g-root")
        with pytest.raises(GoalCycleError):
            goals.reparent_goal("alice", "g-root", "g-grand")
        with pytest.raises(GoalNotFoundError):
            goals.reparent_goal("alice", "g-root", "g-missing")

        # Нельзя удалить цель с дочерними целями.
        with pytest.raises(GoalConflictError):
            goals.delete_goal("alice", root.goal_id)

        # Нельзя удалить цель, на которую ссылается версия плана.
        goals.create_plan_version("alice", "plan-1", grandchild.goal_id, PlanVersionPayload(summary="План v1"))
        with pytest.raises(GoalConflictError):
            goals.delete_goal("alice", grandchild.goal_id)

        # Свободную листовую цель без планов можно удалить.
        leaf = goals.create_goal("alice", "g-leaf", GoalPayload(title="Временная цель"), parent_id=child.goal_id)
        assert goals.delete_goal("alice", leaf.goal_id) is True
        assert goals.get_goal("alice", leaf.goal_id) is None


def test_concurrent_reparenting_prevents_cycles() -> None:
    """Проверяет, что конкурентный перенос ``A -> B`` и ``B -> A`` сериализуется и не допускает цикл."""
    cipher = _make_cipher()
    with PostgresGoalStore(state_cipher=cipher) as setup_store:
        setup_store.create_goal("alice", "goal-a", GoalPayload(title="Цель A"))
        setup_store.create_goal("alice", "goal-b", GoalPayload(title="Цель B"))

    barrier = threading.Barrier(2)

    def _reparent(child_id: str, parent_id: str) -> str:
        with PostgresGoalStore(state_cipher=cipher) as worker_store:
            barrier.wait(timeout=5.0)
            try:
                worker_store.reparent_goal("alice", child_id, parent_id)
                return "ok"
            except GoalCycleError:
                return "cycle"

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_reparent, "goal-a", "goal-b")
        f2 = pool.submit(_reparent, "goal-b", "goal-a")
        outcomes = sorted([f1.result(timeout=10.0), f2.result(timeout=10.0)])

    assert outcomes == ["cycle", "ok"]
    with PostgresGoalStore(state_cipher=cipher) as check_store:
        ga = check_store.get_goal("alice", "goal-a")
        gb = check_store.get_goal("alice", "goal-b")
        assert ga is not None and gb is not None
        assert (ga.parent_id == "goal-b" and gb.parent_id is None) or (
            gb.parent_id == "goal-a" and ga.parent_id is None
        )


def test_plan_versions_append_only_concurrency_and_replay_integrity() -> None:
    """Проверяет оптимистичную блокировку версий плана, монотонность и проверку целостности replay."""
    cipher = _make_cipher()
    with PostgresGoalStore(state_cipher=cipher) as goals:
        goals.create_goal("alice", "g1", GoalPayload(title="Инвестиционный план"))
        v1 = goals.create_plan_version(
            "alice",
            "p-opt",
            "g1",
            PlanVersionPayload(summary="Версия 1", steps=({"step": 1, "action": "Аудит"},)),
            expected_version=0,
        )
        assert v1.version == 1

    # Конкурентная запись с одинаковым expected_version=1: ровно один успех и один PlanVersionConflictError.
    barrier_opt = threading.Barrier(2)

    def _create_optimistic(label: str) -> str:
        with PostgresGoalStore(state_cipher=cipher) as worker_store:
            barrier_opt.wait(timeout=5.0)
            try:
                worker_store.create_plan_version(
                    "alice",
                    "p-opt",
                    "g1",
                    PlanVersionPayload(summary=label),
                    expected_version=1,
                )
                return "ok"
            except PlanVersionConflictError:
                return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_opt_1 = pool.submit(_create_optimistic, "Ветка A")
        f_opt_2 = pool.submit(_create_optimistic, "Ветка B")
        res_opt = sorted([f_opt_1.result(timeout=10.0), f_opt_2.result(timeout=10.0)])
    assert res_opt == ["conflict", "ok"]

    # Конкурентная запись без expected_version: разные монотонные версии 1 и 2.
    barrier_auto = threading.Barrier(2)

    def _create_auto(label: str) -> int:
        with PostgresGoalStore(state_cipher=cipher) as worker_store:
            barrier_auto.wait(timeout=5.0)
            rec = worker_store.create_plan_version("alice", "p-auto", "g1", PlanVersionPayload(summary=label))
            return rec.version

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_auto_1 = pool.submit(_create_auto, "Авто 1")
        f_auto_2 = pool.submit(_create_auto, "Авто 2")
        versions = sorted([f_auto_1.result(timeout=10.0), f_auto_2.result(timeout=10.0)])
    assert versions == [1, 2]

    with PostgresGoalStore(state_cipher=cipher) as goals:
        history = goals.replay_plan_history("alice", "p-auto")
        assert [item.version for item in history] == [1, 2]

        latest_for_goal = goals.list_goal_plans("alice", "g1", latest_only=True)
        assert {item.plan_id: item.version for item in latest_for_goal} == {"p-auto": 2, "p-opt": 2}

        # Пропуск версии обнаруживается replay_plan_history.
        with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as db:
            db.execute("DELETE FROM plan_versions WHERE client_id='alice' AND plan_id='p-auto' AND version=1")
        with pytest.raises(PlanHistoryIntegrityError, match="непрерывность"):
            goals.replay_plan_history("alice", "p-auto")

        # Порча шифротекста обнаруживается replay_plan_history.
        with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as db:
            raw = db.execute(
                "SELECT payload FROM plan_versions WHERE client_id='alice' AND plan_id='p-opt' AND version=2"
            ).fetchone()[0]
            corrupted = raw[:-1] + bytes([raw[-1] ^ 0xFF])
            db.execute(
                "UPDATE plan_versions SET payload = %s WHERE client_id='alice' AND plan_id='p-opt' AND version=2",
                (corrupted,),
            )
        with pytest.raises(PlanHistoryIntegrityError, match="целостность"):
            goals.replay_plan_history("alice", "p-opt")


def test_legacy_state_check_and_thread_owners_preserved(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Проверяет, что новые хранилища не обходят ``_check_legacy`` и сохраняют записи ``thread_owners``."""
    cipher = _make_cipher()
    with PostgresThreadOwnerStore() as owners:
        assert owners.claim_thread_owner("legacy-thread", "alice")

    legacy_file = tmp_path / "legacy_runtime.db"
    legacy_file.write_bytes(b"legacy-sqlite-bytes")
    monkeypatch.setenv("AGENT_RUNTIME_LEGACY_STATE", str(legacy_file))

    with pytest.raises(postgres.OperationalError, match="перенос"):
        PostgresMemoryStore(state_cipher=cipher)
    with pytest.raises(postgres.OperationalError, match="перенос"):
        PostgresGoalStore(state_cipher=cipher)

    with closing(postgres.open_postgres(postgres.state_locator(), for_import=True)) as db:
        db.execute(
            "INSERT INTO sqlite_imports VALUES (%s, 0)",
            (sha256(legacy_file.read_bytes()).hexdigest(),),
        )

    with PostgresMemoryStore(state_cipher=cipher) as mem:
        rec = mem.put_episode(
            "alice",
            EpisodeMemoryPayload(summary="Запись после подтверждения переноса"),
            provenance=_prov(),
            scope=MemoryScope.THREAD,
            thread_id="legacy-thread",
        )
        assert rec.thread_id == "legacy-thread"


def test_access_policy_rejects_scalar_and_malformed_allowlists() -> None:
    """Проверяет отклонение скалярных строк, байтов, словарей и пустых элементов в ``MemoryAccessPolicy`` (B1)."""
    malformed_values: list[object] = [
        "planner",
        b"planner",
        bytearray(b"planner"),
        {"planner": True},
        123,
        ["planner", ""],
        ["planner", "   "],
        ["planner", 42],
    ]
    for bad in malformed_values:
        with pytest.raises(ValidationError):
            MemoryAccessPolicy(client_id="alice", allowed_agent_ids=bad)  # type: ignore[arg-type]
        with pytest.raises(ValidationError):
            MemoryAccessPolicy(client_id="alice", allowed_thread_ids=bad)  # type: ignore[arg-type]

    for bad_scopes in (b"shared", {"shared": True}, 123, [123]):
        with pytest.raises(ValidationError):
            MemoryAccessPolicy(client_id="alice", scopes=bad_scopes)  # type: ignore[arg-type]

    cipher = _make_cipher()
    with PostgresMemoryStore(state_cipher=cipher) as raw_store:
        policy = MemoryAccessPolicy(
            client_id="alice",
            scopes={MemoryScope.AGENT},
            allowed_agent_ids={"planner"},
        )
        lg = LangGraphMemoryStore(raw_store, policy)
        lg.put(("agent", "planner"), "ok", {"v": 1})
        with pytest.raises(MemoryAccessError):
            lg.put(("agent", "p"), "bad", {"v": 2})
        with pytest.raises(MemoryAccessError):
            lg.get(("agent", "p"), "bad")


def test_langgraph_ttl_refresh_sync_async_pagination_and_concurrency() -> None:
    """Проверяет атомарное продление TTL в ``GetOp``/``SearchOp``, пагинацию, async и конкурентность (B2)."""
    cipher = _make_cipher()
    t0 = datetime(2026, 6, 1, 10, 0, tzinfo=UTC)

    with PostgresMemoryStore(state_cipher=cipher) as raw_store:
        policy = MemoryAccessPolicy(client_id="alice", scopes={MemoryScope.SHARED})
        lg = LangGraphMemoryStore(raw_store, policy)

        # Записываем запись с TTL = 1 минута (60 секунд).
        lg._exec_put(PutOp(("shared", "ttl"), "k-refresh", {"v": 1}, ttl=1.0), now=t0)
        lg._exec_put(PutOp(("shared", "ttl"), "k-norefresh", {"v": 2}, ttl=1.0), now=t0)

        # Чтение с refresh_ttl=False не продлевает срок действия.
        got_no_refresh = lg._exec_get(
            GetOp(("shared", "ttl"), "k-norefresh", refresh_ttl=False),
            now=t0 + timedelta(seconds=40),
        )
        assert got_no_refresh is not None
        assert (
            lg._exec_get(
                GetOp(("shared", "ttl"), "k-norefresh", refresh_ttl=True),
                now=t0 + timedelta(seconds=61),
            )
            is None
        )

        # Чтение с refresh_ttl=True (по умолчанию) продлевает срок действия до t0 + 100s.
        got_refreshed = lg._exec_get(
            GetOp(("shared", "ttl"), "k-refresh", refresh_ttl=True),
            now=t0 + timedelta(seconds=40),
        )
        assert got_refreshed is not None
        still_alive = lg._exec_get(
            GetOp(("shared", "ttl"), "k-refresh", refresh_ttl=False),
            now=t0 + timedelta(seconds=80),
        )
        assert still_alive is not None and still_alive.value == {"v": 1}

        # После истечения запись не воскрешается повторным чтением с refresh_ttl=True.
        assert (
            lg._exec_get(
                GetOp(("shared", "ttl"), "k-refresh", refresh_ttl=True),
                now=t0 + timedelta(seconds=101),
            )
            is None
        )
        assert (
            lg._exec_get(
                GetOp(("shared", "ttl"), "k-refresh", refresh_ttl=False),
                now=t0 + timedelta(seconds=105),
            )
            is None
        )

        # Пагинация SearchOp: продлеваются ТОЛЬКО элементы возвращённой страницы.
        lg._exec_put(PutOp(("shared", "page"), "p1", {"order": 1}, ttl=1.0), now=t0)
        lg._exec_put(PutOp(("shared", "page"), "p2", {"order": 2}, ttl=1.0), now=t0 + timedelta(seconds=1))
        lg._exec_put(PutOp(("shared", "page"), "p3", {"order": 3}, ttl=1.0), now=t0 + timedelta(seconds=2))

        # Сортировка по updated_at DESC: [p3, p2, p1]. Страница offset=1, limit=1 возвращает только p2.
        page = lg._exec_search(
            SearchOp(("shared", "page"), limit=1, offset=1, refresh_ttl=True),
            now=t0 + timedelta(seconds=40),
        )
        assert [item.key for item in page] == ["p2"]

        # В момент t0 + 70s p1 и p3 уже истекли, а p2 продлён до t0 + 100s.
        after_page = lg._exec_search(
            SearchOp(("shared", "page"), limit=10, offset=0, refresh_ttl=False),
            now=t0 + timedelta(seconds=70),
        )
        assert [item.key for item in after_page] == ["p2"]

        # Проверка sync/async публичных методов BaseStore с refresh_ttl=False и refresh_ttl=True.
        lg.put(("shared", "pub"), "live", {"ok": True}, ttl=1.0)
        with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as db:
            orig_exp = db.execute(
                "SELECT expires_at FROM memory_entries WHERE client_id = 'alice' AND memory_id = %s",
                (
                    "lg:"
                    + sha256(b'[["shared","pub"],"live"]').hexdigest(),
                ),
            ).fetchone()[0]
        assert lg.get(("shared", "pub"), "live", refresh_ttl=False) is not None
        with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as db:
            same_exp = db.execute(
                "SELECT expires_at FROM memory_entries WHERE client_id = 'alice' AND memory_id = %s",
                ("lg:" + sha256(b'[["shared","pub"],"live"]').hexdigest(),),
            ).fetchone()[0]
        assert same_exp == orig_exp

        async def _check_async_refresh() -> None:
            got = await lg.aget(("shared", "pub"), "live", refresh_ttl=True)
            assert got is not None
            searched = await lg.asearch(("shared", "pub"), refresh_ttl=True)
            assert len(searched) == 1

        asyncio.run(_check_async_refresh())
        with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as db:
            new_exp = db.execute(
                "SELECT expires_at FROM memory_entries WHERE client_id = 'alice' AND memory_id = %s",
                ("lg:" + sha256(b'[["shared","pub"],"live"]').hexdigest(),),
            ).fetchone()[0]
        assert new_exp >= orig_exp

    # Конкурентный refresh_ttl и put на разных соединениях корректно сериализуются.
    barrier = threading.Barrier(2)

    def _worker_get() -> bool:
        with PostgresMemoryStore(state_cipher=cipher) as s:
            lg_w = LangGraphMemoryStore(s, MemoryAccessPolicy(client_id="alice", scopes={MemoryScope.SHARED}))
            barrier.wait(timeout=5.0)
            item = lg_w.get(("shared", "pub"), "live", refresh_ttl=True)
            return item is not None

    def _worker_put() -> bool:
        with PostgresMemoryStore(state_cipher=cipher) as s:
            lg_w = LangGraphMemoryStore(s, MemoryAccessPolicy(client_id="alice", scopes={MemoryScope.SHARED}))
            barrier.wait(timeout=5.0)
            lg_w.put(("shared", "pub"), "live", {"ok": True, "updated": 2}, ttl=2.0)
            return True

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_worker_get)
        f2 = pool.submit(_worker_put)
        assert f1.result(timeout=10.0) is True
        assert f2.result(timeout=10.0) is True


def test_injected_connection_preserves_outer_transaction_on_success_and_failure() -> None:
    """Проверяет, что переданное соединение не коммитит и не откатывает внешнюю транзакцию вызывающего кода (B3)."""
    cipher = _make_cipher()
    state = postgres.state_locator()

    # 1. PostgresMemoryStore: успешная запись внутри внешней транзакции подчиняется внешнему ROLLBACK.
    with closing(postgres.open_postgres(state, require_core=True)) as conn:
        mem = PostgresMemoryStore(conn=conn, state_cipher=cipher)
        conn.execute("BEGIN")
        conn.execute(
            "INSERT INTO thread_owners (thread_id, client_id, created_at) "
            "VALUES ('outer-t1', 'alice', '2026-06-01T00:00:00+00:00')"
        )
        mem.put_preference("alice", {"key": "k", "value": "v"}, provenance=_prov(), memory_id="m-outer-rb")
        assert conn.in_transaction is True
        conn.rollback()

    with PostgresMemoryStore(state_cipher=cipher) as check_mem:
        assert check_mem.get_memory("alice", "m-outer-rb") is None

    # 2. PostgresMemoryStore: ошибка внутри store откатывает только SAVEPOINT, сохраняя внешнюю транзакцию.
    with closing(postgres.open_postgres(state, require_core=True)) as conn:
        mem = PostgresMemoryStore(conn=conn, state_cipher=cipher)
        conn.execute("BEGIN")
        conn.execute(
            "INSERT INTO thread_owners (thread_id, client_id, created_at) "
            "VALUES ('outer-t2', 'alice', '2026-06-01T00:00:00+00:00')"
        )
        with pytest.raises(MemoryAccessError):
            mem.put_episode(
                "alice",
                EpisodeMemoryPayload(summary="Запрещённый поток"),
                provenance=_prov(),
                scope=MemoryScope.THREAD,
                thread_id="missing-thread",
            )
        assert conn.in_transaction is True
        conn.commit()

    with closing(postgres.open_postgres(state, require_core=True)) as check_db:
        row = check_db.execute("SELECT client_id FROM thread_owners WHERE thread_id = 'outer-t2'").fetchone()
        assert row is not None and row["client_id"] == "alice"

    # 3. PostgresGoalStore: успех и ошибка внутри внешней транзакции не ломают внешний контроль транзакции.
    with closing(postgres.open_postgres(state, require_core=True)) as conn:
        goals = PostgresGoalStore(conn=conn, state_cipher=cipher)
        conn.execute("BEGIN")
        goals.create_goal("alice", "g-outer-rb", GoalPayload(title="Откатится"))
        assert conn.in_transaction is True
        conn.rollback()

    with PostgresGoalStore(state_cipher=cipher) as check_goals:
        assert check_goals.get_goal("alice", "g-outer-rb") is None

    with closing(postgres.open_postgres(state, require_core=True)) as conn:
        goals = PostgresGoalStore(conn=conn, state_cipher=cipher)
        conn.execute("BEGIN")
        goals.create_goal("alice", "g-outer-keep", GoalPayload(title="Сохранится"))
        with pytest.raises(GoalConflictError):
            goals.create_goal("alice", "g-outer-keep", GoalPayload(title="Дубликат"))
        with pytest.raises(GoalCycleError):
            goals.reparent_goal("alice", "g-outer-keep", "g-outer-keep")
        with pytest.raises(GoalNotFoundError):
            goals.create_plan_version("alice", "p-fail", "g-missing", PlanVersionPayload(summary="Нет цели"))
        assert conn.in_transaction is True
        goals.create_plan_version("alice", "p-ok", "g-outer-keep", PlanVersionPayload(summary="План в транзакции"))
        assert conn.in_transaction is True
        conn.commit()

    with PostgresGoalStore(state_cipher=cipher) as check_goals:
        assert check_goals.get_goal("alice", "g-outer-keep") is not None
        assert check_goals.get_latest_plan_version("alice", "p-ok") is not None


def test_goal_update_optimistic_revision_prevents_lost_updates() -> None:
    """Проверяет инкарнационную ревизию цели и отклонение устаревшей записи, включая delete+recreate (B4)."""
    cipher = _make_cipher()
    with PostgresGoalStore(state_cipher=cipher) as s1, PostgresGoalStore(state_cipher=cipher) as s2:
        created = s1.create_goal("alice", "g-rev", GoalPayload(title="Начальная цель"))
        assert created.revision_number == 1
        assert created.revision.endswith(":1")
        incarnation_1 = created.revision.split(":", 1)[0]

        read_by_1 = s1.get_goal("alice", "g-rev")
        read_by_2 = s2.get_goal("alice", "g-rev")
        assert read_by_1 is not None and read_by_1.revision == created.revision
        assert read_by_2 is not None and read_by_2.revision == created.revision

        # Первое соединение успешно обновляет цель с expected_revision=<incarnation_1>:1 -> :2.
        updated = s1.update_goal(
            "alice",
            "g-rev",
            GoalPayload(title="Обновление 1"),
            expected_revision=read_by_1.revision,
        )
        assert updated.revision_number == 2
        assert updated.revision == f"{incarnation_1}:2"

        # Второе соединение пытается записать поверх устаревшей ревизии :1 -> GoalRevisionConflictError.
        with pytest.raises(GoalRevisionConflictError):
            s2.update_goal(
                "alice",
                "g-rev",
                GoalPayload(title="Устаревшее обновление 2"),
                expected_revision=read_by_2.revision,
            )

        # Первое обновление полностью сохранено.
        persisted = s2.get_goal("alice", "g-rev")
        assert persisted is not None
        assert persisted.revision == updated.revision
        assert persisted.revision_number == 2
        assert persisted.payload.title == "Обновление 1"

        # Некорректный expected_revision отклоняется.
        for bad_rev in (0, -1, True, "", "   ", "bad", f"{incarnation_1}:0", f"{incarnation_1}:-1", ":1"):
            with pytest.raises(GoalValidationError):
                s1.update_goal(
                    "alice",
                    "g-rev",
                    GoalPayload(title="x"),
                    expected_revision=bad_rev,  # type: ignore[arg-type]
                )

    # Конкурентное обновление с одинаковым expected_revision: ровно один успех и один конфликт.
    barrier = threading.Barrier(2)
    race_revision = updated.revision

    def _race_update(title: str) -> str:
        with PostgresGoalStore(state_cipher=cipher) as worker:
            barrier.wait(timeout=5.0)
            try:
                worker.update_goal("alice", "g-rev", GoalPayload(title=title), expected_revision=race_revision)
                return "ok"
            except GoalRevisionConflictError:
                return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_race_update, "Гонка A")
        f2 = pool.submit(_race_update, "Гонка B")
        assert sorted([f1.result(timeout=10.0), f2.result(timeout=10.0)]) == ["conflict", "ok"]

    # После удаления и повторного создания с тем же goal_id старый токен ревизии отвергается
    # как для update_goal, так и для reparent_goal.
    with PostgresGoalStore(state_cipher=cipher) as store:
        store.create_goal("alice", "g-new-parent", GoalPayload(title="Новый родитель"))
        old_goal = store.create_goal("alice", "g-recreate", GoalPayload(title="Старая инкарнация"))
        assert old_goal.revision_number == 1
        assert store.delete_goal("alice", "g-recreate") is True

        recreated = store.create_goal("alice", "g-recreate", GoalPayload(title="Новая инкарнация"))
        assert recreated.revision_number == 1
        assert recreated.revision != old_goal.revision

        with pytest.raises(GoalRevisionConflictError):
            store.update_goal(
                "alice",
                "g-recreate",
                GoalPayload(title="Устаревшая перезапись"),
                expected_revision=old_goal.revision,
            )

        with pytest.raises(GoalRevisionConflictError):
            store.reparent_goal(
                "alice",
                "g-recreate",
                "g-new-parent",
                expected_revision=old_goal.revision,
            )

        still_new = store.get_goal("alice", "g-recreate")
        assert still_new is not None
        assert still_new.revision == recreated.revision
        assert still_new.parent_id is None
        assert still_new.payload.title == "Новая инкарнация"

        # Актуальный токен новой инкарнации принимается и для update_goal, и для reparent_goal.
        updated_new = store.update_goal(
            "alice",
            "g-recreate",
            GoalPayload(title="Новая инкарнация v2"),
            expected_revision=recreated.revision,
        )
        assert updated_new.revision_number == 2
        reparented_new = store.reparent_goal(
            "alice",
            "g-recreate",
            "g-new-parent",
            expected_revision=updated_new.revision,
        )
        assert reparented_new.revision_number == 3
        assert reparented_new.parent_id == "g-new-parent"


def test_goal_monetary_fields_reject_float_bool_and_non_finite() -> None:
    """Проверяет отклонение ``float`` (включая ``0.1 + 0.2``), ``bool``, ``NaN`` и ``Infinity`` до приведения (B5)."""
    bad_values: list[object] = [
        0.1 + 0.2,
        100.5,
        True,
        False,
        Decimal("NaN"),
        Decimal("Infinity"),
        Decimal("-Infinity"),
        "NaN",
        "Infinity",
        "",
    ]
    for bad in bad_values:
        with pytest.raises(ValidationError):
            GoalProgress(current_amount=bad)  # type: ignore[arg-type]
        with pytest.raises(ValidationError):
            GoalProgress(target_amount=bad)  # type: ignore[arg-type]
        with pytest.raises(ValidationError):
            GoalProgress(completion_pct=bad)  # type: ignore[arg-type]
        with pytest.raises(ValidationError):
            GoalRiskConstraints(risk_tolerance="moderate", liquidity_floor=bad)  # type: ignore[arg-type]
        with pytest.raises(ValidationError):
            GoalRiskConstraints(risk_tolerance="moderate", max_drawdown_pct=bad)  # type: ignore[arg-type]
        with pytest.raises(ValidationError):
            GoalFeasibility(score=bad)  # type: ignore[arg-type]

    # Точные Decimal, int и десятичные строки принимаются без дрейфа.
    progress = GoalProgress(
        current_amount="0.30",
        target_amount=100,
        completion_pct=Decimal("0.30"),
    )
    assert progress.current_amount == Decimal("0.30")
    assert progress.target_amount == Decimal("100")
    assert progress.completion_pct == Decimal("0.30")


def test_deterministic_progress_feasibility_and_conflict_detection() -> None:
    """Проверяет детерминированный расчёт прогресса, достижимости и выявления конфликтов целей (B6)."""
    now = datetime(2026, 1, 1, 0, 0, tzinfo=UTC)

    # 1. Прогресс: обычное отношение, переполнение, нулевая цель и отрицательный остаток.
    p_third = calculate_goal_progress(Decimal("100"), Decimal("300"), updated_at=now)
    assert p_third.completion_pct == Decimal("33.33")
    assert p_third.status is GoalStatus.ACTIVE

    p_over = calculate_goal_progress("1500", "1000", updated_at=now)
    assert p_over.completion_pct == Decimal("100.00")
    assert p_over.status is GoalStatus.COMPLETED

    p_zero_target_ok = calculate_goal_progress(0, 0, updated_at=now)
    assert p_zero_target_ok.completion_pct == Decimal("100.00")
    assert p_zero_target_ok.status is GoalStatus.COMPLETED

    p_zero_target_neg = calculate_goal_progress(Decimal("-10"), Decimal("0"), updated_at=now)
    assert p_zero_target_neg.completion_pct == Decimal("0.00")

    with pytest.raises(GoalValidationError):
        calculate_goal_progress(10, -1)
    with pytest.raises(GoalValidationError):
        calculate_goal_progress(0.1 + 0.2, 1)  # type: ignore[arg-type]

    # 2. Достижимость: feasible, at_risk, infeasible, expired, liquidity_floor, unknown.
    horizon_10m = GoalHorizon(horizon_type="short", deadline=now + timedelta(days=300))
    payload_base = GoalPayload(
        title="Подушка",
        horizon=horizon_10m,
        risk_constraints=GoalRiskConstraints(risk_tolerance="conservative", liquidity_floor=Decimal("50000")),
        progress=calculate_goal_progress(Decimal("200000"), Decimal("1200000"), updated_at=now),
    )
    # Остаток 1_000_000 за 10 месяцев -> требуется 100_000/мес.
    f_ok = assess_goal_feasibility(
        payload_base,
        monthly_contribution_capacity=Decimal("100000"),
        available_liquidity=Decimal("60000"),
        as_of=now,
    )
    assert f_ok.status == "feasible" and f_ok.score == Decimal("1.0000")

    f_risk = assess_goal_feasibility(
        payload_base,
        monthly_contribution_capacity=Decimal("80000"),
        available_liquidity=Decimal("60000"),
        as_of=now,
    )
    assert f_risk.status == "at_risk" and f_risk.score == Decimal("0.8000")

    f_infeasible = assess_goal_feasibility(
        payload_base,
        monthly_contribution_capacity=Decimal("50000"),
        available_liquidity=Decimal("60000"),
        as_of=now,
    )
    assert f_infeasible.status == "infeasible" and f_infeasible.score == Decimal("0.5000")

    f_liq = assess_goal_feasibility(
        payload_base,
        monthly_contribution_capacity=Decimal("200000"),
        available_liquidity=Decimal("10000"),
        as_of=now,
    )
    assert f_liq.status == "infeasible" and f_liq.score == Decimal("0.0000")

    f_expired = assess_goal_feasibility(
        payload_base,
        monthly_contribution_capacity=Decimal("200000"),
        as_of=now + timedelta(days=301),
    )
    assert f_expired.status == "infeasible" and f_expired.score == Decimal("0.0000")

    f_unknown = assess_goal_feasibility(GoalPayload(title="Без суммы"), as_of=now)
    assert f_unknown.status == "unknown" and f_unknown.score is None

    # 3. Выявление конфликтов через PostgresGoalStore.analyze_client_conflicts и detect_goal_conflicts.
    cipher = _make_cipher()
    with PostgresGoalStore(state_cipher=cipher) as goals:
        g_parent = goals.create_goal(
            "alice",
            "g-parent",
            GoalPayload(
                title="Квартира",
                horizon=GoalHorizon(horizon_type="medium", deadline=now + timedelta(days=300)),
                priority=GoalPriority(rank=90, label="high"),
                risk_constraints=GoalRiskConstraints(risk_tolerance="conservative", max_drawdown_pct=Decimal("5")),
                progress=calculate_goal_progress(0, Decimal("600000"), updated_at=now),
            ),
        )
        goals.create_goal(
            "alice",
            "g-child",
            GoalPayload(
                title="Подцель с более поздним сроком и высоким риском",
                horizon=GoalHorizon(horizon_type="long", deadline=now + timedelta(days=400)),
                risk_constraints=GoalRiskConstraints(risk_tolerance="aggressive", max_drawdown_pct=Decimal("25")),
                progress=calculate_goal_progress(0, Decimal("300000"), updated_at=now),
            ),
            parent_id=g_parent.goal_id,
        )
        goals.create_goal(
            "alice",
            "g-peer",
            GoalPayload(
                title="Агрессивная параллельная цель с тем же дедлайном",
                horizon=GoalHorizon(horizon_type="medium", deadline=now + timedelta(days=300)),
                priority=GoalPriority(rank=85, label="critical"),
                risk_constraints=GoalRiskConstraints(risk_tolerance="aggressive"),
                progress=calculate_goal_progress(0, Decimal("600000"), updated_at=now),
            ),
        )
        goals.create_goal(
            "alice",
            "g-done",
            GoalPayload(
                title="Завершённая цель не участвует в конфликтах",
                horizon=GoalHorizon(horizon_type="medium", deadline=now + timedelta(days=300)),
                risk_constraints=GoalRiskConstraints(risk_tolerance="aggressive"),
                progress=calculate_goal_progress(Decimal("100"), Decimal("100"), updated_at=now),
            ),
        )

        conflicts = goals.analyze_client_conflicts("alice", monthly_budget=Decimal("50000"), as_of=now)
        assert "g-done" not in conflicts
        child_kinds = {c.kind for c in conflicts["g-child"]}
        assert {"deadline", "risk", "budget"}.issubset(child_kinds)
        peer_kinds = {c.kind for c in conflicts["g-peer"]}
        assert {"deadline", "risk", "budget"}.issubset(peer_kinds)

        # Прямой вызов detect_goal_conflicts детерминирован и совпадает с результатом хранилища.
        direct = detect_goal_conflicts(goals.list_goals("alice"), monthly_budget=Decimal("50000"), as_of=now)
        assert direct == conflicts


def test_validation_errors_do_not_leak_confidential_markers() -> None:
    """Проверяет, что ошибки валидации очищают ``__cause__``/``__context__`` и скрывают значения и неизвестные поля (B7)."""
    marker = "CONFIDENTIAL_MARKER_991122"
    field_marker = "SECRET_FIELD_778899"
    cipher = _make_cipher()

    with PostgresMemoryStore(state_cipher=cipher) as mem, PostgresGoalStore(state_cipher=cipher) as goals:
        # 1. Память: неизвестное имя поля с конфиденциальным маркером и значением.
        with pytest.raises(MemoryValidationError) as mem_content_exc:
            mem.put_memory(
                "alice",
                scope=MemoryScope.SHARED,
                kind=MemoryKind.PREFERENCE,
                content={"key": "k", "value": "v", field_marker: marker},
                provenance=_prov(),
            )
        assert marker not in str(mem_content_exc.value)
        assert marker not in repr(mem_content_exc.value)
        assert field_marker not in str(mem_content_exc.value)
        assert field_marker not in repr(mem_content_exc.value)
        assert mem_content_exc.value.__cause__ is None
        assert mem_content_exc.value.__context__ is None
        assert "<unknown_field>" in str(mem_content_exc.value)

        # 2. Provenance: невалидное значение известного поля и неизвестное имя поля.
        with pytest.raises(MemoryValidationError) as mem_prov_exc:
            mem.put_memory(
                "alice",
                scope=MemoryScope.SHARED,
                kind=MemoryKind.GENERAL,
                content={"data": {}},
                provenance={"source": "s", "confidence": marker, field_marker: marker},
            )
        assert marker not in str(mem_prov_exc.value)
        assert field_marker not in str(mem_prov_exc.value)
        assert mem_prov_exc.value.__cause__ is None
        assert mem_prov_exc.value.__context__ is None
        assert "confidence" in str(mem_prov_exc.value)
        assert "<unknown_field>" in str(mem_prov_exc.value)

        # 3. Область и вид памяти.
        with pytest.raises(MemoryValidationError) as mem_scope_exc:
            mem.put_memory("alice", scope=marker, kind=MemoryKind.GENERAL, content={"data": {}}, provenance=_prov())
        assert marker not in str(mem_scope_exc.value)
        assert mem_scope_exc.value.__cause__ is None
        assert mem_scope_exc.value.__context__ is None

        with pytest.raises(MemoryValidationError) as mem_kind_exc:
            mem.list_memories("alice", scope=MemoryScope.SHARED, kinds=[marker])
        assert marker not in str(mem_kind_exc.value)
        assert mem_kind_exc.value.__cause__ is None
        assert mem_kind_exc.value.__context__ is None

        # 4. Цель: вложенное известное поле + вложенное неизвестное имя поля + индекс последовательности.
        with pytest.raises(GoalValidationError) as goal_exc:
            goals.create_goal(
                "alice",
                "g-bad",
                {
                    "title": "t",
                    "progress": {"current_amount": marker, field_marker: marker},
                    "deadlines": [{"deadline_id": "d1", "label": "l", "due_at": marker}],
                },
            )
        assert marker not in str(goal_exc.value)
        assert marker not in repr(goal_exc.value)
        assert field_marker not in str(goal_exc.value)
        assert field_marker not in repr(goal_exc.value)
        assert goal_exc.value.__cause__ is None
        assert goal_exc.value.__context__ is None
        assert "progress.current_amount" in str(goal_exc.value)
        assert "progress.<unknown_field>" in str(goal_exc.value)
        assert "deadlines.0.due_at" in str(goal_exc.value)

        # 5. План: неизвестное имя поля с конфиденциальным маркером.
        with pytest.raises(GoalValidationError) as plan_exc:
            goals.create_plan_version("alice", "p-bad", "g-bad", {"summary": "s", field_marker: marker})
        assert marker not in str(plan_exc.value)
        assert field_marker not in str(plan_exc.value)
        assert plan_exc.value.__cause__ is None
        assert plan_exc.value.__context__ is None
        assert "<unknown_field>" in str(plan_exc.value)

        # 6. Статус цели и разбор Decimal.
        with pytest.raises(GoalValidationError) as status_exc:
            goals.list_goals("alice", status=marker)
        assert marker not in str(status_exc.value)
        assert status_exc.value.__cause__ is None
        assert status_exc.value.__context__ is None

        with pytest.raises(GoalValidationError) as dec_exc:
            calculate_goal_progress(marker, "100")
        assert marker not in str(dec_exc.value)
        assert dec_exc.value.__cause__ is None
        assert dec_exc.value.__context__ is None


def test_reparenting_enforces_combined_ancestor_and_subtree_depth() -> None:
    """Проверяет учёт высоты переносимого поддерева при проверке максимальной глубины 64 (N1)."""
    cipher = _make_cipher()
    with PostgresGoalStore(state_cipher=cipher) as goals:
        # Цепочка A длиной 32 узла (a0..a31).
        prev_a: str | None = None
        for idx in range(32):
            gid = f"a-{idx}"
            goals.create_goal("alice", gid, GoalPayload(title=gid), parent_id=prev_a)
            prev_a = gid

        # Цепочка B длиной 32 узла (b0..b31).
        prev_b: str | None = None
        for idx in range(32):
            gid = f"b-{idx}"
            goals.create_goal("alice", gid, GoalPayload(title=gid), parent_id=prev_b)
            prev_b = gid

        # Перенос b-0 под a-31 даёт ровно 64 узла в цепочке (предел) -> разрешено.
        moved = goals.reparent_goal("alice", "b-0", "a-31")
        assert moved.parent_id == "a-31"
        assert len(goals.get_ancestors("alice", "b-31")) == 63

        # Возвращаем b-0 в корень и добавляем b-32 (цепочка B становится длиной 33).
        goals.reparent_goal("alice", "b-0", None)
        goals.create_goal("alice", "b-32", GoalPayload(title="b-32"), parent_id="b-31")

        # Перенос b-0 (высота поддерева 32) под a-31 (32 предка) дал бы 65 > 64 -> GoalCycleError.
        with pytest.raises(GoalCycleError):
            goals.reparent_goal("alice", "b-0", "a-31")

        b0 = goals.get_goal("alice", "b-0")
        assert b0 is not None and b0.parent_id is None


def test_restricted_search_pushes_allowlist_to_sql_without_decrypting_inaccessible_rows() -> None:
    """Проверяет, что SQL-фильтрация allowlist не расшифровывает повреждённые недоступные записи (N2)."""
    cipher = _make_cipher()
    with PostgresThreadOwnerStore() as owners:
        assert owners.claim_thread_owner("t-allowed", "alice")
        assert owners.claim_thread_owner("t-forbidden", "alice")

    with PostgresMemoryStore(state_cipher=cipher) as raw_store:
        full_policy = MemoryAccessPolicy(
            client_id="alice",
            scopes={MemoryScope.SHARED, MemoryScope.AGENT, MemoryScope.THREAD},
        )
        full_lg = LangGraphMemoryStore(raw_store, full_policy)
        full_lg.put(("agent", "allowed-agent"), "ok", {"msg": "allowed_agent_ok"})
        full_lg.put(("agent", "forbidden-agent"), "bad", {"msg": "forbidden_agent_corrupt"})
        full_lg.put(("thread", "t-allowed"), "ok", {"msg": "allowed_thread_ok"})
        full_lg.put(("thread", "t-forbidden"), "bad", {"msg": "forbidden_thread_corrupt"})

        # Портим шифротекст в запрещённых пространствах имён (сохраняя заголовок PENC1\0).
        with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as db:
            for col, val in (("agent_id", "forbidden-agent"), ("thread_id", "t-forbidden")):
                row = db.execute(
                    f"SELECT memory_id, payload FROM memory_entries WHERE client_id = 'alice' AND {col} = %s",
                    (val,),
                ).fetchone()
                assert row is not None
                corrupted = row["payload"][:-1] + bytes([row["payload"][-1] ^ 0xFF])
                db.execute(
                    "UPDATE memory_entries SET payload = %s WHERE client_id = 'alice' AND memory_id = %s",
                    (corrupted, row["memory_id"]),
                )

        # Ограниченный поиск и перечисление не обращаются к повреждённым недоступным записям.
        restricted_policy = MemoryAccessPolicy(
            client_id="alice",
            scopes={MemoryScope.AGENT, MemoryScope.THREAD},
            allowed_agent_ids={"allowed-agent"},
            allowed_thread_ids={"t-allowed"},
        )
        restricted_lg = LangGraphMemoryStore(raw_store, restricted_policy)

        agent_hits = restricted_lg.search(("agent",))
        assert [item.value["msg"] for item in agent_hits] == ["allowed_agent_ok"]

        thread_hits = restricted_lg.search(("thread",))
        assert [item.value["msg"] for item in thread_hits] == ["allowed_thread_ok"]

        all_hits = restricted_lg.search(())
        assert {item.value["msg"] for item in all_hits} == {"allowed_agent_ok", "allowed_thread_ok"}

        namespaces = restricted_lg.list_namespaces()
        assert namespaces == [("agent", "allowed-agent"), ("thread", "t-allowed")]


def test_langgraph_ttl_refresh_no_resurrection_on_delayed_batch_and_lock_contention() -> None:
    """Проверяет, что отложенные элементы ``batch`` и ожидание блокировки не воскрешают истёкшие записи (B2)."""
    cipher = _make_cipher()
    t0 = datetime(2026, 6, 1, 10, 0, tzinfo=UTC)
    clock_state = {"now": t0}

    def _clock() -> datetime:
        return clock_state["now"]

    def _read_expires_at(namespace: tuple[str, ...], key: str) -> datetime:
        canonical = json.dumps([list(namespace), key], ensure_ascii=False, separators=(",", ":"))
        mem_id = "lg:" + sha256(canonical.encode("utf-8")).hexdigest()
        with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as db:
            row = db.execute(
                "SELECT expires_at FROM memory_entries WHERE client_id = 'alice' AND memory_id = %s",
                (mem_id,),
            ).fetchone()
            assert row is not None
            return row["expires_at"]

    with PostgresMemoryStore(state_cipher=cipher) as raw_store:
        policy = MemoryAccessPolicy(client_id="alice", scopes={MemoryScope.SHARED})
        lg = LangGraphMemoryStore(raw_store, policy, now_fn=_clock)

        # 1. Отложенный генератор batch(): между элементами время уходит за границу TTL (60s).
        lg.put(("shared", "batch"), "k-get", {"v": 1}, ttl=1.0)
        lg.put(("shared", "batch"), "k-search", {"v": 2}, ttl=1.0)
        orig_get_exp = _read_expires_at(("shared", "batch"), "k-get")
        orig_search_exp = _read_expires_at(("shared", "batch"), "k-search")

        def _delayed_ops():
            yield GetOp(("shared", "batch"), "k-get", refresh_ttl=False)
            clock_state["now"] = t0 + timedelta(seconds=61)
            yield GetOp(("shared", "batch"), "k-get", refresh_ttl=True)
            yield SearchOp(("shared", "batch"), limit=10, offset=0, refresh_ttl=True)

        batch_results = lg.batch(_delayed_ops())
        assert batch_results[0] is not None
        assert batch_results[1] is None
        assert batch_results[2] == []
        assert _read_expires_at(("shared", "batch"), "k-get") == orig_get_exp
        assert _read_expires_at(("shared", "batch"), "k-search") == orig_search_exp

        # 2. Конкуренция за advisory-блокировку: запись истекает, пока get/search ждут освобождения блокировки.
        clock_state["now"] = t0 + timedelta(seconds=200)
        t_lock = clock_state["now"]
        lg.put(("shared", "lock"), "k-lock-get", {"v": 10}, ttl=1.0)
        lg.put(("shared", "lock"), "k-lock-search", {"v": 20}, ttl=1.0)
        lock_get_exp = _read_expires_at(("shared", "lock"), "k-lock-get")
        lock_search_exp = _read_expires_at(("shared", "lock"), "k-lock-search")

        with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as blocker:
            blocker.execute("BEGIN")
            blocker.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(current_schema() || ':memory:' || %s, 0))",
                ("alice",),
            )

            def _wait_get():
                with PostgresMemoryStore(state_cipher=cipher) as s_worker:
                    lg_worker = LangGraphMemoryStore(s_worker, policy, now_fn=_clock)
                    return lg_worker.get(("shared", "lock"), "k-lock-get", refresh_ttl=True)

            def _wait_search():
                with PostgresMemoryStore(state_cipher=cipher) as s_worker:
                    lg_worker = LangGraphMemoryStore(s_worker, policy, now_fn=_clock)
                    return lg_worker.search(("shared", "lock"), refresh_ttl=True)

            with ThreadPoolExecutor(max_workers=2) as pool:
                f_get = pool.submit(_wait_get)
                f_search = pool.submit(_wait_search)
                # Детерминированно дожидаемся постановки обоих потоков в ожидание advisory-блокировки.
                waiters = 0
                try:
                    deadline_wait = time.monotonic() + 5.0
                    while time.monotonic() < deadline_wait:
                        row = blocker.execute(
                            """
                            SELECT COUNT(*) AS cnt
                            FROM pg_locks
                            WHERE locktype = 'advisory'
                              AND NOT granted
                              AND pg_backend_pid() = ANY(pg_blocking_pids(pid))
                            """
                        ).fetchone()
                        waiters = int(row["cnt"]) if row is not None else 0
                        if waiters >= 2:
                            break
                        threading.Event().wait(0.02)
                    clock_state["now"] = t_lock + timedelta(seconds=61)
                finally:
                    blocker.commit()
                assert waiters >= 2
                assert f_get.result(timeout=10.0) is None
                assert f_search.result(timeout=10.0) == []

        assert _read_expires_at(("shared", "lock"), "k-lock-get") == lock_get_exp
        assert _read_expires_at(("shared", "lock"), "k-lock-search") == lock_search_exp

        # 3. Истечение между чтением и условным UPDATE в _refresh_ttl_in_tx не возвращает истёкший элемент.
        t_tick = t0 + timedelta(seconds=400)
        clock_state["now"] = t_tick
        lg.put(("shared", "tick"), "k-tick", {"v": 30}, ttl=1.0)
        tick_exp = _read_expires_at(("shared", "tick"), "k-tick")

        ticks = iter([t_tick + timedelta(seconds=30), t_tick + timedelta(seconds=61)])
        lg_tick_get = LangGraphMemoryStore(raw_store, policy, now_fn=lambda: next(ticks))
        assert lg_tick_get.get(("shared", "tick"), "k-tick", refresh_ttl=True) is None
        assert _read_expires_at(("shared", "tick"), "k-tick") == tick_exp

        ticks_search = iter([t_tick + timedelta(seconds=30), t_tick + timedelta(seconds=61)])
        lg_tick_search = LangGraphMemoryStore(raw_store, policy, now_fn=lambda: next(ticks_search))
        assert lg_tick_search.search(("shared", "tick"), refresh_ttl=True) == []
        assert _read_expires_at(("shared", "tick"), "k-tick") == tick_exp


def test_financial_boundary_calculations_exact_decimal_invariants() -> None:
    """Проверяет граничные финансовые расчёты без преждевременного округления и деления на ноль (B6)."""
    now = datetime(2026, 1, 1, 0, 0, tzinfo=UTC)
    horizon_90d = GoalHorizon(horizon_type="short", deadline=now + timedelta(days=90))

    # a) 9999.99 / 10000: не считается COMPLETED, completion_pct строго < 100.00 (99.99).
    near_done = calculate_goal_progress(Decimal("9999.99"), Decimal("10000"), updated_at=now)
    assert near_done.status is GoalStatus.ACTIVE
    assert near_done.completion_pct == Decimal("99.99")

    # b) remaining=0.01 за 90 дней при capacity=1: достижима без DivisionByZero.
    tiny_goal = GoalPayload(
        title="Микроостаток",
        horizon=horizon_90d,
        progress=calculate_goal_progress(Decimal("0.00"), Decimal("0.01"), updated_at=now),
    )
    f_tiny = assess_goal_feasibility(tiny_goal, monthly_contribution_capacity=Decimal("1"), as_of=now)
    assert f_tiny.status == "feasible"
    assert f_tiny.score == Decimal("1.0000")

    # c) remaining=3.01 за 90 дней (3 месяца) при capacity=1: НЕ достижима (3.01 > 3.00).
    over_cap_goal = GoalPayload(
        title="Чуть выше лимита",
        horizon=horizon_90d,
        progress=calculate_goal_progress(Decimal("0.00"), Decimal("3.01"), updated_at=now),
    )
    f_over = assess_goal_feasibility(over_cap_goal, monthly_contribution_capacity=Decimal("1"), as_of=now)
    assert f_over.status != "feasible"
    assert f_over.status == "at_risk"
    assert f_over.score is not None and f_over.score < Decimal("1.0000")

    # d) Бюджетные конфликты суммируют точные (неокруглённые) требования и не отбрасывают малые суммы.
    tiny_records = [
        GoalRecord(
            client_id="alice",
            goal_id=f"g-tiny-{idx}",
            payload=GoalPayload(
                title=f"Микроцель {idx}",
                horizon=horizon_90d,
                progress=calculate_goal_progress(Decimal("0"), Decimal("0.01"), updated_at=now),
            ),
            created_at=now,
        )
        for idx in range(3)
    ]
    # 3 * (0.01 / 3) = 0.01 > 0.005 -> бюджетный конфликт, несмотря на то что каждая цель < 0.005/мес.
    tiny_conflicts = detect_goal_conflicts(tiny_records, monthly_budget=Decimal("0.005"), as_of=now)
    assert set(tiny_conflicts) == {"g-tiny-0", "g-tiny-1", "g-tiny-2"}
    assert all(any(c.kind == "budget" for c in items) for items in tiny_conflicts.values())

    # 3 * (3.01 / 3) = 3.01 > 3.00 -> бюджетный конфликт (округление каждой до 1.00 ранее скрывало его).
    frac_records = [
        GoalRecord(
            client_id="alice",
            goal_id=f"g-frac-{idx}",
            payload=GoalPayload(
                title=f"Дробная цель {idx}",
                horizon=horizon_90d,
                progress=calculate_goal_progress(Decimal("0"), Decimal("3.01"), updated_at=now),
            ),
            created_at=now,
        )
        for idx in range(3)
    ]
    frac_conflicts = detect_goal_conflicts(frac_records, monthly_budget=Decimal("3.00"), as_of=now)
    assert set(frac_conflicts) == {"g-frac-0", "g-frac-1", "g-frac-2"}
    assert all(any(c.kind == "budget" for c in items) for items in frac_conflicts.values())

    # Точная граница: 3 * (1.00 / 3) == 1.00 <= 1.00 -> конфликта нет.
    exact_fit_records = [
        GoalRecord(
            client_id="alice",
            goal_id=f"g-fit-{idx}",
            payload=GoalPayload(
                title=f"Точное совпадение {idx}",
                horizon=horizon_90d,
                progress=calculate_goal_progress(Decimal("0"), Decimal("1.00"), updated_at=now),
            ),
            created_at=now,
        )
        for idx in range(3)
    ]
    assert detect_goal_conflicts(exact_fit_records, monthly_budget=Decimal("1.00"), as_of=now) == {}

    # e) Сверхвысокая точность (> 28 знаков контекста Decimal): Fraction не округляет перед решением.
    high_prec_target = Decimal("3.0000000000000000000000000001")
    high_prec_progress = calculate_goal_progress(Decimal("3"), high_prec_target, updated_at=now)
    assert high_prec_progress.status is GoalStatus.ACTIVE
    assert high_prec_progress.completion_pct == Decimal("99.99")

    high_prec_goal = GoalPayload(
        title="Сверхточный порог",
        horizon=horizon_90d,
        progress=calculate_goal_progress(Decimal("0"), high_prec_target, updated_at=now),
    )
    f_high_prec = assess_goal_feasibility(
        high_prec_goal,
        monthly_contribution_capacity=Decimal("1"),
        as_of=now,
    )
    assert f_high_prec.status != "feasible"
    assert f_high_prec.status == "at_risk"
    assert f_high_prec.score == Decimal("0.9999")

    high_prec_records = [
        GoalRecord(
            client_id="alice",
            goal_id=f"g-hp-{idx}",
            payload=GoalPayload(
                title=f"Сверхточная цель {idx}",
                horizon=horizon_90d,
                progress=calculate_goal_progress(Decimal("0"), high_prec_target, updated_at=now),
            ),
            created_at=now,
        )
        for idx in range(2)
    ]
    hp_conflicts = detect_goal_conflicts(high_prec_records, monthly_budget=Decimal("2"), as_of=now)
    assert set(hp_conflicts) == {"g-hp-0", "g-hp-1"}
    assert all(any(c.kind == "budget" for c in items) for items in hp_conflicts.values())


def test_decrypted_envelope_errors_strip_exception_chains_and_confidential_data() -> None:
    """Проверяет, что ошибки десериализации расшифрованных конвертов не хранят цепочку исключений и секреты (B7)."""
    cipher = _make_cipher()
    val_marker = "CONFIDENTIAL_ENV_VAL_551234567890"
    field_marker = "CONFIDENTIAL_ENV_FIELD_99887766"

    def _assert_sanitized_chain(exc: BaseException) -> None:
        assert val_marker not in str(exc)
        assert val_marker not in repr(exc)
        assert field_marker not in str(exc)
        assert field_marker not in repr(exc)
        assert exc.__cause__ is None
        assert exc.__context__ is None

    with (
        PostgresMemoryStore(state_cipher=cipher) as mem,
        PostgresGoalStore(state_cipher=cipher) as goals,
    ):
        # 1. Память: валидная запись, затем подмена зашифрованного payload/provenance с корректным AAD.
        rec = mem.put_memory(
            "alice",
            scope=MemoryScope.SHARED,
            kind=MemoryKind.GENERAL,
            content={"data": {"k": "v"}},
            provenance=_prov(),
            memory_id="mem-corrupt-env",
        )
        mem_row_key = sha256(
            json.dumps(
                [MemoryScope.SHARED.value, None, None, rec.memory_id],
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()

        # 1a) Битый JSON в payload памяти с конфиденциальными маркерами.
        bad_mem_json = f'{{"{field_marker}": "{val_marker}"'.encode("utf-8")
        enc_bad_mem_json = cipher.encrypt_bytes(
            bad_mem_json,
            table="conversations.memory_entries.payload",
            row_key=mem_row_key,
            client_id="alice",
        )
        with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as db:
            db.execute(
                "UPDATE memory_entries SET payload = %s WHERE client_id = 'alice' AND memory_id = %s",
                (enc_bad_mem_json, rec.memory_id),
            )
        with pytest.raises(PrivacyStorageError) as mem_json_exc:
            mem.get_memory("alice", rec.memory_id)
        _assert_sanitized_chain(mem_json_exc.value)

        # 1b) Валидный JSON, но невалидная схема payload памяти с конфиденциальными именем и значением поля.
        bad_mem_schema = json.dumps(
            {
                "v": 1,
                "kind": MemoryKind.PREFERENCE.value,
                "content": {"key": 12345, field_marker: val_marker},
            }
        ).encode("utf-8")
        enc_bad_mem_schema = cipher.encrypt_bytes(
            bad_mem_schema,
            table="conversations.memory_entries.payload",
            row_key=mem_row_key,
            client_id="alice",
        )
        with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as db:
            db.execute(
                "UPDATE memory_entries SET payload = %s WHERE client_id = 'alice' AND memory_id = %s",
                (enc_bad_mem_schema, rec.memory_id),
            )
        with pytest.raises(PrivacyStorageError) as mem_schema_exc:
            mem.get_memory("alice", rec.memory_id)
        _assert_sanitized_chain(mem_schema_exc.value)

        # 2. Цель: подмена зашифрованного конверта с корректным AAD.
        goals.create_goal("alice", "g-corrupt-env", GoalPayload(title="Нормальная цель"))
        goal_row_key = sha256(
            json.dumps(["g-corrupt-env"], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

        # 2a) Битый JSON в конверте цели.
        bad_goal_json = f'{{"v": 1, "payload": {{"{field_marker}": "{val_marker}"'.encode("utf-8")
        enc_bad_goal_json = cipher.encrypt_bytes(
            bad_goal_json,
            table="conversations.goals.payload",
            row_key=goal_row_key,
            client_id="alice",
        )
        with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as db:
            db.execute(
                "UPDATE goals SET payload = %s WHERE client_id = 'alice' AND goal_id = 'g-corrupt-env'",
                (enc_bad_goal_json,),
            )
        with pytest.raises(PrivacyStorageError) as goal_json_exc:
            goals.get_goal("alice", "g-corrupt-env")
        _assert_sanitized_chain(goal_json_exc.value)

        # 2b) Валидный JSON, но невалидный GoalPayload с конфиденциальными именем и значением поля.
        bad_goal_schema = json.dumps(
            {
                "v": 1,
                "incarnation_id": "inc-1",
                "revision": 1,
                "payload": {
                    "title": "t",
                    "progress": {"current_amount": val_marker, field_marker: val_marker},
                },
            }
        ).encode("utf-8")
        enc_bad_goal_schema = cipher.encrypt_bytes(
            bad_goal_schema,
            table="conversations.goals.payload",
            row_key=goal_row_key,
            client_id="alice",
        )
        with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as db:
            db.execute(
                "UPDATE goals SET payload = %s WHERE client_id = 'alice' AND goal_id = 'g-corrupt-env'",
                (enc_bad_goal_schema,),
            )
        with pytest.raises(PrivacyStorageError) as goal_schema_exc:
            goals.get_goal("alice", "g-corrupt-env")
        _assert_sanitized_chain(goal_schema_exc.value)

        # 3. План: подмена зашифрованного конверта версии плана с корректным AAD.
        goals.create_goal("alice", "g-plan-env", GoalPayload(title="Цель для плана"))
        goals.create_plan_version("alice", "p-corrupt-env", "g-plan-env", PlanVersionPayload(summary="v1"))
        plan_row_key = sha256(
            json.dumps(["p-corrupt-env", 1, "g-plan-env"], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

        # 3a) Битый JSON в конверте плана.
        bad_plan_json = f'{{"v": 1, "payload": {{"{field_marker}": "{val_marker}"'.encode("utf-8")
        enc_bad_plan_json = cipher.encrypt_bytes(
            bad_plan_json,
            table="conversations.plan_versions.payload",
            row_key=plan_row_key,
            client_id="alice",
        )
        with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as db:
            db.execute(
                """
                UPDATE plan_versions
                SET payload = %s
                WHERE client_id = 'alice' AND plan_id = 'p-corrupt-env' AND version = 1
                """,
                (enc_bad_plan_json,),
            )
        with pytest.raises(PrivacyStorageError) as plan_json_exc:
            goals.get_plan_version("alice", "p-corrupt-env", 1)
        _assert_sanitized_chain(plan_json_exc.value)

        # 3b) Валидный JSON, но невалидный PlanVersionPayload с конфиденциальными именем и значением поля.
        bad_plan_schema = json.dumps(
            {
                "v": 1,
                "payload": {"summary": "s", field_marker: val_marker},
            }
        ).encode("utf-8")
        enc_bad_plan_schema = cipher.encrypt_bytes(
            bad_plan_schema,
            table="conversations.plan_versions.payload",
            row_key=plan_row_key,
            client_id="alice",
        )
        with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as db:
            db.execute(
                """
                UPDATE plan_versions
                SET payload = %s
                WHERE client_id = 'alice' AND plan_id = 'p-corrupt-env' AND version = 1
                """,
                (enc_bad_plan_schema,),
            )
        with pytest.raises(PrivacyStorageError) as plan_schema_exc:
            goals.get_plan_version("alice", "p-corrupt-env", 1)
        _assert_sanitized_chain(plan_schema_exc.value)


@pytest.mark.parametrize(
    "malicious_json",
    [
        pytest.param(b'{"v":' + b"9" * 4301 + b"}", id="int_max_str_digits_value_error"),
        pytest.param((b"[" * 1200) + b"0" + (b"]" * 1200), id="deep_nested_recursion_error"),
    ],
)
def test_decrypted_envelope_json_dos_errors_wrapped_without_chain(malicious_json: bytes) -> None:
    """Проверяет перехват ValueError (4301-значное целое) и RecursionError (1200 уровней вложенности) в JSON (B7)."""
    cipher = _make_cipher()

    def _assert_clean_privacy_error(exc: BaseException) -> None:
        assert isinstance(exc, PrivacyStorageError)
        assert exc.__cause__ is None
        assert exc.__context__ is None

    with (
        PostgresMemoryStore(state_cipher=cipher) as mem,
        PostgresGoalStore(state_cipher=cipher) as goals,
    ):
        # 1a. Память (payload): подмена зашифрованного payload с корректным AAD.
        rec_payload = mem.put_memory(
            "alice",
            scope=MemoryScope.SHARED,
            kind=MemoryKind.GENERAL,
            content={"data": {"k": "v"}},
            provenance=_prov(),
            memory_id="mem-dos-payload",
        )
        mem_payload_row_key = sha256(
            json.dumps(
                [MemoryScope.SHARED.value, None, None, rec_payload.memory_id],
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        enc_mem_payload = cipher.encrypt_bytes(
            malicious_json,
            table="conversations.memory_entries.payload",
            row_key=mem_payload_row_key,
            client_id="alice",
        )
        with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as db:
            db.execute(
                "UPDATE memory_entries SET payload = %s WHERE client_id = 'alice' AND memory_id = %s",
                (enc_mem_payload, rec_payload.memory_id),
            )
        with pytest.raises(PrivacyStorageError) as mem_payload_exc:
            mem.get_memory("alice", rec_payload.memory_id)
        _assert_clean_privacy_error(mem_payload_exc.value)

        # 1b. Память (provenance): подмена зашифрованного provenance с корректным AAD.
        rec_prov = mem.put_memory(
            "alice",
            scope=MemoryScope.SHARED,
            kind=MemoryKind.GENERAL,
            content={"data": {"k": "v"}},
            provenance=_prov(),
            memory_id="mem-dos-prov",
        )
        mem_prov_row_key = sha256(
            json.dumps(
                [MemoryScope.SHARED.value, None, None, rec_prov.memory_id],
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        enc_mem_prov = cipher.encrypt_bytes(
            malicious_json,
            table="conversations.memory_entries.provenance",
            row_key=mem_prov_row_key,
            client_id="alice",
        )
        with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as db:
            db.execute(
                "UPDATE memory_entries SET provenance = %s WHERE client_id = 'alice' AND memory_id = %s",
                (enc_mem_prov, rec_prov.memory_id),
            )
        with pytest.raises(PrivacyStorageError) as mem_prov_exc:
            mem.get_memory("alice", rec_prov.memory_id)
        _assert_clean_privacy_error(mem_prov_exc.value)

        # 2. Цель: подмена зашифрованного payload цели с корректным AAD.
        goals.create_goal("alice", "g-dos-env", GoalPayload(title="Цель для DoS JSON"))
        goal_row_key = sha256(
            json.dumps(["g-dos-env"], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        enc_goal = cipher.encrypt_bytes(
            malicious_json,
            table="conversations.goals.payload",
            row_key=goal_row_key,
            client_id="alice",
        )
        with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as db:
            db.execute(
                "UPDATE goals SET payload = %s WHERE client_id = 'alice' AND goal_id = 'g-dos-env'",
                (enc_goal,),
            )
        with pytest.raises(PrivacyStorageError) as goal_exc:
            goals.get_goal("alice", "g-dos-env")
        _assert_clean_privacy_error(goal_exc.value)

        # 3. План: подмена зашифрованного payload версии плана с корректным AAD.
        goals.create_goal("alice", "g-dos-plan", GoalPayload(title="Цель для DoS плана"))
        goals.create_plan_version("alice", "p-dos-env", "g-dos-plan", PlanVersionPayload(summary="v1"))
        plan_row_key = sha256(
            json.dumps(["p-dos-env", 1, "g-dos-plan"], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        enc_plan = cipher.encrypt_bytes(
            malicious_json,
            table="conversations.plan_versions.payload",
            row_key=plan_row_key,
            client_id="alice",
        )
        with closing(postgres.open_postgres(postgres.state_locator(), require_core=True)) as db:
            db.execute(
                """
                UPDATE plan_versions
                SET payload = %s
                WHERE client_id = 'alice' AND plan_id = 'p-dos-env' AND version = 1
                """,
                (enc_plan,),
            )
        with pytest.raises(PrivacyStorageError) as plan_exc:
            goals.get_plan_version("alice", "p-dos-env", 1)
        _assert_clean_privacy_error(plan_exc.value)
