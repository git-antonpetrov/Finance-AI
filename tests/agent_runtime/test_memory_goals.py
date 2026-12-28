"""Интеграционные тесты долговременной памяти, целей и истории планов на PostgreSQL 15 (схема v3)."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from hashlib import sha256
from pathlib import Path
import threading

from langgraph.store.base import GetOp, ListNamespacesOp, MatchCondition, PutOp, SearchOp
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
    GoalRiskConstraints,
    GoalStatus,
    GoalValidationError,
    PlanHistoryIntegrityError,
    PlanVersionConflictError,
    PlanVersionPayload,
    PostgresGoalStore,
    ProposedSubgoal,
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
        db.execute("DELETE FROM schema_migrations WHERE version = 3")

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
