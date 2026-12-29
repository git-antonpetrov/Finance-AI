"""Проверяет прогнозирование, оптимизацию стратегий, оценку знаний и сценарии всех шести доменов."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
import json
from typing import Any

import pytest

from src.agent_runtime.agents.analytics.engine import DomainDataset
from src.agent_runtime.agents.analytics.forecast import (
    CashFlowObservation,
    ForecastRequest,
    build_cashflow_forecast,
    forecast_from_snapshots,
)
from src.agent_runtime.agents.analytics.graph import evaluate_analytics_scenario
from src.agent_runtime.agents.banking.graph import evaluate_banking_scenario
from src.agent_runtime.agents.digital_ruble.graph import evaluate_digital_ruble_scenario
from src.agent_runtime.agents.investments.graph import evaluate_investments_scenario
from src.agent_runtime.agents.knowledge.evidence import (
    check_freshness,
    conflicts,
    detect_source_conflicts,
    score_provenance,
)
from src.agent_runtime.agents.knowledge.graph import KnowledgeAgent, evaluate_knowledge_scenario
from src.agent_runtime.agents.knowledge.rag.reporting import (
    PendingKnowledgeGapStore,
    classify_non_law_gap_category,
    get_default_gap_store,
    match_fixed_topic,
    reset_default_gap_store,
    sanitize_legacy_report_metrics,
)
from src.agent_runtime.agents.strategies.graph import evaluate_strategy_scenario, optimize_plan
from src.agent_runtime.agents.strategies.optimizer import (
    AllocationBucket,
    FinancialGoalTarget,
    OptimizationConstraints,
    OptimizationRequest,
    optimize_financial_plan,
    validate_plan_alternative,
)
from src.agent_runtime.agents.supervisor.planning import Task, TaskResult
from src.agent_runtime.privacy.store import StateCipher
from src.common.wire.rag import SUBGRAPHS, TOPICS
from tests.agent_runtime.test_agent_runtime_knowledge import OfflineGateway

_AS_OF = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)


def _sample_observations() -> list[CashFlowObservation]:
    """Возвращает фиксированный ряд наблюдений с выраженным отклонением в одном периоде."""
    return [
        CashFlowObservation("2026-09", Decimal("100000.00"), Decimal("70000.00"), _AS_OF - timedelta(days=90)),
        CashFlowObservation("2026-10", Decimal("100000.00"), Decimal("70000.00"), _AS_OF - timedelta(days=60)),
        CashFlowObservation("2026-11", Decimal("100000.00"), Decimal("70000.00"), _AS_OF - timedelta(days=30)),
        CashFlowObservation("2026-12", Decimal("100000.00"), Decimal("130000.00"), _AS_OF - timedelta(hours=2)),
    ]


def _sample_buckets() -> list[AllocationBucket]:
    """Возвращает фиксированный набор корзин размещения с разными риском и ликвидностью."""
    return [
        AllocationBucket(
            bucket_id="cash_reserve",
            label="Накопительный счёт",
            expected_annual_return=Decimal("0.0800"),
            risk_score=Decimal("0.0500"),
            liquidity_days=0,
            current_allocation=Decimal("200000.00"),
            is_liquid=True,
        ),
        AllocationBucket(
            bucket_id="short_bonds",
            label="Короткие ОФЗ",
            expected_annual_return=Decimal("0.1400"),
            risk_score=Decimal("0.2000"),
            liquidity_days=2,
            current_allocation=Decimal("200000.00"),
            is_liquid=False,
        ),
        AllocationBucket(
            bucket_id="equity_index",
            label="Индекс акций",
            expected_annual_return=Decimal("0.2200"),
            risk_score=Decimal("0.7500"),
            liquidity_days=3,
            current_allocation=Decimal("100000.00"),
            is_liquid=False,
        ),
    ]


# ---------------------------------------------------------------------------
# 1. Analytics Forecasting
# ---------------------------------------------------------------------------


def test_forecast_deterministic_shortfall_anomalies_and_confidence() -> None:
    """Проверяет детерминированный прогноз, выявление кассового разрыва, аномалий и полноты."""
    request = ForecastRequest(
        client_id="alice",
        currency="RUB",
        current_balance=Decimal("50000.00"),
        observations=_sample_observations(),
        horizon_periods=3,
        expected_observations=4,
        liquidity_floor=Decimal("40000.00"),
        planned_obligations={2: Decimal("60000.00")},
        as_of=_AS_OF,
        max_freshness_hours=24,
    )
    first = build_cashflow_forecast(request)
    second = build_cashflow_forecast(request)

    assert first == second
    assert first.status == "forecast_ready"
    assert first.freshness_status == "fresh"
    assert first.completeness_status == "complete"
    assert first.completeness_ratio == Decimal("1.0000")
    assert Decimal("0.0000") < first.confidence_score <= Decimal("1.0000")
    # Средний чистый поток: (30000 + 30000 + 30000 - 30000) / 4 = 15000.00
    assert first.baseline_net_flow == Decimal("15000.00")
    # Период 1: 50000 + 15000 = 65000; Период 2: 65000 + 15000 - 60000 = 20000 (< 40000 => дефицит 20000)
    assert first.shortfall_detected is True
    assert first.first_shortfall_period == 2
    assert first.max_shortfall_amount == Decimal("20000.00")
    assert len(first.anomalies) == 1
    assert first.anomalies[0].period_label == "2026-12"
    assert first.anomalies[0].direction == "drop"
    serialized = first.to_dict()
    assert serialized["points"][1]["projected_balance"] == "20000.00"
    assert serialized["points"][1]["shortfall_amount"] == "20000.00"


def test_forecast_rejects_float_and_abstains_on_insufficient_or_stale_data() -> None:
    """Проверяет запрет float, отказ при нехватке данных и снижение уверенности при устаревании."""
    with pytest.raises(ValueError, match="float"):
        CashFlowObservation("2026-12", 100.5, Decimal("50.00"), _AS_OF)  # type: ignore[arg-type]

    insufficient = build_cashflow_forecast(
        ForecastRequest(
            client_id="alice",
            currency="RUB",
            current_balance=Decimal("10000.00"),
            observations=[CashFlowObservation("2026-12", Decimal("5000.00"), Decimal("4000.00"), _AS_OF)],
            expected_observations=4,
            as_of=_AS_OF,
            min_observations=2,
        )
    )
    assert insufficient.status == "forecast_abstained"
    assert insufficient.completeness_status == "insufficient"
    assert insufficient.confidence_score == Decimal("0.0000")

    stale_obs = [
        CashFlowObservation("2026-08", Decimal("50000.00"), Decimal("40000.00"), _AS_OF - timedelta(days=90)),
        CashFlowObservation("2026-09", Decimal("50000.00"), Decimal("40000.00"), _AS_OF - timedelta(days=60)),
    ]
    stale = build_cashflow_forecast(
        ForecastRequest(
            client_id="alice",
            currency="RUB",
            current_balance=Decimal("50000.00"),
            observations=stale_obs,
            expected_observations=4,
            as_of=_AS_OF,
            max_freshness_hours=24,
        )
    )
    assert stale.status == "forecast_ready"
    assert stale.freshness_status == "stale"
    assert stale.completeness_status == "partial"
    assert stale.completeness_ratio == Decimal("0.5000")


def test_forecast_from_snapshots_extracts_exact_balances_and_flows() -> None:
    """Проверяет извлечение остатков и денежных потоков из сохранённых снимков."""
    snapshots = [
        {
            "captured_at": (_AS_OF - timedelta(days=30)).isoformat(),
            "connection_id": "bank-1",
            "payload": {
                "accounts": [{"client_id": "alice", "currency": "RUB", "balance": "120000.00"}],
                "transactions": [
                    {"client_id": "alice", "currency": "RUB", "amount": "80000.00", "direction": "in"},
                    {"client_id": "alice", "currency": "RUB", "amount": "50000.00", "direction": "out"},
                ],
            },
        },
        {
            "captured_at": (_AS_OF - timedelta(hours=3)).isoformat(),
            "connection_id": "bank-1",
            "payload": {
                "accounts": [{"client_id": "alice", "currency": "RUB", "balance": "150000.00"}],
                "transactions": [
                    {"client_id": "alice", "currency": "RUB", "amount": "80000.00", "direction": "in"},
                    {"client_id": "alice", "currency": "RUB", "amount": "60000.00", "direction": "out"},
                ],
            },
        },
    ]
    result = forecast_from_snapshots(snapshots, client_id="alice", currency="RUB", horizon_periods=2, as_of=_AS_OF)
    assert result.status == "forecast_ready"
    assert result.baseline_net_flow == Decimal("25000.00")
    assert result.points[0].projected_balance == Decimal("175000.00")
    assert result.points[1].projected_balance == Decimal("200000.00")


# ---------------------------------------------------------------------------
# 2. Strategies Optimization & Independent Validation
# ---------------------------------------------------------------------------


def test_optimizer_always_includes_no_action_and_validates_independently() -> None:
    """Проверяет обязательное присутствие ``no_action``, ранжирование и независимую валидацию."""
    request = OptimizationRequest(
        client_id="alice",
        currency="RUB",
        total_capital=Decimal("500000.00"),
        buckets=_sample_buckets(),
        goals=[
            FinancialGoalTarget(
                goal_id="emergency_topup",
                label="Подушка безопасности",
                target_amount=Decimal("250000.00"),
                current_amount=Decimal("100000.00"),
                deadline_months=6,
                priority=90,
                mandatory=True,
            ),
        ],
        constraints=OptimizationConstraints(
            min_liquidity_reserve=Decimal("150000.00"),
            max_portfolio_risk=Decimal("0.3000"),
            horizon_months=12,
            max_single_bucket_share=Decimal("0.7000"),
            require_mandatory_goals_funded=True,
        ),
        as_of=_AS_OF,
    )
    result = optimize_plan(request)
    assert result.status == "optimized"
    alt_ids = [alt.alternative_id for alt in result.alternatives]
    assert "no_action" in alt_ids
    assert result.recommended_alternative_id is not None

    # Каждый допустимый вариант проходит независимую перепроверку без нарушений.
    for alt in result.alternatives:
        rechecked = validate_plan_alternative(request, alt.allocations, alt.goal_allocations)
        assert rechecked == alt.validation
        if alt.rank is not None:
            assert rechecked.is_feasible is True
            assert rechecked.total_allocated == Decimal("500000.00")
            assert rechecked.liquid_reserve >= Decimal("150000.00")
            assert rechecked.weighted_risk <= Decimal("0.3000")


def test_optimizer_abstains_on_infeasible_constraints_instead_of_fabricating() -> None:
    """Проверяет явный отказ при невыполнимых ограничениях ликвидности и риска."""
    impossible_request = OptimizationRequest(
        client_id="alice",
        currency="RUB",
        total_capital=Decimal("100000.00"),
        buckets=_sample_buckets(),
        goals=[
            FinancialGoalTarget(
                goal_id="house_downpayment",
                label="Первый взнос",
                target_amount=Decimal("500000.00"),
                deadline_months=24,
                mandatory=True,
            )
        ],
        constraints=OptimizationConstraints(
            min_liquidity_reserve=Decimal("150000.00"),  # больше совокупного капитала!
            max_portfolio_risk=Decimal("0.0100"),  # ниже минимального риска всех корзин!
            horizon_months=12,
            require_mandatory_goals_funded=True,
        ),
        as_of=_AS_OF,
    )
    result = optimize_financial_plan(impossible_request)
    assert result.status == "infeasible"
    assert result.recommended_alternative_id is None
    assert any(alt.alternative_id == "no_action" for alt in result.alternatives)
    assert all(not alt.validation.is_feasible for alt in result.alternatives)
    violation_codes = {
        v.code for alt in result.alternatives for v in alt.validation.violations
    }
    assert {"liquidity_floor", "risk_limit", "goal_horizon_mismatch", "mandatory_goal_unfunded"} <= violation_codes


def test_independent_validator_catches_crafted_violations() -> None:
    """Проверяет, что независимый валидатор отклоняет искусственно нарушенные планы."""
    request = OptimizationRequest(
        client_id="alice",
        total_capital=Decimal("300000.00"),
        buckets=_sample_buckets(),
        constraints=OptimizationConstraints(
            min_liquidity_reserve=Decimal("100000.00"),
            max_portfolio_risk=Decimal("0.2500"),
            max_single_bucket_share=Decimal("0.6000"),
        ),
    )
    bad_alloc = {
        "cash_reserve": Decimal("50000.00"),  # нарушает liquidity_floor
        "short_bonds": Decimal("0.00"),
        "equity_index": Decimal("250000.00"),  # нарушает risk_limit и concentration_limit
    }
    report = validate_plan_alternative(request, bad_alloc)
    assert report.is_feasible is False
    codes = {v.code for v in report.violations}
    assert {"liquidity_floor", "risk_limit", "concentration_limit"} <= codes


# ---------------------------------------------------------------------------
# 3. Knowledge Evidence, Legacy 5-Name Payload, Fixed TOPICS & Encrypted Gaps
# ---------------------------------------------------------------------------


def test_knowledge_freshness_conflicts_and_provenance_scoring() -> None:
    """Проверяет свежесть редакций, обнаружение конфликтов и оценку происхождения свидетельств."""
    facts = [
        {
            "origin": "rag",
            "source_url": "https://rag.test/doc1",
            "document_id": "doc-1",
            "version": "v1",
            "locator": "ст. 12",
            "revision_date": "2026-11-01",
            "quote": "Комиссия составляет 5 процентов.",
        },
        {
            "origin": "web",
            "source_url": "https://web.test/news1",
            "revision_date": "2024-01-10",
            "quote": "Комиссия составляет 10 процентов.",
        },
    ]
    freshness = check_freshness(facts, as_of=date(2026, 12, 15), max_age_days=365)
    assert freshness["status"] == "partial"
    assert freshness["fresh_count"] == 1
    assert freshness["stale_count"] == 1
    assert freshness["stale_sources"] == ["https://web.test/news1"]

    conflict_pairs = conflicts(facts)
    assert conflict_pairs == [["https://rag.test/doc1", "https://web.test/news1"]]
    detailed = detect_source_conflicts(facts)
    assert len(detailed) == 1 and detailed[0]["reason"] == "numeric_conflict"

    provenance = score_provenance(facts, contradictions=conflict_pairs, as_of=date(2026, 12, 15))
    assert provenance["grade"] == "insufficient"
    assert provenance["conflict_count"] == 1


def test_legacy_five_name_rag_reporting_excludes_strategies() -> None:
    """Проверяет сохранение 5-имённого контракта ``RagReportingClient`` и изоляцию ``strategies``."""
    raw_list_metrics: dict[str, Any] = {
        "healthy": True,
        "subgraphs": [
            {"name": name, "completed": 1} for name in (*SUBGRAPHS, "strategies", "unknown_extra")
        ],
        "strategies": {"internal_only": 7},
    }
    sanitized_list = sanitize_legacy_report_metrics(raw_list_metrics)
    assert "strategies" not in sanitized_list
    assert [item["name"] for item in sanitized_list["subgraphs"]] == list(SUBGRAPHS)
    assert len(sanitized_list["subgraphs"]) == 5

    raw_dict_metrics = {
        "subgraphs": {name: 2 for name in (*SUBGRAPHS, "strategies")},
    }
    sanitized_dict = sanitize_legacy_report_metrics(raw_dict_metrics)
    assert tuple(sanitized_dict["subgraphs"].keys()) == SUBGRAPHS
    assert "strategies" not in sanitized_dict["subgraphs"]


def test_fixed_topics_and_encrypted_deduplicated_sanitized_knowledge_gaps() -> None:
    """Проверяет фиксированные ``TOPICS`` и зашифрованную дедупликацию пробелов без сырых запросов и ПДн."""
    assert match_fixed_topic("Расскажи про 115-ФЗ для моего счёта") == "115-ФЗ"
    assert match_fixed_topic("Какие тарифы на перевод по карте у Иванова +79991234567?") is None
    assert classify_non_law_gap_category("Какие комиссии по СБП?") == "banking_tariff"
    assert all(match_fixed_topic(f"Норма {topic}") == topic for topic in TOPICS)

    cipher = StateCipher(b"0" * 32)
    gap_store = PendingKnowledgeGapStore(cipher=cipher)

    pii_query_1 = "Какая комиссия за перевод по карте 4276 1234 5678 9012 для Иван Иванов?"
    pii_query_2 = "Уточни лимит и комиссию СБП для test.user@example.com"
    law_query = "Какие требования 152-ФЗ к персональным данным?"

    law_outcome = gap_store.record_gap(law_query, owner_scope="alice", now=_AS_OF)
    assert law_outcome["kind"] == "law_topic" and law_outcome["topic"] == "152-ФЗ"
    assert law_outcome["queued"] is False

    first = gap_store.record_gap(pii_query_1, owner_scope="alice", now=_AS_OF)
    second = gap_store.record_gap(pii_query_2, owner_scope="alice", now=_AS_OF + timedelta(minutes=5))
    assert first["kind"] == "non_law_gap" and first["deduplicated"] is False
    assert second["kind"] == "non_law_gap" and second["deduplicated"] is True
    assert second["gap_key"] == first["gap_key"]
    assert second["occurrence_count"] == 2

    raw_ciphertexts = gap_store.raw_encrypted_records(owner_scope="alice")
    assert len(raw_ciphertexts) == 1
    token = next(iter(raw_ciphertexts.values()))
    assert token.startswith("PENC1:")
    for forbidden in ("4276", "Иван", "example.com", "комиссия", "перевод"):
        assert forbidden not in token

    decrypted = gap_store.list_pending_gaps(owner_scope="alice")
    assert len(decrypted) == 1
    serialized_decrypted = json.dumps(decrypted[0], ensure_ascii=False)
    assert decrypted[0]["category"] == "banking_tariff"
    assert decrypted[0]["occurrence_count"] == 2
    for forbidden in ("4276", "Иван", "example.com", "комиссия", "перевод"):
        assert forbidden not in serialized_decrypted

    # Проверка интеграции с KnowledgeAgent при пустой выдаче RAG.
    gateway = OfflineGateway(owner="alice")
    gateway.empty = "rag_search"
    suggested: list[str] = []
    agent = KnowledgeAgent(gateway, "alice", suggest_topic=suggested.append, gap_store=gap_store)
    report = agent.run("Как рассчитать купон по облигациям?", "RAG_ONLY")
    assert not report["sufficient"]
    assert "provenance" in report and "freshness" in report
    pending = gap_store.list_pending_gaps(owner_scope="alice")
    assert any(item["category"] == "investment_instrument" for item in pending)


# ---------------------------------------------------------------------------
# 4. Six-Domain Scenario Coverage (valid, unsupported, unavailable, stale, conflict)
# ---------------------------------------------------------------------------


def test_six_domains_happy_path_over_fixed_datasets() -> None:
    """Проверяет штатные сценарии всех шести доменов по фиксированным данным без побочных эффектов."""
    bank_res = evaluate_banking_scenario(
        "liquidity_check",
        {
            "snapshot_at": (_AS_OF - timedelta(hours=1)).isoformat(),
            "accounts": [
                {"account_id": "acc-1", "currency": "RUB", "balance": "120000.00", "status": "active"},
                {"account_id": "acc-2", "currency": "RUB", "balance": "30000.00", "status": "blocked"},
            ],
        },
        as_of=_AS_OF,
        liquidity_floor=Decimal("100000.00"),
    )
    assert bank_res["status"] == "verified"
    assert bank_res["data"]["liquidity_check"]["meets_floor"] is True
    assert bank_res["data"]["available_by_currency"]["RUB"] == "120000.00"

    invest_res = evaluate_investments_scenario(
        "concentration_check",
        {
            "snapshot_at": (_AS_OF - timedelta(hours=2)).isoformat(),
            "positions": [
                {
                    "instrument_id": "OFZ-26238",
                    "asset_class": "bonds",
                    "currency": "RUB",
                    "market_value": "300000.00",
                    "expected_annual_yield": "0.1400",
                },
                {
                    "instrument_id": "SBER",
                    "asset_class": "equities",
                    "currency": "RUB",
                    "market_value": "200000.00",
                    "expected_annual_yield": "0.1800",
                },
            ],
        },
        as_of=_AS_OF,
        max_concentration_share=Decimal("0.5000"),
    )
    assert invest_res["status"] == "verified"
    assert invest_res["data"]["total_market_value"] == "500000.00"
    assert len(invest_res["data"]["concentration_breaches"]) == 1
    assert invest_res["data"]["concentration_breaches"][0]["instrument_id"] == "OFZ-26238"

    digital_res = evaluate_digital_ruble_scenario(
        "contract_collateral_check",
        {
            "snapshot_at": (_AS_OF - timedelta(hours=1)).isoformat(),
            "wallet": {"wallet_id": "w-1", "balance": "90000.00"},
            "smart_contracts": [{"contract_id": "sc-1", "status": "active", "locked_amount": "25000.00"}],
        },
        as_of=_AS_OF,
        proposed_collateral=Decimal("50000.00"),
    )
    assert digital_res["status"] == "verified"
    assert digital_res["data"]["free_balance"] == "65000.00"
    assert digital_res["data"]["collateral_sufficient"] is True

    analytics_res = evaluate_analytics_scenario(
        "summary",
        client_id="alice",
        datasets={
            "bank": DomainDataset(
                source="bank",
                status="fresh",
                snapshot_at=_AS_OF.isoformat(),
                payload={"accounts": [{"currency": "RUB", "balance": "75000.00", "status": "active"}]},
            )
        },
        require_fresh=True,
    )
    assert analytics_res["status"] == "verified"
    assert analytics_res["data"]["totals_by_currency"]["RUB"]["total"] == "75000.00"

    knowledge_res = evaluate_knowledge_scenario(
        "verify_claim",
        [
            {
                "origin": "rag",
                "source_url": "https://rag.test/doc",
                "document_id": "d1",
                "version": "v1",
                "locator": "ст. 1",
                "revision_date": "2026-10-01",
                "quote": "Лимит перевода составляет 100000 рублей.",
            }
        ],
        as_of=_AS_OF.date(),
    )
    assert knowledge_res["status"] == "verified"
    assert knowledge_res["provenance"]["grade"] == "high"

    strat_res = evaluate_strategy_scenario(
        "compare",
        task=Task(
            id="strategies",
            agent="strategies",
            priority=10,
            depends_on=["bank", "invest"],
            evidence_key="cmp",
        ),
        inputs=[
            TaskResult(id="bank", agent="bank", evidence_key="b", depends_on=[], status="verified",
                       evidence={"balance": "100.00"}, source="bank.read"),
            TaskResult(id="invest", agent="invest", evidence_key="i", depends_on=[], status="verified",
                       evidence={"balance": "200.00"}, source="invest.read"),
        ],
    )
    assert strat_res["status"] == "verified"
    assert strat_res["data"]["evidence"]["different_fields"] == ["balance"]


def test_six_domains_handle_unsupported_unavailable_stale_and_conflicts() -> None:
    """Проверяет явный отказ и обнаружение конфликтов по всем шести доменам."""
    # 1. Unsupported intents
    assert evaluate_banking_scenario("execute_transfer", {})["reason"] == "unsupported_intent"
    assert evaluate_investments_scenario("place_order", {})["reason"] == "unsupported_intent"
    assert evaluate_digital_ruble_scenario("activate_contract", {})["reason"] == "unsupported_intent"
    assert evaluate_analytics_scenario("delete_history", client_id="alice")["reason"] == "unsupported_intent"
    assert evaluate_knowledge_scenario("publish_law", [])["reason"] == "unsupported_intent"
    assert evaluate_strategy_scenario("auto_trade")["reason"] == "unsupported_intent"

    # 2. Unavailable tools/providers
    assert evaluate_banking_scenario("balance_summary", None, tool_available=False)["reason"] == "tool_unavailable"
    assert evaluate_investments_scenario("portfolio_summary", None, tool_available=False)["reason"] == (
        "tool_unavailable"
    )
    assert evaluate_digital_ruble_scenario("wallet_summary", None, tool_available=False)["reason"] == (
        "tool_unavailable"
    )
    assert evaluate_analytics_scenario("forecast", client_id="alice", tool_available=False)["reason"] == (
        "tool_unavailable"
    )
    assert evaluate_knowledge_scenario("verify_claim", None, tool_available=False)["reason"] == "tool_unavailable"
    assert evaluate_strategy_scenario("optimize", tool_available=False)["reason"] == "tool_unavailable"

    # 3. Stale data abstention
    stale_ts = (_AS_OF - timedelta(days=5)).isoformat()
    assert evaluate_banking_scenario(
        "balance_summary", {"snapshot_at": stale_ts, "accounts": []}, as_of=_AS_OF, require_fresh=True
    )["reason"] == "stale_data"
    assert evaluate_investments_scenario(
        "portfolio_summary", {"snapshot_at": stale_ts, "positions": []}, as_of=_AS_OF, require_fresh=True
    )["reason"] == "stale_data"
    assert evaluate_digital_ruble_scenario(
        "wallet_summary", {"snapshot_at": stale_ts, "wallet": {"balance": "10.00"}}, as_of=_AS_OF, require_fresh=True
    )["reason"] == "stale_data"
    assert evaluate_knowledge_scenario(
        "check_freshness",
        [{"origin": "rag", "source_url": "https://rag.test/old", "revision_date": "2020-01-01", "quote": "Старый."}],
        as_of=_AS_OF.date(),
        require_fresh=True,
    )["reason"] == "stale_data"
    assert evaluate_strategy_scenario("optimize", upstream_stale=True)["reason"] == "stale_data"

    # 4. Conflicting sources
    bank_conflict = evaluate_banking_scenario(
        "balance_summary",
        {
            "snapshot_at": _AS_OF.isoformat(),
            "accounts": [
                {"account_id": "acc-1", "balance": "100.00", "source": "api-1"},
                {"account_id": "acc-1", "balance": "150.00", "source": "api-2"},
            ],
        },
        as_of=_AS_OF,
    )
    assert bank_conflict["status"] == "conflict"

    invest_conflict = evaluate_investments_scenario(
        "portfolio_summary",
        {
            "snapshot_at": _AS_OF.isoformat(),
            "positions": [
                {"instrument_id": "SBER", "market_value": "1000.00", "source": "broker-a"},
                {"instrument_id": "SBER", "market_value": "1200.00", "source": "broker-b"},
            ],
        },
        as_of=_AS_OF,
    )
    assert invest_conflict["status"] == "conflict"

    digital_conflict = evaluate_digital_ruble_scenario(
        "wallet_summary",
        {
            "snapshot_at": _AS_OF.isoformat(),
            "wallets": [
                {"wallet_id": "w-1", "balance": "500.00", "source": "node-1"},
                {"wallet_id": "w-1", "balance": "600.00", "source": "node-2"},
            ],
        },
        as_of=_AS_OF,
    )
    assert digital_conflict["status"] == "conflict"

    knowledge_conflict = evaluate_knowledge_scenario(
        "detect_conflicts",
        [
            {"origin": "rag", "source_url": "https://a.test", "revision_date": "2026-12-01", "quote": "Срок 5 дней."},
            {"origin": "web", "source_url": "https://b.test", "revision_date": "2026-12-01", "quote": "Срок 9 дней."},
        ],
        as_of=_AS_OF.date(),
    )
    assert knowledge_conflict["status"] == "conflict"

    strategy_conflict = evaluate_strategy_scenario("optimize", upstream_conflict=True)
    assert strategy_conflict["status"] == "conflict"


# ---------------------------------------------------------------------------
# 5. QA1 Rework Regression Tests (Findings 1–10)
# ---------------------------------------------------------------------------


def test_optimizer_exact_unrounded_risk_and_ranking_boundaries() -> None:
    """Проверяет отсутствие преждевременного округления в ограничениях и ранжировании (Finding 1)."""
    borderline_bucket = AllocationBucket(
        bucket_id="borderline",
        label="Пограничная корзина",
        expected_annual_return=Decimal("0.1200"),
        risk_score=Decimal("0.50004"),
        liquidity_days=0,
        current_allocation=Decimal("100000.00"),
        is_liquid=True,
    )
    request = OptimizationRequest(
        client_id="alice",
        total_capital=Decimal("100000.00"),
        buckets=[borderline_bucket],
        constraints=OptimizationConstraints(
            min_liquidity_reserve=Decimal("0.00"),
            max_portfolio_risk=Decimal("0.5000"),
        ),
        as_of=_AS_OF,
    )
    report = validate_plan_alternative(request, {"borderline": Decimal("100000.00")})
    assert report.is_feasible is False
    risk_violations = [v for v in report.violations if v.code == "risk_limit"]
    assert len(risk_violations) == 1
    assert Decimal(risk_violations[0].actual) > Decimal("0.5000")

    opt = optimize_financial_plan(request)
    assert opt.status == "infeasible"
    assert opt.recommended_alternative_id is None


def test_optimizer_rejects_inaccessible_capital_for_mandatory_goal_deadlines() -> None:
    """Проверяет ликвидность корзин к срокам целей, резерв и конкурирующие ранние цели (Finding 2)."""
    buckets = [
        AllocationBucket(
            bucket_id="cash",
            label="Наличные",
            expected_annual_return=Decimal("0.0500"),
            risk_score=Decimal("0.0100"),
            liquidity_days=0,
            max_allocation=Decimal("20000.00"),
            current_allocation=Decimal("20000.00"),
            is_liquid=True,
        ),
        AllocationBucket(
            bucket_id="locked_year",
            label="Годовой депозит",
            expected_annual_return=Decimal("0.1600"),
            risk_score=Decimal("0.1000"),
            liquidity_days=365,
            current_allocation=Decimal("80000.00"),
            is_liquid=False,
        ),
    ]
    request = OptimizationRequest(
        client_id="alice",
        total_capital=Decimal("100000.00"),
        buckets=buckets,
        goals=[
            FinancialGoalTarget(
                goal_id="urgent_1m",
                label="Срочный платёж через 1 мес.",
                target_amount=Decimal("50000.00"),
                deadline_months=1,
                priority=100,
                mandatory=True,
            ),
        ],
        constraints=OptimizationConstraints(
            min_liquidity_reserve=Decimal("20000.00"),
            max_portfolio_risk=Decimal("0.5000"),
            horizon_months=12,
            require_mandatory_goals_funded=True,
        ),
        as_of=_AS_OF,
    )
    opt = optimize_financial_plan(request)
    assert opt.status == "infeasible"
    assert opt.recommended_alternative_id is None

    # Поддельный план, пытающийся профинансировать 1-месячную цель из 365-дневного депозита, отклоняется.
    crafted = validate_plan_alternative(
        request,
        {"cash": Decimal("20000.00"), "locked_year": Decimal("80000.00")},
        {"urgent_1m": Decimal("50000.00")},
    )
    assert crafted.is_feasible is False
    assert "goal_liquidity_mismatch" in {v.code for v in crafted.violations}

    # Проверка конкурирующих ранних целей: к 1 мес. доступно 40k сверх резерва 20k, но целям назначено 50k.
    competing_req = OptimizationRequest(
        client_id="alice",
        total_capital=Decimal("100000.00"),
        buckets=[
            AllocationBucket(
                bucket_id="cash",
                label="Наличные",
                expected_annual_return=Decimal("0.0500"),
                risk_score=Decimal("0.0100"),
                liquidity_days=0,
                is_liquid=True,
            ),
            AllocationBucket(
                bucket_id="bond_90d",
                label="Облигация 90 дн.",
                expected_annual_return=Decimal("0.1200"),
                risk_score=Decimal("0.1000"),
                liquidity_days=90,
                is_liquid=False,
            ),
        ],
        goals=[
            FinancialGoalTarget("g1", "Цель 1", Decimal("30000.00"), deadline_months=1, mandatory=True),
            FinancialGoalTarget("g2", "Цель 2", Decimal("20000.00"), deadline_months=1, mandatory=True),
        ],
        constraints=OptimizationConstraints(
            min_liquidity_reserve=Decimal("20000.00"),
            max_portfolio_risk=Decimal("0.5000"),
            require_mandatory_goals_funded=True,
        ),
        as_of=_AS_OF,
    )
    competing_check = validate_plan_alternative(
        competing_req,
        {"cash": Decimal("60000.00"), "bond_90d": Decimal("40000.00")},
        {"g1": Decimal("30000.00"), "g2": Decimal("20000.00")},
    )
    assert competing_check.is_feasible is False
    assert "goal_liquidity_mismatch" in {v.code for v in competing_check.violations}


def test_independent_validator_rejects_spending_protected_reserve_on_goals() -> None:
    """Проверяет запрет расходования защищённого резерва в ``validate_plan_alternative`` (Finding 3)."""
    request = OptimizationRequest(
        client_id="alice",
        total_capital=Decimal("100.00"),
        buckets=[
            AllocationBucket(
                bucket_id="cash",
                label="Ликвидный счёт",
                expected_annual_return=Decimal("0.0500"),
                risk_score=Decimal("0.0100"),
                liquidity_days=0,
                current_allocation=Decimal("100.00"),
                is_liquid=True,
            ),
        ],
        goals=[
            FinancialGoalTarget(
                goal_id="goal_1",
                label="Цель на 100",
                target_amount=Decimal("100.00"),
                deadline_months=3,
                mandatory=False,
            ),
        ],
        constraints=OptimizationConstraints(
            min_liquidity_reserve=Decimal("80.00"),
            max_portfolio_risk=Decimal("0.5000"),
        ),
        as_of=_AS_OF,
    )
    crafted = validate_plan_alternative(
        request,
        {"cash": Decimal("100.00")},
        {"goal_1": Decimal("100.00")},
    )
    assert crafted.is_feasible is False
    assert "goal_over_allocation" in {v.code for v in crafted.violations}

    valid = validate_plan_alternative(
        request,
        {"cash": Decimal("100.00")},
        {"goal_1": Decimal("20.00")},
    )
    assert valid.is_feasible is True


def test_optimizer_no_action_never_invents_allocation_when_current_is_zero() -> None:
    """Проверяет, что ``no_action`` не придумывает размещение при нулевых текущих остатках (Finding 9)."""
    buckets = [
        AllocationBucket(
            bucket_id="equity",
            label="Акции",
            expected_annual_return=Decimal("0.2000"),
            risk_score=Decimal("0.7000"),
            liquidity_days=3,
            current_allocation=Decimal("0.00"),
            is_liquid=False,
        ),
        AllocationBucket(
            bucket_id="cash",
            label="Наличные",
            expected_annual_return=Decimal("0.0500"),
            risk_score=Decimal("0.0500"),
            liquidity_days=0,
            current_allocation=Decimal("0.00"),
            is_liquid=True,
        ),
    ]
    request = OptimizationRequest(
        client_id="alice",
        total_capital=Decimal("100000.00"),
        buckets=buckets,
        constraints=OptimizationConstraints(
            min_liquidity_reserve=Decimal("20000.00"),
            max_portfolio_risk=Decimal("0.5000"),
        ),
        as_of=_AS_OF,
    )
    result = optimize_financial_plan(request)
    no_action = next(alt for alt in result.alternatives if alt.alternative_id == "no_action")
    assert no_action.allocations == {"equity": Decimal("0.00"), "cash": Decimal("0.00")}
    assert no_action.validation.is_feasible is False
    assert "budget_conservation" in {v.code for v in no_action.validation.violations}


def test_forecast_reconciles_multi_connection_balances_and_excludes_failed_txs() -> None:
    """Проверяет независимое суммирование остатков, исключение неуспешных операций и дедупликацию (Finding 4)."""
    t1 = (_AS_OF - timedelta(days=30)).isoformat()
    t2 = (_AS_OF - timedelta(hours=2)).isoformat()
    snap_conn1_old = {
        "captured_at": t1,
        "connection_id": "bank-1",
        "payload": {
            "accounts": [{"account_id": "a1", "client_id": "alice", "currency": "RUB", "balance": "80.00"}],
            "transactions": [
                {"id": "tx-1", "client_id": "alice", "currency": "RUB", "amount": "50.00", "direction": "in", "status": "completed", "date": "2026-11-15"},
                {"id": "tx-fail-1", "client_id": "alice", "currency": "RUB", "amount": "999.00", "direction": "out", "status": "failed", "date": "2026-11-15"},
                {"id": "tx-cancel-1", "client_id": "alice", "currency": "RUB", "amount": "500.00", "direction": "out", "status": "cancelled", "date": "2026-11-15"},
                {"id": "tx-reject-1", "client_id": "alice", "currency": "RUB", "amount": "300.00", "direction": "out", "status": "rejected", "date": "2026-11-15"},
            ],
        },
    }
    snap_conn1_new = {
        "captured_at": t2,
        "connection_id": "bank-1",
        "payload": {
            "accounts": [{"account_id": "a1", "client_id": "alice", "currency": "RUB", "balance": "100.00"}],
            "transactions": [
                # Перекрывающаяся история: tx-1 повторяется и не должен удваиваться!
                {"id": "tx-1", "client_id": "alice", "currency": "RUB", "amount": "50.00", "direction": "in", "status": "completed", "date": "2026-11-15"},
                {"id": "tx-2", "client_id": "alice", "currency": "RUB", "amount": "30.00", "direction": "in", "status": "completed", "date": "2026-12-15"},
            ],
        },
    }
    snap_conn2_new = {
        "captured_at": t2,
        "connection_id": "bank-2",
        "payload": {
            "accounts": [{"account_id": "a2", "client_id": "alice", "currency": "RUB", "balance": "200.00"}],
            "transactions": [
                {"id": "tx-3", "client_id": "alice", "currency": "RUB", "amount": "20.00", "direction": "in", "status": "completed", "date": "2026-12-15"},
                {"id": "tx-fail-2", "client_id": "alice", "currency": "RUB", "amount": "400.00", "direction": "out", "status": "failed", "date": "2026-12-15"},
            ],
        },
    }

    order_a = [snap_conn1_old, snap_conn1_new, snap_conn2_new, snap_conn2_new]
    order_b = [snap_conn2_new, snap_conn1_new, snap_conn1_old, snap_conn1_old]
    res_a = forecast_from_snapshots(order_a, client_id="alice", currency="RUB", horizon_periods=1, as_of=_AS_OF)
    res_b = forecast_from_snapshots(order_b, client_id="alice", currency="RUB", horizon_periods=1, as_of=_AS_OF)

    assert res_a == res_b
    assert res_a.status == "forecast_ready"
    # Период 2026-11-15: +50; Период 2026-12-15: +30 + 20 = +50 -> средний поток = +50.00.
    assert res_a.baseline_net_flow == Decimal("50.00")
    # Остаток: 100.00 (bank-1) + 200.00 (bank-2) = 300.00; прогноз периода 1 = 350.00.
    assert res_a.points[0].projected_balance == Decimal("350.00")


def test_digital_ruble_rejects_negative_collateral_and_reports_existing_deficit() -> None:
    """Проверяет отказ при отрицательном обеспечении и учёт существующего дефицита (Finding 5)."""
    neg_locked = evaluate_digital_ruble_scenario(
        "contract_collateral_check",
        {
            "snapshot_at": _AS_OF.isoformat(),
            "wallet": {"wallet_id": "w-1", "balance": "100.00"},
            "smart_contracts": [{"contract_id": "sc-1", "status": "active", "locked_amount": "-50.00"}],
        },
        as_of=_AS_OF,
        proposed_collateral=Decimal("10.00"),
    )
    assert neg_locked["status"] == "abstained"
    assert neg_locked["reason"] == "invalid_monetary_data"

    neg_proposed = evaluate_digital_ruble_scenario(
        "contract_collateral_check",
        {
            "snapshot_at": _AS_OF.isoformat(),
            "wallet": {"wallet_id": "w-1", "balance": "100.00"},
            "smart_contracts": [],
        },
        as_of=_AS_OF,
        proposed_collateral=Decimal("-10.00"),
    )
    assert neg_proposed["status"] == "abstained"
    assert neg_proposed["reason"] == "invalid_monetary_data"

    deficit = evaluate_digital_ruble_scenario(
        "contract_collateral_check",
        {
            "snapshot_at": _AS_OF.isoformat(),
            "wallet": {"wallet_id": "w-1", "balance": "50.00"},
            "smart_contracts": [{"contract_id": "sc-1", "status": "active", "locked_amount": "80.00"}],
        },
        as_of=_AS_OF,
        proposed_collateral=Decimal("10.00"),
    )
    assert deficit["status"] == "verified"
    assert deficit["data"]["free_balance"] == "-30.00"
    assert deficit["data"]["collateral_sufficient"] is False
    assert deficit["data"]["collateral_shortfall"] == "40.00"


def test_banking_and_investments_detect_conflicts_across_all_fields_in_both_orders() -> None:
    """Проверяет выявление конфликтов по всем значимым полям независимо от порядка источников (Finding 6)."""
    acc_active = {"account_id": "acc-1", "currency": "RUB", "balance": "100.00", "status": "active", "source": "s1"}
    acc_blocked = {"account_id": "acc-1", "currency": "RUB", "balance": "100.00", "status": "blocked", "source": "s2"}
    for pair in ([acc_active, acc_blocked], [acc_blocked, acc_active]):
        res = evaluate_banking_scenario(
            "balance_summary",
            {"snapshot_at": _AS_OF.isoformat(), "accounts": pair},
            as_of=_AS_OF,
        )
        assert res["status"] == "conflict"
        assert "status" in res["conflicts"][0]["conflicting_fields"]

    acc_restr = {
        "account_id": "acc-1", "currency": "RUB", "balance": "100.00",
        "status": "active", "restrictions": ["no_outbound"], "source": "s2",
    }
    for pair in ([acc_active, acc_restr], [acc_restr, acc_active]):
        res = evaluate_banking_scenario(
            "account_restrictions",
            {"snapshot_at": _AS_OF.isoformat(), "accounts": pair},
            as_of=_AS_OF,
        )
        assert res["status"] == "conflict"
        assert "restrictions" in res["conflicts"][0]["conflicting_fields"]

    pos_a = {
        "instrument_id": "SBER", "currency": "RUB", "asset_class": "equities",
        "market_value": "1000.00", "expected_annual_yield": "0.1500", "status": "active", "source": "b1",
    }
    pos_b = {
        "instrument_id": "SBER", "currency": "RUB", "asset_class": "bonds",
        "market_value": "1000.00", "expected_annual_yield": "0.1800", "status": "frozen", "source": "b2",
    }
    for pair in ([pos_a, pos_b], [pos_b, pos_a]):
        res = evaluate_investments_scenario(
            "portfolio_summary",
            {"snapshot_at": _AS_OF.isoformat(), "positions": pair},
            as_of=_AS_OF,
        )
        assert res["status"] == "conflict"
        assert {"asset_class", "expected_annual_yield", "status"} <= set(res["conflicts"][0]["conflicting_fields"])


def test_banking_and_investments_distinguish_missing_vs_confirmed_empty_collections() -> None:
    """Проверяет различие между отсутствующими коллекциями и явно пустым списком (Finding 10)."""
    assert evaluate_banking_scenario(
        "balance_summary", {"snapshot_at": _AS_OF.isoformat()}, as_of=_AS_OF
    )["reason"] == "missing_data"
    assert evaluate_banking_scenario(
        "balance_summary", {"snapshot_at": _AS_OF.isoformat(), "accounts": None}, as_of=_AS_OF
    )["reason"] == "missing_data"
    assert evaluate_banking_scenario(
        "balance_summary", {"snapshot_at": _AS_OF.isoformat(), "accounts": []}, as_of=_AS_OF
    )["status"] == "verified"

    assert evaluate_banking_scenario(
        "cashflow_overview", {"snapshot_at": _AS_OF.isoformat(), "accounts": []}, as_of=_AS_OF
    )["reason"] == "missing_data"
    assert evaluate_banking_scenario(
        "cashflow_overview", {"snapshot_at": _AS_OF.isoformat(), "accounts": [], "transactions": []}, as_of=_AS_OF
    )["status"] == "verified"

    assert evaluate_investments_scenario(
        "portfolio_summary", {"snapshot_at": _AS_OF.isoformat()}, as_of=_AS_OF
    )["reason"] == "missing_data"
    assert evaluate_investments_scenario(
        "portfolio_summary", {"snapshot_at": _AS_OF.isoformat(), "positions": None}, as_of=_AS_OF
    )["reason"] == "missing_data"
    assert evaluate_investments_scenario(
        "portfolio_summary", {"snapshot_at": _AS_OF.isoformat(), "positions": []}, as_of=_AS_OF
    )["status"] == "verified"


def test_knowledge_rejects_malformed_stale_missing_and_future_evidence() -> None:
    """Проверяет отклонение пустых, некорректных, устаревших и будущих свидетельств (Finding 7)."""
    # 1. evaluate_knowledge_scenario
    assert evaluate_knowledge_scenario("verify_claim", [{}], as_of=_AS_OF.date())["reason"] == "malformed_evidence"
    assert evaluate_knowledge_scenario("verify_claim", [], as_of=_AS_OF.date())["reason"] == "missing_evidence"
    assert evaluate_knowledge_scenario("verify_claim", None, as_of=_AS_OF.date())["reason"] == "missing_evidence"
    assert evaluate_knowledge_scenario(
        "verify_claim",
        [{"origin": "rag", "source_url": "https://rag.test/old", "revision_date": "2001-01-01", "quote": "Старое."}],
        as_of=_AS_OF.date(),
        require_fresh=True,
    )["reason"] == "stale_data"
    assert evaluate_knowledge_scenario(
        "verify_claim",
        [{"origin": "rag", "source_url": "https://rag.test/future", "revision_date": "2099-01-01", "quote": "Будущее."}],
        as_of=_AS_OF.date(),
        require_fresh=True,
    )["reason"] == "future_dated_evidence"
    assert evaluate_knowledge_scenario(
        "verify_claim",
        [{"origin": "rag", "source_url": "https://rag.test/undated", "quote": "Без даты."}],
        as_of=_AS_OF.date(),
        require_fresh=True,
    )["reason"] == "missing_freshness"

    # 2. KnowledgeAgent._report
    agent = KnowledgeAgent(OfflineGateway(owner="alice"), "alice")
    malformed_report = agent._report({"query": "Комиссия", "mode": "RAG_ONLY", "rag": [{}], "web": []})
    assert malformed_report["sufficient"] is False
    assert "knowledge.malformed" in malformed_report["gaps"]

    stale_report = agent._report(
        {
            "query": "Комиссия",
            "mode": "RAG_ONLY",
            "rag": [
                {
                    "origin": "rag",
                    "source_url": "https://rag.test/old",
                    "revision_date": "2001-01-01",
                    "quote": "Комиссия 5 процентов.",
                }
            ],
            "web": [],
        }
    )
    assert stale_report["sufficient"] is False
    assert "knowledge.stale" in stale_report["gaps"]

    future_report = agent._report(
        {
            "query": "Комиссия",
            "mode": "RAG_ONLY",
            "rag": [
                {
                    "origin": "rag",
                    "source_url": "https://rag.test/future",
                    "revision_date": "2099-01-01",
                    "quote": "Комиссия 5 процентов.",
                }
            ],
            "web": [],
        }
    )
    assert future_report["sufficient"] is False
    assert "knowledge.future_dated" in future_report["gaps"]


def test_supervisor_knowledge_records_encrypted_deduplicated_gaps_by_default(tmp_path: Any) -> None:
    """Проверяет запись зашифрованных дедуплицированных пробелов через штатный ``Supervisor`` (Finding 8)."""
    from src.agent_runtime import Supervisor
    from src.agent_runtime.privacy import PrivacyEngine
    from src.agent_runtime.tools.connectors.runtime import DynamicRuntime

    class _RagRouteModel:
        """Маршрутизирует запрос в ветку базы знаний."""

        def generate(self, instruction: str, message: str) -> str:
            """Возвращает маршрут ``rag``."""
            return '{"route":"rag"}'

    reset_default_gap_store()
    gateway = OfflineGateway(owner="alice")
    gateway.empty = "rag_search"
    with PrivacyEngine.for_runtime() as privacy:
        runtime = DynamicRuntime(gateway, privacy, str(tmp_path / "state.db"))
        supervisor = Supervisor(_RagRouteModel(), dynamic_runtime=runtime, privacy_engine=privacy)
        res1 = supervisor.run("Какая комиссия за перевод по СБП для клиента Иванов?", client_id="alice")
        res2 = supervisor.run("Уточни тариф СБП по карте для почты alice@example.com", client_id="alice")
        assert res1.route == "rag" and res2.route == "rag"

    store = get_default_gap_store()
    alice_gaps = store.list_pending_gaps(owner_scope="alice")
    assert len(alice_gaps) == 1
    assert alice_gaps[0]["category"] == "banking_tariff"
    assert alice_gaps[0]["occurrence_count"] == 2
    assert store.list_pending_gaps(owner_scope="bob") == []

    raw = store.raw_encrypted_records(owner_scope="alice")
    assert len(raw) == 1
    token = next(iter(raw.values()))
    assert token.startswith("PENC1:")
    serialized = json.dumps(alice_gaps[0], ensure_ascii=False)
    for forbidden in ("Иванов", "alice@example.com", "комиссия", "СБП", "тариф"):
        assert forbidden not in token
        assert forbidden not in serialized
    reset_default_gap_store()


# ---------------------------------------------------------------------------
# 6. QA2 Rework Regression Tests (QA1-4..7 & Extra-1..3)
# ---------------------------------------------------------------------------


def test_forecast_deduplicates_unlabeled_observations_and_rejects_equal_ts_balance_conflict() -> None:
    """Проверяет дедупликацию безымянных наблюдений и детерминированный конфликт остатков (QA1-4)."""
    t1 = (_AS_OF - timedelta(hours=2)).isoformat()
    repeated_snap = {
        "captured_at": t1,
        "connection_id": "bank-1",
        "payload": {
            "accounts": [{"account_id": "a1", "client_id": "alice", "currency": "RUB", "balance": "100.00"}],
            "cashflow_observations": [{"income": "50.00", "expense": "20.00"}],
        },
    }
    dedup_res = forecast_from_snapshots(
        [repeated_snap, repeated_snap],
        client_id="alice",
        currency="RUB",
        as_of=_AS_OF,
        min_observations=2,
    )
    assert dedup_res.observed_periods == 1
    assert dedup_res.status == "forecast_abstained"

    snap_bal_10 = {
        "captured_at": t1,
        "connection_id": "bank-1",
        "payload": {
            "accounts": [{"account_id": "a1", "client_id": "alice", "currency": "RUB", "balance": "10.00"}],
            "cashflow_observations": [
                {"period_label": "2026-11", "income": "100.00", "expense": "50.00"},
                {"period_label": "2026-12", "income": "100.00", "expense": "50.00"},
            ],
        },
    }
    snap_bal_20 = {
        "captured_at": t1,
        "connection_id": "bank-1",
        "payload": {
            "accounts": [{"account_id": "a1", "client_id": "alice", "currency": "RUB", "balance": "20.00"}],
            "cashflow_observations": [
                {"period_label": "2026-11", "income": "100.00", "expense": "50.00"},
                {"period_label": "2026-12", "income": "100.00", "expense": "50.00"},
            ],
        },
    }
    res_ab = forecast_from_snapshots([snap_bal_10, snap_bal_20], client_id="alice", currency="RUB", as_of=_AS_OF)
    res_ba = forecast_from_snapshots([snap_bal_20, snap_bal_10], client_id="alice", currency="RUB", as_of=_AS_OF)
    assert res_ab == res_ba
    assert res_ab.status == "forecast_abstained"
    assert res_ab.abstention_reason is not None and "конфликт" in res_ab.abstention_reason.lower()


def test_digital_ruble_rejects_negative_subcent_collateral_before_quantization() -> None:
    """Проверяет отклонение отрицательного субкопеечного обеспечения до округления (QA1-5)."""
    neg_locked = evaluate_digital_ruble_scenario(
        "contract_collateral_check",
        {
            "snapshot_at": _AS_OF.isoformat(),
            "wallet": {"wallet_id": "w-1", "balance": "100.00"},
            "smart_contracts": [{"contract_id": "sc-1", "status": "active", "locked_amount": "-0.001"}],
        },
        as_of=_AS_OF,
        proposed_collateral=Decimal("10.00"),
    )
    assert neg_locked["status"] == "abstained"
    assert neg_locked["reason"] == "invalid_monetary_data"

    neg_proposed = evaluate_digital_ruble_scenario(
        "contract_collateral_check",
        {
            "snapshot_at": _AS_OF.isoformat(),
            "wallet": {"wallet_id": "w-1", "balance": "100.00"},
            "smart_contracts": [],
        },
        as_of=_AS_OF,
        proposed_collateral=Decimal("-0.001"),
    )
    assert neg_proposed["status"] == "abstained"
    assert neg_proposed["reason"] == "invalid_monetary_data"


def test_investments_detects_sub_basis_point_yield_conflict_in_both_orders() -> None:
    """Проверяет обнаружение расхождения доходности без преждевременного округления до 4 знаков (QA1-6)."""
    pos_low = {
        "instrument_id": "OFZ-26238",
        "currency": "RUB",
        "asset_class": "bonds",
        "market_value": "100000.00",
        "expected_annual_yield": "0.15000",
        "status": "active",
        "source": "broker-1",
    }
    pos_high = {
        "instrument_id": "OFZ-26238",
        "currency": "RUB",
        "asset_class": "bonds",
        "market_value": "100000.00",
        "expected_annual_yield": "0.15004",
        "status": "active",
        "source": "broker-2",
    }
    for pair in ([pos_low, pos_high], [pos_high, pos_low]):
        res = evaluate_investments_scenario(
            "yield_overview",
            {"snapshot_at": _AS_OF.isoformat(), "positions": pair},
            as_of=_AS_OF,
        )
        assert res["status"] == "conflict"
        assert "expected_annual_yield" in res["conflicts"][0]["conflicting_fields"]


def test_knowledge_strict_iso_date_undated_report_and_requested_reference_date() -> None:
    """Проверяет строгий разбор ISO-даты, недатированные факты и проверку опорной даты (QA1-7)."""
    agent = KnowledgeAgent(OfflineGateway(owner="alice"), "alice")
    strict_agent = KnowledgeAgent(OfflineGateway(owner="alice"), "alice", require_fresh=True)

    # 1. Undated fact rejected when freshness is required in _report
    undated_state: dict[str, Any] = {
        "query": "Комиссия за перевод",
        "mode": "RAG_ONLY",
        "rag": [{"origin": "rag", "source_url": "https://rag.test/undated", "quote": "Комиссия 5 процентов."}],
        "web": [],
    }
    undated_via_agent = strict_agent._report(undated_state)
    assert undated_via_agent["sufficient"] is False
    assert "knowledge.missing_freshness" in undated_via_agent["gaps"]

    undated_via_flag = agent._report(undated_state, require_fresh=True)
    assert undated_via_flag["sufficient"] is False
    assert "knowledge.missing_freshness" in undated_via_flag["gaps"]

    # 2. Current-date query still rejects a 2001-01-01 fact; historical date evaluates against requested date
    today_iso = datetime.now(UTC).date().isoformat()
    current_date_stale = agent._report(
        {
            "query": f"Комиссия на {today_iso}",
            "mode": "RAG_ONLY",
            "rag": [
                {
                    "origin": "rag",
                    "source_url": "https://rag.test/old",
                    "revision_date": "2001-01-01",
                    "quote": "Комиссия 5 процентов.",
                }
            ],
            "web": [],
        }
    )
    assert current_date_stale["sufficient"] is False
    assert "knowledge.stale" in current_date_stale["gaps"]

    historical_fresh = agent._report(
        {
            "query": "Комиссия на 2020-06-01",
            "mode": "RAG_ONLY",
            "rag": [
                {
                    "origin": "rag",
                    "source_url": "https://rag.test/hist",
                    "revision_date": "2020-05-01",
                    "quote": "Комиссия 5 процентов.",
                }
            ],
            "web": [],
        }
    )
    assert historical_fresh["sufficient"] is True
    assert "knowledge.stale" not in historical_fresh["gaps"]

    # 3. Malformed ISO dates (trailing junk, bad separator, bare date with Z, invalid TZ offset, UTC overflow) rejected in both paths
    for malformed_rev in (
        "2026-12-28junk",
        "2026-12-28X12:00",
        "2026-12-28Z",
        "2026-12-28T12:00:00+00:99",
        "0001-01-01T00:00:00+01:00",
    ):
        bad_fact = {
            "origin": "rag",
            "source_url": "https://rag.test/malformed",
            "revision_date": malformed_rev,
            "quote": "Комиссия 5 процентов.",
        }
        bad_report = agent._report({"query": "Комиссия", "mode": "RAG_ONLY", "rag": [bad_fact], "web": []})
        assert bad_report["sufficient"] is False
        assert "knowledge.malformed" in bad_report["gaps"]

        bad_scenario = evaluate_knowledge_scenario("verify_claim", [bad_fact], as_of=_AS_OF.date())
        assert bad_scenario["status"] == "abstained"
        assert bad_scenario["reason"] == "malformed_evidence"

    # 4. Valid strict ISO date and ISO datetime with Z accepted in both _report and evaluate_knowledge_scenario
    for valid_rev in ("2026-12-28", "2026-12-28T12:00:00Z"):
        good_fact = {
            "origin": "rag",
            "source_url": "https://rag.test/valid",
            "document_id": "doc-valid",
            "version": "v1",
            "locator": "ст. 1",
            "revision_date": valid_rev,
            "quote": "Комиссия 5 процентов.",
        }
        good_report = strict_agent._report(
            {"query": "Комиссия на 2026-12-28", "mode": "RAG_ONLY", "rag": [good_fact], "web": []}
        )
        assert good_report["sufficient"] is True
        assert "knowledge.malformed" not in good_report["gaps"]

        good_scenario = evaluate_knowledge_scenario("verify_claim", [good_fact], as_of=date(2026, 12, 28))
        assert good_scenario["status"] == "verified"


def test_forecast_enforces_client_id_owner_on_snapshots_and_cashflow_rows() -> None:
    """Проверяет фильтрацию чужих снимков и строк cashflow_observations по client_id (Extra-1)."""
    t1 = (_AS_OF - timedelta(days=30)).isoformat()
    t2 = (_AS_OF - timedelta(hours=2)).isoformat()
    snapshots = [
        {
            "client_id": "bob",
            "captured_at": t2,
            "connection_id": "bank-bob",
            "payload": {
                "accounts": [{"account_id": "b1", "currency": "RUB", "balance": "999999.00"}],
                "cashflow_observations": [{"period_label": "2026-12", "income": "500000.00", "expense": "0.00"}],
            },
        },
        {
            "captured_at": t1,
            "connection_id": "bank-shared",
            "payload": {
                "accounts": [{"account_id": "a1", "client_id": "alice", "currency": "RUB", "balance": "100.00"}],
                "cashflow_observations": [
                    {"client_id": "alice", "period_label": "2026-11", "income": "40.00", "expense": "10.00"},
                    {"client_id": "bob", "period_label": "2026-11-bob", "income": "9000.00", "expense": "0.00"},
                ],
            },
        },
        {
            "captured_at": t2,
            "connection_id": "bank-shared",
            "payload": {
                "accounts": [{"account_id": "a1", "client_id": "alice", "currency": "RUB", "balance": "130.00"}],
                "cashflow_observations": [
                    {"client_id": "alice", "period_label": "2026-12", "income": "60.00", "expense": "10.00"},
                    {"client_id": "bob", "period_label": "2026-12-bob", "income": "8000.00", "expense": "0.00"},
                ],
            },
        },
    ]
    res = forecast_from_snapshots(snapshots, client_id="alice", currency="RUB", horizon_periods=1, as_of=_AS_OF)
    assert res.status == "forecast_ready"
    assert res.observed_periods == 2
    # Alice: (30 + 50) / 2 = 40.00; balance = 130.00 -> projected = 170.00
    assert res.baseline_net_flow == Decimal("40.00")
    assert res.points[0].projected_balance == Decimal("170.00")


def test_future_dated_snapshots_rejected_across_all_four_financial_domains() -> None:
    """Проверяет отклонение снимков с будущей меткой времени в banking, investments, digital_ruble и forecast (Extra-2)."""
    future_dt = _AS_OF + timedelta(days=30)
    future_iso = future_dt.isoformat()

    for require_fresh in (True, False):
        bank_res = evaluate_banking_scenario(
            "balance_summary",
            {"snapshot_at": future_iso, "accounts": [{"account_id": "a1", "balance": "100.00"}]},
            as_of=_AS_OF,
            require_fresh=require_fresh,
        )
        assert bank_res["status"] == "abstained"
        assert bank_res["reason"] == "future_dated"
        assert bank_res["freshness_status"] == "future_dated"

        invest_res = evaluate_investments_scenario(
            "portfolio_summary",
            {"snapshot_at": future_iso, "positions": [{"instrument_id": "SBER", "market_value": "100.00"}]},
            as_of=_AS_OF,
            require_fresh=require_fresh,
        )
        assert invest_res["status"] == "abstained"
        assert invest_res["reason"] == "future_dated"
        assert invest_res["freshness_status"] == "future_dated"

        digital_res = evaluate_digital_ruble_scenario(
            "wallet_summary",
            {"snapshot_at": future_iso, "wallet": {"wallet_id": "w-1", "balance": "100.00"}},
            as_of=_AS_OF,
            require_fresh=require_fresh,
        )
        assert digital_res["status"] == "abstained"
        assert digital_res["reason"] == "future_dated"
        assert digital_res["freshness_status"] == "future_dated"

    direct_forecast = build_cashflow_forecast(
        ForecastRequest(
            client_id="alice",
            currency="RUB",
            current_balance=Decimal("100.00"),
            observations=[
                CashFlowObservation("2026-12", Decimal("50.00"), Decimal("20.00"), _AS_OF - timedelta(days=1)),
                CashFlowObservation("2027-01", Decimal("50.00"), Decimal("20.00"), future_dt),
            ],
            as_of=_AS_OF,
        )
    )
    assert direct_forecast.status == "forecast_abstained"
    assert direct_forecast.freshness_status == "future_dated"

    snap_forecast = forecast_from_snapshots(
        [
            {
                "captured_at": future_iso,
                "connection_id": "bank-1",
                "payload": {
                    "accounts": [{"account_id": "a1", "client_id": "alice", "currency": "RUB", "balance": "100.00"}],
                    "cashflow_observations": [
                        {"period_label": "2026-11", "income": "50.00", "expense": "20.00"},
                        {"period_label": "2026-12", "income": "50.00", "expense": "20.00"},
                    ],
                },
            }
        ],
        client_id="alice",
        currency="RUB",
        as_of=_AS_OF,
    )
    assert snap_forecast.status == "forecast_abstained"
    assert snap_forecast.freshness_status == "future_dated"


def test_banking_cashflow_excludes_failed_cancelled_rejected_and_pending_transactions() -> None:
    """Проверяет строгий белый список статусов completed/settled в cashflow_overview (Extra-3)."""
    res = evaluate_banking_scenario(
        "cashflow_overview",
        {
            "snapshot_at": _AS_OF.isoformat(),
            "accounts": [{"account_id": "a1", "currency": "RUB", "balance": "1000.00", "status": "active"}],
            "transactions": [
                {"currency": "RUB", "amount": "200.00", "direction": "in", "status": " completed "},
                {"currency": "RUB", "amount": "50.00", "direction": "out", "status": "Settled"},
                {"currency": "RUB", "amount": "950.00", "direction": "in"},
                {"currency": "RUB", "amount": "940.00", "direction": "in", "status": None},
                {"currency": "RUB", "amount": "930.00", "direction": "out", "status": ""},
                {"currency": "RUB", "amount": "920.00", "direction": "out", "status": "   "},
                {"currency": "RUB", "amount": "915.00", "direction": "in", "status": 200},
                {"currency": "RUB", "amount": "910.00", "direction": "in", "status": "posted"},
                {"currency": "RUB", "amount": "905.00", "direction": "out", "status": "succeeded"},
                {"currency": "RUB", "amount": "900.00", "direction": "in", "status": "failed"},
                {"currency": "RUB", "amount": "800.00", "direction": "out", "status": "cancelled"},
                {"currency": "RUB", "amount": "700.00", "direction": "out", "status": "rejected"},
                {"currency": "RUB", "amount": "600.00", "direction": "in", "status": "pending"},
            ],
        },
        as_of=_AS_OF,
    )
    assert res["status"] == "verified"
    assert res["data"]["cashflow"]["income"] == "200.00"
    assert res["data"]["cashflow"]["expense"] == "50.00"
    assert res["data"]["cashflow"]["net_flow"] == "150.00"
