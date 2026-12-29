"""Tests unitaires BudgetTracker et CircuitBreaker (P1b.11)."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import pytest

from app.agents.contracts import LLMUsage
from app.llm.base import CircuitOpenError, LLMBudgetExceededError
from app.llm.budget import BudgetTracker
from app.llm.circuit_breaker import CircuitBreaker, CircuitState
from app.llm.config import BudgetLimits


async def test_budget_pre_check_enforces_each_scope() -> None:
    tracker = BudgetTracker()
    limits = BudgetLimits(
        per_task_usd=1.0,
        per_engagement_usd=2.0,
        per_agent_daily_usd=3.0,
        hard_limit_usd=4.0,
    )
    await tracker.pre_check(
        agent_id="recon",
        engagement_id="e1",
        task_id="t1",
        estimated_cost_usd=0.5,
        limits=limits,
    )

    await tracker.post_record(
        agent_id="recon",
        engagement_id="e1",
        task_id="t1",
        usage=LLMUsage(cost_usd=0.6),
    )
    with pytest.raises(LLMBudgetExceededError) as task_error:
        await tracker.pre_check(
            agent_id="recon",
            engagement_id="e1",
            task_id="t1",
            estimated_cost_usd=0.5,
            limits=limits,
        )
    assert task_error.value.scope == "per_task_usd"

    await tracker.post_record(
        agent_id="recon",
        engagement_id="e1",
        task_id="t2",
        usage=LLMUsage(cost_usd=1.5),
    )
    with pytest.raises(LLMBudgetExceededError) as engagement_error:
        await tracker.pre_check(
            agent_id="recon",
            engagement_id="e1",
            task_id="t3",
            estimated_cost_usd=0.1,
            limits=BudgetLimits(per_task_usd=10.0, per_engagement_usd=2.0),
        )
    assert engagement_error.value.scope == "per_engagement_usd"

    await tracker.post_record(
        agent_id="recon",
        engagement_id="e2",
        task_id="t4",
        usage=LLMUsage(cost_usd=1.0),
    )
    with pytest.raises(LLMBudgetExceededError) as daily_error:
        await tracker.pre_check(
            agent_id="recon",
            engagement_id="e3",
            task_id="t5",
            estimated_cost_usd=0.1,
            limits=BudgetLimits(
                per_task_usd=10.0,
                per_engagement_usd=10.0,
                per_agent_daily_usd=3.0,
            ),
        )
    assert daily_error.value.scope == "per_agent_daily_usd"

    await tracker.post_record(
        agent_id="recon",
        engagement_id="e3",
        task_id="t6",
        usage=LLMUsage(cost_usd=0.9),
    )
    with pytest.raises(LLMBudgetExceededError) as hard_error:
        await tracker.pre_check(
            agent_id="recon",
            engagement_id="e4",
            task_id="t7",
            estimated_cost_usd=1.0,
            limits=BudgetLimits(
                per_task_usd=100.0,
                per_engagement_usd=100.0,
                per_agent_daily_usd=100.0,
                hard_limit_usd=4.0,
            ),
        )
    assert hard_error.value.scope == "hard_limit_usd"


async def test_budget_reservations_are_atomic_under_concurrency() -> None:
    tracker = BudgetTracker()
    limits = BudgetLimits(per_task_usd=1.0)

    async def reserve(amount: float):
        return await tracker.reserve(
            agent_id="recon",
            engagement_id="e1",
            task_id="t1",
            estimated_cost_usd=amount,
            limits=limits,
        )

    first, second = await asyncio.gather(
        reserve(0.6),
        reserve(0.6),
        return_exceptions=True,
    )
    results = [first, second]
    successes = [item for item in results if not isinstance(item, Exception)]
    failures = [item for item in results if isinstance(item, LLMBudgetExceededError)]
    assert len(successes) == 1
    assert len(failures) == 1
    assert failures[0].scope == "per_task_usd"

    await tracker.release(successes[0])
    retry = await reserve(0.6)
    snapshot = await tracker.commit(
        retry,
        usage=LLMUsage(cost_usd=0.5, input_tokens=10, output_tokens=5),
    )
    assert snapshot.task_usd == 0.5
    assert snapshot.task_tokens == 15


async def test_budget_default_limits_merge_and_scopes_are_isolated() -> None:
    tracker = BudgetTracker(
        default_limits=BudgetLimits(per_task_usd=5.0, per_agent_daily_usd=10.0)
    )
    await tracker.post_record(
        agent_id="recon",
        engagement_id="e1",
        task_id="t1",
        usage=LLMUsage(cost_usd=2.0, input_tokens=10, output_tokens=5),
    )
    await tracker.post_record(
        agent_id="scan",
        engagement_id="e1",
        task_id="t1",
        usage=LLMUsage(cost_usd=1.0),
    )
    recon = tracker.snapshot(agent_id="recon", engagement_id="e1", task_id="t1")
    scan = tracker.snapshot(agent_id="scan", engagement_id="e1", task_id="t1")
    assert recon.task_usd == 2.0
    assert recon.engagement_usd == 3.0
    assert scan.task_usd == 1.0
    assert scan.engagement_usd == 3.0
    assert recon.task_tokens == 15

    with pytest.raises(LLMBudgetExceededError):
        await tracker.pre_check(
            agent_id="recon",
            engagement_id="e1",
            task_id="t1",
            estimated_cost_usd=3.1,
            limits=BudgetLimits(per_task_usd=5.0),
        )
    # Un autre scope agent n'est pas affecté par le budget du précédent.
    await tracker.pre_check(
        agent_id="scan",
        engagement_id="e1",
        task_id="t1",
        estimated_cost_usd=3.0,
        limits=BudgetLimits(per_task_usd=5.0),
    )


async def test_budget_token_remaining_clock_rollover_hook_and_reset() -> None:
    now = [datetime(2026, 1, 1, 23, 50, tzinfo=UTC)]
    recorded: list[tuple[str, str, str | None, float]] = []

    def hook(agent_id: str, engagement: str, task_id: str | None, usage: LLMUsage) -> None:
        recorded.append((agent_id, engagement, task_id, usage.cost_usd))

    tracker = BudgetTracker(clock=lambda: now[0], record_hook=hook)
    await tracker.post_record(
        agent_id="recon",
        engagement_id="e1",
        task_id="t1",
        usage=LLMUsage(cost_usd=1.0, input_tokens=40, output_tokens=10),
    )
    assert recorded == [("recon", "e1", "t1", 1.0)]
    assert (
        tracker.remaining_tokens(
            agent_id="recon", engagement_id="e1", task_id="t1", token_budget=100
        )
        == 50
    )
    assert (
        tracker.remaining_tokens(
            agent_id="recon", engagement_id="e1", task_id="t1", token_budget=0
        )
        == 0
    )

    now[0] = now[0] + timedelta(days=1)
    snapshot = tracker.snapshot(agent_id="recon", engagement_id="e1", task_id="t1")
    assert snapshot.agent_daily_usd == 0.0
    assert snapshot.agent_total_usd == 1.0
    assert snapshot.task_usd == 1.0

    tracker.reset()
    cleared = tracker.snapshot(agent_id="recon", engagement_id="e1", task_id="t1")
    assert cleared.task_usd == 0.0
    assert cleared.engagement_usd == 0.0
    assert cleared.agent_total_usd == 0.0
    assert cleared.task_tokens == 0


def test_circuit_breaker_opens_recovers_half_open_and_reopens() -> None:
    now = [100.0]
    breaker = CircuitBreaker(
        failure_threshold=2, recovery_timeout_s=30.0, clock=lambda: now[0]
    )
    assert breaker.state("anthropic", "claude") == CircuitState.CLOSED
    breaker.before_call("anthropic", "claude")

    breaker.record_failure("anthropic", "claude")
    assert breaker.state("anthropic", "claude") == CircuitState.CLOSED
    breaker.record_failure("anthropic", "claude")
    assert breaker.state("anthropic", "claude") == CircuitState.OPEN
    with pytest.raises(CircuitOpenError):
        breaker.before_call("anthropic", "claude")

    now[0] = 129.0
    assert breaker.state("anthropic", "claude") == CircuitState.OPEN
    now[0] = 130.0
    assert breaker.state("anthropic", "claude") == CircuitState.HALF_OPEN
    breaker.before_call("anthropic", "claude")

    breaker.record_failure("anthropic", "claude")
    assert breaker.state("anthropic", "claude") == CircuitState.OPEN
    with pytest.raises(CircuitOpenError):
        breaker.before_call("anthropic", "claude")

    now[0] = 160.0
    assert breaker.state("anthropic", "claude") == CircuitState.HALF_OPEN
    breaker.record_success("anthropic", "claude")
    assert breaker.state("anthropic", "claude") == CircuitState.CLOSED
    breaker.before_call("anthropic", "claude")


def test_circuit_breaker_is_isolated_per_target_and_can_reset() -> None:
    breaker = CircuitBreaker(failure_threshold=1)
    breaker.record_failure("anthropic", "claude")
    breaker.record_failure("openai", "gpt")
    assert breaker.state("anthropic", "claude") == CircuitState.OPEN
    assert breaker.state("openai", "gpt") == CircuitState.OPEN

    breaker.reset("anthropic")
    assert breaker.state("anthropic", "claude") == CircuitState.CLOSED
    assert breaker.state("openai", "gpt") == CircuitState.OPEN

    breaker.reset("openai", "gpt")
    assert breaker.state("openai", "gpt") == CircuitState.CLOSED

    breaker.record_failure("openai", "gpt-mini")
    breaker.reset()
    assert breaker.state("openai", "gpt-mini") == CircuitState.CLOSED


def test_circuit_breaker_validates_configuration() -> None:
    with pytest.raises(ValueError):
        CircuitBreaker(failure_threshold=0)
    with pytest.raises(ValueError):
        CircuitBreaker(recovery_timeout_s=-1.0)
