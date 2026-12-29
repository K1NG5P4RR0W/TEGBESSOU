"""Tests du LLM Router MVP (P1b.11) : modes, budgets, fallback, contrats."""

from __future__ import annotations

import asyncio
import uuid
from pathlib import Path
from typing import Any

import pytest

from app.agents.contracts import AgentContext, AgentTask, LLMUsage
from app.agents.loader import AgentSpecLoader
from app.agents.schemas import AgentLLMConfigSchema, AgentPermissionSchema, AgentSpecYAML
from app.llm import (
    AgentLLMConfig,
    BudgetTracker,
    CircuitBreaker,
    LLMAllProvidersFailedError,
    LLMBudgetExceededError,
    LLMConfigError,
    LLMMode,
    LLMProvider,
    LLMProviderError,
    LLMProviderRegistry,
    LLMRequest,
    LLMResponse,
    LLMRouter,
    LLMTimeoutError,
    LLMTokenBudgetExceededError,
    ModelCapabilitiesCatalog,
    ModelCapability,
)


class FakeProvider(LLMProvider):
    def __init__(
        self,
        name: str = "fake",
        *,
        results: list[LLMResponse | BaseException] | None = None,
        delay_s: float = 0.0,
        prices: dict[str, tuple[float, float]] | None = None,
    ) -> None:
        self.name = name
        self.calls: list[tuple[str, LLMRequest]] = []
        self._results = results or [
            LLMResponse(text="ok", provider=name, model="default", cost_usd=0.01)
        ]
        self._delay_s = delay_s
        self._prices = prices or {}

    async def complete(self, model: str, request: LLMRequest) -> LLMResponse:
        self.calls.append((model, request.model_copy(deep=True)))
        if self._delay_s:
            await asyncio.sleep(self._delay_s)
        index = min(len(self.calls) - 1, len(self._results) - 1)
        result = self._results[index]
        if isinstance(result, BaseException):
            raise result
        return result.model_copy(update={"model": model, "provider": self.name})

    def estimate_cost(self, model: str, input_tokens: int, output_tokens: int) -> float:
        price = self._prices.get(model)
        if price is None:
            return 0.0
        return input_tokens / 1000 * price[0] + output_tokens / 1000 * price[1]


def _router(
    *,
    provider: FakeProvider | None = None,
    global_config: dict[str, Any] | AgentLLMConfig | None = None,
    catalog: ModelCapabilitiesCatalog | None = None,
    breaker: CircuitBreaker | None = None,
    budget: BudgetTracker | None = None,
    extra_providers: list[LLMProvider] | None = None,
) -> LLMRouter:
    providers: list[LLMProvider] = [provider or FakeProvider()]
    if extra_providers:
        providers.extend(extra_providers)
    return LLMRouter(
        global_config=global_config or {"provider": "fake", "model": "fake-model"},
        providers=providers,
        catalog=catalog,
        budget_tracker=budget,
        circuit_breaker=breaker,
    )


def test_resolve_general_uses_global_then_agent_override() -> None:
    router = _router(
        global_config={
            "provider": "ollama",
            "model": "llama3.1:8b",
            "generation": {"temperature": 0.1, "max_tokens": 1024},
            "budget": {"per_task_usd": 2.0},
        }
    )
    plan = router.resolve("recon")
    assert plan.mode == LLMMode.GENERAL
    assert (plan.primary.provider, plan.primary.model) == ("ollama", "llama3.1:8b")
    assert plan.primary.generation.temperature == 0.1
    assert plan.primary.budget.per_task_usd == 2.0

    override_plan = router.resolve(
        "recon",
        {"mode": "general", "provider": "openai", "model": "gpt-4.1", "temperature": 0.7},
    )
    assert override_plan.mode == LLMMode.GENERAL
    assert (override_plan.primary.provider, override_plan.primary.model) == (
        "openai",
        "gpt-4.1",
    )
    assert override_plan.primary.generation.temperature == 0.7


def test_resolve_specialized_and_ordered_fallbacks() -> None:
    router = _router(
        global_config={
            "provider": "openai",
            "model": "gpt-global",
            "fallback_provider": "ollama",
            "fallbacks": [{"provider": "ollama", "model": "llama-global"}],
        }
    )
    cfg = {
        "mode": "specialized",
        "provider": "anthropic",
        "model": "claude-default",
        "specialized_provider": "anthropic",
        "specialized_model": "claude-opus",
        "fallbacks": [
            {"provider": "openai", "model": "gpt-4o"},
            {"provider": "anthropic", "model": "claude-sonnet"},
        ],
        "fallback_provider": "ollama",
    }
    plan = router.resolve("report", cfg)
    assert plan.mode == LLMMode.SPECIALIZED
    assert (plan.primary.provider, plan.primary.model) == ("anthropic", "claude-opus")
    fallback_pairs = [(target.provider, target.model) for target in plan.fallbacks]
    assert fallback_pairs == [
        ("openai", "gpt-4o"),
        ("anthropic", "claude-sonnet"),
        ("ollama", "llama-global"),
    ]


def test_resolve_specialized_falls_back_to_legacy_fields() -> None:
    router = _router(global_config={"provider": "ollama", "model": "llama3"})
    plan = router.resolve(
        "scan",
        {"mode": "specialized", "provider": "openai", "model": "gpt-4o-mini"},
    )
    assert (plan.primary.provider, plan.primary.model) == ("openai", "gpt-4o-mini")

    plan2 = router.resolve("scan", {"mode": "specialized"})
    assert (plan2.primary.provider, plan2.primary.model) == ("ollama", "llama3")


def _catalog() -> ModelCapabilitiesCatalog:
    return ModelCapabilitiesCatalog(
        [
            ModelCapability(
                provider="anthropic",
                model="claude-reasoner",
                supports_structured_output=True,
                reasoning_score=0.95,
                cost_input_usd_per_1k=0.02,
                cost_output_usd_per_1k=0.08,
                avg_latency_ms=3000,
                deployment="cloud",
            ),
            ModelCapability(
                provider="ollama",
                model="qwen-local",
                supports_structured_output=True,
                reasoning_score=0.65,
                code_understanding_score=0.8,
                cost_input_usd_per_1k=0.0,
                cost_output_usd_per_1k=0.0,
                avg_latency_ms=1500,
                deployment="local",
                privacy_level="private",
            ),
            ModelCapability(
                provider="openai",
                model="gpt-fast",
                supports_structured_output=True,
                reasoning_score=0.7,
                cost_input_usd_per_1k=0.01,
                cost_output_usd_per_1k=0.02,
                avg_latency_ms=800,
                deployment="cloud",
            ),
        ]
    )


def test_auto_selects_by_capabilities_and_step_criteria() -> None:
    router = _router(catalog=_catalog())
    cfg = {
        "mode": "auto",
        "auto_criteria": [
            {"capability": "structured_output"},
            {"capability": "reasoning"},
            {"max_cost_usd_per_1k": 0.1},
        ],
        "llm_steps": [
            {
                "purpose": "js_parsing",
                "criteria": {
                    "capability": "structured_output",
                    "max_cost_usd_per_1k": 0.0,
                },
            }
        ],
    }
    plan = router.resolve("analyse", cfg)
    assert plan.mode == LLMMode.AUTO
    assert (plan.primary.provider, plan.primary.model) == ("anthropic", "claude-reasoner")
    assert [(t.provider, t.model) for t in plan.fallbacks] == [
        ("openai", "gpt-fast"),
        ("ollama", "qwen-local"),
    ]

    step_plan = router.resolve("analyse", cfg, llm_step="js_parsing")
    assert (step_plan.primary.provider, step_plan.primary.model) == ("ollama", "qwen-local")


def test_auto_prefer_local_and_filters() -> None:
    router = _router(catalog=_catalog())
    plan = router.resolve(
        "recon",
        {
            "mode": "auto",
            "auto_criteria": {
                "capabilities": ["structured_output"],
                "prefer_local": True,
                "max_latency_ms": 2000,
            },
        },
    )
    assert (plan.primary.provider, plan.primary.model) == ("ollama", "qwen-local")
    assert [(t.provider, t.model) for t in plan.fallbacks] == [("openai", "gpt-fast")]


def test_auto_without_candidates_raises_config_error() -> None:
    router = _router(catalog=ModelCapabilitiesCatalog())
    with pytest.raises(LLMConfigError, match="aucun modèle compatible"):
        router.resolve("recon", {"mode": "auto"})


def test_provider_permissions_intersect_and_fail_closed() -> None:
    router = _router()
    cfg = {
        "mode": "specialized",
        "provider": "anthropic",
        "model": "claude",
        "allowed_providers": ["anthropic", "openai"],
        "fallbacks": [{"provider": "openai", "model": "gpt"}],
    }
    with pytest.raises(LLMConfigError, match="interdit"):
        router.resolve("recon", cfg, gateway_allowed_providers=["openai"])

    plan = router.resolve("recon", cfg, gateway_allowed_providers=["anthropic"])
    assert plan.primary.provider == "anthropic"
    assert plan.fallbacks == ()

    with pytest.raises(LLMConfigError, match="interdit"):
        router.resolve("recon", cfg, gateway_denied_providers=["anthropic"])


def test_generation_budget_and_override_resolution() -> None:
    router = _router(
        global_config={
            "provider": "fake",
            "model": "m",
            "generation": {
                "temperature": 0.1,
                "max_tokens": 1000,
                "top_p": 0.9,
                "timeout_s": 30.0,
            },
            "budget": {"per_task_usd": 10.0, "per_engagement_usd": 50.0},
        }
    )
    plan = router.resolve(
        "recon",
        {
            "mode": "general",
            "generation": {"temperature": 0.3, "max_tokens": 2000},
            "budget": {"per_task_usd": 3.0, "per_engagement_usd": 20.0},
        },
        override={"temperature": 0.5, "max_tokens": 500},
        gateway_budget_usd=5.0,
    )
    gen = plan.primary.generation
    assert gen.temperature == 0.5
    assert gen.max_tokens == 500
    assert gen.top_p == 0.9
    assert gen.timeout_s == 30.0
    budget = plan.primary.budget
    assert budget.per_task_usd == 3.0
    assert budget.per_engagement_usd == 5.0
    assert budget.per_agent_daily_usd == 5.0
    assert budget.hard_limit_usd == 5.0


async def test_complete_success_applies_resolved_params_and_records_usage() -> None:
    provider = FakeProvider(
        results=[LLMResponse(text="hello", provider="fake", model="x", cost_usd=0.02)]
    )
    budget = BudgetTracker()
    router = _router(
        provider=provider,
        global_config={
            "provider": "fake",
            "model": "fake-model",
            "generation": {"temperature": 0.4, "max_tokens": 256},
            "budget": {"per_task_usd": 1.0},
        },
        budget=budget,
    )
    engagement_id = uuid.uuid4()
    response = await router.complete(
        "recon",
        None,
        LLMRequest(system="sys", messages=[{"role": "user", "content": "hi"}]),
        engagement_id=engagement_id,
    )
    assert response.text == "hello"
    assert response.provider == "fake"
    assert response.fallback_used is False
    assert response.to_usage().total_tokens >= 0
    model, forwarded = provider.calls[0]
    assert model == "fake-model"
    assert forwarded.temperature == 0.4
    assert forwarded.max_tokens == 256
    snapshot = budget.snapshot(agent_id="recon", engagement_id=engagement_id)
    assert snapshot.task_usd == pytest.approx(0.02)

    explicit = await router.complete(
        "recon",
        None,
        LLMRequest(temperature=0.9, max_tokens=32),
        engagement_id=engagement_id,
    )
    assert explicit.text == "hello"
    forwarded_explicit = provider.calls[1][1]
    assert forwarded_explicit.temperature == 0.9
    assert forwarded_explicit.max_tokens == 32


async def test_complete_fallback_on_error_and_timeout() -> None:
    primary = FakeProvider(
        "primary",
        results=[LLMProviderError("boom", provider="primary", model="m")],
    )
    fallback = FakeProvider(
        "fallback",
        results=[LLMResponse(text="saved", provider="fallback", model="f", cost_usd=0.01)],
    )
    router = _router(
        provider=primary,
        extra_providers=[fallback],
        global_config={
            "provider": "primary",
            "model": "m",
            "fallbacks": [{"provider": "fallback", "model": "f"}],
        },
    )
    response = await router.complete("recon", None, LLMRequest())
    assert response.text == "saved"
    assert response.provider == "fallback"
    assert response.fallback_used is True
    assert len(primary.calls) == 1
    assert len(fallback.calls) == 1

    slow = FakeProvider(
        "slow",
        results=[LLMResponse(text="late", provider="slow", model="m")],
        delay_s=0.2,
    )
    quick = FakeProvider(
        "quick",
        results=[LLMResponse(text="fast", provider="quick", model="f")],
    )
    timeout_router = _router(
        provider=slow,
        extra_providers=[quick],
        global_config={
            "provider": "slow",
            "model": "m",
            "generation": {"timeout_s": 0.02},
            "fallbacks": [{"provider": "quick", "model": "f"}],
        },
    )
    timeout_response = await timeout_router.complete("recon", None, LLMRequest())
    assert timeout_response.text == "fast"
    assert timeout_response.fallback_used is True


async def test_complete_all_failed_raises_aggregate_error() -> None:
    primary = FakeProvider(
        "primary",
        results=[LLMProviderError("primary down", provider="primary", model="m")],
    )
    fallback = FakeProvider(
        "fallback",
        results=[LLMTimeoutError("fallback timeout", provider="fallback", model="f")],
    )
    router = _router(
        provider=primary,
        extra_providers=[fallback],
        global_config={
            "provider": "primary",
            "model": "m",
            "fallbacks": [{"provider": "fallback", "model": "f"}],
        },
    )
    with pytest.raises(LLMAllProvidersFailedError) as exc_info:
        await router.complete("recon", None, LLMRequest())
    assert len(exc_info.value.errors) == 2


async def test_circuit_breaker_opens_and_skips_primary() -> None:
    primary = FakeProvider(
        "primary",
        results=[LLMProviderError("down", provider="primary", model="m")],
    )
    fallback = FakeProvider(
        "fallback",
        results=[LLMResponse(text="fallback", provider="fallback", model="f")],
    )
    breaker = CircuitBreaker(failure_threshold=2, recovery_timeout_s=60.0)
    router = _router(
        provider=primary,
        extra_providers=[fallback],
        breaker=breaker,
        global_config={
            "provider": "primary",
            "model": "m",
            "fallbacks": [{"provider": "fallback", "model": "f"}],
        },
    )
    for _ in range(2):
        response = await router.complete("recon", None, LLMRequest())
        assert response.provider == "fallback"
    assert len(primary.calls) == 2
    third = await router.complete("recon", None, LLMRequest())
    assert third.provider == "fallback"
    assert len(primary.calls) == 2


async def test_budget_blocks_before_provider_call_and_never_falls_back() -> None:
    provider = FakeProvider("primary")
    fallback = FakeProvider("fallback")
    budget = BudgetTracker()
    router = _router(
        provider=provider,
        extra_providers=[fallback],
        budget=budget,
        global_config={
            "provider": "primary",
            "model": "m",
            "budget": {"per_task_usd": 1.0},
            "fallbacks": [{"provider": "fallback", "model": "f"}],
        },
    )
    engagement_id = uuid.uuid4()
    await budget.post_record(
        agent_id="recon",
        engagement_id=engagement_id,
        task_id="t1",
        usage=LLMUsage(cost_usd=1.5),
    )
    with pytest.raises(LLMBudgetExceededError) as exc_info:
        await router.complete(
            "recon", None, LLMRequest(), engagement_id=engagement_id, task_id="t1"
        )
    assert exc_info.value.scope == "per_task_usd"
    assert provider.calls == []
    assert fallback.calls == []

    # Estimation pré-appel bloquante via la tarification provider.
    priced = FakeProvider("priced", prices={"m": (0.0, 1.0)})
    estimated_router = _router(
        provider=priced,
        global_config={
            "provider": "priced",
            "model": "m",
            "budget": {"per_task_usd": 0.01},
        },
    )
    with pytest.raises(LLMBudgetExceededError):
        await estimated_router.complete(
            "recon", None, LLMRequest(max_tokens=100), engagement_id=engagement_id
        )
    assert priced.calls == []


async def test_token_budget_caps_request_and_exhausts() -> None:
    provider = FakeProvider(
        results=[
            LLMResponse(
                text="big",
                provider="fake",
                model="m",
                input_tokens=60,
                output_tokens=50,
            )
        ]
    )
    router = _router(
        provider=provider,
        global_config={
            "provider": "fake",
            "model": "m",
            "generation": {"max_tokens": 500},
        },
    )
    engagement_id = uuid.uuid4()
    response = await router.complete(
        "recon",
        None,
        LLMRequest(),
        engagement_id=engagement_id,
        task_id="task-1",
        token_budget=100,
    )
    assert response.text == "big"
    assert provider.calls[0][1].max_tokens == 100
    with pytest.raises(LLMTokenBudgetExceededError):
        await router.complete(
            "recon",
            None,
            LLMRequest(),
            engagement_id=engagement_id,
            task_id="task-1",
            token_budget=100,
        )
    assert len(provider.calls) == 1


async def test_complete_for_task_integrates_agent_spec_task_and_context() -> None:
    provider = FakeProvider(
        "ollama",
        results=[LLMResponse(text="done", provider="ollama", model="m", cost_usd=0.05)],
    )
    router = _router(
        provider=provider,
        global_config={"provider": "ollama", "model": "m"},
    )
    spec = AgentSpecYAML(
        id="recon",
        version="1.0.0",
        agent_type="recon",
        title="Recon",
        prompt_system="Prompt",
        permissions=AgentPermissionSchema(llm_budget_usd=2.0),
        llm_config=AgentLLMConfigSchema(
            mode="specialized",
            provider="ollama",
            model="m",
            gateway="ollama",
            temperature=0.3,
            budget_cap_usd=1.0,
        ),
    )
    engagement_id = uuid.uuid4()
    task_id = uuid.uuid4()
    task = AgentTask(
        id=task_id,
        engagement_id=engagement_id,
        agent_id="recon",
        phase="recon",
        context_ref=AgentContext.reference_for(engagement_id, "recon", task_id),
        timeout_ms=4000,
        token_budget=500,
        llm_override={"temperature": 0.8, "max_tokens": 64},
    )
    context = AgentContext.for_task(
        task,
        permissions={
            "llm_provider_allowlist": ["ollama"],
            "llm_gateway_allowlist": ["ollama"],
            "llm_budget_usd": 1.0,
        },
    )
    response = await router.complete_for_task(
        task,
        context,
        spec,
        LLMRequest(system="s", messages=[{"role": "user", "content": "go"}]),
    )
    assert response.text == "done"
    assert isinstance(response.to_usage(), LLMUsage)
    assert response.fallback_used is False
    assert provider.calls[0][0] == "m"
    forwarded = provider.calls[0][1]
    assert forwarded.temperature == 0.8
    assert forwarded.max_tokens == 64
    assert forwarded.timeout_s == 4.0

    denied_context = AgentContext.for_task(
        task, permissions={"llm_provider_allowlist": ["anthropic"]}
    )
    with pytest.raises(LLMConfigError, match="interdit"):
        await router.complete_for_task(task, denied_context, spec, LLMRequest())

    denied_gateway = AgentContext.for_task(
        task, permissions={"llm_gateway_allowlist": ["openrouter"]}
    )
    with pytest.raises(LLMConfigError, match="gateway .* interdit"):
        await router.complete_for_task(task, denied_gateway, spec, LLMRequest())


async def test_gateway_dimension_routes_same_model_across_gateways() -> None:
    openrouter = FakeProvider(
        "openrouter",
        results=[
            LLMResponse(
                text="via gateway",
                provider="openrouter",
                model="claude",
                cost_usd=0.01,
            )
        ],
    )
    direct = FakeProvider("anthropic")
    catalog = ModelCapabilitiesCatalog(
        [
            ModelCapability(
                provider="anthropic",
                model="claude",
                gateway="anthropic",
                avg_latency_ms=100,
            ),
            ModelCapability(
                provider="anthropic",
                model="claude",
                gateway="openrouter",
                supports_structured_output=True,
                avg_latency_ms=200,
            ),
        ]
    )
    router = _router(
        provider=direct,
        extra_providers=[openrouter],
        catalog=catalog,
        global_config={
            "provider": "anthropic",
            "model": "claude",
            "gateway": "openrouter",
        },
    )
    plan = router.resolve("recon")
    assert (plan.primary.gateway, plan.primary.provider, plan.primary.model) == (
        "openrouter",
        "anthropic",
        "claude",
    )
    response = await router.complete("recon", None, LLMRequest())
    assert response.provider == "anthropic"
    assert response.gateway == "openrouter"
    assert response.to_usage().gateway == "openrouter"
    assert len(openrouter.calls) == 1
    assert direct.calls == []

    auto_plan = router.resolve(
        "recon",
        {"mode": "auto"},
        gateway_allowed_gateways=["anthropic"],
    )
    assert auto_plan.primary.gateway == "anthropic"


def test_gateway_permissions_intersect_and_filter_fallbacks() -> None:
    router = _router()
    cfg = {
        "mode": "specialized",
        "provider": "anthropic",
        "model": "claude",
        "gateway": "openrouter",
        "allowed_gateways": ["openrouter", "anthropic"],
        "fallbacks": [
            {
                "provider": "anthropic",
                "model": "claude",
                "gateway": "anthropic",
            }
        ],
    }
    with pytest.raises(LLMConfigError, match="gateway .* interdit"):
        router.resolve("recon", cfg, gateway_allowed_gateways=["anthropic"])

    plan = router.resolve("recon", cfg, gateway_denied_gateways=["anthropic"])
    assert plan.primary.gateway == "openrouter"
    assert plan.fallbacks == ()


def test_auto_privacy_and_deployment_filters() -> None:
    router = _router(
        catalog=ModelCapabilitiesCatalog(
            [
                ModelCapability(
                    provider="anthropic",
                    model="cloud-model",
                    deployment="cloud",
                    privacy_level="public",
                ),
                ModelCapability(
                    provider="ollama",
                    model="local-model",
                    deployment="local",
                    privacy_level="private",
                ),
            ]
        )
    )
    plan = router.resolve(
        "recon",
        {
            "mode": "auto",
            "auto_criteria": {
                "allowed_deployments": ["local"],
                "allowed_privacy_levels": ["private"],
            },
        },
    )
    assert (plan.primary.provider, plan.primary.model) == ("ollama", "local-model")
    assert plan.fallbacks == ()


def test_legacy_fallback_uses_valid_model_for_fallback_provider() -> None:
    router = _router(
        catalog=ModelCapabilitiesCatalog(
            [ModelCapability(provider="openai", model="gpt-fallback")]
        ),
        global_config={
            "provider": "anthropic",
            "model": "claude-primary",
            "fallback_provider": "openai",
        },
    )
    plan = router.resolve("recon")
    assert [(t.gateway, t.provider, t.model) for t in plan.fallbacks] == [
        ("openai", "openai", "gpt-fallback")
    ]


def test_agent_spec_schema_accepts_extended_llm_config_without_breaking_defaults() -> None:
    default = AgentLLMConfigSchema()
    assert default.model_dump(exclude_none=True) == {"mode": "general", "temperature": 0.2}
    extended = AgentLLMConfigSchema(
        mode="auto",
        specialization="reconnaissance",
        specialized_provider="anthropic",
        specialized_model="claude-opus",
        specialized_gateway="openrouter",
        auto_criteria=[{"capability": "structured_output"}],
        fallbacks=[{"provider": "openai", "model": "gpt-4o", "gateway": "openrouter"}],
        budget={"per_task_usd": 3.0},
        generation={"temperature": 0.1, "max_tokens": 2048},
        allowed_providers=["anthropic", "openai"],
        denied_providers=["legacy"],
        allowed_gateways=["openrouter"],
        denied_gateways=["legacy-gateway"],
        llm_steps={"js_parsing": {"capability": "structured_output"}},
    )
    parsed = AgentLLMConfig.model_validate(
        extended.model_dump(exclude_none=True, exclude_unset=True)
    )
    assert parsed.mode == LLMMode.AUTO
    assert parsed.specialization == "reconnaissance"
    assert parsed.auto_criteria.capabilities == ["structured_output"]
    assert parsed.llm_steps["js_parsing"].capabilities == ["structured_output"]
    assert parsed.budget.per_task_usd == 3.0
    assert parsed.generation.max_tokens == 2048
    assert parsed.specialized_gateway == "openrouter"
    assert parsed.allowed_gateways == ["openrouter"]
    assert parsed.denied_gateways == ["legacy-gateway"]
    assert parsed.fallbacks[0].gateway_id == "openrouter"


def test_provider_registry_unknown_provider_raises() -> None:
    registry = LLMProviderRegistry([FakeProvider("known")])
    with pytest.raises(LLMConfigError):
        registry.get("missing")


def test_all_agent_yaml_configs_parse_and_resolve() -> None:
    loader = AgentSpecLoader(Path("agents"))
    router = _router(global_config={"provider": "anthropic", "model": "claude-global"})
    for spec_file in loader.load_all():
        spec = spec_file.spec
        plan = router.resolve(spec.id, spec.llm_config)
        assert plan.primary.provider
        assert plan.primary.model
        assert plan.primary.generation.temperature is not None
