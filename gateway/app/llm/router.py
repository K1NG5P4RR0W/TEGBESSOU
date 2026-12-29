"""LLM Router partagé MVP (P1b.11) — DEC-006/DEC-008.

Responsabilités :
- résolution par agent des trois modes `general`, `specialized`, `auto` ;
- sélection provider/modèle extensible via `LLMProviderRegistry` et
  `ModelCapabilitiesCatalog` injectable ;
- résolution des paramètres de génération et budgets par agent ;
- chaîne de fallback ordonnée, timeouts et circuit breaker ;
- enforcement budgétaire bloquant au niveau du Router ;
- intégration AgentSpec / AgentTask / AgentContext / LLMOverride / LLMUsage.

Le LLM ne décide jamais de ses permissions : les restrictions provider
proviennent de la config Gateway/AgentSpec et sont intersectées avec les
permissions effectives fournies par le Gateway (`AgentContext.permissions`).
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ValidationError

from app.agents.contracts import LLMOverride
from app.llm.base import (
    CircuitOpenError,
    LLMAllProvidersFailedError,
    LLMConfigError,
    LLMProvider,
    LLMProviderError,
    LLMProviderRegistry,
    LLMRequest,
    LLMResponse,
    LLMTimeoutError,
    LLMTokenBudgetExceededError,
)
from app.llm.budget import BudgetTracker
from app.llm.catalog import ModelCapabilitiesCatalog
from app.llm.circuit_breaker import CircuitBreaker
from app.llm.config import (
    AgentLLMConfig,
    AutoCriteria,
    BudgetLimits,
    GenerationParams,
    LLMMode,
    effective_budget,
    effective_generation,
    parse_agent_llm_config,
)


@dataclass(frozen=True, slots=True)
class LLMTarget:
    """Cible résolue gateway/provider/modèle avec paramètres et budget effectifs.

    `gateway` désigne l'adaptateur/endpoint à appeler ; `provider` désigne le
    fournisseur du modèle (souvent identique à `gateway` pour une API directe).
    """

    provider: str
    model: str
    mode: LLMMode
    generation: GenerationParams
    budget: BudgetLimits
    specialization: str | None = None
    gateway: str = ""

    def __post_init__(self) -> None:
        if not self.gateway:
            object.__setattr__(self, "gateway", self.provider.strip().lower())


@dataclass(frozen=True, slots=True)
class RoutingPlan:
    """Plan de routage : cible primaire + chaîne de fallback ordonnée."""

    agent_id: str
    mode: LLMMode
    primary: LLMTarget
    fallbacks: tuple[LLMTarget, ...] = ()

    @property
    def targets(self) -> tuple[LLMTarget, ...]:
        return (self.primary, *self.fallbacks)


def _normalize_provider_set(
    value: Collection[str] | str | None,
) -> set[str] | None:
    if value is None:
        return None
    if isinstance(value, str):
        return {value.strip().lower()} if value.strip() else set()
    return {str(item).strip().lower() for item in value if str(item).strip()}


def _intersect_allowed(*sets: set[str] | None) -> set[str] | None:
    defined = [value for value in sets if value is not None]
    if not defined:
        return None
    result = set(defined[0])
    for value in defined[1:]:
        result &= value
    return result


def _union_denied(*sets: set[str] | None) -> set[str]:
    result: set[str] = set()
    for value in sets:
        if value:
            result |= value
    return result


def _parse_override(override: Any) -> LLMOverride | None:
    if override is None:
        return None
    if isinstance(override, LLMOverride):
        return override
    if isinstance(override, BaseModel):
        data = override.model_dump(exclude_none=True, exclude_unset=True)
    elif isinstance(override, Mapping):
        data = dict(override)
    else:
        raise LLMConfigError(f"surcharge LLM invalide: {type(override).__name__}")
    try:
        return LLMOverride.model_validate(data)
    except ValidationError as exc:
        raise LLMConfigError(f"surcharge LLM invalide: {exc}") from exc


class LLMRouter:
    """Service central de routage LLM partagé par tous les agents."""

    def __init__(
        self,
        *,
        global_config: AgentLLMConfig | Mapping[str, Any] | None = None,
        providers: LLMProviderRegistry | Collection[LLMProvider] | Mapping[str, LLMProvider]
        | None = None,
        catalog: ModelCapabilitiesCatalog | None = None,
        budget_tracker: BudgetTracker | None = None,
        circuit_breaker: CircuitBreaker | None = None,
    ) -> None:
        self._global_config = parse_agent_llm_config(global_config)
        if isinstance(providers, LLMProviderRegistry):
            self._providers = providers
        else:
            self._providers = LLMProviderRegistry(providers)
        self._catalog = catalog or ModelCapabilitiesCatalog()
        self._budget = budget_tracker or BudgetTracker()
        self._breaker = circuit_breaker or CircuitBreaker()

    @property
    def global_config(self) -> AgentLLMConfig:
        return self._global_config

    @property
    def providers(self) -> LLMProviderRegistry:
        return self._providers

    @property
    def catalog(self) -> ModelCapabilitiesCatalog:
        return self._catalog

    @property
    def budget_tracker(self) -> BudgetTracker:
        return self._budget

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._breaker

    def resolve(
        self,
        agent_id: str,
        agent_llm_config: Any = None,
        *,
        override: LLMOverride | Mapping[str, Any] | None = None,
        llm_step: str | None = None,
        gateway_allowed_providers: Collection[str] | str | None = None,
        gateway_denied_providers: Collection[str] | str | None = None,
        gateway_allowed_gateways: Collection[str] | str | None = None,
        gateway_denied_gateways: Collection[str] | str | None = None,
        gateway_budget_usd: float | None = None,
    ) -> RoutingPlan:
        """Résout la cible primaire et les fallbacks pour un agent."""
        if not agent_id or not str(agent_id).strip():
            raise LLMConfigError("agent_id requis pour le routage LLM")
        agent_cfg = parse_agent_llm_config(agent_llm_config)
        global_cfg = self._global_config
        mode = agent_cfg.mode
        generation = effective_generation(global_cfg, agent_cfg)
        budget = effective_budget(global_cfg, agent_cfg).capped_by(gateway_budget_usd)

        allowed = _intersect_allowed(
            _normalize_provider_set(global_cfg.allowed_providers),
            _normalize_provider_set(agent_cfg.allowed_providers),
            _normalize_provider_set(gateway_allowed_providers),
        )
        denied = _union_denied(
            _normalize_provider_set(global_cfg.denied_providers),
            _normalize_provider_set(agent_cfg.denied_providers),
            _normalize_provider_set(gateway_denied_providers),
        )
        allowed_gateways = _intersect_allowed(
            _normalize_provider_set(global_cfg.allowed_gateways),
            _normalize_provider_set(agent_cfg.allowed_gateways),
            _normalize_provider_set(gateway_allowed_gateways),
        )
        denied_gateways = _union_denied(
            _normalize_provider_set(global_cfg.denied_gateways),
            _normalize_provider_set(agent_cfg.denied_gateways),
            _normalize_provider_set(gateway_denied_gateways),
        )

        provider: str
        model: str
        configured_gateway: str | None = None
        fallback_triples: list[tuple[str, str, str]] = []

        if mode == LLMMode.AUTO:
            criteria = self._criteria_for_step(agent_cfg, llm_step)
            candidates = self._catalog.select(
                criteria,
                allowed_providers=allowed,
                denied_providers=denied,
                allowed_gateways=allowed_gateways,
                denied_gateways=denied_gateways,
            )
            if not candidates:
                raise LLMConfigError(
                    f"mode auto: aucun modèle compatible pour agent={agent_id!r} "
                    f"critères={criteria.model_dump()}"
                )
            first = candidates[0]
            provider = first.provider.strip().lower()
            model = first.model.strip()
            configured_gateway = first.gateway
            fallback_triples.extend(
                (
                    candidate.gateway_id,
                    candidate.provider.strip().lower(),
                    candidate.model.strip(),
                )
                for candidate in candidates[1:]
            )
        elif mode == LLMMode.SPECIALIZED:
            provider = (
                agent_cfg.specialized_provider
                or agent_cfg.provider
                or global_cfg.provider
                or ""
            )
            model = (
                agent_cfg.specialized_model or agent_cfg.model or global_cfg.model or ""
            )
            configured_gateway = (
                agent_cfg.specialized_gateway
                or agent_cfg.gateway
                or global_cfg.gateway
            )
            provider, model = self._require_target(provider, model, mode, agent_id)
        else:
            provider = agent_cfg.provider or global_cfg.provider or ""
            model = agent_cfg.model or global_cfg.model or ""
            configured_gateway = agent_cfg.gateway or global_cfg.gateway
            provider, model = self._require_target(provider, model, mode, agent_id)

        provider = provider.strip().lower()
        model = model.strip()

        parsed_override = _parse_override(override)
        if parsed_override is not None:
            if parsed_override.provider:
                provider = parsed_override.provider.strip().lower()
            if parsed_override.model:
                model = parsed_override.model.strip()
            if parsed_override.gateway:
                configured_gateway = parsed_override.gateway
            generation = generation.merged_with(
                GenerationParams(
                    temperature=parsed_override.temperature,
                    max_tokens=parsed_override.max_tokens,
                )
            )

        gateway = self._normalize_gateway(provider, configured_gateway)
        if not self._is_name_allowed(provider, allowed, denied):
            raise LLMConfigError(
                f"fournisseur {provider!r} interdit par la politique "
                f"pour agent={agent_id!r}"
            )
        if not self._is_name_allowed(gateway, allowed_gateways, denied_gateways):
            raise LLMConfigError(
                f"gateway {gateway!r} interdit par la politique "
                f"pour agent={agent_id!r}"
            )

        # Fallbacks : candidats auto classés, puis config agent, puis globaux.
        agent_targets = [
            (target.gateway_id, target.provider.strip().lower(), target.model.strip())
            for target in agent_cfg.fallbacks
        ]
        global_targets = [
            (target.gateway_id, target.provider.strip().lower(), target.model.strip())
            for target in global_cfg.fallbacks
        ]
        known_targets = [*fallback_triples, *agent_targets, *global_targets]
        fallback_triples.extend(agent_targets)
        fallback_triples.extend(
            self._legacy_fallbacks(
                agent_cfg,
                global_cfg,
                provider,
                model,
                known_targets,
            )
        )
        fallback_triples.extend(global_targets)
        fallback_triples.extend(
            self._legacy_fallbacks(
                global_cfg,
                global_cfg,
                provider,
                model,
                known_targets,
            )
        )

        seen: set[tuple[str, str, str]] = {(gateway, provider, model)}
        fallback_targets: list[LLMTarget] = []
        for fb_gateway, fb_provider, fb_model in fallback_triples:
            fb_provider = fb_provider.strip().lower()
            fb_model = fb_model.strip()
            fb_gateway = self._normalize_gateway(fb_provider, fb_gateway)
            if not fb_provider or not fb_model:
                continue
            key = (fb_gateway, fb_provider, fb_model)
            if key in seen:
                continue
            seen.add(key)
            if not self._is_name_allowed(fb_provider, allowed, denied):
                continue
            if not self._is_name_allowed(fb_gateway, allowed_gateways, denied_gateways):
                continue
            fallback_targets.append(
                LLMTarget(
                    provider=fb_provider,
                    model=fb_model,
                    gateway=fb_gateway,
                    mode=mode,
                    generation=generation,
                    budget=budget,
                    specialization=agent_cfg.specialization,
                )
            )

        primary = LLMTarget(
            provider=provider,
            model=model,
            gateway=gateway,
            mode=mode,
            generation=generation,
            budget=budget,
            specialization=agent_cfg.specialization,
        )
        return RoutingPlan(
            agent_id=agent_id,
            mode=mode,
            primary=primary,
            fallbacks=tuple(fallback_targets),
        )

    @staticmethod
    def _require_target(
        provider: str,
        model: str,
        mode: LLMMode,
        agent_id: str,
    ) -> tuple[str, str]:
        provider = provider.strip()
        model = model.strip()
        if not provider or not model:
            raise LLMConfigError(
                f"mode {mode.value}: provider/modèle manquant pour agent={agent_id!r} "
                f"(provider={provider!r}, model={model!r})"
            )
        return provider, model

    @staticmethod
    def _criteria_for_step(cfg: AgentLLMConfig, llm_step: str | None) -> AutoCriteria:
        criteria = cfg.auto_criteria
        if llm_step and llm_step in cfg.llm_steps:
            criteria = criteria.merged_with(cfg.llm_steps[llm_step])
        return criteria

    @staticmethod
    def _normalize_gateway(provider: str, gateway: str | None) -> str:
        normalized_provider = provider.strip().lower()
        if isinstance(gateway, str) and gateway.strip():
            return gateway.strip().lower()
        return normalized_provider

    @staticmethod
    def _is_name_allowed(
        name: str,
        allowed: set[str] | None,
        denied: set[str],
    ) -> bool:
        normalized = name.strip().lower()
        if normalized in denied:
            return False
        if allowed is not None and normalized not in allowed:
            return False
        return True

    @classmethod
    def _is_provider_allowed(
        cls,
        provider: str,
        allowed: set[str] | None,
        denied: set[str],
    ) -> bool:
        return cls._is_name_allowed(provider, allowed, denied)

    def _legacy_fallbacks(
        self,
        cfg: AgentLLMConfig,
        global_cfg: AgentLLMConfig,
        primary_provider: str,
        primary_model: str,
        known_targets: list[tuple[str, str, str]],
    ) -> list[tuple[str, str, str]]:
        """Résout l'ancien `fallback_provider` vers un modèle réellement valide.

        L'ancien format ne précise pas de modèle pour le fallback : on réutilise
        un modèle déjà configuré/catalogué pour ce provider au lieu de fabriquer
        un couple inter-provider incohérent (ex. openai/claude-sonnet).
        """
        provider = cfg.fallback_provider
        if not provider:
            return []
        provider_key = provider.strip().lower()
        model: str | None = None
        gateway: str | None = None

        if (
            global_cfg.provider
            and global_cfg.model
            and global_cfg.provider.strip().lower() == provider_key
        ):
            model = global_cfg.model.strip()
            gateway = global_cfg.gateway
        if not model:
            for known_gateway, known_provider, known_model in known_targets:
                if known_provider == provider_key and known_model:
                    gateway = known_gateway
                    model = known_model
                    break
        if not model:
            for capability in self._catalog.list_models():
                if capability.provider.strip().lower() == provider_key:
                    gateway = capability.gateway_id
                    model = capability.model.strip()
                    break
        if not model and provider_key == primary_provider.strip().lower():
            model = primary_model.strip()
            gateway = None
        if not model:
            return []
        return [(gateway or provider_key, provider_key, model)]

    def _resolve_cost(
        self,
        adapter: LLMProvider,
        target: LLMTarget,
        input_tokens: int,
        output_tokens: int,
    ) -> float:
        cost = adapter.estimate_cost(target.model, input_tokens, output_tokens)
        if cost > 0:
            return cost
        catalog_cost = self._catalog.cost_for(
            target.provider,
            target.model,
            input_tokens,
            output_tokens,
            gateway=target.gateway,
        )
        return catalog_cost if catalog_cost is not None else 0.0

    @staticmethod
    def _estimate_input_tokens(request: LLMRequest) -> int:
        """Estimation déterministe grossière (4 caractères/token) pré-appel."""
        chars = len(request.system or "")
        chars += sum(len(message.content) for message in request.messages)
        return (chars + 3) // 4 if chars else 0

    async def complete(
        self,
        agent_id: str,
        agent_llm_config: Any,
        request: LLMRequest,
        *,
        engagement_id: object | None = None,
        task_id: object | None = None,
        override: LLMOverride | Mapping[str, Any] | None = None,
        llm_step: str | None = None,
        gateway_allowed_providers: Collection[str] | str | None = None,
        gateway_denied_providers: Collection[str] | str | None = None,
        gateway_allowed_gateways: Collection[str] | str | None = None,
        gateway_denied_gateways: Collection[str] | str | None = None,
        gateway_budget_usd: float | None = None,
        timeout_s: float | None = None,
        token_budget: int | None = None,
    ) -> LLMResponse:
        """Résout, contrôle le budget puis exécute avec fallback/circuit breaker."""
        plan = self.resolve(
            agent_id,
            agent_llm_config,
            override=override,
            llm_step=llm_step,
            gateway_allowed_providers=gateway_allowed_providers,
            gateway_denied_providers=gateway_denied_providers,
            gateway_allowed_gateways=gateway_allowed_gateways,
            gateway_denied_gateways=gateway_denied_gateways,
            gateway_budget_usd=gateway_budget_usd,
        )

        remaining_tokens: int | None = None
        if token_budget is not None and token_budget > 0:
            remaining_tokens = self._budget.remaining_tokens(
                agent_id=agent_id,
                engagement_id=engagement_id,
                task_id=task_id,
                token_budget=token_budget,
            )
            if remaining_tokens <= 0:
                spent = self._budget.snapshot(
                    agent_id=agent_id, engagement_id=engagement_id, task_id=task_id
                ).task_tokens
                raise LLMTokenBudgetExceededError(
                    f"budget de tokens épuisé pour agent={agent_id!r} "
                    f"({spent}/{token_budget})",
                    token_budget=token_budget,
                    spent_tokens=spent,
                )

        errors: list[Exception] = []
        for index, target in enumerate(plan.targets):
            adapter = self._providers.get(target.gateway)
            prepared = self._prepare_request(
                request=request,
                target=target,
                task_timeout_s=timeout_s,
                remaining_tokens=remaining_tokens,
            )
            estimated_cost = self._resolve_cost(
                adapter,
                target,
                self._estimate_input_tokens(prepared),
                prepared.max_tokens,
            )
            reservation = await self._budget.reserve(
                agent_id=agent_id,
                engagement_id=engagement_id,
                task_id=task_id,
                estimated_cost_usd=estimated_cost,
                limits=target.budget,
            )
            try:
                try:
                    self._breaker.before_call(target.gateway, target.model)
                except CircuitOpenError as exc:
                    errors.append(exc)
                    continue

                started = time.perf_counter()
                try:
                    call = adapter.complete(target.model, prepared)
                    if prepared.timeout_s is not None:
                        response = await asyncio.wait_for(call, timeout=prepared.timeout_s)
                    else:
                        response = await call
                except TimeoutError:
                    self._breaker.record_failure(target.gateway, target.model)
                    errors.append(
                        LLMTimeoutError(
                            f"timeout LLM {target.gateway}/{target.model}",
                            provider=target.provider,
                            model=target.model,
                        )
                    )
                    continue
                except LLMProviderError as exc:
                    self._breaker.record_failure(target.gateway, target.model)
                    errors.append(exc)
                    continue
                except LLMConfigError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    wrapped = LLMProviderError(
                        f"erreur inattendue fournisseur {target.gateway}: {exc}",
                        provider=target.provider,
                        model=target.model,
                        retryable=True,
                    )
                    self._breaker.record_failure(target.gateway, target.model)
                    errors.append(wrapped)
                    continue

                self._breaker.record_success(target.gateway, target.model)
                measured_latency_ms = int((time.perf_counter() - started) * 1000)
                cost = response.cost_usd
                if cost <= 0:
                    cost = self._resolve_cost(
                        adapter, target, response.input_tokens, response.output_tokens
                    )
                completed = response.model_copy(
                    update={
                        "provider": target.provider,
                        "model": target.model,
                        "gateway": target.gateway,
                        "cost_usd": cost,
                        "latency_ms": (
                            response.latency_ms
                            if response.latency_ms is not None
                            else measured_latency_ms
                        ),
                        "fallback_used": index > 0,
                    }
                )
                await self._budget.commit(reservation, usage=completed.to_usage())
                return completed
            finally:
                await self._budget.release(reservation)

        raise LLMAllProvidersFailedError(errors)

    def _prepare_request(
        self,
        *,
        request: LLMRequest,
        target: LLMTarget,
        task_timeout_s: float | None,
        remaining_tokens: int | None,
    ) -> LLMRequest:
        explicit = request.model_fields_set
        generation = target.generation
        updates: dict[str, Any] = {}
        if "temperature" not in explicit:
            if generation.temperature is not None:
                updates["temperature"] = generation.temperature
        if "max_tokens" not in explicit:
            if generation.max_tokens is not None:
                updates["max_tokens"] = generation.max_tokens
        if "top_p" not in explicit and generation.top_p is not None:
            updates["top_p"] = generation.top_p

        timeouts = [
            value
            for value in (generation.timeout_s, request.timeout_s, task_timeout_s)
            if value is not None and value > 0
        ]
        if timeouts:
            updates["timeout_s"] = min(timeouts)

        prepared = request.model_copy(update=updates)
        max_tokens = prepared.max_tokens
        if remaining_tokens is not None:
            max_tokens = min(max_tokens, remaining_tokens)
        if max_tokens <= 0:
            raise LLMTokenBudgetExceededError(
                "budget de tokens épuisé pour cet appel",
                token_budget=remaining_tokens or 0,
                spent_tokens=0,
            )
        if max_tokens != prepared.max_tokens:
            prepared = prepared.model_copy(update={"max_tokens": max_tokens})
        return prepared

    async def complete_for_task(
        self,
        task: Any,
        context: Any,
        agent_spec: Any,
        request: LLMRequest,
        *,
        llm_step: str | None = None,
    ) -> LLMResponse:
        """Exécute un appel LLM en utilisant les contrats inter-agents P1b.10.

        - `task` : AgentTask (llm_override, timeout_ms, token_budget) ;
        - `context` : AgentContext (permissions effectives Gateway) ;
        - `agent_spec` : AgentSpec P1b.8 ou AgentSpecYAML P1b.9.
        """
        task_agent_id = getattr(task, "agent_id", None)
        if not isinstance(task_agent_id, str) or not task_agent_id:
            raise LLMConfigError("AgentTask sans agent_id valide")

        agent_llm_config = self._extract_agent_llm_config(agent_spec)
        permissions = self._effective_permissions(context, agent_spec)

        allowed: Collection[str] | None = None
        if "llm_provider_allowlist" in permissions:
            allowed = permissions["llm_provider_allowlist"]
        elif "allowed_providers" in permissions:
            allowed = permissions["allowed_providers"]
        denied: Collection[str] | None = None
        if "llm_provider_denylist" in permissions:
            denied = permissions["llm_provider_denylist"]
        elif "denied_providers" in permissions:
            denied = permissions["denied_providers"]

        allowed_gateways: Collection[str] | None = None
        if "llm_gateway_allowlist" in permissions:
            allowed_gateways = permissions["llm_gateway_allowlist"]
        elif "allowed_gateways" in permissions:
            allowed_gateways = permissions["allowed_gateways"]
        denied_gateways: Collection[str] | None = None
        if "llm_gateway_denylist" in permissions:
            denied_gateways = permissions["llm_gateway_denylist"]
        elif "denied_gateways" in permissions:
            denied_gateways = permissions["denied_gateways"]

        budget_cap_raw = permissions.get("llm_budget_usd")
        budget_cap: float | None = None
        if isinstance(budget_cap_raw, (int, float)) and not isinstance(budget_cap_raw, bool):
            if budget_cap_raw > 0:
                budget_cap = float(budget_cap_raw)
        context_remaining = getattr(context, "llm_budget_remaining", None)
        if (
            isinstance(context_remaining, (int, float))
            and not isinstance(context_remaining, bool)
            and context_remaining > 0
        ):
            remaining_cap = float(context_remaining)
            budget_cap = (
                min(budget_cap, remaining_cap) if budget_cap is not None else remaining_cap
            )

        metadata = getattr(task, "metadata", None)
        step = llm_step
        if step is None and isinstance(metadata, Mapping):
            raw_step = metadata.get("llm_step")
            if isinstance(raw_step, str):
                step = raw_step

        timeout_ms = getattr(task, "timeout_ms", None)
        task_timeout_s = timeout_ms / 1000 if isinstance(timeout_ms, (int, float)) else None
        raw_token_budget = getattr(task, "token_budget", 0)
        token_budget = (
            int(raw_token_budget)
            if isinstance(raw_token_budget, (int, float)) and raw_token_budget > 0
            else None
        )

        return await self.complete(
            task_agent_id,
            agent_llm_config,
            request,
            engagement_id=getattr(task, "engagement_id", None),
            task_id=getattr(task, "id", None),
            override=getattr(task, "llm_override", None),
            llm_step=step,
            gateway_allowed_providers=allowed,
            gateway_denied_providers=denied,
            gateway_allowed_gateways=allowed_gateways,
            gateway_denied_gateways=denied_gateways,
            gateway_budget_usd=budget_cap,
            timeout_s=task_timeout_s,
            token_budget=token_budget,
        )

    @staticmethod
    def _extract_agent_llm_config(agent_spec: Any) -> Any:
        if isinstance(agent_spec, Mapping):
            if "llm_config" in agent_spec:
                return agent_spec["llm_config"]
            return agent_spec
        return getattr(agent_spec, "llm_config", agent_spec)

    @staticmethod
    def _effective_permissions(context: Any, agent_spec: Any) -> dict[str, Any]:
        """DEC-008 : seules les permissions effectives du Gateway font foi.

        `agent_spec` n'élargit ni ne remplace la politique Gateway ; les
        restrictions déclaratives de la config agent sont déjà intersectées
        dans `resolve()`.
        """
        del agent_spec
        raw_context = getattr(context, "permissions", None)
        if isinstance(raw_context, Mapping):
            return dict(raw_context)
        return {}
