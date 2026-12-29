"""Catalogue minimal de capacités modèles pour le mode `auto` MVP (P1b.11).

Périmètre volontairement réduit par rapport à P3.0 :
- aucune découverte réseau ni benchmark ;
- catalogue alimenté explicitement par configuration/injection ;
- scoring déterministe et extensible ;
- aucun modèle universel figé.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Literal

from app.llm.base import LLMConfigError
from app.llm.config import AutoCriteria

Deployment = Literal["cloud", "local", "hybrid"]
PrivacyLevel = Literal["public", "private", "airgapped"]

LONG_CONTEXT_MIN_TOKENS = 64_000

_TOOL_CAPABILITIES = frozenset({"tools", "tool_use", "tool_calling", "tool_calls"})
_CODE_CAPABILITIES = frozenset({"code", "code_understanding", "coding"})


@dataclass(frozen=True, slots=True)
class ModelCapability:
    """Capacités et coûts déclarés d'un couple provider/modèle."""

    provider: str
    model: str
    gateway: str | None = None
    supports_tools: bool = False
    supports_structured_output: bool = False
    supports_vision: bool = False
    max_context_tokens: int = 0
    max_output_tokens: int = 0
    reasoning_score: float = 0.0
    code_understanding_score: float = 0.0
    tool_use_score: float = 0.0
    cost_input_usd_per_1k: float = 0.0
    cost_output_usd_per_1k: float = 0.0
    avg_latency_ms: int = 0
    deployment: Deployment = "cloud"
    privacy_level: PrivacyLevel = "public"

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> ModelCapability:
        try:
            return cls(**dict(data))
        except TypeError as exc:
            raise LLMConfigError(f"capacité modèle invalide: {exc}") from exc

    @property
    def gateway_id(self) -> str:
        """Gateway effectif (défaut : API directe du provider)."""
        return (self.gateway or self.provider).strip().lower()

    @property
    def is_local(self) -> bool:
        return self.deployment == "local" or self.privacy_level in {"private", "airgapped"}


class ModelCapabilitiesCatalog:
    """Registre injectable des capacités modèles pour la sélection `auto`.

    Les entrées sont indexées par `(gateway, provider, model)` : un même
    modèle d'un même fournisseur peut être exposé par plusieurs gateways
    (API directe, OpenRouter, LiteLLM, plateforme d'inférence, etc.).
    """

    def __init__(self, models: Iterable[ModelCapability] | None = None) -> None:
        self._models: dict[tuple[str, str, str], ModelCapability] = {}
        for model in models or ():
            self.register(model)

    def register(self, capability: ModelCapability) -> None:
        key = (
            capability.gateway_id,
            capability.provider.strip().lower(),
            capability.model.strip(),
        )
        if not key[0] or not key[1] or not key[2]:
            raise LLMConfigError("capacité modèle sans gateway, provider ou modèle")
        self._models[key] = capability

    def register_mapping(self, data: Mapping[str, Any]) -> ModelCapability:
        capability = ModelCapability.from_mapping(data)
        self.register(capability)
        return capability

    def get(
        self,
        provider: str,
        model: str,
        *,
        gateway: str | None = None,
    ) -> ModelCapability | None:
        provider_key = provider.strip().lower()
        gateway_key = (gateway or provider).strip().lower()
        return self._models.get((gateway_key, provider_key, model.strip()))

    def list_models(self) -> list[ModelCapability]:
        return list(self._models.values())

    def cost_for(
        self,
        provider: str,
        model: str,
        input_tokens: int,
        output_tokens: int,
        *,
        gateway: str | None = None,
    ) -> float | None:
        capability = self.get(provider, model, gateway=gateway)
        if capability is None:
            return None
        return (
            input_tokens / 1000 * capability.cost_input_usd_per_1k
            + output_tokens / 1000 * capability.cost_output_usd_per_1k
        )

    def select(
        self,
        criteria: AutoCriteria,
        *,
        allowed_providers: set[str] | None = None,
        denied_providers: set[str] | None = None,
        allowed_gateways: set[str] | None = None,
        denied_gateways: set[str] | None = None,
    ) -> list[ModelCapability]:
        """Retourne les modèles compatibles triés du meilleur au moins bon."""
        denied = {name.lower() for name in (denied_providers or set())}
        allowed = {name.lower() for name in allowed_providers} if allowed_providers else None
        denied_gw = {name.lower() for name in (denied_gateways or set())}
        allowed_gw = {name.lower() for name in allowed_gateways} if allowed_gateways else None
        capabilities = [
            cap.strip().lower()
            for cap in [*criteria.capabilities, *criteria.required_capabilities]
            if cap.strip()
        ]
        allowed_deployments = {
            str(value).strip().lower()
            for value in criteria.allowed_deployments
            if str(value).strip()
        }
        allowed_privacy = {
            str(value).strip().lower()
            for value in criteria.allowed_privacy_levels
            if str(value).strip()
        }

        matching: list[ModelCapability] = []
        for model in self._models.values():
            provider = model.provider.strip().lower()
            gateway = model.gateway_id
            if allowed is not None and provider not in allowed:
                continue
            if provider in denied:
                continue
            if allowed_gw is not None and gateway not in allowed_gw:
                continue
            if gateway in denied_gw:
                continue
            if allowed_deployments and model.deployment not in allowed_deployments:
                continue
            if allowed_privacy and model.privacy_level not in allowed_privacy:
                continue
            if not self._satisfies(model, capabilities):
                continue
            if criteria.max_cost_usd_per_1k is not None:
                max_cost = max(model.cost_input_usd_per_1k, model.cost_output_usd_per_1k)
                if max_cost > criteria.max_cost_usd_per_1k:
                    continue
            if criteria.max_latency_ms is not None and model.avg_latency_ms > (
                criteria.max_latency_ms
            ):
                continue
            matching.append(model)

        def sort_key(model: ModelCapability) -> tuple[int, float, float, int, str, str, str]:
            local_rank = 0
            if criteria.prefer_local and not model.is_local:
                local_rank = 1
            quality = self._quality_score(model, capabilities)
            cost = max(model.cost_input_usd_per_1k, model.cost_output_usd_per_1k)
            return (
                local_rank,
                -round(quality, 6),
                cost,
                model.avg_latency_ms,
                model.provider.strip().lower(),
                model.gateway_id,
                model.model,
            )

        return sorted(matching, key=sort_key)

    @staticmethod
    def _satisfies(model: ModelCapability, capabilities: list[str]) -> bool:
        for capability in capabilities:
            if capability == "structured_output":
                if not model.supports_structured_output:
                    return False
            elif capability in _TOOL_CAPABILITIES:
                if not model.supports_tools:
                    return False
            elif capability == "vision":
                if not model.supports_vision:
                    return False
            elif capability == "long_context":
                if model.max_context_tokens < LONG_CONTEXT_MIN_TOKENS:
                    return False
            elif capability == "reasoning":
                if model.reasoning_score <= 0.0:
                    return False
            elif capability in _CODE_CAPABILITIES:
                if model.code_understanding_score <= 0.0:
                    return False
            else:
                flag = getattr(model, f"supports_{capability}", None)
                if isinstance(flag, bool) and not flag:
                    return False
                score = getattr(model, f"{capability}_score", None)
                if isinstance(score, (int, float)) and score <= 0.0:
                    return False
        return True

    @staticmethod
    def _quality_score(model: ModelCapability, capabilities: list[str]) -> float:
        if not capabilities:
            return (
                model.reasoning_score * 0.5
                + model.code_understanding_score * 0.3
                + model.tool_use_score * 0.2
            )
        score = 0.0
        for capability in capabilities:
            if capability == "reasoning":
                score += 2.0 * model.reasoning_score
            elif capability in _CODE_CAPABILITIES:
                score += 2.0 * model.code_understanding_score
            elif capability in _TOOL_CAPABILITIES:
                score += 2.0 * model.tool_use_score
            elif capability == "long_context":
                score += min(1.0, model.max_context_tokens / 200_000) * 0.5
            elif capability == "structured_output":
                score += 0.5
            elif capability == "vision":
                score += 0.5
            else:
                raw_score = getattr(model, f"{capability}_score", None)
                if isinstance(raw_score, (int, float)):
                    score += float(raw_score)
        return score
