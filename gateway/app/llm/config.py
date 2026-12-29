"""Configuration du LLM Router MVP (P1b.11).

Supporte deux formats de configuration agent :
- le format P1b.9 (`mode`, `provider`, `model`, `temperature`,
  `budget_cap_usd`, `fallback_provider`) ;
- le format étendu DEC-006 (`specialized_*`, `fallbacks`, `budget`,
  `generation`, `auto_criteria`, `allowed_providers`, `denied_providers`,
  `llm_steps`).

Aucun fournisseur ni modèle n'est imposé par défaut : la config globale
doit être explicitement fournie par l'opérateur/Gateway.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from app.llm.base import LLMConfigError


class LLMMode(StrEnum):
    """Trois modes de routage prévus par DEC-006."""

    GENERAL = "general"
    SPECIALIZED = "specialized"
    AUTO = "auto"


class FallbackTarget(BaseModel):
    """Cible de fallback ordonnée gateway/provider/modèle.

    `gateway` identifie l'adaptateur/endpoint (API directe, plateforme
    d'inférence ou gateway multi-provider) ; `provider` identifie le
    fournisseur du modèle. Si `gateway` est absent, l'API directe du
    fournisseur est utilisée (rétrocompatibilité P1b.11).
    """

    model_config = ConfigDict(extra="allow")

    provider: str = Field(min_length=1, max_length=100)
    model: str = Field(min_length=1, max_length=200)
    gateway: str | None = Field(default=None, max_length=100)

    @field_validator("provider", "model")
    @classmethod
    def _strip(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("valeur vide")
        return stripped

    @field_validator("gateway", mode="before")
    @classmethod
    def _normalize_gateway(cls, value: Any) -> Any:
        if isinstance(value, str):
            stripped = value.strip()
            return stripped or None
        return value

    @property
    def gateway_id(self) -> str:
        """Gateway effectif (défaut : API directe du provider)."""
        return (self.gateway or self.provider).strip().lower()


class BudgetLimits(BaseModel):
    """Limites budgétaires USD (None = non configurée)."""

    model_config = ConfigDict(extra="forbid")

    per_task_usd: float | None = Field(default=None, ge=0.0)
    per_engagement_usd: float | None = Field(default=None, ge=0.0)
    per_agent_daily_usd: float | None = Field(default=None, ge=0.0)
    hard_limit_usd: float | None = Field(default=None, ge=0.0)

    def merged_with(self, override: BudgetLimits) -> BudgetLimits:
        """Retourne une copie où les champs non-None de `override` écrasent."""
        return BudgetLimits(
            per_task_usd=(
                override.per_task_usd if override.per_task_usd is not None else self.per_task_usd
            ),
            per_engagement_usd=(
                override.per_engagement_usd
                if override.per_engagement_usd is not None
                else self.per_engagement_usd
            ),
            per_agent_daily_usd=(
                override.per_agent_daily_usd
                if override.per_agent_daily_usd is not None
                else self.per_agent_daily_usd
            ),
            hard_limit_usd=(
                override.hard_limit_usd
                if override.hard_limit_usd is not None
                else self.hard_limit_usd
            ),
        )

    def capped_by(self, cap_usd: float | None) -> BudgetLimits:
        """Plafonne toutes les limites configurées par une borne Gateway."""
        if cap_usd is None or cap_usd < 0:
            return self

        def _cap(value: float | None) -> float:
            return cap_usd if value is None else min(value, cap_usd)

        return BudgetLimits(
            per_task_usd=_cap(self.per_task_usd),
            per_engagement_usd=_cap(self.per_engagement_usd),
            per_agent_daily_usd=_cap(self.per_agent_daily_usd),
            hard_limit_usd=_cap(self.hard_limit_usd),
        )


class GenerationParams(BaseModel):
    """Paramètres de génération résolus par couche (tous optionnels)."""

    model_config = ConfigDict(extra="allow")

    temperature: float | None = Field(default=None, ge=0.0, le=2.0)
    max_tokens: int | None = Field(default=None, gt=0)
    top_p: float | None = Field(default=None, ge=0.0, le=1.0)
    timeout_s: float | None = Field(default=None, gt=0.0)

    def merged_with(self, override: GenerationParams) -> GenerationParams:
        """Fusion non-None : les valeurs de `override` gagnent."""
        return GenerationParams(
            temperature=(
                override.temperature if override.temperature is not None else self.temperature
            ),
            max_tokens=override.max_tokens if override.max_tokens is not None else self.max_tokens,
            top_p=override.top_p if override.top_p is not None else self.top_p,
            timeout_s=override.timeout_s if override.timeout_s is not None else self.timeout_s,
        )


def _normalize_criteria_dict(data: Mapping[str, Any]) -> dict[str, Any]:
    capabilities: list[str] = []
    raw_caps = data.get("capabilities")
    if isinstance(raw_caps, str):
        capabilities.append(raw_caps)
    elif isinstance(raw_caps, (list, tuple, set)):
        capabilities.extend(str(cap) for cap in raw_caps)
    raw_cap = data.get("capability")
    if isinstance(raw_cap, str) and raw_cap:
        capabilities.append(raw_cap)
    elif isinstance(raw_cap, (list, tuple, set)):
        capabilities.extend(str(cap) for cap in raw_cap)

    required: list[str] = []
    raw_required = data.get("required_capabilities")
    if isinstance(raw_required, str):
        required.append(raw_required)
    elif isinstance(raw_required, (list, tuple, set)):
        required.extend(str(cap) for cap in raw_required)

    normalized: dict[str, Any] = dict(data)
    normalized["capabilities"] = list(dict.fromkeys(capabilities))
    normalized["required_capabilities"] = list(dict.fromkeys(required))
    normalized.pop("capability", None)
    return normalized


class AutoCriteria(BaseModel):
    """Critères de sélection du mode `auto` (MVP, sans benchmark P3.0)."""

    model_config = ConfigDict(extra="allow")

    capabilities: list[str] = Field(default_factory=list)
    required_capabilities: list[str] = Field(default_factory=list)
    max_cost_usd_per_1k: float | None = Field(default=None, ge=0.0)
    max_latency_ms: int | None = Field(default=None, ge=0)
    prefer_local: bool = False
    allowed_deployments: list[str] = Field(default_factory=list)
    allowed_privacy_levels: list[str] = Field(default_factory=list)

    @field_validator(
        "capabilities", "required_capabilities", "allowed_deployments", "allowed_privacy_levels",
        mode="before",
    )
    @classmethod
    def _normalize_cap_list(cls, value: Any) -> Any:
        if isinstance(value, str):
            return [value]
        if isinstance(value, (list, tuple, set)):
            return [str(item).strip().lower() for item in value if str(item).strip()]
        return value

    def merged_with(self, override: AutoCriteria) -> AutoCriteria:
        """Fusion additive des capacités, override des seuils explicites."""
        merged = self.model_dump()
        additive = {
            "capabilities",
            "required_capabilities",
            "allowed_deployments",
            "allowed_privacy_levels",
        }
        for field_name in override.model_fields_set:
            value = getattr(override, field_name)
            if field_name in additive:
                base = list(getattr(self, field_name))
                merged[field_name] = list(dict.fromkeys([*base, *value]))
            else:
                merged[field_name] = value
        return AutoCriteria.model_validate(merged)


def parse_auto_criteria(value: Any) -> AutoCriteria:
    """Accepte la forme dict ou la liste de dicts du document d'architecture."""
    if value is None:
        return AutoCriteria()
    if isinstance(value, AutoCriteria):
        return value
    if isinstance(value, Mapping):
        try:
            return AutoCriteria.model_validate(_normalize_criteria_dict(value))
        except ValidationError as exc:
            raise LLMConfigError(f"auto_criteria invalide: {exc}") from exc
    if isinstance(value, (list, tuple)):
        aggregated: dict[str, Any] = {"capabilities": []}
        for entry in value:
            if not isinstance(entry, Mapping):
                raise LLMConfigError(f"auto_criteria invalide: {entry!r}")
            normalized = _normalize_criteria_dict(entry)
            caps = normalized.pop("capabilities", [])
            aggregated["capabilities"].extend(caps)
            req = normalized.pop("required_capabilities", [])
            aggregated.setdefault("required_capabilities", []).extend(req)
            for key in ("allowed_deployments", "allowed_privacy_levels"):
                values = normalized.pop(key, [])
                aggregated.setdefault(key, []).extend(values)
            for key in ("max_cost_usd_per_1k", "max_latency_ms", "prefer_local"):
                if key in normalized:
                    aggregated[key] = normalized[key]
        try:
            return AutoCriteria.model_validate(aggregated)
        except ValidationError as exc:
            raise LLMConfigError(f"auto_criteria invalide: {exc}") from exc
    raise LLMConfigError(f"auto_criteria invalide: {value!r}")


def _parse_llm_steps(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, Mapping):
        return {str(name): criteria for name, criteria in value.items()}
    if isinstance(value, (list, tuple)):
        result: dict[str, Any] = {}
        for entry in value:
            if not isinstance(entry, Mapping):
                raise LLMConfigError(f"llm_steps invalide: {entry!r}")
            purpose = entry.get("purpose") or entry.get("name") or entry.get("llm_step")
            if not isinstance(purpose, str) or not purpose.strip():
                raise LLMConfigError(f"étape LLM sans purpose: {entry!r}")
            criteria = entry.get("criteria", entry.get("auto_criteria"))
            result[purpose.strip()] = criteria if criteria is not None else {}
        return result
    raise LLMConfigError(f"llm_steps invalide: {value!r}")


class AgentLLMConfig(BaseModel):
    """Configuration LLM résolue pour un agent (ou défaut global)."""

    model_config = ConfigDict(extra="allow")

    mode: LLMMode = LLMMode.GENERAL
    provider: str | None = None
    model: str | None = None
    gateway: str | None = None
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)
    budget_cap_usd: float | None = Field(default=None, ge=0.0)
    fallback_provider: str | None = None

    specialization: str | None = None
    specialized_provider: str | None = None
    specialized_model: str | None = None
    specialized_gateway: str | None = None
    auto_criteria: AutoCriteria = Field(default_factory=AutoCriteria)
    fallbacks: list[FallbackTarget] = Field(default_factory=list)
    budget: BudgetLimits = Field(default_factory=BudgetLimits)
    generation: GenerationParams = Field(default_factory=GenerationParams)
    allowed_providers: list[str] | None = None
    denied_providers: list[str] = Field(default_factory=list)
    allowed_gateways: list[str] | None = None
    denied_gateways: list[str] = Field(default_factory=list)
    llm_steps: dict[str, AutoCriteria] = Field(default_factory=dict)

    @field_validator("auto_criteria", mode="before")
    @classmethod
    def _validate_auto_criteria(cls, value: Any) -> Any:
        return parse_auto_criteria(value)

    @field_validator("llm_steps", mode="before")
    @classmethod
    def _validate_llm_steps(cls, value: Any) -> Any:
        raw = _parse_llm_steps(value)
        return {name: parse_auto_criteria(criteria) for name, criteria in raw.items()}

    @field_validator(
        "allowed_providers",
        "denied_providers",
        "allowed_gateways",
        "denied_gateways",
        mode="before",
    )
    @classmethod
    def _normalize_provider_list(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, str):
            return [value]
        if isinstance(value, (list, tuple, set)):
            return [str(item) for item in value]
        return value

    @field_validator("mode", mode="before")
    @classmethod
    def _normalize_mode(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator(
        "provider",
        "model",
        "gateway",
        "fallback_provider",
        "specialized_provider",
        "specialized_model",
        "specialized_gateway",
        mode="before",
    )
    @classmethod
    def _normalize_optional_str(cls, value: Any) -> Any:
        if isinstance(value, str):
            stripped = value.strip()
            return stripped or None
        return value

    def budget_with_legacy(self) -> BudgetLimits:
        """Applique `budget_cap_usd` (P1b.9) comme plafond par tâche si absent."""
        if self.budget.per_task_usd is None and self.budget_cap_usd is not None:
            return BudgetLimits(
                per_task_usd=self.budget.per_task_usd,
                per_engagement_usd=self.budget.per_engagement_usd,
                per_agent_daily_usd=self.budget.per_agent_daily_usd,
                hard_limit_usd=self.budget.hard_limit_usd,
            ).model_copy(update={"per_task_usd": self.budget_cap_usd})
        return self.budget


GlobalLLMConfig = AgentLLMConfig


def parse_agent_llm_config(value: Any) -> AgentLLMConfig:
    """Parse une config AgentSpec (dict, modèle Pydantic ou AgentLLMConfig)."""
    if value is None:
        return AgentLLMConfig()
    if isinstance(value, AgentLLMConfig):
        return value
    if isinstance(value, BaseModel):
        data = value.model_dump(exclude_none=True, exclude_unset=True)
    elif isinstance(value, Mapping):
        data = dict(value)
    else:
        raise LLMConfigError(f"configuration LLM invalide: {type(value).__name__}")
    try:
        return AgentLLMConfig.model_validate(data)
    except ValidationError as exc:
        raise LLMConfigError(f"configuration LLM invalide: {exc}") from exc


def effective_generation(
    global_cfg: AgentLLMConfig,
    agent_cfg: AgentLLMConfig,
) -> GenerationParams:
    """Fusionne génération globale, agent (dont champ legacy `temperature`)."""
    base = GenerationParams(temperature=0.2, max_tokens=4096, timeout_s=60.0).merged_with(
        global_cfg.generation
    )
    merged = base.merged_with(agent_cfg.generation)
    if agent_cfg.temperature is not None:
        merged = merged.merged_with(GenerationParams(temperature=agent_cfg.temperature))
    return merged


def effective_budget(
    global_cfg: AgentLLMConfig,
    agent_cfg: AgentLLMConfig,
) -> BudgetLimits:
    """Fusionne budgets globaux/agent (agent prioritaire)."""
    return global_cfg.budget_with_legacy().merged_with(agent_cfg.budget_with_legacy())
