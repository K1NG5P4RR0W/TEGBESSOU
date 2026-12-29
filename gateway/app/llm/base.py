"""Contrats de base du LLM Router MVP (P1b.11).

Le routeur est volontairement agnostique du fournisseur et du modèle :
chaque fournisseur implémente `LLMProvider` et est enregistré dans un
`LLMProviderRegistry`. Les contrats réutilisent `LLMUsage` de
`app.agents.contracts` pour l'intégration avec AgentResult.

P1b.11 = MVP (trois modes, config par agent, budgets, fallback, circuit
breaker). Le catalogue de capacités complet/benchmarké et le routage
dynamique P3.0 restent hors périmètre.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.agents.contracts import LLMUsage


class LLMError(Exception):
    """Erreur de base du LLM Router."""


class LLMConfigError(LLMError):
    """Configuration LLM invalide ou cible non résolvable."""


class LLMProviderNotConfiguredError(LLMConfigError):
    """Aucun adapter enregistré pour le fournisseur demandé."""


class LLMBudgetExceededError(LLMError):
    """Budget USD bloquant dépassé (enforcement au niveau du Router)."""

    def __init__(
        self,
        message: str,
        *,
        scope: str,
        limit_usd: float | None = None,
        spent_usd: float = 0.0,
        requested_usd: float = 0.0,
    ) -> None:
        super().__init__(message)
        self.scope = scope
        self.limit_usd = limit_usd
        self.spent_usd = spent_usd
        self.requested_usd = requested_usd


class LLMTokenBudgetExceededError(LLMError):
    """Budget de tokens de la tâche dépassé."""

    def __init__(self, message: str, *, token_budget: int, spent_tokens: int) -> None:
        super().__init__(message)
        self.token_budget = token_budget
        self.spent_tokens = spent_tokens


class LLMProviderError(LLMError):
    """Erreur normalisée d'un fournisseur LLM."""

    def __init__(
        self,
        message: str,
        *,
        provider: str | None = None,
        model: str | None = None,
        retryable: bool = True,
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.provider = provider
        self.model = model
        self.retryable = retryable
        self.status_code = status_code


class LLMTimeoutError(LLMProviderError):
    """Timeout d'une requête LLM (fournisseur ou deadline task)."""

    def __init__(
        self,
        message: str,
        *,
        provider: str | None = None,
        model: str | None = None,
    ) -> None:
        super().__init__(message, provider=provider, model=model, retryable=True)


class CircuitOpenError(LLMProviderError):
    """Circuit breaker ouvert pour cette cible provider/modèle."""

    def __init__(self, *, provider: str, model: str) -> None:
        super().__init__(
            f"circuit breaker ouvert pour {provider}/{model}",
            provider=provider,
            model=model,
            retryable=True,
        )


class LLMAllProvidersFailedError(LLMError):
    """Toutes les cibles (primaire et fallbacks) ont échoué."""

    def __init__(self, errors: list[Exception]) -> None:
        self.errors = errors
        summary = "; ".join(str(err) for err in errors) or "aucune cible disponible"
        super().__init__(f"toutes les cibles LLM ont échoué: {summary}")


class LLMMessage(BaseModel):
    """Message normalisé d'une requête LLM."""

    model_config = ConfigDict(extra="allow")

    role: str = Field(min_length=1, max_length=50)
    content: str


class LLMRequest(BaseModel):
    """Requête normalisée fournie au routeur.

    Les paramètres de génération (température, max_tokens, top_p) ne
    remplacent la configuration résolue que s'ils sont explicitement fournis.
    """

    model_config = ConfigDict(extra="allow")

    system: str | None = None
    messages: list[LLMMessage] = Field(default_factory=list)
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)
    max_tokens: int = Field(default=4096, gt=0)
    top_p: float | None = Field(default=None, ge=0.0, le=1.0)
    timeout_s: float | None = Field(default=None, gt=0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class LLMResponse(BaseModel):
    """Réponse normalisée produite par un provider puis enrichie par le Router."""

    model_config = ConfigDict(extra="allow")

    text: str
    provider: str
    model: str
    gateway: str | None = None
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    cost_usd: float = Field(default=0.0, ge=0.0)
    latency_ms: int | None = Field(default=None, ge=0)
    fallback_used: bool = False
    raw: dict[str, Any] = Field(default_factory=dict)

    def to_usage(self) -> LLMUsage:
        """Convertit en contrat inter-agents `LLMUsage`."""
        return LLMUsage(
            provider=self.provider,
            model=self.model,
            gateway=self.gateway,
            input_tokens=self.input_tokens,
            output_tokens=self.output_tokens,
            cost_usd=self.cost_usd,
            latency_ms=self.latency_ms,
            fallback_used=self.fallback_used,
        )


class LLMProvider(ABC):
    """Interface commune d'un adaptateur d'endpoint LLM.

    Un adaptateur représente une route d'appel (API directe d'un fournisseur,
    plateforme d'inférence ou gateway multi-provider). Le fournisseur du modèle
    (`provider`) et le modèle sont portés par la cible de routage, pas par
    l'adaptateur. Un adapter ne décide ni des permissions ni des budgets :
    il exécute l'appel normalisé décidé par le Router/Gateway.
    """

    name: str

    @abstractmethod
    async def complete(self, model: str, request: LLMRequest) -> LLMResponse:
        """Exécute un appel modèle et retourne une réponse normalisée."""

    def estimate_cost(self, model: str, input_tokens: int, output_tokens: int) -> float:
        """Estime un coût USD (0.0 si inconnu)."""
        return 0.0


class LLMProviderRegistry:
    """Registre des adapters indexés par identifiant de gateway/endpoint."""

    def __init__(self, providers: Iterable[LLMProvider] | Mapping[str, LLMProvider] | None = None):
        self._providers: dict[str, LLMProvider] = {}
        if providers is None:
            return
        if isinstance(providers, Mapping):
            for name, provider in providers.items():
                self.register(provider, name=name)
        else:
            for provider in providers:
                self.register(provider)

    def register(self, provider: LLMProvider, *, name: str | None = None) -> None:
        key = (name or provider.name).strip().lower()
        if not key:
            raise LLMConfigError("nom de fournisseur vide")
        self._providers[key] = provider

    def get(self, name: str) -> LLMProvider:
        key = name.strip().lower()
        provider = self._providers.get(key)
        if provider is None:
            raise LLMProviderNotConfiguredError(
                f"fournisseur LLM non configuré: {name!r} "
                f"(disponibles: {', '.join(sorted(self._providers)) or 'aucun'})"
            )
        return provider

    def has(self, name: str) -> bool:
        return name.strip().lower() in self._providers

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._providers))
