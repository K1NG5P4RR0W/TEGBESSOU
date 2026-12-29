"""LLM Router MVP (P1b.11) — exports publics."""

from __future__ import annotations

from app.llm.base import (
    CircuitOpenError,
    LLMAllProvidersFailedError,
    LLMBudgetExceededError,
    LLMConfigError,
    LLMError,
    LLMMessage,
    LLMProvider,
    LLMProviderError,
    LLMProviderNotConfiguredError,
    LLMProviderRegistry,
    LLMRequest,
    LLMResponse,
    LLMTimeoutError,
    LLMTokenBudgetExceededError,
)
from app.llm.budget import BudgetReservation, BudgetSnapshot, BudgetTracker
from app.llm.catalog import ModelCapabilitiesCatalog, ModelCapability
from app.llm.circuit_breaker import CircuitBreaker, CircuitState
from app.llm.config import (
    AgentLLMConfig,
    AutoCriteria,
    BudgetLimits,
    FallbackTarget,
    GenerationParams,
    GlobalLLMConfig,
    LLMMode,
    effective_budget,
    effective_generation,
    parse_agent_llm_config,
    parse_auto_criteria,
)
from app.llm.providers import AnthropicAdapter, OllamaAdapter, OpenAIAdapter
from app.llm.router import LLMRouter, LLMTarget, RoutingPlan

__all__ = [
    "AgentLLMConfig",
    "AnthropicAdapter",
    "AutoCriteria",
    "BudgetLimits",
    "BudgetReservation",
    "BudgetSnapshot",
    "BudgetTracker",
    "CircuitBreaker",
    "CircuitOpenError",
    "CircuitState",
    "FallbackTarget",
    "GenerationParams",
    "GlobalLLMConfig",
    "LLMAllProvidersFailedError",
    "LLMBudgetExceededError",
    "LLMConfigError",
    "LLMError",
    "LLMMessage",
    "LLMMode",
    "LLMProvider",
    "LLMProviderError",
    "LLMProviderNotConfiguredError",
    "LLMProviderRegistry",
    "LLMRequest",
    "LLMResponse",
    "LLMRouter",
    "LLMTarget",
    "LLMTimeoutError",
    "LLMTokenBudgetExceededError",
    "ModelCapabilitiesCatalog",
    "ModelCapability",
    "OllamaAdapter",
    "OpenAIAdapter",
    "RoutingPlan",
    "effective_budget",
    "effective_generation",
    "parse_agent_llm_config",
    "parse_auto_criteria",
]
