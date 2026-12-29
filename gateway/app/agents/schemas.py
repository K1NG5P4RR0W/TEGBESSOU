"""Schémas Pydantic pour la validation des AgentSpec YAML (P1b.9).

Définit la structure déclarative des agents natifs avec validation stricte.
Compatible avec l'AgentRegistry (P1b.8) et extensible pour agents externes/adaptés/utilisateur.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class AgentPermissionSchema(BaseModel):
    """Schéma des permissions déclaratives d'un agent.

    Ces permissions sont déclaratives ; leur application effective est sous
    le contrôle du Gateway (DEC-008).
    """

    model_config = ConfigDict(extra="allow")

    scope: str = Field(default="read", description="Niveau d'accès au scope (read/write/none)")
    egress: str = Field(
        default="none",
        description=(
            "Allowlist d'egress "
            "(none/allowlist_osint/allowlist_scan/allowlist_exploit/allowlist_intel)"
        ),
    )
    db: str = Field(
        default="none",
        description="Accès base de données (none/read_engagement/read_knowledge/write_vault)",
    )
    fs: str = Field(
        default="none", description="Accès système de fichiers (none/read_vault/write_vault)"
    )
    tools_mcp: list[str] = Field(default_factory=list, description="Outils MCP autorisés")
    llm_budget_usd: float = Field(default=0.0, ge=0, description="Budget LLM maximal en USD")

    # Modèle DEC-008 explicite (optionnel ; prioritaire sur les raccourcis ci-dessus)
    scope_read: bool | None = Field(default=None, description="Lecture du scope autorisée")
    scope_write: bool | None = Field(
        default=None, description="Écriture du scope (natifs seulement)"
    )
    egress_targets: list[str] | None = Field(default=None, description="Cibles egress déclarées")
    egress_osint_sources: list[str] | None = Field(
        default=None, description="Sources OSINT approuvées"
    )
    egress_deny_by_default: bool | None = Field(
        default=None, description="Egress deny-by-default (toujours vrai effectivement)"
    )
    db_read_engagement: bool | None = None
    db_write_engagement: bool | None = None
    db_read_knowledge: bool | None = None
    db_write_knowledge: bool | None = None
    fs_read_vault: bool | None = None
    fs_write_vault: bool | None = None
    allowed_tools: list[str] | None = Field(default=None, description="Outils autorisés")
    llm_provider_allowlist: list[str] | None = Field(
        default=None, description="Providers LLM autorisés"
    )
    llm_gateway_allowlist: list[str] | None = Field(
        default=None, description="Gateways LLM autorisés"
    )


class AgentLLMConfigSchema(BaseModel):
    """Configuration LLM pour un agent.

    Ne fige pas les fournisseurs/modèles (DEC-006, DEC-009).
    """

    model_config = ConfigDict(extra="allow")

    mode: str = Field(default="general", description="Mode de routing (general/specialized/auto)")
    provider: str | None = Field(
        default=None, description="Fournisseur LLM (anthropic/openai/ollama/...)"
    )
    model: str | None = Field(default=None, description="Modèle spécifique")
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)
    budget_cap_usd: float | None = Field(default=None, ge=0, description="Plafond budgétaire USD")
    fallback_provider: str | None = Field(default=None, description="Fournisseur de secours")

    # Champs étendus DEC-006 (optionnels, compatibles P1b.9 ; consommés par P1b.11)
    gateway: str | None = Field(
        default=None, description="Adaptateur/gateway d'endpoint (défaut: API directe du provider)"
    )
    specialization: str | None = Field(default=None, description="Spécialisation de l'agent")
    specialized_provider: str | None = Field(default=None, description="Provider mode specialized")
    specialized_model: str | None = Field(default=None, description="Modèle mode specialized")
    specialized_gateway: str | None = Field(
        default=None, description="Gateway/endpoint mode specialized"
    )
    auto_criteria: dict[str, Any] | list[dict[str, Any]] | None = Field(
        default=None, description="Critères de sélection dynamique (mode auto)"
    )
    fallbacks: list[dict[str, str]] | None = Field(
        default=None, description="Chaîne de fallback ordonnée gateway/provider/model"
    )
    budget: dict[str, float] | None = Field(
        default=None, description="Budgets isolés par agent (USD)"
    )
    generation: dict[str, Any] | None = Field(
        default=None, description="Paramètres de génération"
    )
    allowed_providers: list[str] | None = Field(
        default=None, description="Fournisseurs autorisés (restriction)"
    )
    denied_providers: list[str] | None = Field(
        default=None, description="Fournisseurs interdits"
    )
    allowed_gateways: list[str] | None = Field(
        default=None, description="Gateways/endpoints autorisés (restriction)"
    )
    denied_gateways: list[str] | None = Field(
        default=None, description="Gateways/endpoints interdits"
    )
    llm_steps: dict[str, Any] | list[dict[str, Any]] | None = Field(
        default=None, description="Critères par étape LLM (routage dynamique)"
    )


class AgentConfigSchemaSchema(BaseModel):
    """Schéma de configuration spécifique à l'agent (JSON Schema)."""

    model_config = ConfigDict(extra="allow")

    type: str = Field(default="object")
    properties: dict[str, Any] = Field(default_factory=dict)
    required: list[str] = Field(default_factory=list)


class AgentSpecYAML(BaseModel):
    """Spécification complète d'un agent natif en YAML.

    Source déclarative pour l'AgentRegistry. Les champs correspondent
    aux colonnes de la table `agent_registry` plus métadonnées.
    """

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    # Identité et version
    id: str = Field(..., min_length=1, max_length=100, pattern=r"^[a-z][a-z0-9_-]*$")
    version: str = Field(..., min_length=1, max_length=50, pattern=r"^\d+\.\d+\.\d+$")
    agent_type: str = Field(..., min_length=1, max_length=50, pattern=r"^[a-z][a-z0-9_-]*$")

    # Métadonnées
    title: str = Field(..., min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=2000)

    # Prompt système
    prompt_system: str = Field(..., min_length=1)

    # Modules et outils
    modules: list[str] = Field(default_factory=list)
    tools_mcp: list[str] = Field(default_factory=list)

    # Permissions déclaratives
    permissions: AgentPermissionSchema = Field(default_factory=AgentPermissionSchema)

    # Dépendances vers d'autres agents
    depends_on: list[str] = Field(default_factory=list)

    # Configuration LLM
    llm_config: AgentLLMConfigSchema = Field(default_factory=AgentLLMConfigSchema)

    # Schéma de configuration
    config_schema: AgentConfigSchemaSchema = Field(default_factory=AgentConfigSchemaSchema)

    # Métadonnées additionnelles
    metadata: dict[str, Any] = Field(default_factory=dict)

    def to_agent_seed(self) -> dict[str, Any]:
        """Convertit en dictionnaire compatible AgentSeed (P1b.8)."""
        return {
            "id": self.id,
            "version": self.version,
            "agent_type": self.agent_type,
            "title": self.title,
            "description": self.description,
            "prompt_system": self.prompt_system,
            "modules": self.modules,
            "tools_mcp": self.tools_mcp,
            "permissions": self.permissions.model_dump(exclude_none=True),
            "depends_on": self.depends_on,
            "llm_config": self.llm_config.model_dump(exclude_none=True),
            "config_schema": self.config_schema.model_dump(),
        }


class AgentSpecFile(BaseModel):
    """Conteneur pour un fichier AgentSpec YAML avec métadonnées de fichier."""

    model_config = ConfigDict(extra="forbid")

    spec: AgentSpecYAML
    source_path: str | None = None
    loaded_at: str | None = None
