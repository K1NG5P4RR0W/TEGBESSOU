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
            "permissions": self.permissions.model_dump(),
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
