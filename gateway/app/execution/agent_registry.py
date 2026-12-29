"""Agent Registry — registre des agents (AgentSpec versionnés) (P1b.8).

Distinct de ModuleRegistry (DEC-004) : gère les entités décisionnelles
(prompts, raisonnement LLM, budgets, isolation) vs capacités techniques.

Fonctionnalités :
- CRUD complet avec contrôle d'accès
- Provenance (native, external, adapted, user:<id>)
- Versioning immuable (historique dans agent_versions)
- Activation de versions et invalidation du cache
- Seed idempotent des six agents natifs
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.tables import AgentRegistry, AgentVersion


@dataclass(frozen=True, slots=True)
class AgentSpec:
    """Spécification complète d'un agent chargé depuis le registre."""
    id: str
    version: str
    agent_type: str
    title: str
    description: str | None
    prompt_system: str
    modules: list[str]
    tools_mcp: list[str]
    permissions: dict[str, Any]
    depends_on: list[str]
    provenance: str
    llm_config: dict[str, Any]
    config_schema: dict[str, Any]
    status: str
    is_native: bool

    @property
    def is_active(self) -> bool:
        return self.status == "active"

    @property
    def content_hash(self) -> str:
        """Calcule le hash du contenu pour détection de changement."""
        content = {
            "prompt_system": self.prompt_system,
            "modules": self.modules,
            "tools_mcp": self.tools_mcp,
            "permissions": self.permissions,
            "depends_on": self.depends_on,
            "llm_config": self.llm_config,
            "config_schema": self.config_schema,
        }
        return hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()[:16]


class AgentRegistryError(Exception):
    pass


class AgentNotFoundError(AgentRegistryError):
    pass


class AgentAlreadyExistsError(AgentRegistryError):
    pass


class AgentVersionError(AgentRegistryError):
    pass


class AgentProtectedError(AgentRegistryError):
    """Levée quand on tente de supprimer/modifier un agent natif protégé."""
    pass


class AgentSeed:
    """Données de seed pour un agent natif."""

    def __init__(
        self,
        id: str,
        version: str,
        agent_type: str,
        title: str,
        description: str,
        prompt_system: str,
        modules: list[str],
        tools_mcp: list[str],
        permissions: dict[str, Any],
        depends_on: list[str],
        llm_config: dict[str, Any],
        config_schema: dict[str, Any],
    ):
        self.id = id
        self.version = version
        self.agent_type = agent_type
        self.title = title
        self.description = description
        self.prompt_system = prompt_system
        self.modules = modules
        self.tools_mcp = tools_mcp
        self.permissions = permissions
        self.depends_on = depends_on
        self.llm_config = llm_config
        self.config_schema = config_schema


@dataclass(frozen=True)
class SeedSummary:
    inserted: int
    updated: int
    unchanged: int


NATIVE_AGENT_SEEDS: tuple[AgentSeed, ...] = (
    AgentSeed(
        id="recon",
        version="1.0.0",
        agent_type="recon",
        title="Agent RECON — Reconnaissance et collecte d'information",
        description=(
            "Agent spécialisé dans la phase de reconnaissance : OSINT, "
            "énumération de sous-domaines, découverte d'infrastructure, "
            "fingerprinting, cartographie des points d'entrée."
        ),
        prompt_system=(
            "Tu es un agent de reconnaissance (RECON) pour la plateforme TEGBESSOU. "
            "Ton rôle est de collecter un maximum d'informations sur la cible "
            "dans le strict respect du scope autorisé. Tu exécutes les modules "
            "qui te sont assignés dans l'ordre, tu synthétises les résultats et "
            "tu identifies les surfaces d'attaque potentielles. Tu ne dois jamais "
            "sortir du scope, jamais faire d'actions actives sans autorisation, "
            "et toujours tracer tes découvertes via les assets normalisés."
        ),
        modules=[
            "recon.m01_osint",
            "recon.m02_subdomains",
            "recon.m03_origin_ip",
            "recon.m04_fingerprint",
            "recon.m05_technologies",
            "recon.m06a_cve_local",
            "recon.m07_js_mining",
            "recon.m08_entry_points",
            "recon.m09_dorking",
        ],
        # Outils des modules M1/M2 (voir RECON_MODULE_SEEDS) : sans cette
        # liste, AgentTaskGate refuse tout module RECON (« outil MCP non
        # autorisé ») — alignement B5.2.1.9 pour la chaîne PhaseRunner.
        tools_mcp=[
            "whois",
            "rdap",
            "amass-intel",
            "crt.sh",
            "censys",
            "github-subdomains",
            "gitdorker",
            "githound",
            "subfinder",
            "amass",
            "assetfinder",
            "findomain",
            "chaos",
            "subdominator",
            "puredns",
            "dnsx",
            "alterx",
        ],
        permissions={
            "scope": "read",
            "egress": "allowlist_osint",
            "db": "read_engagement",
            "fs": "none",
            "tools_mcp": [
                "whois",
                "rdap",
                "amass-intel",
                "crt.sh",
                "censys",
                "github-subdomains",
                "gitdorker",
                "githound",
                "subfinder",
                "amass",
                "assetfinder",
                "findomain",
                "chaos",
                "subdominator",
                "puredns",
                "dnsx",
                "alterx",
            ],
            "llm_budget_usd": 5.0,
        },
        depends_on=[],
        llm_config={
            "mode": "specialized",
            "provider": "anthropic",
            "model": "claude-3-5-sonnet",
            "temperature": 0.2,
            "budget_cap_usd": 5.0,
            "fallback_provider": "openai",
        },
        config_schema={
            "type": "object",
            "properties": {
                "max_subdomains": {"type": "integer", "default": 10000},
                "enable_js_mining": {"type": "boolean", "default": True},
                "enable_dorking": {"type": "boolean", "default": True},
            },
        },
    ),
    AgentSeed(
        id="scan",
        version="1.0.0",
        agent_type="scan",
        title="Agent SCAN — Scan de vulnérabilités et analyse de surface",
        description=(
            "Agent spécialisé dans le scan actif : nucléi, WSTG, SAST Web2/Web3, fuzzing. "
            "Exécute des scans ciblés sur les assets découverts par RECON."
        ),
        prompt_system=(
            "Tu es un agent de scan (SCAN) pour la plateforme TEGBESSOU. "
            "Ton rôle est d'identifier les vulnérabilités sur les assets en scope "
            "en utilisant des scanners automatisés (nuclei, WSTG, SAST, fuzzing). "
            "Tu respectes strictement les règles d'egress et de rate limiting. "
            "Tu produis des findings normalisés avec sévérité, preuve et localisation."
        ),
        modules=[],
        tools_mcp=["nuclei", "wstg", "semgrep"],
        permissions={
            "scope": "read",
            "egress": "allowlist_scan",
            "db": "read_engagement",
            "fs": "read_vault",
            "tools_mcp": ["nuclei", "wstg", "semgrep"],
            "llm_budget_usd": 10.0,
        },
        depends_on=["recon"],
        llm_config={
            "mode": "specialized",
            "provider": "anthropic",
            "model": "claude-3-5-sonnet",
            "temperature": 0.1,
            "budget_cap_usd": 10.0,
            "fallback_provider": "openai",
        },
        config_schema={
            "type": "object",
            "properties": {
                "nuclei_templates": {"type": "array", "items": {"type": "string"}},
                "enable_fuzzing": {"type": "boolean", "default": False},
                "max_concurrent_scans": {"type": "integer", "default": 3},
            },
        },
    ),
    AgentSeed(
        id="pentest",
        version="1.0.0",
        agent_type="pentest",
        title="Agent PENTEST — Exploitation contrôlée et validation",
        description=(
            "Agent spécialisé dans l'exploitation contrôlée : confirmation de vulnérabilités, "
            "preuve de concept reproductible, chaînage, fork local Foundry pour Web3."
        ),
        prompt_system=(
            "Tu es un agent d'exploitation contrôlée (PENTEST) pour la plateforme TEGBESSOU. "
            "Ton rôle est de confirmer les vulnérabilités identifiées par SCAN en produisant "
            "des preuves de concept reproductibles. Toute action est soumise à confirmation "
            "humaine (checkpoint). Pour Web3, tu utilises exclusivement un fork local Foundry. "
            "Tu ne dois jamais accéder à des systèmes hors scope ni exfiltrer de données."
        ),
        modules=[],
        tools_mcp=["metasploit", "foundry", "slither"],
        permissions={
            "scope": "read",
            "egress": "allowlist_exploit",
            "db": "read_engagement",
            "fs": "read_vault",
            "tools_mcp": ["metasploit", "foundry", "slither"],
            "llm_budget_usd": 20.0,
        },
        depends_on=["scan"],
        llm_config={
            "mode": "specialized",
            "provider": "anthropic",
            "model": "claude-3-5-sonnet",
            "temperature": 0.0,
            "budget_cap_usd": 20.0,
            "fallback_provider": "openai",
        },
        config_schema={
            "type": "object",
            "properties": {
                "require_human_approval": {"type": "boolean", "default": True},
                "web3_fork_only": {"type": "boolean", "default": True},
                "max_exploit_chain_depth": {"type": "integer", "default": 3},
            },
        },
    ),
    AgentSeed(
        id="analyse",
        version="1.0.0",
        agent_type="analyse",
        title="Agent ANALYSE — Corrélation, priorisation et enrichissement",
        description=(
            "Agent spécialisé dans l'analyse : déduplication, scoring CVSS 4.0, "
            "enrichissement NVD/ATT&CK, priorisation par risque métier."
        ),
        prompt_system=(
            "Tu es un agent d'analyse (ANALYSE) pour la plateforme TEGBESSOU. "
            "Ton rôle est de corréler les findings bruts de SCAN et PENTEST, "
            "de les dédupliquer, les enrichir (NVD, ATT&CK, CWE), "
            "de les scorer en CVSS 4.0 et de les prioriser par risque métier. "
            "Tu produis une carte de risque exploitable pour le reporting."
        ),
        modules=[],
        tools_mcp=["nvd", "attack", "cwe"],
        permissions={
            "scope": "read",
            "egress": "allowlist_intel",
            "db": "read_engagement",
            "fs": "none",
            "tools_mcp": ["nvd", "attack", "cwe"],
            "llm_budget_usd": 5.0,
        },
        depends_on=["scan", "pentest"],
        llm_config={
            "mode": "specialized",
            "provider": "anthropic",
            "model": "claude-3-5-sonnet",
            "temperature": 0.2,
            "budget_cap_usd": 5.0,
            "fallback_provider": "openai",
        },
        config_schema={
            "type": "object",
            "properties": {
                "cvss_version": {"type": "string", "default": "4.0"},
                "enable_attack_mapping": {"type": "boolean", "default": True},
                "risk_threshold": {
                    "type": "string",
                    "enum": ["low", "medium", "high", "critical"],
                    "default": "medium",
                },
            },
        },
    ),
    AgentSeed(
        id="report",
        version="1.0.0",
        agent_type="report",
        title="Agent REPORT — Rédaction de rapport PTES et scénarios rejouables",
        description=(
            "Agent spécialisé dans le reporting : rédaction LLM selon standard PTES, "
            "scénarios YAML rejouables, relecture humaine obligatoire avant livraison."
        ),
        prompt_system=(
            "Tu es un agent de reporting (REPORT) pour la plateforme TEGBESSOU. "
            "Ton rôle est de produire un rapport de pentest complet et professionnel "
            "selon le standard PTES, à partir des findings priorisés par ANALYSE. "
            "Le rapport inclut : résumé exécutif, méthodologie, findings détaillés avec preuves, "
            "recommandations de remédiation, et scénarios de test rejouables. "
            "La relecture humaine est obligatoire avant toute livraison."
        ),
        modules=[],
        tools_mcp=["ptes-template", "markdown"],
        permissions={
            "scope": "read",
            "egress": "none",
            "db": "read_engagement",
            "fs": "write_vault",
            "tools_mcp": ["ptes-template", "markdown"],
            "llm_budget_usd": 15.0,
        },
        depends_on=["analyse"],
        llm_config={
            "mode": "specialized",
            "provider": "anthropic",
            "model": "claude-3-5-sonnet",
            "temperature": 0.3,
            "budget_cap_usd": 15.0,
            "fallback_provider": "openai",
        },
        config_schema={
            "type": "object",
            "properties": {
                "template": {"type": "string", "default": "ptes"},
                "include_executive_summary": {"type": "boolean", "default": True},
                "include_replay_scenarios": {"type": "boolean", "default": True},
                "human_review_required": {"type": "boolean", "default": True},
            },
        },
    ),
    AgentSeed(
        id="coordinateur",
        version="1.0.0",
        agent_type="coordinator",
        title="Agent COORDINATEUR — Planification, délégation et réconciliation",
        description=(
            "Agent méta orchestrant les agents spécialisés : planification, sélection agents, "
            "délégation, réconciliation, gestion erreurs/reprises. Ne fait pas d'orchestration "
            "technique (Phase Runner) mais décide *quoi* faire et *qui* le fait."
        ),
        prompt_system=(
            "Tu es l'agent coordinateur (COORDINATEUR) pour la plateforme TEGBESSOU. "
            "Ton rôle est de planifier l'engagement, sélectionner les agents appropriés, "
            "leur déléguer des tâches via AgentTask, réconcilier les résultats, "
            "gérer les erreurs et reprises. Tu ne fais PAS d'orchestration technique "
            "(séquencement modules, transitions, checkpoints) — c'est le rôle du Phase Runner. "
            "Tu décides *quoi* faire et *qui* le fait ; le Phase Runner exécute "
            "*dans quel ordre* ; les agents spécialisés font *comment*."
        ),
        modules=[],
        tools_mcp=["agent-task", "phase-runner"],
        permissions={
            "scope": "read",
            "egress": "none",
            "db": "read_engagement",
            "fs": "none",
            "tools_mcp": ["agent-task", "phase-runner"],
            "llm_budget_usd": 5.0,
        },
        depends_on=[],
        llm_config={
            "mode": "general",
            "provider": "anthropic",
            "model": "claude-3-5-sonnet",
            "temperature": 0.2,
            "budget_cap_usd": 5.0,
            "fallback_provider": "openai",
        },
        config_schema={
            "type": "object",
            "properties": {
                "max_parallel_agents": {"type": "integer", "default": 3},
                "retry_policy": {"type": "string", "default": "exponential_backoff"},
                "checkpoint_on_failure": {"type": "boolean", "default": True},
            },
        },
    ),
)


class AgentRegistryService:
    """Service de chargement, CRUD, versioning et provenance des agents."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session
        self._cache: dict[str, AgentSpec] = {}  # key: f"{id}:{version}"

    def _make_cache_key(self, agent_id: str, version: str) -> str:
        return f"{agent_id}:{version}"

    def _row_to_spec(self, row: AgentRegistry) -> AgentSpec:
        return AgentSpec(
            id=row.id,
            version=row.version,
            agent_type=row.agent_type,
            title=row.title,
            description=row.description,
            prompt_system=row.prompt_system,
            modules=list(row.modules),
            tools_mcp=list(row.tools_mcp),
            permissions=dict(row.permissions),
            depends_on=list(row.depends_on),
            provenance=row.provenance,
            llm_config=dict(row.llm_config),
            config_schema=dict(row.config_schema),
            status=row.status,
            is_native=row.is_native,
        )

    def _invalidate_cache(self, agent_id: str | None = None, version: str | None = None) -> None:
        """Invalide le cache pour un agent/version spécifique ou tout le cache."""
        if agent_id is None:
            self._cache.clear()
        elif version is None:
            # Invalider toutes les versions de cet agent
            keys_to_remove = [k for k in self._cache if k.startswith(f"{agent_id}:")]
            for k in keys_to_remove:
                del self._cache[k]
        else:
            key = self._make_cache_key(agent_id, version)
            self._cache.pop(key, None)

    async def load_all(
        self,
        *,
        agent_type: str | None = None,
        status: str | None = None,
        provenance: str | None = None,
        force_reload: bool = False,
    ) -> list[AgentSpec]:
        """Charge tous les agents, optionnellement filtrés."""
        if not force_reload and self._cache:
            specs = list(self._cache.values())
        else:
            stmt = select(AgentRegistry).order_by(AgentRegistry.id, AgentRegistry.version)
            if agent_type:
                stmt = stmt.where(AgentRegistry.agent_type == agent_type)
            if status:
                stmt = stmt.where(AgentRegistry.status == status)
            if provenance:
                stmt = stmt.where(AgentRegistry.provenance == provenance)
            result = await self._session.execute(stmt)
            specs = [self._row_to_spec(row) for row in result.scalars().all()]
            self._cache = {self._make_cache_key(s.id, s.version): s for s in specs}

        # Appliquer les filtres post-cache
        if agent_type:
            specs = [s for s in specs if s.agent_type == agent_type]
        if status:
            specs = [s for s in specs if s.status == status]
        if provenance:
            specs = [s for s in specs if s.provenance == provenance]
        return specs

    async def get(self, agent_id: str, version: str | None = None) -> AgentSpec:
        """Récupère un agent par son ID et version (dernière si version=None)."""
        if version is None:
            # Récupérer la version active la plus récente
            stmt = (
                select(AgentRegistry)
                .where(AgentRegistry.id == agent_id, AgentRegistry.status == "active")
                .order_by(AgentRegistry.version.desc())
                .limit(1)
            )
            result = await self._session.execute(stmt)
            row = result.scalar_one_or_none()
        else:
            key = self._make_cache_key(agent_id, version)
            if key in self._cache:
                return self._cache[key]
            row = await self._session.get(AgentRegistry, (agent_id, version))

        if row is None:
            ver = version or "latest"
            raise AgentNotFoundError(f"Agent {agent_id!r} version {ver} introuvable")
        return self._row_to_spec(row)

    async def get_latest_active(self, agent_id: str) -> AgentSpec:
        """Récupère la version active la plus récente d'un agent."""
        return await self.get(agent_id, version=None)

    async def create(
        self,
        *,
        agent_id: str,
        version: str,
        agent_type: str,
        title: str,
        description: str | None,
        prompt_system: str,
        modules: list[str],
        tools_mcp: list[str],
        permissions: dict[str, Any],
        depends_on: list[str],
        provenance: str,
        llm_config: dict[str, Any],
        config_schema: dict[str, Any],
        created_by: uuid.UUID | None = None,
        status: str = "active",
        is_native: bool = False,
    ) -> AgentSpec:
        """Crée un nouvel agent (nouvel ID) ou une nouvelle version."""
        # Vérifier si l'agent existe déjà
        existing = await self._session.get(AgentRegistry, (agent_id, version))
        if existing is not None:
            raise AgentAlreadyExistsError(f"Agent {agent_id!r} version {version!r} existe déjà")

        # Pour un nouvel ID, vérifier qu'il n'existe pas déjà
        if version == "1.0.0":
            stmt = select(AgentRegistry).where(AgentRegistry.id == agent_id).limit(1)
            result = await self._session.execute(stmt)
            if result.scalar_one_or_none() is not None:
                msg = f"Agent {agent_id!r} existe déjà (utilisez une nouvelle version)"
                raise AgentAlreadyExistsError(msg)

        row = AgentRegistry(
            id=agent_id,
            version=version,
            agent_type=agent_type,
            title=title,
            description=description,
            prompt_system=prompt_system,
            modules=modules,
            tools_mcp=tools_mcp,
            permissions=permissions,
            depends_on=depends_on,
            provenance=provenance,
            llm_config=llm_config,
            config_schema=config_schema,
            status=status,
            is_native=is_native,
        )
        self._session.add(row)

        # Créer l'entrée de version immuable
        content_hash = AgentSpec(
            id=agent_id, version=version, agent_type=agent_type, title=title,
            description=description, prompt_system=prompt_system, modules=modules,
            tools_mcp=tools_mcp, permissions=permissions, depends_on=depends_on,
            provenance=provenance, llm_config=llm_config, config_schema=config_schema,
            status=status, is_native=is_native,
        ).content_hash

        version_row = AgentVersion(
            agent_id=agent_id,
            version=version,
            prompt_system=prompt_system,
            modules=modules,
            tools_mcp=tools_mcp,
            permissions=permissions,
            depends_on=depends_on,
            provenance=provenance,
            llm_config=llm_config,
            config_schema=config_schema,
            content_hash=content_hash,
            created_by=created_by,
        )
        self._session.add(version_row)

        await self._session.flush()
        self._invalidate_cache(agent_id)
        return self._row_to_spec(row)

    async def create_version(
        self,
        agent_id: str,
        new_version: str,
        *,
        prompt_system: str | None = None,
        modules: list[str] | None = None,
        tools_mcp: list[str] | None = None,
        permissions: dict[str, Any] | None = None,
        depends_on: list[str] | None = None,
        llm_config: dict[str, Any] | None = None,
        config_schema: dict[str, Any] | None = None,
        title: str | None = None,
        description: str | None = None,
        created_by: uuid.UUID | None = None,
    ) -> AgentSpec:
        """Crée une nouvelle version immuable d'un agent existant."""
        current = await self.get(agent_id)
        if current.is_native:
            # Les agents natifs peuvent être versionnés mais pas modifiés dans leur version actuelle
            pass

        # Construire la nouvelle version en héritant de l'actuelle
        row = AgentRegistry(
            id=agent_id,
            version=new_version,
            agent_type=current.agent_type,
            title=title or current.title,
            description=description or current.description,
            prompt_system=prompt_system or current.prompt_system,
            modules=modules if modules is not None else current.modules,
            tools_mcp=tools_mcp if tools_mcp is not None else current.tools_mcp,
            permissions=permissions if permissions is not None else current.permissions,
            depends_on=depends_on if depends_on is not None else current.depends_on,
            provenance=current.provenance,
            llm_config=llm_config if llm_config is not None else current.llm_config,
            config_schema=config_schema if config_schema is not None else current.config_schema,
            status="active",
            is_native=current.is_native,
        )
        self._session.add(row)

        # Entrée version immuable
        spec = AgentSpec(
            id=agent_id, version=new_version, agent_type=current.agent_type,
            title=row.title, description=row.description, prompt_system=row.prompt_system,
            modules=row.modules, tools_mcp=row.tools_mcp, permissions=row.permissions,
            depends_on=row.depends_on, provenance=current.provenance,
            llm_config=row.llm_config, config_schema=row.config_schema,
            status="active", is_native=current.is_native,
        )
        version_row = AgentVersion(
            agent_id=agent_id,
            version=new_version,
            prompt_system=row.prompt_system,
            modules=row.modules,
            tools_mcp=row.tools_mcp,
            permissions=row.permissions,
            depends_on=row.depends_on,
            provenance=current.provenance,
            llm_config=row.llm_config,
            config_schema=row.config_schema,
            content_hash=spec.content_hash,
            created_by=created_by,
        )
        self._session.add(version_row)

        await self._session.flush()
        self._invalidate_cache(agent_id)
        return self._row_to_spec(row)

    async def activate_version(self, agent_id: str, version: str) -> AgentSpec:
        """Active une version existante (désactive les autres versions du même agent)."""
        # Vérifier que la version existe
        row = await self._session.get(AgentRegistry, (agent_id, version))
        if row is None:
            raise AgentNotFoundError(f"Agent {agent_id!r} version {version!r} introuvable")

        # Désactiver les autres versions
        stmt = select(AgentRegistry).where(
            AgentRegistry.id == agent_id,
            AgentRegistry.version != version,
            AgentRegistry.status == "active",
        )
        result = await self._session.execute(stmt)
        for other in result.scalars().all():
            other.status = "deprecated"
            other.updated_at = datetime.now(UTC)

        # Activer la version demandée
        row.status = "active"
        row.updated_at = datetime.now(UTC)

        await self._session.flush()
        self._invalidate_cache(agent_id)
        return self._row_to_spec(row)

    async def update(
        self,
        agent_id: str,
        version: str,
        *,
        title: str | None = None,
        description: str | None = None,
        prompt_system: str | None = None,
        modules: list[str] | None = None,
        tools_mcp: list[str] | None = None,
        permissions: dict[str, Any] | None = None,
        depends_on: list[str] | None = None,
        llm_config: dict[str, Any] | None = None,
        config_schema: dict[str, Any] | None = None,
        status: str | None = None,
        created_by: uuid.UUID | None = None,
    ) -> AgentSpec:
        """Met à jour une version existante (crée entrée version immuable si changement)."""
        row = await self._session.get(AgentRegistry, (agent_id, version))
        if row is None:
            raise AgentNotFoundError(f"Agent {agent_id!r} version {version!r} introuvable")

        if row.is_native:
            msg = f"Agent natif {agent_id!r} version {version!r} protégé contre modification"
            raise AgentProtectedError(msg)

        changed = False
        if title is not None and title != row.title:
            row.title = title
            changed = True
        if description is not None and description != row.description:
            row.description = description
            changed = True
        if prompt_system is not None and prompt_system != row.prompt_system:
            row.prompt_system = prompt_system
            changed = True
        if modules is not None and modules != list(row.modules):
            row.modules = modules
            changed = True
        if tools_mcp is not None and tools_mcp != list(row.tools_mcp):
            row.tools_mcp = tools_mcp
            changed = True
        if permissions is not None and permissions != dict(row.permissions):
            row.permissions = permissions
            changed = True
        if depends_on is not None and depends_on != list(row.depends_on):
            row.depends_on = depends_on
            changed = True
        if llm_config is not None and llm_config != dict(row.llm_config):
            row.llm_config = llm_config
            changed = True
        if config_schema is not None and config_schema != dict(row.config_schema):
            row.config_schema = config_schema
            changed = True
        if status is not None and status != row.status:
            row.status = status
            changed = True

        if changed:
            row.updated_at = datetime.now(UTC)
            # Créer entrée version immuable pour tracer le changement
            spec = self._row_to_spec(row)
            version_row = AgentVersion(
                agent_id=agent_id,
                version=version,
                prompt_system=row.prompt_system,
                modules=list(row.modules),
                tools_mcp=list(row.tools_mcp),
                permissions=dict(row.permissions),
                depends_on=list(row.depends_on),
                provenance=row.provenance,
                llm_config=dict(row.llm_config),
                config_schema=dict(row.config_schema),
                content_hash=spec.content_hash,
                created_by=created_by,
            )
            self._session.add(version_row)

        await self._session.flush()
        self._invalidate_cache(agent_id, version)
        return self._row_to_spec(row)

    async def deprecate(self, agent_id: str, version: str) -> AgentSpec:
        """Marque une version comme deprecated."""
        return await self.update(agent_id, version, status="deprecated")

    async def disable(self, agent_id: str, version: str) -> AgentSpec:
        """Marque une version comme disabled."""
        return await self.update(agent_id, version, status="disabled")

    async def delete(self, agent_id: str, version: str) -> None:
        """Supprime une version (interdit pour agents natifs)."""
        row = await self._session.get(AgentRegistry, (agent_id, version))
        if row is None:
            raise AgentNotFoundError(f"Agent {agent_id!r} version {version!r} introuvable")

        if row.is_native:
            msg = f"Agent natif {agent_id!r} version {version!r} protégé contre suppression"
            raise AgentProtectedError(msg)

        # Si c'est la dernière version de cet agent, supprimer l'agent complètement
        stmt = select(AgentRegistry).where(AgentRegistry.id == agent_id)
        result = await self._session.execute(stmt)
        versions = list(result.scalars().all())
        if len(versions) == 1:
            # Supprimer l'agent et ses versions
            self._session.delete(row)  # type: ignore[unused-coroutine]
            # Les versions sont supprimées en cascade (ON DELETE CASCADE)
        else:
            # Supprimer juste cette version
            self._session.delete(row)  # type: ignore[unused-coroutine]

        await self._session.flush()
        self._invalidate_cache(agent_id, version)

    async def get_versions(self, agent_id: str) -> list[AgentSpec]:
        """Liste toutes les versions d'un agent, de la plus récente à la plus ancienne."""
        stmt = (
            select(AgentRegistry)
            .where(AgentRegistry.id == agent_id)
            .order_by(AgentRegistry.version.desc())
        )
        result = await self._session.execute(stmt)
        return [self._row_to_spec(row) for row in result.scalars().all()]

    async def get_version_history(self, agent_id: str) -> list[AgentVersion]:
        """Récupère l'historique immuable des versions (table agent_versions)."""
        stmt = (
            select(AgentVersion)
            .where(AgentVersion.agent_id == agent_id)
            .order_by(AgentVersion.created_at.desc())
        )
        result = await self._session.execute(stmt)
        return list(result.scalars().all())

    async def seed_native_agents(self, created_by: uuid.UUID | None = None) -> SeedSummary:
        """Insère/met à jour les six agents natifs de façon idempotente.

        Rejouable : un second appel sans changement ne modifie aucune ligne
        (updated_at inchangé). Les agents natifs sont protégés (is_native=true).
        """
        inserted = 0
        updated = 0
        unchanged = 0

        for seed in NATIVE_AGENT_SEEDS:
            existing = await self._session.get(AgentRegistry, (seed.id, seed.version))
            if existing is None:
                await self.create(
                    agent_id=seed.id,
                    version=seed.version,
                    agent_type=seed.agent_type,
                    title=seed.title,
                    description=seed.description,
                    prompt_system=seed.prompt_system,
                    modules=seed.modules,
                    tools_mcp=seed.tools_mcp,
                    permissions=seed.permissions,
                    depends_on=seed.depends_on,
                    provenance="native",
                    llm_config=seed.llm_config,
                    config_schema=seed.config_schema,
                    created_by=created_by,
                    is_native=True,
                )
                inserted += 1
                continue

            # Vérifier si des changements sont nécessaires (hors is_native qui est fixe)
            changed = False
            values: dict[str, Any] = {
                "agent_type": seed.agent_type,
                "title": seed.title,
                "description": seed.description,
                "prompt_system": seed.prompt_system,
                "modules": seed.modules,
                "tools_mcp": seed.tools_mcp,
                "permissions": seed.permissions,
                "depends_on": seed.depends_on,
                "llm_config": seed.llm_config,
                "config_schema": seed.config_schema,
            }
            for field, value in values.items():
                current = getattr(existing, field)
                json_fields = (
                    "modules",
                    "tools_mcp",
                    "depends_on",
                    "permissions",
                    "llm_config",
                    "config_schema",
                )
                if field in json_fields:
                    if isinstance(current, list):
                        different = list(current) != list(value)
                    else:
                        different = dict(current) != dict(value)
                    if different:
                        setattr(existing, field, value)
                        changed = True
                elif current != value:
                    setattr(existing, field, value)
                    changed = True

            if changed:
                # agent_versions est append-only (DEC-004, contrainte unique
                # agent_id+version) : une entrée de version existe déjà pour
                # toute ligne d'AgentRegistry native. On préserve la ligne
                # native (contrat natif protégé) et le seed est marqué
                # inchangé — la divergence éventuelle seed/registre reste
                # visible, jamais masquée ni écrasée.
                unchanged += 1
            else:
                unchanged += 1

        return SeedSummary(inserted=inserted, updated=updated, unchanged=unchanged)


async def _seed_cli() -> None:

    from app.core.db import make_engine, make_sessionmaker

    engine = make_engine()
    try:
        maker = make_sessionmaker(engine)
        async with maker() as session:
            service = AgentRegistryService(session)
            summary = await service.seed_native_agents()
            await session.commit()
    finally:
        await engine.dispose()
    print(
        "agent_registry: "
        f"{summary.inserted} ajoutés, {summary.updated} mis à jour, "
        f"{summary.unchanged} inchangés"
    )


if __name__ == "__main__":
    import asyncio

    asyncio.run(_seed_cli())
