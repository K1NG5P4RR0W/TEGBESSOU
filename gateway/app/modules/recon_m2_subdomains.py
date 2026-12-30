"""Module RECON M2 — Énumération de sous-domaines (multi-source).

Énumération de sous-domaines multi-source :
- Passif : subfinder, amass, assetfinder, findomain, chaos,
  github-subdomains, CT logs (crt.sh, Censys, Subdominator)
- Actif (si scope l'autorise) : brute-force DNS (amass, puredns, dnsx),
  permutations (alterx)

Pipeline : subfinder + amass + assetfinder -> dnsx (résolution) -> dédup
Sortie : liste dédupliquée de sous-domaines résolus, avec la source
de découverte par nom.
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from app.agents.contracts import AgentContext, AgentTask
from app.execution.adapter import ExecutionAdapter, JobSpec
from app.execution.agent_task_gate import AgentTaskGate
from app.security.agent_permissions import (
    AgentPermissionError,
    AgentPermissions,
    EgressPermissionError,
    ToolPermissionError,
    inject_permissions_into_args,
    target_allowed_by_permissions,
)
from app.security.scope import ScopeViolationError, coerce_scope_rules, evaluate
from app.wrappers.alterx import AlterxPermutationWrapper, AlterxWrapper
from app.wrappers.amass_enum import AmassEnumWrapper
from app.wrappers.assetfinder import AssetfinderWrapper
from app.wrappers.base import ToolWrapper, WrapperItem, WrapperResult
from app.wrappers.censys_subdomain import CensysSubdomainWrapper
from app.wrappers.cert_transparency import CertSpotterWrapper, CrtShWrapper
from app.wrappers.chaos import ChaosWrapper
from app.wrappers.dns import DnsxWrapper
from app.wrappers.findomain import FindomainWrapper
from app.wrappers.github_leaks import GitHubSubdomainsWrapper
from app.wrappers.puredns import PurednsResolverWrapper, PurednsWrapper
from app.wrappers.subdominator import SubdominatorWrapper
from app.wrappers.subfinder import SubfinderWrapper

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class SubdomainAsset:
    """Asset sous-domaine découvert."""
    fqdn: str
    source: str
    resolved_ips: list[str]
    metadata: dict[str, Any]


class SubdomainModule:
    """Module M2 — Énumération de sous-domaines (multi-source).

    Combine plusieurs sources passives et actives pour découvrir
    un maximum de sous-domaines, avec déduplication et résolution DNS.
    """

    name = "recon.m02_subdomains"
    default_kind = "subdomain"

    # Mapping outil -> wrapper class
    WRAPPER_CLASSES: dict[str, type[ToolWrapper]] = {
        "subfinder": SubfinderWrapper,
        "amass": AmassEnumWrapper,
        "assetfinder": AssetfinderWrapper,
        "findomain": FindomainWrapper,
        "chaos": ChaosWrapper,
        "crt.sh": CrtShWrapper,
        "certspotter": CertSpotterWrapper,
        "subdominator": SubdominatorWrapper,
        "censys": CensysSubdomainWrapper,
        "github-subdomains": GitHubSubdomainsWrapper,
        # Actifs
        "puredns": PurednsWrapper,
        "puredns-resolve": PurednsResolverWrapper,
        "alterx": AlterxWrapper,
        "alterx-permute": AlterxPermutationWrapper,
    }

    # Sources passives par défaut (sans clé API requise)
    DEFAULT_PASSIVE_TOOLS = [
        "subfinder",
        "amass",
        "assetfinder",
        "findomain",
        "github-subdomains",
        "crt.sh",
        "subdominator",
    ]

    # Sources nécessitant une clé API
    API_KEY_TOOLS = {
        "chaos": "api_key",
        "censys": "api_id",
        "certspotter": "api_key",
    }

    # Sources actives (non exécutées en mode passif_only)
    ACTIVE_TOOLS = ["amass", "puredns", "alterx", "dnsx"]

    def __init__(
        self,
        adapter: ExecutionAdapter,
        agent_task_gate: AgentTaskGate | None = None,
        *,
        agent_id: str = "recon",
    ) -> None:
        self.adapter = adapter
        self.agent_task_gate = agent_task_gate
        self.agent_id = agent_id

    async def run(
        self,
        engagement_id: str,
        scope_rules: Sequence[Any],
        config: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """Exécute l'énumération de sous-domaines.

        Args:
            engagement_id: ID de l'engagement
            scope_rules: Règles de scope (domaines, IPs, exclusions)
            config: Configuration du module (recursive, sources, etc.)

        Returns:
            Liste de sous-domaines découverts au format normalisé
        """
        target = config.get("target")
        if not target:
            raise ValueError("Cible manquante pour l'énumération de sous-domaines")

        # Valider la cible contre le scope
        if not self._is_in_scope(target, scope_rules):
            raise ValueError(f"Cible hors scope: {target}")

        engagement_uuid = self._parse_engagement_id(engagement_id)
        if self.agent_task_gate is None:
            raise AgentPermissionError("AgentTaskGate requis pour l'énumération de sous-domaines")

        assets: list[dict[str, Any]] = []
        passive_only = config.get("passive_only", True)  # Par défaut passif seulement
        active_tools = self._active_tools_for_config(config)
        active_permissions: AgentPermissions | None = None

        if not passive_only:
            permissions_out: list[AgentPermissions] = []
            authorized = await self._verify_active_authorization(
                engagement_id=engagement_uuid,
                target=target,
                scope_rules=scope_rules,
                tools=active_tools,
                permissions_out=permissions_out,
            )
            if not authorized or not permissions_out:
                raise AgentPermissionError(
                    "Opérations actives non autorisées pour cette cible"
                )
            active_permissions = permissions_out[-1]

        # Déterminer les outils à exécuter
        tools = config.get("tools", self.DEFAULT_PASSIVE_TOOLS)
        if not passive_only:
            tools = list(tools) + self.ACTIVE_TOOLS

        # Filtrer les outils qui nécessitent une clé API non fournie
        tool_configs = config.get("tool_config", {})
        enabled_tools = []
        for tool_name in tools:
            if tool_name in self.API_KEY_TOOLS:
                api_key_param = self.API_KEY_TOOLS[tool_name]
                tool_config = tool_configs.get(tool_name, {})
                if not tool_config.get(api_key_param):
                    # Clé API manquante, on skip cet outil silencieusement
                    continue
            enabled_tools.append(tool_name)

        # Pour chaque outil, exécuter via l'adaptateur
        all_subdomains: dict[str, dict[str, Any]] = {}

        for tool_name in enabled_tools:
            try:
                tool_assets = await self._run_tool(
                    engagement_id=engagement_uuid,
                    target=target,
                    tool_name=tool_name,
                    config=config
                )
                for asset in tool_assets:
                    fqdn = asset["value"]
                    if fqdn not in all_subdomains:
                        all_subdomains[fqdn] = {
                            "fqdn": fqdn,
                            "sources": [],
                            "resolved_ips": [],
                        }
                    # Ajouter la source si pas déjà présente
                    source_name = asset.get("source", tool_name)
                    if source_name not in all_subdomains[fqdn]["sources"]:
                        all_subdomains[fqdn]["sources"].append(source_name)
            except AgentPermissionError:
                raise
            except Exception as e:
                # Logger l'erreur mais continuer avec les autres outils
                logger.warning("[M2] Erreur outil %s: %s", tool_name, e)

        # Si mode actif autorisé, exécuter les opérations actives
        if not passive_only:
            active_assets = await self._run_active_enumeration(
                engagement_id=engagement_uuid,
                target=target,
                config=config,
                existing_subdomains=list(all_subdomains.keys()),
                scope_rules=scope_rules,
                permissions=active_permissions,
            )
            for asset in active_assets:
                fqdn = asset["value"]
                if fqdn not in all_subdomains:
                    all_subdomains[fqdn] = {
                        "fqdn": fqdn,
                        "sources": [],
                        "resolved_ips": [],
                    }
                source_name = asset.get("source", "active")
                if source_name not in all_subdomains[fqdn]["sources"]:
                    all_subdomains[fqdn]["sources"].append(source_name)

        # Résolution DNS pour tous les sous-domaines découverts (via dnsx)
        if all_subdomains:
            resolved = await self._resolve_dns(
                list(all_subdomains.keys()),
                engagement_id=engagement_uuid,
            )
            for fqdn, ips in resolved.items():
                if fqdn in all_subdomains:
                    all_subdomains[fqdn]["resolved_ips"] = ips

        # Construire la sortie normalisée
        assets = []
        for fqdn, data in all_subdomains.items():
            assets.append({
                "kind": "subdomain",
                "value": fqdn,
                "metadata": {
                    "sources": data.get("sources", []),
                    "resolved_ips": data.get("resolved_ips", [])
                }
            })

        return assets

    def _is_in_scope(self, target: str, scope_rules: Sequence[Any]) -> bool:
        """Vérifie si la cible est dans le scope autorisé (fail-closed)."""
        try:
            rules = coerce_scope_rules(scope_rules)
        except ScopeViolationError:
            return False
        if not rules:
            return False
        return evaluate(target, rules).allowed

    def _parse_engagement_id(self, engagement_id: str | uuid.UUID) -> uuid.UUID:
        if isinstance(engagement_id, uuid.UUID):
            return engagement_id
        try:
            return uuid.UUID(str(engagement_id))
        except (ValueError, AttributeError, TypeError) as exc:
            raise ValueError("engagement_id invalide") from exc

    def _active_tools_for_config(self, config: dict[str, Any]) -> list[str]:
        requested = config.get("tools", self.DEFAULT_PASSIVE_TOOLS)
        active_tools: list[str] = []
        if "amass" in requested:
            active_tools.append("amass")
        puredns_config = config.get("tool_config", {}).get("puredns", {})
        wordlist = puredns_config.get("wordlist") or config.get("wordlist")
        if wordlist:
            active_tools.append("puredns")
        active_tools.append("alterx")
        return active_tools

    def _authorize_permissions_for_tool(
        self,
        args_json: dict[str, Any],
        target: str,
        tool_name: str,
        permissions: AgentPermissions,
    ) -> dict[str, Any]:
        if not target_allowed_by_permissions(target, permissions):
            raise EgressPermissionError(f"Egress refusé pour la cible {target!r}")
        if tool_name not in permissions.allowed_tools:
            raise ToolPermissionError(f"Outil {tool_name!r} non autorisé")
        return inject_permissions_into_args(args_json, permissions)

    async def _authorize_args(
        self,
        engagement_id: str | uuid.UUID,
        target: str,
        args_json: dict[str, Any],
        *,
        tool_name: str,
    ) -> dict[str, Any]:
        if self.agent_task_gate is None:
            raise AgentPermissionError("AgentTaskGate requis pour autoriser un outil")
        engagement_uuid = self._parse_engagement_id(engagement_id)
        task_id = uuid.uuid4()
        task = AgentTask(
            id=task_id,
            engagement_id=engagement_uuid,
            agent_id=self.agent_id,
            phase="recon",
            module_id=self.name,
            input={"target": target, "tool": tool_name},
            context_ref=AgentContext.reference_for(engagement_uuid, self.agent_id, task_id),
        )
        permissions = await self.agent_task_gate.authorize(task)
        if not isinstance(permissions, AgentPermissions):
            raise AgentPermissionError("Permissions agent invalides")
        return self._authorize_permissions_for_tool(
            args_json, target, tool_name, permissions
        )

    async def _verify_active_authorization(
        self,
        engagement_id: str | uuid.UUID,
        target: str,
        scope_rules: Sequence[Any],
        *,
        tools: list[str] | None = None,
        permissions_out: list[AgentPermissions] | None = None,
    ) -> bool:
        """Vérifie l'autorisation pour les opérations actives."""
        if self.agent_task_gate is None:
            return False
        if not self._is_in_scope(target, scope_rules):
            return False
        try:
            engagement_uuid = self._parse_engagement_id(engagement_id)
        except ValueError:
            return False
        active_tools = list(tools) if tools is not None else list(self.ACTIVE_TOOLS)
        if not active_tools:
            return False
        task_id = uuid.uuid4()
        task = AgentTask(
            id=task_id,
            engagement_id=engagement_uuid,
            agent_id=self.agent_id,
            phase="recon",
            module_id=self.name,
            input={"target": target, "tools": active_tools, "mode": "active"},
            context_ref=AgentContext.reference_for(engagement_uuid, self.agent_id, task_id),
        )
        try:
            permissions = await self.agent_task_gate.authorize(task)
            if not isinstance(permissions, AgentPermissions):
                return False
            if not target_allowed_by_permissions(target, permissions):
                return False
            if any(tool not in permissions.allowed_tools for tool in active_tools):
                return False
        except Exception:
            return False
        if permissions_out is not None:
            permissions_out.append(permissions)
        return True

    async def _run_active_enumeration(
        self,
        engagement_id: str | uuid.UUID,
        target: str,
        config: dict[str, Any],
        existing_subdomains: list[str],
        *,
        scope_rules: Sequence[Any] | None = None,
        permissions: AgentPermissions | None = None,
    ) -> list[dict[str, Any]]:
        """Exécute les opérations d'énumération active (brute-force, permutations)."""
        engagement_uuid = self._parse_engagement_id(engagement_id)
        if permissions is None:
            permissions_out: list[AgentPermissions] = []
            authorized = await self._verify_active_authorization(
                engagement_id=engagement_uuid,
                target=target,
                scope_rules=scope_rules if scope_rules is not None else [],
                tools=self._active_tools_for_config(config),
                permissions_out=permissions_out,
            )
            if not authorized or not permissions_out:
                raise AgentPermissionError(
                    "Opérations actives non autorisées pour cette cible"
                )
            permissions = permissions_out[-1]

        active_assets: list[dict[str, Any]] = []

        # 1. Brute-force DNS avec amass (mode actif)
        if "amass" in config.get("tools", []):
            try:
                amass_config = config.get("tool_config", {}).get("amass", {})
                active_amass = AmassEnumWrapper(
                    config_path=amass_config.get("config_path", "/etc/amass/config.yaml"),
                    timeout=amass_config.get("timeout", 300),  # Plus long pour brute-force
                    passive=False,  # Mode actif
                    wordlist=amass_config.get("wordlist"),
                    max_depth=amass_config.get("max_depth", 3),
                )
                args = active_amass.build_args(target)
                base_args = {
                    "args": args,
                    "timeout_seconds": config.get("tool_timeout", 300.0)
                }
                authorized_args = self._authorize_permissions_for_tool(
                    base_args, target, "amass", permissions
                )
                job_spec = JobSpec(
                    module=self.name,
                    tool="amass",
                    target=target,
                    args_json=authorized_args,
                    timeout_seconds=config.get("tool_timeout", 300.0),
                    phase="recon",
                )

                job_id = await self.adapter.enqueue(job_spec)
                timeout_s = config.get("tool_timeout", 300.0)
                result = await self.adapter.get_result(job_id, timeout_seconds=timeout_s)
                if result.status == "done":
                    wrapper = AmassEnumWrapper(passive=False)
                    wrapper_result = wrapper.parse(result.stdout, target)
                    for item in wrapper_result.items:
                        fqdn = item.value.strip().lower()
                        if (
                            fqdn.endswith("." + target.strip().lower())
                            or fqdn == target.strip().lower()
                        ):
                            active_assets.append({
                                "kind": item.kind,
                                "value": fqdn,
                                "source": "amass-active",
                                "metadata": {**item.metadata, "discovery_mode": "active_bruteforce"}
                            })
            except Exception as e:
                logger.warning("[M2] Erreur brute-force amass: %s", e)

        # 2. Brute-force DNS avec puredns
        try:
            puredns_config = config.get("tool_config", {}).get("puredns", {})
            wordlist = puredns_config.get("wordlist") or config.get("wordlist")
            if wordlist:
                puredns_bf = PurednsWrapper(
                    timeout=puredns_config.get("timeout", 300),
                    resolvers=puredns_config.get("resolvers"),
                    rate_limit=puredns_config.get("rate_limit", 1000),
                    wordlist=wordlist,
                )
                args = puredns_bf.build_args_bruteforce(target, wordlist)
                base_args = {
                    "args": args,
                    "timeout_seconds": config.get("tool_timeout", 300.0)
                }
                authorized_args = self._authorize_permissions_for_tool(
                    base_args, target, "puredns", permissions
                )
                job_spec = JobSpec(
                    module=self.name,
                    tool="puredns",
                    target=target,
                    args_json=authorized_args,
                    timeout_seconds=config.get("tool_timeout", 300.0),
                    phase="recon",
                )
                job_id = await self.adapter.enqueue(job_spec)
                timeout_s = config.get("tool_timeout", 300.0)
                result = await self.adapter.get_result(job_id, timeout_seconds=timeout_s)
                if result.status == "done":
                    puredns_wrapper = PurednsWrapper(
                        timeout=puredns_config.get("timeout", 300),
                        resolvers=puredns_config.get("resolvers"),
                        rate_limit=puredns_config.get("rate_limit", 1000),
                        wordlist=wordlist,
                    )
                    wrapper_result = puredns_wrapper.parse(result.stdout, target)
                    for item in wrapper_result.items:
                        fqdn = item.value.strip().lower()
                        if (
                            fqdn.endswith("." + target.strip().lower())
                            or fqdn == target.strip().lower()
                        ):
                            active_assets.append({
                                "kind": item.kind,
                                "value": fqdn,
                                "source": "puredns-bruteforce",
                                "metadata": {**item.metadata, "discovery_mode": "active_bruteforce"}
                            })
        except Exception as e:
            logger.warning("[M2] Erreur brute-force puredns: %s", e)

        # 3. Permutations avec alterx
        try:
            alterx_config = config.get("tool_config", {}).get("alterx", {})
            alterx = AlterxWrapper(
                timeout=alterx_config.get("timeout", 120),
                wordlist=alterx_config.get("wordlist"),
                patterns=alterx_config.get("patterns"),
                enable_all=alterx_config.get("enable_all", False),
            )
            # Générer les permutations à partir des sous-domaines existants
            args = alterx.build_args_with_input(existing_subdomains)
            base_args = {
                "args": args,
                "timeout_seconds": config.get("tool_timeout", 120.0)
            }
            authorized_args = self._authorize_permissions_for_tool(
                base_args, target, "alterx", permissions
            )
            job_spec = JobSpec(
                module=self.name,
                tool="alterx",
                target=target,
                args_json=authorized_args,
                timeout_seconds=config.get("tool_timeout", 120.0),
                phase="recon",
            )
            job_id = await self.adapter.enqueue(job_spec)
            timeout_s = config.get("tool_timeout", 120.0)
            result = await self.adapter.get_result(job_id, timeout_seconds=timeout_s)
            if result.status == "done":
                alterx_wrapper = AlterxWrapper(
                    timeout=alterx_config.get("timeout", 120),
                    wordlist=alterx_config.get("wordlist"),
                    patterns=alterx_config.get("patterns"),
                    enable_all=alterx_config.get("enable_all", False),
                )
                wrapper_result = alterx_wrapper.parse(result.stdout, target)
                for item in wrapper_result.items:
                    fqdn = item.value.strip().lower()
                    target_domain = target.strip().lower()
                    if fqdn.endswith("." + target_domain) or fqdn == target_domain:
                        active_assets.append({
                            "kind": item.kind,
                            "value": fqdn,
                            "source": "alterx",
                            "metadata": {**item.metadata, "discovery_mode": "active_permutation"}
                        })
        except Exception as e:
            logger.warning("[M2] Erreur permutations alterx: %s", e)

        # 4. Résolution DNS des nouveaux sous-domaines découverts
        if active_assets:
            new_fqdns = list({a["value"] for a in active_assets if isinstance(a["value"], str)})
            resolved = await self._resolve_dns(new_fqdns, engagement_id=engagement_uuid)
            # Ajouter les IPs résolues aux assets actifs
            for asset in active_assets:
                fqdn = asset["value"]
                if isinstance(fqdn, str) and fqdn in resolved:
                    asset["metadata"]["resolved_ips"] = list(resolved[fqdn])

        return active_assets

    async def _run_tool(
        self,
        engagement_id: str | uuid.UUID,
        target: str,
        tool_name: str,
        config: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """Exécute un outil via l'adaptateur et parse le résultat."""
        wrapper_class = self.WRAPPER_CLASSES.get(tool_name)
        if not wrapper_class:
            raise ValueError(f"Outil inconnu: {tool_name}")

        # Instancier le wrapper avec config
        wrapper = self._create_wrapper(wrapper_class, tool_name, config)

        # Construire les arguments
        try:
            args = wrapper.build_args(target)
        except Exception as e:
            raise ValueError(f"Arguments invalides pour {tool_name}: {e}") from e

        base_args = {"args": args, "timeout_seconds": config.get("tool_timeout", 60.0)}
        authorized_args = await self._authorize_args(
            engagement_id,
            target,
            base_args,
            tool_name=tool_name,
        )

        # Enqueue le job via l'adaptateur
        job_spec = JobSpec(
            module=self.name,
            tool=tool_name,
            target=target,
            args_json=authorized_args,
            timeout_seconds=config.get("tool_timeout", 60.0),
            phase="recon",
        )

        job_id = await self.adapter.enqueue(job_spec)

        # Attendre le résultat
        result = await self.adapter.get_result(
            job_id, timeout_seconds=config.get("tool_timeout", 60.0)
        )

        if result.status != "done":
            raise RuntimeError(f"Outil {tool_name} échoué: {result.error}")

        # Parser la sortie avec le wrapper
        wrapper_result = wrapper.parse(result.stdout, target)

        # Convertir en assets normalisés
        assets = []
        for item in wrapper_result.items:
            # Filtrer les sous-domaines qui ne correspondent pas au domaine cible
            fqdn = item.value.strip().lower()
            target_domain = target.strip().lower()
            if not fqdn.endswith("." + target_domain) and fqdn != target_domain:
                continue

            assets.append({
                "kind": item.kind,
                "value": fqdn,
                "source": tool_name,
                "metadata": item.metadata
            })

        return assets

    def _create_wrapper(
        self, wrapper_class: type[ToolWrapper], tool_name: str, config: dict[str, Any]
    ) -> ToolWrapper:
        """Crée une instance du wrapper avec sa configuration spécifique."""
        tool_config = config.get("tool_config", {}).get(tool_name, {})

        if tool_name == "subfinder":
            return SubfinderWrapper(recursive=tool_config.get("recursive", False))
        elif tool_name == "amass":
            return AmassEnumWrapper(
                config_path=tool_config.get("config_path", "/etc/amass/config.yaml"),
                timeout=tool_config.get("timeout", 120),
                passive=tool_config.get("passive", True),
                sources=tool_config.get("sources"),
                exclude_sources=tool_config.get("exclude_sources"),
                brute_force=tool_config.get("brute_force", False),
                wordlist=tool_config.get("wordlist"),
                max_depth=tool_config.get("max_depth"),
            )
        elif tool_name == "assetfinder":
            return AssetfinderWrapper(timeout=tool_config.get("timeout", 60))
        elif tool_name == "findomain":
            return FindomainWrapper(timeout=tool_config.get("timeout", 60))
        elif tool_name == "chaos":
            return ChaosWrapper(
                api_key=tool_config.get("api_key"),
                timeout=tool_config.get("timeout", 30)
            )
        elif tool_name == "crt.sh":
            return CrtShWrapper(
                timeout=tool_config.get("timeout", 30),
                exclude_expired=tool_config.get("exclude_expired", True)
            )
        elif tool_name == "certspotter":
            return CertSpotterWrapper(
                api_key=tool_config.get("api_key"),
                timeout=tool_config.get("timeout", 30)
            )
        elif tool_name == "subdominator":
            return SubdominatorWrapper(timeout=tool_config.get("timeout", 60))
        elif tool_name == "censys":
            return CensysSubdomainWrapper(
                api_id=tool_config.get("api_id"),
                api_secret=tool_config.get("api_secret"),
                timeout=tool_config.get("timeout", 30)
            )
        elif tool_name == "github-subdomains":
            return GitHubSubdomainsWrapper(
                timeout=tool_config.get("timeout", 60),
                tokens=tool_config.get("tokens")
            )
        elif tool_name == "puredns":
            return PurednsWrapper(
                timeout=tool_config.get("timeout", 60),
                resolvers=tool_config.get("resolvers"),
                rate_limit=tool_config.get("rate_limit", 1000),
                wordlist=tool_config.get("wordlist"),
            )
        elif tool_name == "puredns-resolve":
            return PurednsResolverWrapper(
                timeout=tool_config.get("timeout", 30),
                resolvers=tool_config.get("resolvers"),
                rate_limit=tool_config.get("rate_limit", 1000),
            )
        elif tool_name == "alterx":
            return AlterxWrapper(
                timeout=tool_config.get("timeout", 60),
                wordlist=tool_config.get("wordlist"),
                patterns=tool_config.get("patterns"),
                enable_all=tool_config.get("enable_all", False),
            )
        elif tool_name == "alterx-permute":
            return AlterxPermutationWrapper(
                timeout=tool_config.get("timeout", 60),
                wordlist=tool_config.get("wordlist"),
                patterns=tool_config.get("patterns"),
            )
        else:
            # Fallback générique
            return wrapper_class(**tool_config)

    async def _resolve_dns(
        self,
        fqdns: list[str],
        *,
        engagement_id: str | uuid.UUID | None = None,
    ) -> dict[str, list[str]]:
        """Résout les IPs pour une liste de FQDN via dnsx (un par un)."""
        if not fqdns:
            return {}
        if engagement_id is None:
            raise AgentPermissionError("engagement_id requis pour la résolution DNS")
        engagement_uuid = self._parse_engagement_id(engagement_id)

        wrapper = DnsxWrapper()
        resolved: dict[str, list[str]] = {fqdn: [] for fqdn in fqdns}

        for fqdn in fqdns:
            try:
                args = wrapper.build_args(fqdn)
            except Exception:
                args = []
            if not args:
                continue

            base_args = {"args": args, "timeout_seconds": 30.0}
            try:
                authorized_args = await self._authorize_args(
                    engagement_uuid, fqdn, base_args, tool_name="dnsx"
                )
            except AgentPermissionError:
                authorized_args = None
            except Exception:
                authorized_args = None
            if authorized_args is None:
                continue

            job_spec = JobSpec(
                module=self.name,
                tool="dnsx",
                target=fqdn,
                args_json=authorized_args,
                timeout_seconds=30.0,
                phase="recon",
            )

            job_id = await self.adapter.enqueue(job_spec)
            result = await self.adapter.get_result(job_id, timeout_seconds=30.0)

            if result.status != "done":
                continue

            wrapper_result = wrapper.parse(result.stdout, fqdn)

            for item in wrapper_result.items:
                if item.kind in ("ip", "ipv6"):
                    if item.value not in resolved[fqdn]:
                        resolved[fqdn].append(item.value)

        return resolved


class SubdomainModuleWrapper(ToolWrapper):
    """Wrapper pour l'exécution du module sous-domaines via l'adaptateur."""

    name = "subdomain-enum"
    default_kind = "subdomain"

    def __init__(self) -> None:
        pass

    def build_args(self, target: str) -> list[str]:
        return ["subdomain-enum", target]

    def parse(self, stdout: str, target: str) -> WrapperResult:
        items = []
        try:
            data = json.loads(stdout)
            for item in data:
                items.append(WrapperItem(
                    kind=item.get("kind", "subdomain"),
                    value=item.get("value", ""),
                    metadata=item.get("metadata", {})
                ))
        except json.JSONDecodeError:
            pass
        return WrapperResult(
            tool="subdomain-enum",
            target=target,
            items=items
        )


def create_subdomain_module_spec() -> dict[str, Any]:
    """Crée la spécification du module pour le registre."""
    return {
        "id": "recon.m02_subdomains",
        "agent": "recon",
        "title": "Enumeration de sous-domaines (multi-source)",
        "ordering": 20,
        "version": "2026.08",
        "enabled_by_default": True,
        "config_json": {
            "tools": [
                "subfinder",
                "amass",
                "assetfinder",
                "findomain",
                "chaos",
                "github-subdomains",
                "crt.sh",
                "certspotter",
                "subdominator",
                "censys",
            ],
            "llm_step": False,
            "produces": ["asset.subdomain"],
            "guards": ["scope", "rate_limit"],
            "requires_mode": ["pentest", "bug_bounty", "ctf"],
        },
    }


async def run_subdomain_enum(
    adapter: ExecutionAdapter,
    engagement_id: str,
    target: str,
    config: dict[str, Any],
    *,
    scope_rules: Sequence[Any] | None = None,
    agent_task_gate: AgentTaskGate | None = None,
) -> list[dict[str, Any]]:
    """Point d'entrée pour l'exécution énumération sous-domaines."""
    if scope_rules is None:
        raise ValueError("Règles de scope requises pour l'énumération de sous-domaines")
    if agent_task_gate is None:
        raise AgentPermissionError("AgentTaskGate requis pour l'énumération de sous-domaines")
    module = SubdomainModule(adapter, agent_task_gate=agent_task_gate)
    return await module.run(
        engagement_id,
        scope_rules,
        {"target": target, "passive_only": True, **config},
    )


if __name__ == "__main__":
    import asyncio

    async def test() -> None:
        from app.execution.inmemory_adapter import InMemoryAdapter
        adapter = InMemoryAdapter()
        module = SubdomainModule(adapter)
        result = await module.run("test", [], {"target": "example.com", "passive_only": True})
        print(f"Résultat: {len(result)} assets")
        for asset in result:
            sources = asset["metadata"].get("sources", [])
            ips = asset["metadata"].get("resolved_ips", [])
            print(f"  - {asset['kind']}: {asset['value']} sources={sources} ips={ips}")

    asyncio.run(test())
