"""Module RECON M1 — OSINT passif.

Collecte d'informations passives sur l'organisation cible :
- WHOIS / RDAP : titulaire, dates, registrar, serveurs de noms
- ASN & plages IP : blocs réseau de l'organisation
- Certificats (Certificate Transparency) : crt.sh, Censys, logs CT
- DNS complet : A, AAAA, MX, TXT, NS, CNAME, SPF/DMARC
- Actifs liés : analytics IDs, favicon hash
- Fuites de code public : github-subdomains, GitDorker, githound

Aucun paquet vers la cible : collecte strictement passive.
"""

from __future__ import annotations

import asyncio
import json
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
from app.wrappers.asn_intel import AmassIntelWrapper, IrrWrapper, RdapIpWrapper
from app.wrappers.base import ToolWrapper, WrapperItem, WrapperResult
from app.wrappers.cert_transparency import CertSpotterWrapper, CrtShWrapper
from app.wrappers.dns import DnsWrapper, DnsxWrapper, SpfDmarcWrapper
from app.wrappers.github_leaks import GitDorkerWrapper, GithoundWrapper, GitHubSubdomainsWrapper
from app.wrappers.linked_assets import AnalyticsWrapper, FaviconHashWrapper, LinkedAssetsWrapper
from app.wrappers.whois_rdap import RdapWrapper, WhoisRdapWrapper


@dataclass(frozen=True, slots=True)
class OSINTAsset:
    """Asset découvert par l'OSINT passif."""
    kind: str  # domain, ip, asn, organization, certificate, analytics_id, github_leak
    value: str
    source: str
    metadata: dict[str, Any]


class OSINTModule:
    """Module M1 — OSINT passif.

    Collecte d'informations passives sur l'organisation cible sans
    envoyer de paquet vers la cible.
    """

    name = "recon.m01_osint"
    default_kind = "osint"

    # Mapping outil -> wrapper class
    WRAPPER_CLASSES: dict[str, type[ToolWrapper]] = {
        "whois": WhoisRdapWrapper,
        "rdap": RdapWrapper,
        "amass-intel": AmassIntelWrapper,
        "rdap-ip": RdapIpWrapper,
        "irr": IrrWrapper,
        "crt.sh": CrtShWrapper,
        "certspotter": CertSpotterWrapper,
        "dig": DnsWrapper,
        "dnsx": DnsxWrapper,
        "spf_dmarc": SpfDmarcWrapper,
        "analytics": AnalyticsWrapper,
        "favicon_hash": FaviconHashWrapper,
        "linked_assets": LinkedAssetsWrapper,
        "github-subdomains": GitHubSubdomainsWrapper,
        "gitdorker": GitDorkerWrapper,
        "githound": GithoundWrapper,
    }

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
        """Exécute la collecte OSINT passive.

        Args:
            engagement_id: ID de l'engagement
            scope_rules: Règles de scope (domaines, IPs, exclusions)
            config: Configuration du module (depth, sources, etc.)

        Returns:
            Liste d'assets découverts au format normalisé
        """
        target = config.get("target")
        if not target:
            raise ValueError("Cible manquante pour l'OSINT passif")

        # Valider la cible contre le scope
        if not self._is_in_scope(target, scope_rules):
            raise ValueError(f"Cible hors scope: {target}")

        engagement_uuid = self._parse_engagement_id(engagement_id)
        if self.agent_task_gate is None:
            raise AgentPermissionError("AgentTaskGate requis pour exécuter l'OSINT passif")

        assets = []
        depth = config.get("depth", "standard")  # standard, deep

        # Récupérer la liste des outils à exécuter depuis la config
        tools = config.get("tools", [
            "whois", "rdap", "amass-intel", "crt.sh", "dig",
            "dnsx", "spf_dmarc", "analytics", "favicon_hash"
        ])

        # Pour chaque outil, enqueue un job via l'adaptateur
        for tool_name in tools:
            try:
                tool_assets = await self._run_tool(
                    engagement_id=engagement_uuid,
                    target=target,
                    tool_name=tool_name,
                    config=config
                )
                assets.extend(tool_assets)
            except AgentPermissionError:
                raise
            except Exception as e:
                # Logger l'erreur mais continuer avec les autres outils
                # En production, utiliser un vrai logger
                print(f"[OSINT] Erreur outil {tool_name}: {e}")

        # Outils deep uniquement
        if depth == "deep":
            deep_tools = config.get("deep_tools", [
                "github-subdomains", "gitdorker", "githound", "certspotter"
            ])
            for tool_name in deep_tools:
                try:
                    tool_assets = await self._run_tool(
                        engagement_id=engagement_uuid,
                        target=target,
                        tool_name=tool_name,
                        config=config
                    )
                    assets.extend(tool_assets)
                except AgentPermissionError:
                    raise
                except Exception as e:
                    print(f"[OSINT] Erreur outil deep {tool_name}: {e}")

        # Dédupliquer et normaliser
        return self._deduplicate_assets(assets)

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

    async def _authorize_args(
        self,
        engagement_id: uuid.UUID,
        target: str,
        args_json: dict[str, Any],
        *,
        tool_name: str,
    ) -> dict[str, Any]:
        if self.agent_task_gate is None:
            raise AgentPermissionError("AgentTaskGate requis pour autoriser un outil")
        task_id = uuid.uuid4()
        task = AgentTask(
            id=task_id,
            engagement_id=engagement_id,
            agent_id=self.agent_id,
            phase="recon",
            module_id=self.name,
            input={"target": target, "tool": tool_name},
            context_ref=AgentContext.reference_for(engagement_id, self.agent_id, task_id),
        )
        permissions = await self.agent_task_gate.authorize(task)
        if not isinstance(permissions, AgentPermissions):
            raise AgentPermissionError("Permissions agent invalides")
        if not target_allowed_by_permissions(target, permissions):
            raise EgressPermissionError(f"Egress refusé pour la cible {target!r}")
        if tool_name not in permissions.allowed_tools:
            raise ToolPermissionError(f"Outil {tool_name!r} non autorisé")
        return inject_permissions_into_args(args_json, permissions)

    async def _run_tool(
        self,
        engagement_id: str | uuid.UUID,
        target: str,
        tool_name: str,
        config: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """Exécute un outil via l'adaptateur et parse le résultat."""
        engagement_uuid = self._parse_engagement_id(engagement_id)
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
            engagement_uuid,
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
            assets.append({
                "kind": item.kind,
                "value": item.value,
                "source": tool_name,
                "metadata": item.metadata
            })

        return assets

    def _create_wrapper(
        self, wrapper_class: type[ToolWrapper], tool_name: str, config: dict[str, Any]
    ) -> ToolWrapper:
        """Crée une instance du wrapper avec sa configuration spécifique."""
        tool_config = config.get("tool_config", {}).get(tool_name, {})

        # Configs par défaut par outil
        if tool_name == "whois":
            return WhoisRdapWrapper(use_rdap=True, timeout=tool_config.get("timeout", 10))
        elif tool_name == "rdap":
            return RdapWrapper(timeout=tool_config.get("timeout", 10))
        elif tool_name == "amass-intel":
            return AmassIntelWrapper(
                config_path=tool_config.get("config_path", "/etc/amass/config.yaml"),
                timeout=tool_config.get("timeout", 60),
                active=tool_config.get("active", False)
            )
        elif tool_name == "rdap-ip":
            return RdapIpWrapper(timeout=tool_config.get("timeout", 10))
        elif tool_name == "irr":
            return IrrWrapper(timeout=tool_config.get("timeout", 15))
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
        elif tool_name == "dig":
            # Défaut : résolveur système du worker (10.90.0.2 — sas d'egress
            # contrôlé, DEC-012 D3/D4). Aucun résolveur public par défaut.
            return DnsWrapper(
                resolver=tool_config.get("resolver"),
                timeout=tool_config.get("timeout", 10)
            )
        elif tool_name == "dnsx":
            return DnsxWrapper(
                record_types=tuple(
                    tool_config.get(
                        "record_types", ["A", "AAAA", "CNAME", "NS", "MX", "TXT", "SOA"]
                    )
                ),
                resolvers=tuple(tool_config.get("resolvers", [])),
                timeout=tool_config.get("timeout", 5),
                retries=tool_config.get("retries", 1)
            )
        elif tool_name == "spf_dmarc":
            return SpfDmarcWrapper(
                resolver=tool_config.get("resolver"),
                timeout=tool_config.get("timeout", 10)
            )
        elif tool_name == "analytics":
            return AnalyticsWrapper(
                timeout=tool_config.get("timeout", 15),
                user_agent=tool_config.get("user_agent", "Mozilla/5.0")
            )
        elif tool_name == "favicon_hash":
            return FaviconHashWrapper(
                timeout=tool_config.get("timeout", 10),
                user_agent=tool_config.get("user_agent", "Mozilla/5.0")
            )
        elif tool_name == "linked_assets":
            return LinkedAssetsWrapper(timeout=tool_config.get("timeout", 20))
        elif tool_name == "github-subdomains":
            return GitHubSubdomainsWrapper(
                timeout=tool_config.get("timeout", 60),
                tokens=tool_config.get("tokens")
            )
        elif tool_name == "gitdorker":
            return GitDorkerWrapper(
                timeout=tool_config.get("timeout", 120),
                tokens=tool_config.get("tokens"),
                dorks=tool_config.get("dorks")
            )
        elif tool_name == "githound":
            return GithoundWrapper(
                timeout=tool_config.get("timeout", 60),
                tokens=tool_config.get("tokens")
            )
        else:
            # Fallback générique
            return wrapper_class(**tool_config)

    def _deduplicate_assets(self, assets: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Déduplique les assets par (kind, value)."""
        seen = {}
        for asset in assets:
            key = (asset.get("kind"), asset.get("value"))
            if key not in seen:
                seen[key] = asset
        return list(seen.values())


class OSINTModuleWrapper(ToolWrapper):
    """Wrapper pour l'exécution OSINT via l'adaptateur d'exécution."""

    name = "osint"
    default_kind = "osint"

    def __init__(self) -> None:
        pass

    def build_args(self, target: str) -> list[str]:
        """Construction des arguments (non utilisé directement,
        le module s'exécute via l'adaptateur)."""
        return ["osint-module", target]

    def parse(self, stdout: str, target: str) -> WrapperResult:
        # Parse la sortie JSON du module OSINT
        items = []
        try:
            data = json.loads(stdout)
            for item in data:
                items.append(WrapperItem(
                    kind=item.get("kind", "osint"),
                    value=item.get("value", ""),
                    metadata=item.get("metadata", {})
                ))
        except json.JSONDecodeError:
            pass
        return WrapperResult(
            tool="osint",
            target=target,
            items=items
        )


def create_osint_module_spec() -> dict[str, Any]:
    """Crée la spécification du module pour le registre."""
    return {
        "id": "recon.m01_osint",
        "agent": "recon",
        "title": "OSINT et intelligence organisationnelle (passif)",
        "ordering": 10,
        "version": "2026.08",
        "enabled_by_default": True,
        "config_json": {
            "tools": [
                "whois",
                "rdap",
                "amass-intel",
                "crt.sh",
                "dig",
                "dnsx",
                "spf_dmarc",
                "analytics",
                "favicon_hash"
            ],
            "deep_tools": [
                "github-subdomains",
                "gitdorker",
                "githound",
                "certspotter"
            ],
            "llm_step": True,
            "produces": [
                "asset.domain", "asset.ip", "asset.asn", "asset.organization",
                "asset.certificate", "asset.analytics_id", "asset.github_leak",
            ],
            "guards": ["scope", "rate_limit"],
            "requires_mode": ["pentest", "bug_bounty", "ctf"],
        },
    }


async def run_osint_passive(
    adapter: ExecutionAdapter,
    engagement_id: str,
    target: str,
    config: dict[str, Any],
    *,
    scope_rules: Sequence[Any] | None = None,
    agent_task_gate: AgentTaskGate | None = None,
) -> list[dict[str, Any]]:
    """Point d'entrée pour l'exécution OSINT passif via l'adaptateur."""
    if scope_rules is None:
        raise ValueError("Règles de scope requises pour l'OSINT passif")
    if agent_task_gate is None:
        raise AgentPermissionError("AgentTaskGate requis pour l'OSINT passif")
    module = OSINTModule(adapter, agent_task_gate=agent_task_gate)
    return await module.run(
        engagement_id,
        scope_rules,
        {"target": target, "depth": "standard", **config},
    )


if __name__ == "__main__":
    # Test rapide
    import asyncio

    async def test() -> None:
        from app.execution.inmemory_adapter import InMemoryAdapter
        adapter = InMemoryAdapter()
        module = OSINTModule(adapter)
        result = await module.run("test", [], {"target": "example.com", "depth": "standard"})
        print(f"Résultat: {len(result)} assets")
        for asset in result:
            print(f"  - {asset['kind']}: {asset['value']} (source: {asset['source']})")

    asyncio.run(test())
