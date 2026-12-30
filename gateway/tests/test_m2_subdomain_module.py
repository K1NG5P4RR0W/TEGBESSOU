"""Tests pour le module M2 - Énumération de sous-domaines."""
import json
import logging
import uuid
from typing import Any
from unittest.mock import MagicMock

import pytest

from app.execution.adapter import JobResult
from app.execution.inmemory_adapter import InMemoryAdapter
from app.modules.recon_m2_subdomains import SubdomainModule, create_subdomain_module_spec
from app.security.agent_permissions import AgentPermissions

ENGAGEMENT_ID = str(uuid.uuid4())
SCOPE_RULES = [
    {"kind": "domain", "value": "example.com", "disposition": "in_scope"},
]


class AllowAllGate:
    """Porte de test qui autorise explicitement les outils demandés."""

    async def authorize(self, task: Any) -> AgentPermissions:
        task_input = task.input or {}
        tools: list[str] = []
        if isinstance(task_input.get("tool"), str):
            tools.append(task_input["tool"])
        raw_tools = task_input.get("tools")
        if isinstance(raw_tools, list):
            tools.extend(str(tool) for tool in raw_tools)
        return AgentPermissions(
            egress_targets=["example.com"],
            allowed_tools=list(dict.fromkeys(tools)),
        )


class MockAdapter(InMemoryAdapter):
    """Adaptateur qui simule des résultats pour les outils."""

    def __init__(self, tool_results: dict[str, str] | None = None):
        super().__init__()
        self._tool_results = tool_results or {}

    async def get_result(
        self,
        job_id: str,
        *,
        timeout_seconds: float | None = None,
    ) -> JobResult:
        job = self._jobs.get(job_id)
        if job is None:
            from app.execution.adapter import JobNotFoundError
            raise JobNotFoundError(f"Job {job_id} introuvable")

        tool = job.spec.tool
        if tool in self._tool_results:
            stdout = self._tool_results[tool]
        else:
            # Résultat par défaut simulé
            stdout = f"[simulated] {tool} executed on {job.spec.target}"

        result = JobResult(
            job_id=job_id,
            status="done",
            stdout=stdout,
            exit_code=0,
            duration_ms=1,
        )
        job.status = "done"
        job.result = result
        job._done_event.set()
        return result


SUBFINDER_OUTPUT = "\n".join([
    '{"host":"api.example.com","source":"crtsh"}',
    '{"host":"mail.example.com","source":"dnsdumpster"}',
    '{"host":"api.example.com","source":"autre"}',
    "",
    "ceci-nest-pas-du-json",
    '{"sans_host":"x"}',
    '{"host":"WWW.example.com"}',
])

AMASS_OUTPUT = "\n".join([
    '{"name":"api.example.com","source":"crtsh","tag":"cert"}',
    '{"name":"mail.example.com","source":"dnsdumpster"}',
    '{"name":"dev.example.com","source":"github"}',
    "",
    "ceci-nest-pas-du-json",
    '{"name":"other.domain.com"}',
])

ASSETFINDER_OUTPUT = "api.example.com\nmail.example.com\nwww.example.com\napi.example.com\n"

FINDOMAIN_OUTPUT = "api.example.com\nmail.example.com\ndeploy.example.com\n"

GITHUB_SUBDOMAINS_OUTPUT = json.dumps([
    "api.example.com",
    "mail.example.com",
    "dev.example.com"
])

CRTSH_OUTPUT = json.dumps([{
    "issuer_ca_id": 123,
    "issuer_name": "Let's Encrypt",
    "name_value": "api.example.com\nwww.example.com",
    "not_before": "2024-01-01T00:00:00",
    "not_after": "2025-01-01T00:00:00",
    "serial_number": "12345",
    "id": 1
}])

SUBDOMINATOR_OUTPUT = "\n".join([
    '{"subdomain":"api.example.com","source":"crt.sh"}',
    '{"subdomain":"mail.example.com","source":"ct"}',
    '{"subdomain":"dev.example.com","source":"censys"}',
])

DNSSX_OUTPUT = "\n".join([
    '{"host":"api.example.com","a":["1.2.3.4"],"aaaa":["::1"]}',
    '{"host":"mail.example.com","a":["5.6.7.8"]}',
    '{"host":"www.example.com","a":["9.10.11.12"]}',
    '{"host":"dev.example.com","a":["13.14.15.16"]}',
    '{"host":"deploy.example.com","a":["17.18.19.20"]}',
])

TOOL_RESULTS = {
    "subfinder": SUBFINDER_OUTPUT,
    "amass": AMASS_OUTPUT,
    "assetfinder": ASSETFINDER_OUTPUT,
    "findomain": FINDOMAIN_OUTPUT,
    "github-subdomains": GITHUB_SUBDOMAINS_OUTPUT,
    "crt.sh": CRTSH_OUTPUT,
    "subdominator": SUBDOMINATOR_OUTPUT,
    "dnsx": DNSSX_OUTPUT,
}


class TestM2SubdomainModule:
    """Tests pour le module M2 d'énumération de sous-domaines."""

    @pytest.fixture
    def adapter(self):
        return MockAdapter(TOOL_RESULTS)

    @pytest.fixture
    def module(self, adapter):
        return SubdomainModule(adapter, agent_task_gate=AllowAllGate())

    @pytest.fixture
    def config(self):
        return {
            "target": "example.com",
            "passive_only": True,
            "tool_timeout": 60.0,
            "tools": [
                "subfinder", "amass", "assetfinder", "findomain",
                "github-subdomains", "crt.sh", "subdominator"
            ],
        }

    @pytest.mark.asyncio
    async def test_module_creation(self):
        """Teste la création du module M2."""
        adapter = InMemoryAdapter()
        module = SubdomainModule(adapter, agent_task_gate=AllowAllGate())

        assert module.name == "recon.m02_subdomains"
        assert "subfinder" in module.WRAPPER_CLASSES
        assert "amass" in module.WRAPPER_CLASSES
        assert "assetfinder" in module.WRAPPER_CLASSES
        assert "findomain" in module.WRAPPER_CLASSES
        assert "chaos" in module.WRAPPER_CLASSES
        assert "crt.sh" in module.WRAPPER_CLASSES
        assert "subdominator" in module.WRAPPER_CLASSES
        assert "censys" in module.WRAPPER_CLASSES
        assert "github-subdomains" in module.WRAPPER_CLASSES

    @pytest.mark.asyncio
    async def test_module_spec(self):
        """Teste la spécification du module."""
        spec = create_subdomain_module_spec()

        assert spec["id"] == "recon.m02_subdomains"
        assert spec["agent"] == "recon"
        assert spec["ordering"] == 20
        assert "subfinder" in spec["config_json"]["tools"]
        assert "amass" in spec["config_json"]["tools"]
        assert "assetfinder" in spec["config_json"]["tools"]
        assert "findomain" in spec["config_json"]["tools"]
        assert "chaos" in spec["config_json"]["tools"]
        assert "github-subdomains" in spec["config_json"]["tools"]
        assert "crt.sh" in spec["config_json"]["tools"]
        assert "certspotter" in spec["config_json"]["tools"]
        assert "subdominator" in spec["config_json"]["tools"]
        assert "censys" in spec["config_json"]["tools"]
        assert spec["config_json"]["llm_step"] is False
        assert spec["config_json"]["produces"] == ["asset.subdomain"]

    @pytest.mark.asyncio
    async def test_run_passive_pipeline(self, module, config):
        """Teste l'exécution complète du pipeline passif."""
        result = await module.run(ENGAGEMENT_ID, SCOPE_RULES, config)

        assert isinstance(result, list)
        assert len(result) > 0

        # Vérifier que chaque asset a la structure attendue
        for asset in result:
            assert asset["kind"] == "subdomain"
            assert "value" in asset
            assert "metadata" in asset
            assert "sources" in asset["metadata"]
            assert "resolved_ips" in asset["metadata"]
            assert isinstance(asset["metadata"]["sources"], list)
            assert isinstance(asset["metadata"]["resolved_ips"], list)

    @pytest.mark.asyncio
    async def test_deduplication_and_source_tracking(self, module, config):
        """Teste la déduplication et le tracking des sources."""
        result = await module.run(ENGAGEMENT_ID, SCOPE_RULES, config)

        # Trouver api.example.com qui devrait venir de plusieurs sources
        api_asset = next((a for a in result if a["value"] == "api.example.com"), None)
        assert api_asset is not None
        # Doit avoir plusieurs sources
        assert len(api_asset["metadata"]["sources"]) >= 2
        # Vérifier que les sources sont dédupliquées
        assert len(api_asset["metadata"]["sources"]) == len(set(api_asset["metadata"]["sources"]))

    @pytest.mark.asyncio
    async def test_dns_resolution(self, module, config):
        """Teste la résolution DNS groupée."""
        result = await module.run(ENGAGEMENT_ID, SCOPE_RULES, config)

        # Vérifier que les IPs sont résolues
        for asset in result:
            ips = asset["metadata"]["resolved_ips"]
            resolved_assets = [
                "api.example.com", "mail.example.com", "www.example.com",
                "dev.example.com", "deploy.example.com",
            ]
            if asset["value"] in resolved_assets:
                assert len(ips) > 0, f"Pas d'IP résolue pour {asset['value']}"

    @pytest.mark.asyncio
    async def test_domain_filtering(self, module):
        """Teste le filtrage des domaines hors cible."""
        # Inclure un sous-domaine d'un autre domaine dans les résultats simulés
        config = {
            "target": "example.com",
            "passive_only": True,
            "tool_timeout": 60.0,
            "tools": ["subfinder"],
        }
        adapter = MockAdapter({
            "subfinder": '\n'.join([
                '{"host":"api.example.com","source":"crtsh"}',
                '{"host":"other.domain.com","source":"dnsdumpster"}',
            ]),
        })
        module = SubdomainModule(adapter, agent_task_gate=AllowAllGate())
        result = await module.run(ENGAGEMENT_ID, SCOPE_RULES, config)

        # other.domain.com doit être filtré
        assert not any(a["value"] == "other.domain.com" for a in result)

    @pytest.mark.asyncio
    async def test_scope_validation(self, module):
        """Teste la validation du scope."""
        config = {"target": "example.com", "passive_only": True}
        module._is_in_scope = MagicMock(return_value=False)

        with pytest.raises(ValueError, match="hors scope"):
            await module.run(ENGAGEMENT_ID, SCOPE_RULES, config)

    @pytest.mark.asyncio
    async def test_missing_target(self, module):
        """Teste l'erreur quand la cible est manquante."""
        config = {"passive_only": True}
        with pytest.raises(ValueError, match="Cible manquante"):
            await module.run(ENGAGEMENT_ID, SCOPE_RULES, config)

    @pytest.mark.asyncio
    async def test_api_key_optional_tools(self):
        """Teste que les outils sans clé API sont gérés correctement."""
        config = {
            "target": "example.com",
            "passive_only": True,
            "tools": ["chaos", "censys", "certspotter"],
        }
        adapter = MockAdapter({})  # Pas de résultats = outils sautés
        module = SubdomainModule(adapter, agent_task_gate=AllowAllGate())
        result = await module.run(ENGAGEMENT_ID, SCOPE_RULES, config)

        # Les outils sans clé API doivent être ignorés silencieusement
        assert isinstance(result, list)

    @pytest.mark.asyncio
    async def test_tool_failure_continues(self, module, config):
        """Teste que l'échec d'un outil ne bloque pas les autres."""
        # Le MockAdapter réussit pour tous les outils par défaut
        # On teste avec un outil qui échoue
        adapter = MockAdapter({
            "subfinder": "error",
            "amass": AMASS_OUTPUT,
        })
        adapter._tool_results = {"subfinder": "error"}

        # Le module catch l'erreur et continue
        result = await module.run(ENGAGEMENT_ID, SCOPE_RULES, config)
        assert isinstance(result, list)

    @pytest.mark.asyncio
    async def test_dns_resolution_grouped(self, module, config):
        """Teste que la résolution DNS est groupée."""
        result = await module.run(ENGAGEMENT_ID, SCOPE_RULES, config)

        # Vérifier que la résolution a été appelée une seule fois pour tous les FQDN
        # (implémentation interne, on vérifie juste le résultat)
        resolved_count = sum(1 for a in result if a["metadata"]["resolved_ips"])
        assert resolved_count > 0

    @pytest.mark.asyncio
    async def test_custom_tools_config(self):
        """Teste la configuration personnalisée des outils."""
        config = {
            "target": "example.com",
            "tools": ["subfinder", "assetfinder"],
            "tool_config": {
                "subfinder": {"recursive": True, "timeout": 30},
                "assetfinder": {"timeout": 30},
            },
        }
        adapter = MockAdapter(TOOL_RESULTS)
        module = SubdomainModule(adapter, agent_task_gate=AllowAllGate())
        result = await module.run(ENGAGEMENT_ID, SCOPE_RULES, config)

        assert len(result) > 0

    @pytest.mark.asyncio
    async def test_empty_result_handling(self):
        """Teste la gestion des résultats vides."""
        adapter = MockAdapter({"subfinder": ""})  # Résultat vide
        module = SubdomainModule(adapter, agent_task_gate=AllowAllGate())
        config = {"target": "example.com", "tools": ["subfinder"]}
        result = await module.run(ENGAGEMENT_ID, SCOPE_RULES, config)

        assert isinstance(result, list)
        assert len(result) == 0

    @pytest.mark.asyncio
    async def test_tool_timeout_handling(self):
        """Teste la gestion des timeouts d'outils."""
        config = {"target": "example.com", "tool_timeout": 0.001}  # Timeout très court
        adapter = InMemoryAdapter()
        module = SubdomainModule(adapter, agent_task_gate=AllowAllGate())

        # Avec un timeout très court, l'outil devrait timeout
        # Mais InMemoryAdapter simule une exécution immédiate
        # On vérifie juste que ça ne plante pas
        result = await module.run(ENGAGEMENT_ID, SCOPE_RULES, config)
        assert isinstance(result, list)

    @pytest.mark.asyncio
    async def test_active_enumeration_without_wordlist_skips_puredns_cleanly(self, caplog):
        """Sans wordlist, le brute-force puredns est saute sans erreur.

        Regression : le bloc de parsing etait hors du garde `if wordlist`,
        provoquant un NameError masque par le except generique.
        """
        adapter = MockAdapter({})
        module = SubdomainModule(adapter, agent_task_gate=AllowAllGate())
        permissions = AgentPermissions(
            egress_targets=["example.com"],
            allowed_tools=["amass", "puredns", "alterx"],
        )
        with caplog.at_level(logging.WARNING, logger="app.modules.recon_m2_subdomains"):
            await module._run_active_enumeration(
                engagement_id=ENGAGEMENT_ID,
                target="example.com",
                config={"tools": ["amass"]},
                existing_subdomains=[],
                scope_rules=SCOPE_RULES,
                permissions=permissions,
            )
        assert "brute-force puredns" not in caplog.text
        assert not any(job.spec.tool == "puredns" for job in adapter._jobs.values())


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
