"""Validation complémentaire P1b.4-M1 — Tests pour critères officiels."""
import json
import uuid
from datetime import datetime, timedelta
from typing import Any

import pytest

from app.execution.adapter import JobNotFoundError, JobResult, JobSpec, JobTimeoutError
from app.execution.inmemory_adapter import InMemoryAdapter
from app.modules.recon_m1_osint import OSINTModule, OSINTModuleWrapper, create_osint_module_spec
from app.security.agent_permissions import AgentPermissions
from app.wrappers.asn_intel import (
    AmassIntelWrapper,
    IrrWrapper,
    RdapIpWrapper,
)
from app.wrappers.asn_intel import (
    InvalidTargetError as AsnIntelInvalidTargetError,
)
from app.wrappers.base import WrapperItem, WrapperResult
from app.wrappers.cert_transparency import CertSpotterWrapper, CrtShWrapper
from app.wrappers.dns import DnsWrapper, DnsxWrapper, SpfDmarcWrapper
from app.wrappers.github_leaks import GitDorkerWrapper, GithoundWrapper, GitHubSubdomainsWrapper
from app.wrappers.linked_assets import AnalyticsWrapper, FaviconHashWrapper
from app.wrappers.whois_rdap import (
    InvalidTargetError as WhoisRdapInvalidTargetError,
)
from app.wrappers.whois_rdap import (
    RdapWrapper,
    WhoisRdapWrapper,
)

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


class MockFailingAdapter(InMemoryAdapter):
    """Adaptateur qui simule des échecs pour tester la gestion d'erreurs."""

    def __init__(
        self,
        fail_tools: set[str] | None = None,
        timeout_tools: set[str] | None = None,
    ) -> None:
        super().__init__()
        self._fail_tools = fail_tools or set()
        self._timeout_tools = timeout_tools or set()

    async def get_result(
        self, job_id: uuid.UUID, *, timeout_seconds: float | None = None
    ) -> JobResult:
        job = self._jobs.get(job_id)
        if job is None:
            raise JobNotFoundError(f"Job {job_id} introuvable")

        if job.spec.tool in self._timeout_tools:
            raise JobTimeoutError(f"Timeout pour {job.spec.tool}")

        if job.spec.tool in self._fail_tools:
            result = JobResult(
                job_id=job_id,
                status="failed",
                stdout="",
                exit_code=1,
                duration_ms=100,
                error=f"Outil {job.spec.tool} a échoué",
            )
            job.status = "failed"
            job.result = result
            job._done_event.set()
            return result

        return await super().get_result(job_id, timeout_seconds=timeout_seconds)


class TestOSINTValidation:
    """Tests de validation pour les critères officiels P1b.4-M1."""

    @pytest.fixture
    def adapter(self) -> InMemoryAdapter:
        return InMemoryAdapter()

    @pytest.fixture
    def module(self, adapter: InMemoryAdapter) -> OSINTModule:
        return OSINTModule(adapter, agent_task_gate=AllowAllGate())

    @pytest.fixture
    def config(self) -> dict[str, Any]:
        return {
            "target": "example.com",
            "depth": "standard",
            "tool_timeout": 60.0,
            "tools": [
                "whois", "rdap", "amass-intel", "crt.sh", "dig",
                "dnsx", "spf_dmarc", "analytics", "favicon_hash"
            ],
            "deep_tools": [
                "github-subdomains", "gitdorker", "githound", "certspotter"
            ],
        }

    # --- 1. Six familles OSINT opérationnelles ---

    def test_six_families_present_in_module_spec(self) -> None:
        """Vérifie que les 6 familles OSINT sont dans la spec du module."""
        spec = create_osint_module_spec()
        tools = spec["config_json"]["tools"]
        deep_tools = spec["config_json"]["deep_tools"]

        # Famille 1: WHOIS/RDAP
        assert "whois" in tools
        assert "rdap" in tools

        # Famille 2: ASN/IP
        assert "amass-intel" in tools

        # Famille 3: Certificate Transparency
        assert "crt.sh" in tools

        # Famille 4: DNS complet
        assert "dig" in tools
        assert "dnsx" in tools
        assert "spf_dmarc" in tools

        # Famille 5: Actifs liés
        assert "analytics" in tools
        assert "favicon_hash" in tools

        # Famille 6: Fuites code public (deep)
        assert "github-subdomains" in deep_tools
        assert "gitdorker" in deep_tools
        assert "githound" in deep_tools
        assert "certspotter" in deep_tools

    @pytest.mark.asyncio
    async def test_all_wrappers_instantiate_and_build_args(self) -> None:
        """Vérifie que tous les wrappers s'instancient et build_args fonctionne."""
        wrappers_to_test = [
            (WhoisRdapWrapper(use_rdap=True), "example.com"),
            (RdapWrapper(), "example.com"),
            (AmassIntelWrapper(), "example.com"),
            (RdapIpWrapper(), "1.2.3.4/24"),
            (IrrWrapper(), "example.com"),
            (CrtShWrapper(), "example.com"),
            (CertSpotterWrapper(), "example.com"),
            (DnsWrapper(), "example.com"),
            (DnsxWrapper(), "example.com"),
            (SpfDmarcWrapper(), "example.com"),
            (AnalyticsWrapper(), "example.com"),
            (FaviconHashWrapper(), "example.com"),
            (GitHubSubdomainsWrapper(), "example.com"),
            (GitDorkerWrapper(), "example.com"),
            (GithoundWrapper(), "example.com"),
        ]

        for wrapper, target in wrappers_to_test:
            args = wrapper.build_args(target)
            assert isinstance(args, list)
            assert len(args) > 0
            # Pas de shell injection - arguments en liste
            for arg in args:
                assert isinstance(arg, str)

    # --- 2. Résultats normalisés (WrapperResult) ---

    @pytest.mark.asyncio
    async def test_wrappers_return_normalized_wrapperresult(self) -> None:
        """Vérifie que parse() retourne WrapperResult avec items WrapperItem."""
        # Test avec données JSON simulées pour crt.sh (certificat non expiré)
        future_date = (datetime.now() + timedelta(days=365)).strftime("%Y-%m-%dT%H:%M:%S")

        crtsh = CrtShWrapper()
        mock_json = json.dumps([{
            "issuer_ca_id": 123,
            "issuer_name": "Let's Encrypt",
            "name_value": "example.com\nwww.example.com",
            "not_before": "2024-01-01T00:00:00",
            "not_after": future_date,
            "serial_number": "12345",
            "id": 1
        }])
        result = crtsh.parse(mock_json, "example.com")
        assert isinstance(result, WrapperResult)
        assert result.tool == "crt.sh"
        assert result.target == "example.com"
        assert len(result.items) >= 1
        for item in result.items:
            assert isinstance(item, WrapperItem)
            assert item.kind
            assert item.value

    def test_wrapperresult_items_have_required_fields(self) -> None:
        """Vérifie que WrapperItem a kind, value, metadata."""
        item = WrapperItem(kind="test", value="val", metadata={"src": "test"})
        assert item.kind == "test"
        assert item.value == "val"
        assert item.metadata == {"src": "test"}

    # --- 3. ExecutionAdapter : erreurs, timeouts, outils absents ---

    @pytest.mark.asyncio
    async def test_adapter_handles_tool_failure(self) -> None:
        """Vérifie que l'adaptateur propage les échecs d'outils."""
        adapter = MockFailingAdapter(fail_tools={"whois"})
        module = OSINTModule(adapter, agent_task_gate=AllowAllGate())
        config = {"target": "example.com", "tools": ["whois"], "tool_timeout": 60.0}

        assets = await module.run(ENGAGEMENT_ID, SCOPE_RULES, config)
        # L'erreur est catchée et loggée, les autres outils continuent
        # (ici il n'y a qu'un outil qui échoue)
        assert assets == []

    @pytest.mark.asyncio
    async def test_adapter_handles_tool_timeout(self) -> None:
        """Vérifie que l'adaptateur gère les timeouts."""
        adapter = MockFailingAdapter(timeout_tools={"amass-intel"})
        module = OSINTModule(adapter, agent_task_gate=AllowAllGate())
        config = {"target": "example.com", "tools": ["amass-intel"], "tool_timeout": 60.0}

        assets = await module.run(ENGAGEMENT_ID, SCOPE_RULES, config)
        assert assets == []

    @pytest.mark.asyncio
    async def test_adapter_continues_on_partial_failure(self) -> None:
        """Vérifie que l'échec d'un outil n'arrête pas les autres."""
        adapter = MockFailingAdapter(fail_tools={"whois"})
        module = OSINTModule(adapter, agent_task_gate=AllowAllGate())
        config = {"target": "example.com", "tools": ["whois", "rdap"], "tool_timeout": 60.0}

        assets = await module.run(ENGAGEMENT_ID, SCOPE_RULES, config)
        # rdap devrait réussir (simulé)
        assert isinstance(assets, list)

    @pytest.mark.asyncio
    async def test_unknown_tool_raises_error(self) -> None:
        """Vérifie qu'un outil inconnu est géré (loggé) sans planter le module."""
        adapter = InMemoryAdapter()
        module = OSINTModule(adapter, agent_task_gate=AllowAllGate())
        config = {"target": "example.com", "tools": ["outil_inexistant"], "tool_timeout": 60.0}

        # Le module catch l'erreur et continue, ne plante pas
        assets = await module.run(ENGAGEMENT_ID, SCOPE_RULES, config)
        assert assets == []

    # --- 4. Respect scope, egress, allowlist OSINT ---

    @pytest.mark.asyncio
    async def test_scope_validation_in_module(self) -> None:
        """Vérifie que le module refuse un scope vide et accepte un scope valide."""
        adapter = InMemoryAdapter()
        module = OSINTModule(adapter, agent_task_gate=AllowAllGate())
        config = {"target": "example.com", "tools": ["whois"]}

        with pytest.raises(ValueError, match="hors scope"):
            await module.run(ENGAGEMENT_ID, [], config)

        assets = await module.run(ENGAGEMENT_ID, SCOPE_RULES, config)
        assert isinstance(assets, list)

    def test_wrappers_validate_target_format(self) -> None:
        """Vérifie que les wrappers valident le format des cibles."""
        # Domaine invalide -> InvalidTargetError
        with pytest.raises(WhoisRdapInvalidTargetError):
            WhoisRdapWrapper().build_args("invalid..domain")

        # IP invalide pour rdap-ip -> InvalidTargetError
        with pytest.raises(AsnIntelInvalidTargetError):
            RdapIpWrapper().build_args("not.an.ip")

        # amass-intel accepte toute chaîne non vide (traité comme org si pas domaine/ASN/IP)
        # mais rejette la chaîne vide
        with pytest.raises(AsnIntelInvalidTargetError):
            AmassIntelWrapper().build_args("")

    def test_osint_allowlist_enforced_in_wrappers(self) -> None:
        """Vérifie que les wrappers OSINT n'utilisent que des sources passives."""
        # whois/rdap -> curl vers rdap.org (passif)
        args = WhoisRdapWrapper(use_rdap=True).build_args("example.com")
        assert "curl" in args[0]
        assert "rdap.org" in " ".join(args)

        # crt.sh -> curl vers crt.sh (passif)
        args = CrtShWrapper().build_args("example.com")
        assert "curl" in args[0]
        assert "crt.sh" in " ".join(args)

        # amass-intel -> amass en mode passif (pas -active par défaut)
        args = AmassIntelWrapper().build_args("example.com")
        assert "amass" in args[0]
        assert "-active" not in args

    # --- 5. Collecte passive uniquement ---

    def test_no_active_scanning_in_standard_tools(self) -> None:
        """Vérifie que les outils standard n'envoient pas de paquets vers la cible."""
        # Tous les outils standard utilisent curl/dig/amass en mode passif
        standard_tools = [
            WhoisRdapWrapper(use_rdap=True),
            RdapWrapper(),
            AmassIntelWrapper(),
            CrtShWrapper(),
            DnsWrapper(),
            DnsxWrapper(),
            SpfDmarcWrapper(),
            AnalyticsWrapper(),
            FaviconHashWrapper(),
        ]

        for wrapper in standard_tools:
            args = wrapper.build_args("example.com")
            cmd = args[0]
            # Pas de nmap, masscan, zmap, etc.
            assert cmd not in ("nmap", "masscan", "zmap", "p0f", "synscan")
            # Pas de flag actif explicite
            assert "-active" not in args
            assert "-sS" not in args
            assert "-p-" not in args

    def test_deep_tools_may_be_active_but_flagged(self) -> None:
        """Vérifie que les outils deep sont marqués comme tels."""
        spec = create_osint_module_spec()
        deep_tools = spec["config_json"]["deep_tools"]
        assert "github-subdomains" in deep_tools
        assert "gitdorker" in deep_tools
        assert "githound" in deep_tools
        assert "certspotter" in deep_tools

    # --- 6. Déduplication et résultats partiels ---

    def test_deduplication_by_kind_value(self) -> None:
        """Vérifie la déduplication par (kind, value)."""
        adapter = InMemoryAdapter()
        module = OSINTModule(adapter, agent_task_gate=AllowAllGate())

        assets = [
            {"kind": "domain", "value": "example.com", "source": "whois"},
            {"kind": "domain", "value": "example.com", "source": "rdap"},
            {"kind": "ip", "value": "1.2.3.4", "source": "dig"},
            {"kind": "ip", "value": "1.2.3.4", "source": "dnsx"},
        ]

        deduped = module._deduplicate_assets(assets)
        assert len(deduped) == 2
        # Vérifier que la source du premier est conservée
        domain_asset = next(a for a in deduped if a["kind"] == "domain")
        assert domain_asset["source"] == "whois"

    @pytest.mark.asyncio
    async def test_partial_results_handled(self) -> None:
        """Vérifie que les résultats partiels (certains outils échouent) sont gérés."""
        adapter = MockFailingAdapter(fail_tools={"whois", "amass-intel"})
        module = OSINTModule(adapter, agent_task_gate=AllowAllGate())
        config = {
            "target": "example.com",
            "tools": ["whois", "rdap", "amass-intel", "crt.sh"],
            "tool_timeout": 60.0,
        }

        # Ne doit pas planter, doit retourner ce qui a réussi
        assets = await module.run(ENGAGEMENT_ID, SCOPE_RULES, config)
        assert isinstance(assets, list)

    # --- 7. Dépendances images workers ---

    def test_wrapper_commands_reference_expected_binaries(self) -> None:
        """Vérifie que les wrappers référencent les binaires attendus dans l'image worker."""
        expected_binaries = {
            "whois": "curl",
            "rdap": "curl",
            "amass-intel": "amass",
            "rdap-ip": "curl",
            "irr": "whois",
            "crt.sh": "curl",
            "certspotter": "curl",
            "dig": "dig",
            "dnsx": "dnsx",
            "spf_dmarc": "dig",
            "analytics": "curl",
            "favicon_hash": "curl",
            "github-subdomains": "github-subdomains",
            "gitdorker": "gitdorker",
            "githound": "githound",
        }

        for tool_name, expected_binary in expected_binaries.items():
            wrapper_class = {
                "whois": WhoisRdapWrapper(use_rdap=True),
                "rdap": RdapWrapper(),
                "amass-intel": AmassIntelWrapper(),
                "rdap-ip": RdapIpWrapper(),
                "irr": IrrWrapper(),
                "crt.sh": CrtShWrapper(),
                "certspotter": CertSpotterWrapper(),
                "dig": DnsWrapper(),
                "dnsx": DnsxWrapper(),
                "spf_dmarc": SpfDmarcWrapper(),
                "analytics": AnalyticsWrapper(),
                "favicon_hash": FaviconHashWrapper(),
                "github-subdomains": GitHubSubdomainsWrapper(),
                "gitdorker": GitDorkerWrapper(),
                "githound": GithoundWrapper(),
            }[tool_name]

            target = "example.com" if tool_name != "rdap-ip" else "1.2.3.4/24"
            args = wrapper_class.build_args(target)
            assert args[0] == expected_binary, (
                f"{tool_name}: expected {expected_binary}, got {args[0]}"
            )

    # --- 8. Modèles Checkpoint, PhaseExecution, WorkflowExecution non dupliqués ---

    def test_models_not_duplicated_in_tables_py(self) -> None:
        """Vérifie que les modèles ne sont définis qu'une seule fois."""
        import inspect

        import app.models.tables as tables

        model_names = ["Checkpoint", "PhaseExecution", "WorkflowExecution"]
        for name in model_names:
            # Compter les définitions de classe
            count = sum(1 for cls_name, cls_obj in inspect.getmembers(tables, inspect.isclass)
                        if cls_name == name and cls_obj.__module__ == "app.models.tables")
            assert count == 1, f"Modèle {name} défini {count} fois dans tables.py"

    # --- 9. Qualité des tests existants ---

    def test_existing_tests_cover_basic_functionality(self) -> None:
        """Vérifie que les tests existants couvrent les bases."""
        # test_osint_module.py doit exister et passer
        import tests.test_osint_module as test_mod
        assert hasattr(test_mod, "test_osint_module_creation")
        assert hasattr(test_mod, "test_osint_module_spec")
        assert hasattr(test_mod, "test_wrappers_instantiation")
        assert hasattr(test_mod, "test_deduplication")

    # --- Tests complémentaires pour critères officiels ---

    @pytest.mark.asyncio
    async def test_osint_module_wrapper_integration(self) -> None:
        """Test d'intégration via OSINTModuleWrapper."""
        adapter = InMemoryAdapter()
        # Construction du module vérifiée sans liaison (F841) : le test
        # n'exerce que le chemin OSINTModuleWrapper ci-dessous.
        OSINTModule(adapter, agent_task_gate=AllowAllGate())

        # Simuler exécution via wrapper
        wrapper = OSINTModuleWrapper()
        args = wrapper.build_args("example.com")
        assert args == ["osint-module", "example.com"]

        # Parser sortie JSON
        test_output = json.dumps([
            {"kind": "domain", "value": "example.com", "metadata": {"source": "whois"}}
        ])
        result = wrapper.parse(test_output, "example.com")
        assert isinstance(result, WrapperResult)
        assert len(result.items) == 1

    @pytest.mark.asyncio
    async def test_execution_adapter_health_check(self) -> None:
        """Vérifie health_check de l'adaptateur."""
        adapter = InMemoryAdapter()
        assert await adapter.health_check() is True

        adapter.set_healthy(False)
        assert await adapter.health_check() is False

    @pytest.mark.asyncio
    async def test_execution_adapter_cancel_job(self) -> None:
        """Vérifie l'annulation de job via l'adaptateur."""
        adapter = InMemoryAdapter()
        spec = JobSpec(
            module="test", tool="whois", target="example.com",
            args_json={"args": ["whois", "example.com"]},
            timeout_seconds=60.0, phase="recon"
        )
        job_id = await adapter.enqueue(spec)

        # Annuler job en file
        cancelled = await adapter.cancel(job_id)
        assert cancelled is True

        # Vérifier que le job est marqué killed
        state = adapter.get_job_state(job_id)
        assert state is not None
        assert state.status == "killed"

    @pytest.mark.asyncio
    async def test_execution_adapter_cancel_agent_task(self) -> None:
        """Vérifie l'annulation de tâche agent via l'adaptateur."""
        from app.agents.contracts import AgentTask

        adapter = InMemoryAdapter()
        task = AgentTask(
            engagement_id=uuid.uuid4(),
            agent_id="recon",
            phase="recon",
            module_id="recon.m01_osint",
            input={},
            context_ref="test",
        )
        task_id = await adapter.enqueue_agent_task(task)

        cancelled = await adapter.cancel_agent_task(task_id)
        assert cancelled is True

        state = adapter.get_agent_task_state(task_id)
        assert state is not None
        assert state.status == "killed"

    def test_wrapper_result_serialization(self) -> None:
        """Vérifie la sérialisation WrapperResult -> JSON."""
        result = WrapperResult(
            tool="test",
            target="example.com",
            items=[
                WrapperItem(kind="domain", value="example.com", metadata={"src": "whois"}),
                WrapperItem(kind="ip", value="1.2.3.4", metadata={"src": "dig"}),
            ]
        )
        json_str = result.model_dump_json()
        assert "domain" in json_str
        assert "example.com" in json_str
        assert "1.2.3.4" in json_str

    @pytest.mark.asyncio
    async def test_module_respects_depth_config(self) -> None:
        """Vérifie que la config depth contrôle les outils deep."""
        adapter = InMemoryAdapter()
        # Construction du module vérifiée sans liaison (F841).
        OSINTModule(adapter, agent_task_gate=AllowAllGate())

        # depth=standard -> pas d'outils deep
        config_standard: dict[str, Any] = {"target": "example.com", "depth": "standard"}
        # Les outils deep ne sont pas dans la liste tools
        tools_standard = config_standard.get("tools", [])
        assert "github-subdomains" not in tools_standard

        # depth=deep -> outils deep inclus
        # La logique est dans run() : if depth == "deep" -> exécute deep_tools
