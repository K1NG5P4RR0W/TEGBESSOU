"""Tests pour AgentSpec YAML (P1b.9).

Couvre : validation des schémas, chargement des 6 agents natifs,
rejet des configs invalides, synchronisation idempotente.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.agents.loader import AgentSpecLoader, AgentSpecLoadError
from app.agents.schemas import (
    AgentConfigSchemaSchema,
    AgentLLMConfigSchema,
    AgentPermissionSchema,
    AgentSpecYAML,
)
from app.agents.sync import AgentSpecSyncer, SyncResult

# --- Tests des schémas Pydantic ---

def test_agent_permission_schema_defaults():
    """Vérifie les valeurs par défaut des permissions."""
    perm = AgentPermissionSchema()
    assert perm.scope == "read"
    assert perm.egress == "none"
    assert perm.db == "none"
    assert perm.fs == "none"
    assert perm.tools_mcp == []
    assert perm.llm_budget_usd == 0.0


def test_agent_permission_schema_custom():
    """Vérifie les permissions personnalisées."""
    perm = AgentPermissionSchema(
        scope="write",
        egress="allowlist_scan",
        db="read_engagement",
        fs="write_vault",
        tools_mcp=["nuclei"],
        llm_budget_usd=10.0,
    )
    assert perm.scope == "write"
    assert perm.egress == "allowlist_scan"
    assert perm.db == "read_engagement"
    assert perm.fs == "write_vault"
    assert perm.tools_mcp == ["nuclei"]
    assert perm.llm_budget_usd == 10.0


def test_agent_llm_config_schema_defaults():
    """Vérifie les valeurs par défaut LLM config."""
    llm = AgentLLMConfigSchema()
    assert llm.mode == "general"
    assert llm.provider is None
    assert llm.model is None
    assert llm.temperature == 0.2
    assert llm.budget_cap_usd is None
    assert llm.fallback_provider is None


def test_agent_llm_config_schema_custom():
    """Vérifie LLM config personnalisée."""
    llm = AgentLLMConfigSchema(
        mode="specialized",
        provider="anthropic",
        model="claude-3-5-sonnet",
        temperature=0.1,
        budget_cap_usd=5.0,
        fallback_provider="openai",
    )
    assert llm.mode == "specialized"
    assert llm.provider == "anthropic"
    assert llm.model == "claude-3-5-sonnet"
    assert llm.temperature == 0.1
    assert llm.budget_cap_usd == 5.0
    assert llm.fallback_provider == "openai"


def test_agent_config_schema_schema():
    """Vérifie le schéma de configuration."""
    schema = AgentConfigSchemaSchema(
        type="object",
        properties={
            "max_items": {"type": "integer", "default": 100},
            "enabled": {"type": "boolean", "default": True},
        },
        required=["max_items"],
    )
    assert schema.type == "object"
    assert "max_items" in schema.properties
    assert schema.required == ["max_items"]


def test_agent_spec_yaml_valid():
    """Vérifie qu'un AgentSpec complet valide passe."""
    spec = AgentSpecYAML(
        id="test-agent",
        version="1.0.0",
        agent_type="test",
        title="Test Agent",
        description="A test agent",
        prompt_system="You are a test agent",
        modules=["mod1", "mod2"],
        tools_mcp=["tool1"],
        permissions=AgentPermissionSchema(scope="read", llm_budget_usd=5.0),
        depends_on=[],
        llm_config=AgentLLMConfigSchema(mode="specialized", provider="anthropic"),
        config_schema=AgentConfigSchemaSchema(),
    )
    assert spec.id == "test-agent"
    assert spec.version == "1.0.0"
    assert spec.agent_type == "test"


def test_agent_spec_yaml_invalid_id():
    """Rejette un ID invalide (doit commencer par lettre minuscule)."""
    with pytest.raises(ValueError):
        AgentSpecYAML(
            id="TestAgent",  # Majuscule
            version="1.0.0",
            agent_type="test",
            title="Test",
            prompt_system="prompt",
        )


def test_agent_spec_yaml_invalid_version():
    """Rejette une version invalide (doit être semver)."""
    with pytest.raises(ValueError):
        AgentSpecYAML(
            id="test-agent",
            version="1.0",  # Pas semver complet
            agent_type="test",
            title="Test",
            prompt_system="prompt",
        )


def test_agent_spec_yaml_invalid_agent_type():
    """Rejette un agent_type invalide."""
    with pytest.raises(ValueError):
        AgentSpecYAML(
            id="test-agent",
            version="1.0.0",
            agent_type="TestType",  # Majuscule
            title="Test",
            prompt_system="prompt",
        )


def test_agent_spec_yaml_extra_fields_forbidden():
    """Rejette les champs supplémentaires (extra=forbid)."""
    with pytest.raises(ValueError):
        AgentSpecYAML(
            id="test-agent",
            version="1.0.0",
            agent_type="test",
            title="Test",
            prompt_system="prompt",
            unknown_field="value",  # type: ignore
        )


def test_agent_spec_yaml_to_agent_seed():
    """Vérifie la conversion vers AgentSeed."""
    spec = AgentSpecYAML(
        id="test-agent",
        version="1.0.0",
        agent_type="test",
        title="Test Agent",
        description="Description",
        prompt_system="Prompt",
        modules=["mod1"],
        tools_mcp=["tool1"],
        permissions=AgentPermissionSchema(llm_budget_usd=5.0),
        depends_on=["other-agent"],
        llm_config=AgentLLMConfigSchema(mode="specialized"),
        config_schema=AgentConfigSchemaSchema(properties={"opt": {"type": "string"}}),
    )
    seed = spec.to_agent_seed()
    assert seed["id"] == "test-agent"
    assert seed["version"] == "1.0.0"
    assert seed["agent_type"] == "test"
    assert seed["title"] == "Test Agent"
    assert seed["description"] == "Description"
    assert seed["prompt_system"] == "Prompt"
    assert seed["modules"] == ["mod1"]
    assert seed["tools_mcp"] == ["tool1"]
    assert seed["permissions"]["llm_budget_usd"] == 5.0
    assert seed["depends_on"] == ["other-agent"]
    assert seed["llm_config"]["mode"] == "specialized"
    assert seed["config_schema"]["properties"]["opt"]["type"] == "string"


# --- Tests du chargeur YAML ---

@pytest.fixture
def agents_dir():
    return Path("agents")


@pytest.fixture
def loader(agents_dir):
    return AgentSpecLoader(agents_dir)


async def test_loader_list_agent_ids(loader):
    """Vérifie la liste des IDs d'agents."""
    ids = loader.list_agent_ids()
    assert len(ids) == 6
    assert set(ids) == {"recon", "scan", "pentest", "analyse", "report", "coordinateur"}


async def test_loader_load_recon(loader):
    """Charge l'agent RECON."""
    spec_file = loader.load("recon")
    assert spec_file.spec.id == "recon"
    assert spec_file.spec.version == "1.0.0"
    assert spec_file.spec.agent_type == "recon"
    assert spec_file.spec.title == "Agent RECON — Reconnaissance et collecte d'information"
    assert len(spec_file.spec.modules) == 9
    assert spec_file.spec.tools_mcp == []
    assert spec_file.spec.permissions.llm_budget_usd == 5.0
    assert spec_file.spec.depends_on == []


async def test_loader_load_scan(loader):
    """Charge l'agent SCAN."""
    spec_file = loader.load("scan")
    assert spec_file.spec.id == "scan"
    assert spec_file.spec.agent_type == "scan"
    assert spec_file.spec.modules == []
    assert spec_file.spec.tools_mcp == ["nuclei", "wstg", "semgrep"]
    assert spec_file.spec.permissions.llm_budget_usd == 10.0
    assert spec_file.spec.depends_on == ["recon"]


async def test_loader_load_pentest(loader):
    """Charge l'agent PENTEST."""
    spec_file = loader.load("pentest")
    assert spec_file.spec.id == "pentest"
    assert spec_file.spec.agent_type == "pentest"
    assert spec_file.spec.tools_mcp == ["metasploit", "foundry", "slither"]
    assert spec_file.spec.permissions.llm_budget_usd == 20.0
    assert spec_file.spec.depends_on == ["scan"]


async def test_loader_load_analyse(loader):
    """Charge l'agent ANALYSE."""
    spec_file = loader.load("analyse")
    assert spec_file.spec.id == "analyse"
    assert spec_file.spec.agent_type == "analyse"
    assert spec_file.spec.tools_mcp == ["nvd", "attack", "cwe"]
    assert spec_file.spec.permissions.llm_budget_usd == 5.0
    assert spec_file.spec.depends_on == ["scan", "pentest"]


async def test_loader_load_report(loader):
    """Charge l'agent REPORT."""
    spec_file = loader.load("report")
    assert spec_file.spec.id == "report"
    assert spec_file.spec.agent_type == "report"
    assert spec_file.spec.tools_mcp == ["ptes-template", "markdown"]
    assert spec_file.spec.permissions.llm_budget_usd == 15.0
    assert spec_file.spec.permissions.fs == "write_vault"
    assert spec_file.spec.depends_on == ["analyse"]


async def test_loader_load_coordinateur(loader):
    """Charge l'agent COORDINATEUR."""
    spec_file = loader.load("coordinateur")
    assert spec_file.spec.id == "coordinateur"
    assert spec_file.spec.agent_type == "coordinator"
    assert spec_file.spec.tools_mcp == ["agent-task", "phase-runner"]
    assert spec_file.spec.permissions.llm_budget_usd == 5.0
    assert spec_file.spec.depends_on == []


async def test_loader_load_all(loader):
    """Charge tous les agents."""
    specs = loader.load_all()
    assert len(specs) == 6
    ids = {s.spec.id for s in specs}
    assert ids == {"recon", "scan", "pentest", "analyse", "report", "coordinateur"}


async def test_loader_cache(loader):
    """Vérifie le cache du chargeur."""
    spec1 = loader.load("recon")
    spec2 = loader.load("recon")
    assert spec1 is spec2  # Même objet du cache


async def test_loader_force_reload(loader):
    """Vérifie le rechargement forcé."""
    spec1 = loader.load("recon")
    spec2 = loader.load("recon", force_reload=True)
    assert spec1 is not spec2  # Nouvel objet


async def test_loader_invalid_file(loader):
    """Rejette un fichier invalide."""
    with pytest.raises(AgentSpecLoadError):
        loader.load("nonexistent")


async def test_loader_invalid_yaml(tmp_path):
    """Rejette un YAML malformé."""
    bad_file = tmp_path / "bad.yaml"
    bad_file.write_text("invalid: [unclosed")
    loader = AgentSpecLoader(tmp_path)
    with pytest.raises(AgentSpecLoadError) as exc_info:
        loader.load("bad")
    assert "YAML invalide" in str(exc_info.value)


async def test_loader_invalid_schema(tmp_path):
    """Rejette un YAML avec schéma invalide."""
    bad_file = tmp_path / "bad.yaml"
    bad_file.write_text(
        "id: 123\nversion: 1.0.0\nagent_type: test\ntitle: Test\nprompt_system: prompt"
    )
    loader = AgentSpecLoader(tmp_path)
    with pytest.raises(AgentSpecLoadError) as exc_info:
        loader.load("bad")
    assert "Validation échouée" in str(exc_info.value)
    assert exc_info.value.errors is not None
    assert len(exc_info.value.errors) > 0


# --- Tests de synchronisation ---

@pytest.fixture
def mock_session():
    return AsyncMock()


@pytest.fixture
def mock_loader():
    loader = MagicMock(spec=AgentSpecLoader)
    return loader


@pytest.fixture
def syncer(mock_session, mock_loader):
    return AgentSpecSyncer(mock_session, mock_loader)


async def test_sync_agent_created(syncer, mock_session, mock_loader):
    """Test sync agent créé (nouveau)."""
    from app.agents.loader import AgentSpecFile
    from app.agents.schemas import (
        AgentConfigSchemaSchema,
        AgentLLMConfigSchema,
        AgentPermissionSchema,
        AgentSpecYAML,
    )

    spec = AgentSpecYAML(
        id="new-agent",
        version="1.0.0",
        agent_type="test",
        title="New Agent",
        description="Desc",
        prompt_system="Prompt",
        modules=[],
        tools_mcp=[],
        permissions=AgentPermissionSchema(),
        depends_on=[],
        llm_config=AgentLLMConfigSchema(),
        config_schema=AgentConfigSchemaSchema(),
    )
    spec_file = AgentSpecFile(spec=spec, source_path="test.yaml")
    mock_loader.load.return_value = spec_file
    mock_session.get = AsyncMock(return_value=None)

    # Mock create
    mock_registry = MagicMock()
    mock_registry.create = AsyncMock()
    syncer._registry = mock_registry

    result = await syncer.sync_agent("new-agent")

    assert result.status == "created"
    assert result.agent_id == "new-agent"
    assert result.version == "1.0.0"
    mock_registry.create.assert_called_once()


async def test_sync_agent_unchanged(syncer, mock_session, mock_loader):
    """Test sync agent inchangé."""
    from app.agents.loader import AgentSpecFile
    from app.agents.schemas import (
        AgentConfigSchemaSchema,
        AgentLLMConfigSchema,
        AgentPermissionSchema,
        AgentSpecYAML,
    )

    spec = AgentSpecYAML(
        id="existing-agent",
        version="1.0.0",
        agent_type="test",
        title="Existing Agent",
        description="Desc",
        prompt_system="Prompt",
        modules=[],
        tools_mcp=[],
        permissions=AgentPermissionSchema(),
        depends_on=[],
        llm_config=AgentLLMConfigSchema(),
        config_schema=AgentConfigSchemaSchema(),
    )
    spec_file = AgentSpecFile(spec=spec, source_path="test.yaml")
    mock_loader.load.return_value = spec_file

    # Mock existing agent identical (matching model_dump output)
    default_perms = {
        "scope": "read",
        "egress": "none",
        "db": "none",
        "fs": "none",
        "tools_mcp": [],
        "llm_budget_usd": 0.0,
    }
    default_llm = {"mode": "general", "temperature": 0.2}  # exclude_none=True removes None values
    default_config = {"type": "object", "properties": {}, "required": []}

    mock_existing = MagicMock()
    mock_existing.id = "existing-agent"
    mock_existing.version = "1.0.0"
    mock_existing.agent_type = "test"
    mock_existing.title = "Existing Agent"
    mock_existing.description = "Desc"
    mock_existing.prompt_system = "Prompt"
    mock_existing.modules = []
    mock_existing.tools_mcp = []
    mock_existing.permissions = default_perms
    mock_existing.depends_on = []
    mock_existing.llm_config = default_llm
    mock_existing.config_schema = default_config

    mock_session.get = AsyncMock(return_value=mock_existing)

    mock_registry = MagicMock()
    syncer._registry = mock_registry

    result = await syncer.sync_agent("existing-agent")

    assert result.status == "unchanged"
    assert result.agent_id == "existing-agent"
    mock_registry.create.assert_not_called()


async def test_sync_agent_updated(syncer, mock_session, mock_loader):
    """Test sync agent mis à jour."""
    from app.agents.loader import AgentSpecFile
    from app.agents.schemas import (
        AgentConfigSchemaSchema,
        AgentLLMConfigSchema,
        AgentPermissionSchema,
        AgentSpecYAML,
    )

    spec = AgentSpecYAML(
        id="updated-agent",
        version="1.0.0",
        agent_type="test",
        title="Updated Agent",
        description="New Desc",
        prompt_system="New Prompt",
        modules=[],
        tools_mcp=[],
        permissions=AgentPermissionSchema(),
        depends_on=[],
        llm_config=AgentLLMConfigSchema(),
        config_schema=AgentConfigSchemaSchema(),
    )
    spec_file = AgentSpecFile(spec=spec, source_path="test.yaml")
    mock_loader.load.return_value = spec_file

    # Mock existing agent with different title
    mock_existing = MagicMock()
    mock_existing.id = "updated-agent"
    mock_existing.version = "1.0.0"
    mock_existing.agent_type = "test"
    mock_existing.title = "Old Title"  # Different!
    mock_existing.description = "Desc"
    mock_existing.prompt_system = "Prompt"
    mock_existing.modules = []
    mock_existing.tools_mcp = []
    mock_existing.permissions = {}
    mock_existing.depends_on = []
    mock_existing.llm_config = {}
    mock_existing.config_schema = {}
    mock_existing.provenance = "native"
    mock_existing.status = "active"
    mock_existing.is_native = True
    mock_existing.updated_at = None

    mock_session.get = AsyncMock(return_value=mock_existing)

    mock_registry = MagicMock()
    syncer._registry = mock_registry

    result = await syncer.sync_agent("updated-agent")

    assert result.status == "updated"
    assert result.agent_id == "updated-agent"
    # Vérifier que updated_at a été mis à jour
    assert mock_existing.updated_at is not None


async def test_sync_agent_load_error(syncer, mock_loader):
    """Test sync avec erreur de chargement."""
    mock_loader.load.side_effect = AgentSpecLoadError("Fichier invalide", path=Path("bad.yaml"))

    result = await syncer.sync_agent("bad-agent")

    assert result.status == "error"
    assert result.agent_id == "bad-agent"
    assert "Fichier invalide" in result.message


async def test_sync_all(syncer, mock_loader):
    """Test sync_all."""
    mock_loader.list_agent_ids.return_value = ["agent1", "agent2"]

    # Mock sync_agent pour retourner différents résultats
    results = [
        SyncResult(agent_id="agent1", status="created", version="1.0.0", message="Créé"),
        SyncResult(agent_id="agent2", status="unchanged", version="1.0.0", message="Inchangé"),
    ]
    syncer.sync_agent = AsyncMock(side_effect=results)

    summary = await syncer.sync_all()

    assert summary.created == 1
    assert summary.updated == 0
    assert summary.unchanged == 1
    assert summary.errors == 0
    assert len(summary.results) == 2


# --- Tests d'intégration des 6 agents natifs ---

async def test_six_native_agents_load(loader):
    """Test d'intégration : les 6 agents natifs se chargent correctement."""
    specs = loader.load_all()
    assert len(specs) == 6

    # Vérifier chaque agent
    by_id = {s.spec.id: s.spec for s in specs}

    # RECON
    recon = by_id["recon"]
    assert recon.agent_type == "recon"
    assert len(recon.modules) == 9
    assert recon.permissions.egress == "allowlist_osint"
    assert recon.depends_on == []

    # SCAN
    scan = by_id["scan"]
    assert scan.agent_type == "scan"
    assert scan.modules == []
    assert scan.tools_mcp == ["nuclei", "wstg", "semgrep"]
    assert scan.permissions.egress == "allowlist_scan"
    assert scan.depends_on == ["recon"]

    # PENTEST
    pentest = by_id["pentest"]
    assert pentest.agent_type == "pentest"
    assert pentest.tools_mcp == ["metasploit", "foundry", "slither"]
    assert pentest.permissions.egress == "allowlist_exploit"
    assert pentest.depends_on == ["scan"]

    # ANALYSE
    analyse = by_id["analyse"]
    assert analyse.agent_type == "analyse"
    assert analyse.tools_mcp == ["nvd", "attack", "cwe"]
    assert analyse.permissions.egress == "allowlist_intel"
    assert analyse.depends_on == ["scan", "pentest"]

    # REPORT
    report = by_id["report"]
    assert report.agent_type == "report"
    assert report.tools_mcp == ["ptes-template", "markdown"]
    assert report.permissions.egress == "none"
    assert report.permissions.fs == "write_vault"
    assert report.depends_on == ["analyse"]

    # COORDINATEUR
    coordinateur = by_id["coordinateur"]
    assert coordinateur.agent_type == "coordinator"
    assert coordinateur.tools_mcp == ["agent-task", "phase-runner"]
    assert coordinateur.permissions.egress == "none"
    assert coordinateur.depends_on == []


async def test_all_agents_have_required_fields(loader):
    """Vérifie que tous les agents ont les champs requis."""
    specs = loader.load_all()
    for spec_file in specs:
        spec = spec_file.spec
        assert spec.id
        assert spec.version
        assert spec.agent_type
        assert spec.title
        assert spec.prompt_system
        assert isinstance(spec.modules, list)
        assert isinstance(spec.tools_mcp, list)
        assert isinstance(spec.permissions, AgentPermissionSchema)
        assert isinstance(spec.depends_on, list)
        assert isinstance(spec.llm_config, AgentLLMConfigSchema)
        assert isinstance(spec.config_schema, AgentConfigSchemaSchema)
        assert spec.permissions.llm_budget_usd >= 0


async def test_dependencies_form_dag(loader):
    """Vérifie que les dépendances forment un DAG (pas de cycles)."""
    specs = loader.load_all()
    by_id = {s.spec.id: s.spec for s in specs}

    # Vérifier que toutes les dépendances existent
    for spec in by_id.values():
        for dep in spec.depends_on:
            assert dep in by_id, f"Dépendance manquante: {dep} pour {spec.id}"

    # Détection de cycle simple (DFS)
    visited = set()
    rec_stack = set()

    def has_cycle(node_id: str) -> bool:
        visited.add(node_id)
        rec_stack.add(node_id)
        for dep in by_id[node_id].depends_on:
            if dep not in visited:
                if has_cycle(dep):
                    return True
            elif dep in rec_stack:
                return True
        rec_stack.remove(node_id)
        return False

    for agent_id in by_id:
        if agent_id not in visited:
            assert not has_cycle(agent_id), f"Cycle détecté dans les dépendances depuis {agent_id}"
