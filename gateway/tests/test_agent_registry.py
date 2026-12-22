"""Tests pour AgentRegistryService (P1b.8)."""

from unittest.mock import AsyncMock, MagicMock

import pytest

from app.execution.agent_registry import (
    NATIVE_AGENT_SEEDS,
    AgentNotFoundError,
    AgentProtectedError,
    AgentRegistryService,
    AgentSpec,
)


@pytest.fixture
def mock_session():
    return AsyncMock()


@pytest.fixture
def sample_agent_spec():
    return AgentSpec(
        id="test.agent",
        version="1.0.0",
        agent_type="test",
        title="Test Agent",
        description="A test agent",
        prompt_system="You are a test agent",
        modules=["module1", "module2"],
        tools_mcp=["tool1"],
        permissions={"scope": "read", "llm_budget_usd": 5.0},
        depends_on=[],
        provenance="external",
        llm_config={"provider": "anthropic", "model": "claude-3-5-sonnet"},
        config_schema={},
        status="active",
        is_native=False,
    )


@pytest.fixture
def sample_native_agent_spec():
    return AgentSpec(
        id="recon",
        version="1.0.0",
        agent_type="recon",
        title="RECON Agent",
        description="Reconnaissance agent",
        prompt_system="You are a recon agent",
        modules=["recon.m01_osint"],
        tools_mcp=[],
        permissions={"scope": "read", "llm_budget_usd": 5.0},
        depends_on=[],
        provenance="native",
        llm_config={"provider": "anthropic", "model": "claude-3-5-sonnet"},
        config_schema={},
        status="active",
        is_native=True,
    )


@pytest.fixture
def registry_service(mock_session):
    return AgentRegistryService(mock_session)


async def test_agent_spec_properties(sample_agent_spec):
    """Vérifie les propriétés calculées de AgentSpec."""
    assert sample_agent_spec.is_active is True
    assert sample_agent_spec.content_hash is not None
    assert len(sample_agent_spec.content_hash) == 16

    # Agent inactif
    spec_inactive = AgentSpec(
        id="test.inactive",
        version="1.0.0",
        agent_type="test",
        title="Inactive",
        description=None,
        prompt_system="test",
        modules=[],
        tools_mcp=[],
        permissions={},
        depends_on=[],
        provenance="external",
        llm_config={},
        config_schema={},
        status="deprecated",
        is_native=False,
    )
    assert spec_inactive.is_active is False


async def test_load_all_returns_cached(mock_session, sample_agent_spec):
    service = AgentRegistryService(mock_session)
    service._cache = {f"{sample_agent_spec.id}:{sample_agent_spec.version}": sample_agent_spec}

    result = await service.load_all()
    assert len(result) == 1
    assert result[0].id == "test.agent"


async def test_load_all_filters_by_agent_type(mock_session, sample_agent_spec):
    other_spec = AgentSpec(
        id="scan.agent",
        version="1.0.0",
        agent_type="scan",
        title="Scan Agent",
        description=None,
        prompt_system="scan",
        modules=[],
        tools_mcp=[],
        permissions={},
        depends_on=[],
        provenance="external",
        llm_config={},
        config_schema={},
        status="active",
        is_native=False,
    )
    service = AgentRegistryService(mock_session)
    service._cache = {
        f"{sample_agent_spec.id}:{sample_agent_spec.version}": sample_agent_spec,
        f"{other_spec.id}:{other_spec.version}": other_spec,
    }

    result = await service.load_all(agent_type="test")
    assert len(result) == 1
    assert result[0].agent_type == "test"

    result = await service.load_all(agent_type="scan")
    assert len(result) == 1
    assert result[0].agent_type == "scan"


async def test_load_all_filters_by_status(mock_session, sample_agent_spec):
    inactive_spec = AgentSpec(
        id="test.inactive",
        version="1.0.0",
        agent_type="test",
        title="Inactive Agent",
        description=None,
        prompt_system="inactive",
        modules=[],
        tools_mcp=[],
        permissions={},
        depends_on=[],
        provenance="external",
        llm_config={},
        config_schema={},
        status="deprecated",
        is_native=False,
    )
    service = AgentRegistryService(mock_session)
    service._cache = {
        f"{sample_agent_spec.id}:{sample_agent_spec.version}": sample_agent_spec,
        f"{inactive_spec.id}:{inactive_spec.version}": inactive_spec,
    }

    result = await service.load_all(status="active")
    assert len(result) == 1
    assert result[0].status == "active"

    result = await service.load_all(status="deprecated")
    assert len(result) == 1
    assert result[0].status == "deprecated"


async def test_load_all_filters_by_provenance(mock_session, sample_agent_spec):
    native_spec = AgentSpec(
        id="native.agent",
        version="1.0.0",
        agent_type="test",
        title="Native Agent",
        description=None,
        prompt_system="native",
        modules=[],
        tools_mcp=[],
        permissions={},
        depends_on=[],
        provenance="native",
        llm_config={},
        config_schema={},
        status="active",
        is_native=True,
    )
    service = AgentRegistryService(mock_session)
    service._cache = {
        f"{sample_agent_spec.id}:{sample_agent_spec.version}": sample_agent_spec,
        f"{native_spec.id}:{native_spec.version}": native_spec,
    }

    result = await service.load_all(provenance="external")
    assert len(result) == 1
    assert result[0].provenance == "external"

    result = await service.load_all(provenance="native")
    assert len(result) == 1
    assert result[0].provenance == "native"


async def test_get_returns_cached(registry_service, sample_agent_spec):
    key = f"{sample_agent_spec.id}:{sample_agent_spec.version}"
    registry_service._cache[key] = sample_agent_spec

    result = await registry_service.get(sample_agent_spec.id, sample_agent_spec.version)
    assert result.id == sample_agent_spec.id
    assert result.version == sample_agent_spec.version


async def test_get_latest_active(registry_service, mock_session, sample_agent_spec):
    """Test récupération de la version active la plus récente."""
    mock_row = MagicMock()
    mock_row.id = sample_agent_spec.id
    mock_row.version = sample_agent_spec.version
    mock_row.agent_type = sample_agent_spec.agent_type
    mock_row.title = sample_agent_spec.title
    mock_row.description = sample_agent_spec.description
    mock_row.prompt_system = sample_agent_spec.prompt_system
    mock_row.modules = sample_agent_spec.modules
    mock_row.tools_mcp = sample_agent_spec.tools_mcp
    mock_row.permissions = sample_agent_spec.permissions
    mock_row.depends_on = sample_agent_spec.depends_on
    mock_row.provenance = sample_agent_spec.provenance
    mock_row.llm_config = sample_agent_spec.llm_config
    mock_row.config_schema = sample_agent_spec.config_schema
    mock_row.status = sample_agent_spec.status
    mock_row.is_native = sample_agent_spec.is_native
    mock_row.created_at = None
    mock_row.updated_at = None

    mock_result = MagicMock()
    mock_result.scalar_one_or_none.return_value = mock_row
    mock_session.execute = AsyncMock(return_value=mock_result)

    result = await registry_service.get_latest_active(sample_agent_spec.id)
    assert result.id == sample_agent_spec.id


async def test_get_raises_not_found(registry_service, mock_session):
    """Test erreur quand l'agent n'existe pas."""
    mock_result = MagicMock()
    mock_result.scalar_one_or_none.return_value = None
    mock_session.execute = AsyncMock(return_value=mock_result)
    mock_session.get = AsyncMock(return_value=None)

    with pytest.raises(AgentNotFoundError):
        await registry_service.get("nonexistent", "1.0.0")


async def test_create_agent(registry_service, mock_session):
    """Test création d'un nouvel agent."""
    # Mock get pour la vérification de version existante (retourne None)
    # Mock execute pour la vérification d'ID existant (retourne None)
    mock_session.get = AsyncMock(return_value=None)
    mock_execute_result = MagicMock()
    mock_execute_result.scalar_one_or_none.return_value = None
    mock_session.execute = AsyncMock(return_value=mock_execute_result)
    mock_session.add = MagicMock()
    mock_session.flush = AsyncMock()

    spec = await registry_service.create(
        agent_id="new.agent",
        version="1.0.0",
        agent_type="test",
        title="New Agent",
        description="Description",
        prompt_system="Prompt",
        modules=["mod1"],
        tools_mcp=["tool1"],
        permissions={"scope": "read"},
        depends_on=[],
        provenance="external",
        llm_config={"provider": "anthropic"},
        config_schema={},
        created_by=None,
    )

    assert spec.id == "new.agent"
    assert spec.version == "1.0.0"
    assert mock_session.add.call_count == 2  # AgentRegistry + AgentVersion


async def test_create_agent_duplicate_raises(registry_service, mock_session, sample_agent_spec):
    """Test erreur si agent existe déjà."""
    from app.execution.agent_registry import AgentAlreadyExistsError

    mock_session.get = AsyncMock(return_value=MagicMock())

    with pytest.raises(AgentAlreadyExistsError):
        await registry_service.create(
            agent_id=sample_agent_spec.id,
            version=sample_agent_spec.version,
            agent_type=sample_agent_spec.agent_type,
            title=sample_agent_spec.title,
            description=sample_agent_spec.description,
            prompt_system=sample_agent_spec.prompt_system,
            modules=sample_agent_spec.modules,
            tools_mcp=sample_agent_spec.tools_mcp,
            permissions=sample_agent_spec.permissions,
            depends_on=sample_agent_spec.depends_on,
            provenance=sample_agent_spec.provenance,
            llm_config=sample_agent_spec.llm_config,
            config_schema=sample_agent_spec.config_schema,
        )


async def test_create_version(registry_service, mock_session, sample_agent_spec):
    """Test création d'une nouvelle version."""
    # Mock get pour retourner l'agent actuel via cache
    cache_key = f"{sample_agent_spec.id}:{sample_agent_spec.version}"
    registry_service._cache[cache_key] = sample_agent_spec

    # Mock session.execute pour get_latest_active (appelé par get sans version)
    mock_execute_result = MagicMock()
    mock_row = MagicMock()
    mock_row.id = sample_agent_spec.id
    mock_row.version = sample_agent_spec.version
    mock_row.agent_type = sample_agent_spec.agent_type
    mock_row.title = sample_agent_spec.title
    mock_row.description = sample_agent_spec.description
    mock_row.prompt_system = sample_agent_spec.prompt_system
    mock_row.modules = sample_agent_spec.modules
    mock_row.tools_mcp = sample_agent_spec.tools_mcp
    mock_row.permissions = sample_agent_spec.permissions
    mock_row.depends_on = sample_agent_spec.depends_on
    mock_row.provenance = sample_agent_spec.provenance
    mock_row.llm_config = sample_agent_spec.llm_config
    mock_row.config_schema = sample_agent_spec.config_schema
    mock_row.status = sample_agent_spec.status
    mock_row.is_native = sample_agent_spec.is_native
    mock_row.created_at = None
    mock_row.updated_at = None
    mock_execute_result.scalar_one_or_none.return_value = mock_row
    mock_session.execute = AsyncMock(return_value=mock_execute_result)

    mock_session.add = MagicMock()
    mock_session.flush = AsyncMock()

    spec = await registry_service.create_version(
        agent_id=sample_agent_spec.id,
        new_version="2.0.0",
        prompt_system="Updated prompt",
        created_by=None,
    )

    assert spec.version == "2.0.0"
    assert spec.prompt_system == "Updated prompt"
    # Les autres champs héritent de la version actuelle
    assert spec.modules == sample_agent_spec.modules
    assert mock_session.add.call_count == 2


async def test_activate_version(registry_service, mock_session, sample_agent_spec):
    """Test activation d'une version."""
    # Mock la version à activer
    mock_row = MagicMock()
    mock_row.id = sample_agent_spec.id
    mock_row.version = "2.0.0"
    mock_row.agent_type = sample_agent_spec.agent_type
    mock_row.title = sample_agent_spec.title
    mock_row.description = sample_agent_spec.description
    mock_row.prompt_system = sample_agent_spec.prompt_system
    mock_row.modules = sample_agent_spec.modules
    mock_row.tools_mcp = sample_agent_spec.tools_mcp
    mock_row.permissions = sample_agent_spec.permissions
    mock_row.depends_on = sample_agent_spec.depends_on
    mock_row.provenance = sample_agent_spec.provenance
    mock_row.llm_config = sample_agent_spec.llm_config
    mock_row.config_schema = sample_agent_spec.config_schema
    mock_row.status = "deprecated"
    mock_row.is_native = sample_agent_spec.is_native
    mock_row.updated_at = None

    mock_session.get = AsyncMock(return_value=mock_row)

    # Mock les autres versions actives à déprécier
    other_row = MagicMock()
    other_row.status = "active"
    other_row.updated_at = None

    mock_result = MagicMock()
    mock_result.scalars.return_value.all.return_value = [other_row]
    mock_session.execute = AsyncMock(return_value=mock_result)

    mock_session.flush = AsyncMock()

    spec = await registry_service.activate_version(sample_agent_spec.id, "2.0.0")
    assert spec.status == "active"
    assert other_row.status == "deprecated"


async def test_update_agent_version(registry_service, mock_session, sample_agent_spec):
    """Test mise à jour d'une version."""
    mock_row = MagicMock()
    mock_row.id = sample_agent_spec.id
    mock_row.version = sample_agent_spec.version
    mock_row.agent_type = sample_agent_spec.agent_type
    mock_row.title = sample_agent_spec.title
    mock_row.description = sample_agent_spec.description
    mock_row.prompt_system = sample_agent_spec.prompt_system
    mock_row.modules = sample_agent_spec.modules
    mock_row.tools_mcp = sample_agent_spec.tools_mcp
    mock_row.permissions = sample_agent_spec.permissions
    mock_row.depends_on = sample_agent_spec.depends_on
    mock_row.provenance = sample_agent_spec.provenance
    mock_row.llm_config = sample_agent_spec.llm_config
    mock_row.config_schema = sample_agent_spec.config_schema
    mock_row.status = sample_agent_spec.status
    mock_row.is_native = sample_agent_spec.is_native
    mock_row.updated_at = None

    mock_session.get = AsyncMock(return_value=mock_row)
    mock_session.add = MagicMock()
    mock_session.flush = AsyncMock()

    spec = await registry_service.update(
        agent_id=sample_agent_spec.id,
        version=sample_agent_spec.version,
        title="Updated Title",
        created_by=None,
    )

    assert spec.title == "Updated Title"
    assert mock_row.title == "Updated Title"
    assert mock_session.add.called  # AgentVersion créé


async def test_update_native_agent_raises(registry_service, mock_session, sample_native_agent_spec):
    """Test erreur si tentative de modification d'un agent natif."""
    mock_row = MagicMock()
    mock_row.id = sample_native_agent_spec.id
    mock_row.version = sample_native_agent_spec.version
    mock_row.is_native = True

    mock_session.get = AsyncMock(return_value=mock_row)

    with pytest.raises(AgentProtectedError):
        await registry_service.update(
            agent_id=sample_native_agent_spec.id,
            version=sample_native_agent_spec.version,
            title="Hacked Title",
        )


async def test_deprecate_agent_version(registry_service, mock_session, sample_agent_spec):
    """Test dépréciation d'une version."""
    mock_row = MagicMock()
    mock_row.id = sample_agent_spec.id
    mock_row.version = sample_agent_spec.version
    mock_row.agent_type = sample_agent_spec.agent_type
    mock_row.title = sample_agent_spec.title
    mock_row.description = sample_agent_spec.description
    mock_row.prompt_system = sample_agent_spec.prompt_system
    mock_row.modules = sample_agent_spec.modules
    mock_row.tools_mcp = sample_agent_spec.tools_mcp
    mock_row.permissions = sample_agent_spec.permissions
    mock_row.depends_on = sample_agent_spec.depends_on
    mock_row.provenance = sample_agent_spec.provenance
    mock_row.llm_config = sample_agent_spec.llm_config
    mock_row.config_schema = sample_agent_spec.config_schema
    mock_row.status = sample_agent_spec.status
    mock_row.is_native = sample_agent_spec.is_native
    mock_row.updated_at = None

    mock_session.get = AsyncMock(return_value=mock_row)
    mock_session.add = MagicMock()
    mock_session.flush = AsyncMock()

    spec = await registry_service.deprecate(sample_agent_spec.id, sample_agent_spec.version)
    assert spec.status == "deprecated"


async def test_disable_agent_version(registry_service, mock_session, sample_agent_spec):
    """Test désactivation d'une version."""
    mock_row = MagicMock()
    mock_row.id = sample_agent_spec.id
    mock_row.version = sample_agent_spec.version
    mock_row.agent_type = sample_agent_spec.agent_type
    mock_row.title = sample_agent_spec.title
    mock_row.description = sample_agent_spec.description
    mock_row.prompt_system = sample_agent_spec.prompt_system
    mock_row.modules = sample_agent_spec.modules
    mock_row.tools_mcp = sample_agent_spec.tools_mcp
    mock_row.permissions = sample_agent_spec.permissions
    mock_row.depends_on = sample_agent_spec.depends_on
    mock_row.provenance = sample_agent_spec.provenance
    mock_row.llm_config = sample_agent_spec.llm_config
    mock_row.config_schema = sample_agent_spec.config_schema
    mock_row.status = sample_agent_spec.status
    mock_row.is_native = sample_agent_spec.is_native
    mock_row.updated_at = None

    mock_session.get = AsyncMock(return_value=mock_row)
    mock_session.add = MagicMock()
    mock_session.flush = AsyncMock()

    spec = await registry_service.disable(sample_agent_spec.id, sample_agent_spec.version)
    assert spec.status == "disabled"


async def test_delete_agent_version(registry_service, mock_session, sample_agent_spec):
    """Test suppression d'une version."""
    mock_row = MagicMock()
    mock_row.id = sample_agent_spec.id
    mock_row.version = sample_agent_spec.version
    mock_row.is_native = False

    mock_session.get = AsyncMock(return_value=mock_row)

    # Mock pour dire qu'il y a plusieurs versions
    mock_result = MagicMock()
    mock_scalars = MagicMock()
    mock_scalars.all.return_value = [mock_row, MagicMock()]
    mock_result.scalars.return_value = mock_scalars
    mock_session.execute = AsyncMock(return_value=mock_result)

    mock_session.delete = MagicMock()
    mock_session.flush = AsyncMock()

    await registry_service.delete(sample_agent_spec.id, sample_agent_spec.version)
    mock_session.delete.assert_called_once_with(mock_row)


async def test_delete_native_agent_raises(registry_service, mock_session, sample_native_agent_spec):
    """Test erreur si tentative de suppression d'un agent natif."""
    mock_row = MagicMock()
    mock_row.id = sample_native_agent_spec.id
    mock_row.version = sample_native_agent_spec.version
    mock_row.is_native = True

    mock_session.get = AsyncMock(return_value=mock_row)

    with pytest.raises(AgentProtectedError):
        await registry_service.delete(sample_native_agent_spec.id, sample_native_agent_spec.version)


async def test_get_versions(registry_service, mock_session, sample_agent_spec):
    """Test liste des versions d'un agent."""
    mock_row1 = MagicMock()
    mock_row1.id = sample_agent_spec.id
    mock_row1.version = "2.0.0"
    mock_row1.agent_type = sample_agent_spec.agent_type
    mock_row1.title = sample_agent_spec.title
    mock_row1.description = sample_agent_spec.description
    mock_row1.prompt_system = sample_agent_spec.prompt_system
    mock_row1.modules = sample_agent_spec.modules
    mock_row1.tools_mcp = sample_agent_spec.tools_mcp
    mock_row1.permissions = sample_agent_spec.permissions
    mock_row1.depends_on = sample_agent_spec.depends_on
    mock_row1.provenance = sample_agent_spec.provenance
    mock_row1.llm_config = sample_agent_spec.llm_config
    mock_row1.config_schema = sample_agent_spec.config_schema
    mock_row1.status = "active"
    mock_row1.is_native = sample_agent_spec.is_native
    mock_row1.created_at = None
    mock_row1.updated_at = None

    mock_row2 = MagicMock()
    mock_row2.id = sample_agent_spec.id
    mock_row2.version = "1.0.0"
    mock_row2.agent_type = sample_agent_spec.agent_type
    mock_row2.title = sample_agent_spec.title
    mock_row2.description = sample_agent_spec.description
    mock_row2.prompt_system = sample_agent_spec.prompt_system
    mock_row2.modules = sample_agent_spec.modules
    mock_row2.tools_mcp = sample_agent_spec.tools_mcp
    mock_row2.permissions = sample_agent_spec.permissions
    mock_row2.depends_on = sample_agent_spec.depends_on
    mock_row2.provenance = sample_agent_spec.provenance
    mock_row2.llm_config = sample_agent_spec.llm_config
    mock_row2.config_schema = sample_agent_spec.config_schema
    mock_row2.status = "deprecated"
    mock_row2.is_native = sample_agent_spec.is_native
    mock_row2.created_at = None
    mock_row2.updated_at = None

    mock_result = MagicMock()
    mock_result.scalars.return_value.all.return_value = [mock_row1, mock_row2]
    mock_session.execute = AsyncMock(return_value=mock_result)

    versions = await registry_service.get_versions(sample_agent_spec.id)
    assert len(versions) == 2
    assert versions[0].version == "2.0.0"
    assert versions[1].version == "1.0.0"


async def test_seed_native_agents_idempotent(registry_service, mock_session):
    """Test que le seed des agents natifs est idempotent."""
    # Premier appel : insert
    mock_session.get = AsyncMock(return_value=None)
    mock_execute_result = MagicMock()
    mock_execute_result.scalar_one_or_none.return_value = None
    mock_session.execute = AsyncMock(return_value=mock_execute_result)
    mock_session.add = MagicMock()
    mock_session.flush = AsyncMock()

    summary1 = await registry_service.seed_native_agents()
    assert summary1.inserted == 6
    assert summary1.updated == 0
    assert summary1.unchanged == 0

    # Deuxième appel : unchanged
    mock_rows = []
    for seed in NATIVE_AGENT_SEEDS:
        mock_row = MagicMock()
        mock_row.id = seed.id
        mock_row.version = seed.version
        mock_row.agent_type = seed.agent_type
        mock_row.title = seed.title
        mock_row.description = seed.description
        mock_row.prompt_system = seed.prompt_system
        mock_row.modules = seed.modules
        mock_row.tools_mcp = seed.tools_mcp
        mock_row.permissions = seed.permissions
        mock_row.depends_on = seed.depends_on
        mock_row.provenance = "native"
        mock_row.llm_config = seed.llm_config
        mock_row.config_schema = seed.config_schema
        mock_row.status = "active"
        mock_row.is_native = True
        mock_row.updated_at = None
        mock_rows.append(mock_row)

    mock_session.get = AsyncMock(side_effect=mock_rows)
    # Pour le check d'ID existant (version == "1.0.0"), execute doit retourner l'agent
    mock_execute_result2 = MagicMock()
    mock_execute_result2.scalar_one_or_none.return_value = mock_rows[0]  # premier agent
    mock_session.execute = AsyncMock(return_value=mock_execute_result2)
    mock_session.add = MagicMock()
    mock_session.flush = AsyncMock()

    summary2 = await registry_service.seed_native_agents()
    assert summary2.inserted == 0
    assert summary2.updated == 0
    assert summary2.unchanged == 6


async def test_native_agent_seeds_count():
    """Vérifie qu'il y a bien 6 agents natifs."""
    assert len(NATIVE_AGENT_SEEDS) == 6
    agent_ids = {seed.id for seed in NATIVE_AGENT_SEEDS}
    expected = {"recon", "scan", "pentest", "analyse", "report", "coordinateur"}
    assert agent_ids == expected


async def test_native_agent_seeds_have_required_fields():
    """Vérifie que chaque agent natif a les champs requis."""
    for seed in NATIVE_AGENT_SEEDS:
        assert seed.id
        assert seed.version
        assert seed.agent_type
        assert seed.title
        assert seed.description
        assert seed.prompt_system
        assert isinstance(seed.modules, list)
        assert isinstance(seed.tools_mcp, list)
        assert isinstance(seed.permissions, dict)
        assert isinstance(seed.depends_on, list)
        assert isinstance(seed.llm_config, dict)
        assert isinstance(seed.config_schema, dict)
        assert "llm_budget_usd" in seed.permissions


async def test_content_hash_changes_with_content(sample_agent_spec):
    """Vérifie que le content_hash change quand le contenu change."""
    hash1 = sample_agent_spec.content_hash

    # Modifier le prompt_system
    spec2 = AgentSpec(
        id=sample_agent_spec.id,
        version=sample_agent_spec.version,
        agent_type=sample_agent_spec.agent_type,
        title=sample_agent_spec.title,
        description=sample_agent_spec.description,
        prompt_system="Different prompt",
        modules=sample_agent_spec.modules,
        tools_mcp=sample_agent_spec.tools_mcp,
        permissions=sample_agent_spec.permissions,
        depends_on=sample_agent_spec.depends_on,
        provenance=sample_agent_spec.provenance,
        llm_config=sample_agent_spec.llm_config,
        config_schema=sample_agent_spec.config_schema,
        status=sample_agent_spec.status,
        is_native=sample_agent_spec.is_native,
    )
    hash2 = spec2.content_hash

    assert hash1 != hash2


async def test_cache_invalidation(registry_service, sample_agent_spec):
    """Test de l'invalidation du cache."""
    key = f"{sample_agent_spec.id}:{sample_agent_spec.version}"
    registry_service._cache[key] = sample_agent_spec
    registry_service._cache[f"{sample_agent_spec.id}:2.0.0"] = sample_agent_spec

    # Invalider une version spécifique
    registry_service._invalidate_cache(sample_agent_spec.id, sample_agent_spec.version)
    assert key not in registry_service._cache
    assert f"{sample_agent_spec.id}:2.0.0" in registry_service._cache

    # Invalider toutes les versions de l'agent
    registry_service._invalidate_cache(sample_agent_spec.id)
    assert f"{sample_agent_spec.id}:2.0.0" not in registry_service._cache

    # Invalider tout le cache
    registry_service._cache[key] = sample_agent_spec
    registry_service._invalidate_cache()
    assert len(registry_service._cache) == 0
