"""Tests pour ModuleRegistryService (P1b.2)."""

from unittest.mock import AsyncMock

import pytest

from app.execution.module_registry import (
    CircularDependencyError,
    ModuleNotFoundError,
    ModuleRegistryService,
    ModuleSpec,
)


@pytest.fixture
def mock_session():
    return AsyncMock()


@pytest.fixture
def sample_modules():
    return [
        ModuleSpec(
            id="recon.m01_osint",
            agent="recon",
            title="OSINT passif",
            ordering=10,
            version="2026.08",
            status="active",
            enabled_by_default=True,
            config_json={
                "tools": ["whois", "crt.sh"],
                "depends_on": [],
                "llm_step": True,
                "requires_mode": ["pentest", "bug_bounty", "ctf"],
            },
        ),
        ModuleSpec(
            id="recon.m02_subdomains",
            agent="recon",
            title="Sous-domaines",
            ordering=20,
            version="2026.08",
            status="active",
            enabled_by_default=True,
            config_json={
                "tools": ["subfinder", "amass"],
                "depends_on": ["recon.m01_osint"],
                "llm_step": False,
                "requires_mode": ["pentest", "bug_bounty", "ctf"],
            },
        ),
        ModuleSpec(
            id="recon.m03_origin_ip",
            agent="recon",
            title="IP d'origine",
            ordering=30,
            version="2026.08",
            status="active",
            enabled_by_default=True,
            config_json={
                "tools": ["favUp", "hakoriginfinder"],
                "depends_on": ["recon.m02_subdomains"],
                "llm_step": False,
                "requires_mode": ["pentest", "bug_bounty", "ctf"],
            },
        ),
        ModuleSpec(
            id="recon.m04_fingerprint",
            agent="recon",
            title="Fingerprint",
            ordering=40,
            version="2026.08",
            status="active",
            enabled_by_default=True,
            config_json={
                "tools": ["httpx"],
                "depends_on": ["recon.m03_origin_ip"],
                "llm_step": False,
                "requires_mode": ["pentest", "bug_bounty", "ctf"],
            },
        ),
    ]


@pytest.fixture
def registry_service(mock_session, sample_modules):
    service = ModuleRegistryService(mock_session)
    service._cache = {m.id: m for m in sample_modules}
    return service


async def test_load_all_returns_cached(mock_session, sample_modules):
    service = ModuleRegistryService(mock_session)
    service._cache = {m.id: m for m in sample_modules}

    result = await service.load_all()
    assert len(result) == 4
    # Vérifier l'ordre (ordering)
    assert [m.id for m in result] == [
        "recon.m01_osint",
        "recon.m02_subdomains",
        "recon.m03_origin_ip",
        "recon.m04_fingerprint",
    ]


async def test_load_all_filters_by_agent(mock_session, sample_modules):
    # Ajouter un module d'un autre agent
    scan_module = ModuleSpec(
        id="scan.m01_nuclei",
        agent="scan",
        title="Nuclei scan",
        ordering=10,
        version="2026.08",
        status="active",
        enabled_by_default=True,
        config_json={"tools": ["nuclei"], "depends_on": []},
    )
    service = ModuleRegistryService(mock_session)
    service._cache = {m.id: m for m in sample_modules + [scan_module]}

    result = await service.load_all(agent="recon")
    assert len(result) == 4
    assert all(m.agent == "recon" for m in result)

    result = await service.load_all(agent="scan")
    assert len(result) == 1
    assert result[0].id == "scan.m01_nuclei"


async def test_resolve_order_linear_chain(registry_service):
    """Résolution d'une chaîne linéaire de dépendances."""
    module_ids = [
        "recon.m01_osint",
        "recon.m02_subdomains",
        "recon.m03_origin_ip",
        "recon.m04_fingerprint",
    ]
    ordered = registry_service.resolve_order(module_ids)
    # L'ordre doit respecter les dépendances
    assert ordered.index("recon.m01_osint") < ordered.index("recon.m02_subdomains")
    assert ordered.index("recon.m02_subdomains") < ordered.index("recon.m03_origin_ip")
    assert ordered.index("recon.m03_origin_ip") < ordered.index("recon.m04_fingerprint")


async def test_resolve_order_rejects_circular(registry_service):
    """Détection de dépendance circulaire."""
    # Créer une dépendance circulaire temporaire : m01 -> m04 -> m01
    original_m01 = registry_service._cache["recon.m01_osint"]
    original_m04 = registry_service._cache["recon.m04_fingerprint"]
    registry_service._cache["recon.m01_osint"] = ModuleSpec(
        id="recon.m01_osint",
        agent="recon",
        title="OSINT",
        ordering=10,
        version="2026.08",
        status="active",
        enabled_by_default=True,
        config_json={"tools": [], "depends_on": ["recon.m04_fingerprint"]},
    )
    registry_service._cache["recon.m04_fingerprint"] = ModuleSpec(
        id="recon.m04_fingerprint",
        agent="recon",
        title="Fingerprint",
        ordering=40,
        version="2026.08",
        status="active",
        enabled_by_default=True,
        config_json={"tools": [], "depends_on": ["recon.m01_osint"]},
    )
    try:
        with pytest.raises(CircularDependencyError):
            registry_service.resolve_order(["recon.m01_osint", "recon.m04_fingerprint"])
    finally:
        registry_service._cache["recon.m01_osint"] = original_m01
        registry_service._cache["recon.m04_fingerprint"] = original_m04


async def test_resolve_order_missing_dependency(registry_service):
    """Erreur si dépendance manquante."""
    with pytest.raises(ModuleNotFoundError):
        registry_service.resolve_order(["recon.m01_osint", "recon.m99_unknown"])


async def test_filter_by_mode(registry_service):
    modules = await registry_service.load_all(agent="recon")
    # Mode pentest : tous compatibles
    filtered = registry_service.filter_by_mode(modules, "pentest")
    assert len(filtered) == 4

    # Mode audit_code : seulement ceux qui l'autorisent
    # (nos modules de test n'incluent pas audit_code)
    filtered = registry_service.filter_by_mode(modules, "audit_code")
    assert len(filtered) == 0


async def test_filter_enabled_for_engagement(registry_service):
    modules = await registry_service.load_all(agent="recon")
    # Surcharge : désactiver m02
    overrides = {"recon.m02_subdomains": False}
    filtered = registry_service.filter_enabled_for_engagement(modules, overrides)
    assert len(filtered) == 3
    assert "recon.m02_subdomains" not in [m.id for m in filtered]

    # Surcharge : forcer un module disabled_by_default
    m_disabled = ModuleSpec(
        id="recon.m99_disabled",
        agent="recon",
        title="Disabled",
        ordering=99,
        version="2026.08",
        status="active",
        enabled_by_default=False,
        config_json={"tools": [], "depends_on": []},
    )
    registry_service._cache["recon.m99_disabled"] = m_disabled
    overrides = {"recon.m99_disabled": True}
    filtered = registry_service.filter_enabled_for_engagement(
        [m for m in modules if m.id != "recon.m99_disabled"] + [m_disabled],
        overrides,
    )
    assert any(m.id == "recon.m99_disabled" for m in filtered)


async def test_module_spec_properties():
    """Vérifie les propriétés calculées de ModuleSpec."""
    spec = ModuleSpec(
        id="test.module",
        agent="recon",
        title="Test",
        ordering=1,
        version="1.0",
        status="active",
        enabled_by_default=True,
        config_json={
            "tools": ["tool1", "tool2"],
            "depends_on": ["other.module"],
            "llm_step": True,
            "requires_mode": ["pentest"],
            "produces": ["asset.type"],
            "guards": ["scope"],
        },
    )
    assert spec.tools == ["tool1", "tool2"]
    assert spec.depends_on == ["other.module"]
    assert spec.llm_step is True
    assert spec.requires_mode == ["pentest"]
    assert spec.produces == ["asset.type"]
    assert spec.guards == ["scope"]
    assert spec.is_active is True

    # Module inactif
    spec_inactive = ModuleSpec(
        id="test.inactive",
        agent="recon",
        title="Inactive",
        ordering=1,
        version="1.0",
        status="deprecated",
        enabled_by_default=True,
        config_json={},
    )
    assert spec_inactive.is_active is False
