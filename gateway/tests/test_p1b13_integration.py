"""Test P1b.13 - PhaseRunner AgentTask integration."""
import uuid
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.agents.contracts import AgentResult, AgentResultStatus
from app.agents.event_bus import EventBus
from app.execution.agent_registry import AgentRegistryService, AgentSpec
from app.execution.agent_task_gate import AgentTaskGate
from app.execution.inmemory_adapter import InMemoryAdapter
from app.execution.module_registry import ModuleRegistryService, ModuleSpec
from app.execution.phase_runner import PhaseRunner
from app.security.agent_permissions import AgentPermissions
from app.security.egress_lock import LockLease


def _lease() -> LockLease:
    # DEC-013 : modules réseau sous cycle simulé => bail pré-acquis requis.
    eng = uuid.uuid4()
    return LockLease(
        engagement_id=eng, epoch=1, token=f"{eng}:1:test-lease", lease_ms=30_000
    )


class MockExecuteResult:
    def scalar_one_or_none(self):
        return None
    def scalars(self):
        class MockScalars:
            def all(self):
                return []
        return MockScalars()


@pytest.fixture
def sample_modules():
    return [
        ModuleSpec(
            id="recon.m01_osint",
            agent="recon",
            title="OSINT",
            ordering=10,
            version="2026.08",
            status="active",
            enabled_by_default=True,
            config_json={
                "tools": ["whois"],
                "depends_on": [],
                "llm_step": False,
                "requires_mode": ["pentest"],
            },
        ),
        ModuleSpec(
            id="recon.m02_subdomains",
            agent="recon",
            title="Subdomains",
            ordering=20,
            version="2026.08",
            status="active",
            enabled_by_default=True,
            config_json={
                "tools": ["subfinder"],
                "depends_on": ["recon.m01_osint"],
                "llm_step": False,
                "requires_mode": ["pentest"],
            },
        ),
    ]


@pytest.fixture
def agent_spec():
    return AgentSpec(
        id="recon",
        version="1.0.0",
        agent_type="recon",
        title="Agent RECON",
        description="Reconnaissance agent",
        prompt_system="You are a recon agent",
        modules=["recon.m01_osint", "recon.m02_subdomains"],
        tools_mcp=["subfinder"],
        permissions={
            "scope_read": True,
            "scope_write": False,
            "egress_targets": [],
            "egress_osint_sources": ["crt.sh"],
            "egress_deny_by_default": True,
            "db_read_engagement": True,
            "db_write_engagement": False,
            "db_read_knowledge": True,
            "db_write_knowledge": False,
            "fs_read_vault": False,
            "fs_write_vault": False,
            "allowed_tools": ["subfinder"],
            "llm_budget_usd": 5.0,
            "llm_provider_allowlist": ["anthropic"],
        },
        depends_on=[],
        provenance="native",
        llm_config={"mode": "specialized"},
        config_schema={},
        status="active",
        is_native=True,
    )


@pytest.fixture
def mock_agent_registry(agent_spec):
    registry = AsyncMock(spec=AgentRegistryService)
    registry.get_latest_active = AsyncMock(return_value=agent_spec)
    return registry


@pytest.fixture
def mock_agent_task_gate():
    gate = AsyncMock(spec=AgentTaskGate)
    gate.authorize = AsyncMock(return_value=AgentPermissions())
    gate.prepare_worker_args = AsyncMock(return_value={"module": "test", "permissions": {}})
    return gate


@pytest.fixture
def mock_event_bus():
    bus = AsyncMock(spec=EventBus)
    bus.publish_task_started = AsyncMock(return_value=True)
    bus.publish_task_result = AsyncMock(return_value=True)
    return bus


@pytest.fixture
def mock_session():
    session = AsyncMock()
    session.get = AsyncMock(return_value=MagicMock(
        id=uuid.uuid4(), mode="pentest", current_phase="recon"
    ))
    session.execute = AsyncMock(return_value=MockExecuteResult())
    session.commit = AsyncMock()
    session.flush = AsyncMock()
    session.add = MagicMock()
    return session


async def test_phase_runner_agent_task_path(
    mock_session, sample_modules, mock_agent_registry,
    mock_agent_task_gate, mock_event_bus
):
    """Test PhaseRunner executes modules via AgentTask when all components provided."""
    engagement_id = uuid.uuid4()

    mock_engagement = MagicMock(
        id=engagement_id, mode="pentest", current_phase="recon"
    )
    mock_session.get.return_value = mock_engagement

    adapter = InMemoryAdapter()

    # Inject custom get_agent_result to return a successful AgentResult
    async def custom_get_agent_result(task_id, *, timeout_seconds=None):
        return AgentResult(
            task_id=task_id,
            agent_id="recon",
            engagement_id=engagement_id,
            status=AgentResultStatus.DONE,
            output={"module": "test"},
            assets_created=[],
            findings_created=[],
            hypotheses=[],
            confidence=1.0,
            duration_ms=1,
        )
    adapter.get_agent_result = custom_get_agent_result

    phase_runner = PhaseRunner(
        mock_session,
        adapter,
        MagicMock(spec=ModuleRegistryService),
        agent_registry=mock_agent_registry,
        agent_task_gate=mock_agent_task_gate,
        event_bus=mock_event_bus,
        # S5/R1 : mécanique AgentTask simulée sur modules réseau —
        # cycle explicitement déclaré pour ce runner de test.
        egress_policy_cycle_available=True, egress_lease=_lease(),
    )
    phase_runner._session = mock_session
    phase_runner._registry.load_all = AsyncMock(return_value=sample_modules)
    phase_runner._registry.filter_by_mode = MagicMock(return_value=sample_modules)
    phase_runner._registry.filter_enabled_for_engagement = MagicMock(return_value=sample_modules)
    phase_runner._registry.resolve_order = MagicMock(
        return_value=["recon.m01_osint", "recon.m02_subdomains"]
    )
    phase_runner._registry._cache = {m.id: m for m in sample_modules}
    phase_runner._get_engagement_module_overrides = AsyncMock(return_value={})
    phase_runner._check_human_checkpoint = AsyncMock(return_value=None)
    phase_runner._create_auto_checkpoint = AsyncMock(return_value=MagicMock())

    result = await phase_runner.run_phase(
        engagement_id=engagement_id,
        phase_name="recon",
        mode="pentest",
        methodology_version="2026.08",
    )

    assert result.status == "completed"
    assert result.completed_modules == ["recon.m01_osint", "recon.m02_subdomains"]
    assert result.failed_module is None

    # Verify AgentRegistry was called to resolve agent
    mock_agent_registry.get_latest_active.assert_called_with("recon")

    # Verify AgentTaskGate authorized/prepared each module exactly once
    mock_agent_task_gate.authorize.assert_not_called()
    assert mock_agent_task_gate.prepare_worker_args.call_count == 2

    # Verify EventBus published task.started and task.completed for each module
    assert mock_event_bus.publish_task_started.call_count == 2
    assert mock_event_bus.publish_task_result.call_count == 2


async def test_phase_runner_agent_task_failure(
    mock_session, sample_modules, mock_agent_registry,
    mock_agent_task_gate, mock_event_bus
):
    """Test PhaseRunner handles AgentTask failure correctly (returns failed status)."""
    engagement_id = uuid.uuid4()

    mock_engagement = MagicMock(
        id=engagement_id, mode="pentest", current_phase="recon"
    )
    mock_session.get.return_value = mock_engagement

    adapter = InMemoryAdapter()

    # Inject custom get_agent_result to return a failed AgentResult
    async def custom_get_agent_result(task_id, *, timeout_seconds=None):
        return AgentResult(
            task_id=task_id,
            agent_id="recon",
            engagement_id=engagement_id,
            status=AgentResultStatus.FAILED,
            output={},
            errors=["Module execution failed"],
            duration_ms=1,
        )
    adapter.get_agent_result = custom_get_agent_result

    phase_runner = PhaseRunner(
        mock_session,
        adapter,
        MagicMock(spec=ModuleRegistryService),
        agent_registry=mock_agent_registry,
        agent_task_gate=mock_agent_task_gate,
        event_bus=mock_event_bus,
        # S5/R1 : mécanique AgentTask simulée sur modules réseau —
        # cycle explicitement déclaré pour ce runner de test.
        egress_policy_cycle_available=True, egress_lease=_lease(),
    )
    phase_runner._session = mock_session
    phase_runner._registry.load_all = AsyncMock(return_value=sample_modules)
    phase_runner._registry.filter_by_mode = MagicMock(return_value=sample_modules)
    phase_runner._registry.filter_enabled_for_engagement = MagicMock(return_value=sample_modules)
    phase_runner._registry.resolve_order = MagicMock(
        return_value=["recon.m01_osint", "recon.m02_subdomains"]
    )
    phase_runner._registry._cache = {m.id: m for m in sample_modules}
    phase_runner._get_engagement_module_overrides = AsyncMock(return_value={})
    phase_runner._check_human_checkpoint = AsyncMock(return_value=None)
    phase_runner._create_auto_checkpoint = AsyncMock(return_value=MagicMock())

    result = await phase_runner.run_phase(
        engagement_id=engagement_id,
        phase_name="recon",
        mode="pentest",
        methodology_version="2026.08",
    )

    # PhaseRunner catches the failure and returns failed status
    assert result.status == "failed"
    assert result.failed_module == "recon.m01_osint"
    assert "Module execution failed" in result.error

    # Verify EventBus published task.failed (via publish_task_result)
    mock_event_bus.publish_task_result.assert_called()
