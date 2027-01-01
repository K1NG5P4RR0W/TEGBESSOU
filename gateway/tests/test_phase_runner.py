"""Tests pour PhaseRunner (P1b.2) - utilisant des mocks complets."""

import uuid
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.execution.inmemory_adapter import InMemoryAdapter
from app.execution.module_registry import ModuleSpec
from app.execution.phase_runner import (
    PhaseRunner,
    PhaseRunnerError,
)
from app.models.tables import Checkpoint, Engagement, PhaseExecution
from app.security.egress_lock import LockLease


def _lease() -> LockLease:
    # DEC-013 : module réseau sous cycle simulé => bail pré-acquis requis.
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


class SimpleCheckpoint:
    def __init__(self):
        self.id = uuid.uuid4()
        self.status = "pending"
        self.phase_execution_id = uuid.uuid4()
        self.workflow_execution_id = None


async def test_run_phase_no_modules():
    """Phase sans modules -> completed immédiatement."""
    engagement_id = uuid.uuid4()

    mock_engagement = MagicMock(
        id=engagement_id, mode="pentest", current_phase="recon"
    )

    session = AsyncMock()
    session.get = AsyncMock(return_value=mock_engagement)
    session.execute = AsyncMock(return_value=MockExecuteResult())
    session.commit = AsyncMock()
    session.flush = AsyncMock()
    session.add = MagicMock()

    phase_runner = PhaseRunner(session, InMemoryAdapter(), MagicMock())
    phase_runner._registry.load_all = AsyncMock(return_value=[])
    phase_runner._registry.filter_by_mode = MagicMock(return_value=[])
    phase_runner._registry.filter_enabled_for_engagement = MagicMock(return_value=[])

    result = await phase_runner.run_phase(
        engagement_id=engagement_id,
        phase_name="recon",
        mode="pentest",
    )

    assert result.status == "completed"
    assert result.completed_modules == []


async def test_run_phase_success():
    engagement_id = uuid.uuid4()

    mock_engagement = MagicMock(
        id=engagement_id, mode="pentest", current_phase="recon"
    )

    session = AsyncMock()
    session.get = AsyncMock(return_value=mock_engagement)
    session.execute = AsyncMock(return_value=MockExecuteResult())
    session.commit = AsyncMock()
    session.flush = AsyncMock()
    session.add = MagicMock()

    sample_modules = [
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
                "llm_step": True,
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

    phase_runner = PhaseRunner(
        AsyncMock(), InMemoryAdapter(), MagicMock(), allow_legacy_jobspec=True
    )
    phase_runner._session = session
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
    phase_runner._execute_module = AsyncMock(return_value=None)

    result = await phase_runner.run_phase(
        engagement_id=engagement_id,
        phase_name="recon",
        mode="pentest",
        methodology_version="2026.08",
    )

    assert result.status == "completed"
    assert result.completed_modules == ["recon.m01_osint", "recon.m02_subdomains"]
    assert result.failed_module is None


async def test_run_phase_checkpoint_required():
    """Levée CheckpointRequiredError si checkpoint humain requis."""
    engagement_id = uuid.uuid4()

    class MockExecuteResult:
        def scalar_one_or_none(self):
            return None

        def scalars(self):
            class MockScalars:
                def all(self):
                    return []
            return MockScalars()

    sample_modules = [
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
                "llm_step": True,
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

    mock_engagement = MagicMock(
        id=engagement_id, mode="pentest", current_phase="recon"
    )

    session = AsyncMock()
    session.get = AsyncMock(return_value=mock_engagement)
    session.execute = AsyncMock(return_value=MockExecuteResult())
    session.commit = AsyncMock()
    session.flush = AsyncMock()
    session.add = MagicMock()

    phase_runner = PhaseRunner(
        AsyncMock(), InMemoryAdapter(), MagicMock(), allow_legacy_jobspec=True
    )
    phase_runner._session = session
    phase_runner._registry.load_all = AsyncMock(return_value=sample_modules)
    phase_runner._registry.filter_by_mode = MagicMock(return_value=sample_modules)
    phase_runner._registry.filter_enabled_for_engagement = MagicMock(return_value=sample_modules)
    phase_runner._registry.resolve_order = MagicMock(
        return_value=["recon.m01_osint", "recon.m02_subdomains"]
    )
    phase_runner._registry._cache = {m.id: m for m in sample_modules}
    phase_runner._get_engagement_module_overrides = AsyncMock(return_value={})

    checkpoint_obj = MagicMock()
    checkpoint_obj.id = uuid.uuid4()
    checkpoint_obj.status = "pending"
    checkpoint_obj.phase_execution_id = uuid.uuid4()
    checkpoint_obj.workflow_execution_id = None
    phase_runner._check_human_checkpoint = AsyncMock(return_value=MagicMock(id=uuid.uuid4()))

    engagement_id = uuid.uuid4()
    with pytest.raises(Exception) as exc_info:
        await phase_runner.run_phase(
            engagement_id=engagement_id,
            phase_name="recon",
            mode="pentest",
        )

    err = str(exc_info.value).lower()
    assert "checkpoint" in err or "CheckpointRequiredError" in str(type(exc_info.value))


async def test_approve_checkpoint_and_continue():
    checkpoint_id = uuid.uuid4()
    engagement_id = uuid.uuid4()
    validator_id = uuid.uuid4()

    checkpoint = MagicMock()
    checkpoint.id = checkpoint_id
    checkpoint.status = "pending"
    checkpoint.phase_execution_id = uuid.uuid4()
    checkpoint.workflow_execution_id = None

    pe = MagicMock()
    pe.status = "paused"

    engagement = MagicMock()
    engagement.id = engagement_id
    engagement.mode = "pentest"
    engagement.current_phase = "recon"

    mock_session = MagicMock()
    mock_session.get = AsyncMock(side_effect=lambda cls, id: {
        Checkpoint: checkpoint,
        Engagement: MagicMock(id=engagement_id, mode="pentest", current_phase="recon"),
        PhaseExecution: MagicMock(status="paused"),
    }.get(cls))
    mock_session.commit = AsyncMock()
    mock_session.flush = AsyncMock()

    phase_runner = PhaseRunner(
        MagicMock(), InMemoryAdapter(), MagicMock(), allow_legacy_jobspec=True
    )
    phase_runner._session = mock_session

    phase_runner.run_phase = AsyncMock(return_value=MagicMock(
        status="completed",
        completed_modules=["recon.m01_osint"],
        failed_module=None,
        error=None,
    ))

    result = await phase_runner.approve_checkpoint_and_continue(
        engagement_id=engagement_id,
        checkpoint_id=checkpoint_id,
        validator_id=validator_id,
        approved=True,
    )

    assert result.status == "completed"
    assert checkpoint.status == "approved"
    assert checkpoint.validated_at is not None
    assert checkpoint.validator_id == validator_id


async def test_reject_checkpoint():
    checkpoint_id = uuid.uuid4()
    engagement_id = uuid.uuid4()

    checkpoint = MagicMock()
    checkpoint.id = checkpoint_id
    checkpoint.status = "pending"
    checkpoint.phase_execution_id = uuid.uuid4()
    checkpoint.workflow_execution_id = None

    pe = MagicMock()
    pe.status = "paused"

    mock_session = MagicMock()
    mock_session.get = AsyncMock(side_effect=lambda cls, id: {
        Checkpoint: checkpoint,
        PhaseExecution: MagicMock(status="paused"),
    }.get(cls))
    mock_session.commit = AsyncMock()
    mock_session.flush = AsyncMock()

    phase_runner = PhaseRunner(
        MagicMock(), InMemoryAdapter(), MagicMock(), allow_legacy_jobspec=True
    )
    phase_runner._session = mock_session

    with pytest.raises(Exception, match="rejet|rejected"):
        await phase_runner.approve_checkpoint_and_continue(
            engagement_id=engagement_id,
            checkpoint_id=checkpoint_id,
            validator_id=uuid.uuid4(),
            approved=False,
        )

    assert checkpoint.status == "rejected"


async def test_phase_runner_execute_module_calls_adapter():
    module = ModuleSpec(
        id="test.module", agent="recon", title="Test", ordering=1,
        version="1.0", status="active", enabled_by_default=True,
        config_json={"tools": ["subfinder", "httpx"], "depends_on": []},
    )

    adapter = InMemoryAdapter()
    # S5/R1 : exécution simulée d'outils réseau — cycle explicitement
    # déclaré disponible pour ce runner de test (le défaut production
    # refuse tout module réseau au point d'exécution).
    phase_runner = PhaseRunner(
        MagicMock(),
        adapter,
        MagicMock(),
        allow_legacy_jobspec=True,
        egress_policy_cycle_available=True, egress_lease=_lease(),
    )
    phase_runner._adapter.enqueue = AsyncMock(return_value=uuid.uuid4())
    phase_runner._adapter.get_result = AsyncMock(return_value=MagicMock(status="done"))

    await phase_runner._execute_module(
        engagement_id=uuid.uuid4(),
        phase_name="recon",
        module=module,
        workflow_execution_id=uuid.uuid4(),
    )

    assert phase_runner._adapter.enqueue.call_count == 2
    assert phase_runner._adapter.get_result.call_count == 2


async def test_phase_runner_execute_module_fails_on_tool_error():
    module = ModuleSpec(
        id="test.module", agent="recon", title="Test", ordering=1,
        version="1.0", status="active", enabled_by_default=True,
        config_json={"tools": ["subfinder"], "depends_on": []},
    )

    adapter = InMemoryAdapter()
    phase_runner = PhaseRunner(
        MagicMock(),
        adapter,
        MagicMock(),
        allow_legacy_jobspec=True,
        egress_policy_cycle_available=True, egress_lease=_lease(),
    )
    phase_runner._adapter.enqueue = AsyncMock(return_value=uuid.uuid4())
    phase_runner._adapter.get_result = AsyncMock(
        return_value=MagicMock(status="failed", error="tool error")
    )

    with pytest.raises(PhaseRunnerError, match="échoué|failed"):
        await phase_runner._execute_module(
            engagement_id=uuid.uuid4(),
            phase_name="recon",
            module=module,
            workflow_execution_id=uuid.uuid4(),
        )
