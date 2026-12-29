"""Tests pour WorkflowEngine (P1b.2 / P1b.3)."""

import uuid
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from pydantic import ValidationError

from app.execution.inmemory_adapter import InMemoryAdapter
from app.execution.module_registry import ModuleRegistryService
from app.execution.phase_runner import PhaseRunner
from app.execution.workflow_engine import (
    WorkflowConfig,
    WorkflowEngine,
    WorkflowModuleConfig,
    WorkflowPhaseConfig,
    WorkflowRunResult,
)


@pytest.fixture
def mock_session():
    return AsyncMock()


@pytest.fixture
def adapter():
    return InMemoryAdapter()


@pytest.fixture
def module_registry():
    return MagicMock(spec=ModuleRegistryService)


@pytest.fixture
def phase_runner(mock_session, adapter, module_registry):
    return PhaseRunner(AsyncMock(), AsyncMock(), module_registry)


@pytest.fixture
def workflow_engine(mock_session, adapter, module_registry, phase_runner):
    return WorkflowEngine(
        mock_session,
        AsyncMock(),
        module_registry,
        phase_runner,
        workflows_dir=Path("orchestrator/flows"),
    )


@pytest.fixture
def sample_workflow_config():
    return WorkflowConfig(
        version="2026.08",
        phases=[
            WorkflowPhaseConfig(
                name="recon",
                modules=[
                    WorkflowModuleConfig(id="recon.m01_osint", checkpoint=True),
                    WorkflowModuleConfig(id="recon.m02_subdomains", depends_on=["recon.m01_osint"]),
                ],
            ),
            WorkflowPhaseConfig(
                name="scan",
                modules=[
                    WorkflowModuleConfig(id="scan.m01_nuclei", depends_on=["recon.m02_subdomains"]),
                ],
            ),
        ],
        metadata={"title": "Reconnaissance"},
    )


async def test_load_workflow_success(workflow_engine, sample_workflow_config, tmp_path):
    """Chargement réussi d'un workflow YAML valide."""
    workflow_dir = tmp_path / "flows"
    workflow_dir.mkdir()
    workflow_file = workflow_dir / "recon.yaml"
    workflow_file.write_text("""
version: "2026.08"
phases:
  - name: "recon"
    modules:
      - id: "recon.m01_osint"
        checkpoint: true
      - id: "recon.m02_subdomains"
        depends_on: ["recon.m01_osint"]
""", encoding="utf-8")

    engine = WorkflowEngine(
        AsyncMock(),
        AsyncMock(),
        MagicMock(),
        MagicMock(),
        workflows_dir=workflow_dir,
    )

    config = await engine.load_workflow("recon")
    assert isinstance(config, WorkflowConfig)
    assert config.version == "2026.08"
    assert len(config.phases) == 1
    assert config.phases[0].name == "recon"
    assert len(config.phases[0].modules) == 2


async def test_load_workflow_not_found(workflow_engine):
    """Erreur si fichier workflow introuvable."""
    with pytest.raises(Exception) as exc_info:
        await workflow_engine.load_workflow("nonexistent")
    assert "introuvable" in str(exc_info.value).lower()


async def test_load_workflow_invalid_yaml(workflow_engine, tmp_path):
    """Erreur si YAML invalide."""
    workflow_dir = tmp_path / "flows"
    workflow_dir.mkdir()
    workflow_file = workflow_dir / "bad.yaml"
    workflow_file.write_text("invalid: yaml: [", encoding="utf-8")

    engine = WorkflowEngine(
        AsyncMock(),
        AsyncMock(),
        MagicMock(),
        MagicMock(),
        workflows_dir=workflow_dir,
    )

    with pytest.raises(Exception) as exc_info:
        await engine.load_workflow("bad")
    assert "invalide" in str(exc_info.value).lower() or "yaml" in str(exc_info.value).lower()


async def test_load_workflow_invalid_schema(workflow_engine, tmp_path):
    """Erreur si schéma invalide (champ manquant)."""
    workflow_dir = tmp_path / "flows"
    workflow_dir.mkdir()
    workflow_file = workflow_dir / "invalid.yaml"
    workflow_file.write_text("""
version: "2026.08"
phases:
  - name: "recon"
    modules:
      - id: ""  # id vide -> invalide
""", encoding="utf-8")

    engine = WorkflowEngine(
        AsyncMock(),
        AsyncMock(),
        MagicMock(),
        MagicMock(),
        workflows_dir=workflow_dir,
    )

    with pytest.raises(Exception) as exc_info:
        await engine.load_workflow("invalid")
    assert "invalide" in str(exc_info.value).lower()


async def test_execute_workflow_creates_workflow_execution(
    workflow_engine, mock_session, sample_workflow_config
):
    """execute_workflow crée WorkflowExecution et exécute les phases."""
    engagement = MagicMock()
    engagement.id = uuid.uuid4()
    engagement.mode = "pentest"

    mock_session.get.return_value = engagement

    # Mock load_workflow
    workflow_engine.load_workflow = AsyncMock(return_value=sample_workflow_config)

    # Mock phase_runner.run_phase
    mock_result = MagicMock()
    mock_result.status = "completed"
    mock_result.completed_modules = ["recon.m01_osint", "recon.m02_subdomains"]
    mock_result.failed_module = None
    mock_result.error = None
    workflow_engine._phase_runner.run_phase = AsyncMock(return_value=mock_result)

    # Mock checkpoints
    workflow_engine._check_phase_checkpoint = AsyncMock(return_value=None)
    workflow_engine._create_phase_checkpoint = AsyncMock(return_value=MagicMock())

    result = await workflow_engine.execute_workflow(
        engagement_id=engagement.id,
        workflow_id="recon",
        methodology_version="2026.08",
    )

    assert isinstance(result, WorkflowRunResult)
    assert result.status == "completed"
    assert "recon" in result.completed_phases
    assert workflow_engine._phase_runner.run_phase.called


async def test_execute_workflow_stops_on_failed_phase(
    workflow_engine, mock_session, sample_workflow_config
):
    """Arrêt sur phase échouée."""
    engagement = MagicMock()
    engagement.id = uuid.uuid4()
    engagement.mode = "pentest"
    mock_session.get.return_value = engagement

    workflow_engine.load_workflow = AsyncMock(return_value=sample_workflow_config)

    # Premier phase OK, deuxième FAILED
    call_count = 0

    async def mock_run_phase(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return MagicMock(
                status="completed",
                completed_modules=["m1"],
                failed_module=None,
                error=None,
            )
        return MagicMock(
            status="failed",
            completed_modules=[],
            failed_module="m2",
            error="phase failed",
        )

    workflow_engine._phase_runner.run_phase = mock_run_phase
    workflow_engine._check_phase_checkpoint = AsyncMock(return_value=None)
    workflow_engine._create_phase_checkpoint = AsyncMock(return_value=MagicMock())

    result = await workflow_engine.execute_workflow(
        engagement_id=engagement.id,
        workflow_id="recon",
    )

    assert result.status == "failed"
    assert result.failed_phase == "scan"  # deuxième phase (scan) qui échoue
    assert "failed" in result.error.lower()


async def test_resume_from_checkpoint_approved(workflow_engine, mock_session):
    """Reprise après checkpoint approuvé."""
    checkpoint_id = uuid.uuid4()
    engagement_id = uuid.uuid4()

    checkpoint = MagicMock()
    checkpoint.id = checkpoint_id
    checkpoint.status = "pending"
    checkpoint.workflow_execution_id = uuid.uuid4()

    mock_engagement = MagicMock()
    mock_engagement.id = engagement_id
    mock_engagement.mode = "pentest"
    mock_engagement.current_phase = "recon"

    mock_session.get = AsyncMock(
        side_effect=lambda cls, id: {
            checkpoint_id: checkpoint,
            engagement_id: MagicMock(
                id=engagement_id, mode="pentest", current_phase="recon"
            ),
            # WorkflowExecution lookup might use a different ID
        }.get(id))

    workflow_engine.execute_workflow = AsyncMock(
        return_value=MagicMock(
            status="completed",
            completed_phases=["recon"],
        )
    )

    result = await workflow_engine.resume_from_checkpoint(
        engagement_id=engagement_id,
        checkpoint_id=checkpoint_id,
        approved=True,
    )

    assert checkpoint.status == "approved"
    assert checkpoint.validated_at is not None
    assert result.status == "completed"


async def test_resume_from_checkpoint_rejected(workflow_engine, mock_session):
    """Rejet du checkpoint -> workflow failed."""
    checkpoint_id = uuid.uuid4()
    engagement_id = uuid.uuid4()

    checkpoint = MagicMock()
    checkpoint.id = checkpoint_id
    checkpoint.status = "pending"
    checkpoint.workflow_execution_id = uuid.uuid4()

    workflow_exec = MagicMock()
    workflow_exec.status = "paused"

    mock_session.get.side_effect = lambda cls, id: {
        checkpoint_id: checkpoint,
        checkpoint.workflow_execution_id: workflow_exec,
    }.get(id, None)

    with pytest.raises(Exception, match="rejet"):
        await workflow_engine.resume_from_checkpoint(
            engagement_id=engagement_id,
            checkpoint_id=checkpoint_id,
            approved=False,
        )

    assert checkpoint.status == "rejected"
    assert workflow_exec.status == "failed"
    assert "rejet" in workflow_exec.error.lower()


async def test_workflow_config_validation():
    """Validation du modèle Pydantic WorkflowConfig."""
    # Config valide
    config = WorkflowConfig(
        version="1.0",
        phases=[
            WorkflowPhaseConfig(
                name="recon",
                modules=[
                    WorkflowModuleConfig(id="m1"),
                    WorkflowModuleConfig(id="m2", depends_on=["m1"]),
                ],
            ),
        ],
    )
    assert config.version == "1.0"
    assert len(config.phases) == 1

    # Module avec id vide -> invalide
    with pytest.raises(ValidationError):
        WorkflowModuleConfig(id="")

    # Phase sans modules -> valide (liste vide)
    phase = WorkflowPhaseConfig(name="test", modules=[])
    assert phase.modules == []
