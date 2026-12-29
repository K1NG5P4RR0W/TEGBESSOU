"""Workflow Engine — exécution de workflows déclaratifs YAML (P1b.2 / P1b.3).

Charge un workflow YAML versionné, valide le schéma, exécute les modules
dans l'ordre en respectant depends_on, émet des événements, gère la reprise.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.execution.adapter import ExecutionAdapter
from app.execution.module_registry import ModuleRegistryService
from app.execution.phase_runner import PhaseRunner
from app.models.tables import (
    Checkpoint,
    Engagement,
    WorkflowExecution,
)


class WorkflowEngineError(Exception):
    pass


class WorkflowValidationError(WorkflowEngineError):
    pass


class WorkflowNotFoundError(WorkflowEngineError):
    pass


# --- Schémas Pydantic pour la validation YAML ---

class WorkflowModuleConfig(BaseModel):
    id: str = Field(min_length=1)
    args: dict[str, Any] = Field(default_factory=dict)
    depends_on: list[str] = Field(default_factory=list)
    checkpoint: bool = False  # checkpoint humain après ce module
    enabled: bool = True


class WorkflowPhaseConfig(BaseModel):
    name: str = Field(min_length=1)
    modules: list[WorkflowModuleConfig]


class WorkflowConfig(BaseModel):
    version: str = Field(min_length=1)
    phases: list[WorkflowPhaseConfig]
    metadata: dict[str, Any] = Field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class WorkflowRunResult:
    workflow_execution_id: uuid.UUID
    status: str
    completed_phases: list[str]
    failed_phase: str | None
    error: str | None


class WorkflowEngine:
    """Moteur d'exécution des workflows déclaratifs.

    - Charge un workflow YAML (ex: workflows/recon.yaml)
    - Valide le schéma (WorkflowConfig)
    - Exécute les phases/modules via PhaseRunner
    - Gère les checkpoints humains et automatiques
    - Persiste l'état dans WorkflowExecution / PhaseExecution / Checkpoint
    """

    def __init__(
        self,
        session: AsyncSession,
        adapter: ExecutionAdapter,
        module_registry: ModuleRegistryService,
        phase_runner: PhaseRunner,
        workflows_dir: Path | None = None,
    ) -> None:
        self._session = session
        self._adapter = adapter
        self._registry = module_registry
        self._phase_runner = phase_runner
        self._workflows_dir = workflows_dir or Path("orchestrator/flows")

    async def load_workflow(self, workflow_id: str) -> WorkflowConfig:
        """Charge et valide un workflow depuis un fichier YAML."""
        path = self._workflows_dir / f"{workflow_id}.yaml"
        if not path.exists():
            raise WorkflowNotFoundError(f"Workflow {workflow_id!r} introuvable: {path}")

        try:
            content = path.read_text(encoding="utf-8")
            data = yaml.safe_load(content)
            return WorkflowConfig.model_validate(data)
        except ValidationError as e:
            raise WorkflowValidationError(f"Workflow {workflow_id} invalide: {e}") from e
        except yaml.YAMLError as e:
            raise WorkflowValidationError(f"YAML invalide pour {workflow_id}: {e}") from e

    async def execute_workflow(
        self,
        engagement_id: uuid.UUID,
        workflow_id: str,
        *,
        methodology_version: str | None = None,
    ) -> WorkflowRunResult:
        """Exécute un workflow complet pour un engagement."""
        workflow = await self.load_workflow(workflow_id)

        # Créer WorkflowExecution
        workflow_exec = WorkflowExecution(
            engagement_id=engagement_id,
            workflow_id=workflow_id,
            version=workflow.version,
            status="running",
            context={"phases": [p.name for p in workflow.phases]},
            started_at=datetime.now(UTC),
        )
        self._session.add(workflow_exec)
        await self._session.flush()

        completed_phases = []
        failed_phase = None
        error = None

        for phase in workflow.phases:
            # Mettre à jour le workflow
            workflow_exec.current_module = phase.name
            await self._session.flush()

            # Vérifier checkpoint humain avant phase (si configuré)
            checkpoint = await self._check_phase_checkpoint(
                engagement_id, workflow_exec.id, phase.name
            )
            if checkpoint:
                workflow_exec.status = "paused"
                await self._session.commit()
                # Pour l'instant, on lève une erreur - l'appelant doit gérer le checkpoint
                raise WorkflowEngineError(f"Checkpoint humain requis avant phase {phase.name}")

            # Exécuter la phase via PhaseRunner
            try:
                result = await self._phase_runner.run_phase(
                    engagement_id=engagement_id,
                    phase_name=phase.name,
                    mode="pentest",  # TODO: récupérer depuis engagement
                    methodology_version=methodology_version,
                )
                completed_phases.append(phase.name)
                if result.status == "failed":
                    failed_phase = phase.name
                    error = result.error
                    break
            except Exception as e:
                failed_phase = phase.name
                error = str(e)
                break

            # Checkpoint auto après phase
            await self._create_phase_checkpoint(engagement_id, workflow_exec.id, phase.name)

        # Finaliser
        if failed_phase:
            workflow_exec.status = "failed"
            workflow_exec.error = error
            workflow_exec.failed_module = failed_phase
        else:
            workflow_exec.status = "completed"

        workflow_exec.completed_at = datetime.now(UTC)
        await self._session.commit()

        return WorkflowRunResult(
            workflow_execution_id=workflow_exec.id,
            status=workflow_exec.status,
            completed_phases=completed_phases,
            failed_phase=failed_phase,
            error=error,
        )

    async def resume_from_checkpoint(
        self,
        engagement_id: uuid.UUID,
        checkpoint_id: uuid.UUID,
        approved: bool,
    ) -> WorkflowRunResult:
        """Reprend l'exécution après un checkpoint humain."""
        checkpoint = await self._session.get(Checkpoint, checkpoint_id)
        if checkpoint is None:
            raise WorkflowEngineError(f"Checkpoint {checkpoint_id} introuvable")

        if checkpoint.status != "pending":
            raise WorkflowEngineError(f"Checkpoint déjà traité: {checkpoint.status}")

        if approved:
            checkpoint.status = "approved"
            checkpoint.validated_at = datetime.now(UTC)
        else:
            checkpoint.status = "rejected"
            checkpoint.validated_at = datetime.now(UTC)
            if checkpoint.workflow_execution_id:
                we = await self._session.get(WorkflowExecution, checkpoint.workflow_execution_id)
                if we:
                    we.status = "failed"
                    we.error = "Checkpoint humain rejeté"
                    we.completed_at = datetime.now(UTC)
            await self._session.commit()
            raise WorkflowEngineError("Checkpoint rejeté")

        # Relancer le workflow depuis le checkpoint
        if checkpoint.workflow_execution_id:
            we = await self._session.get(WorkflowExecution, checkpoint.workflow_execution_id)
            if we:
                we.status = "running"
                await self._session.flush()

        # Pour simplifier, on relance execute_workflow qui reprendra
        # les phases/modules déjà faits (grâce à completed_modules)
        engagement = await self._session.get(Engagement, engagement_id)
        if engagement is None:
            raise WorkflowEngineError("Engagement introuvable")

        # TODO: implémenter la reprise réelle à partir du checkpoint
        # Pour P1b.2, on relance depuis le début (les completed_modules éviteront les doublons)
        return await self.execute_workflow(
            engagement_id=engagement_id,
            workflow_id="recon",  # TODO: récupérer depuis checkpoint
            methodology_version="2026.08",
        )

    async def _check_phase_checkpoint(
        self,
        engagement_id: uuid.UUID,
        workflow_exec_id: uuid.UUID,
        phase_name: str,
    ) -> Checkpoint | None:
        """Vérifie si un checkpoint humain est requis pour cette phase."""
        stmt = select(Checkpoint).where(
            Checkpoint.engagement_id == engagement_id,
            Checkpoint.workflow_execution_id == workflow_exec_id,
            Checkpoint.module_id == phase_name,
            Checkpoint.kind == "human",
        )
        result = await self._session.execute(stmt)
        existing = result.scalar_one_or_none()
        if existing and existing.status == "pending":
            return existing
        return None

    async def _create_phase_checkpoint(
        self,
        engagement_id: uuid.UUID,
        workflow_exec_id: uuid.UUID,
        phase_name: str,
    ) -> Checkpoint:
        checkpoint = Checkpoint(
            engagement_id=engagement_id,
            workflow_execution_id=workflow_exec_id,
            kind="auto",
            module_id=phase_name,
            status="approved",
            validated_at=datetime.now(UTC),
            context={"reason": "phase_completed"},
        )
        self._session.add(checkpoint)
        await self._session.flush()
        return checkpoint
