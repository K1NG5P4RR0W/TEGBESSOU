"""Double en mémoire de l'adaptateur d'exécution — pour tests uniquement.

Implémente `ExecutionAdapter` sans aucune dépendance externe (Redis, arq).
Comportement déterministe, adapté aux tests de contrat et d'intégration
des modules/workflows qui ne doivent pas dépendre d'arq.

États du job (machine à états) :
    queued -> running -> done | failed | killed

États de la tâche agent (machine à états) :
    queued -> running -> done | failed | partial | killed

Transitions :
- enqueue()/enqueue_agent_task() : créé en "queued", retourne ID
- get_result()/get_agent_result() : attend la fin (simulée), passe à "running" puis état final
- cancel()/cancel_agent_task() : queued/running -> killed ; done/failed/
  killed -> inchangé (retourne False)
- health_check() : toujours True (pas de dépendance externe)
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass, field
from typing import Any

from app.agents.contracts import AgentResult, AgentResultStatus, AgentTask
from app.execution.adapter import (
    AdapterUnavailableError,
    AgentTaskNotFoundError,
    AgentTaskTimeoutError,
    ExecutionAdapter,
    JobNotFoundError,
    JobResult,
    JobSpec,
    JobTimeoutError,
)


@dataclass(slots=True)
class _JobState:
    """État interne d'un job (outil) en mémoire."""
    spec: JobSpec
    status: str = "queued"  # queued, running, done, failed, killed
    result: JobResult | None = None
    _done_event: asyncio.Event = field(default_factory=asyncio.Event, init=False)


@dataclass(slots=True)
class _AgentTaskState:
    """État interne d'une tâche agent en mémoire."""
    task: AgentTask
    status: str = "queued"  # queued, running, done, failed, partial, killed
    result: AgentResult | None = None
    _done_event: asyncio.Event = field(default_factory=asyncio.Event, init=False)


class InMemoryAdapter(ExecutionAdapter):
    """Adaptateur d'exécution en mémoire pour les tests.

    Caractéristiques :
    - Aucun I/O réseau, aucune dépendance externe.
    - Comportement déterministe : `get_result` / `get_agent_result` simulent l'exécution immédiate.
    - Thread-safe pour un usage asyncio (un event loop).
    - Ne persiste rien : les jobs/tâches sont perdus à la destruction de l'instance.

    Usage typique (JobSpec) :
        adapter = InMemoryAdapter()
        job_id = await adapter.enqueue(JobSpec(...))
        result = await adapter.get_result(job_id)
        assert result.status == "done"

    Usage typique (AgentTask) :
        adapter = InMemoryAdapter()
        task_id = await adapter.enqueue_agent_task(AgentTask(...))
        result = await adapter.get_agent_result(task_id)
        assert result.status == AgentResultStatus.DONE
    """

    def __init__(self) -> None:
        self._jobs: dict[uuid.UUID, _JobState] = {}
        self._agent_tasks: dict[uuid.UUID, _AgentTaskState] = {}
        self._agent_contexts: dict[str, Any] = {}  # key: context_ref
        self._healthy: bool = True

    # --- JobSpec (outils) ---

    async def enqueue(self, spec: JobSpec) -> uuid.UUID:
        if not self._healthy:
            raise AdapterUnavailableError("InMemoryAdapter marqué unhealthy")
        if spec.timeout_seconds <= 0:
            raise ValueError("timeout_seconds doit être > 0")
        if not spec.module or not spec.tool or not spec.target:
            raise ValueError("module, tool, target sont requis")

        job_id = uuid.uuid4()
        self._jobs[job_id] = _JobState(spec=spec)
        return job_id

    async def get_result(
        self,
        job_id: uuid.UUID,
        *,
        timeout_seconds: float | None = None,
    ) -> JobResult:
        if not self._healthy:
            raise AdapterUnavailableError("InMemoryAdapter marqué unhealthy")

        job = self._jobs.get(job_id)
        if job is None:
            raise JobNotFoundError(f"Job {job_id} introuvable")

        # Déjà terminé -> retourner le résultat (idempotent)
        if job.status in ("done", "failed", "killed"):
            if job.result is None:
                raise JobTimeoutError("Job terminé sans résultat")
            return job.result

        # Job en cours sans résultat (injecté manuellement) -> attendre l'event
        if job.status == "running" and job.result is None:
            try:
                await asyncio.wait_for(job._done_event.wait(), timeout=timeout_seconds)
            except TimeoutError as exc:
                raise JobTimeoutError(
                    f"Timeout caller dépassé ({timeout_seconds}s) pour job {job_id}"
                ) from exc
            if job.result is None:
                raise JobTimeoutError("Job terminé sans résultat")
            return job.result

        # Transition queued -> running (flux normal via enqueue)
        job.status = "running"

        # Simule l'exécution : résultat immédiat "done"
        # (le vrai worker produit la vraie sortie ; ici on teste le contrat)
        await asyncio.sleep(0)  # point de cession pour l'event loop

        # Vérification d'annulation pendant l'exécution simulée
        if job.status == "killed":
            result = JobResult(
                job_id=job_id,
                status="killed",
                stdout="",
                exit_code=None,
                duration_ms=0,
                error="Job annulé avant exécution",
            )
        else:
            # Simulation d'un job réussi par défaut
            result = JobResult(
                job_id=job_id,
                status="done",
                stdout=f"[simulated] {job.spec.tool} executed on {job.spec.target}",
                exit_code=0,
                duration_ms=1,
            )

        job.status = result.status
        job.result = result
        job._done_event.set()
        return job.result

    async def cancel(self, job_id: uuid.UUID) -> bool:
        if not self._healthy:
            raise AdapterUnavailableError("InMemoryAdapter marqué unhealthy")

        job = self._jobs.get(job_id)
        if job is None:
            return False

        if job.status in ("queued", "running"):
            job.status = "killed"
            job.result = JobResult(
                job_id=job_id,
                status="killed",
                stdout="",
                exit_code=None,
                duration_ms=0,
                error="Annulé via cancel()",
            )
            job._done_event.set()
            return True

        # Déjà terminé : idempotent, pas d'erreur
        return False

    # --- AgentTask (agents) ---

    async def enqueue_agent_task(self, task: AgentTask) -> uuid.UUID:
        if not self._healthy:
            raise AdapterUnavailableError("InMemoryAdapter marqué unhealthy")
        if task.timeout_ms <= 0:
            raise ValueError("timeout_ms doit être > 0")
        if not task.agent_id or not task.engagement_id:
            raise ValueError("agent_id, engagement_id sont requis")

        # Utiliser l'ID de la tâche comme identifiant (déjà généré si absent)
        task_id = task.id
        self._agent_tasks[task_id] = _AgentTaskState(task=task)
        return task_id

    async def get_agent_result(
        self,
        task_id: uuid.UUID,
        *,
        timeout_seconds: float | None = None,
    ) -> AgentResult:
        if not self._healthy:
            raise AdapterUnavailableError("InMemoryAdapter marqué unhealthy")

        task_state = self._agent_tasks.get(task_id)
        if task_state is None:
            raise AgentTaskNotFoundError(f"AgentTask {task_id} introuvable")

        # Déjà terminé -> retourner le résultat (idempotent)
        if task_state.status in ("done", "failed", "partial", "killed"):
            if task_state.result is None:
                raise AgentTaskTimeoutError("AgentTask terminée sans résultat")
            return task_state.result

        # Tâche en cours sans résultat (injecté manuellement) -> attendre l'event
        if task_state.status == "running" and task_state.result is None:
            try:
                await asyncio.wait_for(task_state._done_event.wait(), timeout=timeout_seconds)
            except TimeoutError as exc:
                raise AgentTaskTimeoutError(
                    f"Timeout caller dépassé ({timeout_seconds}s) pour AgentTask {task_id}"
                ) from exc
            if task_state.result is None:
                raise AgentTaskTimeoutError("AgentTask terminée sans résultat")
            return task_state.result

        # Transition queued -> running
        task_state.status = "running"

        # Simule l'exécution : résultat immédiat "done"
        await asyncio.sleep(0)

        # Vérification d'annulation pendant l'exécution simulée
        if task_state.status == "killed":
            result = AgentResult(
                task_id=task_id,
                agent_id=task_state.task.agent_id,
                engagement_id=task_state.task.engagement_id,
                status=AgentResultStatus.KILLED,
                output={},
                errors=["AgentTask annulée avant exécution"],
                duration_ms=0,
            )
        else:
            # Simulation d'une tâche agent réussie par défaut
            result = AgentResult(
                task_id=task_id,
                agent_id=task_state.task.agent_id,
                engagement_id=task_state.task.engagement_id,
                status=AgentResultStatus.DONE,
                output={
                    "module": task_state.task.module_id,
                    "simulated": True,
                },
                assets_created=[],
                findings_created=[],
                hypotheses=[],
                confidence=1.0,
                duration_ms=1,
            )

        task_state.status = (
            result.status.value if hasattr(result.status, 'value') else result.status
        )
        task_state.result = result
        task_state._done_event.set()
        return result

    async def cancel_agent_task(self, task_id: uuid.UUID) -> bool:
        if not self._healthy:
            raise AdapterUnavailableError("InMemoryAdapter marqué unhealthy")

        task_state = self._agent_tasks.get(task_id)
        if task_state is None:
            return False

        if task_state.status in ("queued", "running"):
            task_state.status = "killed"
            task_state.result = AgentResult(
                task_id=task_id,
                agent_id=task_state.task.agent_id,
                engagement_id=task_state.task.engagement_id,
                status=AgentResultStatus.KILLED,
                output={},
                errors=["Annulé via cancel_agent_task()"],
                duration_ms=0,
            )
            task_state._done_event.set()
            return True

        # Déjà terminée : idempotent, pas d'erreur
        return False

    # --- Commun ---

    async def health_check(self) -> bool:
        return self._healthy

    # --- Gestion du contexte d'agent (implémentation en mémoire) ---

    async def store_agent_context(self, context: Any, ttl: int = 86400) -> None:
        self._agent_contexts[context.context_ref] = context

    async def get_agent_context(self, context_ref: str) -> Any:
        return self._agent_contexts.get(context_ref)

    async def delete_agent_context(self, context_ref: str) -> bool:
        if context_ref in self._agent_contexts:
            del self._agent_contexts[context_ref]
            return True
        return False

    # --- Méthodes de test (non partie du contrat) ---

    def set_healthy(self, healthy: bool) -> None:
        """Force l'état de santé (pour tests de dégradation)."""
        self._healthy = healthy

    def get_job_state(self, job_id: uuid.UUID) -> _JobState | None:
        """Accès direct à l'état interne d'un job (pour assertions de test)."""
        return self._jobs.get(job_id)

    def get_agent_task_state(self, task_id: uuid.UUID) -> _AgentTaskState | None:
        """Accès direct à l'état interne d'une tâche agent (pour assertions de test)."""
        return self._agent_tasks.get(task_id)

    def set_job_result(self, job_id: uuid.UUID, result: JobResult) -> None:
        """Injecte un résultat prédéfini pour un job (pour tests de scénarios d'erreur)."""
        job = self._jobs.get(job_id)
        if job is not None:
            job.status = result.status
            job.result = result
            job._done_event.set()

    def set_agent_task_result(self, task_id: uuid.UUID, result: AgentResult) -> None:
        """Injecte un résultat prédéfini pour une tâche agent (pour tests de scénarios d'erreur)."""
        task_state = self._agent_tasks.get(task_id)
        if task_state is not None:
            task_state.status = (
                result.status.value if hasattr(result.status, 'value') else result.status
            )
            task_state.result = result
            task_state._done_event.set()

    def clear(self) -> None:
        """Vide tous les jobs et tâches agent (pour isolation entre tests)."""
        self._jobs.clear()
        self._agent_tasks.clear()
