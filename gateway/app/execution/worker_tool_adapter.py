"""Adaptateur d'exécution des sous-jobs côté Worker (B5.2.1.7).

Utilisé **dans** le Worker par `run_agent_task` pour exécuter les sous-jobs
d'outils des modules M1/M2 via le pool Arq réel (même Redis, fonction
`run_tool`), au lieu de l'ancien `InMemoryAdapter` simulé.

Sécurité (fail-closed) :
- chaque sous-job est revérifié avant enqueue : outil dans
  `permissions.allowed_tools`, cible dans l'allowlist egress effective
  (A∪B du contexte du parent), fencing Egress encore courant dans Redis ;
- l'annulation du parent annule les sous-jobs en attente (clé
  `job:cancel:<id>` surveillée par le worker) puis les attend brièvement
  avant de propager l'annulation — aucun descendant n'est abandonné en
  silence ;
- les arguments du parent ne sont jamais crus : identité, engagement,
  cible et permissions viennent du contexte Redis du parent déjà validé
  par le Worker, pas du seul JobSpec.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import re
import uuid
from typing import Any

from arq import create_pool
from arq.connections import RedisSettings
from arq.jobs import Job, JobStatus

from app.agents.contracts import AgentResult, AgentTask
from app.execution.adapter import (
    AdapterUnavailableError,
    ExecutionAdapter,
    JobNotFoundError,
    JobResult,
    JobSpec,
    JobTimeoutError,
)
from app.security.agent_permissions import AgentPermissions, _target_in_list
from app.security.egress_lock import fencing_current, log_fencing_refusal

logger = logging.getLogger(__name__)

_BINARY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


async def _await_job_info(
    job: Job,
    timeout_seconds: float | None,
    *,
    on_cancel: Any = None,
) -> Any:
    """Attend le résultat d'un job arq de façon compatible avec les versions
    où `Job.result_info()` n'accepte pas de paramètre `timeout` : polling
    borné sur status/result_info. Annulation => callback de drain."""
    deadline = (
        None
        if timeout_seconds is None
        else asyncio.get_running_loop().time() + timeout_seconds
    )
    while True:
        try:
            info = await job.result_info()
        except TypeError:
            info = None
        if info is not None:
            return info
        status = await job.status()
        status_value = getattr(status, "value", status)
        if status_value == JobStatus.not_found.value:
            return None
        if status_value == JobStatus.complete.value:
            return await job.result_info()
        if deadline is not None and asyncio.get_running_loop().time() >= deadline:
            return None
        try:
            await asyncio.sleep(0.1)
        except asyncio.CancelledError:
            if on_cancel is not None:
                await on_cancel(job, job.job_id)
            raise


class WorkerToolAdapter(ExecutionAdapter):
    """Exécution réelle des sous-jobs d'outils via le pool Arq du Worker."""

    def __init__(
        self,
        redis_settings: RedisSettings,
        *,
        permissions: AgentPermissions,
        fencing: dict[str, Any] | None,
        parent_task_id: uuid.UUID,
        engagement_id: uuid.UUID,
        pool: Any = None,
        policy_context: dict[str, Any] | None = None,
    ) -> None:
        self._redis_settings = redis_settings
        self._permissions = permissions
        self._fencing = fencing
        self._parent_task_id = parent_task_id
        self._engagement_id = engagement_id
        self._pool = pool
        # P1a.5.3 §9.4 : contexte de politique hérité du parent — propagé
        # aux sous-jobs (revérifiés côté worker avant tout processus réseau).
        self._policy_context = policy_context

    async def _get_pool(self) -> Any:
        if self._pool is None:
            try:
                self._pool = await create_pool(self._redis_settings)
            except Exception as exc:
                raise AdapterUnavailableError(
                    f"pool Arq du worker indisponible : {exc}"
                ) from exc
        return self._pool

    async def _validate_spec(self, spec: JobSpec) -> list[str]:
        if spec.tool not in self._permissions.allowed_tools:
            raise AdapterUnavailableError(
                f"outil non autorisé pour le parent : {spec.tool!r}"
            )
        allowed_targets = [
            *self._permissions.egress_targets,
            *self._permissions.egress_osint_sources,
        ]
        if not _target_in_list(spec.target, allowed_targets):
            raise AdapterUnavailableError(
                f"cible de sous-job hors allowlist du parent : {spec.target!r}"
            )
        args = spec.args_json.get("args")
        if (
            not isinstance(args, list)
            or not args
            or not all(isinstance(a, str) for a in args)
            or not _BINARY_RE.match(args[0].rsplit("/", 1)[-1])
        ):
            raise AdapterUnavailableError("arguments de sous-job invalides")
        # DEC-013 TC-2/TC-6 (sous-jobs) : un sous-job d'outil est une
        # exécution susceptible de trafic réseau (`run_tool` côté worker
        # exige toujours un fencing). Le fencing parent est donc
        # OBLIGATOIRE ici : absent, incohérent avec l'engagement du
        # parent ou non courant => refus avant tout enqueue. Aucune
        # exemption locale n'est reconstituée à ce niveau : un module
        # local-exempté n'a pas de sous-job outil réseau (sinon sa
        # classification est contradictoire et le worker l'a classé
        # réseau en amont).
        if not isinstance(self._fencing, dict) or self._fencing.get(
            "engagement_id"
        ) != str(self._engagement_id):
            log_fencing_refusal(
                logger,
                component="WorkerToolAdapter._validate_spec",
                engagement_id=self._engagement_id,
                task_id=self._parent_task_id,
                reason="fencing_missing_or_engagement_mismatch",
            )
            raise AdapterUnavailableError("fencing incohérent avec l'engagement du parent")
        pool = await self._get_pool()
        if not await fencing_current(getattr(pool, "redis", pool), self._fencing):
            log_fencing_refusal(
                logger,
                component="WorkerToolAdapter._validate_spec",
                engagement_id=self._engagement_id,
                epoch=self._fencing.get("epoch"),
                task_id=self._parent_task_id,
                reason="fencing_lost",
            )
            raise AdapterUnavailableError(
                "fencing Egress invalide ou périmé : sous-job refusé (fail-closed)"
            )
        return args

    async def enqueue(self, spec: JobSpec) -> uuid.UUID:
        if spec.timeout_seconds <= 0:
            raise ValueError("timeout_seconds doit être > 0")
        args = await self._validate_spec(spec)
        pool = await self._get_pool()
        job_id = uuid.uuid4()
        await pool.enqueue_job(
            "run_tool",
            args,
            spec.timeout_seconds,
            self._fencing,
            self._policy_context,
            _job_id=str(job_id),
        )
        return job_id

    async def get_result(
        self,
        job_id: uuid.UUID,
        *,
        timeout_seconds: float | None = None,
    ) -> JobResult:
        pool = await self._get_pool()
        job = Job(str(job_id), pool)
        info = await _await_job_info(job, timeout_seconds, on_cancel=self._cancel_and_wait)
        if info is None:
            status = await job.status()
            if getattr(status, "value", status) == JobStatus.not_found.value:
                raise JobNotFoundError(f"sous-job {job_id} introuvable")
            raise JobTimeoutError(f"sous-job {job_id} non terminé dans le délai")
        result = info.result or {}
        return JobResult(
            job_id=job_id,
            status=str(result.get("status", "failed")),
            stdout=str(result.get("stdout", "")),
            exit_code=result.get("exit_code"),
            duration_ms=int(result.get("duration_ms", 0)),
            error=result.get("error"),
        )

    async def _cancel_and_wait(self, job: Job, job_id: uuid.UUID) -> None:
        """Annule le sous-job et attend sa fin effective (bornée, drain)."""
        with contextlib.suppress(Exception):
            await self.cancel(job_id)
        for _ in range(50):
            try:
                status = await job.status()
            except Exception:
                return
            if status in (JobStatus.complete, JobStatus.not_found):
                return
            await asyncio.sleep(0.1)

    async def cancel(self, job_id: uuid.UUID) -> bool:
        pool = await self._get_pool()
        job = Job(str(job_id), pool)
        try:
            status = await job.status()
        except Exception as exc:
            raise AdapterUnavailableError("Redis indisponible à l'annulation") from exc
        if status in (JobStatus.not_found, JobStatus.complete, JobStatus.deferred):
            return False
        await getattr(pool, "redis", pool).set(f"job:cancel:{job_id}", "1", ex=3600)
        return True

    # -- surface AgentTask : non applicable côté worker (sous-jobs outils seuls)

    async def enqueue_agent_task(self, task: AgentTask) -> uuid.UUID:
        raise AdapterUnavailableError("enqueue_agent_task non supporté côté worker")

    async def get_agent_result(
        self, task_id: uuid.UUID, *, timeout_seconds: float | None = None
    ) -> AgentResult:
        raise AdapterUnavailableError("get_agent_result non supporté côté worker")

    async def cancel_agent_task(self, task_id: uuid.UUID) -> bool:
        raise AdapterUnavailableError("cancel_agent_task non supporté côté worker")

    async def health_check(self) -> bool:
        try:
            pool = await self._get_pool()
            await getattr(pool, "redis", pool).ping()
            return True
        except Exception:
            return False

    async def close(self) -> None:
        if self._pool is not None:
            await self._pool.close()
            self._pool = None
