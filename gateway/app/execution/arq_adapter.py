"""Adaptateur d'exécution Arq/Redis — implémentation de production.

Conforme au contrat ExecutionAdapter (P1b.0 / P1b.13).
Utilise arq pour mettre en file les jobs (JobSpec) et les tâches agents (AgentTask).

D-09 (conception P1a.5.0 §13.2 — conservation du résultat Arq 24 h) :
vérifié sur arq 0.28.0 installé, `ArqRedis.enqueue_job` n'expose aucun
paramètre `_keep_result` par job — ses `**kwargs` sont transmis comme
arguments à la fonction appelée. La rétention est donc portée côté
Worker (`WorkerSettings.keep_result = 86400`, voir `app/worker.py`),
pas à l'enqueue. Ce module ne doit JAMAIS transmettre de
`_keep_result`/`keep_result` à `enqueue_job` sous arq 0.28 (il serait
forwarder à la fonction worker). Le résultat durable de la tâche
(ligne `agent_task` PostgreSQL) reste distinct du résultat temporaire
Redis conservé 24 h.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from arq import create_pool
from arq.connections import ArqRedis, RedisSettings
from arq.jobs import Job, JobStatus
from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.agents.contracts import AgentResult, AgentTask
from app.core.config import settings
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
from app.execution.module_registry import (
    KNOWN_NETWORK_MODULE_IDS,
    requires_network_from_config,
)
from app.security.egress_lock import fencing_current, log_fencing_refusal

logger = logging.getLogger(__name__)

# DEC-013 TC-1 : classification réseau côté gateway pour les JobSpec outillage.
# Seul `noop` (argv trivial allowlisté côté worker) est local ; tout autre
# outil — subfinder, httpx, tout outil générique `run_tool` — est réseau
# par construction, quel que soit le booléen éventuellement fourni.
_LOCAL_JOB_TOOLS = frozenset({"noop"})

# Clés Redis pour stocker les contextes d'agent
AGENT_CONTEXT_PREFIX = "agentctx:"

# Clés pour l'annulation des tâches agents
AGENT_TASK_CANCEL_PREFIX = "agent:task:cancel:"

# TTL par défaut pour les contextes (24h)
DEFAULT_CONTEXT_TTL = 86400

# D-09 : rétention du résultat Arq (24 h) — portée côté Worker
# (`WorkerSettings.keep_result`), miroir documentaire pour la Gateway.
AGENT_RESULT_KEEP_SECONDS = 86400


def _agent_context_key(context_ref: str) -> str:
    """Construit la clé Redis pour un contexte d'agent."""
    if not context_ref.startswith("agentctx:"):
        raise ValueError(f"context_ref invalide: {context_ref}")
    return f"{AGENT_CONTEXT_PREFIX}{context_ref[len('agentctx:'):]}"


def _agent_task_cancel_key(task_id: uuid.UUID) -> str:
    return f"{AGENT_TASK_CANCEL_PREFIX}{task_id}"


async def _await_info(job: Job, timeout_seconds: float | None) -> Any:
    """Polling borné compatible avec result_info() sans paramètre timeout."""
    import asyncio as _asyncio

    deadline = (
        None
        if timeout_seconds is None
        else _asyncio.get_running_loop().time() + timeout_seconds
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
        if deadline is not None and _asyncio.get_running_loop().time() >= deadline:
            return None
        await _asyncio.sleep(0.1)


class ArqAdapter(ExecutionAdapter):
    """Adaptateur d'exécution utilisant arq/Redis."""

    def __init__(
        self,
        redis_settings: RedisSettings | None = None,
        *,
        default_job_timeout: float = 300.0,
        default_agent_task_timeout: float = 300.0,
    ) -> None:
        self._redis_settings = redis_settings or RedisSettings.from_dsn(settings.redis_url)
        self._pool: ArqRedis | None = None
        self._default_job_timeout = default_job_timeout
        self._default_agent_task_timeout = default_agent_task_timeout

    async def _get_pool(self) -> ArqRedis:
        if self._pool is None:
            try:
                self._pool = await create_pool(self._redis_settings)
            except Exception as exc:
                raise AdapterUnavailableError(f"Impossible de créer le pool Redis: {exc}") from exc
        return self._pool

    async def _get_redis(self) -> Redis:
        pool = await self._get_pool()
        # arq 0.28 : `ArqRedis` (sous-classe de `redis.asyncio.Redis`) n'expose
        # pas d'attribut `.redis` — le getattr défensif renvoie alors le pool
        # lui-même. L'annotation locale préserve le typage strict sans changer
        # le comportement au runtime.
        redis_client: Redis = getattr(pool, "redis", pool)
        return redis_client

    # --- JobSpec (outils) ---

    async def enqueue(self, spec: JobSpec) -> uuid.UUID:
        if spec.timeout_seconds <= 0:
            raise ValueError("timeout_seconds doit être > 0")
        if not spec.module or not spec.tool or not spec.target:
            raise ValueError("module, tool, target sont requis")

        pool = await self._get_pool()
        job_id = uuid.uuid4()

        # Mapper le tool vers la fonction arq appropriée
        func_name = self._tool_to_func(spec.tool)
        if func_name is None:
            raise ValueError(f"Outil non supporté: {spec.tool}")

        # DEC-013 TC-2/TC-6 (admission) : tâche réseau (tout outil sauf
        # `noop` local contrôlé) sans fencing présent+vérifié courant
        # dans Redis => refus AVANT enqueue, jamais de job créé. Le
        # worker revérifiera (autorité finale) ; l'absence de fencing
        # n'est pas convertible en exemption par l'appelant.
        if spec.tool not in _LOCAL_JOB_TOOLS:
            redis_client = await self._get_redis()
            if not await fencing_current(redis_client, spec.fencing):
                log_fencing_refusal(
                    logger,
                    component="ArqAdapter.enqueue",
                    engagement_id=(
                        spec.fencing.get("engagement_id")
                        if isinstance(spec.fencing, dict)
                        else None
                    ),
                    epoch=(
                        spec.fencing.get("epoch")
                        if isinstance(spec.fencing, dict)
                        else None
                    ),
                    task_id=job_id,
                    reason="fencing_missing_or_lost",
                )
                raise AdapterUnavailableError(
                    "fencing Egress requis et vérifiable pour une tâche réseau "
                    "(DEC-013) : enqueue refusé, aucun job créé"
                )
            await pool.enqueue_job(
                func_name,
                spec.args_json.get("args", []),
                spec.timeout_seconds,
                spec.fencing,
                _job_id=str(job_id),
            )
        else:
            # Enqueue via arq (chemin local pur `noop`, DEC-013 TC-5)
            await pool.enqueue_job(
                func_name,
                spec.args_json.get("args", []),
                spec.timeout_seconds,
                _job_id=str(job_id),
            )
        return job_id

    def _tool_to_func(self, tool: str) -> str | None:
        """Mappe un nom d'outil vers le nom de fonction arq."""
        mapping = {
            "noop": "run_noop",
            "subfinder": "run_subfinder",
            "httpx": "run_httpx",
        }
        # Tout autre outil passe par le runner générique (argv du wrapper) :
        # l'autorisation outil/cible reste vérifiée côté Gateway/Worker.
        return mapping.get(tool, "run_tool" if tool else None)

    async def get_result(
        self,
        job_id: uuid.UUID,
        *,
        timeout_seconds: float | None = None,
    ) -> JobResult:
        pool = await self._get_pool()
        job = Job(str(job_id), pool)

        # Attendre la fin du job (polling borné : result_info sans timeout
        # selon la version arq installée)
        try:
            info = await _await_info(job, timeout_seconds)
        except Exception as exc:
            raise JobTimeoutError(f"Timeout en attendant le job {job_id}") from exc

        if info is None:
            # Job pas encore fini ou introuvable
            status = await job.status()
            if getattr(status, "value", status) == JobStatus.not_found.value:
                raise JobNotFoundError(f"Job {job_id} introuvable")
            raise JobTimeoutError(f"Job {job_id} non terminé dans le délai")

        # Construire le résultat
        return JobResult(
            job_id=job_id,
            status=info.status,
            stdout=info.result.get("stdout", "") if info.result else "",
            exit_code=info.result.get("exit_code") if info.result else None,
            duration_ms=info.result.get("duration_ms", 0) if info.result else 0,
            error=info.result.get("error") if info.result else None,
        )

    async def cancel(self, job_id: uuid.UUID) -> bool:
        pool = await self._get_pool()
        job = Job(str(job_id), pool)

        # Utiliser le mécanisme de cancel key (comme dans worker.py)
        redis = await self._get_redis()
        cancel_key = f"job:cancel:{job_id}"
        try:
            # Vérifier si le job existe
            status = await job.status()
            if getattr(status, "value", status) == JobStatus.not_found.value:
                return False
            if status in (JobStatus.complete, JobStatus.deferred):
                return False

            # Poser la clé de cancel
            await redis.set(cancel_key, "1", ex=3600)
            return True
        except RedisError as exc:
            raise AdapterUnavailableError("Redis indisponible") from exc

    # --- AgentTask (agents) ---

    async def enqueue_agent_task(self, task: AgentTask) -> uuid.UUID:
        if task.timeout_ms <= 0:
            raise ValueError("timeout_ms doit être > 0")
        if not task.agent_id or not task.engagement_id:
            raise ValueError("agent_id, engagement_id sont requis")

        pool = await self._get_pool()
        task_id = task.id

        # Stocker le contexte d'agent dans Redis (si pas déjà fait)
        # Le contexte doit avoir été stocké par la Gateway avant l'enqueue.
        # On vérifie juste qu'il existe.
        redis = await self._get_redis()
        context_key = _agent_context_key(task.context_ref)
        exists = await redis.exists(context_key)
        if not exists:
            raise ValueError(f"Contexte agent introuvable pour {task.context_ref}")

        # DEC-013 TC-1/TC-2 (admission) : classification RECALCULÉE ici
        # depuis la `module_config` portée par la tâche (règle C-R1a
        # unique) et les modules réseau connus — le booléen éventuel
        # `egress_requires_network` de l'input (stamp PhaseRunner) n'est
        # jamais cru seul. Tâche réseau sans fencing présent, cohérent
        # avec l'engagement et courant dans Redis => refus avant enqueue.
        _mod_id = task.module_id or task.input.get("module_id")
        _requires_network = _mod_id in KNOWN_NETWORK_MODULE_IDS or (
            requires_network_from_config(task.input.get("module_config"))
        )
        if _requires_network:
            _fencing = task.input.get("egress_fencing")
            if not isinstance(_fencing, dict) or _fencing.get("engagement_id") != str(
                task.engagement_id
            ):
                log_fencing_refusal(
                    logger,
                    component="ArqAdapter.enqueue_agent_task",
                    engagement_id=task.engagement_id,
                    task_id=task.id,
                    reason="fencing_missing_or_engagement_mismatch",
                )
                raise AdapterUnavailableError(
                    "fencing Egress absent ou incohérent pour une tâche réseau "
                    "(DEC-013) : enqueue refusé, aucun job créé"
                )
            if not await fencing_current(redis, _fencing):
                log_fencing_refusal(
                    logger,
                    component="ArqAdapter.enqueue_agent_task",
                    engagement_id=task.engagement_id,
                    epoch=_fencing.get("epoch"),
                    task_id=task.id,
                    reason="fencing_lost",
                )
                raise AdapterUnavailableError(
                    "fencing Egress invalide ou périmé pour une tâche réseau "
                    "(DEC-013) : enqueue refusé, aucun job créé"
                )

        # Enqueue la tâche agent (job_id stable = identifiant persistant
        # de la ligne agent_task, §7.1-4). `enqueue_job` retourne None si
        # un job de même id existe déjà : soumission répétée idempotente,
        # aucun doublon — le job existant est réattaché par le poll.
        import logging

        enqueued = await pool.enqueue_job(
            "run_agent_task",
            task.to_json(),
            task.timeout_ms / 1000.0,
            _job_id=str(task_id),
        )
        if enqueued is None:
            logging.getLogger(__name__).info(
                "job arq %s déjà enfilé — réenqueue idempotent supprimé (job_id stable)",
                task_id,
            )
        return task_id

    async def get_agent_result(
        self,
        task_id: uuid.UUID,
        *,
        timeout_seconds: float | None = None,
    ) -> AgentResult:
        pool = await self._get_pool()
        job = Job(str(task_id), pool)

        try:
            info = await _await_info(job, timeout_seconds)
        except Exception as exc:
            raise AgentTaskTimeoutError(f"Timeout en attendant la tâche {task_id}") from exc

        if info is None:
            status = await job.status()
            if getattr(status, "value", status) == JobStatus.not_found.value:
                raise AgentTaskNotFoundError(f"AgentTask {task_id} introuvable")
            raise AgentTaskTimeoutError(f"AgentTask {task_id} non terminée dans le délai")

        # Le résultat du job est un AgentResult sérialisé
        if info.result is None:
            raise AgentTaskTimeoutError(f"AgentTask {task_id} terminée sans résultat")

        try:
            # Le worker retourne un dict (to_dict) sérialisé par arq ; from_json
            # n'accepte qu'une chaîne JSON. Les deux formes sont supportées.
            if isinstance(info.result, dict):
                result = AgentResult.model_validate(info.result)
            else:
                result = AgentResult.from_json(info.result)
        except Exception as exc:
            raise AgentTaskTimeoutError(f"Résultat invalide pour AgentTask {task_id}") from exc

        return result

    async def cancel_agent_task(self, task_id: uuid.UUID) -> bool:
        pool = await self._get_pool()
        job = Job(str(task_id), pool)

        redis = await self._get_redis()
        cancel_key = _agent_task_cancel_key(task_id)

        try:
            status = await job.status()
            if getattr(status, "value", status) == JobStatus.not_found.value:
                return False
            if status in (JobStatus.complete, JobStatus.deferred):
                return False

            # Poser la clé de cancel pour la tâche agent
            await redis.set(cancel_key, "1", ex=3600)
            return True
        except RedisError as exc:
            raise AdapterUnavailableError("Redis indisponible") from exc

    # --- Commun ---

    async def health_check(self) -> bool:
        try:
            redis = await self._get_redis()
            await redis.ping()
            return True
        except Exception:
            return False

    async def close(self) -> None:
        if self._pool is not None:
            await self._pool.close()
            self._pool = None

    # --- Méthodes utilitaires pour la Gateway (stockage contexte) ---

    async def store_agent_context(self, context: Any, ttl: int = DEFAULT_CONTEXT_TTL) -> None:
        """Stocke un AgentContext dans Redis."""
        redis = await self._get_redis()
        key = _agent_context_key(context.context_ref)
        await redis.set(key, context.to_json(), ex=ttl)

    async def get_agent_context(self, context_ref: str) -> Any:
        """Récupère un AgentContext depuis Redis."""
        redis = await self._get_redis()
        key = _agent_context_key(context_ref)
        data = await redis.get(key)
        if data is None:
            return None
        from app.agents.contracts import AgentContext
        return AgentContext.from_json(data)

    async def delete_agent_context(self, context_ref: str) -> bool:
        """Supprime un AgentContext de Redis."""
        redis = await self._get_redis()
        key = _agent_context_key(context_ref)
        # DEL Redis retourne le nombre de clés supprimées (int au runtime) ;
        # l'annotation explicite préserve le typage strict (redis-py type
        # la réponse en `ResponseT`).
        deleted: int = await redis.delete(key)
        return deleted > 0
