"""Plomberie d'exécution (E1) + modules RECON réels (E3b subfinder, E3 final httpx).

E1 : une commande triviale et sûre (`echo`/`id`/`sleep`, args typés) est mise
en file pour le worker arq — aucune cible réseau.
E3b : un job subfinder réel est mis en file pour un engagement ACTIF, cible
validée par le Scope Enforcer (hors scope = 403 + audit). Le worker exécute
subfinder à travers le sas d'egress (allowlist B, E3a) et ne touche jamais la
base ; c'est cette API qui récupère son résultat (poll), parse la sortie
(`SubfinderWrapper`), persiste les sous-domaines découverts comme assets et
journalise. Voir docs/EXECUTION_DESIGN.md (E1) et docs/E3_EGRESS_DESIGN.md (E3b).
E3 final : même patron pour httpx, mais ACTIF (il touche la cible in-scope,
donc l'allowlist A du sas — pas l'allowlist B). Wrapper récupéré via le
registre (`app.wrappers.registry`, E2-3).
"""

from __future__ import annotations

import uuid
from typing import Literal

from arq.connections import ArqRedis
from arq.jobs import Job, JobStatus
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from redis.exceptions import RedisError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser, get_arq_pool, get_current_user, get_session, require_role
from app.core.config import egress_dynamic_enabled
from app.core.control_lock import ControlLockLostError, assert_state_control_held
from app.models.tables import Engagement
from app.security import ratelimit
from app.security.audit import append_audit
from app.security.scope import ScopeViolationError, enforce_scope
from app.services.assets import insert_discovered_assets
from app.services.execution import create_queued_task, finalize_task, get_task, mark_task_running
from app.wrappers.httpx import InvalidTargetError as InvalidHttpxTargetError
from app.wrappers.registry import get_wrapper
from app.wrappers.subfinder import InvalidTargetError, SubfinderWrapper

router = APIRouter(prefix="/engagements/{engagement_id}/tasks", tags=["tasks"])

# Défauts du token bucket par engagement (§12.3, P0.1). Le réglage fin par
# engagement (TrafficConfig.max_rps) prendra le relais en Phase 1.
RATE_LIMIT_RATE = 5.0
RATE_LIMIT_CAPACITY = 5.0

CommandName = Literal["echo", "id", "sleep"]


class NoopTaskIn(BaseModel):
    command: CommandName = "echo"
    message: str = Field(default="tegbessou-e1-noop", max_length=200)
    seconds: int = Field(default=0, ge=0, le=60)
    timeout_seconds: float = Field(default=5.0, gt=0, le=20)


class SubfinderTaskIn(BaseModel):
    target: str = Field(..., min_length=1, max_length=253)
    recursive: bool = False
    timeout_seconds: float = Field(default=60.0, gt=0, le=120)


class HttpxTaskIn(BaseModel):
    target: str = Field(..., min_length=1, max_length=253)
    timeout_seconds: float = Field(default=30.0, gt=0, le=60)


class TaskOut(BaseModel):
    id: str
    tool: str
    target: str
    status: str
    output_ref: str | None = None


def _build_args(body: NoopTaskIn) -> list[str]:
    """Tableau d'arguments typé — jamais de shell, jamais d'interpolation libre."""
    if body.command == "echo":
        return ["/bin/echo", body.message]
    if body.command == "id":
        return ["/usr/bin/id"]
    return ["/bin/sleep", str(body.seconds)]


def _assert_control_held(request: Request) -> None:
    """Autorité Gateway avant tout enqueue legacy (S5/§7.4) : bail perdu =
    503 fail-closed, aucun job créé. Bail absent/désactivé : pas de gate
    (voir `assert_state_control_held`)."""
    try:
        assert_state_control_held(request.app.state)
    except ControlLockLostError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "autorité de contrôle Gateway perdue (fail-closed, S5) : "
                "enqueue refusé, aucun job créé"
            ),
        ) from exc


async def _get_engagement(session: AsyncSession, engagement_id: uuid.UUID) -> Engagement:
    eng = await session.get(Engagement, engagement_id)
    if eng is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="engagement introuvable")
    return eng


async def _get_active_engagement(session: AsyncSession, engagement_id: uuid.UUID) -> Engagement:
    eng = await _get_engagement(session, engagement_id)
    if eng.status != "active":
        raise HTTPException(status_code=409, detail="engagement non actif")
    return eng


async def _require_task(
    session: AsyncSession, schema_name: str, task_id: uuid.UUID
) -> dict[str, object]:
    row = await get_task(session, schema_name, task_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="tâche introuvable")
    return row


async def _refuse_legacy_network_if_dynamic(
    session: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    actor_id: uuid.UUID,
    tool: str,
) -> None:
    """Garde D04/C6 + DEC-013 TC-2/TC-6 : les enqueues legacy réseau
    (`subfinder`, `httpx`) n'ont aucun contexte de bail Egress — ils sont
    donc refusés explicitement (409 + audit) dans TOUS les modes :
    - mode dynamique : chemin legacy indisponible (D04/C6 historique) ;
    - mode statique : DEC-013 — une tâche réseau sans fencing vérifiable
      ne peut pas être admise ; le worker la refuserait de toute façon
      (autorité finale). Réouverture = migration V1-E4 (P1a.5.5) qui
      dotera ce chemin d'un fencing ou le confirmera gelé-refusé.
    `run_noop` (local pur contrôlé, TC-5) n'est pas affecté."""
    dynamic = egress_dynamic_enabled()
    await append_audit(
        session,
        action="task.enqueue.refused_legacy",
        actor_id=actor_id,
        engagement_id=engagement_id,
        target=tool,
        params={
            "egress_mode": "dynamic" if dynamic else "static",
            "fencing_required": True,
            "reason": (
                "legacy network path unavailable in dynamic egress mode"
                if dynamic
                else "legacy network task without verifiable egress fencing (DEC-013)"
            ),
        },
    )
    await session.commit()
    raise HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail=(
            "chemin legacy indisponible en mode dynamique Egress "
            "— utiliser le parcours PhaseRunner"
            if dynamic
            else "tâche réseau legacy sans fencing Egress vérifiable refusée "
            "(DEC-013) — utiliser le parcours PhaseRunner"
        ),
    )


async def _enforce_rate_limit(
    arq_pool: ArqRedis,
    session: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    actor_id: uuid.UUID,
) -> None:
    """Token bucket par engagement, appliqué sur chaque enqueue (P0.1).

    - dépassement : 429 + audit `ratelimit.denied` (isolation par engagement) ;
    - Redis indisponible : décision R4 (fail-open) — la requête passe et un
      événement `ratelimit.unavailable` est journalisé pour la surveillance.
    """
    try:
        allowed = await ratelimit.allow(
            arq_pool,
            str(engagement_id),
            rate=RATE_LIMIT_RATE,
            capacity=RATE_LIMIT_CAPACITY,
        )
        unavailable = False
    except RedisError:
        allowed, unavailable = True, True

    if unavailable:
        await append_audit(
            session,
            action="ratelimit.unavailable",
            actor_id=actor_id,
            engagement_id=engagement_id,
            params={"policy": "fail-open (R4)"},
        )
        await session.commit()
        return
    if not allowed:
        await append_audit(
            session,
            action="ratelimit.denied",
            actor_id=actor_id,
            engagement_id=engagement_id,
            params={"rate": RATE_LIMIT_RATE, "capacity": RATE_LIMIT_CAPACITY},
        )
        await session.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="rate limit dépassé pour cet engagement",
        )


def _task_out(row: dict[str, object]) -> TaskOut:
    return TaskOut(
        id=str(row["id"]),
        tool=str(row["tool"]),
        target=str(row["target"]),
        status=str(row["status"]),
        output_ref=row["output_ref"] if row["output_ref"] is None else str(row["output_ref"]),
    )


@router.post("/noop", status_code=status.HTTP_201_CREATED)
async def enqueue_noop_task(
    engagement_id: uuid.UUID,
    body: NoopTaskIn,
    request: Request,
    actor: CurrentUser = Depends(require_role("analyst")),
    session: AsyncSession = Depends(get_session),
    arq_pool: ArqRedis = Depends(get_arq_pool),
) -> TaskOut:
    _assert_control_held(request)
    eng = await _get_active_engagement(session, engagement_id)
    await _enforce_rate_limit(arq_pool, session, engagement_id=engagement_id, actor_id=actor.id)
    args = _build_args(body)
    task_id = uuid.uuid4()
    await create_queued_task(
        session,
        eng.schema_name,
        task_id=task_id,
        phase="recon",
        tool="noop",
        target=body.command,
        args_json={"args": args, "timeout_seconds": body.timeout_seconds},
    )
    await append_audit(
        session,
        action="task.enqueue",
        actor_id=actor.id,
        engagement_id=engagement_id,
        target=body.command,
        params={
            "task_id": str(task_id),
            "classification": "local_pure",
            "fencing": "exempt",
        },
    )
    await session.commit()
    await arq_pool.enqueue_job("run_noop", args, body.timeout_seconds, _job_id=str(task_id))
    return TaskOut(id=str(task_id), tool="noop", target=body.command, status="queued")


@router.post("/subfinder", status_code=status.HTTP_201_CREATED)
async def enqueue_subfinder_task(
    engagement_id: uuid.UUID,
    body: SubfinderTaskIn,
    request: Request,
    actor: CurrentUser = Depends(require_role("analyst")),
    session: AsyncSession = Depends(get_session),
    arq_pool: ArqRedis = Depends(get_arq_pool),
) -> TaskOut:
    """Met en file un job subfinder réel — passif, sources fixes sans clé
    (voir app/wrappers/subfinder.py), sortie réseau via le sas d'egress."""
    _assert_control_held(request)
    eng = await _get_active_engagement(session, engagement_id)
    if egress_dynamic_enabled():
        await _refuse_legacy_network_if_dynamic(
            session, engagement_id=engagement_id, actor_id=actor.id, tool="subfinder"
        )
    await _enforce_rate_limit(arq_pool, session, engagement_id=engagement_id, actor_id=actor.id)
    try:
        await enforce_scope(
            session, engagement_id=engagement_id, target=body.target, actor_id=actor.id
        )
    except ScopeViolationError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    await _refuse_legacy_network_if_dynamic(
        session, engagement_id=engagement_id, actor_id=actor.id, tool="subfinder"
    )

    wrapper = SubfinderWrapper(recursive=body.recursive)
    try:
        args = wrapper.build_args(body.target)
    except InvalidTargetError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc

    task_id = uuid.uuid4()
    await create_queued_task(
        session,
        eng.schema_name,
        task_id=task_id,
        phase="recon",
        tool="subfinder",
        target=body.target,
        args_json={"args": args, "timeout_seconds": body.timeout_seconds},
    )
    await append_audit(
        session,
        action="task.enqueue",
        actor_id=actor.id,
        engagement_id=engagement_id,
        target=body.target,
        params={"task_id": str(task_id), "tool": "subfinder"},
    )
    await session.commit()
    await arq_pool.enqueue_job("run_subfinder", args, body.timeout_seconds, _job_id=str(task_id))
    return TaskOut(id=str(task_id), tool="subfinder", target=body.target, status="queued")


@router.post("/httpx", status_code=status.HTTP_201_CREATED)
async def enqueue_httpx_task(
    engagement_id: uuid.UUID,
    body: HttpxTaskIn,
    request: Request,
    actor: CurrentUser = Depends(require_role("analyst")),
    session: AsyncSession = Depends(get_session),
    arq_pool: ArqRedis = Depends(get_arq_pool),
) -> TaskOut:
    """Met en file un job httpx réel — ACTIF (touche la cible in-scope),
    sortie réseau via le sas d'egress (allowlist A, cible de l'engagement)."""
    _assert_control_held(request)
    eng = await _get_active_engagement(session, engagement_id)
    if egress_dynamic_enabled():
        await _refuse_legacy_network_if_dynamic(
            session, engagement_id=engagement_id, actor_id=actor.id, tool="httpx"
        )
    await _enforce_rate_limit(arq_pool, session, engagement_id=engagement_id, actor_id=actor.id)
    try:
        await enforce_scope(
            session, engagement_id=engagement_id, target=body.target, actor_id=actor.id
        )
    except ScopeViolationError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    await _refuse_legacy_network_if_dynamic(
        session, engagement_id=engagement_id, actor_id=actor.id, tool="httpx"
    )

    wrapper = get_wrapper("httpx")
    try:
        args = wrapper.build_args(body.target)
    except InvalidHttpxTargetError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc

    task_id = uuid.uuid4()
    await create_queued_task(
        session,
        eng.schema_name,
        task_id=task_id,
        phase="recon",
        tool="httpx",
        target=body.target,
        args_json={"args": args, "timeout_seconds": body.timeout_seconds},
    )
    await append_audit(
        session,
        action="task.enqueue",
        actor_id=actor.id,
        engagement_id=engagement_id,
        target=body.target,
        params={"task_id": str(task_id), "tool": "httpx"},
    )
    await session.commit()
    await arq_pool.enqueue_job("run_httpx", args, body.timeout_seconds, _job_id=str(task_id))
    return TaskOut(id=str(task_id), tool="httpx", target=body.target, status="queued")


@router.get("/{task_id}")
async def get_task_status(
    engagement_id: uuid.UUID,
    task_id: uuid.UUID,
    actor: CurrentUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
    arq_pool: ArqRedis = Depends(get_arq_pool),
) -> TaskOut:
    """Poll : si le job arq est terminé, persiste le résultat et journalise `task.run`."""
    eng = await _get_engagement(session, engagement_id)
    row = await _require_task(session, eng.schema_name, task_id)

    if row["status"] in ("queued", "running"):
        job = Job(str(task_id), arq_pool)
        info = await job.result_info()
        if info is None:
            job_status = await job.status()
            if row["status"] == "queued" and job_status == JobStatus.in_progress:
                await mark_task_running(session, eng.schema_name, task_id)
                await session.commit()
                row = await _require_task(session, eng.schema_name, task_id)
            elif job_status == JobStatus.not_found:
                # Tâche orpheline : plus de job arq correspondant (le process a
                # pu mourir entre le commit `queued` et l'enqueue arq), et le
                # job n'a jamais tourné (pas de résultat) — jamais coincée
                # indéfiniment, on la clôt en échec.
                result = {"status": "failed", "exit_code": None, "reason": "orphaned"}
                await finalize_task(
                    session, eng.schema_name, task_id, status="failed", result=result
                )
                await append_audit(
                    session,
                    action="task.run",
                    actor_id=actor.id,
                    engagement_id=engagement_id,
                    target=str(row["tool"]),
                    params={"task_id": str(task_id), "status": "failed", "reason": "orphaned"},
                )
                await session.commit()
                row = await _require_task(session, eng.schema_name, task_id)
        else:
            result = info.result if info.success else {"status": "failed", "exit_code": None}
            new_status = str(result.get("status", "failed"))
            if str(row["tool"]) == "subfinder" and new_status == "done":
                parsed = SubfinderWrapper().parse(str(result.get("stdout", "")), str(row["target"]))
                await insert_discovered_assets(
                    session,
                    eng.schema_name,
                    engagement_id=engagement_id,
                    items=parsed.items,
                    discovered_by="subfinder",
                )
            elif str(row["tool"]) == "httpx" and new_status == "done":
                stdout = str(result.get("stdout", ""))
                parsed = get_wrapper("httpx").parse(stdout, str(row["target"]))
                await insert_discovered_assets(
                    session,
                    eng.schema_name,
                    engagement_id=engagement_id,
                    items=parsed.items,
                    discovered_by="httpx",
                )
            await finalize_task(session, eng.schema_name, task_id, status=new_status, result=result)
            await append_audit(
                session,
                action="task.run",
                actor_id=actor.id,
                engagement_id=engagement_id,
                target=str(row["tool"]),
                params={
                    "task_id": str(task_id),
                    "status": new_status,
                    "exit_code": result.get("exit_code"),
                },
            )
            await session.commit()
            row = await _require_task(session, eng.schema_name, task_id)

    return _task_out(row)


@router.post("/{task_id}/kill")
async def kill_task(
    engagement_id: uuid.UUID,
    task_id: uuid.UUID,
    actor: CurrentUser = Depends(require_role("analyst")),
    session: AsyncSession = Depends(get_session),
    arq_pool: ArqRedis = Depends(get_arq_pool),
) -> dict[str, str]:
    """Kill switch : pose le flag que le worker surveille pendant l'exécution."""
    eng = await _get_engagement(session, engagement_id)
    row = await _require_task(session, eng.schema_name, task_id)
    if row["status"] not in ("queued", "running"):
        raise HTTPException(status_code=409, detail="tâche déjà terminée")
    await arq_pool.set(f"job:cancel:{task_id}", "1", ex=3600)
    await append_audit(
        session,
        action="task.kill",
        actor_id=actor.id,
        engagement_id=engagement_id,
        target=str(row["tool"]),
        params={"task_id": str(task_id)},
    )
    await session.commit()
    return {"status": "kill_requested"}
