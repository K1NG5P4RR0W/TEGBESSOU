"""Run API — lancement et consultation des runs (P1a.5.2-S4).

Conception de référence : `docs/P1A_5_0_CONCEPTION_PARCOURS_PHASE_RUNNER.md`
§11 (contrat API), §12.2 (garde C6), §7.1–7.2 (idempotence), §16 (P1a.5.2).

Parcours officiel unique : ``API -> create_run -> RunDriver -> PhaseRunner
-> AgentTask -> Arq``. L'API n'orchestre rien : elle vérifie, acquiert le
verrou Egress de façon SYNCHRONE avant acceptation (A2 : 409 immédiat si
détenu par un autre engagement, jamais de file d'attente), crée le run via
le service transactionnel S2 (`services/runs.create_run`), puis remet le
pilotage au `RunDriver` (S3) dans une tâche de fond enregistrée. Le 202
n'est émis qu'après commit PostgreSQL ET prise en charge du driver
(tâche créée) — jamais sur un lancement annoncé à tort.

Hors périmètre S4 (misions suivantes, non anticipés ici) : checkpoints/
annulation/reprise (P1a.5.4), cycle Egress complet — publication
dynamique, accusé watcher, sonde Worker, révocation (P1a.5.3), bail de
contrôle Gateway au lifespan (S5). Aucune transition d'état n'est inventée
pour les échecs intermédiaires : un run persisté en `pending` dont la
prise en charge a échoué reste `pending`, visible en consultation, et le
202 n'est pas émis (503) — la réconciliation relève de P1a.5.4.

Decisions de cadrage S4 intégrées :

- D-01 : rôle minimum `analyst` pour lancer ; `viewer` pour consulter.
- D-06 : lancement de phase uniquement en v1 — tout champ hors contrat
  (`workflow_id`, …) est refusé 422 (`extra="forbid"`).
- D-07 : une `WorkflowExecution` par run (porté par `create_run`).
- C6 + garde S4.1 §4 : tant que le cycle complet de politique Egress
  (P1a.5.3) n'est pas intégré (`EGRESS_POLICY_CYCLE_AVAILABLE=False`),
  une phase contenant des modules réseau est refusée 409 + audit
  `run.refused_network_egress_unavailable`, AVANT acquisition du verrou
  et création — en mode statique comme dynamique. Classification
  strictement fail-closed (`ModuleSpec.requires_network`, C-R1a) :
  seul un `false` explicite cohérent atteste le local.
- `module_overrides` : validés contre le registre, puis persistés dans
  `engagement_modules` (mécanisme existant consommé par le PhaseRunner)
  dans la même transaction que la création du run.
- Idempotence : rejeu de même clé + même phase retourné tel quel
  (`idempotent_replay=true`, aucun second effet, aucune relance) ; même
  clé + phase différente = 409. Le rejeu est servi AVANT l'acquisition
  du verrou (un run actif détenu par ailleurs ne doit pas transformer un
  rejeu légitime en 409 de verrou). H2 : le rejeu n'est confirmé 202 que
  si la prise en charge est prouvée (tâche vivante, run soldé ou `paused`
  sur checkpoint) ; un run `pending`/`running`/`interrupted` sans
  pilote reçoit un 409 explicite — jamais de faux 202, aucune
  replanification aveugle (réconciliation : P1a.5.4).
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser, get_current_user, get_session, require_role
from app.core.config import EGRESS_POLICY_CYCLE_AVAILABLE, egress_dynamic_enabled
from app.core.control_lock import ControlLockLostError, assert_state_control_held
from app.execution.module_registry import ModuleRegistryService
from app.execution.phase_state import (
    ACTIVE_PHASE_STATUSES,
    SETTLED_PHASE_STATUSES,
    PhaseExecutionStatus,
)
from app.models.tables import (
    Checkpoint,
    Engagement,
    EngagementModule,
    ModuleRegistry,
    PhaseExecution,
)
from app.security.audit import append_audit
from app.security.egress_lock import (
    EgressLock,
    EgressLockLostError,
    EgressLockUnavailable,
)
from app.services.egress_policy_cycle import EgressPolicyCycle, RevocationResult
from app.services.runs import (
    RunConflictError,
    create_run,
    get_active_run,
    get_run,
    get_run_modules,
    list_runs,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/engagements/{engagement_id}/runs", tags=["runs"])

LEASE_MIN_MS = 5000
LEASE_MAX_MS = 300_000
LEASE_DEFAULT_MS = 30_000

# Garde réseau prioritaire (mission P1a.5.2-S4.1 §4, revue indépendante S4 ;
# mise à jour P1a.5.3/V1-E2) : le cycle complet de politique Egress —
# publication signée sous bail, accusé d'activation du watcher, sonde
# Worker, révocation en trois temps — est CÂBLÉ par la composition
# (`egress_policy_cycle`) UNIQUEMENT en mode dynamique explicitement
# déclaré et provisionné (clé privée, volumes, sources OSINT). Tant que ce
# cycle n'est pas disponible pour ce Gateway (flag de validation False et
# cycle non câblé), AUCUN module classé réseau ne peut être lancé via la
# Run API — et le mode statique refuse désormais toujours le réseau (garde
# C6 réintroduite par P1a.5.3). Un `EGRESS_DYNAMIC` accidentel ne
# licencie rien tant que le cycle n'est pas câblé ; une politique
# résiduelle dans le volume ne prouve ni l'appartenance au run courant, ni
# le respect de DEC-010 pour ce run-ci ; le deny-by-default du sas n'est
# pas une preuve suffisante. Seuls les runs dont tous les modules
# effectifs sont attestés locaux (`ModuleSpec.requires_network is False`,
# C-R1a) restent lançables en mode statique.
# La constante `EGRESS_POLICY_CYCLE_AVAILABLE` vit dans `app/core/config.py`
# (source unique partagée avec la réassertion au point d'exécution du
# PhaseRunner, S5/R1) : elle reste `False` — le flip est la dernière
# opération du lot V1-E2, après revue indépendante (programme PROGRAMME_V1).


# --------------------------------------------------------------------------- #
# Schémas d'entrée/sortie                                                     #
# --------------------------------------------------------------------------- #


class EgressIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lease_ms: int = Field(default=LEASE_DEFAULT_MS, ge=LEASE_MIN_MS, le=LEASE_MAX_MS)


class RunCreateIn(BaseModel):
    """Charge de lancement v1 (D-06 : phase uniquement, rien d'autre)."""

    model_config = ConfigDict(extra="forbid")

    phase: str = Field(..., min_length=1, max_length=100)
    module_overrides: dict[str, bool] | None = None
    egress: EgressIn | None = None


class EgressAcceptedOut(BaseModel):
    lock_epoch: int
    acquired_at: datetime


class RunAcceptedOut(BaseModel):
    run_id: str
    workflow_execution_id: str | None
    engagement_id: str
    phase: str
    attempt: int
    status: str
    egress: EgressAcceptedOut
    idempotent_replay: bool = False


class ModuleOut(BaseModel):
    module_id: str
    status: str
    attempt: int
    task_id: str
    started_at: datetime | None = None
    finished_at: datetime | None = None
    assets_count: int | None = None
    error: str | None = None


class PendingCheckpointOut(BaseModel):
    id: str
    module_id: str | None
    status: str


class EgressStateOut(BaseModel):
    lock_epoch: int | None
    policy_version: int | None
    revocation_state: str | None


class RunSummaryOut(BaseModel):
    run_id: str
    workflow_execution_id: str | None
    engagement_id: str
    phase: str
    attempt: int
    status: str
    started_at: datetime | None = None
    heartbeat_at: datetime | None = None
    completed_at: datetime | None = None
    created_at: datetime | None = None
    error: str | None = None
    egress: EgressStateOut


class RunDetailOut(RunSummaryOut):
    modules: list[ModuleOut]
    pending_checkpoint: PendingCheckpointOut | None = None


# --------------------------------------------------------------------------- #
# Résolution des composants de composition (app.state, S4.4)                  #
# --------------------------------------------------------------------------- #


def _run_effectively_driven(request: Request, run: PhaseExecution) -> bool:
    """Vrai si la prise en charge du run est effectivement prouvée (H2).

    Preuves recevables, dans le processus courant :
    - une tâche de pilotage enregistrée (`app.state.run_tasks`) et non
      terminée pour ce `run_id` (le driver est actif : CAS `pending ->
      running` arbitré par lui, §7.1) ;
    - un run soldé (`completed`/`failed`/`cancelled`/`resumed`) : il a
      été effectivement piloté jusqu'à son solde ;
    - un run `paused` : pilotage volontairement suspendu sur checkpoint
      humain en attente (reprise par `approve_checkpoint_and_continue`),
      pas un run orphelin.

    Un run `pending`/`running`/`interrupted` sans tâche vivante n'est
    PAS pris en charge : soit la prise en charge a échoué après commit
    (503 initial), soit le pilote est mort. La reprise des orphelins
    relève de la réconciliation P1a.5.4 — jamais d'un rejeu aveugle.
    """
    task = _run_tasks(request).get(run.id)
    if task is not None and not task.done():
        return True
    if run.status == PhaseExecutionStatus.PAUSED.value:
        return True
    return run.status in {status.value for status in SETTLED_PHASE_STATUSES}


def _assert_replay_driven(request: Request, run: PhaseExecution) -> None:
    """Rejeu idempotent : jamais de faux 202 pour un run non pris en charge.

    Lève 409 explicite (le run existe, identifié, mais aucun pilotage
    n'est actif) plutôt qu'un 202 laissant croire à une prise en charge.
    Aucune replanification aveugle, aucune transition inventée : la
    réconciliation/reprise des orphelins est P1a.5.4.
    """
    if _run_effectively_driven(request, run):
        return
    raise HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail={
            "detail": (
                "run existant non pris en charge : aucun pilotage actif "
                "(reprise des orphelins réservée à P1a.5.4, aucun lancement "
                "annoncé à tort)"
            ),
            "run_id": str(run.id),
            "status": run.status,
            "driven": False,
        },
    )


def _assert_control_held(request: Request) -> None:
    """Autorité Gateway effective avant acceptation d'un run (S5/§7.4).

    Bail présent et perdu = 503 fail-closed, aucun effet (ni verrou Egress
    acquis, ni run créé). Bail absent de `app.state` (lifespan contourné
    par les clients ASGI de test) ou explicitement désactivé = pas de gate
    (voir `assert_state_control_held`).
    """
    try:
        assert_state_control_held(request.app.state)
    except ControlLockLostError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "autorité de contrôle Gateway perdue (fail-closed, S5) : "
                "lancement refusé, aucun run créé"
            ),
        ) from exc


def _egress_lock(request: Request) -> EgressLock | None:
    lock = getattr(request.app.state, "egress_lock", None)
    return lock if isinstance(lock, EgressLock) else None


def _run_tasks(request: Request) -> dict[uuid.UUID, asyncio.Task[Any]]:
    tasks = getattr(request.app.state, "run_tasks", None)
    if not isinstance(tasks, dict):
        tasks = {}
        request.app.state.run_tasks = tasks
    return tasks


def _schedule_drive(
    request: Request,
    run_id: uuid.UUID,
    *,
    lease_handle: Any,
) -> None:
    """Prise en charge du RunDriver : tâche de fond enregistrée.

    Le driver pilote le run (CAS `pending -> running` arbitre toute
    course) ; le handle du bail est libéré conditionnellement en fin de
    pilotage, quoi qu'il arrive. Un échec du driver est journalisé (il
    solde le run en `failed` via les transitions autorisées, S3) — l'API
    ne masque rien et n'invente aucune transition.
    """
    factory = getattr(request.app.state, "run_driver_factory", None)
    if factory is None:
        raise RuntimeError("composition RunDriver absente (app.state.run_driver_factory)")
    driver = factory(lease_handle)
    lock: EgressLock | None = getattr(request.app.state, "egress_lock", None)

    async def _drive_and_release() -> None:
        try:
            await driver.drive(run_id)
        except Exception:  # noqa: BLE001 — journalisé, jamais masqué par l'API
            logger.exception("pilotage du run %s échoué hors PhaseRunner", run_id)
        finally:
            if isinstance(lock, EgressLock) and lease_handle is not None:
                # Gate de libération (A4/M9, P1a.5.3 §8-7/§10.3) : la
                # libération n'est légitime que si rien n'a été publié
                # (`not_needed`) OU si la désactivation de la politique est
                # prouvée par l'accusé watcher (`confirmed`). `pending`,
                # `failed_incident` ou état illisible => RÉTENTION
                # volontaire du verrou (watchdog vivant) en attente de
                # récupération contrôlée (revoke-retry opérateur,
                # réconciliateur P1a.5.4). Jamais de libération sur une
                # expiration de bail ou de TTL sans accusé (C1).
                state, retained_engagement = await _revocation_gate_state(
                    request, run_id
                )
                if state in (None, "not_needed", "confirmed"):
                    try:
                        await lock.release(lease_handle)
                    except Exception:  # noqa: BLE001 — bail borné : expiration en dernier ressort
                        logger.warning(
                            "libération du verrou Egress du run %s échouée (expiration du bail)",
                            run_id,
                            exc_info=True,
                        )
                else:
                    logger.error(
                        "egress.lock.retained run=%s etat_revocation=%s — verrou "
                        "conservé (A4, P1a.5.3) ; récupération via revoke-retry "
                        "(lead) ou réconciliateur (P1a.5.4)",
                        run_id,
                        state,
                    )
                    retained = getattr(request.app.state, "retained_egress_leases", None)
                    if isinstance(retained, dict) and retained_engagement is not None:
                        retained[str(retained_engagement)] = lease_handle

    task = asyncio.create_task(_drive_and_release(), name=f"run-drive-{run_id}")
    tasks = _run_tasks(request)
    tasks[run_id] = task

    def _forget(_task: asyncio.Task[Any], rid: uuid.UUID = run_id) -> None:
        if tasks.get(rid) is _task:
            tasks.pop(rid, None)

    task.add_done_callback(_forget)


# --------------------------------------------------------------------------- #
# Helpers                                                                     #
# --------------------------------------------------------------------------- #


async def _get_engagement_or_404(session: AsyncSession, engagement_id: uuid.UUID) -> Engagement:
    eng = await session.get(Engagement, engagement_id)
    if eng is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="engagement introuvable")
    return eng


async def _revocation_gate_state(
    request: Request, run_id: uuid.UUID
) -> tuple[str | None, uuid.UUID | None]:
    """Gate de libération du verrou (A4/M9, P1a.5.3 §10.3).

    Retourne (état de révocation persisté, engagement du run). Une session
    dédiée courte est utilisée (jamais la session du PhaseRunner). Toute
    panne de lecture retourne `("unknown", None)` => rétention fail-closed :
    sans preuve lisible, le verrou n'est jamais libéré.
    """
    factory = getattr(request.app.state, "sessionmaker", None)
    if factory is None:
        return "unknown", None
    try:
        async with factory() as session:
            run = await session.get(PhaseExecution, run_id)
            if run is None:
                return "unknown", None
            return run.revocation_state, run.engagement_id
    except Exception:  # noqa: BLE001 — lecture impossible = rétention fail-closed
        logger.warning(
            "lecture de l'état de révocation du run %s impossible — "
            "rétention du verrou (fail-closed)",
            run_id,
            exc_info=True,
        )
        return "unknown", None


async def _release_quietly(lock: EgressLock, handle: Any) -> None:
    try:
        await lock.release(handle)
    except Exception:  # noqa: BLE001 — bail borné : expiration en dernier ressort
        logger.warning("libération du verrou Egress en échec (expiration du bail)", exc_info=True)


def _accepted_out(
    run: PhaseExecution, *, epoch: int | None, acquired_at: datetime, replay: bool
) -> RunAcceptedOut:
    return RunAcceptedOut(
        run_id=str(run.id),
        workflow_execution_id=str(run.workflow_execution_id) if run.workflow_execution_id else None,
        engagement_id=str(run.engagement_id),
        phase=run.phase,
        attempt=int(run.attempt or 1),
        status=run.status,
        egress=EgressAcceptedOut(lock_epoch=int(epoch or 0), acquired_at=acquired_at),
        idempotent_replay=replay,
    )


async def _run_detail(session: AsyncSession, run: PhaseExecution) -> RunDetailOut:
    modules = await get_run_modules(session, run.id)
    checkpoint = await session.scalar(
        select(Checkpoint).where(
            Checkpoint.phase_execution_id == run.id,
            Checkpoint.kind == "human",
            Checkpoint.status == "pending",
        )
    )
    return RunDetailOut(
        run_id=str(run.id),
        workflow_execution_id=str(run.workflow_execution_id) if run.workflow_execution_id else None,
        engagement_id=str(run.engagement_id),
        phase=run.phase,
        attempt=int(run.attempt or 1),
        status=run.status,
        started_at=run.started_at,
        heartbeat_at=run.heartbeat_at,
        completed_at=run.completed_at,
        created_at=run.created_at,
        error=run.error,
        egress=EgressStateOut(
            lock_epoch=run.egress_epoch,
            policy_version=run.policy_version,
            revocation_state=run.revocation_state,
        ),
        modules=[
            ModuleOut(
                module_id=m.module_id,
                status=m.status,
                attempt=int(m.attempt or 1),
                task_id=str(m.id),
                started_at=m.started_at,
                finished_at=m.finished_at,
                assets_count=m.assets_count,
                error=m.error,
            )
            for m in modules
        ],
        pending_checkpoint=(
            PendingCheckpointOut(
                id=str(checkpoint.id), module_id=checkpoint.module_id, status=checkpoint.status
            )
            if checkpoint is not None
            else None
        ),
    )


def _run_summary(run: PhaseExecution) -> RunSummaryOut:
    return RunSummaryOut(
        run_id=str(run.id),
        workflow_execution_id=str(run.workflow_execution_id) if run.workflow_execution_id else None,
        engagement_id=str(run.engagement_id),
        phase=run.phase,
        attempt=int(run.attempt or 1),
        status=run.status,
        started_at=run.started_at,
        heartbeat_at=run.heartbeat_at,
        completed_at=run.completed_at,
        created_at=run.created_at,
        error=run.error,
        egress=EgressStateOut(
            lock_epoch=run.egress_epoch,
            policy_version=run.policy_version,
            revocation_state=run.revocation_state,
        ),
    )


# --------------------------------------------------------------------------- #
# S4.1 — Lancement                                                            #
# --------------------------------------------------------------------------- #


@router.post("", status_code=status.HTTP_202_ACCEPTED)
async def launch_run(
    engagement_id: uuid.UUID,
    body: RunCreateIn,
    request: Request,
    actor: CurrentUser = Depends(require_role("analyst")),
    session: AsyncSession = Depends(get_session),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key", max_length=128),
) -> RunAcceptedOut:
    """Lance un run de phase : verrou synchrone, création, prise en charge.

    Ordre normatif (§11.1/A2) : engagement actif → rejeu idempotent →
    phase connue + garde C6 → composition disponible → acquisition
    SYNCHRONE du verrou (409 si détenu, 503 si Redis indisponible) →
    `create_run` transactionnel (+ epoch/token persistés, surcharges
    modules, audit `run.accepted`) → commit → tâche RunDriver créée.
    Tout échec avant le 202 libère le verrou et ne laisse aucun run
    annoncé à tort ; un échec de prise en charge après commit laisse le
    run `pending` visible en consultation (aucune transition inventée).
    """
    # S5 : l'autorité de contrôle est vérifiée AVANT tout effet — un bail
    # perdu refuse l'acceptation (503), y compris un rejeu idempotent qui
    # ne produirait aucun effet nouveau mais certifierait une prise en
    # charge que ce processus ne peut plus assurer.
    _assert_control_held(request)
    engagement_id_value = engagement_id
    eng = await _get_engagement_or_404(session, engagement_id)
    if eng.status != "active":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="engagement non actif")

    key = idempotency_key.strip() if idempotency_key else None
    if key:
        existing = await session.scalar(
            select(PhaseExecution).where(
                PhaseExecution.engagement_id == engagement_id_value,
                PhaseExecution.idempotency_key == key,
            )
        )
        if existing is not None:
            if existing.phase != body.phase:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="idempotence : même clé, charge différente (phase)",
                )
            # H2 : un run retrouvé mais jamais pris en charge (échec de
            # prise en charge après commit, 503 initial) ne doit pas être
            # confirmé par un faux 202 — 409 explicite, aucune relance.
            _assert_replay_driven(request, existing)
            return _accepted_out(
                existing,
                epoch=existing.egress_epoch,
                acquired_at=datetime.now(UTC),
                replay=True,
            )

    # Phase connue + modules effectifs (mode engagement + surcharges DB
    # et surcharges de la charge, validées contre le registre).
    registry = ModuleRegistryService(session)
    modules = await registry.load_all(agent=body.phase)
    if not modules:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"phase inconnue : {body.phase!r}",
        )
    overrides = body.module_overrides or {}
    for module_id in overrides:
        row = await session.get(ModuleRegistry, module_id)
        if row is None or row.status != "active":
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"module inconnu dans module_overrides : {module_id!r}",
            )
    db_overrides = {
        row.module_id: row.enabled
        for row in (
            await session.scalars(
                select(EngagementModule).where(
                    EngagementModule.engagement_id == engagement_id_value
                )
            )
        ).all()
    }
    effective = registry.filter_enabled_for_engagement(
        registry.filter_by_mode(modules, eng.mode), {**db_overrides, **overrides}
    )

    # Garde réseau prioritaire (S4.1 §4 + P1a.5.3/V1-E2) : classification
    # C-R1a — tout module effectif non attesté local est réseau. Deux
    # refus distincts, tous deux fail-closed et AVANT verrou/création :
    # - mode statique (`EGRESS_DYNAMIC=0`, défaut) : refus C6 réintroduit
    #   par P1a.5.3 — le mode statique n'a pas de cycle de politique
    #   dynamique, aucun module réseau n'y est lançable ;
    # - mode dynamique déclaré mais cycle complet indisponible (non câblé
    #   ou non provisionné) : refus historique — un `EGRESS_DYNAMIC`
    #   accidentel, une politique résiduelle dans le volume ou le
    #   deny-by-default du sas ne licencient aucun trafic pour ce run.
    # La disponibilité du cycle vaut `EGRESS_POLICY_CYCLE_AVAILABLE` (flag
    # de validation, dernier flip après revue indépendante) OU cycle
    # câblé par la composition (mode dynamique + provisionnement complet —
    # V1-E2). Le flag reste False : le câblage seul n'est pas une
    # validation.
    network_modules = [m.id for m in effective if m.requires_network]
    if network_modules:
        _dynamic = egress_dynamic_enabled()
        _cycle_wired = getattr(request.app.state, "egress_cycle", None) is not None
        _cycle_allowed = _dynamic and (EGRESS_POLICY_CYCLE_AVAILABLE or _cycle_wired)
        if not _cycle_allowed:
            if _dynamic:
                _reason = "egress_policy_cycle_not_integrated_p1a_5_3"
                _detail = (
                    "trafic réseau interdit tant que le cycle complet de politique "
                    "Egress (publication, accusé, sonde, révocation — P1a.5.3) "
                    "n'est pas intégré : phase contenant des modules réseau "
                    "refusée (fail-closed, quel que soit le mode Egress)"
                )
            else:
                _reason = "egress_static_mode_refusal_c6"
                _detail = (
                    "mode Egress statique (EGRESS_DYNAMIC=0, défaut fail-closed) : "
                    "le cycle de politique dynamique n'y est pas actif — phase "
                    "contenant des modules réseau refusée (garde C6, P1a.5.3)"
                )
            await append_audit(
                session,
                action="run.refused_network_egress_unavailable",
                actor_id=actor.id,
                engagement_id=engagement_id_value,
                target=body.phase,
                params={
                    "modules": network_modules,
                    "egress_mode": "dynamic" if _dynamic else "static",
                    "reason": _reason,
                },
            )
            await session.commit()
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=_detail)

    lock = _egress_lock(request)
    if lock is None or getattr(request.app.state, "run_driver_factory", None) is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="composition d'exécution indisponible (fail-closed, aucun run créé)",
        )

    lease_ms = body.egress.lease_ms if body.egress is not None else LEASE_DEFAULT_MS
    try:
        handle = await lock.acquire_with_watchdog(engagement_id_value, lease_ms=lease_ms)
    except EgressLockUnavailable as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="verrou Egress indisponible (fail-closed, aucun run créé)",
        ) from exc
    if handle is None:
        holder: dict[str, Any] = {}
        try:
            current = await lock.current_holder()
        except EgressLockUnavailable:
            current = None
        if current is not None:
            holder = {
                "holder_engagement_id": current.get("engagement_id"),
                "lock_epoch": current.get("epoch"),
            }
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "detail": "verrou Egress détenu par un autre engagement (séquentialité v1)",
                **holder,
            },
        )

    acquired_at = datetime.now(UTC)
    try:
        creation = await create_run(session, engagement_id_value, body.phase, idempotency_key=key)
        if not creation.created:
            # Course d'idempotence arbitrée par PostgreSQL : le run existe
            # déjà — aucun second effet, le bail ne sert pas (libéré).
            # H2 s'applique aussi ici : pas de faux 202 si le run existant
            # n'est pas effectivement pris en charge.
            await _release_quietly(lock, handle)
            if creation.run.phase != body.phase:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="idempotence : même clé, charge différente (phase)",
                )
            _assert_replay_driven(request, creation.run)
            return _accepted_out(
                creation.run,
                epoch=creation.run.egress_epoch,
                acquired_at=acquired_at,
                replay=True,
            )
        run = creation.run
        run.egress_epoch = handle.lease.epoch
        run.egress_token = handle.lease.token
        run.revocation_state = "not_needed"
        for module_id, enabled in overrides.items():
            existing_row = await session.get(EngagementModule, (engagement_id_value, module_id))
            if existing_row is None:
                session.add(
                    EngagementModule(
                        engagement_id=engagement_id_value,
                        module_id=module_id,
                        enabled=enabled,
                    )
                )
            else:
                existing_row.enabled = enabled
        await append_audit(
            session,
            action="run.accepted",
            actor_id=actor.id,
            engagement_id=engagement_id_value,
            target=str(run.id),
            params={
                "phase": body.phase,
                "attempt": int(run.attempt or 1),
                "lock_epoch": handle.lease.epoch,
                "idempotent_replay": False,
            },
        )
        await session.commit()
    except RunConflictError as exc:
        await session.rollback()
        await _release_quietly(lock, handle)
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except SQLAlchemyError as exc:
        await session.rollback()
        await _release_quietly(lock, handle)
        logger.warning(
            "création du run échouée (engagement=%s)", engagement_id_value, exc_info=True
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="création du run refusée (fail-closed, aucun run créé)",
        ) from exc

    try:
        _schedule_drive(request, run.id, lease_handle=handle)
    except Exception as exc:
        # Prise en charge échouée APRÈS commit : le run reste `pending`
        # (visible en consultation, réconciliation P1a.5.4) — le 202 n'est
        # JAMAIS émis, le bail est libéré, aucune transition n'est inventée.
        await _release_quietly(lock, handle)
        logger.error(
            "prise en charge RunDriver du run %s échouée (run pending conservé)",
            run.id,
            exc_info=True,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="prise en charge du run échouée (run pending, aucun lancement annoncé)",
        ) from exc

    return _accepted_out(run, epoch=handle.lease.epoch, acquired_at=acquired_at, replay=False)


# --------------------------------------------------------------------------- #
# S4.3 — Consultation                                                         #
# --------------------------------------------------------------------------- #


@router.get("/active")
async def get_active_run_endpoint(
    engagement_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    _: CurrentUser = Depends(get_current_user),
    phase: str | None = Query(default=None, max_length=100),
) -> RunDetailOut:
    """Run actif d'un engagement (ensemble actif §4.1, jamais un soldé).

    Avec `phase` : le run actif de cette phase. Sans : l'unique run actif
    de l'engagement, ou le plus récent s'il en existe plusieurs par phase
    (unicité PG par phase). 404 si aucun run actif.
    """
    await _get_engagement_or_404(session, engagement_id)
    if phase is not None:
        run = await get_active_run(session, engagement_id, phase)
    else:
        actives = await list_runs(
            session,
            engagement_id,
            status=[s.value for s in ACTIVE_PHASE_STATUSES],
            limit=1,
        )
        run = actives[0] if actives else None
    if run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="aucun run actif pour cet engagement"
        )
    return await _run_detail(session, run)


@router.get("")
async def list_runs_endpoint(
    engagement_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    _: CurrentUser = Depends(get_current_user),
    phase: str | None = Query(default=None, max_length=100),
    run_status: str | None = Query(default=None, alias="status", max_length=50),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> list[RunSummaryOut]:
    """Historique des runs d'un engagement (A7), anti-chronologique."""
    await _get_engagement_or_404(session, engagement_id)
    try:
        rows = await list_runs(
            session, engagement_id, phase=phase, status=run_status, limit=limit, offset=offset
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=f"statut inconnu : {exc}"
        ) from exc
    return [_run_summary(r) for r in rows]


@router.get("/{run_id}")
async def get_run_endpoint(
    engagement_id: uuid.UUID,
    run_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    _: CurrentUser = Depends(get_current_user),
) -> RunDetailOut:
    """Détail d'un run, borné à SON engagement (isolation inter-engagements)."""
    await _get_engagement_or_404(session, engagement_id)
    run = await get_run(session, run_id)
    if run is None or run.engagement_id != engagement_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="run introuvable")
    return await _run_detail(session, run)


# --------------------------------------------------------------------------- #
# P1a.5.3 / V1-E2 — Récupération contrôlée d'un incident de révocation (A4)   #
# --------------------------------------------------------------------------- #

egress_router = APIRouter(
    prefix="/engagements/{engagement_id}/egress", tags=["egress"]
)


@egress_router.post("/revoke-retry")
async def revoke_retry_endpoint(
    engagement_id: uuid.UUID,
    request: Request,
    actor: CurrentUser = Depends(require_role("lead")),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    """Rejeu opérateur d'une révocation en incident (§10.3, voie 1).

    Condition : un run de l'engagement en `revocation_state=failed_incident`.
    Le verrou est repris s'il est encore détenu par cet engagement avec un
    token courant (rétention A4 : watchdog vivant) ; sinon une acquisition
    neuve est tentée (D-03 : réessai sous nouveau bail + fencing valide).
    La révocation n'est confirmée QUE sur accusé de désactivation/non-
    activation ; succès => libération du verrou ; échec => l'incident reste
    bloquant (verrou conservé, 409). La voie réconciliateur (crash Gateway)
    relève de P1a.5.4.
    """
    _assert_control_held(request)
    run = await session.scalar(
        select(PhaseExecution)
        .where(
            PhaseExecution.engagement_id == engagement_id,
            PhaseExecution.revocation_state == "failed_incident",
        )
        .order_by(PhaseExecution.created_at.desc())
        .limit(1)
    )
    if run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="aucun incident de révocation (failed_incident) pour cet engagement",
        )
    cycle: EgressPolicyCycle | None = getattr(request.app.state, "egress_cycle", None)
    lock = _egress_lock(request)
    if cycle is None or lock is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="cycle Egress ou verrou indisponible (fail-closed)",
        )

    # Reprise du bail retenu (A4) si encore courant ; sinon acquisition neuve.
    retained: dict[Any, Any] = getattr(request.app.state, "retained_egress_leases", {})
    handle = None
    if isinstance(retained, dict):
        candidate = retained.get(str(engagement_id))
        if candidate is not None:
            retained.pop(str(engagement_id), None)
            try:
                await lock.assert_current(candidate.lease)
                handle = candidate
            except (EgressLockLostError, EgressLockUnavailable):
                handle = None  # bail expiré/perdu : acquisition neuve (D-03)
    if handle is None:
        try:
            handle = await lock.acquire(engagement_id, lease_ms=LEASE_DEFAULT_MS)
        except EgressLockUnavailable as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="verrou Egress indisponible (fail-closed)",
            ) from exc
        if handle is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="verrou Egress détenu par un autre engagement (séquentialité v1)",
            )

    try:
        result = await cycle.revoke(engagement_id, handle.lease, run_id=run.id)
    except Exception as exc:  # noqa: BLE001 — incident : journalisé, jamais masqué
        logger.exception("revoke-retry : révocation échouée (run %s)", run.id)
        result = RevocationResult(False, f"erreur inattendue : {exc}")

    if result.confirmed:
        await lock.release(handle)
        await append_audit(
            session,
            action="egress.policy.revoke_retry_succeeded",
            actor_id=actor.id,
            engagement_id=engagement_id,
            target=str(run.id),
            params={"policy_version": result.policy_version},
        )
        await session.commit()
        return {
            "status": "revoked",
            "run_id": str(run.id),
            "policy_version": result.policy_version,
        }

    # Échec : l'incident reste bloquant — le verrou est CONSERVÉ (rétention,
    # qu'il ait été repris ou nouvellement acquis) tant que la désactivation
    # n'est pas prouvée (§10.3 : jamais d'échec assimilé à un succès).
    if isinstance(retained, dict):
        retained[str(engagement_id)] = handle
    await append_audit(
        session,
        action="egress.policy.revoke_retry_failed",
        actor_id=actor.id,
        engagement_id=engagement_id,
        target=str(run.id),
        params={"reason": result.reason[:512]},
    )
    await session.commit()
    raise HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail=f"révocation toujours non prouvée (verrou conservé) : {result.reason}",
    )
