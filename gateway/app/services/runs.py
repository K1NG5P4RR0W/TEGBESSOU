"""Service de gestion des runs (PhaseExecution) — P1a.5.2-S2.

Conception de référence : `docs/P1A_5_0_CONCEPTION_PARCOURS_PHASE_RUNNER.md`
(approuvée, révision P1a.5.0.3) §4, §5.1a, §7.1, §7.2, §11.1–11.2, §16
(P1a.5.2), §17.1 (D-06, D-07). Décisions de cadrage P1a.5.2 respectées :
PostgreSQL source de vérité ; une exécution réelle possède son historique (A7) ;
une seule `WorkflowExecution` par run (D-07) ; aucune reprise aveugle (A1) ;
aucune reprise rapide à l'identique en v1 ; états/transitions non inventés
(machine à états : `app/execution/phase_state.py`, §4.2).

Rôle : opérations de persistance et de requête des `PhaseExecution` (runs), en
aval du schéma v007 (P1a.5.1). Ce service NE câble ni le RunDriver, ni la Run
API, ni le lifespan (périmètre S3/S4/S5) ; il fournit les primitives
réutilisables et testées.

Correctifs de la revue P1a.5.1 traités ici :

- **sélection du run actif** (`get_active_run`) : filtre par statut (ensemble
  actif §4.1) — ne retourne JAMAIS une exécution soldée, contrairement à
  `PhaseRunner._get_or_create_phase_execution` qui sélectionne par
  `(engagement_id, phase)` sans filtre de statut. L'adaptation de PhaseRunner
  (consommer `get_active_run` et cesser de créer une `WorkflowExecution` par
  phase, D-07) relève de **S3** (câblage RunDriver) ; ce service fournit le
  motif correct, testé.
- **historique vs exécution courante** : `list_runs` (historique complet, A7)
  vs `get_active_run` (exécution courante) — jamais confondus.
- **WorkflowExecution unique par run** (D-07) : `create_run` crée une
  `WorkflowExecution` de niveau run et la référence via
  `phase_execution.workflow_execution_id` ; aucune `WorkflowExecution` par phase.

Garanties :

- **idempotence** : clé client `idempotency_key` (unicité partielle
  `(engagement_id, idempotency_key)` v007) — rejeu = même run (`created=False`) ;
  l'index PostgreSQL est l'arbitre final en concurrence ;
- **unicité du run actif** : index partiel `(engagement_id, phase) WHERE actif`
  v007 — au plus un run actif par phase ; conflit → `RunConflictError` ;
- **atomicité** : `WorkflowExecution` + `PhaseExecution` insérées dans la même
  transaction (rollback intégral en cas de conflit — aucune `WorkflowExecution`
  orpheline) ;
- **concurrence** : pré-contrôles (UX) + index uniques PostgreSQL (arbitre final)
  ; en course, le perdant est rollbacké puis receve soit le rejeu idempotent,
  soit `RunConflictError` — jamais de doublon ;
- **transitions** : déléguées à `phase_state.transition_phase_execution` (CAS,
  §4.2) — le service n'invente aucune transition ; `pending → interrupted`
  n'est PAS introduit (ambiguïté §4.2/§6.2 reportée avant P1a.5.4) ;
- **filiation** : `resumed_from` (lignée successeur, C2) et références aux
  résultats (`agent_task.result_ref`) préservées.

Limites assumées : `attempt` = `max+1` par `(engagement, phase)` — la séquentialité
v1 (instance unique, un run actif par phase) borne la concurrence ; la création
concurrente de runs est arbitrée par l'index actif (un seul gagnant). La
validation « engagement actif » et la garde C6 (mode Egress statique) relèvent de
la Run API (S4), pas de ce service (la FK `engagements.id` garantit l'existence).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.execution.phase_state import (
    ACTIVE_PHASE_STATUSES,
    PhaseExecutionStatus,
    is_active_phase_status,
    transition_phase_execution,
)
from app.models.tables import AgentTaskRecord, PhaseExecution, WorkflowExecution
from app.services.agent_tasks import persist_agent_task


class RunServiceError(Exception):
    """Erreur du service de gestion des runs."""


class RunConflictError(RunServiceError):
    """Conflit d'état : run actif déjà en cours, ou idempotence en concurrence.

    La Run API (S4) mappe cette erreur vers un 409 (§11.1) ; le rejeu idempotent
    d'une même clé est plutôt servi par `created=False` (pas une erreur).
    """


@dataclass(frozen=True, slots=True)
class RunCreation:
    """Résultat de `create_run` : le run, sa WorkflowExecution (D-07), et le
    drapeau `created` (False = rejeu idempotent d'un run existant, §7.2)."""

    run: PhaseExecution
    workflow_execution: WorkflowExecution | None
    created: bool


def _active_status_values() -> list[str]:
    return [status.value for status in ACTIVE_PHASE_STATUSES]


async def _get_workflow_execution(
    session: AsyncSession, workflow_execution_id: uuid.UUID | None
) -> WorkflowExecution | None:
    if workflow_execution_id is None:
        return None
    return await session.get(WorkflowExecution, workflow_execution_id)


async def _next_attempt(session: AsyncSession, engagement_id: uuid.UUID, phase: str) -> int:
    """Tentative = `COALESCE(MAX(attempt),0)+1` pour (engagement, phase).

    L'historique des tentatives est préservé (A7) ; l'index partiel actif (v007)
    arbitre la concurrence (un seul run actif par phase à la fois).
    """
    current = await session.scalar(
        select(func.coalesce(func.max(PhaseExecution.attempt), 0)).where(
            PhaseExecution.engagement_id == engagement_id,
            PhaseExecution.phase == phase,
        )
    )
    return int(current or 0) + 1


async def get_active_run(
    session: AsyncSession, engagement_id: uuid.UUID, phase: str
) -> PhaseExecution | None:
    """Retourne le run ACTIF de (engagement, phase), ou None.

    Filtre par statut (ensemble actif §4.1 : pending/running/paused/interrupted) —
    ne retourne JAMAIS une exécution soldée (completed/failed/cancelled/resumed).
    Au plus une ligne (index partiel unique v007). C'est le motif correct de
    sélection « exécution courante », à distinguer de l'historique (`list_runs`).
    """
    result = await session.scalar(
        select(PhaseExecution).where(
            PhaseExecution.engagement_id == engagement_id,
            PhaseExecution.phase == phase,
            PhaseExecution.status.in_(_active_status_values()),
        )
    )
    return result


async def create_run(
    session: AsyncSession,
    engagement_id: uuid.UUID,
    phase: str,
    *,
    idempotency_key: str | None = None,
    methodology_version: str | None = None,
    resumed_from: uuid.UUID | None = None,
    workflow_id: str | None = None,
    workflow_version: str | None = None,
) -> RunCreation:
    """Crée un run : une `WorkflowExecution` (D-07, niveau run) + une
    `PhaseExecution` (pending, attempt, lignée), dans la même transaction.

    Idempotence : `idempotency_key` (clé client) — un rejeu de même clé retourne
    le run existant (`created=False`) sans second effet (§7.2). Unicité du run
    actif : un run actif existant sur (engagement, phase) lève
    `RunConflictError` (la Run API mappe vers 409). En concurrence, l'index
    PostgreSQL est l'arbitre final : le perdant est rollbacké puis reçoit le
    rejeu idempotent ou `RunConflictError` — jamais de doublon.

    `resumed_from` (C2) : identifiant de l'exécution interrompue remplacée par
    ce successeur (lignée) ; le successeur porte `attempt+1`. La mise en solde
    de l'ancien run (transition `interrupted → resumed`) relève de l'appelant
    (endpoint resume, S4) — ce service ne fait que persister la filiation.

    `workflow_id`/`workflow_version` : identifiants de la `WorkflowExecution` de
    niveau run. Défaut v1 (D-06, lancement de phase uniquement) : `workflow_id`
    = phase, `version` = `methodology_version` (ou 'unknown').

    Frontière transactionnelle : en cas de conflit (index unique), `create_run`
    rollback la transaction courante de la session — les objets ORM détenus par
    l'appelant sont alors expirés. L'appelant doit donc passer des identifiants
    primitifs (`engagement_id` en valeur) et traiter `create_run` comme
    l'opération principale de sa transaction (le commit lui appartient).
    """
    # 1. Rejeu idempotent (clé client) — arbitre final : index partiel
    #    (engagement_id, idempotency_key) WHERE NOT NULL (v007).
    if idempotency_key is not None:
        existing = await session.scalar(
            select(PhaseExecution).where(
                PhaseExecution.engagement_id == engagement_id,
                PhaseExecution.idempotency_key == idempotency_key,
            )
        )
        if existing is not None:
            return RunCreation(
                run=existing,
                workflow_execution=await _get_workflow_execution(
                    session, existing.workflow_execution_id
                ),
                created=False,
            )

    # 2. Unicité du run actif (index partiel v007) — pré-contrôle (UX) ;
    #    l'index PostgreSQL reste l'arbitre en concurrence (étape 4).
    active = await get_active_run(session, engagement_id, phase)
    if active is not None:
        raise RunConflictError(
            f"run actif déjà en cours sur la phase {phase!r} (run_id={active.id})"
        )

    # 3. Tentative = max+1 (historique préservé, A7).
    attempt = await _next_attempt(session, engagement_id, phase)

    # 4. D-07 : une WorkflowExecution par run + la PhaseExecution qui la référence.
    #    Le parent (workflow_execution) est flushé en premier (FK) dans la même
    #    transaction : l'atomicité est portée par la transaction (si l'insert du
    #    run viole un index unique ci-dessous, le rollback retire les deux lignes).
    #    id généré en Python pour connaître la référence avant le second flush.
    workflow_execution = WorkflowExecution(
        id=uuid.uuid4(),
        engagement_id=engagement_id,
        workflow_id=workflow_id or phase,
        version=workflow_version or methodology_version or "unknown",
        status="pending",
    )
    session.add(workflow_execution)
    await session.flush()  # parent de la FK inséré en premier (même transaction)
    run = PhaseExecution(
        engagement_id=engagement_id,
        phase=phase,
        status=PhaseExecutionStatus.PENDING.value,
        attempt=attempt,
        idempotency_key=idempotency_key,
        methodology_version=methodology_version,
        resumed_from=resumed_from,
        workflow_execution_id=workflow_execution.id,
    )
    session.add(run)
    try:
        await session.flush()
    except IntegrityError:
        # Course : l'index PG a fait foi. Rollback intégral (atomicité : ni run
        # ni WorkflowExecution orpheline), puis rejeu idempotent ou conflit.
        await session.rollback()
        if idempotency_key is not None:
            existing = await session.scalar(
                select(PhaseExecution).where(
                    PhaseExecution.engagement_id == engagement_id,
                    PhaseExecution.idempotency_key == idempotency_key,
                )
            )
            if existing is not None:
                return RunCreation(
                    run=existing,
                    workflow_execution=await _get_workflow_execution(
                        session, existing.workflow_execution_id
                    ),
                    created=False,
                )
        active = await get_active_run(session, engagement_id, phase)
        if active is not None:
            raise RunConflictError(
                f"run actif déjà en cours sur la phase {phase!r} (run_id={active.id})"
            ) from None
        raise
    return RunCreation(run=run, workflow_execution=workflow_execution, created=True)


async def get_run(session: AsyncSession, run_id: uuid.UUID) -> PhaseExecution | None:
    """Retourne un run par identifiant (tous statuts — historique compris)."""
    return await session.get(PhaseExecution, run_id)


async def list_runs(
    session: AsyncSession,
    engagement_id: uuid.UUID,
    *,
    phase: str | None = None,
    status: str | list[str] | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[PhaseExecution]:
    """Historique des runs d'un engagement (A7), ordre anti-chronologique.

    Filtres optionnels : `phase`, `status` (une valeur ou une liste, validées
    contre le vocabulaire §4.1). Distinct de `get_active_run` (exécution
    courante) : celui-ci liste tout l'historique, soldés compris.
    """
    stmt = select(PhaseExecution).where(PhaseExecution.engagement_id == engagement_id)
    if phase is not None:
        stmt = stmt.where(PhaseExecution.phase == phase)
    if status is not None:
        statuses = [status] if isinstance(status, str) else list(status)
        stmt = stmt.where(
            PhaseExecution.status.in_([PhaseExecutionStatus(s).value for s in statuses])
        )
    stmt = (
        stmt.order_by(PhaseExecution.created_at.desc(), PhaseExecution.attempt.desc())
        .limit(limit)
        .offset(offset)
    )
    return list((await session.execute(stmt)).scalars().all())


async def get_run_modules(session: AsyncSession, run_id: uuid.UUID) -> list[AgentTaskRecord]:
    """Lignes `agent_task` d'un run (tentatives par module), pour le détail §11.2."""
    result = await session.execute(
        select(AgentTaskRecord)
        .where(AgentTaskRecord.phase_execution_id == run_id)
        .order_by(AgentTaskRecord.module_id, AgentTaskRecord.attempt)
    )
    return list(result.scalars().all())


async def transition_run(
    session: AsyncSession,
    run_id: uuid.UUID,
    target: PhaseExecutionStatus | str,
    expected_from: PhaseExecutionStatus | str | Any,
) -> bool:
    """Transition CAS d'un run, déléguée à la machine à états (§4.2).

    Le service n'invente AUCUNE transition : `phase_state.transition_phase_execution`
    valide la transition contre la table §4.2 (`PhaseTransitionError` si interdite)
    puis applique le compare-and-swap PostgreSQL. `pending → interrupted` n'est
    pas introduit (ambiguïté §4.2/§6.2 reportée avant P1a.5.4). Retourne True si
    la transition s'applique (un seul gagnant en concurrence), False sinon.
    """
    return await transition_phase_execution(
        session, run_id=run_id, target=target, expected_from=expected_from
    )


async def persist_module_task(
    session: AsyncSession,
    run: PhaseExecution,
    task: Any,
    *,
    fencing_epoch: int | None = None,
    born_status: str = "pending",
) -> AgentTaskRecord:
    """Persiste une AgentTask pour un run via les opérations P1a.5.1 existantes.

    Délégué à `app.services.agent_tasks.persist_agent_task` (clé d'idempotence
    dérivée, `ON CONFLICT DO NOTHING`, arbitre PostgreSQL) en rattachant la
    `WorkflowExecution` du run (D-07). Le run doit être ACTIF : une tâche module
    appartient au run courant ; persister sur un run soldé corromprait l'historique
    (le successeur crée ses propres lignes — C2/§11.3). L'appelant (RunDriver, S3)
    doit COMMIT avant l'enqueue Arq (« écrit d'abord, enfile ensuite », §7.1-4).
    """
    if not is_active_phase_status(run.status):
        raise RunServiceError(
            f"run {run.id} non actif (status={run.status!r}) — "
            "persistance de tâche module refusée"
        )
    return await persist_agent_task(
        session,
        task,
        phase_execution=run,
        workflow_execution_id=run.workflow_execution_id,
        fencing_epoch=fencing_epoch,
        born_status=born_status,
    )


__all__ = [
    "RunCreation",
    "RunServiceError",
    "RunConflictError",
    "create_run",
    "get_active_run",
    "get_run",
    "list_runs",
    "get_run_modules",
    "transition_run",
    "persist_module_task",
]
