"""RunDriver — pilote d'un run persistant (P1a.5.2-S3).

Conception de référence : `docs/P1A_5_0_CONCEPTION_PARCOURS_PHASE_RUNNER.md`
(approuvée, révision P1a.5.0.3) §3.2 (RunDriver), §4 (machine à états),
§4.3 (heartbeat), §6.2 (détection), §7.1 (idempotence), §16 (P1a.5.2).

Parcours : run persistant (PostgreSQL, source de vérité) → RunDriver →
PhaseRunner → AgentTask persistée → Arq → Worker → résultat persisté.
Redis/Arq reste un mécanisme d'exécution asynchrone, jamais la source de
vérité du run ; le Worker ne reçoit aucun accès PostgreSQL (DEC-008).

Rôle du RunDriver (enveloppe du PhaseRunner existant, PAS une seconde
machine à états) :
- charger un run persistant (`services/runs.py`) et contrôler son état
  avant chaque opération ;
- piloter les phases dans l'ordre défini par le PhaseRunner existant
  (délégation à `PhaseRunner.run_phase_for_run`) ;
- maintenir le heartbeat PostgreSQL du run (§4.3/§6.2) dans une session
  dédiée (jamais la session du PhaseRunner, utilisée en concurrence) ;
- gérer les erreurs sans perdre l'état : un échec hors PhaseRunner est
  soldé `failed` via la transition CAS autorisée (§4.2) ; les modules en
  échec sont déjà soldés par le PhaseRunner lui-même.

Gardes normatives (ne pas relâcher) :
- un run soldé (`completed`/`failed`/`cancelled`/`resumed`, §4.2) n'est
  jamais ré-ouvert ni relancé ;
- un run `interrupted` est REFUSÉ : la reprise rapide à l'identique est
  interdite par défaut (règle cardinale §6.4.1 — preuve de neutralisation
  de l'ancien pilote non démontrable, Q-01 non arbitré). Aucun fencing
  Gateway supplémentaire n'est introduit ici ;
- un run `paused` (checkpoint humain en attente) n'est pas repris par le
  driver : la reprise passe par `PhaseRunner.approve_checkpoint_and_continue`
  (S4 exposera l'endpoint) ;
- le double lancement est arbitré par le CAS `pending -> running`
  (§4.2/§7.1) : le perdant ne lance rien ;
- la détection d'un heartbeat obsolète ne change AUCUN statut : elle
  expose un prédicat (`is_heartbeat_stale`) et une requête
  (`find_stale_active_runs`) ; la classification `interrupted` relève du
  réconciliateur (P1a.5.4), jamais du driver.

Heartbeat (§6.2) : intervalle 10 s ; seuil d'obsolescence
`3 × intervalle + marge 15 s ≈ 45 s`. Un run `pending` sans heartbeat
depuis plus de 5 min est également candidat à la réconciliation. Ces
constantes sont paramétrables (tests) sans changer les défauts.

Hors périmètre S3 : réconciliateur et reprise (P1a.5.4), bail de contrôle
PostgreSQL au lifespan (S5 — ce module ne le câble pas), cycle Egress
complet (P1a.5.3), Run API (S4).
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.execution.phase_runner import (
    CheckpointRequiredError,
    PhaseRunner,
    PhaseRunnerError,
)
from app.execution.phase_state import (
    ACTIVE_PHASE_STATUSES,
    SETTLED_PHASE_STATUSES,
    PhaseExecutionStatus,
)
from app.models.tables import PhaseExecution
from app.services.runs import transition_run

logger = logging.getLogger(__name__)

#: Intervalle de heartbeat du RunDriver (conception §6.2, proposition 10 s).
HEARTBEAT_INTERVAL_SECONDS = 10.0
#: Marge ajoutée au seuil d'obsolescence (conception §6.2 : seuil ≈ 45 s).
HEARTBEAT_STALENESS_MARGIN_SECONDS = 15.0
#: Âge maximal d'un `pending` sans heartbeat avant candidature (§6.2 : 5 min).
PENDING_WITHOUT_HEARTBEAT_MAX_AGE_SECONDS = 300.0


class RunDriverError(Exception):
    """Erreur du RunDriver (run introuvable, état incompatible)."""


@dataclass(frozen=True, slots=True)
class RunDriveResult:
    """Résultat d'un pilotage de run par le RunDriver.

    `status` est le statut persistant du run en fin de pilotage (ou le
    statut constaté au refus/no-op). `note` explique les refus explicites
    (soldé, interrompu, paused, course perdue) — le driver ne relance
    jamais aveuglément (A1).
    """

    run_id: uuid.UUID
    status: str
    completed_modules: list[str]
    failed_module: str | None
    error: str | None
    note: str | None = None


def heartbeat_stale_after(
    *,
    interval_seconds: float = HEARTBEAT_INTERVAL_SECONDS,
    margin_seconds: float = HEARTBEAT_STALENESS_MARGIN_SECONDS,
) -> timedelta:
    """Seuil d'obsolescence du heartbeat : 3 × intervalle + marge (§6.2)."""
    return timedelta(seconds=3 * interval_seconds + margin_seconds)


def is_heartbeat_stale(
    run: PhaseExecution,
    *,
    now: datetime | None = None,
    interval_seconds: float = HEARTBEAT_INTERVAL_SECONDS,
    margin_seconds: float = HEARTBEAT_STALENESS_MARGIN_SECONDS,
) -> bool:
    """Vrai si le heartbeat du run est obsolète au sens du §6.2.

    Détection PURE : ne change aucun statut. Un heartbeat obsolète ne
    prouve pas la mort du processus pilote (§6.4.2) et n'autorise aucune
    reprise — la classification `interrupted` relève du réconciliateur
    (P1a.5.4). Règles :
    - `heartbeat_at` présent : obsolète si `now - heartbeat_at > seuil` ;
    - `heartbeat_at` absent et run `pending` : obsolète si le run a plus
      de 5 min (candidat §6.2) ;
    - `heartbeat_at` absent et run actif non-`pending` : obsolète (aucune
      preuve de vie — lignes legacy antérieures au heartbeat).
    """
    instant = now or datetime.now(UTC)
    if run.heartbeat_at is not None:
        return instant - run.heartbeat_at > heartbeat_stale_after(
            interval_seconds=interval_seconds, margin_seconds=margin_seconds
        )
    if run.status == PhaseExecutionStatus.PENDING.value:
        created = run.created_at
        return created is not None and (
            instant - created
            > timedelta(seconds=PENDING_WITHOUT_HEARTBEAT_MAX_AGE_SECONDS)
        )
    return True


async def touch_heartbeat(session: AsyncSession, run_id: uuid.UUID) -> bool:
    """Heartbeat persistant : `UPDATE ... SET heartbeat_at=now()` borné aux
    runs actifs. Retourne True si la ligne était active (heartbeat écrit).

    L'appelant COMMIT (écriture compatible avec le cycle transactionnel :
    une session dédiée courte par touche, jamais la session du
    PhaseRunner). Aucune transition de statut n'est impliquée.
    """
    from typing import Any, cast

    from sqlalchemy.engine import CursorResult

    result = cast(
        "CursorResult[Any]",
        await session.execute(
            update(PhaseExecution)
            .where(
                PhaseExecution.id == run_id,
                PhaseExecution.status.in_(
                    [status.value for status in ACTIVE_PHASE_STATUSES]
                ),
            )
            .values(heartbeat_at=func.now(), updated_at=func.now())
        ),
    )
    return result.rowcount == 1


async def find_stale_active_runs(
    session: AsyncSession,
    *,
    now: datetime | None = None,
    interval_seconds: float = HEARTBEAT_INTERVAL_SECONDS,
    margin_seconds: float = HEARTBEAT_STALENESS_MARGIN_SECONDS,
) -> list[PhaseExecution]:
    """Runs actifs au heartbeat obsolète (détection seule, §6.2).

    Ne change AUCUN statut : le réconciliateur (P1a.5.4) est seul
    habilité à classer `interrupted`. Fournit au réconciliateur et aux
    opérateurs la liste des candidats, jamais une reprise automatique.
    """
    result = await session.execute(
        select(PhaseExecution).where(
            PhaseExecution.status.in_(
                [status.value for status in ACTIVE_PHASE_STATUSES]
            )
        )
    )
    instant = now or datetime.now(UTC)
    return [
        run
        for run in result.scalars().all()
        if is_heartbeat_stale(
            run,
            now=instant,
            interval_seconds=interval_seconds,
            margin_seconds=margin_seconds,
        )
    ]


class RunDriver:
    """Pilote le cycle de vie d'un run persistant via le PhaseRunner.

    Le driver reçoit une fabrique de sessions (`async_sessionmaker`) et
    une fabrique de PhaseRunner (`PhaseRunner(session)`). Chaque touche
    de heartbeat utilise sa propre session courte : la session du
    PhaseRunner n'est jamais utilisée concurremment (une AsyncSession
    n'est pas sûre en accès simultané).
    """

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        phase_runner_factory: Callable[[AsyncSession], PhaseRunner],
        *,
        heartbeat_interval_seconds: float = HEARTBEAT_INTERVAL_SECONDS,
        heartbeat_margin_seconds: float = HEARTBEAT_STALENESS_MARGIN_SECONDS,
    ) -> None:
        if heartbeat_interval_seconds <= 0:
            raise ValueError("heartbeat_interval_seconds doit être > 0")
        self._sessions = session_factory
        self._runner_factory = phase_runner_factory
        self._heartbeat_interval = float(heartbeat_interval_seconds)
        self._heartbeat_margin = float(heartbeat_margin_seconds)

    async def drive(self, run_id: uuid.UUID) -> RunDriveResult:
        """Pilote un run persistant jusqu'à son solde ou sa pause.

        Refus explicites (aucune exécution, aucun effet) :
        - run soldé (§4.2) : retourné tel quel, jamais ré-ouvert ;
        - run `interrupted` : reprise rapide interdite (Q-01, §6.4.1) —
          la voie est la reprise explicite (successeur, P1a.5.4) ;
        - run `paused` : checkpoint humain en attente, reprise par
          `approve_checkpoint_and_continue` ;
        - course perdue sur `pending -> running` (CAS §4.2) : un autre
          driver pilote déjà ce run.
        """
        async with self._sessions() as session:
            run = await session.get(PhaseExecution, run_id)
            if run is None:
                raise RunDriverError(f"run {run_id} introuvable")
            status = run.status

            if PhaseExecutionStatus(status) in SETTLED_PHASE_STATUSES:
                return RunDriveResult(
                    run_id=run_id,
                    status=status,
                    completed_modules=[],
                    failed_module=None,
                    error=run.error,
                    note="run soldé — aucune relance (A1, §4.2)",
                )
            if status == PhaseExecutionStatus.INTERRUPTED.value:
                return RunDriveResult(
                    run_id=run_id,
                    status=status,
                    completed_modules=[],
                    failed_module=None,
                    error=run.error,
                    note=(
                        "reprise rapide interdite par défaut (§6.4.1, Q-01) — "
                        "reprise explicite par successeur requise (P1a.5.4)"
                    ),
                )
            if status == PhaseExecutionStatus.PAUSED.value:
                return RunDriveResult(
                    run_id=run_id,
                    status=status,
                    completed_modules=[],
                    failed_module=None,
                    error=None,
                    note=(
                        "checkpoint humain en attente — "
                        "reprise par approve_checkpoint_and_continue"
                    ),
                )

            if status == PhaseExecutionStatus.PENDING.value:
                won = await transition_run(
                    session, run_id, PhaseExecutionStatus.RUNNING, "pending"
                )
                await session.commit()
                if not won:
                    current = await session.get(PhaseExecution, run_id)
                    current_status = (
                        current.status if current is not None else "unknown"
                    )
                    return RunDriveResult(
                        run_id=run_id,
                        status=current_status,
                        completed_modules=[],
                        failed_module=None,
                        error=None,
                        note=(
                            "course perdue sur pending->running (CAS) — "
                            "autre pilote, aucune exécution"
                        ),
                    )

            # Heartbeat initial immédiat : preuve de vie avant tout effet.
            await touch_heartbeat(session, run_id)
            await session.commit()

        heartbeat_task = asyncio.create_task(
            self._heartbeat_loop(run_id), name=f"run-heartbeat-{run_id}"
        )
        try:
            async with self._sessions() as session:
                runner = self._runner_factory(session)
                phase_result = await runner.run_phase_for_run(run_id)
            return RunDriveResult(
                run_id=run_id,
                status=phase_result.status,
                completed_modules=list(phase_result.completed_modules),
                failed_module=phase_result.failed_module,
                error=phase_result.error,
            )
        except CheckpointRequiredError:
            async with self._sessions() as session:
                run = await session.get(PhaseExecution, run_id)
                status = run.status if run is not None else "paused"
            return RunDriveResult(
                run_id=run_id,
                status=status,
                completed_modules=[],
                failed_module=None,
                error=None,
                note="checkpoint humain requis — run en pause",
            )
        except PhaseRunnerError as exc:
            await self._settle_failed(run_id, str(exc))
            return RunDriveResult(
                run_id=run_id,
                status="failed",
                completed_modules=[],
                failed_module=None,
                error=str(exc),
            )
        finally:
            heartbeat_task.cancel()
            try:
                await heartbeat_task
            except asyncio.CancelledError:
                pass

    async def _heartbeat_loop(self, run_id: uuid.UUID) -> None:
        """Touches périodiques dans des sessions dédiées courtes.

        Un échec transitoire de touche est journalisé et ne tue pas le
        pilotage (le seuil d'obsolescence absorbe les retards bornés) ;
        une touche refusée (run plus actif) arrête la boucle : le run a
        été soldé concurremment, le driver le constatera lui-même.
        """
        while True:
            await asyncio.sleep(self._heartbeat_interval)
            try:
                async with self._sessions() as session:
                    touched = await touch_heartbeat(session, run_id)
                    await session.commit()
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001 — transitoire : journalisé, pilotage poursuivi
                logger.warning(
                    "heartbeat du run %s échoué (transitoire), pilotage poursuivi",
                    run_id,
                    exc_info=True,
                )
                continue
            if not touched:
                logger.warning(
                    "heartbeat du run %s refusé (run plus actif) — boucle arrêtée",
                    run_id,
                )
                return

    async def _settle_failed(self, run_id: uuid.UUID, error: str) -> None:
        """Solde un run en échec via le CAS autorisé (§4.2), sans perdre l'erreur.

        Si le PhaseRunner a déjà soldé le run (cas nominal d'un module en
        échec), le CAS retourne False et rien n'est réécrit.
        """
        async with self._sessions() as session:
            won = await transition_run(
                session,
                run_id,
                PhaseExecutionStatus.FAILED,
                (
                    PhaseExecutionStatus.PENDING,
                    PhaseExecutionStatus.RUNNING,
                    PhaseExecutionStatus.PAUSED,
                ),
            )
            if won:
                run = await session.get(PhaseExecution, run_id)
                if run is not None:
                    run.error = error
            await session.commit()


__all__ = [
    "HEARTBEAT_INTERVAL_SECONDS",
    "HEARTBEAT_STALENESS_MARGIN_SECONDS",
    "PENDING_WITHOUT_HEARTBEAT_MAX_AGE_SECONDS",
    "RunDriveResult",
    "RunDriver",
    "RunDriverError",
    "find_stale_active_runs",
    "heartbeat_stale_after",
    "is_heartbeat_stale",
    "touch_heartbeat",
]
