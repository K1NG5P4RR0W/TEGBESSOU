"""Machine à états du parcours Phase Runner et clés d'idempotence (P1a.5.1).

Conception de référence : `docs/P1A_5_0_CONCEPTION_PARCOURS_PHASE_RUNNER.md`
§4 (machine à états PhaseExecution), §4.4 (statuts corollaires agent_task),
§5.1b (clé d'idempotence dérivée), §6.4.1 (reprise rapide interdite par
défaut), §7.1 (couches d'idempotence).

Ce module est la **source unique** des ensembles de statuts et des tables de
transitions pour `PhaseExecution` (runs) et `agent_task` (lignes persistées).
Les services (`app/services/runs.py`, `app/services/agent_tasks.py`) et
l'exécution (`phase_runner`, `run_driver`, Run API) consomment ces tables —
aucun d'eux n'invente une transition.

Règles cardinales implémentées ici :

- un état **soldé** (`completed`, `failed`, `cancelled`, `resumed`) ne rouvre
  jamais ; aucune transition sortante n'est déclarée depuis un état soldé ;
- `interrupted` est **non terminal** mais la reprise rapide
  (`interrupted -> running`, même identité) est **interdite par défaut** :
  aucune condition de preuve de neutralisation de l'ancien pilote n'est
  démontrable par un mécanisme existant (§6.4.1, Q-01). La seule voie de
  poursuite est la reprise explicite créant une exécution successeure
  (`interrupted -> resumed`, lignée `resumed_from`) ;
- une ligne `agent_task` terminée n'est jamais ré-ouverte : une nouvelle
  tentative est une **nouvelle ligne** (unicité
  `(phase_execution_id, module_id, attempt)`, §7.1-3) ;
- `unknown` est non terminal côté tâche : décision opérateur obligatoire
  (§6.3), seule transition sortante `unknown -> skipped`.

Persistance : `transition_phase_execution` valide la transition contre la
table §4.2 (erreur de programmation → `PhaseTransitionError`) puis applique
un compare-and-swap PostgreSQL (`UPDATE ... WHERE id = :run_id AND
status = :expected_from`). La fonction ne commit **jamais** : l'appelant
contrôle la transaction (le verrou de ligne CAS est tenu jusqu'au commit de
l'appelant — double annulation concurrente : exactement un gagnant, §6.6).
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from enum import StrEnum
from typing import TYPE_CHECKING

from sqlalchemy import update

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession


class PhaseExecutionStatus(StrEnum):
    """États de PhaseExecution (conception §4.1)."""

    PENDING = "pending"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    INTERRUPTED = "interrupted"
    CANCELLED = "cancelled"
    RESUMED = "resumed"


class AgentTaskRecordStatus(StrEnum):
    """États de la ligne agent_task (conception §4.4)."""

    PENDING = "pending"
    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    KILLED = "killed"
    PARTIAL = "partial"
    CANCELLED = "cancelled"
    UNKNOWN = "unknown"
    SKIPPED = "skipped"


class PhaseTransitionError(ValueError):
    """Transition PhaseExecution interdite par la machine à états (§4.2)."""


class TaskTransitionError(ValueError):
    """Transition agent_task interdite par la table dérivée (§4.4/§6.3)."""


#: Runs actifs (§4.1) : au plus un par (engagement, phase) — index partiel v007.
ACTIVE_PHASE_STATUSES: frozenset[PhaseExecutionStatus] = frozenset(
    {
        PhaseExecutionStatus.PENDING,
        PhaseExecutionStatus.RUNNING,
        PhaseExecutionStatus.PAUSED,
        PhaseExecutionStatus.INTERRUPTED,
    }
)

#: Résultats définitifs d'un run (§4.1). `resumed` n'en fait PAS partie :
#: ce n'est pas un résultat (ni succès, ni échec, ni annulation).
TERMINAL_PHASE_STATUSES: frozenset[PhaseExecutionStatus] = frozenset(
    {
        PhaseExecutionStatus.COMPLETED,
        PhaseExecutionStatus.FAILED,
        PhaseExecutionStatus.CANCELLED,
    }
)

#: États soldés (non ré-ouvrables) : terminaux + `resumed` (§4.2).
SETTLED_PHASE_STATUSES: frozenset[PhaseExecutionStatus] = (
    TERMINAL_PHASE_STATUSES | frozenset({PhaseExecutionStatus.RESUMED})
)

#: Lignes agent_task actives : `unknown` inclus (décision opérateur requise).
ACTIVE_TASK_STATUSES: frozenset[AgentTaskRecordStatus] = frozenset(
    {
        AgentTaskRecordStatus.PENDING,
        AgentTaskRecordStatus.QUEUED,
        AgentTaskRecordStatus.RUNNING,
        AgentTaskRecordStatus.UNKNOWN,
    }
)

#: Lignes agent_task terminées : jamais ré-ouvertes (§7.1-3, A1).
TERMINAL_TASK_STATUSES: frozenset[AgentTaskRecordStatus] = frozenset(
    {
        AgentTaskRecordStatus.DONE,
        AgentTaskRecordStatus.FAILED,
        AgentTaskRecordStatus.KILLED,
        AgentTaskRecordStatus.PARTIAL,
        AgentTaskRecordStatus.CANCELLED,
        AgentTaskRecordStatus.SKIPPED,
    }
)

_PHASE_TRANSITIONS: dict[PhaseExecutionStatus, frozenset[PhaseExecutionStatus]] = {
    PhaseExecutionStatus.PENDING: frozenset(
        {
            PhaseExecutionStatus.RUNNING,  # driver start
            PhaseExecutionStatus.FAILED,  # activation politique échouée
            PhaseExecutionStatus.CANCELLED,
        }
    ),
    PhaseExecutionStatus.RUNNING: frozenset(
        {
            PhaseExecutionStatus.PAUSED,  # checkpoint humain requis
            PhaseExecutionStatus.COMPLETED,  # tous modules done
            PhaseExecutionStatus.FAILED,  # module échoué / timeout / fencing perdu
            PhaseExecutionStatus.INTERRUPTED,  # réconciliateur : heartbeat stale
            PhaseExecutionStatus.CANCELLED,
        }
    ),
    PhaseExecutionStatus.PAUSED: frozenset(
        {
            PhaseExecutionStatus.RUNNING,  # checkpoint approuvé
            PhaseExecutionStatus.FAILED,  # checkpoint rejeté
            PhaseExecutionStatus.CANCELLED,
        }
    ),
    # Reprise rapide (interrupted -> running) INTERDITE par défaut (§6.4.1) :
    # absente de la table — la reprise explicite crée un successeur (`resumed`).
    PhaseExecutionStatus.INTERRUPTED: frozenset(
        {
            PhaseExecutionStatus.RESUMED,  # reprise explicite -> successeur (§11.3)
            PhaseExecutionStatus.FAILED,  # abort opérateur
            PhaseExecutionStatus.CANCELLED,  # cancel opérateur
        }
    ),
    PhaseExecutionStatus.COMPLETED: frozenset(),
    PhaseExecutionStatus.FAILED: frozenset(),
    PhaseExecutionStatus.CANCELLED: frozenset(),
    PhaseExecutionStatus.RESUMED: frozenset(),
}

_TASK_TRANSITIONS: dict[AgentTaskRecordStatus, frozenset[AgentTaskRecordStatus]] = {
    AgentTaskRecordStatus.PENDING: frozenset(
        {
            AgentTaskRecordStatus.QUEUED,  # enqueue après persistance
            AgentTaskRecordStatus.CANCELLED,  # annulation avant enqueue (dérivée)
        }
    ),
    AgentTaskRecordStatus.QUEUED: frozenset(
        {
            AgentTaskRecordStatus.RUNNING,  # contrat : start()
            AgentTaskRecordStatus.KILLED,  # contrat / fencing
            AgentTaskRecordStatus.CANCELLED,  # contrat : cancel()
            AgentTaskRecordStatus.UNKNOWN,  # classification §6.3 (dérivée)
        }
    ),
    AgentTaskRecordStatus.RUNNING: frozenset(
        {
            AgentTaskRecordStatus.DONE,
            AgentTaskRecordStatus.FAILED,
            AgentTaskRecordStatus.PARTIAL,
            AgentTaskRecordStatus.KILLED,
            AgentTaskRecordStatus.UNKNOWN,  # classification §6.3 (dérivée)
        }
    ),
    AgentTaskRecordStatus.UNKNOWN: frozenset(
        {
            AgentTaskRecordStatus.SKIPPED,  # décision opérateur explicite (§11.3)
        }
    ),
    AgentTaskRecordStatus.DONE: frozenset(),
    AgentTaskRecordStatus.FAILED: frozenset(),
    AgentTaskRecordStatus.KILLED: frozenset(),
    AgentTaskRecordStatus.PARTIAL: frozenset(),
    AgentTaskRecordStatus.CANCELLED: frozenset(),
    AgentTaskRecordStatus.SKIPPED: frozenset(),
}


def _phase_status(status: PhaseExecutionStatus | str) -> PhaseExecutionStatus:
    return PhaseExecutionStatus(status)


def _task_status(status: AgentTaskRecordStatus | str) -> AgentTaskRecordStatus:
    return AgentTaskRecordStatus(status)


def is_active_phase_status(status: str | PhaseExecutionStatus) -> bool:
    """Vérifie si un statut représente un run de phase actif."""
    return PhaseExecutionStatus(status) in ACTIVE_PHASE_STATUSES


def is_terminal_phase_status(status: str | PhaseExecutionStatus) -> bool:
    """Vérifie si un statut est terminal (résultat définitif)."""
    return PhaseExecutionStatus(status) in TERMINAL_PHASE_STATUSES


def is_settled_phase_status(status: str | PhaseExecutionStatus) -> bool:
    """Vérifie si un statut est soldé (terminal ou `resumed`, §4.2)."""
    return PhaseExecutionStatus(status) in SETTLED_PHASE_STATUSES


def can_phase_transition(
    current: PhaseExecutionStatus | str, target: PhaseExecutionStatus | str
) -> bool:
    """True si la transition est déclarée dans la table §4.2."""
    return _phase_status(target) in _PHASE_TRANSITIONS[_phase_status(current)]


def assert_phase_transition(
    current: PhaseExecutionStatus | str, target: PhaseExecutionStatus | str
) -> None:
    """Valide une transition §4.2 ; lève `PhaseTransitionError` si interdite."""
    cur = _phase_status(current)
    tgt = _phase_status(target)
    if tgt not in _PHASE_TRANSITIONS[cur]:
        raise PhaseTransitionError(
            f"transition PhaseExecution interdite : {cur.value} -> {tgt.value} (§4.2)"
        )


def can_task_transition(
    current: AgentTaskRecordStatus | str, target: AgentTaskRecordStatus | str
) -> bool:
    """True si la transition est déclarée dans la table dérivée (§4.4/§6.3)."""
    return _task_status(target) in _TASK_TRANSITIONS[_task_status(current)]


def assert_task_transition(
    current: AgentTaskRecordStatus | str, target: AgentTaskRecordStatus | str
) -> None:
    """Valide une transition agent_task ; lève `TaskTransitionError` si interdite."""
    cur = _task_status(current)
    tgt = _task_status(target)
    if tgt not in _TASK_TRANSITIONS[cur]:
        raise TaskTransitionError(
            f"transition agent_task interdite : {cur.value} -> {tgt.value} (§4.4)"
        )


def module_idempotency_key(
    phase_execution_id: uuid.UUID | str, module_id: str, attempt: int
) -> str:
    """Clé d'idempotence dérivée §5.1b : ``{phase_execution_id}:{module_id}:{attempt}``.

    Déterministe : deux appels identiques produisent la même clé (dédoublonnage
    §7.1-3 — la nouvelle tentative d'un module est une nouvelle ligne de clé
    distincte, une ligne terminée n'est jamais ré-ouverte).
    """
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
        raise ValueError(f"attempt doit être un entier >= 1, reçu : {attempt!r}")
    if not isinstance(module_id, str) or not module_id.strip():
        raise ValueError(f"module_id vide ou invalide : {module_id!r}")
    run_id = str(phase_execution_id)
    if not run_id.strip():
        raise ValueError("phase_execution_id vide ou invalide")
    return f"{run_id}:{module_id}:{attempt}"


async def transition_phase_execution(
    session: AsyncSession,
    *,
    run_id: uuid.UUID | str,
    target: PhaseExecutionStatus | str,
    expected_from: PhaseExecutionStatus | str | Sequence[PhaseExecutionStatus | str],
) -> bool:
    """Transition CAS d'un run : validation §4.2 puis compare-and-swap PG.

    La transition déclarée (`expected_from -> target`) est d'abord validée
    contre la table §4.2 — une transition interdite est une erreur de
    programmation (`PhaseTransitionError`), jamais un échec silencieux.
    L'application est ensuite un `UPDATE ... WHERE id = :run_id AND
    status IN (:expected_from...)` : concurrent, un seul gagnant (§6.6) ; le
    perdant voit `rowcount == 0` et reçoit `False`. Aucun commit ici :
    l'appelant contrôle la transaction.

    `expected_from` accepte une valeur unique ou une séquence (même patron
    que `services.agent_tasks._cas_task_status`) : chaque source déclarée
    est validée contre la table avant l'UPDATE.
    """
    sources: tuple[PhaseExecutionStatus, ...]
    if isinstance(expected_from, (str, PhaseExecutionStatus)):
        sources = (PhaseExecutionStatus(expected_from),)
    else:
        sources = tuple(PhaseExecutionStatus(s) for s in expected_from)
    tgt = _phase_status(target)
    for src in sources:
        assert_phase_transition(src, tgt)

    # Import paresseux : évite tout couplage circulaire au chargement du
    # paquet (tables n'importe que sqlalchemy + base).
    # UPDATE via session.execute => CursorResult au runtime (rowcount
    # disponible) — même motif typé que `services.agent_tasks` / `run_driver`.
    from typing import Any, cast

    from sqlalchemy.engine import CursorResult

    from app.models.tables import PhaseExecution

    result = cast(
        "CursorResult[Any]",
        await session.execute(
            update(PhaseExecution)
            .where(
                PhaseExecution.id == run_id,
                PhaseExecution.status.in_([s.value for s in sources]),
            )
            .values(status=tgt.value)
        ),
    )
    return result.rowcount == 1


__all__ = [
    "ACTIVE_PHASE_STATUSES",
    "ACTIVE_TASK_STATUSES",
    "SETTLED_PHASE_STATUSES",
    "TERMINAL_PHASE_STATUSES",
    "TERMINAL_TASK_STATUSES",
    "AgentTaskRecordStatus",
    "PhaseExecutionStatus",
    "PhaseTransitionError",
    "TaskTransitionError",
    "assert_phase_transition",
    "assert_task_transition",
    "can_phase_transition",
    "can_task_transition",
    "is_active_phase_status",
    "is_settled_phase_status",
    "is_terminal_phase_status",
    "module_idempotency_key",
    "transition_phase_execution",
]
