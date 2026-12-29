"""Persistance PostgreSQL des AgentTask — socle P1a.5.1 du parcours Phase Runner.

Règle centrale (conception P1a.5.0 §5.1b/§7.1-4 ; mission P1a.5.1 §4.D) :
**une AgentTask est persistée AVANT sa soumission à Arq**. PostgreSQL fait
foi (DEC-002) ; Redis/arq reste un mécanisme d'exécution asynchrone, jamais
la source de vérité du parcours. L'orchestration métier ne migre pas vers le
worker (DEC-005, DEC-008).

Garanties — portées par les contraintes PostgreSQL (pas seulement par un
pré-contôle applicatif) :
- `UNIQUE (phase_execution_id, module_id, attempt)` : une ligne par tentative ;
- `UNIQUE (idempotency_key)` avec clé dérivée déterministe
  `"{phase_execution_id}:{module_id}:{attempt}"` (§5.1b) : deux émissions du
  même (run, module, tentative) convergent vers la même ligne, même avec des
  identifiants de contrat différents ;
- création idempotente : pré-contôle + `ON CONFLICT DO NOTHING` (arbitre
  final : l'index unique PostgreSQL) — en concurrence, le perdant récupère la
  ligne du gagnant ; un conflit non résoluble (ligne concurrente non commitée,
  collision d'identité) est un refus fail-closed, jamais un doublon ;
- transitions CAS (`UPDATE ... WHERE status = attendu`) : doubles transitions
  concurrentes impossibles (exactement un gagnant, §6.6) ;
- persistance avant enqueue : l'appelant doit COMMIT avant d'enfiler. En cas
  d'échec de soumission Arq après persistance, la ligne survit (statut
  `pending`, `enqueued_at NULL`) et reste récupérable par clé d'idempotence —
  jamais de ré-émission aveugle (A1).

Sur la ligne existante récupérée, l'appelant doit utiliser `existing.id`
comme job_id arq (identifiant déterministe §7.1-4), pas l'identifiant du
contrat émetteur.

Hors périmètre P1a.5.1 (missions suivantes) : appel réel à ArqAdapter
(P1a.5.2), heartbeat (P1a.5.2), réconciliation/classification §6.3 (P1a.5.4),
endpoints resume/cancel §11.3 (P1a.5.4).
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import Any, cast

from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.contracts import AgentTask
from app.execution.phase_state import (
    AgentTaskRecordStatus,
    TaskTransitionError,
    assert_task_transition,
    module_idempotency_key,
)
from app.models.tables import AgentTaskRecord, PhaseExecution


class AgentTaskPersistenceError(Exception):
    """Incohérence de persistance d'une AgentTask (identité, rattachement, état)."""


#: Statuts de naissance autorisés à la persistance : `pending` (planifiée,
#: pas encore enfilée — chemin nominal « écrit d'abord, enfile ensuite ») ou
#: `skipped` (disposition §11.3 : module déjà fait / dédup sémantique au
#: niveau de l'exécution successeure). Les autres statuts passent par les
#: transitions CAS ci-dessous.
_BORN_STATUSES = frozenset(
    {AgentTaskRecordStatus.PENDING.value, AgentTaskRecordStatus.SKIPPED.value}
)

#: Statuts cibles de `finish_agent_task` (clôture depuis `running`).
_FINISH_STATUSES = frozenset(
    {
        AgentTaskRecordStatus.DONE,
        AgentTaskRecordStatus.FAILED,
        AgentTaskRecordStatus.PARTIAL,
        AgentTaskRecordStatus.KILLED,
    }
)


def _assert_existing_consistent(
    existing: AgentTaskRecord, task: AgentTask, phase_execution: PhaseExecution
) -> None:
    """Contrôle de cohérence d'une ligne existante récupérée par clé dérivée.

    La clé encode (run, module, tentative) ; l'engagement est le seul champ
    non encodé — les contrôles ci-dessous sont défensifs (ceux-ci doivent
    toujours réussir si la clé correspond).
    """
    if existing.phase_execution_id != phase_execution.id:
        raise AgentTaskPersistenceError(
            "clé d'idempotence incohérente: phase_execution_id divergent "
            f"(ligne={existing.phase_execution_id}, attendu={phase_execution.id})"
        )
    if existing.engagement_id != task.engagement_id:
        raise AgentTaskPersistenceError(
            "clé d'idempotence incohérente: engagement_id divergent "
            f"(ligne={existing.engagement_id}, contrat={task.engagement_id})"
        )
    if existing.module_id != task.module_id:
        raise AgentTaskPersistenceError(
            "clé d'idempotence incohérente: module_id divergent "
            f"(ligne={existing.module_id!r}, contrat={task.module_id!r})"
        )
    if existing.attempt != task.attempt:
        raise AgentTaskPersistenceError(
            "clé d'idempotence incohérente: attempt divergent "
            f"(ligne={existing.attempt}, contrat={task.attempt})"
        )


async def get_agent_task(session: AsyncSession, task_id: uuid.UUID) -> AgentTaskRecord | None:
    """Récupère une ligne agent_task par identifiant (= AgentTask.id = job_id arq)."""
    return await session.get(AgentTaskRecord, task_id)


async def get_agent_task_by_idempotency_key(
    session: AsyncSession, idempotency_key: str
) -> AgentTaskRecord | None:
    """Retrouve une tâche déjà créée par sa clé d'idempotence dérivée (§7.1)."""
    result = await session.execute(
        select(AgentTaskRecord).where(
            AgentTaskRecord.idempotency_key == idempotency_key
        )
    )
    return result.scalar_one_or_none()


async def get_agent_tasks_for_module(
    session: AsyncSession, phase_execution_id: uuid.UUID, module_id: str
) -> list[AgentTaskRecord]:
    """Historique des tentatives d'un module dans un run (ordre d'attempt)."""
    result = await session.execute(
        select(AgentTaskRecord)
        .where(
            AgentTaskRecord.phase_execution_id == phase_execution_id,
            AgentTaskRecord.module_id == module_id,
        )
        .order_by(AgentTaskRecord.attempt)
    )
    return list(result.scalars().all())


async def persist_agent_task(
    session: AsyncSession,
    task: AgentTask,
    *,
    phase_execution: PhaseExecution,
    workflow_execution_id: uuid.UUID | None = None,
    fencing_epoch: int | None = None,
    born_status: str = AgentTaskRecordStatus.PENDING.value,
) -> AgentTaskRecord:
    """Persiste une AgentTask AVANT sa soumission à Arq (idempotent).

    Retourne la ligne persistée — créée ou déjà existante (rejeu/concurrence).
    En cas de ligne existante, l'appelant doit utiliser `existing.id` comme
    job_id arq (identifiant déterministe §7.1-4), pas `task.id`.

    La ligne est écrite dans la transaction de l'appelant : l'appelant doit
    COMMIT avant l'enqueue (§7.1-4 « écrit d'abord, enfile ensuite »).

    Raises:
        AgentTaskPersistenceError: rattachement incohérent (engagement/phase/
            module), statut de naissance invalide, collision d'identité ou
            conflit concurrent non résoluble (fail-closed).
    """
    if born_status not in _BORN_STATUSES:
        raise AgentTaskPersistenceError(
            f"statut de naissance invalide: {born_status!r} "
            f"(attendu: {sorted(_BORN_STATUSES)})"
        )
    if not task.module_id:
        raise AgentTaskPersistenceError(
            "persistance impossible: AgentTask.module_id absent "
            "(la ligne agent_task exige un module)"
        )
    if task.engagement_id != phase_execution.engagement_id:
        raise AgentTaskPersistenceError(
            "AgentTask/PhaseExecution incohérents: engagement_id divergent "
            f"(task={task.engagement_id}, run={phase_execution.engagement_id})"
        )
    if task.phase != phase_execution.phase:
        raise AgentTaskPersistenceError(
            "AgentTask/PhaseExecution incohérents: phase divergente "
            f"(task={task.phase!r}, run={phase_execution.phase!r})"
        )

    key = module_idempotency_key(phase_execution.id, task.module_id, task.attempt)
    existing = await get_agent_task_by_idempotency_key(session, key)
    if existing is not None:
        _assert_existing_consistent(existing, task, phase_execution)
        return existing

    insert_stmt = (
        pg_insert(AgentTaskRecord)
        .values(
            id=task.id,
            phase_execution_id=phase_execution.id,
            engagement_id=task.engagement_id,
            workflow_execution_id=workflow_execution_id,
            module_id=task.module_id,
            agent_id=task.agent_id,
            agent_version=task.agent_version,
            attempt=task.attempt,
            status=born_status,
            idempotency_key=key,
            task_input=dict(task.input),
            context_ref=task.context_ref,
            fencing_epoch=fencing_epoch,
        )
        .on_conflict_do_nothing()
    )
    # INSERT via session.execute => CursorResult au runtime (rowcount disponible).
    result = cast("CursorResult[Any]", await session.execute(insert_stmt))
    if result.rowcount == 1:
        row = await session.get(AgentTaskRecord, task.id)
        if row is not None:
            return row
        raise AgentTaskPersistenceError(
            f"ligne agent_task {task.id} insertée mais relisible introuvable"
        )

    # Conflit (unicité ou PK) : l'index unique PostgreSQL est l'arbitre final.
    # Récupération de la ligne du gagnant — jamais de doublon, jamais de
    # ré-émission aveugle.
    winner = await get_agent_task_by_idempotency_key(session, key)
    if winner is not None:
        _assert_existing_consistent(winner, task, phase_execution)
        return winner
    by_id = await session.get(AgentTaskRecord, task.id)
    if by_id is not None and by_id.idempotency_key == key:
        return by_id
    if by_id is not None:
        raise AgentTaskPersistenceError(
            f"collision d'identité: agent_task {task.id} existe avec une autre "
            f"clé d'idempotence ({by_id.idempotency_key!r} != {key!r})"
        )
    raise AgentTaskPersistenceError(
        "création concurrente non résolue: conflit PostgreSQL sur "
        f"{key!r} sans ligne lisible (transaction concurrente non commitée) — "
        "refus fail-closed, réessayer"
    )


async def _cas_task_status(
    session: AsyncSession,
    task_id: uuid.UUID,
    target: AgentTaskRecordStatus | str,
    expected_from: Sequence[AgentTaskRecordStatus | str],
    *,
    extra_values: dict[str, Any] | None = None,
) -> bool:
    """CAS `UPDATE agent_task SET status=... WHERE id=... AND status IN (...)`.

    Valide la transition contre la table dérivée (TaskTransitionError si
    interdite — erreur de programmation), puis applique la comparaison
    exchange : en cas de changement d'état concurrent, exactement un
    appelant gagne (rowcount 1), les autres retournent False (§6.6).
    """
    tgt = AgentTaskRecordStatus(target)
    froms = tuple(AgentTaskRecordStatus(s) for s in expected_from)
    for src in froms:
        assert_task_transition(src, tgt)
    values: dict[str, Any] = {"status": tgt.value}
    if extra_values:
        values.update(extra_values)
    result = cast(
        "CursorResult[Any]",
        await session.execute(
            update(AgentTaskRecord)
            .where(
                AgentTaskRecord.id == task_id,
                AgentTaskRecord.status.in_([s.value for s in froms]),
            )
            .values(**values)
        ),
    )
    return result.rowcount == 1


async def mark_agent_task_queued(session: AsyncSession, task_id: uuid.UUID) -> bool:
    """`pending` -> `queued` après enqueue réussi (`enqueued_at` = now()).

    À appeler APRÈS l'enqueue arq effectif (la persistance a eu lieu avant).
    False si la ligne n'est plus `pending` (double transition refusée).
    """
    return await _cas_task_status(
        session,
        task_id,
        AgentTaskRecordStatus.QUEUED,
        (AgentTaskRecordStatus.PENDING,),
        extra_values={"enqueued_at": func.now()},
    )


async def mark_agent_task_running(session: AsyncSession, task_id: uuid.UUID) -> bool:
    """`queued` -> `running` (`started_at` = now()). False si état inattendu."""
    return await _cas_task_status(
        session,
        task_id,
        AgentTaskRecordStatus.RUNNING,
        (AgentTaskRecordStatus.QUEUED,),
        extra_values={"started_at": func.now()},
    )


async def finish_agent_task(
    session: AsyncSession,
    task_id: uuid.UUID,
    *,
    status: AgentTaskRecordStatus | str,
    result_ref: str | None = None,
    assets_count: int | None = None,
    error: str | None = None,
) -> bool:
    """`running` -> `done|failed|partial|killed` ; clôture la tentative.

    `result_ref` est la référence coffre du résultat normalisé chiffré —
    jamais le brut en base (§5.1b). La réutilisation ultérieure d'un résultat
    exige qu'il soit persisté et vérifiable (§6.3, §11.3 — cf.
    `is_result_reusable`). False si la ligne n'est plus `running` (ligne
    terminée : jamais ré-ouverte — A1).
    """
    target = AgentTaskRecordStatus(status)
    if target not in _FINISH_STATUSES:
        raise TaskTransitionError(
            f"statut de clôture invalide: {target.value} "
            f"(attendu: {sorted(s.value for s in _FINISH_STATUSES)})"
        )
    values: dict[str, Any] = {"finished_at": func.now()}
    if result_ref is not None:
        values["result_ref"] = result_ref
    if assets_count is not None:
        values["assets_count"] = assets_count
    if error is not None:
        values["error"] = error
    return await _cas_task_status(
        session,
        task_id,
        target,
        (AgentTaskRecordStatus.RUNNING,),
        extra_values=values,
    )


async def mark_agent_task_cancelled(session: AsyncSession, task_id: uuid.UUID) -> bool:
    """`pending|queued` -> `cancelled` (annulation d'un run, §11.3).

    Une tâche `running` n'est pas annulée mais tuée (`killed`, fencing/
    cancel arq — contrat AgentTask.cancel : jamais une tâche clôturée).
    """
    return await _cas_task_status(
        session,
        task_id,
        AgentTaskRecordStatus.CANCELLED,
        (AgentTaskRecordStatus.PENDING, AgentTaskRecordStatus.QUEUED),
    )


async def mark_agent_task_unknown(session: AsyncSession, task_id: uuid.UUID) -> bool:
    """`queued|running` -> `unknown` (exécution incertaine, classification §6.3).

    Job arq introuvable + résultat expiré/introuvable : jamais de relance
    automatique (A1) — décision opérateur obligatoire (§11.3).
    """
    return await _cas_task_status(
        session,
        task_id,
        AgentTaskRecordStatus.UNKNOWN,
        (AgentTaskRecordStatus.QUEUED, AgentTaskRecordStatus.RUNNING),
    )


async def mark_agent_task_skipped(
    session: AsyncSession, task_id: uuid.UUID, *, error: str | None = None
) -> bool:
    """`unknown` -> `skipped` : décision opérateur explicite (§11.3, pas de default).

    Un module `done`+persisté n'est pas « skippé » sur place : sa disposition
    `skipped` se matérialise dans l'exécution successeure (ligne née skipped,
    cf. `persist_agent_task(born_status="skipped")`), l'historique étant préservé.
    """
    values = {"error": error} if error is not None else None
    return await _cas_task_status(
        session,
        task_id,
        AgentTaskRecordStatus.SKIPPED,
        (AgentTaskRecordStatus.UNKNOWN,),
        extra_values=values,
    )


def is_result_reusable(record: AgentTaskRecord) -> bool:
    """Un résultat n'est réutilisable que s'il est persisté et vérifiable.

    Critère au niveau ligne (§6.3, §11.3) : statut terminal `done` ET
    référence de résultat présente (`result_ref`). La vérification du contenu
    référencé (coffre) relève de l'appelant (P1a.5.2/.4) : cette fonction
    n'atteste que la persistance PostgreSQL, jamais la validité du contenu.
    """
    return record.status == AgentTaskRecordStatus.DONE.value and bool(record.result_ref)
