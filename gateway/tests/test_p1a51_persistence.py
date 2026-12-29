"""Tests d'intégration P1a.5.1 — persistance, machine à états, idempotence.

Niveau de preuve : INTÉGRATION sur PostgreSQL RÉEL (pgserver — la base
`tegbessou_test` du `engine`/`session` de tests, migrations Alembic à jour,
contraintes PostgreSQL effectives). Aucun double : les garanties testées ici
(unicité, index partiels, CAS, cascades, concurrence) sont celles de
PostgreSQL réel. Les tests unitaires purs (transitions interdites, dérivation
de clés) sont dans tests/test_phase_state_machine.py ; les tests de migration
(base dédiée, conversion/rollback) sont dans tests/test_v007_migration.py.

Référence : conception P1a.5.0 approuvée §4, §5.1, §7, §11.3 (mission
P1a.5.1 §7 — tests de modèles, machine à états, AgentTask, idempotence,
reprise et historique).
"""

import asyncio
import datetime as dt
import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.agents.contracts import AgentTask
from app.execution.phase_state import (
    PhaseTransitionError,
    TaskTransitionError,
    module_idempotency_key,
    transition_phase_execution,
)
from app.models.tables import (
    AgentTaskRecord,
    Checkpoint,
    EgressPolicyLog,
    Engagement,
    PhaseExecution,
    User,
    WorkflowExecution,
    seed_module_registry,
)
from app.services.agent_tasks import (
    AgentTaskPersistenceError,
    finish_agent_task,
    get_agent_task,
    get_agent_task_by_idempotency_key,
    get_agent_tasks_for_module,
    is_result_reusable,
    mark_agent_task_cancelled,
    mark_agent_task_queued,
    mark_agent_task_running,
    mark_agent_task_skipped,
    mark_agent_task_unknown,
    persist_agent_task,
)

MODULE = "recon.m01_osint"


@pytest.fixture
async def seeded(session: AsyncSession) -> SimpleNamespace:
    """Utilisateur + engagement CTF + registre de modules RECON seedé."""
    user = User(
        email=f"{uuid.uuid4()}@t.test",
        password_hash="x",
        totp_secret=b"\x00",
        role="lead",
    )
    session.add(user)
    await session.flush()
    engagement = Engagement(
        name=f"P1A51_{uuid.uuid4().hex[:8]}",
        mode="ctf",
        schema_name=f"eng_{uuid.uuid4().hex[:8]}",
        owner_id=user.id,
    )
    session.add(engagement)
    await session.flush()
    await seed_module_registry(session)
    await session.commit()
    return SimpleNamespace(user=user, engagement=engagement)


async def _make_run(
    session: AsyncSession, engagement: Engagement, *, phase: str = "recon", **kwargs: object
) -> PhaseExecution:
    values: dict[str, object] = {"status": "pending"}
    values.update(kwargs)
    run = PhaseExecution(
        engagement_id=engagement.id, phase=phase, **values  # type: ignore[arg-type]
    )
    session.add(run)
    await session.flush()
    return run


def _make_task(
    engagement_id: uuid.UUID,
    *,
    module_id: str = MODULE,
    attempt: int = 1,
    task_id: uuid.UUID | None = None,
    agent_version: str | None = "2026.08",
) -> AgentTask:
    tid = task_id if task_id is not None else uuid.uuid4()
    return AgentTask(
        id=tid,
        engagement_id=engagement_id,
        agent_id="recon",
        agent_version=agent_version,
        phase="recon",
        module_id=module_id,
        input={"module_id": module_id, "phase": "recon"},
        context_ref=f"agentctx:{engagement_id}:recon:{tid}",
        attempt=attempt,
    )


def _maker(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


async def _count(session: AsyncSession, model: type, **filters: object) -> int:
    stmt = select(func.count()).select_from(model)
    for column, value in filters.items():
        stmt = stmt.where(getattr(model, column) == value)
    return int((await session.execute(stmt)).scalar_one())


# ---------------------------------------------------------------------------
# PhaseExecution — création, lecture, colonnes v007, contraintes
# ---------------------------------------------------------------------------


async def test_phase_execution_create_read_and_v007_columns(session, seeded) -> None:
    """Création/lecture d'une PhaseExecution avec toutes les colonnes v007."""
    now = dt.datetime.now(dt.UTC)
    run = await _make_run(
        session,
        seeded.engagement,
        methodology_version="2026.08",
        idempotency_key="client-key-1",
        attempt=3,
        heartbeat_at=now,
        egress_epoch=42,
        egress_token="tok-1",
        policy_version=7,
        revocation_state="pending",
    )
    await session.commit()

    fresh = await session.get(PhaseExecution, run.id)
    assert fresh is not None
    assert fresh.status == "pending"  # défaut serveur
    assert fresh.attempt == 3
    assert fresh.idempotency_key == "client-key-1"
    assert fresh.heartbeat_at is not None
    assert fresh.egress_epoch == 42
    assert fresh.egress_token == "tok-1"
    assert fresh.policy_version == 7
    assert fresh.revocation_state == "pending"
    assert fresh.resumed_from is None
    assert fresh.workflow_execution_id is None


async def test_phase_execution_attempt_server_default(session, seeded) -> None:
    """`attempt` vaut 1 par défaut (défaut serveur, lignes existantes converties)."""
    run = await _make_run(session, seeded.engagement)
    await session.commit()
    fresh = await session.get(PhaseExecution, run.id)
    assert fresh is not None and fresh.attempt == 1


async def test_phase_execution_status_check_extended(session, seeded) -> None:
    """Les états §4.1 (interrupted/cancelled/resumed) sont acceptés ; un autre non."""
    statuses = (
        "interrupted",
        "cancelled",
        "resumed",
        "pending",
        "running",
        "paused",
        "completed",
        "failed",
    )
    for status in statuses:
        run = PhaseExecution(
            engagement_id=seeded.engagement.id,
            phase=f"phase-{status}",
            status=status,
        )
        session.add(run)
        await session.flush()
    await session.commit()
    with pytest.raises(IntegrityError):
        session.add(
            PhaseExecution(
                engagement_id=seeded.engagement.id, phase="bad", status="exploded"
            )
        )
        await session.flush()
    await session.rollback()


async def test_phase_execution_revocation_state_check(session, seeded) -> None:
    """CHECK revocation_state : vocabulaire §4.4, NULL autorisé, autre valeur refusée."""
    values = (
        "not_needed",
        "pending",
        "confirmed",
        "confirmed_by_reconciler",
        "failed_incident",
    )
    for value in values:
        run = PhaseExecution(
            engagement_id=seeded.engagement.id,
            phase=f"rev-{value}",
            status="pending",
            revocation_state=value,
        )
        session.add(run)
        await session.flush()
    await session.commit()
    with pytest.raises(IntegrityError):
        session.add(
            PhaseExecution(
                engagement_id=seeded.engagement.id,
                phase="rev-bad",
                status="pending",
                revocation_state="unknown_state",
            )
        )
        await session.flush()
    await session.rollback()


async def test_phase_execution_workflow_execution_link(session, seeded) -> None:
    """Liaison explicite et persistante phase_execution -> workflow_execution (D-07)."""
    workflow = WorkflowExecution(
        engagement_id=seeded.engagement.id,
        workflow_id="recon",
        version="2026.08",
        status="running",
    )
    session.add(workflow)
    await session.flush()
    run = await _make_run(session, seeded.engagement, workflow_execution_id=workflow.id)
    await session.commit()

    fresh = await session.get(PhaseExecution, run.id)
    assert fresh is not None
    assert fresh.workflow_execution_id == workflow.id
    # FK effective : une workflow_execution inexistante est refusée.
    with pytest.raises(IntegrityError):
        session.add(
            PhaseExecution(
                engagement_id=seeded.engagement.id,
                phase="orphan-we",
                status="pending",
                workflow_execution_id=uuid.uuid4(),
            )
        )
        await session.flush()
    await session.rollback()


# ---------------------------------------------------------------------------
# Historique, unicité du run actif, index partiels
# ---------------------------------------------------------------------------


async def test_history_preserved_across_reruns(session, seeded) -> None:
    """Une exécution soldée ne bloque pas un nouveau run ; l'ancienne est préservée."""
    started = dt.datetime.now(dt.UTC)
    run1 = await _make_run(
        session,
        seeded.engagement,
        status="completed",
        started_at=started,
        completed_at=started,
    )
    await session.commit()
    run1_id = run1.id

    run2 = await _make_run(session, seeded.engagement, status="running", attempt=2)
    await session.commit()

    assert run2.id != run1_id
    fresh1 = await session.get(PhaseExecution, run1_id)
    assert fresh1 is not None
    # Aucune réécriture d'historique : statut et horodatages intacts.
    assert fresh1.status == "completed"
    assert fresh1.started_at == started
    assert fresh1.attempt == 1
    assert fresh1.resumed_from is None  # réexécution explicite, pas une reprise
    assert await _count(session, PhaseExecution, engagement_id=seeded.engagement.id) == 2


async def test_active_run_uniqueness_partial_index(session, seeded, engine) -> None:
    """Au plus un run actif par phase (index partiel §5.1a) — PostgreSQL réel."""
    await _make_run(session, seeded.engagement, status="running")
    await session.commit()

    maker = _maker(engine)
    for status in ("pending", "running", "paused", "interrupted"):
        async with maker() as s:
            s.add(
                PhaseExecution(
                    engagement_id=seeded.engagement.id,
                    phase="recon",
                    status=status,
                )
            )
            with pytest.raises(IntegrityError):
                await s.flush()
            await s.rollback()

    # Un état soldé sort de l'ensemble actif : la place est libérée.
    async with maker() as s:
        s.add(
            PhaseExecution(
                engagement_id=seeded.engagement.id,
                phase="recon",
                status="completed",
            )
        )
        await s.flush()
        await s.commit()

    # Phase différente : l'unicité est par (engagement, phase).
    async with maker() as s:
        s.add(
            PhaseExecution(
                engagement_id=seeded.engagement.id,
                phase="scan",
                status="running",
            )
        )
        await s.flush()
        await s.commit()


async def test_phase_execution_idempotency_key_unique(session, seeded, engine) -> None:
    """UNIQUE (engagement_id, idempotency_key) partiel : NULL multiples OK."""
    maker = _maker(engine)
    async with maker() as s:
        for i in range(2):
            s.add(
                PhaseExecution(
                    engagement_id=seeded.engagement.id,
                    phase=f"null-key-{i}",
                    status="pending",
                    idempotency_key=None,
                )
            )
        await s.flush()
        await s.commit()

    async with maker() as s:
        s.add(
            PhaseExecution(
                engagement_id=seeded.engagement.id,
                phase="keyed-1",
                status="pending",
                idempotency_key="same-key",
            )
        )
        await s.flush()
        await s.commit()

    # Même clé, même engagement : refus (rejeu identique = même run, §7.1-1).
    async with maker() as s:
        s.add(
            PhaseExecution(
                engagement_id=seeded.engagement.id,
                phase="keyed-2",
                status="pending",
                idempotency_key="same-key",
            )
        )
        with pytest.raises(IntegrityError):
            await s.flush()
        await s.rollback()

    # Même clé, engagement différent : autorisé (l'unicité est par engagement).
    other = Engagement(
        name=f"OTHER_{uuid.uuid4().hex[:8]}",
        mode="ctf",
        schema_name=f"eng_{uuid.uuid4().hex[:8]}",
        owner_id=seeded.user.id,
    )
    async with maker() as s:
        s.add(other)
        await s.flush()
        s.add(
            PhaseExecution(
                engagement_id=other.id,
                phase="recon",
                status="pending",
                idempotency_key="same-key",
            )
        )
        await s.flush()
        await s.commit()


# ---------------------------------------------------------------------------
# Reprise et historique — lignée resumed_from (C2, §11.3)
# ---------------------------------------------------------------------------


async def test_resumed_lineage_and_history_preservation(session, seeded) -> None:
    """Reprise explicite : ancien run soldé `resumed`, successeur ligné, historique intact."""
    run1 = await _make_run(session, seeded.engagement, status="interrupted", attempt=1)
    await session.commit()

    # Tâche du run interrompu : faite et persistée (result_ref vérifiable).
    task1 = _make_task(seeded.engagement.id)
    rec1 = await persist_agent_task(session, task1, phase_execution=run1)
    assert await mark_agent_task_queued(session, rec1.id) is True
    assert await mark_agent_task_running(session, rec1.id) is True
    assert (
        await finish_agent_task(
            session, rec1.id, status="done", result_ref="vault:r1", assets_count=3
        )
        is True
    )
    await session.commit()

    # Reprise explicite (§11.3) : run1 soldé `resumed` (transition autorisée §4.2).
    assert (
        await transition_phase_execution(
            session, run_id=run1.id, target="resumed", expected_from="interrupted"
        )
        is True
    )
    successor = PhaseExecution(
        engagement_id=seeded.engagement.id,
        phase="recon",
        status="pending",
        attempt=run1.attempt + 1,
        resumed_from=run1.id,
    )
    session.add(successor)
    await session.flush()
    await session.commit()

    # Ancien run conservé intégralement : statut soldé, tâches intactes.
    fresh1 = await session.get(PhaseExecution, run1.id)
    assert fresh1 is not None
    assert fresh1.status == "resumed"
    tasks1 = await get_agent_tasks_for_module(session, run1.id, MODULE)
    assert len(tasks1) == 1
    assert tasks1[0].status == "done"
    assert tasks1[0].result_ref == "vault:r1"
    assert tasks1[0].id == rec1.id

    # Successeur : nouvelle identité, lignée, tentative reprenant à 1 au niveau
    # module (§7.1-3), exécution soldée `resumed` libérant la place (index partiel).
    assert successor.resumed_from == run1.id
    assert successor.attempt == 2
    assert successor.id != run1.id

    # Disposition §11.3 : module fait+persisté -> ligne successeure née `skipped`
    # (nouvel uuid4 de contrat, même clé logique — dédup sur la clé dérivée).
    task2 = _make_task(seeded.engagement.id)
    rec2 = await persist_agent_task(
        session, task2, phase_execution=successor, born_status="skipped"
    )
    await session.commit()
    assert rec2.id != rec1.id
    assert rec2.status == "skipped"

    # Jamais de ré-ouverture : la ligne terminée de l'ancien run reste done.
    assert (
        await finish_agent_task(session, rec1.id, status="failed", error="x") is False
    )

    # Pas de second successeur actif sur la même phase (index partiel).
    with pytest.raises(IntegrityError):
        session.add(
            PhaseExecution(
                engagement_id=seeded.engagement.id,
                phase="recon",
                status="running",
            )
        )
        await session.flush()
    await session.rollback()


async def test_resume_transition_requires_interrupted(session, seeded) -> None:
    """La reprise explicite (`resumed`) n'est atteignable que depuis `interrupted`."""
    run = await _make_run(session, seeded.engagement, status="running")
    await session.commit()
    with pytest.raises(PhaseTransitionError):
        await transition_phase_execution(
            session, run_id=run.id, target="resumed", expected_from="running"
        )


# ---------------------------------------------------------------------------
# Machine à états PhaseExecution — CAS PostgreSQL réel
# ---------------------------------------------------------------------------


async def test_phase_transition_cas_applies_and_refuses_concurrent(session, seeded) -> None:
    """CAS : la transition s'applique ; un état modifié entre-temps => False."""
    run = await _make_run(session, seeded.engagement, status="pending")
    await session.commit()

    assert (
        await transition_phase_execution(
            session, run_id=run.id, target="running", expected_from="pending"
        )
        is True
    )
    # Changement d'état concurrent : la CAS ne s'applique plus (False).
    assert (
        await transition_phase_execution(
            session, run_id=run.id, target="running", expected_from="pending"
        )
        is False
    )
    fresh = await session.get(PhaseExecution, run.id)
    assert fresh is not None and fresh.status == "running"

    # Transition interdite par la conception : erreur de programmation.
    with pytest.raises(PhaseTransitionError):
        await transition_phase_execution(
            session, run_id=run.id, target="completed", expected_from="paused"
        )


async def test_phase_transition_concurrent_double_cancel(session, seeded, engine) -> None:
    """Deux annulations concurrentes : exactement un gagnant (§6.6)."""
    run = await _make_run(session, seeded.engagement, status="running")
    await session.commit()

    maker = _maker(engine)

    async def _cancel(session_name: AsyncSession) -> bool:
        return await transition_phase_execution(
            session_name, run_id=run.id, target="cancelled", expected_from="running"
        )

    async with maker() as s2, maker() as s3:
        t2 = asyncio.create_task(_cancel(s2))
        await asyncio.sleep(0.1)  # s2 acquiert le verrou de ligne (non commitée)
        t3 = asyncio.create_task(_cancel(s3))
        await asyncio.sleep(0.1)
        await s2.commit()
        r2 = await asyncio.wait_for(t2, timeout=10)
        r3 = await asyncio.wait_for(t3, timeout=10)
        await s3.commit()  # no-op (rowcount 0)

    assert (r2, r3) == (True, False)
    # Relecture en SELECT frais (le cache d'identité de la session de fixture
    # porte l'état pré-transition ; l'expiration alone ne suffit pas pour un
    # objet expiré hydraté par session.get).
    status = (
        await session.execute(
            select(PhaseExecution.status).where(PhaseExecution.id == run.id)
        )
    ).scalar_one()
    assert status == "cancelled"


async def test_phase_transition_cas_multiple_expected_from(session, seeded) -> None:
    """V0/D1 (revue indépendante) : `expected_from` multiple (séquence) accepté.

    Le RunDriver solde un run en échec via
    `transition_run(..., FAILED, (PENDING, RUNNING, PAUSED))` : le CAS doit
    accepter une séquence de sources (IN), valider chaque transition §4.2,
    et retourner False si le statut courant n'est dans aucune des sources.
    """
    for source in ("pending", "running", "paused"):
        run = await _make_run(session, seeded.engagement, status=source)
        await session.commit()
        assert (
            await transition_phase_execution(
                session,
                run_id=run.id,
                target="failed",
                expected_from=("pending", "running", "paused"),
            )
            is True
        )
        fresh = await session.get(PhaseExecution, run.id)
        assert fresh is not None and fresh.status == "failed"
        await session.commit()

    # Statut courant hors sources déclarées : CAS refusé (False), pas d'erreur.
    done_run = await _make_run(session, seeded.engagement, status="completed")
    await session.commit()
    assert (
        await transition_phase_execution(
            session,
            run_id=done_run.id,
            target="failed",
            expected_from=("pending", "running", "paused"),
        )
        is False
    )

    # Source déclarée interdite vers la cible : erreur de programmation.
    with pytest.raises(PhaseTransitionError):
        await transition_phase_execution(
            session,
            run_id=done_run.id,
            target="running",
            expected_from=("paused", "completed"),
        )


# ---------------------------------------------------------------------------
# AgentTask — persistance avant enqueue, idempotence, tentatives, CAS
# ---------------------------------------------------------------------------


async def test_agent_task_persist_before_enqueue_arq_failure(session, seeded, engine) -> None:
    """Échec de soumission Arq APRÈS persistance : ligne survivante et récupérable.

    Séquence « écrit d'abord, enfile ensuite » (§7.1-4) : la ligne est commitée
    avant l'enqueue simulé ; l'échec de soumission ne l'efface pas et ne la
    marque pas enfilée — elle reste `pending`, récupérable par clé (A1 : pas
    de ré-émission aveugle).
    """
    run = await _make_run(session, seeded.engagement, status="running")
    await session.commit()
    task = _make_task(seeded.engagement.id)

    rec = await persist_agent_task(session, task, phase_execution=run)
    await session.commit()  # écrit d'abord

    class _FailingArq:
        async def enqueue_agent_task(self, t: AgentTask) -> uuid.UUID:
            raise ConnectionError("redis down (simulation)")

    with pytest.raises(ConnectionError):
        await _FailingArq().enqueue_agent_task(task)

    # La ligne survit dans une autre session : pending, jamais enfilée.
    maker = _maker(engine)
    key = module_idempotency_key(run.id, task.module_id, task.attempt)
    async with maker() as s2:
        recovered = await get_agent_task_by_idempotency_key(s2, key)
        assert recovered is not None
        assert recovered.id == rec.id
        assert recovered.status == "pending"
        assert recovered.enqueued_at is None
        assert recovered.started_at is None
        assert recovered.finished_at is None

    # Rejeu idempotent de la persistance (nouvel uuid4 de contrat, même clé
    # logique) : même ligne, aucun doublon.
    async with maker() as s3:
        pe = await s3.get(PhaseExecution, run.id)
        assert pe is not None
        again = await persist_agent_task(s3, _make_task(seeded.engagement.id), phase_execution=pe)
        assert again.id == rec.id
    assert (
        await _count(
            session, AgentTaskRecord, phase_execution_id=run.id
        )
        == 1
    )

    # Reprise normale après échec : enqueue réussi puis mark queued.
    assert await mark_agent_task_queued(session, rec.id) is True
    await session.commit()
    fresh = await get_agent_task(session, rec.id)
    assert fresh is not None
    # Les CAS utilisent func.now() (horloge PostgreSQL) : les attributs
    # concernés sont expirés côté ORM — refresh asynchrone avant lecture.
    await session.refresh(fresh)
    assert fresh.status == "queued"
    assert fresh.enqueued_at is not None


async def test_agent_task_identity_and_relations(session, seeded) -> None:
    """Identité stable (= AgentTask.id), rattachements run/engagement/module."""
    run = await _make_run(session, seeded.engagement, status="running")
    workflow = WorkflowExecution(
        engagement_id=seeded.engagement.id,
        workflow_id="recon",
        version="2026.08",
        status="running",
    )
    session.add(workflow)
    await session.flush()
    task = _make_task(seeded.engagement.id, agent_version=None)
    rec = await persist_agent_task(
        session,
        task,
        phase_execution=run,
        workflow_execution_id=workflow.id,
        fencing_epoch=42,
    )
    await session.commit()

    assert rec.id == task.id  # identité stable : job_id arq = task.id (§7.1-4)
    fresh = await get_agent_task(session, rec.id)
    assert fresh is not None
    assert fresh.phase_execution_id == run.id
    assert fresh.engagement_id == seeded.engagement.id
    assert fresh.workflow_execution_id == workflow.id
    assert fresh.module_id == MODULE
    assert fresh.agent_id == "recon"
    assert fresh.agent_version is None
    assert fresh.attempt == 1
    assert fresh.status == "pending"
    assert fresh.fencing_epoch == 42
    assert fresh.task_input == task.input
    assert fresh.context_ref == task.context_ref
    assert fresh.idempotency_key == module_idempotency_key(run.id, MODULE, 1)


async def test_agent_task_lifecycle_done_and_result_reusability(session, seeded) -> None:
    """Cycle pending->queued->running->done ; réutilisabilité du résultat (§6.3)."""
    run = await _make_run(session, seeded.engagement, status="running")
    await session.commit()
    task = _make_task(seeded.engagement.id)
    rec = await persist_agent_task(session, task, phase_execution=run)
    await session.commit()

    assert not is_result_reusable(rec)  # pas encore fait

    assert await mark_agent_task_queued(session, rec.id) is True
    assert await mark_agent_task_queued(session, rec.id) is False  # double transition refusée
    assert await mark_agent_task_running(session, rec.id) is True
    assert await mark_agent_task_running(session, rec.id) is False

    assert (
        await finish_agent_task(
            session, rec.id, status="done", result_ref="vault:r", assets_count=5
        )
        is True
    )
    await session.commit()

    fresh = await get_agent_task(session, rec.id)
    assert fresh is not None
    # CAS avec func.now() : attributs d'horodatage expirés côté ORM.
    await session.refresh(fresh)
    assert fresh.status == "done"
    assert fresh.result_ref == "vault:r"
    assert fresh.assets_count == 5
    assert fresh.finished_at is not None
    assert is_result_reusable(fresh) is True  # done + result_ref persisté

    # Ligne terminée : jamais ré-ouverte (A1).
    assert await mark_agent_task_queued(session, rec.id) is False
    assert await mark_agent_task_unknown(session, rec.id) is False


async def test_agent_task_finish_invalid_target_rejected(session, seeded) -> None:
    """finish_agent_task refuse tout statut hors done/failed/partial/killed."""
    run = await _make_run(session, seeded.engagement, status="running")
    await session.commit()
    rec = await persist_agent_task(session, _make_task(seeded.engagement.id), phase_execution=run)
    await session.commit()
    with pytest.raises(TaskTransitionError):
        await finish_agent_task(session, rec.id, status="pending")
    with pytest.raises(TaskTransitionError):
        await finish_agent_task(session, rec.id, status="skipped")


async def test_agent_task_cas_state_mismatch_returns_false(session, seeded) -> None:
    """Sémantique CAS : état inattendu => False (pas d'exception).

    La ligne étant `pending` (jamais enfilée), la clôture déclarée depuis
    `running` ne s'applique pas (rowcount 0) ; l'ordre running-avant-queued
    est également refusé. Les erreurs de programmation (statut cible
    invalide) sont couvertes par test_agent_task_finish_invalid_target_rejected.
    """
    run = await _make_run(session, seeded.engagement, status="running")
    await session.commit()
    rec = await persist_agent_task(session, _make_task(seeded.engagement.id), phase_execution=run)
    await session.commit()
    assert await finish_agent_task(session, rec.id, status="done") is False
    assert await mark_agent_task_running(session, rec.id) is False
    fresh = await get_agent_task(session, rec.id)
    assert fresh is not None and fresh.status == "pending"


async def test_agent_task_unknown_then_operator_skip(session, seeded) -> None:
    """Classification §6.3 puis décision opérateur §11.3 (pas de default)."""
    run = await _make_run(session, seeded.engagement, status="running")
    await session.commit()
    rec = await persist_agent_task(session, _make_task(seeded.engagement.id), phase_execution=run)
    await session.commit()
    assert await mark_agent_task_queued(session, rec.id) is True
    assert await mark_agent_task_running(session, rec.id) is True

    assert await mark_agent_task_unknown(session, rec.id) is True
    assert await mark_agent_task_unknown(session, rec.id) is False  # déjà unknown
    fresh = await get_agent_task(session, rec.id)
    assert fresh is not None and fresh.status == "unknown"
    assert not is_result_reusable(fresh)

    # Decision opérateur explicite : skipped (audit via error optionnel).
    assert await mark_agent_task_skipped(session, rec.id, error="decision operateur") is True
    assert await mark_agent_task_skipped(session, rec.id) is False
    fresh = await get_agent_task(session, rec.id)
    assert fresh is not None and fresh.status == "skipped"


async def test_agent_task_cancel_paths(session, seeded) -> None:
    """Annulation : pending/queued -> cancelled ; running -> killed (jamais cancelled)."""
    run = await _make_run(session, seeded.engagement, status="running")
    await session.commit()

    rec_pending = await persist_agent_task(
        session, _make_task(seeded.engagement.id, module_id=MODULE), phase_execution=run
    )
    rec_queued = await persist_agent_task(
        session,
        _make_task(seeded.engagement.id, module_id="recon.m02_subdomains"),
        phase_execution=run,
    )
    await session.commit()
    assert await mark_agent_task_queued(session, rec_queued.id) is True

    assert await mark_agent_task_cancelled(session, rec_pending.id) is True
    assert await mark_agent_task_cancelled(session, rec_queued.id) is True
    assert await mark_agent_task_cancelled(session, rec_pending.id) is False

    # running -> cancelled : la CAS ne s'applique pas (sources déclarées
    # pending/queued uniquement — contrat : cancel depuis queued, kill sinon).
    rec_running = await persist_agent_task(
        session,
        _make_task(seeded.engagement.id, module_id="recon.m06a_cve_local"),
        phase_execution=run,
    )
    await session.commit()
    assert await mark_agent_task_queued(session, rec_running.id) is True
    assert await mark_agent_task_running(session, rec_running.id) is True
    assert await mark_agent_task_cancelled(session, rec_running.id) is False
    fresh = await get_agent_task(session, rec_running.id)
    assert fresh is not None and fresh.status == "running"


async def test_agent_task_attempts_history(session, seeded) -> None:
    """Tentatives conservées : une ligne par (run, module, attempt) (§5.1b)."""
    run = await _make_run(session, seeded.engagement, status="running")
    await session.commit()

    rec1 = await persist_agent_task(
        session, _make_task(seeded.engagement.id, attempt=1), phase_execution=run
    )
    await session.commit()
    assert await mark_agent_task_queued(session, rec1.id) is True
    assert await mark_agent_task_running(session, rec1.id) is True
    assert await finish_agent_task(session, rec1.id, status="killed") is True

    # Nouvelle tentative = NOUVELLE ligne (attempt 2), ancienne intacte.
    rec2 = await persist_agent_task(
        session, _make_task(seeded.engagement.id, attempt=2), phase_execution=run
    )
    await session.commit()
    assert rec2.id != rec1.id
    history = await get_agent_tasks_for_module(session, run.id, MODULE)
    assert [r.attempt for r in history] == [1, 2]
    assert history[0].status == "killed"
    assert history[1].status == "pending"

    # Unicité (phase_execution_id, module_id, attempt) au niveau PostgreSQL.
    with pytest.raises(IntegrityError):
        session.add(
            AgentTaskRecord(
                id=uuid.uuid4(),
                phase_execution_id=run.id,
                engagement_id=seeded.engagement.id,
                module_id=MODULE,
                agent_id="recon",
                attempt=2,
                idempotency_key="autre-cle",  # contourne la clé dérivée
                task_input={},
            )
        )
        await session.flush()
    await session.rollback()


async def test_agent_task_idempotency_key_unique_at_pg_level(session, seeded) -> None:
    """UNIQUE (idempotency_key) garanti par PostgreSQL, pas seulement l'applicatif."""
    run = await _make_run(session, seeded.engagement, status="running")
    await session.commit()
    rec = await persist_agent_task(session, _make_task(seeded.engagement.id), phase_execution=run)
    await session.commit()
    key = rec.idempotency_key
    with pytest.raises(IntegrityError):
        session.add(
            AgentTaskRecord(
                id=uuid.uuid4(),
                phase_execution_id=run.id,
                engagement_id=seeded.engagement.id,
                module_id="recon.m02_subdomains",
                agent_id="recon",
                attempt=1,
                idempotency_key=key,  # même clé, autre ligne
                task_input={},
            )
        )
        await session.flush()
    await session.rollback()


async def test_agent_task_concurrent_creation_single_winner(session, seeded, engine) -> None:
    """Créations concurrentes : arbitre PostgreSQL — un gagnant, l'autre récupère.

    Deux contrats à identifiants différents mais même clé logique (run, module,
    attempt) : le perdant récupère la ligne du gagnant (avec SON id — job_id
    arq déterministe §7.1-4), aucun doublon.
    """
    run = await _make_run(session, seeded.engagement, status="running")
    await session.commit()

    maker = _maker(engine)
    task_a = _make_task(seeded.engagement.id)
    task_b = _make_task(seeded.engagement.id)  # uuid4 différent, même clé logique

    async with maker() as s_a:
        pe_a = await s_a.get(PhaseExecution, run.id)
        assert pe_a is not None
        rec_a = await persist_agent_task(s_a, task_a, phase_execution=pe_a)
        # s_a non commitée : s_b doit attendre l'arbitre PostgreSQL.

        async def _persist_b():
            async with maker() as s_b:
                pe_b = await s_b.get(PhaseExecution, run.id)
                assert pe_b is not None
                return await persist_agent_task(s_b, task_b, phase_execution=pe_b)

        t_b = asyncio.create_task(_persist_b())
        await asyncio.sleep(0.1)
        await s_a.commit()
        rec_b = await asyncio.wait_for(t_b, timeout=10)

    assert rec_b.id == rec_a.id  # le perdant récupère la ligne du gagnant
    assert rec_b.idempotency_key == rec_a.idempotency_key
    assert rec_a.id == task_a.id  # c'est l'identifiant du gagnant qui fait foi
    assert await _count(session, AgentTaskRecord, phase_execution_id=run.id) == 1


async def test_agent_task_persistence_guard_rails(session, seeded) -> None:
    """Garde-fous applicatifs : rattachements incohérents et statuts de naissance."""
    run = await _make_run(session, seeded.engagement, status="running")
    await session.commit()

    # module_id absent du contrat.
    task_no_module = _make_task(seeded.engagement.id)
    task_no_module.module_id = None
    with pytest.raises(AgentTaskPersistenceError):
        await persist_agent_task(session, task_no_module, phase_execution=run)

    # engagement divergent.
    other = Engagement(
        name=f"OTHER_{uuid.uuid4().hex[:8]}",
        mode="ctf",
        schema_name=f"eng_{uuid.uuid4().hex[:8]}",
        owner_id=seeded.user.id,
    )
    session.add(other)
    await session.flush()
    with pytest.raises(AgentTaskPersistenceError):
        await persist_agent_task(
            session, _make_task(other.id), phase_execution=run
        )

    # phase divergente.
    run_scan = await _make_run(session, seeded.engagement, phase="scan")
    await session.commit()
    with pytest.raises(AgentTaskPersistenceError):
        await persist_agent_task(
            session, _make_task(seeded.engagement.id), phase_execution=run_scan
        )

    # statut de naissance invalide (hors pending/skipped).
    with pytest.raises(AgentTaskPersistenceError):
        await persist_agent_task(
            session,
            _make_task(seeded.engagement.id),
            phase_execution=run,
            born_status="queued",
        )

    # FK module_registry effective.
    with pytest.raises(IntegrityError):
        await persist_agent_task(
            session,
            _make_task(seeded.engagement.id, module_id="module.inexistant"),
            phase_execution=run,
        )
    await session.rollback()


# ---------------------------------------------------------------------------
# egress_policy_log
# ---------------------------------------------------------------------------


async def test_egress_policy_log_unique_allocation_and_check(session, seeded) -> None:
    """Unicité (engagement, version), allocation monotone, CHECK statut (§5.1c)."""
    # Identifiants capturés avant tout rollback (qui expire les objets ORM —
    # tout accès ultérieur déclencherait une charge synchrone interdite en
    # contexte async).
    engagement_id = seeded.engagement.id
    run = await _make_run(session, seeded.engagement, status="running")
    await session.commit()
    run_id = run.id

    session.add(
        EgressPolicyLog(
            engagement_id=engagement_id,
            policy_version=1,
            policy_id=uuid.uuid4(),
            content_hash="hash-1",
            status="published",
            run_id=run_id,
        )
    )
    await session.flush()
    await session.commit()  # la ligne de référence doit survivre aux rollbacks ci-dessous

    # Unicité (engagement_id, policy_version).
    with pytest.raises(IntegrityError):
        session.add(
            EgressPolicyLog(
                engagement_id=engagement_id,
                policy_version=1,
                policy_id=uuid.uuid4(),
                content_hash="hash-2",
                status="published",
            )
        )
        await session.flush()
    await session.rollback()

    # CHECK statut.
    with pytest.raises(IntegrityError):
        session.add(
            EgressPolicyLog(
                engagement_id=engagement_id,
                policy_version=2,
                policy_id=uuid.uuid4(),
                content_hash="hash-3",
                status="bogus",
            )
        )
        await session.flush()
    await session.rollback()

    # Allocation monotone : SELECT COALESCE(MAX(policy_version),0)+1 (§5.1c).
    nxt = (
        await session.execute(
            select(
                func.coalesce(func.max(EgressPolicyLog.policy_version), 0) + 1
            ).where(EgressPolicyLog.engagement_id == engagement_id)
        )
    ).scalar_one()
    assert nxt == 2

    session.add(
        EgressPolicyLog(
            engagement_id=engagement_id,
            policy_version=nxt,
            policy_id=uuid.uuid4(),
            content_hash="hash-4",
            status="published",
            run_id=run_id,
        )
    )
    await session.commit()
    assert (
        await _count(session, EgressPolicyLog, engagement_id=engagement_id) == 2
    )


# ---------------------------------------------------------------------------
# Cascades de suppression (engagement purgé — §5.3, R7)
# ---------------------------------------------------------------------------


async def test_engagement_delete_cascades_public_execution_rows(session, seeded) -> None:
    """La suppression d'un engagement cascade sur les lignes d'exécution `public`.

    Forme réelle vérifiée : agent_task/egress_policy_log (engagement_id
    CASCADE), phase_execution (CASCADE), workflow_execution (CASCADE),
    checkpoint (engagement_id CASCADE ; phase_execution_id en NO ACTION —
    PostgreSQL ordonne les cascades, vérifié empiriquement). L'audit n'est
    pas touché (R7) — hors périmètre de cet assertion.
    """
    run = await _make_run(session, seeded.engagement, status="running")
    workflow = WorkflowExecution(
        engagement_id=seeded.engagement.id,
        workflow_id="recon",
        version="2026.08",
        status="running",
    )
    session.add(workflow)
    await session.flush()
    rec = await persist_agent_task(
        session,
        _make_task(seeded.engagement.id),
        phase_execution=run,
        workflow_execution_id=workflow.id,
    )
    session.add(
        Checkpoint(
            engagement_id=seeded.engagement.id,
            phase_execution_id=run.id,
            workflow_execution_id=workflow.id,
            kind="auto",
            module_id=MODULE,
            status="approved",
        )
    )
    session.add(
        EgressPolicyLog(
            engagement_id=seeded.engagement.id,
            policy_version=1,
            policy_id=uuid.uuid4(),
            content_hash="h",
            status="published",
            run_id=run.id,
        )
    )
    await session.commit()

    await session.delete(seeded.engagement)
    await session.commit()

    # Les cascades ont été exécutées par PostgreSQL : relecture en SELECT
    # frais (le cache d'identité porterait les objets pré-suppression).
    assert await _count(session, AgentTaskRecord, id=rec.id) == 0
    assert await _count(session, PhaseExecution, id=run.id) == 0
    assert await _count(session, WorkflowExecution, id=workflow.id) == 0
    assert (
        await _count(session, EgressPolicyLog, engagement_id=seeded.engagement.id) == 0
    )
    assert (
        await session.execute(
            text("SELECT count(*) FROM checkpoint WHERE engagement_id = :e"),
            {"e": str(seeded.engagement.id)},
        )
    ).scalar_one() == 0
