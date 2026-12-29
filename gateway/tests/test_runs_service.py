"""Tests d'intégration du service de gestion des runs — P1a.5.2-S2.

Niveau de preuve : INTÉGRATION sur PostgreSQL RÉEL (pgserver — base
`tegbessou_test`, migrations Alembic à jour). Le service `app/services/runs.py`
opère aux frontières du schéma v007 (index partiels d'unicité actif et
d'idempotence, FK, cascades, transactions) : ces garanties sont démontrées sur
le vrai serveur, pas sur des mocks. **Aucun mock ni adaptateur simulé** — la
base de données est l'arbitre (concurrence, atomicité, unicité).

Référence : conception P1a.5.0 approuvée §4, §5.1a, §7.1–7.2, §11, §16 (P1a.5.2),
§17.1 (D-06, D-07). Mission P1a.5.2-S2 §5.

Distinction des faits/périmètre : ce service ne câble ni RunDriver, ni Run API,
ni lifespan (S3/S4/S5) ; il teste les primitives de persistance/requête des runs.
La transition `pending → interrupted` n'est PAS introduite (ambiguïté §4.2/§6.2
reportée avant P1a.5.4) — testée comme INTERDITE.
"""

from __future__ import annotations

import asyncio
import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.agents.contracts import AgentTask
from app.execution.phase_state import (
    PhaseExecutionStatus,
    PhaseTransitionError,
    can_phase_transition,
)
from app.models.tables import (
    AgentTaskRecord,
    Engagement,
    PhaseExecution,
    User,
    WorkflowExecution,
    seed_module_registry,
)
from app.services.runs import (
    RunConflictError,
    RunCreation,
    RunServiceError,
    create_run,
    get_active_run,
    get_run,
    get_run_modules,
    list_runs,
    persist_module_task,
    transition_run,
)

MODULE = "recon.m01_osint"


@pytest.fixture
async def env(session: AsyncSession) -> SimpleNamespace:
    """Utilisateur + engagement CTF actif + registre de modules RECON seedé."""
    user = User(
        email=f"{uuid.uuid4()}@t.test",
        password_hash="x",
        totp_secret=b"\x00",
        role="lead",
    )
    session.add(user)
    await session.flush()
    engagement = Engagement(
        name=f"RUNS_{uuid.uuid4().hex[:8]}",
        mode="ctf",
        schema_name=f"eng_{uuid.uuid4().hex[:8]}",
        owner_id=user.id,
        status="active",
    )
    session.add(engagement)
    await session.flush()
    await seed_module_registry(session)
    await session.commit()
    return SimpleNamespace(user=user, engagement=engagement)


def _make_task(
    engagement_id: uuid.UUID,
    *,
    module_id: str = MODULE,
    attempt: int = 1,
) -> AgentTask:
    tid = uuid.uuid4()
    return AgentTask(
        id=tid,
        engagement_id=engagement_id,
        agent_id="recon",
        agent_version="2026.08",
        phase="recon",
        module_id=module_id,
        input={"module_id": module_id, "phase": "recon"},
        context_ref=f"agentctx:{engagement_id}:recon:{tid}",
        attempt=attempt,
    )


def _maker(engine) -> async_sessionmaker:
    return async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


async def _count(session: AsyncSession, model, **filters) -> int:
    stmt = select(func.count()).select_from(model)
    for column, value in filters.items():
        stmt = stmt.where(getattr(model, column) == value)
    return int((await session.execute(stmt)).scalar_one())


async def _settle(session: AsyncSession, run: PhaseExecution, target: str) -> None:
    """Amène un run à un état terminal via les transitions CAS autorisées (§4.2)."""
    # pending -> running -> ... -> target (chemin autorisé)
    if run.status == PhaseExecutionStatus.PENDING.value:
        assert await transition_run(session, run.id, "running", "pending") is True
        await session.commit()
        run = await session.get(PhaseExecution, run.id)
    # running -> target direct si autorisé, sinon via failed/completed
    if target == "completed":
        assert await transition_run(session, run.id, "completed", "running") is True
    elif target == "interrupted":
        assert await transition_run(session, run.id, "interrupted", "running") is True
    elif target == "resumed":
        assert await transition_run(session, run.id, "interrupted", "running") is True
        assert await transition_run(session, run.id, "resumed", "interrupted") is True
    await session.commit()


# --------------------------------------------------------------------------- #
# Création d'un run : WorkflowExecution unique par run (D-07) + PhaseExecution
# --------------------------------------------------------------------------- #


async def test_create_run_creates_workflow_execution_and_links(env, session) -> None:
    eng = env.engagement
    result = await create_run(session, eng.id, "recon", methodology_version="2026.08")
    await session.commit()

    assert isinstance(result, RunCreation)
    assert result.created is True
    run = result.run
    we = result.workflow_execution
    assert run is not None and we is not None
    assert run.status == "pending"
    assert run.attempt == 1
    assert run.phase == "recon"
    # D-07 : la PhaseExecution référence SA WorkflowExecution de niveau run
    assert run.workflow_execution_id == we.id
    assert we.engagement_id == eng.id
    assert we.workflow_id == "recon"  # défaut v1 (D-06) : workflow_id = phase
    assert we.version == "2026.08"
    assert we.status == "pending"
    # une seule WorkflowExecution pour ce run
    assert await _count(session, WorkflowExecution, engagement_id=eng.id) == 1
    assert await _count(session, PhaseExecution, engagement_id=eng.id) == 1


async def test_workflow_execution_unique_per_run(env, session) -> None:
    """D-07 : chaque run possède SA WorkflowExecution (pas partagée, pas par phase)."""
    eng = env.engagement
    r1 = await create_run(session, eng.id, "recon")
    await session.commit()
    await _settle(session, r1.run, "completed")
    r2 = await create_run(session, eng.id, "recon")
    await session.commit()

    assert r1.run.id != r2.run.id
    assert r1.workflow_execution.id != r2.workflow_execution.id
    assert r1.run.workflow_execution_id == r1.workflow_execution.id
    assert r2.run.workflow_execution_id == r2.workflow_execution.id
    # deux runs -> deux WorkflowExecution (une par run, A7/D-07)
    assert await _count(session, WorkflowExecution, engagement_id=eng.id) == 2
    assert await _count(session, PhaseExecution, engagement_id=eng.id) == 2


# --------------------------------------------------------------------------- #
# Historique, tentatives, sélection du run actif (correctif revue P1a.5.1)
# --------------------------------------------------------------------------- #


async def test_attempt_increment_and_history_preserved(env, session) -> None:
    eng = env.engagement
    r1 = await create_run(session, eng.id, "recon")
    await session.commit()
    await _settle(session, r1.run, "completed")

    r2 = await create_run(session, eng.id, "recon")
    await session.commit()

    assert r1.run.attempt == 1
    assert r2.run.attempt == 2  # tentative = max+1, historique préservé (A7)
    # coexistence : les deux runs existent (historique + courant)
    assert await _count(session, PhaseExecution, engagement_id=eng.id) == 2
    history = await list_runs(session, eng.id, phase="recon")
    assert {r.id for r in history} == {r1.run.id, r2.run.id}


async def test_get_active_run_never_returns_settled(env, session) -> None:
    """Correctif revue P1a.5.1 : la sélection « courante » filtre le statut.

    Contrairement à `_get_or_create_phase_execution` (sélection sans filtre de
    statut), `get_active_run` ne retourne JAMAIS une exécution soldée.
    """
    eng = env.engagement
    r1 = await create_run(session, eng.id, "recon")
    await session.commit()
    await _settle(session, r1.run, "completed")

    # run1 soldé (completed) : plus aucun run actif
    assert await get_active_run(session, eng.id, "recon") is None

    r2 = await create_run(session, eng.id, "recon")
    await session.commit()
    active = await get_active_run(session, eng.id, "recon")
    assert active is not None
    assert active.id == r2.run.id  # le run actif, pas l'historique soldé
    assert active.status == "pending"


async def test_list_runs_filters(env, session) -> None:
    eng = env.engagement
    r1 = await create_run(session, eng.id, "recon")
    await session.commit()
    await _settle(session, r1.run, "completed")
    r2 = await create_run(session, eng.id, "scan")
    await session.commit()

    all_recon = await list_runs(session, eng.id, phase="recon")
    assert [r.id for r in all_recon] == [r1.run.id]
    completed = await list_runs(session, eng.id, status="completed")
    assert [r.id for r in completed] == [r1.run.id]
    active = await list_runs(session, eng.id, status=["pending", "running"])
    assert [r.id for r in active] == [r2.run.id]
    everything = await list_runs(session, eng.id)
    assert {r.id for r in everything} == {r1.run.id, r2.run.id}


# --------------------------------------------------------------------------- #
# Idempotence (clé client) et unicité du run actif
# --------------------------------------------------------------------------- #


async def test_active_run_uniqueness_conflict(env, session) -> None:
    eng_id = env.engagement.id  # capturé avant tout rollback (objets expirés après)
    await create_run(session, eng_id, "recon")
    await session.commit()
    # un second run actif sur la même phase : refus (index partiel v007)
    with pytest.raises(RunConflictError):
        await create_run(session, eng_id, "recon")
    await session.rollback()
    assert await _count(session, PhaseExecution, engagement_id=eng_id) == 1


async def test_idempotency_key_replay_returns_same_run(env, session) -> None:
    eng = env.engagement
    first = await create_run(session, eng.id, "recon", idempotency_key="client-key-1")
    await session.commit()
    # rejeu de même clé : même run, aucun second effet (§7.2)
    replay = await create_run(session, eng.id, "recon", idempotency_key="client-key-1")
    await session.commit()
    assert replay.created is False
    assert replay.run.id == first.run.id
    assert replay.workflow_execution is not None
    assert replay.workflow_execution.id == first.workflow_execution.id
    assert await _count(session, PhaseExecution, engagement_id=eng.id) == 1
    assert await _count(session, WorkflowExecution, engagement_id=eng.id) == 1


async def test_idempotency_key_scoped_per_engagement(env, session) -> None:
    eng = env.engagement
    other = Engagement(
        name=f"OTHER_{uuid.uuid4().hex[:8]}",
        mode="ctf",
        schema_name=f"eng_{uuid.uuid4().hex[:8]}",
        owner_id=env.user.id,
        status="active",
    )
    session.add(other)
    await session.commit()

    a = await create_run(session, eng.id, "recon", idempotency_key="shared-key")
    await session.commit()
    b = await create_run(session, other.id, "recon", idempotency_key="shared-key")
    await session.commit()
    # même clé, engagements différents : autorisé (unicité par engagement)
    assert a.created and b.created
    assert a.run.id != b.run.id


# --------------------------------------------------------------------------- #
# Concurrence entre opérations (arbitre PostgreSQL)
# --------------------------------------------------------------------------- #


async def test_concurrent_create_run_single_active(engine, env) -> None:
    """Deux créations concurrentes du même run actif : un seul gagnant.

    L'index partiel v007 est l'arbitre final : le perdant est rollbacké puis
    reçoit `RunConflictError` — jamais de doublon, jamais de WorkflowExecution
    orpheline.
    """
    eng_id = env.engagement.id
    maker = _maker(engine)
    results: dict[str, tuple[str, RunCreation | None]] = {}

    async def _create(name: str, sess: AsyncSession) -> None:
        try:
            rc = await create_run(sess, eng_id, "recon")
            results[name] = ("created", rc)
        except RunConflictError:
            results[name] = ("conflict", None)

    async with maker() as s_a:
        task_a = asyncio.create_task(_create("A", s_a))
        await asyncio.sleep(0.15)  # A flush (transaction ouverte, non commitée)
        async with maker() as s_b:
            task_b = asyncio.create_task(_create("B", s_b))
            await asyncio.sleep(0.15)  # B bloque sur la transaction ouverte de A
            await s_a.commit()  # A commite -> le flush de B proceed -> conflit
            await asyncio.wait_for(task_b, timeout=10)
        await asyncio.wait_for(task_a, timeout=10)

    assert results["A"][0] == "created"
    assert results["B"][0] == "conflict"
    # un seul run actif, une seule WorkflowExecution (atomicité : pas d'orpheline)
    maker2 = _maker(engine)
    async with maker2() as s_check:
        assert await _count(s_check, PhaseExecution, engagement_id=eng_id) == 1
        assert await _count(s_check, WorkflowExecution, engagement_id=eng_id) == 1


# --------------------------------------------------------------------------- #
# Transitions autorisées / refusées (machine à états §4.2 — non inventée)
# --------------------------------------------------------------------------- #


async def test_transition_authorized_cas(env, session) -> None:
    eng = env.engagement
    created = await create_run(session, eng.id, "recon")
    await session.commit()
    run = created.run
    # pending -> running (CAS autorisé §4.2)
    assert await transition_run(session, run.id, "running", "pending") is True
    await session.commit()
    assert (await session.get(PhaseExecution, run.id)).status == "running"
    # running -> completed
    assert await transition_run(session, run.id, "completed", "running") is True
    await session.commit()
    assert (await session.get(PhaseExecution, run.id)).status == "completed"
    # CAS : expected_from obsolète -> False (pas de double transition)
    assert await transition_run(session, run.id, "running", "pending") is False


async def test_transition_forbidden_and_pending_interrupted_not_invented(env, session) -> None:
    eng = env.engagement
    created = await create_run(session, eng.id, "recon")
    await session.commit()
    run = created.run
    # pending -> completed : NON autorisé (§4.2) -> PhaseTransitionError
    with pytest.raises(PhaseTransitionError):
        await transition_run(session, run.id, "completed", "pending")
    # pending -> interrupted : NON introduit (ambiguïté §4.2/§6.2 reportée P1a.5.4)
    with pytest.raises(PhaseTransitionError):
        await transition_run(session, run.id, "interrupted", "pending")
    # état soldé : aucune transition ne repart (non ré-ouvrable)
    await _settle(session, run, "completed")
    for target in ("running", "failed", "cancelled", "interrupted", "resumed"):
        assert not can_phase_transition(PhaseExecutionStatus.COMPLETED.value, target)
    with pytest.raises(PhaseTransitionError):
        await transition_run(session, run.id, "running", "completed")


# --------------------------------------------------------------------------- #
# Filiation (lignée successeur, C2) et intégrité des relations
# --------------------------------------------------------------------------- #


async def test_resumed_from_lineage(env, session) -> None:
    eng = env.engagement
    r1 = await create_run(session, eng.id, "recon")
    await session.commit()
    # run1 : running -> interrupted -> resumed (soldé, historique préservé)
    assert await transition_run(session, r1.run.id, "running", "pending") is True
    assert await transition_run(session, r1.run.id, "interrupted", "running") is True
    assert await transition_run(session, r1.run.id, "resumed", "interrupted") is True
    await session.commit()

    # successeur (reprise explicite, C2) : nouvelle identité, attempt+1, lignée
    r2 = await create_run(session, eng.id, "recon", resumed_from=r1.run.id)
    await session.commit()

    assert r2.run.id != r1.run.id
    assert r2.run.resumed_from == r1.run.id
    assert r2.run.attempt == r1.run.attempt + 1
    # ancien run soldé `resumed`, conservé (historique intégralement préservé)
    fresh1 = await get_run(session, r1.run.id)
    assert fresh1 is not None and fresh1.status == "resumed"
    # le successeur est le run actif
    active = await get_active_run(session, eng.id, "recon")
    assert active is not None and active.id == r2.run.id


async def test_rollback_on_transactional_failure(env, session) -> None:
    """Échec transactionnel (FK `resumed_from` invalide) : rollback intégral.

    Atomicité : ni `PhaseExecution` ni `WorkflowExecution` orpheline ne subsiste.
    """
    eng_id = env.engagement.id  # capturé avant le rollback interne du service
    with pytest.raises(IntegrityError):
        await create_run(session, eng_id, "recon", resumed_from=uuid.uuid4())
    await session.rollback()
    assert await _count(session, PhaseExecution, engagement_id=eng_id) == 0
    assert await _count(session, WorkflowExecution, engagement_id=eng_id) == 0


# --------------------------------------------------------------------------- #
# Persistance AgentTask (opérations P1a.5.1 existantes) + intégrité
# --------------------------------------------------------------------------- #


async def test_persist_module_task_for_active_run(env, session) -> None:
    eng = env.engagement
    created = await create_run(session, eng.id, "recon")
    await session.commit()
    run = created.run
    assert await transition_run(session, run.id, "running", "pending") is True
    await session.commit()
    run = await session.get(PhaseExecution, run.id)

    task = _make_task(eng.id)
    record = await persist_module_task(session, run, task)
    await session.commit()

    assert record.phase_execution_id == run.id
    assert record.engagement_id == eng.id
    # D-07 : la tâche module reference la WorkflowExecution du run
    assert record.workflow_execution_id == run.workflow_execution_id
    assert record.idempotency_key == f"{run.id}:{MODULE}:1"
    modules = await get_run_modules(session, run.id)
    assert [m.id for m in modules] == [record.id]


async def test_persist_module_task_rejects_settled_run(env, session) -> None:
    eng = env.engagement
    created = await create_run(session, eng.id, "recon")
    await session.commit()
    await _settle(session, created.run, "completed")
    run = await session.get(PhaseExecution, created.run.id)
    task = _make_task(eng.id)
    with pytest.raises(RunServiceError):
        await persist_module_task(session, run, task)
    assert await _count(session, AgentTaskRecord, phase_execution_id=run.id) == 0


async def test_skipped_disposition_on_successor(env, session) -> None:
    """Disposition §11.3 : module fait+persisté -> ligne successeure née `skipped`."""
    eng = env.engagement
    r1 = await create_run(session, eng.id, "recon")
    await session.commit()
    assert await transition_run(session, r1.run.id, "running", "pending") is True
    await session.commit()
    run1 = await session.get(PhaseExecution, r1.run.id)
    rec1 = await persist_module_task(session, run1, _make_task(eng.id))
    await session.commit()

    # run1 soldé resumed, successeur avec ligne `skipped` (dédup sémantique)
    assert await transition_run(session, r1.run.id, "interrupted", "running") is True
    assert await transition_run(session, r1.run.id, "resumed", "interrupted") is True
    await session.commit()
    r2 = await create_run(session, eng.id, "recon", resumed_from=r1.run.id)
    await session.commit()
    run2 = await session.get(PhaseExecution, r2.run.id)
    rec2 = await persist_module_task(
        session, run2, _make_task(eng.id), born_status="skipped"
    )
    await session.commit()
    assert rec2.status == "skipped"
    assert rec2.id != rec1.id  # nouvelle ligne (historique préservé)
    # l'ancien run garde sa ligne `pending` (jamais ré-ouverte)
    assert (await session.get(AgentTaskRecord, rec1.id)).status == "pending"
