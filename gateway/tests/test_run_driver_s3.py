"""Tests P1a.5.2-S3 — RunDriver, adaptation PhaseRunner (R1), Arq/D-09.

Niveaux de preuve distingués explicitement (DEC-012 D6) :
- INTÉGRATION PostgreSQL RÉEL (pgserver, migrations à jour) pour le
  RunDriver, la sélection du run actif (R1), la WorkflowExecution
  unique (D-07), la persistance agent_task avant enqueue et le
  heartbeat. L'exécution des modules y est SIMULÉE (InMemoryAdapter) :
  aucune exécution réseau réelle, aucune preuve Egress.
- Arq : Worker arq RÉEL sur Redis SIMULÉ (fakeredis, fixture conftest)
  pour la rétention du résultat 24 h (D-09) et l'idempotence du
  job_id ; l'adaptateur Arq est aussi testé unitairement sur pool mocké.
- La porte d'autorisation (AgentTaskGate) est doublée (`_StubGate`) :
  le comportement PG/Arq est l'objet du test, pas la politique DEC-008
  (déjà couverte par test_security_execution_regressions).

Aucune preuve de ce fichier ne vaut preuve d'exécution réseau
autorisée par Egress (cycle Egress complet = P1a.5.3, hors S3).
"""

from __future__ import annotations

import asyncio
import inspect
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.execution.agent_registry import AgentRegistryService
from app.execution.arq_adapter import AGENT_RESULT_KEEP_SECONDS, ArqAdapter
from app.execution.inmemory_adapter import InMemoryAdapter
from app.execution.module_registry import ModuleRegistryService
from app.execution.phase_runner import PhaseRunner
from app.execution.run_driver import (
    RunDriver,
    find_stale_active_runs,
    is_heartbeat_stale,
    touch_heartbeat,
)
from app.models.tables import (
    AgentTaskRecord,
    Checkpoint,
    Engagement,
    ModuleRegistry,
    PhaseExecution,
    User,
    WorkflowExecution,
)
from app.security.agent_permissions import AgentPermissions
from app.services.runs import create_run, get_run_modules, transition_run

PHASE = "s3phase"
M1 = "s3.m01"
M2 = "s3.m02"


class _StubGate:
    """Double d'autorisation : permissions par défaut valides, aucun scope."""

    async def load_scope_rules(self, engagement_id: uuid.UUID) -> list:
        return []

    async def prepare_worker_args(self, task, args_json, **_kwargs) -> dict:
        return {**args_json, "permissions": AgentPermissions().model_dump()}


@pytest.fixture
async def env(session: AsyncSession) -> SimpleNamespace:
    user = User(
        email=f"{uuid.uuid4()}@t.test",
        password_hash="x",
        totp_secret=b"\x00",
        role="lead",
    )
    session.add(user)
    await session.flush()
    engagement = Engagement(
        name=f"S3_{uuid.uuid4().hex[:8]}",
        mode="ctf",
        schema_name=f"eng_{uuid.uuid4().hex[:8]}",
        owner_id=user.id,
        status="active",
        current_phase=PHASE,
    )
    session.add(engagement)
    await session.flush()
    # module_registry n'est pas tronqué par la fixture engine : réinsertion propre
    for existing_id in (M1, M2):
        existing = await session.get(ModuleRegistry, existing_id)
        if existing is not None:
            await session.delete(existing)
    await session.flush()
    for mid, ordering, llm_step in ((M1, 10, False), (M2, 20, False)):
        session.add(
            ModuleRegistry(
                id=mid,
                agent=PHASE,
                title=mid,
                ordering=ordering,
                version="2026.08",
                status="active",
                enabled_by_default=True,
                config_json={
                    # S5/R1 : modules simulés LOCAUX — attestation explicite
                    # cohérente requise (sinon fail-closed = réseau, refusé
                    # au point d'exécution tant que P1a.5.3 n'est pas là).
                    "requires_network": False,
                    "tools": [],
                    "depends_on": [],
                    "llm_step": llm_step,
                    "requires_mode": ["ctf"],
                },
            )
        )
    await session.commit()
    return SimpleNamespace(user=user, engagement=engagement)


def _maker(engine) -> async_sessionmaker:
    return async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


def _driver(engine, adapter, **driver_kwargs) -> RunDriver:
    def runner_factory(session: AsyncSession) -> PhaseRunner:
        return PhaseRunner(
            session,
            adapter,
            ModuleRegistryService(session),
            agent_registry=AgentRegistryService(session),
            agent_task_gate=_StubGate(),  # type: ignore[arg-type]
        )

    return RunDriver(_maker(engine), runner_factory, **driver_kwargs)


async def _count(session: AsyncSession, model, **filters) -> int:
    stmt = select(func.count()).select_from(model)
    for column, value in filters.items():
        stmt = stmt.where(getattr(model, column) == value)
    return int((await session.execute(stmt)).scalar_one())


async def _new_run(session: AsyncSession, engagement_id: uuid.UUID):
    creation = await create_run(session, engagement_id, PHASE)
    await session.commit()
    return creation


# --------------------------------------------------------------------------- #
# RunDriver + PhaseRunner sur PostgreSQL réel (exécution simulée InMemory)   #
# --------------------------------------------------------------------------- #


async def test_driver_completes_persistent_run(env, session, engine) -> None:
    adapter = InMemoryAdapter()
    creation = await _new_run(session, env.engagement.id)
    run_id = creation.run.id
    assert creation.workflow_execution is not None

    result = await _driver(engine, adapter).drive(run_id)

    assert result.status == "completed"
    assert result.completed_modules == [M1, M2]
    session.expunge_all()  # le driver a écrit via d'autres sessions
    run = await session.get(PhaseExecution, run_id)
    assert run is not None and run.status == "completed"
    assert run.heartbeat_at is not None  # heartbeat PostgreSQL écrit
    # D-07 : une seule WorkflowExecution pour tout le run (2 phases/modules)
    assert await _count(session, WorkflowExecution, engagement_id=env.engagement.id) == 1
    # AgentTask persistées AVANT enqueue, liées au run + sa WorkflowExecution
    rows = await get_run_modules(session, run_id)
    assert [r.module_id for r in rows] == [M1, M2]
    assert all(r.status == "done" for r in rows)
    assert all(r.workflow_execution_id == run.workflow_execution_id for r in rows)
    assert all(r.enqueued_at is not None and r.finished_at is not None for r in rows)
    # job_id Arq stable = identifiant persistant de la ligne (§7.1-4)
    assert set(adapter._agent_tasks) == {r.id for r in rows}


async def test_driver_refuses_settled_run_without_relaunch(env, session, engine) -> None:
    adapter = InMemoryAdapter()
    creation = await _new_run(session, env.engagement.id)
    assert await transition_run(session, creation.run.id, "running", "pending")
    assert await transition_run(session, creation.run.id, "completed", "running")
    await session.commit()

    result = await _driver(engine, adapter).drive(creation.run.id)

    assert result.status == "completed"
    assert result.note is not None and "soldé" in result.note
    assert adapter._agent_tasks == {}
    assert await _count(session, AgentTaskRecord, engagement_id=env.engagement.id) == 0


async def test_driver_refuses_interrupted_no_fast_resume(env, session, engine) -> None:
    """Reprise rapide interdite (§6.4.1, Q-01) : aucun enqueue, aucun statut touché."""
    adapter = InMemoryAdapter()
    creation = await _new_run(session, env.engagement.id)
    assert await transition_run(session, creation.run.id, "running", "pending")
    assert await transition_run(session, creation.run.id, "interrupted", "running")
    await session.commit()

    result = await _driver(engine, adapter).drive(creation.run.id)

    assert result.status == "interrupted"
    assert result.note is not None and "reprise rapide interdite" in result.note
    assert adapter._agent_tasks == {}
    session.expunge_all()
    run = await session.get(PhaseExecution, creation.run.id)
    assert run is not None and run.status == "interrupted"


async def test_driver_double_launch_single_execution(env, session, engine) -> None:
    """Double lancement concurrent : le CAS pending->running arbitre (un seul pilote)."""
    adapter = InMemoryAdapter()
    creation = await _new_run(session, env.engagement.id)
    driver_a = _driver(engine, adapter)
    driver_b = _driver(engine, adapter)

    await asyncio.gather(driver_a.drive(creation.run.id), driver_b.drive(creation.run.id))

    # Exactement une exécution par module, une WorkflowExecution, run completed
    assert len(adapter._agent_tasks) == 2
    assert await _count(session, WorkflowExecution, engagement_id=env.engagement.id) == 1
    assert await _count(session, AgentTaskRecord, engagement_id=env.engagement.id) == 2
    session.expunge_all()
    run = await session.get(PhaseExecution, creation.run.id)
    assert run is not None and run.status == "completed"


async def test_enqueue_failure_after_persistence_leaves_recoverable_pending(
    env, session, engine
) -> None:
    """Échec d'enqueue APRÈS persistance : ligne pending conservée, jamais de doublon.

    La ligne `pending` avec `enqueued_at NULL` est la preuve que
    l'exécution n'a jamais démarré (§6.3) — ré-enqueue sûr par clé
    d'idempotence dans un successeur, aucune seconde tâche aveugle ici.
    """
    from app.execution.adapter import AdapterUnavailableError

    class _FailingAdapter(InMemoryAdapter):
        async def enqueue_agent_task(self, task):  # noqa: D102
            raise AdapterUnavailableError("Redis simulé en panne")

    adapter = _FailingAdapter()
    creation = await _new_run(session, env.engagement.id)

    result = await _driver(engine, adapter).drive(creation.run.id)

    assert result.status == "failed"
    assert result.error is not None and "après persistance" in result.error
    rows = await get_run_modules(session, creation.run.id)
    assert len(rows) == 1
    assert rows[0].status == "pending"
    assert rows[0].enqueued_at is None
    assert rows[0].idempotency_key == f"{creation.run.id}:{M1}:1"
    assert adapter._agent_tasks == {}


async def test_checkpoint_replay_does_not_reexecute_done_module(env, session, engine) -> None:
    """Reprise après checkpoint approuvé : un module `done` n'est jamais ré-enfilé.

    Corrige le risque §2.2-4 (relance depuis le début) par la
    persistance idempotente : la ligne existante `done` fait foi.
    """
    # M2 devient llm_step -> checkpoint humain requis AVANT M2.
    row = await session.get(ModuleRegistry, M2)
    assert row is not None
    row.config_json = {**row.config_json, "llm_step": True}
    await session.commit()

    adapter = InMemoryAdapter()
    creation = await _new_run(session, env.engagement.id)
    driver = _driver(engine, adapter)

    drive_result = await driver.drive(creation.run.id)
    assert drive_result.status == "paused"
    session.expunge_all()
    run = await session.get(PhaseExecution, creation.run.id)
    assert run is not None and run.status == "paused"
    rows = await get_run_modules(session, creation.run.id)
    assert [r.module_id for r in rows] == [M1] and rows[0].status == "done"
    m1_task_ids = {t for t, s in adapter._agent_tasks.items() if s.task.module_id == M1}
    assert len(m1_task_ids) == 1

    checkpoint = (
        await session.execute(
            select(Checkpoint).where(
                Checkpoint.phase_execution_id == creation.run.id,
                Checkpoint.kind == "human",
            )
        )
    ).scalar_one()
    runner = PhaseRunner(
        session,
        adapter,
        ModuleRegistryService(session),
        agent_registry=AgentRegistryService(session),
        agent_task_gate=_StubGate(),  # type: ignore[arg-type]
    )
    result = await runner.approve_checkpoint_and_continue(
        env.engagement.id, checkpoint.id, env.user.id, True
    )

    assert result.status == "completed"
    assert result.completed_modules == [M1, M2]
    # M1 n'a été enfilé qu'une seule fois (rejeu idempotent, pas de doublon)
    after_ids = {t for t, s in adapter._agent_tasks.items() if s.task.module_id == M1}
    assert after_ids == m1_task_ids
    rows = await get_run_modules(session, creation.run.id)
    assert [r.module_id for r in rows] == [M1, M2]
    assert all(r.status == "done" for r in rows)


async def test_active_run_selection_preserves_settled_history(env, session) -> None:
    """R1 : sélection par statut actif, jamais l'historique soldé (A7/D-07).

    Deux lignes pour (engagement, phase) : l'ancien code
    (`scalar_one_or_none` sans filtre) échouait/réouvrait la soldée.
    """
    adapter = InMemoryAdapter()
    first = await _new_run(session, env.engagement.id)
    assert await transition_run(session, first.run.id, "running", "pending")
    assert await transition_run(session, first.run.id, "completed", "running")
    await session.commit()
    second = await _new_run(session, env.engagement.id)
    assert second.run.attempt == 2

    runner = PhaseRunner(
        session,
        adapter,
        ModuleRegistryService(session),
        agent_registry=AgentRegistryService(session),
        agent_task_gate=_StubGate(),  # type: ignore[arg-type]
    )
    result = await runner.run_phase(
        engagement_id=env.engagement.id, phase_name=PHASE, mode="ctf"
    )

    assert result.phase_execution_id == second.run.id
    assert result.status == "completed"
    session.expunge_all()
    first_after = await session.get(PhaseExecution, first.run.id)
    assert first_after is not None and first_after.status == "completed"
    # Une WorkflowExecution par run (2 runs -> 2), historique préservé
    assert await _count(session, WorkflowExecution, engagement_id=env.engagement.id) == 2
    rows_second = await get_run_modules(session, second.run.id)
    assert rows_second and all(
        r.workflow_execution_id == second.run.workflow_execution_id for r in rows_second
    )


async def test_heartbeat_stale_detection_changes_no_status(env, session, engine) -> None:
    """Détection seule (§6.2) : aucun changement implicite de statut."""
    creation = await _new_run(session, env.engagement.id)
    assert await transition_run(session, creation.run.id, "running", "pending")
    stale_at = datetime.now(UTC) - timedelta(hours=1)
    await session.execute(
        update(PhaseExecution)
        .where(PhaseExecution.id == creation.run.id)
        .values(heartbeat_at=stale_at)
    )
    await session.commit()

    stale = await find_stale_active_runs(session)
    assert [r.id for r in stale] == [creation.run.id]
    session.expunge_all()
    run = await session.get(PhaseExecution, creation.run.id)
    assert run is not None and run.status == "running"  # inchangé par la détection

    # Heartbeat frais -> plus candidat ; touche concurrente bornée aux actifs
    assert await touch_heartbeat(session, creation.run.id) is True
    await session.commit()
    assert await find_stale_active_runs(session) == []
    session.expunge_all()
    fresh = await session.get(PhaseExecution, creation.run.id)
    assert fresh is not None and not is_heartbeat_stale(fresh)


# --------------------------------------------------------------------------- #
# Arq : D-09 vérifié sur la version installée (0.28.0)                        #
# --------------------------------------------------------------------------- #


def test_d09_worker_settings_keep_result_24h() -> None:
    """D-09 réel sur arq 0.28.0 : rétention portée par le Worker, pas l'enqueue."""
    from arq.connections import ArqRedis
    from arq.worker import Worker, get_kwargs

    from app.worker import WorkerSettings

    assert WorkerSettings.keep_result == AGENT_RESULT_KEEP_SECONDS == 86400
    assert get_kwargs(WorkerSettings)["keep_result"] == 86400
    assert "keep_result" in inspect.signature(Worker.__init__).parameters
    # Aucun `_keep_result` par job en 0.28 : le passer à enqueue_job
    # l'enverrait comme argument de la fonction appelée (dangereux).
    assert "_keep_result" not in inspect.signature(ArqRedis.enqueue_job).parameters


async def test_arq_adapter_enqueue_sends_no_keep_result_kwarg() -> None:
    """L'adaptateur ne transmet aucun keep_result à enqueue_job (API vérifiée)."""
    from unittest.mock import AsyncMock

    adapter = ArqAdapter()
    mock_pool = AsyncMock()
    mock_pool.enqueue_job = AsyncMock(return_value=object())
    adapter._pool = mock_pool

    class _Ctx:
        context_ref = f"agentctx:{uuid.uuid4()}:recon:{uuid.uuid4()}"

    redis_mock = AsyncMock()
    redis_mock.exists = AsyncMock(return_value=1)
    eng = uuid.uuid4()
    redis_mock.get = AsyncMock(return_value=f"{eng}:1:tok-s3")
    adapter._get_redis = AsyncMock(return_value=redis_mock)  # type: ignore[method-assign]

    from app.agents.contracts import AgentTask

    task = AgentTask(
        id=uuid.uuid4(),
        engagement_id=eng,
        agent_id="recon",
        phase="recon",
        module_id=M1,
        input={
            "target": "example.com",
            # DEC-013 : M1 est réseau => fencing courant requis à l'admission.
            "egress_fencing": {
                "engagement_id": str(eng),
                "epoch": 1,
                "token": f"{eng}:1:tok-s3",
            },
        },
        context_ref=_Ctx.context_ref,
        timeout_ms=60000,
    )
    await adapter.enqueue_agent_task(task)

    _args, kwargs = mock_pool.enqueue_job.await_args
    assert kwargs == {"_job_id": str(task.id)}  # job_id stable, rien d'autre


async def test_arq_real_worker_result_retained_24h(fake_redis_server) -> None:
    """Worker arq réel + Redis simulé (fakeredis) : TTL du résultat ≈ 24 h (D-09).

    Aucune exécution réseau : `run_noop` exécute localement `echo`.
    Le TTL prouve la rétention côté Worker ; le résultat durable reste
    la ligne PostgreSQL (autre niveau de preuve, tests ci-dessus).
    """
    from arq import worker as arq_worker
    from arq.connections import ArqRedis
    from fakeredis.aioredis import FakeAsyncRedisConnection
    from redis.asyncio import ConnectionPool

    from app.worker import run_noop

    pool = ConnectionPool(connection_class=FakeAsyncRedisConnection, server=fake_redis_server)
    enqueue_pool = ArqRedis(pool_or_conn=pool)
    job_id = uuid.uuid4().hex
    enqueued = await enqueue_pool.enqueue_job(
        "run_noop", ["echo", "s3-d09"], 5.0, _job_id=job_id
    )
    assert enqueued is not None
    # Soumission répétée même job_id : refusée/détectée (None), pas de doublon
    duplicate = await enqueue_pool.enqueue_job(
        "run_noop", ["echo", "s3-d09"], 5.0, _job_id=job_id
    )
    assert duplicate is None

    worker_pool = ArqRedis(pool_or_conn=ConnectionPool(
        connection_class=FakeAsyncRedisConnection, server=fake_redis_server
    ))
    w = arq_worker.Worker(
        functions=[run_noop],
        redis_pool=worker_pool,
        burst=True,
        poll_delay=0.05,
        keep_result=AGENT_RESULT_KEEP_SECONDS,
    )
    await w.async_run()

    remaining = await enqueue_pool.ttl(f"arq:result:{job_id}")
    assert 80000 < remaining <= AGENT_RESULT_KEEP_SECONDS

    await enqueue_pool.aclose()
    await worker_pool.aclose()
