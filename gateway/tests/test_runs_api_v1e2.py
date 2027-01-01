"""Tests V1-E2 — Run API : garde réseau C6/cycle, gate de libération (A4/M9),
revoke-retry (§10.3).

Niveau de preuve : INTÉGRATION (PostgreSQL réel de test, verrou Redis
simulé fakeredis, exécution de modules SIMULÉE `InMemoryAdapter`, cycle
Egress doublé pour les tests de câblage). Aucune preuve d'exécution
réelle ici : le cycle complet signé/accusé/sonde relève de
`test_egress_cycle_v1e2.py` (I) et du harnais runtime Docker V1-E2 (R).
"""

from __future__ import annotations

import asyncio
import uuid
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest_asyncio
from fakeredis.aioredis import FakeRedis
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import egress_dynamic_enabled
from app.core.config import settings as gateway_settings
from app.execution.inmemory_adapter import InMemoryAdapter
from app.execution.module_registry import ModuleRegistryService
from app.execution.phase_runner import PhaseRunner
from app.execution.run_driver import RunDriver
from app.main import app
from app.models.tables import (
    AuditLog,
    Engagement,
    ModuleRegistry,
    PhaseExecution,
    User,
)
from app.security import tokens
from app.security.agent_permissions import AgentPermissions
from app.security.egress_lock import EgressLock
from app.security.passwords import hash_password
from app.services.egress_policy_cycle import RevocationResult

PHASE_LOCAL = "v1e2local"
PHASE_NET = "v1e2net"
M_LOCAL = "v1e2local.m01"
M_NET = "v1e2net.m01"


def _set_egress_dynamic(value: bool) -> None:
    gateway_settings.egress_dynamic = value
    assert egress_dynamic_enabled() is value


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def _make_user(session: AsyncSession, role: str) -> User:
    user = User(
        email=f"{uuid.uuid4()}@t.test",
        password_hash=hash_password("pw"),
        totp_secret=b"\x00",
        role=role,
    )
    session.add(user)
    await session.flush()
    return user


async def _make_engagement(session: AsyncSession, owner: User, status: str) -> Engagement:
    eng = Engagement(
        name=f"V1E2_{uuid.uuid4().hex[:8]}",
        mode="ctf",
        schema_name=f"eng_{uuid.uuid4().hex[:8]}",
        owner_id=owner.id,
        status=status,
    )
    session.add(eng)
    await session.flush()
    return eng


class _StubGate:
    async def load_scope_rules(self, engagement_id: uuid.UUID) -> list:
        return []

    async def prepare_worker_args(self, task, args_json, **_kwargs) -> dict:
        return {**args_json, "permissions": AgentPermissions().model_dump()}


class _StubCycle:
    """Cycle Egress doublé : hooks PhaseRunner + révocation contrôlable."""

    def __init__(self, revoke_confirmed: bool = True) -> None:
        self.activate_calls: list[uuid.UUID] = []
        self.revoke_calls: list[uuid.UUID] = []
        self._revoke_confirmed = revoke_confirmed

    async def activate_hook(self, engagement_id: uuid.UUID, lease: Any) -> dict:
        self.activate_calls.append(engagement_id)
        return {
            "engagement_id": str(engagement_id),
            "policy_version": 1,
            "content_hash": "stub-v1e2-hash",
            "epoch": lease.epoch,
        }

    async def revoke_hook(self, engagement_id: uuid.UUID, lease: Any) -> bool:
        self.revoke_calls.append(engagement_id)
        return self._revoke_confirmed

    async def probe_hook(self) -> bool:
        return True

    async def revoke(self, engagement_id: uuid.UUID, lease: Any, **_kw) -> RevocationResult:
        self.revoke_calls.append(engagement_id)
        if self._revoke_confirmed:
            return RevocationResult(True, "stub-confirmé", policy_version=2)
        return RevocationResult(False, "stub-non-prouvé")


@pytest_asyncio.fixture
async def env(client: AsyncClient, engine, session: AsyncSession) -> SimpleNamespace:
    maker = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    fake_redis = FakeRedis(decode_responses=False)
    lock = EgressLock(fake_redis)  # type: ignore[arg-type]
    adapter = InMemoryAdapter()
    holder = SimpleNamespace(cycle=None)

    def factory(lease_handle=None):
        def runner_factory(sess: AsyncSession) -> PhaseRunner:
            cycle = holder.cycle
            return PhaseRunner(
                sess,
                adapter,
                ModuleRegistryService(sess),
                agent_registry=MagicMock(),
                agent_task_gate=_StubGate(),  # type: ignore[arg-type]
                egress_lock=lock,
                egress_lease=lease_handle.lease if lease_handle is not None else None,
                egress_policy_activate=cycle.activate_hook if cycle else None,
                egress_policy_revoke=cycle.revoke_hook if cycle else None,
                egress_policy_probe=cycle.probe_hook if cycle else None,
            )

        return RunDriver(maker, runner_factory)

    app.state.sessionmaker = maker
    app.state.redis = fake_redis
    app.state.egress_lock = lock
    app.state.run_adapter = adapter
    app.state.run_driver_factory = factory
    app.state.run_tasks = {}
    app.state.egress_cycle = None
    app.state.retained_egress_leases = {}
    _set_egress_dynamic(False)

    lead = await _make_user(session, "lead")
    eng_a = await _make_engagement(session, lead, "active")

    modules = [
        (
            M_LOCAL,
            PHASE_LOCAL,
            10,
            {"requires_network": False, "tools": [], "llm_step": False, "requires_mode": ["ctf"]},
        ),
        (
            M_NET,
            PHASE_NET,
            10,
            {"tools": ["subfinder"], "llm_step": False, "requires_mode": ["ctf"]},
        ),
    ]
    for mid, agent, ordering, config in modules:
        existing = await session.get(ModuleRegistry, mid)
        if existing is not None:
            await session.delete(existing)
            await session.flush()
        session.add(
            ModuleRegistry(
                id=mid,
                agent=agent,
                title=mid,
                ordering=ordering,
                version="2026.08",
                status="active",
                enabled_by_default=True,
                config_json=config,
            )
        )
    await session.commit()

    env = SimpleNamespace(
        client=client,
        session=session,
        maker=maker,
        redis=fake_redis,
        lock=lock,
        adapter=adapter,
        factory=factory,
        holder=holder,
        lead=lead,
        eng_a=eng_a,
        tokens={"lead": tokens.create_access(lead.id, "lead")},
    )
    yield env

    for task in list(getattr(app.state, "run_tasks", {}).values()):
        task.cancel()
    await asyncio.sleep(0.05)
    for attr in (
        "sessionmaker",
        "redis",
        "egress_lock",
        "run_adapter",
        "run_driver_factory",
        "run_tasks",
        "egress_cycle",
        "retained_egress_leases",
        "egress_dynamic",
    ):
        if hasattr(app.state, attr):
            delattr(app.state, attr)
    _set_egress_dynamic(False)
    await fake_redis.aclose()


async def _count(session: AsyncSession, model, **filters) -> int:
    stmt = select(func.count()).select_from(model)
    for column, value in filters.items():
        stmt = stmt.where(getattr(model, column) == value)
    return int((await session.execute(stmt)).scalar_one())


async def _wait_run_status(
    env: SimpleNamespace, engagement_id: uuid.UUID, run_id: str, targets: set[str],
    timeout: float = 10.0,
) -> dict:
    deadline = asyncio.get_running_loop().time() + timeout
    last: dict = {}
    while asyncio.get_running_loop().time() < deadline:
        resp = await env.client.get(
            f"/engagements/{engagement_id}/runs/{run_id}",
            headers=_auth(env.tokens["lead"]),
        )
        assert resp.status_code == 200, resp.text
        last = resp.json()
        if last["status"] in targets:
            return last
        await asyncio.sleep(0.1)
    return last


def _run_url(engagement_id: uuid.UUID) -> str:
    return f"/engagements/{engagement_id}/runs"


async def _wait_lock_acquirable(
    env: SimpleNamespace, engagement_id: uuid.UUID, timeout: float = 5.0
) -> bool:
    """Attend (borné) que le verrou redevienne acqérable — la libération
    intervient dans le `finally` du pilotage, après le solde du run."""
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        handle = await env.lock.acquire(engagement_id, lease_ms=3_000)
        if handle is not None:
            await env.lock.release(handle)
            return True
        await asyncio.sleep(0.1)
    return False


# --------------------------------------------------------------------------- #
# Garde réseau : C6 statique + disponibilité du cycle                         #
# --------------------------------------------------------------------------- #


async def test_static_mode_network_refused_c6(env: SimpleNamespace) -> None:
    """Mode statique (défaut fail-closed) : module réseau refusé 409 avec
    le motif C6 — la garde statique réintroduite par P1a.5.3, quel que
    soit l'état du flag (False ici)."""
    _set_egress_dynamic(False)
    resp = await env.client.post(
        _run_url(env.eng_a.id),
        headers=_auth(env.tokens["lead"]),
        json={"phase": PHASE_NET},
    )
    assert resp.status_code == 409, resp.text
    assert "C6" in resp.json()["detail"]
    assert (
        await _count(
            env.session,
            AuditLog,
            engagement_id=env.eng_a.id,
            action="run.refused_network_egress_unavailable",
        )
        == 1
    )
    env.session.expunge_all()
    row = await env.session.scalar(
        select(AuditLog)
        .where(AuditLog.action == "run.refused_network_egress_unavailable")
        .order_by(AuditLog.id.desc())
        .limit(1)
    )
    assert row is not None
    assert (row.params_json or {}).get("reason") == "egress_static_mode_refusal_c6"
    assert await _count(env.session, PhaseExecution, engagement_id=env.eng_a.id) == 0


async def test_dynamic_without_cycle_refused(env: SimpleNamespace) -> None:
    """Mode dynamique déclaré mais cycle non câblé : refus historique
    (motif P1a.5.3) — non-régression S4.1."""
    _set_egress_dynamic(True)
    resp = await env.client.post(
        _run_url(env.eng_a.id),
        headers=_auth(env.tokens["lead"]),
        json={"phase": PHASE_NET},
    )
    assert resp.status_code == 409, resp.text
    assert "P1a.5.3" in resp.json()["detail"]
    assert await _count(env.session, PhaseExecution, engagement_id=env.eng_a.id) == 0


async def test_dynamic_with_cycle_wired_network_accepted(env: SimpleNamespace) -> None:
    """Mode dynamique + cycle câblé par la composition (hooks injectés) :
    le lancement réseau est accepté — le run aboutit (exécution simulée),
    l'activation du cycle est appelée, le verrou est libéré (état
    `not_needed` : le stub ne publie rien)."""
    _set_egress_dynamic(True)
    cycle = _StubCycle()
    env.holder.cycle = cycle
    app.state.egress_cycle = cycle  # type: ignore[attr-defined]

    resp = await env.client.post(
        _run_url(env.eng_a.id),
        headers=_auth(env.tokens["lead"]),
        json={"phase": PHASE_NET},
    )
    assert resp.status_code == 202, resp.text
    run_id = resp.json()["run_id"]
    final = await _wait_run_status(env, env.eng_a.id, run_id, {"completed", "failed"})
    assert final["status"] == "completed", final
    assert cycle.activate_calls == [env.eng_a.id]
    assert cycle.revoke_calls == [env.eng_a.id]
    # Verrou libéré en fin de pilotage (état not_needed).
    env.session.expunge_all()
    assert await _wait_lock_acquirable(env, env.eng_a.id)


async def test_local_module_always_allowed_static(env: SimpleNamespace) -> None:
    """Non-régression : un run local attesté reste lançable en mode
    statique (la garde ne vise que le réseau)."""
    _set_egress_dynamic(False)
    resp = await env.client.post(
        _run_url(env.eng_a.id),
        headers=_auth(env.tokens["lead"]),
        json={"phase": PHASE_LOCAL},
    )
    assert resp.status_code == 202, resp.text
    run_id = resp.json()["run_id"]
    final = await _wait_run_status(env, env.eng_a.id, run_id, {"completed", "failed"})
    assert final["status"] == "completed", final


# --------------------------------------------------------------------------- #
# Gate de libération du verrou (A4/M9)                                        #
# --------------------------------------------------------------------------- #


async def _force_run_state(env: SimpleNamespace, run_id: str, state: str) -> None:
    async with env.maker() as session:
        run = await session.get(PhaseExecution, uuid.UUID(run_id))
        assert run is not None
        run.revocation_state = state
        await session.commit()


async def test_release_gate_retains_lock_on_failed_incident(env: SimpleNamespace) -> None:
    """`revocation_state=failed_incident` à la fin du pilotage : le verrou
    est CONSERVÉ (rétention A4) et enregistré pour récupération contrôlée."""
    _set_egress_dynamic(False)
    original_factory = env.factory

    def factory_with_incident(lease_handle=None):
        driver = original_factory(lease_handle)
        original_drive = driver.drive

        async def drive_and_flag(run_id: uuid.UUID):
            result = await original_drive(run_id)
            await _force_run_state(env, str(run_id), "failed_incident")
            return result

        driver.drive = drive_and_flag  # type: ignore[method-assign]
        return driver

    app.state.run_driver_factory = factory_with_incident
    resp = await env.client.post(
        _run_url(env.eng_a.id),
        headers=_auth(env.tokens["lead"]),
        json={"phase": PHASE_LOCAL},
    )
    assert resp.status_code == 202, resp.text
    run_id = resp.json()["run_id"]
    await _wait_run_status(env, env.eng_a.id, run_id, {"completed", "failed"})
    await asyncio.sleep(0.2)  # finally du pilotage
    # Verrou toujours détenu.
    again = await env.lock.acquire(env.eng_a.id, lease_ms=5_000)
    assert again is None
    # Enregistré pour revoke-retry.
    retained = getattr(app.state, "retained_egress_leases", {})
    assert str(env.eng_a.id) in retained


async def test_release_gate_releases_on_confirmed(env: SimpleNamespace) -> None:
    """`revocation_state=confirmed` : libération légitime (désactivation
    prouvée par le cycle)."""
    _set_egress_dynamic(False)
    original_factory = env.factory

    def factory_with_confirmed(lease_handle=None):
        driver = original_factory(lease_handle)
        original_drive = driver.drive

        async def drive_and_confirm(run_id: uuid.UUID):
            result = await original_drive(run_id)
            await _force_run_state(env, str(run_id), "confirmed")
            return result

        driver.drive = drive_and_confirm  # type: ignore[method-assign]
        return driver

    app.state.run_driver_factory = factory_with_confirmed
    resp = await env.client.post(
        _run_url(env.eng_a.id),
        headers=_auth(env.tokens["lead"]),
        json={"phase": PHASE_LOCAL},
    )
    assert resp.status_code == 202, resp.text
    run_id = resp.json()["run_id"]
    await _wait_run_status(env, env.eng_a.id, run_id, {"completed", "failed"})
    await asyncio.sleep(0.2)
    assert await _wait_lock_acquirable(env, env.eng_a.id)


# --------------------------------------------------------------------------- #
# Revoke-retry (§10.3, voie opérateur)                                        #
# --------------------------------------------------------------------------- #


async def _insert_incident_run(env: SimpleNamespace) -> PhaseExecution:
    async with env.maker() as session:
        run = PhaseExecution(
            engagement_id=env.eng_a.id,
            phase="recon",
            status="failed",
            revocation_state="failed_incident",
        )
        session.add(run)
        await session.commit()
        return run


async def test_revoke_retry_requires_lead(env: SimpleNamespace) -> None:
    from app.security.passwords import hash_password as _hp

    user = User(
        email=f"{uuid.uuid4()}@t.test",
        password_hash=_hp("pw"),
        totp_secret=b"\x00",
        role="analyst",
    )
    env.session.add(user)
    await env.session.commit()
    token = tokens.create_access(user.id, "analyst")
    resp = await env.client.post(
        f"/engagements/{env.eng_a.id}/egress/revoke-retry",
        headers=_auth(token),
    )
    assert resp.status_code == 403, resp.text


async def test_revoke_retry_success_releases(env: SimpleNamespace) -> None:
    await _insert_incident_run(env)
    cycle = _StubCycle(revoke_confirmed=True)
    env.holder.cycle = cycle
    app.state.egress_cycle = cycle  # type: ignore[attr-defined]
    # Verrou détenu par l'engagement ET retenu (A4) : le endpoint le reprend.
    handle = await env.lock.acquire_with_watchdog(env.eng_a.id, lease_ms=10_000)
    assert handle is not None
    app.state.retained_egress_leases[str(env.eng_a.id)] = handle  # type: ignore[attr-defined]

    resp = await env.client.post(
        f"/engagements/{env.eng_a.id}/egress/revoke-retry",
        headers=_auth(env.tokens["lead"]),
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "revoked"
    assert body["policy_version"] == 2
    # Le bail retenu a été repris puis libéré.
    again = await env.lock.acquire(env.eng_a.id, lease_ms=5_000)
    assert again is not None
    await env.lock.release(again)
    retained = getattr(app.state, "retained_egress_leases", {})
    assert str(env.eng_a.id) not in retained


async def test_revoke_retry_failure_keeps_lock(env: SimpleNamespace) -> None:
    await _insert_incident_run(env)
    cycle = _StubCycle(revoke_confirmed=False)
    env.holder.cycle = cycle
    app.state.egress_cycle = cycle  # type: ignore[attr-defined]
    # Verrou détenu ET retenu (A4) : l'échec de rejeu le conserve.
    handle = await env.lock.acquire_with_watchdog(env.eng_a.id, lease_ms=10_000)
    assert handle is not None
    app.state.retained_egress_leases[str(env.eng_a.id)] = handle  # type: ignore[attr-defined]

    resp = await env.client.post(
        f"/engagements/{env.eng_a.id}/egress/revoke-retry",
        headers=_auth(env.tokens["lead"]),
    )
    assert resp.status_code == 409, resp.text
    # Verrou conservé (l'incident reste bloquant).
    again = await env.lock.acquire(env.eng_a.id, lease_ms=5_000)
    assert again is None
    retained = getattr(app.state, "retained_egress_leases", {})
    assert str(env.eng_a.id) in retained


async def test_revoke_retry_no_incident_404(env: SimpleNamespace) -> None:
    resp = await env.client.post(
        f"/engagements/{env.eng_a.id}/egress/revoke-retry",
        headers=_auth(env.tokens["lead"]),
    )
    assert resp.status_code == 404, resp.text
