"""Tests V1-E2 — Cycle Egress de production (P1a.5.3, DEC-010/DEC-012 D6).

Niveaux de preuve distingués explicitement (DEC-012 D6) :
- U : contrat des accusés watcher, sonde de cohérence worker, garde Run API,
  gate de libération (doubles Redis/fichiers contrôlés) ;
- I : chaîne publisher réel → watcher réel (accusés fichiers) → cycle
  Gateway (PostgreSQL réel de test, Redis simulé, tmp_path) ; câblage
  PhaseRunner (deux chemins de bail) ; parcours Run API avec cycle câblé.

Aucun test Docker/runtime nginx ici : l'activation testée est l'état du
processus watcher + ses accusés, pas un rechargement nginx. Le runtime
compose complet relève du harnais `runtime_egress_v1e2.py`.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import pathlib
import time
import uuid
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fakeredis.aioredis import FakeRedis
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.execution.inmemory_adapter import InMemoryAdapter
from app.execution.module_registry import ModuleRegistryService, ModuleSpec
from app.execution.phase_runner import PhaseRunner
from app.models.tables import (
    AuditLog,
    EgressPolicyLog,
    Engagement,
    PhaseExecution,
    ScopeEntry,
    User,
)
from app.security.egress_lock import (
    LOCK_KEY,
    EgressLock,
    EgressLockLostError,
    EgressLockUnavailable,
    LockLease,
)
from app.security.egress_policy import (
    EgressPolicy,
    PolicyMetadata,
    PolicyStatus,
    compute_scope_hash,
    sign_policy,
)
from app.security.egress_policy_activation import (
    check_policy_activation,
    policy_active_key,
    valid_policy_context,
)
from app.security.egress_policy_publisher import EgressPolicyPublisher
from app.security.egress_watcher import EgressPolicyWatcher, ScanOutcome
from app.security.scope import ScopeRule
from app.services.egress_policy_cycle import (
    EgressCycleError,
    EgressPolicyCycle,
)
from app.worker import run_tool

# Horodatage DYNAMIQUE : le watcher réel compare à l'heure courante — une
# politique figée dans le passé serait « expirée » (rejet légitime).
NOW = dt.datetime.now(tz=dt.UTC).replace(microsecond=0)
ENG = uuid.UUID("aaaaaaaa-1111-4111-8111-111111111111")
OTHER_ENG = uuid.UUID("bbbbbbbb-2222-4222-8222-222222222222")
SCOPE = [ScopeRule(kind="domain", value="example.com", disposition="in_scope")]
OSINT_B = ["api.hackertarget.com"]


@pytest.fixture()
def private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def _policy(
    private_key: Ed25519PrivateKey,
    *,
    engagement_id: uuid.UUID = ENG,
    version: int = 1,
    status: PolicyStatus = PolicyStatus.ACTIVE,
    expires: dt.datetime | None = None,
    allowlist_a: list[str] | None = None,
) -> EgressPolicy:
    unsigned = EgressPolicy(
        policy_id=uuid.uuid4(),
        engagement_id=engagement_id,
        policy_version=version,
        created_at=NOW,
        expires_at=expires or NOW + dt.timedelta(hours=4),
        status=status,
        allowlist_a=allowlist_a or ["example.com"],
        allowlist_b=list(OSINT_B),
        metadata=PolicyMetadata(generator="gateway:egress-policy-generator:v1"),
        provenance=f"gateway:egress-policy-generator:v1:engagement:{engagement_id}",
        scope_hash=compute_scope_hash(SCOPE),
        fencing_epoch=7,  # R2-B : ancre d'autorité requise par le watcher
    )
    return sign_policy(unsigned, private_key)


async def _publish(
    policy_dir: pathlib.Path, private_key: Ed25519PrivateKey, policy: EgressPolicy
) -> None:
    publisher = EgressPolicyPublisher(policy_dir, public_key=private_key.public_key())
    await publisher.publish(
        policy, scope_rules=SCOPE, approved_osint_sources=OSINT_B, now=NOW
    )


def _receipts(policy_dir_receipts: pathlib.Path, engagement_id: uuid.UUID) -> list[dict]:
    out: list[dict] = []
    for path in sorted(policy_dir_receipts.glob(f"receipt-{engagement_id}-v*.json")):
        out.append(json.loads(path.read_text(encoding="utf-8")))
    return out


# --------------------------------------------------------------------------- #
# U — Accusés du watcher (§9.2)                                               #
# --------------------------------------------------------------------------- #


def _watcher(
    policy_dir: pathlib.Path,
    receipts_dir: pathlib.Path | None,
    private_key: Ed25519PrivateKey,
    state_dir: pathlib.Path,
) -> EgressPolicyWatcher:
    return EgressPolicyWatcher(
        policy_dir,
        state_dir,
        public_key=private_key.public_key(),
        receipts_dir=receipts_dir,
    )


async def test_receipt_written_on_activation(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    policy_dir = tmp_path / "policy"
    receipts = tmp_path / "receipts"
    state = tmp_path / "state"
    policy_dir.mkdir()
    receipts.mkdir()
    state.mkdir()
    policy = _policy(private_key)
    await _publish(policy_dir, private_key, policy)
    watcher = _watcher(policy_dir, receipts, private_key, state)

    assert watcher.scan_once() is ScanOutcome.ACTIVATED
    found = _receipts(receipts, ENG)
    assert len(found) == 1
    receipt = found[0]
    assert receipt["outcome"] == "activated"
    assert receipt["engagement_id"] == str(ENG)
    assert receipt["policy_version"] == 1
    assert receipt["content_hash"] == policy.content_hash
    assert receipt["status"] == "active"
    assert receipt["activated_at"].endswith("Z")
    assert isinstance(receipt["horizon"], int)
    assert receipt["watcher_instance"]


async def test_no_receipt_when_runtime_apply_fails(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    """L'accusé n'est écrit QU'après `_set_active` réussi : une application
    runtime échouée restaure l'état précédent et ne produit aucun accusé
    (jamais de preuve d'activation sur un état non appliqué)."""
    policy_dir = tmp_path / "policy"
    receipts = tmp_path / "receipts"
    state = tmp_path / "state"
    for d in (policy_dir, receipts, state):
        d.mkdir()
    policy = _policy(private_key)
    await _publish(policy_dir, private_key, policy)
    watcher = EgressPolicyWatcher(
        policy_dir,
        state,
        public_key=private_key.public_key(),
        receipts_dir=receipts,
        on_activate=lambda _p: (_ for _ in ()).throw(RuntimeError("apply failure")),
    )
    assert watcher.scan_once() is ScanOutcome.REJECTED
    assert watcher.active_policy is None
    assert _receipts(receipts, ENG) == []


async def test_revoke_deactivation_receipt_carries_active_version(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    policy_dir = tmp_path / "policy"
    receipts = tmp_path / "receipts"
    state = tmp_path / "state"
    for d in (policy_dir, receipts, state):
        d.mkdir()
    active = _policy(private_key, version=1)
    await _publish(policy_dir, private_key, active)
    watcher = _watcher(policy_dir, receipts, private_key, state)
    assert watcher.scan_once() is ScanOutcome.ACTIVATED

    revoked = _policy(private_key, version=2, status=PolicyStatus.REVOKED, allowlist_a=[])
    # Révocation signée : allowlists vides (contrat generate_revocation).
    await _publish(policy_dir, private_key, revoked)
    assert watcher.scan_once() is ScanOutcome.DEACTIVATED_REVOKED
    found = _receipts(receipts, ENG)
    deact = [r for r in found if r["outcome"] == "deactivated_revoked"]
    assert len(deact) == 1
    assert deact[0]["policy_id"] == str(revoked.policy_id)
    assert deact[0]["deactivated_policy_version"] == 1
    assert deact[0]["deactivated_policy_id"] == str(active.policy_id)
    assert watcher.active_policy is None


async def test_expiration_receipt(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    policy_dir = tmp_path / "policy"
    receipts = tmp_path / "receipts"
    state = tmp_path / "state"
    for d in (policy_dir, receipts, state):
        d.mkdir()
    short = _policy(private_key, expires=NOW + dt.timedelta(seconds=30))
    await _publish(policy_dir, private_key, short)
    clock = [NOW]
    watcher = EgressPolicyWatcher(
        policy_dir, state, public_key=private_key.public_key(),
        receipts_dir=receipts, now_fn=lambda: clock[0],
    )
    assert watcher.scan_once() is ScanOutcome.ACTIVATED
    clock[0] = NOW + dt.timedelta(seconds=60)
    assert watcher.scan_once() is ScanOutcome.DEACTIVATED_EXPIRED
    found = [r for r in _receipts(receipts, ENG) if r["outcome"] == "deactivated_expired"]
    assert len(found) == 1
    assert found[0]["policy_id"] == str(short.policy_id)


async def test_rejected_receipt_deduped(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    """Un candidat bien formé mais rejeté (ici : statut révoqué sans politique
    active — preuve de non-activation §9.3/C1) porte un accusé ; le polling
    répétitif ne le réécrit jamais."""
    policy_dir = tmp_path / "policy"
    receipts = tmp_path / "receipts"
    state = tmp_path / "state"
    for d in (policy_dir, receipts, state):
        d.mkdir()
    revoked = _policy(private_key, version=1, status=PolicyStatus.REVOKED, allowlist_a=[])
    await _publish(policy_dir, private_key, revoked)
    watcher = _watcher(policy_dir, receipts, private_key, state)
    assert watcher.scan_once() is ScanOutcome.REJECTED
    first = _receipts(receipts, ENG)
    assert len(first) == 1
    assert first[0]["outcome"] == "rejected"
    assert first[0]["reason"] == "statut révoqué"
    for _ in range(3):
        watcher.scan_once()
    assert len(_receipts(receipts, ENG)) == 1  # pas de réécriture


async def test_no_receipts_without_dir(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    policy_dir = tmp_path / "policy"
    state = tmp_path / "state"
    policy_dir.mkdir()
    state.mkdir()
    policy = _policy(private_key)
    await _publish(policy_dir, private_key, policy)
    watcher = _watcher(policy_dir, None, private_key, state)
    assert watcher.scan_once() is ScanOutcome.ACTIVATED  # comportement legacy


# --------------------------------------------------------------------------- #
# U — Sonde de cohérence worker (§9.4, C3)                                    #
# --------------------------------------------------------------------------- #


def _ctx(fake: FakeRedis, job_id: str = "v1e2-job") -> dict[str, Any]:
    return {"redis": fake, "job_id": job_id}


async def test_check_policy_activation_missing_key_unconfirmed() -> None:
    fake = FakeRedis(decode_responses=False)
    ok, reason = await check_policy_activation(
        fake,
        fencing={"engagement_id": str(ENG), "epoch": 1, "token": "t"},
        policy_context={
            "engagement_id": str(ENG),
            "policy_version": 1,
            "content_hash": "h",
        },
    )
    assert ok is False
    assert reason == "policy_activation_unconfirmed"


async def test_check_policy_activation_redis_down_unconfirmed() -> None:
    class Broken:
        async def get(self, _key: str) -> None:
            raise ConnectionError("redis down")

    ok, reason = await check_policy_activation(
        Broken(),  # type: ignore[arg-type]
        fencing={"engagement_id": str(ENG), "epoch": 1, "token": "t"},
        policy_context={
            "engagement_id": str(ENG),
            "policy_version": 1,
            "content_hash": "h",
        },
    )
    assert ok is False
    assert reason == "policy_activation_unconfirmed"


async def test_check_policy_activation_mismatch_and_match() -> None:
    fake = FakeRedis(decode_responses=False)
    await fake.set(
        policy_active_key(str(ENG)),
        json.dumps(
            {
                "engagement_id": str(ENG),
                "policy_version": 3,
                "content_hash": "hash-3",
                "epoch": 7,
            }
        ),
    )
    fencing = {"engagement_id": str(ENG), "epoch": 7, "token": "t"}
    # Cohérent.
    ok, reason = await check_policy_activation(
        fake,
        fencing=fencing,
        policy_context={
            "engagement_id": str(ENG),
            "policy_version": 3,
            "content_hash": "hash-3",
        },
    )
    assert (ok, reason) == (True, None)
    # Version incohérente.
    ok, reason = await check_policy_activation(
        fake,
        fencing=fencing,
        policy_context={
            "engagement_id": str(ENG),
            "policy_version": 4,
            "content_hash": "hash-3",
        },
    )
    assert (ok, reason) == (False, "policy_context_mismatch")
    # Epoch incohérent avec le fencing.
    ok, reason = await check_policy_activation(
        fake,
        fencing={"engagement_id": str(ENG), "epoch": 8, "token": "t"},
        policy_context={
            "engagement_id": str(ENG),
            "policy_version": 3,
            "content_hash": "hash-3",
        },
    )
    assert (ok, reason) == (False, "policy_context_mismatch")


def test_valid_policy_context_strict() -> None:
    assert valid_policy_context(
        {"engagement_id": str(ENG), "policy_version": 1, "content_hash": "h"}
    )
    assert not valid_policy_context(None)
    assert not valid_policy_context({})
    assert not valid_policy_context({"engagement_id": "", "policy_version": 1, "content_hash": "h"})
    assert not valid_policy_context(
        {"engagement_id": str(ENG), "policy_version": True, "content_hash": "h"}
    )
    assert not valid_policy_context(
        {"engagement_id": str(ENG), "policy_version": 0, "content_hash": "h"}
    )


async def test_run_tool_refused_without_activation_key() -> None:
    """Job réseau fencé porteur de contexte politique, clé absente : refus
    AVANT tout processus (stdout vide, marqueur jamais émis)."""
    fake = FakeRedis(decode_responses=False)
    lock = EgressLock(fake)  # type: ignore[arg-type]
    handle = await lock.acquire(ENG, lease_ms=10_000)
    assert handle is not None
    result = await run_tool(
        _ctx(fake),
        ["/bin/echo", "V1E2-MARKER"],
        10.0,
        {
            "engagement_id": str(ENG),
            "epoch": handle.lease.epoch,
            "token": handle.lease.token,
        },
        policy_context={
            "engagement_id": str(ENG),
            "policy_version": 1,
            "content_hash": "h",
        },
    )
    assert result["status"] == "failed"
    assert "policy_activation_unconfirmed" in (result.get("error") or "")
    assert result.get("stdout") == ""
    await lock.release(handle)


async def test_run_tool_mismatch_refused() -> None:
    fake = FakeRedis(decode_responses=False)
    lock = EgressLock(fake)  # type: ignore[arg-type]
    handle = await lock.acquire(ENG, lease_ms=10_000)
    assert handle is not None
    await fake.set(
        policy_active_key(str(ENG)),
        json.dumps(
            {
                "engagement_id": str(ENG),
                "policy_version": 99,  # incohérent avec le contexte
                "content_hash": "h",
                "epoch": handle.lease.epoch,
            }
        ),
    )
    result = await run_tool(
        _ctx(fake),
        ["/bin/echo", "V1E2-MARKER"],
        10.0,
        {
            "engagement_id": str(ENG),
            "epoch": handle.lease.epoch,
            "token": handle.lease.token,
        },
        policy_context={
            "engagement_id": str(ENG),
            "policy_version": 1,
            "content_hash": "h",
        },
    )
    assert result["status"] == "failed"
    assert "policy_context_mismatch" in (result.get("error") or "")
    await lock.release(handle)


async def test_run_tool_with_consistent_key_executes() -> None:
    fake = FakeRedis(decode_responses=False)
    lock = EgressLock(fake)  # type: ignore[arg-type]
    handle = await lock.acquire(ENG, lease_ms=10_000)
    assert handle is not None
    await fake.set(
        policy_active_key(str(ENG)),
        json.dumps(
            {
                "engagement_id": str(ENG),
                "policy_version": 1,
                "content_hash": "h",
                "epoch": handle.lease.epoch,
            }
        ),
    )
    result = await run_tool(
        _ctx(fake),
        ["/bin/echo", "V1E2-MARKER"],
        10.0,
        {
            "engagement_id": str(ENG),
            "epoch": handle.lease.epoch,
            "token": handle.lease.token,
        },
        policy_context={
            "engagement_id": str(ENG),
            "policy_version": 1,
            "content_hash": "h",
        },
    )
    assert result["status"] == "done"
    assert "V1E2-MARKER" in (result.get("stdout") or "")
    await lock.release(handle)


async def test_run_tool_legacy_without_policy_context_unchanged() -> None:
    """Non-régression DEC-013 : un job fencé SANS contexte de politique
    (harnais/chemin legacy) conserve le comportement fencing seul."""
    fake = FakeRedis(decode_responses=False)
    lock = EgressLock(fake)  # type: ignore[arg-type]
    handle = await lock.acquire(ENG, lease_ms=10_000)
    assert handle is not None
    result = await run_tool(
        _ctx(fake),
        ["/bin/echo", "V1E2-LEGACY"],
        10.0,
        {
            "engagement_id": str(ENG),
            "epoch": handle.lease.epoch,
            "token": handle.lease.token,
        },
    )
    assert result["status"] == "done"
    assert "V1E2-LEGACY" in (result.get("stdout") or "")
    await lock.release(handle)


# --------------------------------------------------------------------------- #
# I — Chaîne publisher réel → watcher réel (accusés) → cycle Gateway          #
# --------------------------------------------------------------------------- #


async def _insert_engagement(
    session: AsyncSession, *, status: str = "active"
) -> Engagement:
    user = User(
        email=f"v1e2-{uuid.uuid4().hex[:8]}@test.local",
        password_hash="x",
        totp_secret=b"x",
        role="lead",
    )
    session.add(user)
    await session.flush()
    engagement = Engagement(
        name="v1e2-cycle-test",
        mode="pentest",
        schema_name=f"eng_{uuid.uuid4().hex}",
        status=status,
        owner_id=user.id,
    )
    session.add(engagement)
    await session.flush()
    session.add(
        ScopeEntry(
            engagement_id=engagement.id,
            kind="domain",
            value="example.com",
            disposition="in_scope",
        )
    )
    await session.commit()
    return engagement


class _CycleEnv:
    pass


@pytest.fixture()
async def cycle_env(
    engine, tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> _CycleEnv:
    maker = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    fake = FakeRedis(decode_responses=False)
    policy_dir = tmp_path / "policy"
    receipts = tmp_path / "receipts"
    state = tmp_path / "state"
    for d in (policy_dir, receipts, state):
        d.mkdir()
    env = _CycleEnv()
    env.maker = maker
    env.redis = fake
    env.policy_dir = policy_dir
    env.receipts = receipts
    env.state = state
    env.private_key = private_key
    env.lock = EgressLock(fake)  # type: ignore[arg-type]
    env.cycle = EgressPolicyCycle(
        sessionmaker=maker,
        redis=fake,  # type: ignore[arg-type]
        policy_dir=policy_dir,
        receipts_dir=receipts,
        private_key=private_key,
        approved_osint_sources=list(OSINT_B),
        ttl_seconds=3600,
        activation_timeout_seconds=5.0,
        lock=env.lock,
    )
    env.watcher = EgressPolicyWatcher(
        policy_dir, state, public_key=private_key.public_key(), receipts_dir=receipts
    )
    async with maker() as session:
        env.engagement = await _insert_engagement(session)
    return env


async def _drive_watcher(watcher: EgressPolicyWatcher, seconds: float) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        watcher.scan_once()
        await asyncio.sleep(0.05)


async def test_cycle_activate_revoke_full_chain(cycle_env: _CycleEnv) -> None:
    """Chaîne réelle : génération signée → publication atomique → watcher
    réel (accusé `activated`) → cycle (clé informative + journal PG) →
    révocation signée → watcher réel (accusé `deactivated_revoked`) →
    libération de la clé. Séquentialité et fencing sous bail."""
    env = cycle_env
    handle = await env.lock.acquire_with_watchdog(env.engagement.id, lease_ms=15_000)
    assert handle is not None

    activate_task = asyncio.create_task(
        env.cycle.activate(env.engagement.id, handle.lease)
    )
    await _drive_watcher(env.watcher, 5.0)
    activation = await asyncio.wait_for(activate_task, timeout=8.0)

    # Accusé d'activation présent, lié version + contenu.
    found = _receipts(env.receipts, env.engagement.id)
    activated = [r for r in found if r["outcome"] == "activated"]
    assert len(activated) == 1
    assert activated[0]["content_hash"] == activation.policy.content_hash
    assert activated[0]["policy_version"] == activation.policy.policy_version

    # Clé informative posée (complément, jamais autorité).
    raw = await env.redis.get(policy_active_key(str(env.engagement.id)))
    assert raw is not None
    info = json.loads(raw.decode())
    assert info["policy_version"] == activation.policy.policy_version
    assert info["content_hash"] == activation.policy.content_hash
    assert info["epoch"] == handle.lease.epoch

    # Journal PG : publiée + activée (preuve durable).
    async with env.maker() as session:
        log = await session.scalar(
            _select_log(env.engagement.id, activation.policy.policy_version)
        )
        assert log is not None
        assert log.status == "published"
        assert log.activated_at is not None
        assert log.ack_content_hash == activation.policy.content_hash

    # Contexte de tâche (§9.4) exploitable par le worker.
    context = activation.policy_context
    assert context["engagement_id"] == str(env.engagement.id)
    assert context["policy_version"] == activation.policy.policy_version

    # Révocation : publication signée → watcher → accusé → clé supprimée.
    revoke_task = asyncio.create_task(
        env.cycle.revoke(env.engagement.id, handle.lease)
    )
    await _drive_watcher(env.watcher, 5.0)
    result = await asyncio.wait_for(revoke_task, timeout=8.0)
    assert result.confirmed is True
    assert result.policy_version is not None
    assert result.policy_version > activation.policy.policy_version

    raw_after = await env.redis.get(policy_active_key(str(env.engagement.id)))
    assert raw_after is None

    await env.lock.release(handle)


async def test_cycle_activation_receipt_anchored_to_lease_epoch(cycle_env: _CycleEnv) -> None:
    """R1-B2 (V1-E2-R1) : l'accusé d'activation écrit sur le volume partagé est
    ancré à l'epoch du bail qui a publié la politique (publisher → watcher →
    accusé). La Gateway pourra ainsi recoucher cet epoch avec le bail courant
    avant de finaliser."""
    env = cycle_env
    handle = await env.lock.acquire_with_watchdog(env.engagement.id, lease_ms=15_000)
    assert handle is not None

    activate_task = asyncio.create_task(
        env.cycle.activate(env.engagement.id, handle.lease)
    )
    await _drive_watcher(env.watcher, 5.0)
    await asyncio.wait_for(activate_task, timeout=8.0)

    found = _receipts(env.receipts, env.engagement.id)
    activated = [r for r in found if r["outcome"] == "activated"]
    assert len(activated) == 1
    assert activated[0]["fencing_epoch"] == handle.lease.epoch
    # L'état runtime appliqué porte le même epoch.
    state = json.loads((env.state / "active.json").read_text(encoding="utf-8"))
    assert state["fencing_epoch"] == handle.lease.epoch

    await env.lock.release(handle)


def _select_log(engagement_id: uuid.UUID, version: int):
    from sqlalchemy import select

    return select(EgressPolicyLog).where(
        EgressPolicyLog.engagement_id == engagement_id,
        EgressPolicyLog.policy_version == version,
    )


async def test_cycle_activate_timeout_marks_pending(cycle_env: _CycleEnv) -> None:
    """Activation non confirmée dans le timeout : échec fermé — la politique
    peut être sur le volume, jamais considérée activée (réserve §9.3)."""
    env = cycle_env
    env.cycle._activation_timeout = 0.3  # type: ignore[attr-defined]
    handle = await env.lock.acquire(env.engagement.id, lease_ms=10_000)
    assert handle is not None
    with pytest.raises(EgressCycleError, match="non confirmée"):
        await env.cycle.activate(env.engagement.id, handle.lease)
    # Journal PG : ligne publiée présente, activation absente (pas de
    # preuve inventée), clé informative absente.
    async with env.maker() as session:
        from sqlalchemy import select

        logs = (
            await session.scalars(
                select(EgressPolicyLog).where(
                    EgressPolicyLog.engagement_id == env.engagement.id
                )
            )
        ).all()
        assert len(logs) == 1
        assert logs[0].activated_at is None
    assert await env.redis.get(policy_active_key(str(env.engagement.id))) is None
    await env.lock.release(handle)


async def test_cycle_revoke_without_receipt_is_incident(cycle_env: _CycleEnv) -> None:
    """Révocation publiée mais aucun accusé (watcher indisponible) :
    `confirmed=False` — l'appelant retient le verrou (A4), jamais de
    succès sur absence de preuve."""
    env = cycle_env
    handle = await env.lock.acquire(env.engagement.id, lease_ms=10_000)
    assert handle is not None
    env.cycle._activation_timeout = 0.2  # type: ignore[attr-defined]
    with pytest.raises(EgressCycleError):
        await env.cycle.activate(env.engagement.id, handle.lease)
    # Pas de watcher piloté : aucun accusé ne peut arriver.
    result = await env.cycle.revoke(env.engagement.id, handle.lease)
    assert result.confirmed is False
    assert "accusé" in result.reason
    await env.lock.release(handle)


async def test_cycle_revoke_short_circuit_not_needed(cycle_env: _CycleEnv) -> None:
    """Aucune politique publiée dans le run (`not_needed`) : court-circuit,
    libération légitime immédiate sans publication de révocation."""
    env = cycle_env
    async with env.maker() as session:
        run = PhaseExecution(
            engagement_id=env.engagement.id,
            phase="recon",
            status="running",
            revocation_state="not_needed",
        )
        session.add(run)
        await session.commit()
        run_id = run.id
    handle = await env.lock.acquire(env.engagement.id, lease_ms=10_000)
    assert handle is not None
    result = await env.cycle.revoke(env.engagement.id, handle.lease, run_id=run_id)
    assert result.confirmed is True
    assert result.reason == "aucune_politique_publiee"
    # Aucune révocation publiée sur le volume (aucun fichier de version).
    assert not list(env.policy_dir.glob("*/v*.yaml"))
    await env.lock.release(handle)


def test_build_cycle_unreadable_private_key_fail_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    """Régression egress-ci : un fichier de clé PRIVÉ présent mais ILLISIBLE
    (permissions appuser) ne doit jamais faire tomber le Gateway au
    démarrage (lifespan) — le fail-closed veut « cycle non câblé, réseau
    refusé par les gardes S4.1/S5 R1 », pas « panne au démarrage »."""
    import app.security.egress_policy_generator as gen_mod
    from app.core.config import settings
    from app.services.egress_policy_cycle import build_egress_policy_cycle

    def _boom() -> None:
        raise PermissionError(
            13, "Permission denied", "/run/egress-keys/egress-policy.key"
        )

    monkeypatch.setattr(gen_mod, "private_key_from_settings", _boom)
    monkeypatch.setattr(settings, "egress_dynamic", True)
    key = tmp_path / "egress-policy.key"
    key.write_text("présent sur le montage, lecture refusée simulée")
    monkeypatch.setattr(settings, "egress_policy_private_key_path", str(key))
    result = build_egress_policy_cycle(
        sessionmaker=MagicMock(), redis=MagicMock(), lock=None  # type: ignore[arg-type]
    )
    assert result is None


def test_build_cycle_unreadable_osint_fail_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    """Même contrat fail-closed pour une source OSINT illisible (erreur
    d'E/S) : le cycle n'est pas câblé, jamais d'exception au démarrage."""
    import app.security.egress_policy_generator as gen_mod
    import app.services.egress_policy_cycle as cycle_mod
    from app.core.config import settings

    def _boom_osint(_path: pathlib.Path) -> list[str]:
        raise OSError(5, "Input/output error", "allowlist-osint.conf")

    monkeypatch.setattr(cycle_mod, "load_approved_osint_sources", _boom_osint)
    monkeypatch.setattr(
        gen_mod, "private_key_from_settings", _make_test_key
    )
    monkeypatch.setattr(settings, "egress_dynamic", True)
    key = tmp_path / "egress-policy.key"
    key.write_text("x")
    monkeypatch.setattr(settings, "egress_policy_private_key_path", str(key))
    policy_dir = tmp_path / "policy"
    policy_dir.mkdir()
    receipts = tmp_path / "receipts"
    receipts.mkdir()
    monkeypatch.setattr(settings, "egress_policy_dir", str(policy_dir))
    monkeypatch.setattr(settings, "egress_receipts_dir", str(receipts))
    monkeypatch.setattr(
        settings, "egress_osint_allowlist_path", str(tmp_path / "osint.conf")
    )
    result = cycle_mod.build_egress_policy_cycle(
        sessionmaker=MagicMock(), redis=MagicMock(), lock=None  # type: ignore[arg-type]
    )
    assert result is None


def _make_test_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    return Ed25519PrivateKey.generate()


async def test_cycle_rejects_lease_engagement_mismatch(cycle_env: _CycleEnv) -> None:
    env = cycle_env
    lease = LockLease(
        engagement_id=OTHER_ENG, epoch=1, token="x:1:y", lease_ms=10_000
    )
    with pytest.raises(EgressCycleError):
        await env.cycle.activate(env.engagement.id, lease)
    result = await env.cycle.revoke(env.engagement.id, lease)
    assert result.confirmed is False
    assert result.reason == "lease_engagement_mismatch"


# --------------------------------------------------------------------------- #
# I — PhaseRunner : câblage du cycle sur les deux chemins de bail             #
# --------------------------------------------------------------------------- #


class _StubCycle:
    """Cycle double : enregistre les appels, retourne un contexte."""

    def __init__(self, revoke_returns: bool | None = True) -> None:
        self.calls: list[str] = []
        self.context = {
            "engagement_id": None,
            "policy_version": 1,
            "content_hash": "stub-hash",
            "epoch": None,
        }
        self._revoke_returns = revoke_returns

    async def activate_hook(self, engagement_id: uuid.UUID, lease: Any) -> dict:
        self.calls.append("activate")
        self.context["engagement_id"] = str(engagement_id)
        self.context["epoch"] = lease.epoch
        return dict(self.context)

    async def revoke_hook(self, engagement_id: uuid.UUID, lease: Any) -> bool | None:
        self.calls.append("revoke")
        return self._revoke_returns

    async def probe_hook(self) -> bool:
        self.calls.append("probe")
        return True


class _ExecuteResult:
    def scalar_one_or_none(self):
        return None

    def scalars(self):
        class _Scalars:
            def all(self):
                return []

        return _Scalars()


def _mock_session() -> AsyncMock:
    session = AsyncMock()
    session.get = AsyncMock()
    session.execute = AsyncMock(return_value=_ExecuteResult())
    session.commit = AsyncMock()
    session.flush = AsyncMock()
    session.add = MagicMock()
    session.scalar = AsyncMock(return_value=None)
    return session


def _mock_agent_registry(agent_id: str):
    from app.execution.agent_registry import AgentRegistryService, AgentSpec

    spec = AgentSpec(
        id=agent_id,
        version="1.0.0",
        agent_type=agent_id,
        title=f"Agent {agent_id}",
        description="test",
        prompt_system="test",
        modules=[],
        tools_mcp=[],
        permissions={"allowed_tools": ["subfinder"], "llm_budget_usd": 5.0},
        depends_on=[],
        provenance="native",
        llm_config={"mode": "specialized"},
        config_schema={},
        status="active",
        is_native=True,
    )
    registry = AsyncMock(spec=AgentRegistryService)
    registry.get_latest_active = AsyncMock(return_value=spec)
    return registry


def _mock_gate():
    from app.agents.contracts import AgentResult, AgentResultStatus  # noqa: F401
    from app.execution.agent_task_gate import AgentTaskGate
    from app.security.agent_permissions import AgentPermissions

    gate = AsyncMock(spec=AgentTaskGate)
    gate.authorize = AsyncMock(return_value=AgentPermissions())
    gate.prepare_worker_args = AsyncMock(
        return_value={"module": "test", "permissions": {}}
    )
    return gate


def _agent_module(module_id: str, agent: str, *, network: bool) -> ModuleSpec:
    config: dict[str, Any] = {
        "llm_step": False,
        "requires_mode": ["pentest"],
    }
    if network:
        config["tools"] = ["subfinder"]
    else:
        config["requires_network"] = False
        config["tools"] = []
    return ModuleSpec(
        id=module_id,
        agent=agent,
        title=module_id,
        ordering=10,
        version="2026.08",
        status="active",
        enabled_by_default=True,
        config_json=config,
    )


def _wired_runner(
    session: AsyncMock,
    adapter: Any,
    *,
    egress_lock: EgressLock | None,
    egress_lease: Any = None,
    cycle: _StubCycle | None = None,
    agent_id: str = "prphase",
    module: ModuleSpec | None = None,
) -> PhaseRunner:
    module = module or _agent_module("prphase.m01", agent_id, network=True)
    runner = PhaseRunner(
        session,
        adapter,
        MagicMock(spec=ModuleRegistryService),
        agent_registry=_mock_agent_registry(agent_id),
        agent_task_gate=_mock_gate(),
        egress_lock=egress_lock,
        egress_lease=egress_lease,
        egress_policy_activate=cycle.activate_hook if cycle else None,
        egress_policy_revoke=cycle.revoke_hook if cycle else None,
        egress_policy_probe=cycle.probe_hook if cycle else None,
    )
    runner._registry.load_all = AsyncMock(return_value=[module])
    runner._registry.filter_by_mode = MagicMock(return_value=[module])
    runner._registry.filter_enabled_for_engagement = MagicMock(return_value=[module])
    runner._registry.resolve_order = MagicMock(return_value=[module.id])
    runner._registry._cache = {module.id: module}
    runner._get_engagement_module_overrides = AsyncMock(return_value={})
    runner._check_human_checkpoint = AsyncMock(return_value=None)
    runner._create_auto_checkpoint = AsyncMock(return_value=MagicMock())
    return runner


async def test_phase_runner_preacquired_path_runs_cycle() -> None:
    """Chemin bail pré-acquis (Run API production) : activate AVANT le
    premier module, contexte de politique stampé sur la tâche réseau,
    revoke AVANT la fin du run."""
    from app.agents.contracts import AgentResult, AgentResultStatus

    engagement_id = uuid.uuid4()
    session = _mock_session()
    session.get = AsyncMock(
        return_value=MagicMock(
            id=engagement_id, mode="pentest", current_phase="prphase"
        )
    )

    class _RecordingAdapter(InMemoryAdapter):
        def __init__(self) -> None:
            super().__init__()
            self.task_inputs: list[dict] = []

        async def enqueue_agent_task(self, task) -> uuid.UUID:
            self.task_inputs.append(dict(task.input))
            return await super().enqueue_agent_task(task)

    adapter = _RecordingAdapter()

    async def _done(task_id, *, timeout_seconds=None):
        return AgentResult(
            task_id=task_id,
            agent_id="prphase",
            engagement_id=engagement_id,
            status=AgentResultStatus.DONE,
            output={},
            assets_created=[],
            findings_created=[],
            hypotheses=[],
            confidence=1.0,
            duration_ms=1,
        )

    adapter.get_agent_result = _done  # type: ignore[method-assign]

    cycle = _StubCycle()
    lease = LockLease(
        engagement_id=engagement_id,
        epoch=3,
        token=f"{engagement_id}:3:abc",
        lease_ms=10_000,
    )
    runner = _wired_runner(
        session, adapter, egress_lock=None, egress_lease=lease, cycle=cycle
    )
    result = await runner.run_phase(engagement_id, "prphase", mode="pentest")
    assert result.status == "completed"
    assert cycle.calls[0] == "activate"
    assert "revoke" in cycle.calls
    assert cycle.calls.index("activate") < cycle.calls.index("revoke")
    # Contexte de politique stampé sur la tâche RÉSEAU (avec fencing).
    assert adapter.task_inputs, "aucune tâche émise"
    stamped = [t for t in adapter.task_inputs if "egress_policy" in t]
    assert stamped, "contexte de politique non stampé"
    assert stamped[0]["egress_policy"]["policy_version"] == 1
    assert stamped[0]["egress_policy"]["content_hash"] == "stub-hash"
    assert "egress_fencing" in stamped[0]


async def test_phase_runner_acquired_path_retains_lock_on_unconfirmed_revoke() -> None:
    """Chemin acquisition (harnais) : revoke retournant False (désactivation
    NON prouvée) => le verrou est CONSERVÉ (A4) — une nouvelle acquisition
    échoue."""
    from app.agents.contracts import AgentResult, AgentResultStatus

    engagement_id = uuid.uuid4()
    session = _mock_session()
    session.get = AsyncMock(
        return_value=MagicMock(
            id=engagement_id, mode="pentest", current_phase="pr2phase"
        )
    )
    adapter = InMemoryAdapter()

    async def _done(task_id, *, timeout_seconds=None):
        return AgentResult(
            task_id=task_id,
            agent_id="pr2phase",
            engagement_id=engagement_id,
            status=AgentResultStatus.DONE,
            output={},
            assets_created=[],
            findings_created=[],
            hypotheses=[],
            confidence=1.0,
            duration_ms=1,
        )

    adapter.get_agent_result = _done  # type: ignore[method-assign]

    fake = FakeRedis(decode_responses=False)
    lock = EgressLock(fake)  # type: ignore[arg-type]
    cycle = _StubCycle(revoke_returns=False)
    module = _agent_module("pr2phase.m01", "pr2phase", network=False)
    runner = _wired_runner(
        session,
        adapter,
        egress_lock=lock,
        egress_lease=None,
        cycle=cycle,
        agent_id="pr2phase",
        module=module,
    )
    result = await runner.run_phase(engagement_id, "pr2phase", mode="pentest")
    assert result.status == "completed"
    assert "revoke" in cycle.calls
    # Verrou conservé : une nouvelle acquisition échoue (toujours détenu).
    again = await lock.acquire(engagement_id, lease_ms=5_000)
    assert again is None


async def test_phase_runner_acquired_path_legacy_revoke_releases() -> None:
    """Non-régression : hook revoke legacy retournant None => libération
    (comportement historique préservé pour les harnais)."""
    from app.agents.contracts import AgentResult, AgentResultStatus

    engagement_id = uuid.uuid4()
    session = _mock_session()
    session.get = AsyncMock(
        return_value=MagicMock(
            id=engagement_id, mode="pentest", current_phase="pr3phase"
        )
    )
    adapter = InMemoryAdapter()

    async def _done(task_id, *, timeout_seconds=None):
        return AgentResult(
            task_id=task_id,
            agent_id="pr3phase",
            engagement_id=engagement_id,
            status=AgentResultStatus.DONE,
            output={},
            assets_created=[],
            findings_created=[],
            hypotheses=[],
            confidence=1.0,
            duration_ms=1,
        )

    adapter.get_agent_result = _done  # type: ignore[method-assign]

    fake = FakeRedis(decode_responses=False)
    lock = EgressLock(fake)  # type: ignore[arg-type]
    calls: list[str] = []

    async def legacy_activate(_eng: uuid.UUID, _lease: Any) -> None:
        calls.append("activate-legacy")
        return None

    async def legacy_revoke(_eng: uuid.UUID, _lease: Any) -> None:
        calls.append("revoke-legacy")
        return None

    module = _agent_module("pr3phase.m01", "pr3phase", network=False)
    runner = _wired_runner(
        session,
        adapter,
        egress_lock=lock,
        egress_lease=None,
        cycle=None,
        agent_id="pr3phase",
        module=module,
    )
    runner._egress_policy_activate = legacy_activate
    runner._egress_policy_revoke = legacy_revoke
    result = await runner.run_phase(engagement_id, "pr3phase", mode="pentest")
    assert result.status == "completed"
    assert calls == ["activate-legacy", "revoke-legacy"]
    # Verrou libéré : acquisition immédiate possible.
    again = await lock.acquire(engagement_id, lease_ms=5_000)
    assert again is not None
    await lock.release(again)


# --------------------------------------------------------------------------- #
# I — R2-A (V1-E2-R2) : finalisation de révocation sous fencing               #
# --------------------------------------------------------------------------- #


async def _activate_env(env: _CycleEnv) -> Any:
    handle = await env.lock.acquire_with_watchdog(env.engagement.id, lease_ms=15_000)
    assert handle is not None
    task = asyncio.create_task(env.cycle.activate(env.engagement.id, handle.lease))
    await _drive_watcher(env.watcher, 5.0)
    activation = await asyncio.wait_for(task, timeout=8.0)
    return handle, activation


async def _audit_params(env: _CycleEnv, action: str) -> list[dict[str, Any]]:
    from sqlalchemy import select

    async with env.maker() as session:
        rows = (
            await session.scalars(
                select(AuditLog).where(
                    AuditLog.action == action,
                    AuditLog.engagement_id == env.engagement.id,
                )
            )
        ).all()
    return [r.params_json or {} for r in rows]


async def test_revoke_lease_replaced_during_wait_refused(cycle_env: _CycleEnv) -> None:
    """R2-A central : l'accusé de désactivation arrive, MAIS le bail de A a
    été remplacé (nouvel epoch) pendant l'attente — `revoke()` doit refuser
    la finalisation administrative : aucun horodatage PG de confirmation,
    clé informative préservée, incident audité, verrou conservé (A4)."""
    env = cycle_env
    handle, _activation = await _activate_env(env)
    lease_a = handle.lease
    replaced: dict[str, Any] = {}
    original_wait = env.cycle._wait_deactivation_receipt  # type: ignore[attr-defined]

    async def wait_then_replace(*args: Any, **kwargs: Any) -> Any:
        receipt = await original_wait(*args, **kwargs)
        if receipt is not None:
            # Expiration + reprise par un successeur AVANT que revoke()
            # ne consomme l'accusé (déterministe : même tâche, avant retour).
            await env.redis.delete(LOCK_KEY)
            replaced["handle"] = await env.lock.acquire(
                env.engagement.id, lease_ms=15_000
            )
        return receipt

    env.cycle._wait_deactivation_receipt = wait_then_replace  # type: ignore[method-assign]
    revoke_task = asyncio.create_task(env.cycle.revoke(env.engagement.id, lease_a))
    await _drive_watcher(env.watcher, 5.0)
    result = await asyncio.wait_for(revoke_task, timeout=8.0)

    assert replaced["handle"] is not None
    assert replaced["handle"].lease.epoch != lease_a.epoch
    assert result.confirmed is False
    assert "bail perdu ou remplacé" in result.reason
    # Effets réels : la ligne journal de la révocation n'est PAS confirmée.
    async with env.maker() as session:
        log = await session.scalar(_select_log(env.engagement.id, result.policy_version))
        assert log is not None
        assert log.revoked_at is None
        assert log.deactivated_at is None
    # Clé informative préservée (pas de suppression aveugle par l'ancien
    # propriétaire).
    raw = await env.redis.get(policy_active_key(str(env.engagement.id)))
    assert raw is not None
    assert json.loads(raw.decode())["epoch"] == lease_a.epoch
    failures = await _audit_params(env, "egress.policy.revocation_failed")
    assert any("bail perdu ou remplacé" in str(p.get("reason", "")) for p in failures)
    assert not await _audit_params(env, "egress.policy.revoked")
    await env.lock.release(replaced["handle"])


async def test_revoke_redis_unavailable_at_recheck_refused(cycle_env: _CycleEnv) -> None:
    """R2-A : Redis indisponible à la revérification post-accusé ⇒ refus
    fail-closed (jamais de finalisation sur autorité invérifiable)."""
    env = cycle_env
    handle, _activation = await _activate_env(env)
    original_wait = env.cycle._wait_deactivation_receipt  # type: ignore[attr-defined]

    class BrokenLock:
        async def assert_current(self, _lease: Any) -> None:
            raise EgressLockUnavailable("redis down (test)")

    async def wait_then_break(*args: Any, **kwargs: Any) -> Any:
        receipt = await original_wait(*args, **kwargs)
        if receipt is not None:
            env.cycle._lock = BrokenLock()  # type: ignore[attr-defined]
        return receipt

    env.cycle._wait_deactivation_receipt = wait_then_break  # type: ignore[method-assign]
    revoke_task = asyncio.create_task(env.cycle.revoke(env.engagement.id, handle.lease))
    await _drive_watcher(env.watcher, 5.0)
    result = await asyncio.wait_for(revoke_task, timeout=8.0)

    assert result.confirmed is False
    assert "Redis indisponible" in result.reason
    async with env.maker() as session:
        log = await session.scalar(_select_log(env.engagement.id, result.policy_version))
        assert log is not None
        assert log.revoked_at is None
    assert await env.redis.get(policy_active_key(str(env.engagement.id))) is not None


async def test_revoke_post_commit_lease_loss_compensated(cycle_env: _CycleEnv) -> None:
    """R2-A course résiduelle : perte du bail entre la revérification
    pré-commit et la confirmation finale ⇒ compensation PG explicite
    (horodatages effacés), incident audité, clé informative intacte."""
    env = cycle_env
    handle, _activation = await _activate_env(env)
    real_lock = env.lock

    class CountingLock:
        def __init__(self) -> None:
            self.calls = 0

        async def assert_current(self, lease: Any) -> None:
            self.calls += 1
            if self.calls >= 5:  # 1 boucle + 2 publisher + 1 pré + 1 post
                raise EgressLockLostError("bail perdu avant confirmation finale")
            await real_lock.assert_current(lease)

    counting = CountingLock()
    env.cycle._lock = counting  # type: ignore[attr-defined]
    revoke_task = asyncio.create_task(env.cycle.revoke(env.engagement.id, handle.lease))
    await _drive_watcher(env.watcher, 5.0)
    result = await asyncio.wait_for(revoke_task, timeout=8.0)

    assert result.confirmed is False
    assert "confirmation finale" in result.reason
    async with env.maker() as session:
        log = await session.scalar(_select_log(env.engagement.id, result.policy_version))
        assert log is not None
        assert log.revoked_at is None
        assert log.deactivated_at is None
    assert await env.redis.get(policy_active_key(str(env.engagement.id))) is not None
    failures = await _audit_params(env, "egress.policy.revocation_failed")
    assert any(p.get("stage") == "post_commit_compensation" for p in failures)
    env.cycle._lock = real_lock  # type: ignore[attr-defined]
    await env.lock.release(handle)


async def test_clear_info_key_conditional_on_epoch(cycle_env: _CycleEnv) -> None:
    """R2-A/R2-C : la suppression de la clé informative n'efface jamais la
    clé d'un autre epoch (successeur) ni un payload illisible."""
    env = cycle_env
    key = policy_active_key(str(env.engagement.id))
    await env.redis.set(
        key, json.dumps({"engagement_id": str(env.engagement.id), "epoch": 99})
    )
    await env.cycle._clear_info_key(env.engagement.id, expected_epoch=7)  # type: ignore[attr-defined]
    assert await env.redis.get(key) is not None  # préservée
    await env.redis.set(key, "pas-du-json")
    await env.cycle._clear_info_key(env.engagement.id, expected_epoch=99)  # type: ignore[attr-defined]
    assert await env.redis.get(key) is not None  # illisible : préservée
    await env.redis.set(key, json.dumps({"epoch": 7}))
    await env.cycle._clear_info_key(env.engagement.id, expected_epoch=7)  # type: ignore[attr-defined]
    assert await env.redis.get(key) is None  # epoch concordant : supprimée


async def test_revocation_fencing_rejection_helper(cycle_env: _CycleEnv) -> None:
    """R2-A unitaire : matrice de refus du helper (epoch, expiration,
    bail courant) — correspondance avant autorité."""
    env = cycle_env
    lease = LockLease(env.engagement.id, epoch=7, token="t", lease_ms=1000)

    class OkLock:
        async def assert_current(self, _lease: Any) -> None:
            return None

    env.cycle._lock = OkLock()  # type: ignore[attr-defined]
    ok = {"outcome": "deactivated_revoked", "fencing_epoch": 7}
    assert (
        await env.cycle._revocation_fencing_rejection(  # type: ignore[attr-defined]
            ok, lease, active_policy=None
        )
        is None
    )
    bad = {"outcome": "deactivated_revoked", "fencing_epoch": 8}
    assert "≠ epoch du bail" in str(
        await env.cycle._revocation_fencing_rejection(  # type: ignore[attr-defined]
            bad, lease, active_policy=None
        )
    )
    absent = {"outcome": "rejected", "fencing_epoch": None}
    assert (
        await env.cycle._revocation_fencing_rejection(  # type: ignore[attr-defined]
            absent, lease, active_policy=None
        )
        is not None
    )
    expired_ok = {"outcome": "deactivated_expired", "fencing_epoch": 3}
    active = _policy(env.private_key, version=1)
    active = active.model_copy(update={"fencing_epoch": 3})
    assert (
        await env.cycle._revocation_fencing_rejection(  # type: ignore[attr-defined]
            expired_ok, lease, active_policy=active
        )
        is None
    )
    expired_bad = {"outcome": "deactivated_expired", "fencing_epoch": 4}
    assert (
        await env.cycle._revocation_fencing_rejection(  # type: ignore[attr-defined]
            expired_bad, lease, active_policy=active
        )
        is not None
    )
