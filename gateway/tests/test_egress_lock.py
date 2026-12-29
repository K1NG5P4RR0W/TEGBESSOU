"""Tests du verrou Egress distribué (B5.2.1.6, DEC-010).

Unitaires sur fakeredis (Lua) + intégration sur un vrai redis-server
éphémère lancé en subprocess sur un port libre. Aucune preuve runtime
Egress sas : le verrou seul est éprouvé ici.
"""

from __future__ import annotations

import asyncio
import socket
import subprocess
import uuid
from collections.abc import AsyncIterator

import pytest
import pytest_asyncio
from fakeredis.aioredis import FakeRedis
from redis.asyncio import Redis
from redis.exceptions import ConnectionError as RedisConnectionError

from app.security.egress_lock import (
    EgressLock,
    EgressLockLostError,
    EgressLockUnavailable,
)

ENG1 = uuid.UUID("11111111-1111-4111-8111-111111111111")
ENG2 = uuid.UUID("33333333-3333-4333-8333-333333333333")


@pytest.fixture()
def fake_redis() -> FakeRedis:
    return FakeRedis(decode_responses=False)


async def test_acquire_and_release(fake_redis: FakeRedis) -> None:
    lock = EgressLock(fake_redis)  # type: ignore[arg-type]
    handle = await lock.acquire(ENG1, lease_ms=5000)
    assert handle is not None
    assert handle.lease.epoch >= 1
    assert await lock.verify(handle.lease)
    assert await lock.release(handle) is True
    assert await lock.verify(handle.lease) is False


async def test_concurrent_acquire_exactly_one_wins(fake_redis: FakeRedis) -> None:
    lock = EgressLock(fake_redis)  # type: ignore[arg-type]
    results = await asyncio.gather(
        lock.acquire(ENG1, lease_ms=5000),
        lock.acquire(ENG2, lease_ms=5000),
        lock.acquire(ENG1, lease_ms=5000),
    )
    winners = [r for r in results if r is not None]
    assert len(winners) == 1


async def test_acquire_after_release_and_after_expiry(
    fake_redis: FakeRedis,
) -> None:
    lock = EgressLock(fake_redis)  # type: ignore[arg-type]
    h1 = await lock.acquire(ENG1, lease_ms=60)
    assert h1 is not None
    assert await lock.acquire(ENG2, lease_ms=5000) is None
    await asyncio.sleep(0.12)
    h2 = await lock.acquire(ENG2, lease_ms=5000)
    assert h2 is not None
    assert h2.lease.epoch > h1.lease.epoch


async def test_epochs_are_monotone(fake_redis: FakeRedis) -> None:
    lock = EgressLock(fake_redis)  # type: ignore[arg-type]
    epochs = []
    for _ in range(3):
        handle = await lock.acquire(ENG1, lease_ms=5000)
        assert handle is not None
        epochs.append(handle.lease.epoch)
        assert await lock.release(handle) is True
    assert epochs == sorted(epochs) and len(set(epochs)) == 3


async def test_renew_only_by_current_holder(fake_redis: FakeRedis) -> None:
    lock = EgressLock(fake_redis)  # type: ignore[arg-type]
    handle = await lock.acquire(ENG1, lease_ms=5000)
    assert handle is not None
    assert await lock.renew(handle.lease) is True
    forged = handle.lease.__class__(
        engagement_id=ENG2, epoch=handle.lease.epoch,
        token="faux:1:jeton", lease_ms=5000,
    )
    assert await lock.renew(forged) is False
    assert await lock.verify(forged) is False
    with pytest.raises(EgressLockLostError):
        await lock.assert_current(forged)


async def test_stale_holder_cannot_release_or_renew_after_expiry(
    fake_redis: FakeRedis,
) -> None:
    lock = EgressLock(fake_redis)  # type: ignore[arg-type]
    stale = await lock.acquire(ENG1, lease_ms=60)
    assert stale is not None
    await asyncio.sleep(0.12)
    current = await lock.acquire(ENG2, lease_ms=5000)
    assert current is not None
    assert await lock.renew(stale.lease) is False
    assert await lock.release(stale) is False
    # Le verrou du nouveau détenteur est intact.
    assert await lock.verify(current.lease) is True
    assert await lock.release(current) is True


async def test_watchdog_keeps_lease_and_detects_loss(fake_redis: FakeRedis) -> None:
    lock = EgressLock(fake_redis)  # type: ignore[arg-type]
    handle = await lock.acquire_with_watchdog(ENG1, lease_ms=300)
    assert handle is not None
    await asyncio.sleep(0.5)  # > lease initial : renouvelé par le watchdog
    assert not handle.is_lost
    assert await lock.verify(handle.lease)
    # Vol du bail (suppression externe) : le watchdog doit déclarer la perte.
    await fake_redis.delete("egress:lock")  # type: ignore[attr-defined]
    await asyncio.sleep(0.4)
    assert handle.is_lost
    await lock.release(handle)


async def test_redis_unavailable_fail_closed() -> None:
    class BrokenRedis:
        async def eval(self, *args: object, **kwargs: object) -> object:
            raise RedisConnectionError("refusé simulé")

        async def get(self, *args: object, **kwargs: object) -> object:
            raise RedisConnectionError("refusé simulé")

    lock = EgressLock(BrokenRedis())  # type: ignore[arg-type]
    with pytest.raises(EgressLockUnavailable):
        await lock.acquire(ENG1, lease_ms=1000)
    with pytest.raises(EgressLockUnavailable):
        await lock.verify(
            __import__(
                "app.security.egress_lock", fromlist=["LockLease"]
            ).LockLease(ENG1, 1, "t", 1000)
        )


async def test_audit_events_emitted(fake_redis: FakeRedis) -> None:
    events: list[tuple[str, int]] = []

    async def on_event(event: str, engagement_id: uuid.UUID, epoch: int) -> None:
        events.append((event, epoch))

    lock = EgressLock(fake_redis, on_event=on_event)  # type: ignore[arg-type]
    h1 = await lock.acquire(ENG1, lease_ms=5000)
    assert h1 is not None
    assert await lock.acquire(ENG2, lease_ms=5000) is None
    assert await lock.release(h1) is True
    names = [e[0] for e in events]
    assert names == [
        "egress.lock.acquired",
        "egress.lock.refused",
        "egress.lock.released",
    ]


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


@pytest_asyncio.fixture()
async def real_redis() -> AsyncIterator[Redis]:
    port = _free_port()
    import shutil

    redis_bin = shutil.which("redis-server")
    assert redis_bin is not None
    proc = subprocess.Popen(  # noqa: S603
        [redis_bin, "--port", str(port), "--save", "", "--appendonly", "no",
         "--bind", "127.0.0.1", "--protected-mode", "yes"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    client = Redis.from_url(f"redis://127.0.0.1:{port}/0")
    try:
        for _ in range(100):
            try:
                if await client.ping():
                    break
            except Exception:
                await asyncio.sleep(0.05)
        else:
            raise RuntimeError("redis-server réel non démarré")
        yield client
    finally:
        await client.aclose()
        proc.terminate()
        proc.wait(timeout=5)


async def test_real_redis_concurrent_acquire(real_redis: Redis) -> None:
    """Intégration Redis réel : un seul gagnant, fencing monotone, stale inopérant."""
    lock_a = EgressLock(real_redis)
    lock_b = EgressLock(real_redis)
    results = await asyncio.gather(
        lock_a.acquire(ENG1, lease_ms=5000),
        lock_b.acquire(ENG2, lease_ms=5000),
    )
    winners = [r for r in results if r is not None]
    assert len(winners) == 1
    winner = winners[0]
    assert await lock_a.release(winner) is True
    # Après libération, l'autre engagement peut acquérir avec un epoch supérieur.
    other = await lock_b.acquire(ENG2, lease_ms=5000)
    assert other is not None
    assert other.lease.epoch > winner.lease.epoch
    assert await lock_b.release(winner) is False  # ancien détenteur
    assert await lock_b.verify(other.lease) is True
    assert await lock_b.release(other) is True


async def test_publisher_rejects_stale_lease(
    tmp_path: object, fake_redis: FakeRedis
) -> None:
    """Un détenteur périmé ne peut pas publier (fencing vérifié par le publisher)."""
    import datetime as dt
    import pathlib

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from app.security.egress_policy import (
        EgressPolicy,
        PolicyMetadata,
        PolicyStatus,
        compute_scope_hash,
        sign_policy,
    )
    from app.security.egress_policy_publisher import (
        EgressPolicyPublicationError,
        EgressPolicyPublisher,
    )
    from app.security.scope import ScopeRule

    key = Ed25519PrivateKey.generate()
    now = dt.datetime(2026, 12, 24, 10, 0, tzinfo=dt.UTC)
    rules = [ScopeRule(kind="domain", value="example.com", disposition="in_scope")]
    policy = sign_policy(
        EgressPolicy(
            policy_id=uuid.uuid4(), engagement_id=ENG1, policy_version=1,
            created_at=now, expires_at=now + dt.timedelta(hours=4),
            status=PolicyStatus.ACTIVE, allowlist_a=["example.com"],
            allowlist_b=[], metadata=PolicyMetadata(generator="test"),
            provenance="test", scope_hash=compute_scope_hash(rules),
        ),
        key,
    )
    lock = EgressLock(fake_redis)  # type: ignore[arg-type]
    stale = await lock.acquire(ENG1, lease_ms=60)
    assert stale is not None
    await asyncio.sleep(0.12)
    current = await lock.acquire(ENG1, lease_ms=5000)
    assert current is not None
    publisher = EgressPolicyPublisher(
        pathlib.Path(str(tmp_path)) / "policy", public_key=key.public_key()
    )
    with pytest.raises(EgressPolicyPublicationError, match="fencing"):
        await publisher.publish(
            policy, scope_rules=rules, now=now, lock=lock, lease=stale.lease
        )
    assert not (pathlib.Path(str(tmp_path)) / "policy").exists()
    await publisher.publish(
        policy, scope_rules=rules, now=now, lock=lock, lease=current.lease
    )
    assert (pathlib.Path(str(tmp_path)) / "policy" / str(ENG1) / "current").exists()
    await lock.release(current)


async def test_phase_runner_refuses_when_lock_held_by_other(
    fake_redis: FakeRedis,
) -> None:
    """Intégration cycle réel : run refusé avant toute exécution si verrou détenu."""
    from unittest.mock import AsyncMock, MagicMock

    from app.execution.inmemory_adapter import InMemoryAdapter
    from app.execution.phase_runner import PhaseRunner, PhaseRunnerError

    lock = EgressLock(fake_redis)  # type: ignore[arg-type]
    holder = await lock.acquire(ENG2, lease_ms=30000)
    assert holder is not None
    engagement_id = ENG1
    session = AsyncMock()
    session.get = AsyncMock(
        return_value=MagicMock(id=engagement_id, mode="pentest", current_phase="recon")
    )
    session.commit = AsyncMock()
    session.flush = AsyncMock()
    session.add = MagicMock()
    adapter = InMemoryAdapter()
    runner = PhaseRunner(session, adapter, MagicMock(), egress_lock=lock)

    class _ExplodingAdapter:
        async def enqueue_agent_task(self, task: object) -> uuid.UUID:
            raise AssertionError("exécution interdite : verrou détenu par un autre")

    runner._adapter = _ExplodingAdapter()  # type: ignore[assignment]
    with pytest.raises(PhaseRunnerError, match="verrou Egress détenu"):
        await runner.run_phase(engagement_id, "recon", mode="pentest")
    await lock.release(holder)


async def test_phase_runner_acquires_and_releases_lock(
    fake_redis: FakeRedis,
) -> None:
    """Run sans modules : bail acquis puis libéré (ré-acquisition possible)."""
    from unittest.mock import AsyncMock, MagicMock

    from app.execution.inmemory_adapter import InMemoryAdapter
    from app.execution.phase_runner import PhaseRunner

    lock = EgressLock(fake_redis)  # type: ignore[arg-type]
    engagement_id = ENG1
    session = AsyncMock()
    session.get = AsyncMock(
        return_value=MagicMock(id=engagement_id, mode="pentest", current_phase="recon")
    )

    class _EmptyResult:
        def scalar_one_or_none(self) -> None:
            return None

        def scalars(self) -> object:
            class _Scalars:
                def all(self) -> list[object]:
                    return []

            return _Scalars()

    session.execute = AsyncMock(return_value=_EmptyResult())
    session.commit = AsyncMock()
    session.flush = AsyncMock()
    session.add = MagicMock()
    runner = PhaseRunner(session, InMemoryAdapter(), MagicMock(), egress_lock=lock)
    runner._registry.load_all = AsyncMock(return_value=[])
    runner._registry.filter_by_mode = MagicMock(return_value=[])
    runner._registry.filter_enabled_for_engagement = MagicMock(return_value=[])
    result = await runner.run_phase(engagement_id, "recon", mode="pentest")
    assert result.status == "completed"
    again = await lock.acquire(ENG2, lease_ms=5000)
    assert again is not None
    await lock.release(again)
