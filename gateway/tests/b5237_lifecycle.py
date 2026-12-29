# ruff: noqa: S603, S607, E501
"""B5.2.3.7 — Script de scénario du cycle de vie Egress/DNS (conteneur GATEWAY).

Exécuté DANS le conteneur gateway (accès DB/Redis/modules app), copié par le
harnais hôte `runtime_egress_b5237.py` (patron du driver B5.2.1.9). Contrat
de sortie : lignes `RESULTAT:OK ...` / `RESULTAT:REFUSE ...` (une ligne).

Sous-commandes :
  setup-user <email> <password>
      Crée/mett à jour un utilisateur de test rôle admin (hash argon2 via
      app.security.passwords) — authentification des véritables API HTTP.
  run-phase <engagement_id> <phase> <mode>
      PhaseRunner.run_phase RÉEL avec hooks Egress composés depuis les modules
      de sécurité de production (EgressLock + EgressPolicyGenerator +
      EgressPolicyPublisher + AgentTaskGate) — c'est-à-dire la composition
      qu'une root de composition de production ferait. Audit B5.2.3.7 : une
      telle root NEXISTE PAS en production (seul le driver/test l'compose) —
      cf. rapport. Capture : versions publiée/révoquée + état du verrou.
  expire-publish <engagement_id> <ttl_seconds>
      Acquiert le verrou, publie une politique à TTL court, libère le verrou :
      démontre l'expiration par le mécanisme prévu (watcher → cutoff → deny).
  redis-down-lock <engagement_id>
      EgressLock sur un Redis injoignable : EgressLockUnavailable (fail-closed,
      run refusé) — perte du mécanisme de verrouillage.
  fencing-test <eng_a> <eng_b>
      Un ancien détenteur (epoch périmé) ne peut PAS publier : le fencing du
      publisher (assert_current) refuse — aucune réactivation par un ancien.

Aucune écriture de politique hors sous-commandes explicites ; les versions
publiées le sont dans le volume partagé (artefacts runtime non suivis par Git).
"""

from __future__ import annotations

import asyncio
import datetime as dt
import pathlib
import sys
import uuid

import redis.asyncio as ARedis
from sqlalchemy import select

from app.core.config import settings
from app.core.db import make_engine, make_sessionmaker
from app.execution.agent_registry import AgentRegistryService
from app.execution.agent_task_gate import AgentTaskGate
from app.execution.arq_adapter import ArqAdapter
from app.execution.module_registry import ModuleRegistryService
from app.execution.phase_runner import PhaseRunner, PhaseRunnerError
from app.models.tables import User
from app.security.egress_lock import EgressLock, EgressLockUnavailable
from app.security.egress_policy_generator import (
    EgressPolicyGenerator,
    load_approved_osint_sources,
    private_key_from_settings,
)
from app.security.egress_policy_publisher import (
    EgressPolicyPublicationError,
    EgressPolicyPublisher,
)
from app.security.passwords import hash_password

DYNAMIC = pathlib.Path("/etc/egress/dynamic")
OSINT_FILE = pathlib.Path("/etc/egress/policy/allowlist-osint.conf")
TTL = dt.timedelta(minutes=15)


def _redis():
    return ARedis.from_url(settings.redis_url)


async def _next_version(publisher: EgressPolicyPublisher, engagement_id: uuid.UUID) -> int:
    try:
        current = publisher.load_published(engagement_id)
    except Exception:  # noqa: BLE001 — aucune politique publiée => version 1
        return 1
    return current.policy_version + 1


async def _publish_next(
    session,
    engagement_id: uuid.UUID,
    *,
    lock: EgressLock,
    lease,
    revoke: bool,
    generator: EgressPolicyGenerator,
    publisher: EgressPolicyPublisher,
    gate: AgentTaskGate,
    osint: list[str],
    ttl: dt.timedelta = TTL,
) -> int:
    version = await _next_version(publisher, engagement_id)
    scope_rules = await gate.load_scope_rules(engagement_id)
    if revoke:
        policy = await generator.generate_revocation(
            engagement_id, policy_version=version, ttl=ttl
        )
    else:
        policy = await generator.generate_for_engagement(
            engagement_id, policy_version=version, ttl=ttl
        )
    await publisher.publish(
        policy,
        scope_rules=scope_rules,
        approved_osint_sources=osint,
        audit_session=session,
        lock=lock,
        lease=lease,
    )
    await session.commit()
    return version


def _components(session):
    osint = load_approved_osint_sources(OSINT_FILE)
    key = private_key_from_settings()
    if key is None:
        raise SystemExit("RESULTAT:REFUSE clé privée Egress absente (fail-closed)")
    publisher = EgressPolicyPublisher(DYNAMIC, public_key=key.public_key())
    generator = EgressPolicyGenerator(session, approved_osint_sources=osint)
    gate = AgentTaskGate(session, approved_osint_sources=osint)
    return osint, publisher, generator, gate


async def cmd_setup_user(email: str, password: str) -> None:
    engine = make_engine()
    maker = make_sessionmaker(engine)
    try:
        async with maker() as session:
            pw_hash = hash_password(password)
            user = await session.scalar(select(User).where(User.email == email))
            if user is None:
                # totp_secret est NOT NULL (sans défaut) ; REQUIRE_MFA=false en
                # dev → le login n'exige pas TOTP. Placeholder non vide (jamais
                # déchiffré hors enforcement MFA).
                user = User(
                    id=uuid.uuid4(),
                    email=email,
                    password_hash=pw_hash,
                    totp_secret=b"b5237-runtime-no-mfa",
                    role="admin",
                    is_active=True,
                    created_at=dt.datetime.now(tz=dt.UTC),
                )
                session.add(user)
            else:
                user.password_hash = pw_hash
                user.role = "admin"
                user.is_active = True
                if user.totp_secret is None:
                    user.totp_secret = b"b5237-runtime-no-mfa"
            await session.commit()
            print(f"RESULTAT:OK setup-user email={email} role=admin")
    finally:
        await engine.dispose()


async def cmd_run_phase(engagement_id: uuid.UUID, phase: str, mode: str) -> None:
    engine = make_engine()
    maker = make_sessionmaker(engine)
    redis = _redis()
    state = {"published": None, "revoked": None}
    try:
        async with maker() as session:
            lock = EgressLock(redis)
            osint, publisher, generator, gate = _components(session)

            async def activate(eng_id: uuid.UUID, lease) -> None:
                state["published"] = await _publish_next(
                    session, eng_id, lock=lock, lease=lease, revoke=False,
                    generator=generator, publisher=publisher, gate=gate, osint=osint,
                )

            async def revoke(eng_id: uuid.UUID, lease) -> None:
                state["revoked"] = await _publish_next(
                    session, eng_id, lock=lock, lease=lease, revoke=True,
                    generator=generator, publisher=publisher, gate=gate, osint=osint,
                )

            adapter = ArqAdapter()
            runner = PhaseRunner(
                session,
                adapter,
                ModuleRegistryService(session),
                agent_registry=AgentRegistryService(session),
                agent_task_gate=gate,
                egress_lock=lock,
                egress_lock_lease_ms=15_000,
                egress_policy_activate=activate,
                egress_policy_revoke=revoke,
                egress_policy_activation_timeout_seconds=30.0,
            )
            status = "completed"
            error: str | None = None
            try:
                result = await runner.run_phase(engagement_id, phase, mode=mode)
                status = result.status
                error = result.error
            except PhaseRunnerError as exc:
                # Checkpoint humain, échec module, refus fail-closed : le bloc
                # finally de run_phase a déjà révoqué + libéré le verrou.
                status = "refused"
                error = str(exc)
            finally:
                await adapter.close()
            # État du cycle de vie APRÈS run_phase (finally déjà exécuté) :
            # révocation publiée + verrou libéré, même en cas de pause au
            # checkpoint humain (aucune autorisation obsolète conservée).
            probe = await lock.acquire(engagement_id, lease_ms=3_000)
            released = probe is not None
            if released:
                await lock.release(probe)
            verdict = "OK" if status == "completed" else "REFUSE"
            print(
                f"RESULTAT:{verdict} run-phase engagement={engagement_id} "
                f"status={status} error={error} "
                f"published=v{state['published']} revoked=v{state['revoked']} "
                f"lock_released={released}"
            )
    finally:
        await redis.aclose()
        await engine.dispose()


async def cmd_expire_publish(engagement_id: uuid.UUID, ttl_seconds: int) -> None:
    engine = make_engine()
    maker = make_sessionmaker(engine)
    redis = _redis()
    try:
        async with maker() as session:
            lock = EgressLock(redis)
            osint, publisher, generator, gate = _components(session)
            handle = await lock.acquire_with_watchdog(engagement_id, lease_ms=15_000)
            if handle is None:
                print(f"RESULTAT:REFUSE expire-publish engagement={engagement_id} verrou détenu")
                return
            try:
                version = await _publish_next(
                    session, engagement_id, lock=lock, lease=handle.lease, revoke=False,
                    generator=generator, publisher=publisher, gate=gate, osint=osint,
                    ttl=dt.timedelta(seconds=ttl_seconds),
                )
            finally:
                await lock.release(handle)
            print(
                f"RESULTAT:OK expire-publish engagement={engagement_id} "
                f"version=v{version} ttl={ttl_seconds}s verrou=libéré"
            )
    finally:
        await redis.aclose()
        await engine.dispose()


async def cmd_redis_down_lock(engagement_id: uuid.UUID) -> None:
    # Redis volontairement injoignable (port 1, connection refusée immédiate).
    bad = ARedis.from_url(
        "redis://127.0.0.1:1/0", socket_connect_timeout=2, socket_timeout=2
    )
    lock = EgressLock(bad)
    try:
        handle = await lock.acquire_with_watchdog(engagement_id, lease_ms=3_000)
        if handle is not None:
            await lock.release(handle)
            print("RESULTAT:REFUSE redis-down-lock bail inopinément acquis (ANOMALIE)")
        else:
            print("RESULTAT:REFUSE redis-down-lock bail None inattendu")
    except EgressLockUnavailable as exc:
        print(f"RESULTAT:OK redis-down-lock refus fail-closed (EgressLockUnavailable): {exc}")
    except Exception as exc:  # noqa: BLE001 — toute autre erreur Redis = fail-closed
        print(f"RESULTAT:OK redis-down-lock refus fail-closed ({type(exc).__name__}): {exc}")
    finally:
        await bad.aclose()


async def cmd_fencing_test(eng_a: uuid.UUID, eng_b: uuid.UUID) -> None:
    engine = make_engine()
    maker = make_sessionmaker(engine)
    redis = _redis()
    try:
        async with maker() as session:
            lock = EgressLock(redis)
            osint, publisher, generator, gate = _components(session)
            # Epoch E1 pour ENG_A, puis libéré ; ENG_B prend E2.
            ha = await lock.acquire(eng_a, lease_ms=15_000)
            if ha is None:
                print("RESULTAT:REFUSE fencing-test verrou ENG_A inopinément détenu")
                return
            await lock.release(ha)
            hb = await lock.acquire(eng_b, lease_ms=15_000)
            if hb is None:
                await lock.release(ha)
                print("RESULTAT:REFUSE fencing-test verrou ENG_B inopinément détenu")
                return
            try:
                version = await _next_version(publisher, eng_a)
                policy = await generator.generate_for_engagement(
                    eng_a, policy_version=version, ttl=TTL
                )
                scope_rules = await gate.load_scope_rules(eng_a)
                try:
                    await publisher.publish(
                        policy,
                        scope_rules=scope_rules,
                        approved_osint_sources=osint,
                        audit_session=session,
                        lock=lock,
                        lease=ha.lease,  # bail PÉRIMÉ (epoch E1, verrou à E2/ENG_B)
                    )
                    await session.commit()
                    print("RESULTAT:REFUSE fencing-test publication STALE ACCEPTÉE (BUG)")
                except EgressPolicyPublicationError as exc:
                    print(f"RESULTAT:OK fencing-test détenteur périmé refusé: {exc}")
            finally:
                await lock.release(hb)
    finally:
        await redis.aclose()
        await engine.dispose()


def main() -> None:
    cmd = sys.argv[1]
    if cmd == "setup-user":
        asyncio.run(cmd_setup_user(sys.argv[2], sys.argv[3]))
    elif cmd == "run-phase":
        asyncio.run(cmd_run_phase(uuid.UUID(sys.argv[2]), sys.argv[3], sys.argv[4]))
    elif cmd == "expire-publish":
        asyncio.run(cmd_expire_publish(uuid.UUID(sys.argv[2]), int(sys.argv[3])))
    elif cmd == "redis-down-lock":
        asyncio.run(cmd_redis_down_lock(uuid.UUID(sys.argv[2])))
    elif cmd == "fencing-test":
        asyncio.run(cmd_fencing_test(uuid.UUID(sys.argv[2]), uuid.UUID(sys.argv[3])))
    else:
        raise SystemExit(f"commande inconnue : {cmd}")


if __name__ == "__main__":
    main()
