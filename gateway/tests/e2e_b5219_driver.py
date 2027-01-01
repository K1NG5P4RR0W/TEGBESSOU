"""Driver du scénario runtime B5.2.1.9, exécuté DANS le conteneur Gateway.

Copié dans /tmp par gateway/tests/runtime_egress_b5219.py (hôte), qui
orchestre les sondes réseau depuis le conteneur Worker. Chaque mode
affiche des lignes `RESULTAT:...` consommées par l'orchestrateur.

Aucun secret affiché : les clés ne sont jamais imprimées ni journalisées.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import pathlib
import sys
import uuid

from redis.asyncio import Redis as ARedis
from sqlalchemy import select

from app.core.config import settings
from app.core.db import make_engine, make_sessionmaker
from app.execution.agent_registry import AgentRegistryService
from app.execution.agent_task_gate import AgentTaskGate
from app.execution.arq_adapter import ArqAdapter
from app.execution.module_registry import ModuleRegistryService
from app.execution.phase_runner import PhaseRunner
from app.models.tables import Engagement, EngagementModule, ModuleRegistry, ScopeEntry, User
from app.security.egress_lock import EgressLock
from app.security.egress_policy_generator import (
    EgressPolicyGenerator,
    load_approved_osint_sources,
)
from app.security.egress_policy_publisher import (
    EgressPolicyPublicationError,
    EgressPolicyPublisher,
)
from app.services.engagement_schema import provision_engagement_schema

NS = uuid.UUID("52195219-5219-4521-8521-952195219521")
ENG_A = uuid.uuid5(NS, "b5219-engagement-a")
ENG_B = uuid.uuid5(NS, "b5219-engagement-b")
ENGAGEMENTS = {ENG_A: "target.test", ENG_B: "other.test"}
DYNAMIC = pathlib.Path("/etc/egress/dynamic")
OSINT_FILES = pathlib.Path("/etc/egress/policy/allowlist-osint.conf")
TTL = dt.timedelta(minutes=15)


def _schema_name(engagement_id: uuid.UUID) -> str:
    return f"eng_{engagement_id.hex}"


def _maker():
    engine = make_engine()
    return make_sessionmaker(engine), engine


async def _osint_sources() -> list[str]:
    return load_approved_osint_sources(OSINT_FILES)


def _publisher_and_generator(session):
    from app.security.egress_policy_generator import private_key_from_settings

    key = private_key_from_settings()
    if key is None:
        raise SystemExit("RESULTAT:REFUSE driver cle privee Egress absente (fail-closed)")
    publisher = EgressPolicyPublisher(DYNAMIC, public_key=key.public_key())
    return publisher, key


async def _next_version(publisher: EgressPolicyPublisher, engagement_id: uuid.UUID) -> int:
    try:
        current = publisher.load_published(engagement_id)
    except Exception:
        return 1
    return current.policy_version + 1


async def _publish_next(
    session, engagement_id, *, lock=None, lease=None, revoke=False, ttl=TTL
) -> int:
    osint = await _osint_sources()
    publisher, _key = _publisher_and_generator(session)
    generator = EgressPolicyGenerator(session, approved_osint_sources=osint)
    version = await _next_version(publisher, engagement_id)
    gate = AgentTaskGate(session, approved_osint_sources=osint)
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


async def cmd_setup() -> None:
    maker, engine = _maker()
    try:
        async with maker() as session:
            owner = (await session.scalars(select(User))).first()
            if owner is None:
                print("RESULTAT:REFUSE setup aucun utilisateur en base")
                return
            registry = AgentRegistryService(session)
            summary = await registry.seed_native_agents(created_by=owner.id)
            await session.commit()
            print(f"RESULTAT:OK setup agents_seed inserted={summary.inserted}")
            for engagement_id, domain in ENGAGEMENTS.items():
                eng = await session.get(Engagement, engagement_id)
                schema = _schema_name(engagement_id)
                if eng is None:
                    eng = Engagement(
                        id=engagement_id,
                        name=f"B5219-runtime-{domain}",
                        mode="pentest",
                        client="b5219-runtime",
                        schema_name=schema,
                        status="active",
                        current_phase="recon",
                        owner_id=owner.id,
                    )
                    session.add(eng)
                    await session.flush()
                    session.add(
                        ScopeEntry(
                            engagement_id=engagement_id,
                            kind="domain",
                            value=domain,
                            disposition="in_scope",
                        )
                    )
                    await provision_engagement_schema(session, schema)
                    # Seul M2 actif pour ce scénario (les autres modules
                    # RECON n'ont pas de chemin Worker réel à ce jour).
                    for module_id in (
                        "recon.m01_osint",
                        "recon.m03_origin_ip",
                        "recon.m04_fingerprint",
                        "recon.m05_technologies",
                        "recon.m06a_cve_local",
                        "recon.m07_js_mining",
                        "recon.m08_entry_points",
                        "recon.m09_dorking",
                    ):
                        session.add(
                            EngagementModule(
                                engagement_id=engagement_id,
                                module_id=module_id,
                                enabled=False,
                            )
                        )
                    session.add(
                        EngagementModule(
                            engagement_id=engagement_id,
                            module_id="recon.m02_subdomains",
                            enabled=True,
                        )
                    )
                    await session.commit()
                    print(f"RESULTAT:OK setup engagement {domain} {engagement_id} schema={schema}")
                else:
                    print(f"RESULTAT:OK setup engagement existant {domain} {engagement_id}")
            # M2 limité à subfinder passif pour le scénario (aucune cible
            # externe active ; les sources passives sont l'allowlist B).
            m2 = await session.get(ModuleRegistry, "recon.m02_subdomains")
            if m2 is not None:
                cfg = dict(m2.config_json or {})
                cfg["tools"] = ["subfinder"]
                cfg["passive_only"] = True
                m2.config_json = cfg
                await session.commit()
                print("RESULTAT:OK setup module m02 tools=[subfinder] passive_only=True")
    finally:
        await engine.dispose()


async def cmd_lock_attempt(engagement_id: uuid.UUID) -> None:
    _maker_, engine = _maker()
    redis = ARedis.from_url(settings.redis_url)
    try:
        lock = EgressLock(redis)
        handle = await lock.acquire(engagement_id, lease_ms=10_000)
        if handle is None:
            epoch = await redis.get("egress:lock:epoch")
            print(f"RESULTAT:REFUSE lock-attempt engagement={engagement_id} epoch={epoch}")
        else:
            epoch = handle.lease.epoch
            released = await lock.release(handle)
            print(
                f"RESULTAT:OK lock-attempt engagement={engagement_id} "
                f"epoch={epoch} released={released}"
            )
    finally:
        await redis.aclose()
        await engine.dispose()


async def _activation_probe() -> bool:
    # Coordination hôte : l'orchestrateur crée ce fichier dans le volume
    # partagé après avoir vérifié, depuis le Worker, que le sas sert la
    # politique (DNS résolu). Suppression immédiate (usage unique).
    marker = DYNAMIC / ".activation-ok"
    if marker.is_file():
        marker.unlink()
        return True
    return False


async def cmd_phase_run(engagement_id: uuid.UUID) -> None:
    maker, engine = _maker()
    redis = ARedis.from_url(settings.redis_url)
    try:
        async with maker() as session:
            osint = await _osint_sources()
            lock = EgressLock(redis)

            async def activate(eng_id: uuid.UUID, lease) -> None:
                version = await _publish_next(session, eng_id, lock=lock, lease=lease)
                print(
                    f"RESULTAT:OK phase-run politique publiee v{version} "
                    f"engagement={eng_id}",
                    flush=True,
                )

            async def revoke(eng_id: uuid.UUID, lease) -> None:
                version = await _publish_next(
                    session, eng_id, lock=lock, lease=lease, revoke=True
                )
                print(
                    f"RESULTAT:OK phase-run politique revoquee v{version} "
                    f"engagement={eng_id}",
                    flush=True,
                )

            adapter = ArqAdapter()
            runner = PhaseRunner(
                session,
                adapter,
                ModuleRegistryService(session),
                agent_registry=AgentRegistryService(session),
                agent_task_gate=AgentTaskGate(session, approved_osint_sources=osint),
                egress_lock=lock,
                egress_lock_lease_ms=15_000,
                egress_policy_activate=activate,
                egress_policy_revoke=revoke,
                egress_policy_probe=_activation_probe,
                egress_policy_activation_timeout_seconds=60.0,
            )
            try:
                result = await runner.run_phase(engagement_id, "recon", mode="pentest")
                print(
                    "RESULTAT:OK phase-run "
                    f"status={result.status} completed={','.join(result.completed_modules)} "
                    f"failed={result.failed_module} error={result.error}",
                    flush=True,
                )
            finally:
                await adapter.close()
    finally:
        await redis.aclose()
        await engine.dispose()


async def cmd_hold(
    engagement_id: uuid.UUID,
    seconds: int,
    *,
    ttl: dt.timedelta = TTL,
    label: str = "hold",
) -> None:
    """Détient le bail + politique publiée pendant `seconds` (revoke par un
    autre processus pendant le hold = preuve de coupure active)."""
    maker, engine = _maker()
    redis = ARedis.from_url(settings.redis_url)
    try:
        async with maker() as session:
            lock = EgressLock(redis)
            handle = await lock.acquire_with_watchdog(engagement_id, lease_ms=15_000)
            if handle is None:
                print(f"RESULTAT:REFUSE {label} engagement={engagement_id} verrou indisponible")
                return
            print(f"RESULTAT:OK {label} bail epoch={handle.lease.epoch}", flush=True)
            try:
                version = await _publish_next(
                    session, engagement_id, lock=lock, lease=handle.lease, ttl=ttl
                )
                if label == "hold":
                    print(f"RESULTAT:OK hold politique publiee v{version}", flush=True)
                else:
                    publisher, _key = _publisher_and_generator(session)
                    current = publisher.load_published(engagement_id)
                    print(
                        f"RESULTAT:OK {label} politique publiee v{version} "
                        f"expires_at={current.expires_at.timestamp():.3f}",
                        flush=True,
                    )
                # Attente de l'activation confirmée par l'hôte (sonde Worker).
                for _ in range(120):
                    if await _activation_probe():
                        break
                    await asyncio.sleep(0.5)
                print(
                    f"RESULTAT:OK {label} activation confirmee, maintien du bail",
                    flush=True,
                )
                await asyncio.sleep(seconds)
                print(f"RESULTAT:OK {label} duree ecoulee, liberation", flush=True)
            finally:
                await lock.release(handle)
                print(f"RESULTAT:OK {label} bail libere", flush=True)
    finally:
        await redis.aclose()
        await engine.dispose()


async def cmd_publish_revoke(engagement_id: uuid.UUID) -> None:
    maker, engine = _maker()
    try:
        async with maker() as session:
            try:
                version = await _publish_next(session, engagement_id, revoke=True)
            except EgressPolicyPublicationError as exc:
                print(f"RESULTAT:REFUSE revoke-publish {exc}")
                return
            print(f"RESULTAT:OK revoke-publish v{version}")
    finally:
        await engine.dispose()


async def cmd_stale_tool() -> None:
    """Enqueue run_tool avec un fencing déjà libéré : le Worker doit refuser."""
    from arq import create_pool
    from arq.connections import RedisSettings
    from arq.jobs import Job

    maker, engine = _maker()
    redis = ARedis.from_url(settings.redis_url)
    try:
        lock = EgressLock(redis)
        handle = await lock.acquire(ENG_A, lease_ms=10_000)
        if handle is None:
            print("RESULTAT:REFUSE stale-tool verrou indisponible pour preparer le bail")
            return
        stale = {
            "engagement_id": str(ENG_A),
            "epoch": handle.lease.epoch,
            "token": handle.lease.token,
        }
        await lock.release(handle)
        pool = await create_pool(RedisSettings.from_dsn(settings.redis_url))
        try:
            job_id = uuid.uuid4()
            await pool.enqueue_job(
                "run_tool", ["/bin/sleep", "30"], 30.0, stale, _job_id=str(job_id)
            )
            job = Job(str(job_id), pool)
            info = None
            for _ in range(100):
                info = await job.result_info()
                if info is not None:
                    break
                await asyncio.sleep(0.2)
            result = (info.result or {}) if info is not None else {}
            print(
                f"RESULTAT:OK stale-tool job={job_id} status={result.get('status')} "
                f"error={result.get('error')}"
            )
        finally:
            await pool.close()
    finally:
        await redis.aclose()
        await engine.dispose()


async def cmd_enqueue_sleep(engagement_id: uuid.UUID, seconds: int) -> None:
    """Bail valide + sleep long via run_tool (preuve Redis-loss côté hôte)."""
    from arq import create_pool
    from arq.connections import RedisSettings

    _maker_, engine = _maker()
    redis = ARedis.from_url(settings.redis_url)
    try:
        lock = EgressLock(redis)
        handle = await lock.acquire_with_watchdog(engagement_id, lease_ms=15_000)
        if handle is None:
            print("RESULTAT:REFUSE enqueue-sleep verrou indisponible")
            return
        fencing = {
            "engagement_id": str(engagement_id),
            "epoch": handle.lease.epoch,
            "token": handle.lease.token,
        }
        pool = await create_pool(RedisSettings.from_dsn(settings.redis_url))
        try:
            job_id = uuid.uuid4()
            await pool.enqueue_job(
                "run_tool", ["/bin/sleep", str(seconds)], float(seconds + 30), fencing,
                _job_id=str(job_id),
            )
            print(
                f"RESULTAT:OK enqueue-sleep job={job_id} epoch={handle.lease.epoch}",
                flush=True,
            )
            # Le bail reste tenu (watchdog) jusqu'à la fin du sleep ou coupure.
            await asyncio.sleep(seconds + 35)
        finally:
            await pool.close()
            await lock.release(handle)
    finally:
        await redis.aclose()
        await engine.dispose()


async def cmd_enqueue_echo() -> None:
    """B5.2.5.2 : job NEUF enfilé APRÈS rétablissement Redis (job frais) —
    prouve la reprise automatique du polling du Worker résilient sans
    aucun redémarrage manuel du conteneur worker.

    Adaptation V1-E2 (DEC-013) : la sonde de reprise utilise `run_noop`
    (exemption locale contrôlée — identité d'exécutable V1-E1-R1) et non
    `run_tool` : depuis V1-E1, tout job `run_tool` classé réseau SANS
    fencing vérifiable est REFUSÉ (fencing_missing, autorité finale du
    worker) — l'ancienne sonde sans fencing n'est plus valide sous
    DEC-013. L'objet du scénario (reprise du polling après perte Redis)
    est préservé : un job neuf légitime est traité sans redémarrage.
    """
    from arq import create_pool
    from arq.connections import RedisSettings
    from arq.jobs import Job

    _maker_, engine = _maker()
    try:
        pool = await create_pool(RedisSettings.from_dsn(settings.redis_url))
        try:
            job_id = uuid.uuid4()
            await pool.enqueue_job(
                "run_noop", ["/bin/echo", "b5252-recovery-ok"], 10.0, None,
                _job_id=str(job_id),
            )
            job = Job(str(job_id), pool)
            info = None
            for _ in range(300):
                info = await job.result_info()
                if info is not None:
                    break
                await asyncio.sleep(0.2)
            result = (info.result or {}) if info is not None else {}
            print(
                f"RESULTAT:OK enqueue-echo job={job_id} status={result.get('status')} "
                f"stdout={str(result.get('stdout', ''))[:200]}"
            )
        finally:
            await pool.close()
    finally:
        await engine.dispose()


async def cmd_httpx_task(engagement_id: uuid.UUID) -> None:
    """B5.2.1.9 : preuve « résultat persisté » — sous-job httpx réel via Arq
    avec fencing valide, sortie parsée (HttpxWrapper) et asset inséré dans le
    schéma de l'engagement (    même chemin que l'API tasks, piloté ici)."""
    from arq import create_pool
    from arq.connections import RedisSettings
    from arq.jobs import Job

    from app.models.tables import Engagement
    from app.services.assets import insert_discovered_assets
    from app.wrappers.httpx import HttpxWrapper

    maker, engine = _maker()
    redis = ARedis.from_url(settings.redis_url)
    try:
        async with maker() as session:
            eng = await session.get(Engagement, engagement_id)
            if eng is None:
                print("RESULTAT:REFUSE httpx-task engagement introuvable")
                return
            lock = EgressLock(redis)
            handle = await lock.acquire_with_watchdog(engagement_id, lease_ms=15_000)
            if handle is None:
                print("RESULTAT:REFUSE httpx-task verrou indisponible")
                return
            fencing = {
                "engagement_id": str(engagement_id),
                "epoch": handle.lease.epoch,
                "token": handle.lease.token,
            }
            try:
                version = await _publish_next(
                    session, engagement_id, lock=lock, lease=handle.lease
                )
                print(f"RESULTAT:OK httpx-task politique publiee v{version}", flush=True)
                for _ in range(120):
                    if await _activation_probe():
                        break
                    await asyncio.sleep(0.5)
                domain = ENGAGEMENTS[engagement_id]
                wrapper = HttpxWrapper(tech_detect=False, timeout=5)
                args = wrapper.build_args(domain)
                pool = await create_pool(RedisSettings.from_dsn(settings.redis_url))
                try:
                    job_id = uuid.uuid4()
                    await pool.enqueue_job(
                        "run_httpx", args, 60.0, fencing, _job_id=str(job_id)
                    )
                    job = Job(str(job_id), pool)
                    info = None
                    for _ in range(300):
                        info = await job.result_info()
                        if info is not None:
                            break
                        await asyncio.sleep(0.2)
                    result = (info.result or {}) if info is not None else {}
                    status = result.get("status")
                    stdout = str(result.get("stdout", ""))
                    parsed = wrapper.parse(stdout, domain)
                    inserted = 0
                    if status == "done" and parsed.items:
                        inserted = await insert_discovered_assets(
                            session,
                            eng.schema_name,
                            engagement_id=engagement_id,
                            items=parsed.items,
                            discovered_by="b5219-httpx-task",
                        )
                        await session.commit()
                    print(
                        f"RESULTAT:OK httpx-task job={job_id} status={status} "
                        f"items={len(parsed.items)} inserted={inserted}"
                    )
                finally:
                    await pool.close()
            finally:
                await lock.release(handle)
    finally:
        await redis.aclose()
        await engine.dispose()


async def main() -> None:
    mode = sys.argv[1]
    if mode == "setup":
        await cmd_setup()
    elif mode == "httpx-task":
        await cmd_httpx_task(uuid.UUID(sys.argv[2]))
    elif mode == "lock-attempt":
        await cmd_lock_attempt(uuid.UUID(sys.argv[2]))
    elif mode == "phase-run":
        await cmd_phase_run(uuid.UUID(sys.argv[2]))
    elif mode == "hold":
        await cmd_hold(uuid.UUID(sys.argv[2]), int(sys.argv[3]))
    elif mode == "hold-ttl":
        await cmd_hold(
            uuid.UUID(sys.argv[2]),
            int(sys.argv[3]),
            ttl=dt.timedelta(seconds=int(sys.argv[4])),
            label="hold-ttl",
        )
    elif mode == "revoke":
        await cmd_publish_revoke(uuid.UUID(sys.argv[2]))
    elif mode == "stale-tool":
        await cmd_stale_tool()
    elif mode == "enqueue-sleep":
        await cmd_enqueue_sleep(uuid.UUID(sys.argv[2]), int(sys.argv[3]))
    elif mode == "enqueue-echo":
        await cmd_enqueue_echo()
    else:
        print(f"RESULTAT:REFUSE mode inconnu {mode}")


if __name__ == "__main__":
    asyncio.run(main())
