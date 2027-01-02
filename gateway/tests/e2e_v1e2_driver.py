"""Driver du scénario runtime V1-E2, exécuté DANS le conteneur Gateway.

Copié dans /tmp par gateway/tests/runtime_egress_v1e2.py (hôte), qui
orchestre les sondes réseau depuis le conteneur Worker et lit les
accusés du volume partagé côté hôte. Chaque mode affiche des lignes
`RESULTAT:...` consommées par l'orchestrateur.

Aucun secret affiché : les clés ne sont jamais imprimées ni journalisées ;
les empreintes de politique (publiques par construction — vérifiées par
signature côté watcher) sont tronquées à 12 caractères.

Périmètre V1-E2 (P1a.5.3) : cycle de politique Egress de production via
la FABRIQUE de production (`build_egress_policy_cycle`) — aucun hook
injeté à la main : c'est le chemin composition/lifespan qui est démontré.
"""

# ruff: noqa: S603, S607, S110, E501 — argv/chemins contrôlés (conteneur
# gateway), sondes mono-ligne lues mécaniquement par l'orchestrateur hôte,
# libération best-effort du bail de sonde (bail borné, expiration en
# dernier ressort — journalisée par l'orchestrateur).

from __future__ import annotations

import asyncio
import datetime as dt
import json
import os
import pathlib
import sys
import uuid

from redis.asyncio import Redis as ARedis
from sqlalchemy import select

from app.core.config import settings
from app.core.db import make_engine, make_sessionmaker
from app.execution.agent_registry import AgentRegistryService
from app.models.tables import (
    AuditLog,
    EgressPolicyLog,
    Engagement,
    EngagementModule,
    ModuleRegistry,
    PhaseExecution,
    ScopeEntry,
    User,
)
from app.security.egress_lock import LOCK_KEY, EgressLock, EgressLockLostError
from app.security.egress_policy_activation import policy_active_key
from app.security.egress_policy_generator import (
    EgressPolicyGenerationError,
    EgressPolicyGenerator,
    load_approved_osint_sources,
)
from app.security.egress_policy_publisher import (
    EgressPolicyPublicationError,
    EgressPolicyPublisher,
)
from app.services.egress_policy_cycle import build_egress_policy_cycle
from app.services.engagement_schema import provision_engagement_schema

NS = uuid.UUID("65132651-6513-4651-8651-651365136513")
ENG_A = uuid.uuid5(NS, "v1e2-engagement-a")
ENG_B = uuid.uuid5(NS, "v1e2-engagement-b")
ENGAGEMENTS = {ENG_A: "target.test", ENG_B: "other.test"}
DYNAMIC = pathlib.Path("/etc/egress/dynamic")
OSINT_FILES = pathlib.Path("/etc/egress/policy/allowlist-osint.conf")
TTL = dt.timedelta(minutes=15)
# Email de TEST (jetable) : domaine TLD réel acceptée par la validation
# EmailStr de l'API (les domaines réservés .local/.test sont rejetés à
# l'authentification). Aucun email n'est envoyé — identifiant de compte.
RUNTIME_USER_EMAIL = "v1e2-runtime@tegbessou-v1e2.dev"
RUNTIME_USER_PASSWORD = "v1e2-runtime-pw"  # identifiant de TEST jetable


def _schema_name(engagement_id: uuid.UUID) -> str:
    return f"eng_{engagement_id.hex}"


def _maker():
    engine = make_engine()
    return make_sessionmaker(engine), engine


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
            # Utilisateur runtime de TEST pour le parcours Run API (E2E) :
            # lead (lancement + revoke-retry). Identifiant jetable de test.
            from app.security.passwords import hash_password

            runtime_user = await session.scalar(
                select(User).where(User.email == RUNTIME_USER_EMAIL)
            )
            if runtime_user is None:
                runtime_user = User(
                    id=uuid.uuid4(),
                    email=RUNTIME_USER_EMAIL,
                    password_hash=hash_password(RUNTIME_USER_PASSWORD),
                    totp_secret=b"v1e2-runtime-no-mfa",
                    role="lead",
                    is_active=True,
                    created_at=dt.datetime.now(tz=dt.UTC),
                )
                session.add(runtime_user)
            await session.commit()
            print(
                f"RESULTAT:OK setup agents_seed inserted={summary.inserted} "
                f"runtime_user={RUNTIME_USER_EMAIL}"
            )
            for engagement_id, domain in ENGAGEMENTS.items():
                eng = await session.get(Engagement, engagement_id)
                schema = _schema_name(engagement_id)
                if eng is None:
                    eng = Engagement(
                        id=engagement_id,
                        name=f"V1E2-runtime-{domain}",
                        mode="pentest",
                        client="v1e2-runtime",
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
                    print(
                        f"RESULTAT:OK setup engagement {domain} {engagement_id} "
                        f"schema={schema}"
                    )
                else:
                    print(f"RESULTAT:OK setup engagement existant {domain} {engagement_id}")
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


def _publisher_and_key():
    from app.security.egress_policy_generator import private_key_from_settings

    key = private_key_from_settings()
    if key is None:
        raise SystemExit("RESULTAT:REFUSE clé privée Egress absente (fail-closed)")
    publisher = EgressPolicyPublisher(DYNAMIC, public_key=key.public_key())
    return publisher, key


async def _next_version(publisher: EgressPolicyPublisher, engagement_id: uuid.UUID) -> int:
    try:
        current = publisher.load_published(engagement_id)
    except Exception:
        return 1
    return current.policy_version + 1


async def _publish_next(session, engagement_id, *, lock=None, lease=None, revoke=False):
    osint = load_approved_osint_sources(OSINT_FILES)
    publisher, _key = _publisher_and_key()
    generator = EgressPolicyGenerator(session, approved_osint_sources=osint)
    version = await _next_version(publisher, engagement_id)
    from app.execution.agent_task_gate import AgentTaskGate

    gate = AgentTaskGate(session, approved_osint_sources=osint)
    scope_rules = await gate.load_scope_rules(engagement_id)
    if revoke:
        policy = await generator.generate_revocation(
            engagement_id, policy_version=version, ttl=TTL
        )
    else:
        policy = await generator.generate_for_engagement(
            engagement_id, policy_version=version, ttl=TTL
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


async def cmd_cycle_hold(engagement_id: uuid.UUID, hold_seconds: int) -> None:
    """Chaîne complète via la FABRIQUE de production : verrou → cycle
    (génération+signature+publication+accusé+clé informative) → maintien
    → révocation prouvée (accusé) → libération."""
    maker, engine = _maker()
    redis = ARedis.from_url(settings.redis_url)
    try:
        lock = EgressLock(redis)
        cycle = build_egress_policy_cycle(
            sessionmaker=maker, redis=redis, lock=lock
        )
        if cycle is None:
            print(
                "RESULTAT:REFUSE cycle-hold cycle non câblé (provisionnement "
                "incomplet ou mode statique) — fail-closed"
            )
            return
        handle = await lock.acquire_with_watchdog(engagement_id, lease_ms=15_000)
        if handle is None:
            print(f"RESULTAT:REFUSE cycle-hold engagement={engagement_id} verrou indisponible")
            return
        try:
            activation = await cycle.activate(engagement_id, handle.lease)
            # R1-B2 (V1-E2-R1) : l'epoch du bail est publié pour que l'hôte
            # recroupe l'epoch porté par l'accusé watcher avec le bail courant.
            print(
                f"RESULTAT:OK cycle-activate engagement={engagement_id} "
                f"version={activation.policy.policy_version} "
                f"hash={activation.policy.content_hash[:12]} "
                f"policy_id={activation.policy.policy_id} "
                f"epoch={handle.lease.epoch}",
                flush=True,
            )
            # Maintien : l'hôte vérifie accuse + service + clé informative
            # pendant cette fenêtre (révocation ultérieure par le même cycle).
            await asyncio.sleep(hold_seconds)
            result = await cycle.revoke(engagement_id, handle.lease)
            print(
                f"RESULTAT:{'OK' if result.confirmed else 'REFUSE'} cycle-revoke "
                f"confirmed={result.confirmed} version={result.policy_version} "
                f"reason={result.reason}",
                flush=True,
            )
        finally:
            await lock.release(handle)
            print("RESULTAT:OK cycle-hold bail libéré", flush=True)
    finally:
        await redis.aclose()
        await engine.dispose()


async def cmd_net_task(engagement_id: uuid.UUID) -> None:
    """Tâche réseau fencée AVEC contexte de politique (sonde worker §9.4) :
    cycle activé → httpx réel vers la cible autorisée via le sas, avec
    fencing + contexte stampés → done attendu (preuve du parcours complet
    Gateway-cycle → Arq → Worker → sas)."""
    from arq import create_pool
    from arq.connections import RedisSettings
    from arq.jobs import Job

    maker, engine = _maker()
    redis = ARedis.from_url(settings.redis_url)
    try:
        lock = EgressLock(redis)
        cycle = build_egress_policy_cycle(sessionmaker=maker, redis=redis, lock=lock)
        if cycle is None:
            print("RESULTAT:REFUSE net-task cycle non câblé (fail-closed)")
            return
        handle = await lock.acquire_with_watchdog(engagement_id, lease_ms=15_000)
        if handle is None:
            print("RESULTAT:REFUSE net-task verrou indisponible")
            return
        try:
            activation = await cycle.activate(engagement_id, handle.lease)
            context = activation.policy_context
            context["epoch"] = handle.lease.epoch
            print(
                f"RESULTAT:OK net-task activée version={activation.policy.policy_version} "
                f"hash={activation.policy.content_hash[:12]}",
                flush=True,
            )
            domain = ENGAGEMENTS[engagement_id]
            from app.wrappers.httpx import HttpxWrapper

            wrapper = HttpxWrapper(tech_detect=False, timeout=5)
            args = wrapper.build_args(domain)
            pool = await create_pool(RedisSettings.from_dsn(settings.redis_url))
            try:
                job_id = uuid.uuid4()
                await pool.enqueue_job(
                    "run_httpx",
                    args,
                    60.0,
                    {
                        "engagement_id": str(engagement_id),
                        "epoch": handle.lease.epoch,
                        "token": handle.lease.token,
                    },
                    context,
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
                status = result.get("status")
                stdout = str(result.get("stdout", ""))
                # Contrat B5.2.1.9 : la preuve de service est la sortie
                # PARSÉE par le wrapper (httpx -json ne porte pas le corps
                # de réponse) — items>0 = la cible a réellement répondu via
                # le sas ; une détection de déni du sas est un refus.
                parsed = wrapper.parse(stdout, domain)
                served = len(parsed.items) > 0
                print(
                    f"RESULTAT:{'OK' if status == 'done' and served else 'REFUSE'} "
                    f"net-task job={job_id} status={status} items={len(parsed.items)} "
                    f"error={str(result.get('error'))[:120]}"
                )
            finally:
                await pool.close()
            revoke_result = await cycle.revoke(engagement_id, handle.lease)
            print(f"RESULTAT:OK net-task revoke confirmed={revoke_result.confirmed}")
        finally:
            await lock.release(handle)
    finally:
        await redis.aclose()
        await engine.dispose()


async def cmd_policy_probe_negative() -> None:
    """Sondes worker négatives (§9.4) : job réseau fencé porteur de
    contexte politique, clé informative absente puis incohérente — les
    deux cas doivent être REFUSÉS avant tout processus."""
    from arq import create_pool
    from arq.connections import RedisSettings
    from arq.jobs import Job

    maker, engine = _maker()
    redis = ARedis.from_url(settings.redis_url)
    try:
        lock = EgressLock(redis)
        handle = await lock.acquire(ENG_A, lease_ms=10_000)
        if handle is None:
            print("RESULTAT:REFUSE policy-probe verrou indisponible")
            return
        fencing = {
            "engagement_id": str(ENG_A),
            "epoch": handle.lease.epoch,
            "token": handle.lease.token,
        }
        context = {
            "engagement_id": str(ENG_A),
            "policy_version": 1,
            "content_hash": "v1e2-negative-hash",
        }
        pool = await create_pool(RedisSettings.from_dsn(settings.redis_url))
        try:
            # Cas 1 : clé informative absente (activation non confirmée).
            await redis.delete(policy_active_key(str(ENG_A)))
            job_id = uuid.uuid4()
            await pool.enqueue_job(
                "run_tool", ["/bin/echo", "V1E2-SHOULD-NOT-RUN"], 15.0,
                fencing, context, _job_id=str(job_id),
            )
            job = Job(str(job_id), pool)
            info = None
            for _ in range(100):
                info = await job.result_info()
                if info is not None:
                    break
                await asyncio.sleep(0.2)
            result = (info.result or {}) if info is not None else {}
            err1 = str(result.get("error") or "")
            ok1 = (
                result.get("status") == "failed"
                and "policy_activation_unconfirmed" in err1
                and result.get("stdout") == ""
            )
            # Cas 2 : clé informative incohérente (autre version).
            import json as _json

            await redis.set(
                policy_active_key(str(ENG_A)),
                _json.dumps(
                    {
                        "engagement_id": str(ENG_A),
                        "policy_version": 99,
                        "content_hash": "v1e2-negative-hash",
                        "epoch": handle.lease.epoch,
                    }
                ),
                ex=60,
            )
            job_id2 = uuid.uuid4()
            await pool.enqueue_job(
                "run_tool", ["/bin/echo", "V1E2-SHOULD-NOT-RUN"], 15.0,
                fencing, context, _job_id=str(job_id2),
            )
            job2 = Job(str(job_id2), pool)
            info2 = None
            for _ in range(100):
                info2 = await job2.result_info()
                if info2 is not None:
                    break
                await asyncio.sleep(0.2)
            result2 = (info2.result or {}) if info2 is not None else {}
            err2 = str(result2.get("error") or "")
            ok2 = (
                result2.get("status") == "failed"
                and "policy_context_mismatch" in err2
                and result2.get("stdout") == ""
            )
            await redis.delete(policy_active_key(str(ENG_A)))
            print(
                f"RESULTAT:{'OK' if ok1 and ok2 else 'REFUSE'} policy-probe "
                f"unconfirmed={ok1} mismatch={ok2} "
                f"err1={err1[:80]} err2={err2[:80]}"
            )
        finally:
            await pool.close()
    finally:
        # Le bail de la sonde négative est toujours libéré (pas de fuite
        # séquentielle vers le scénario suivant).
        if handle is not None:
            try:
                await lock.release(handle)
            except Exception:  # noqa: BLE001 — best-effort, bail borné
                pass
        await redis.aclose()
        await engine.dispose()


async def cmd_stale_republish(engagement_id: uuid.UUID) -> None:
    """Ancien détenteur tentant de republier (token périmé) : le bail est
    acqui, libéré, puis une publication est tentée avec l'ANCIEN bail —
    le fencing doit la refuser (DEC-010 anti-rejeu du propriétaire)."""
    maker, engine = _maker()
    redis = ARedis.from_url(settings.redis_url)
    try:
        lock = EgressLock(redis)
        handle = await lock.acquire(engagement_id, lease_ms=10_000)
        if handle is None:
            print("RESULTAT:REFUSE stale-republish verrou indisponible")
            return
        stale_lease = handle.lease
        await lock.release(handle)
        try:
            async with maker() as session:
                version = await _publish_next(
                    session, engagement_id, lock=lock, lease=stale_lease
                )
            print(
                f"RESULTAT:REFUSE stale-republish publication ACCEPTÉE avec "
                f"ancien bail v{version} — FOIRE AU FEU"
            )
        except (EgressPolicyPublicationError, EgressPolicyGenerationError) as exc:
            print(f"RESULTAT:OK stale-republish refusée : {str(exc)[:160]}")
    finally:
        await redis.aclose()
        await engine.dispose()


async def cmd_epoch_negative(engagement_id: uuid.UUID) -> None:
    """R1-B2 (V1-E2-R1) — refus fail-closed d'une finalisation non ancrée au
    fencing courant.

    Exerce la VRAIE logique de la Gateway (`_activation_fencing_rejection`,
    chemin de finalisation d'activation) sur un bail réel : un accusé dont
    l'epoch ne correspond pas au bail (autre autorité / epoch erroné / epoch
    invalide) doit être refusé. Un accusé de l'epoch courant avec bail vivant
    doit, lui, être accepté (contrôle positif de non-régression).
    """
    maker, engine = _maker()
    redis = ARedis.from_url(settings.redis_url)
    try:
        lock = EgressLock(redis)
        cycle = build_egress_policy_cycle(sessionmaker=maker, redis=redis, lock=lock)
        if cycle is None:
            print("RESULTAT:REFUSE epoch-negative cycle non câblé (fail-closed)")
            return
        handle = await lock.acquire(engagement_id, lease_ms=10_000)
        if handle is None:
            print("RESULTAT:REFUSE epoch-negative verrou indisponible")
            return
        try:
            lease = handle.lease
            # (1) accusé d'une AUTRE autorité (epoch différent) : refus.
            other = await cycle._activation_fencing_rejection(
                {"fencing_epoch": lease.epoch + 1000, "outcome": "activated"}, lease
            )
            # (2) accusé epoch invalide/absent : refus.
            invalid = await cycle._activation_fencing_rejection(
                {"fencing_epoch": None, "outcome": "activated"}, lease
            )
            # (3) accusé de l'epoch courant, bail vivant : accepté (None).
            current = await cycle._activation_fencing_rejection(
                {"fencing_epoch": lease.epoch, "outcome": "activated"}, lease
            )
            ok = other is not None and invalid is not None and current is None
            print(
                f"RESULTAT:{'OK' if ok else 'REFUSE'} epoch-negative "
                f"autre_epoch_refusé={other is not None} "
                f"epoch_invalide_refusé={invalid is not None} "
                f"epoch_courant_accepté={current is None} "
                f"epoch_bail={lease.epoch}"
            )
        finally:
            await lock.release(handle)
    finally:
        await redis.aclose()
        await engine.dispose()


async def cmd_revoke_lease_replaced(engagement_id: uuid.UUID) -> None:
    """R2-A (V1-E2-R2) — bail remplacé PENDANT l'attente de l'accusé de révocation.

    Chaîne réelle : activation complète (accusé watcher réel), puis
    `cycle.revoke` dont l'attente d'accusé est interceptée juste avant
    consommation : le bail de A expire et un successeur (nouvel epoch)
    prend le verrou. La finalisation administrative par A doit être
    REFUSÉE (R2-A) : `confirmed=False`, `revoked_at` PG toujours NULL,
    clé informative de A préservée (non supprimée par l'ancien détenteur).
    Le deny dataplane, lui, est effectif (accusé réel obtenu).
    """
    maker, engine = _maker()
    redis = ARedis.from_url(settings.redis_url)
    successor = None
    try:
        lock = EgressLock(redis)
        cycle = build_egress_policy_cycle(sessionmaker=maker, redis=redis, lock=lock)
        if cycle is None:
            print("RESULTAT:REFUSE revoke-lease-replaced cycle non câblé (fail-closed)")
            return
        handle = await lock.acquire_with_watchdog(engagement_id, lease_ms=15_000)
        if handle is None:
            print("RESULTAT:REFUSE revoke-lease-replaced verrou indisponible")
            return
        try:
            activation = await cycle.activate(engagement_id, handle.lease)
            original_wait = cycle._wait_deactivation_receipt

            async def wait_then_replace(*args, **kwargs):
                nonlocal successor
                receipt = await original_wait(*args, **kwargs)
                if receipt is not None:
                    await redis.delete(LOCK_KEY)  # expiration du bail de A
                    successor = await lock.acquire(engagement_id, lease_ms=15_000)
                return receipt

            cycle._wait_deactivation_receipt = wait_then_replace
            result = await cycle.revoke(
                engagement_id, handle.lease, active_policy=activation.policy
            )
            async with maker() as session:
                row = await session.scalar(
                    select(EgressPolicyLog).where(
                        EgressPolicyLog.engagement_id == engagement_id,
                        EgressPolicyLog.policy_version == result.policy_version,
                    )
                )
                pg_null = row is not None and row.revoked_at is None
            info_raw = await redis.get(policy_active_key(str(engagement_id)))
            info_epoch = None
            if info_raw is not None:
                text = info_raw.decode() if isinstance(info_raw, bytes) else str(info_raw)
                info_epoch = json.loads(text).get("epoch")
            ok = (
                successor is not None
                and successor.lease.epoch != handle.lease.epoch
                and not result.confirmed
                and pg_null
                and info_epoch == handle.lease.epoch
            )
            print(
                f"RESULTAT:{'OK' if ok else 'REFUSE'} revoke-lease-replaced "
                f"confirmed={result.confirmed} epoch_old={handle.lease.epoch} "
                f"epoch_new={successor.lease.epoch if successor else '-'} "
                f"info_epoch={info_epoch} pg_revoked_at_null={pg_null} "
                f"reason={result.reason[:120]}"
            )
        finally:
            if successor is not None:
                await lock.release(successor)
            await lock.release(handle)
    finally:
        await redis.aclose()
        await engine.dispose()


async def cmd_epoch_tamper(engagement_id: uuid.UUID) -> None:
    """R2-B (V1-E2-R2) — altération contrôlée de `fencing_epoch` dans le document publié.

    Le driver (conteneur Gateway, seul écrivain du volume) publie MANUELLEMENT
    une politique signée SANS epoch (écriture directe du document, aucun
    publisher) : le watcher réel doit la REJETER (accusé `rejected`, jamais
    `activated`). L'epoch est ensuite restauré à l'epoch du bail courant dans
    le même document : le watcher doit alors activer et émettre l'accusé
    portant exactement cet epoch. Nettoyage par révocation du cycle réel.
    """
    maker, engine = _maker()
    redis = ARedis.from_url(settings.redis_url)
    try:
        lock = EgressLock(redis)
        cycle = build_egress_policy_cycle(sessionmaker=maker, redis=redis, lock=lock)
        if cycle is None:
            print("RESULTAT:REFUSE epoch-tamper cycle non câblé (fail-closed)")
            return
        handle = await lock.acquire(engagement_id, lease_ms=60_000)
        if handle is None:
            print("RESULTAT:REFUSE epoch-tamper verrou indisponible")
            return
        try:
            osint = load_approved_osint_sources(OSINT_FILES)
            async with maker() as session:
                generator = EgressPolicyGenerator(session, approved_osint_sources=osint)
                policy = await generator.generate_for_engagement(engagement_id, ttl=TTL)
                await session.commit()
            version = policy.policy_version
            eng_dir = DYNAMIC / str(engagement_id)
            eng_dir.mkdir(parents=True, exist_ok=True)
            doc_path = eng_dir / f"v{version}.yaml"
            doc = json.loads(policy.model_dump_json())
            assert doc.get("fencing_epoch") is None
            tmp_doc = eng_dir / f".v{version}.tamper.tmp"
            tmp_doc.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp_doc, doc_path)
            tmp_link = eng_dir / ".current.tamper.tmp"
            if tmp_link.exists() or tmp_link.is_symlink():
                tmp_link.unlink()
            os.symlink(f"v{version}.yaml", tmp_link)
            os.replace(tmp_link, eng_dir / "current")
            await asyncio.sleep(7)
            receipts_dir = pathlib.Path(settings.egress_receipts_dir)
            activated_path = receipts_dir / f"receipt-{engagement_id}-v{version}-activated.json"
            rejected_path = receipts_dir / f"receipt-{engagement_id}-v{version}-rejected.json"
            phase1_no_positive = not activated_path.exists() and rejected_path.exists()
            # Restauration de l'ancre (epoch du bail courant) dans le document.
            doc["fencing_epoch"] = handle.lease.epoch
            tmp_doc.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp_doc, doc_path)
            phase2_ok = False
            receipt_epoch = None
            for _ in range(60):
                if activated_path.exists():
                    receipt_epoch = json.loads(
                        activated_path.read_text(encoding="utf-8")
                    ).get("fencing_epoch")
                    phase2_ok = receipt_epoch == handle.lease.epoch
                    break
                await asyncio.sleep(1)
            revoke_result = await cycle.revoke(engagement_id, handle.lease)
            ok = phase1_no_positive and phase2_ok and revoke_result.confirmed
            print(
                f"RESULTAT:{'OK' if ok else 'REFUSE'} epoch-tamper "
                f"phase1_sans_epoch_rejeté={phase1_no_positive} "
                f"phase2_restauré_activé={phase2_ok} receipt_epoch={receipt_epoch} "
                f"epoch_bail={handle.lease.epoch} revoke_confirmed={revoke_result.confirmed}"
            )
        finally:
            await lock.release(handle)
    finally:
        await redis.aclose()
        await engine.dispose()


async def cmd_revoke_postcommit_takeover(engagement_id: uuid.UUID) -> None:
    """R3 — scénario critique A/B post-commit (runtime Docker réel).

    A détient le bail (epoch N), active, puis révoque : le watcher réel
    applique le deny et émet l'accusé, A COMMITTE provisoirement, puis —
    exactement à la revérification post-commit — A perd son bail. B prend
    le contrôle (epoch N+1) et réalise les opérations légitimes complètes
    (activate + revoke définitifs : il écrit `revoked_at`/`deactivated_at`
    sur SA ligne et `confirmed` stampé B sur le run). A reprend alors et
    tente sa confirmation : elle doit être refusée, la compensation de A
    limitée à SA ligne journal, et l'état de B intégralement intact.
    PG, Redis, watcher, publisher et dataplane réels du compose.
    """
    maker, engine = _maker()
    redis = ARedis.from_url(settings.redis_url)
    successor = None
    try:
        lock = EgressLock(redis)
        cycle = build_egress_policy_cycle(sessionmaker=maker, redis=redis, lock=lock)
        if cycle is None:
            print("RESULTAT:REFUSE revoke-postcommit-takeover cycle non câblé (fail-closed)")
            return
        handle_a = await lock.acquire_with_watchdog(engagement_id, lease_ms=30_000)
        if handle_a is None:
            print("RESULTAT:REFUSE revoke-postcommit-takeover verrou indisponible")
            return
        # Run réel stampé A (comme create_run).
        async with maker() as session:
            run = PhaseExecution(
                engagement_id=engagement_id,
                phase="recon",
                status="running",
                revocation_state="pending",
                egress_epoch=handle_a.lease.epoch,
                egress_token=handle_a.lease.token,
            )
            session.add(run)
            await session.commit()
            run_id = run.id
        activation_a = await cycle.activate(engagement_id, handle_a.lease, run_id=run_id)

        real_lock = lock
        gate: dict = {"calls": 0, "triggered": False}

        class GateLock:
            async def assert_current(self, lease) -> None:
                gate["calls"] += 1
                if gate["calls"] >= 5 and not gate["triggered"]:
                    gate["triggered"] = True
                    # État provisoire de A, lu en base à cet instant précis.
                    async with maker() as session:
                        run_now = await session.get(PhaseExecution, run_id)
                        gate["prov_state"] = run_now.revocation_state if run_now else None
                        gate["prov_epoch"] = run_now.egress_epoch if run_now else None
                    # B : expiration de A, acquisition et cycle complet réel.
                    await redis.delete(LOCK_KEY)
                    gate["b_handle"] = await real_lock.acquire(
                        engagement_id, lease_ms=30_000
                    )
                    b_activation = await cycle.activate(
                        engagement_id, gate["b_handle"].lease, run_id=run_id
                    )
                    gate["b_activation"] = b_activation
                    info_raw = await redis.get(policy_active_key(str(engagement_id)))
                    if info_raw is not None:
                        text = info_raw.decode() if isinstance(info_raw, bytes) else str(info_raw)
                        gate["info_epoch_after_b_activate"] = json.loads(text).get("epoch")
                    gate["b_revoke"] = await cycle.revoke(
                        engagement_id, gate["b_handle"].lease, run_id=run_id,
                        active_policy=b_activation.policy,
                    )
                    raise EgressLockLostError("bail de A remplacé (scénario R3 runtime)")
                await real_lock.assert_current(lease)

        cycle._lock = GateLock()
        result = await cycle.revoke(
            engagement_id, handle_a.lease, run_id=run_id,
            active_policy=activation_a.policy,
        )
        cycle._lock = real_lock
        successor = gate.get("b_handle")
        b_revoke = gate.get("b_revoke")
        async with maker() as session:
            log_a = await session.scalar(
                select(EgressPolicyLog).where(
                    EgressPolicyLog.engagement_id == engagement_id,
                    EgressPolicyLog.policy_version == result.policy_version,
                )
            )
            log_b = None
            if b_revoke is not None:
                log_b = await session.scalar(
                    select(EgressPolicyLog).where(
                        EgressPolicyLog.engagement_id == engagement_id,
                        EgressPolicyLog.policy_version == b_revoke.policy_version,
                    )
                )
            run_final = await session.get(PhaseExecution, run_id)
            definitive_a = await session.scalar(
                select(AuditLog).where(
                    AuditLog.action == "egress.policy.revoked",
                    AuditLog.target == str(result.policy_id),
                )
            )
            comp_failed = (
                await session.scalars(
                    select(AuditLog).where(
                        AuditLog.action == "egress.policy.revocation_failed",
                        AuditLog.engagement_id == engagement_id,
                    )
                )
            ).all()
        comp_params = [
            (r.params_json or {})
            for r in comp_failed
            if (r.params_json or {}).get("stage") == "post_commit_compensation"
            and (r.params_json or {}).get("operation_id") == str(result.policy_id)
        ]
        ok = (
            gate["triggered"]
            and successor is not None
            and successor.lease.epoch != handle_a.lease.epoch
            and gate.get("prov_state") == "pending"
            and gate.get("prov_epoch") == handle_a.lease.epoch
            and gate.get("info_epoch_after_b_activate") == successor.lease.epoch
            and not result.confirmed
            and b_revoke is not None
            and b_revoke.confirmed
            and log_a is not None and log_a.revoked_at is None
            and log_a.deactivated_at is None
            and log_b is not None and log_b.revoked_at is not None
            and log_b.deactivated_at is not None
            and run_final is not None
            and run_final.revocation_state == "confirmed"
            and run_final.egress_epoch == successor.lease.epoch
            and run_final.egress_token == successor.lease.token
            and definitive_a is None
            and comp_params
            and comp_params[-1].get("log_compensated") is True
            and comp_params[-1].get("run_compensated") is False
        )
        print(
            f"RESULTAT:{'OK' if ok else 'REFUSE'} revoke-postcommit-takeover "
            f"epoch_a={handle_a.lease.epoch} epoch_b={successor.lease.epoch if successor else '-'} "
            f"prov_state={gate.get('prov_state')} a_confirmed={result.confirmed} "
            f"b_confirmed={b_revoke.confirmed if b_revoke else '-'} "
            f"a_log_null={log_a is not None and log_a.revoked_at is None} "
            f"b_log_set={log_b is not None and log_b.revoked_at is not None} "
            f"run_state={run_final.revocation_state if run_final else '-'} "
            f"run_epoch={run_final.egress_epoch if run_final else '-'} "
            f"comp={comp_params[-1].get('compensation_result') if comp_params else 'absent'}"
        )
        # Solde du run de test (comme le PhaseRunner réel) : le slot actif
        # (engagement, phase) est libéré pour les scénarios suivants.
        async with maker() as session:
            run_final = await session.get(PhaseExecution, run_id)
            if run_final is not None:
                run_final.status = "failed"
                run_final.error = "scénario runtime R3 — run de test soldé"
                run_final.completed_at = dt.datetime.now(tz=dt.UTC)
                await session.commit()
        if successor is not None:
            await lock.release(successor)
        await lock.release(handle_a)
    finally:
        await redis.aclose()
        await engine.dispose()


async def main() -> None:
    mode = sys.argv[1]
    if mode == "setup":
        await cmd_setup()
    elif mode == "cycle-hold":
        await cmd_cycle_hold(uuid.UUID(sys.argv[2]), int(sys.argv[3]))
    elif mode == "net-task":
        await cmd_net_task(uuid.UUID(sys.argv[2]))
    elif mode == "policy-probe-negative":
        await cmd_policy_probe_negative()
    elif mode == "stale-republish":
        await cmd_stale_republish(uuid.UUID(sys.argv[2]))
    elif mode == "epoch-negative":
        await cmd_epoch_negative(uuid.UUID(sys.argv[2]))
    elif mode == "revoke-lease-replaced":
        await cmd_revoke_lease_replaced(uuid.UUID(sys.argv[2]))
    elif mode == "revoke-postcommit-takeover":
        await cmd_revoke_postcommit_takeover(uuid.UUID(sys.argv[2]))
    elif mode == "epoch-tamper":
        await cmd_epoch_tamper(uuid.UUID(sys.argv[2]))
    else:
        print(f"RESULTAT:REFUSE mode inconnu {mode}")


if __name__ == "__main__":
    asyncio.run(main())
