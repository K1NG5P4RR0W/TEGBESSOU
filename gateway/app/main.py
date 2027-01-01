"""TEGBESSOU API Gateway — B0.3 (auth + RBAC).

/health       : liveness.
/health/ready : readiness (PostgreSQL + Redis).
/auth/*, /users : authentification et gestion des comptes.
"""

import asyncio
import logging
import os
import signal
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Response
from sqlalchemy import text

from app.api.admin import router as admin_router
from app.api.auth import router as auth_router
from app.api.engagements import router as engagements_router
from app.api.runs import egress_router as runs_egress_router
from app.api.runs import router as runs_router
from app.api.tasks import router as tasks_router
from app.api.users import router as users_router
from app.core.arq_pool import make_arq_pool
from app.core.config import settings
from app.core.control_lock import GatewayControlLock
from app.core.db import make_engine, make_sessionmaker
from app.core.redis_client import make_redis
from app.execution.composition import RunDriverFactory, make_run_adapter
from app.security.audit import append_audit
from app.security.egress_lock import EgressLock
from app.services.egress_policy_cycle import build_egress_policy_cycle

logger = logging.getLogger(__name__)


def _default_fail_closed_stop() -> None:
    """Arrêt effectif du processus sur perte du bail de contrôle (S5).

    Le moniteur du `GatewayControlLock` a déjà, avant ce rappel : posé
    `lost` (toute opération sensible gardée par `assert_held` est refusée),
    audité `gateway.control_lock.lost`, invoqué `on_loss` (annulation des
    tâches de pilotage en cours). Reste l'arrêt effectif : SIGTERM au
    processus courant, que le serveur ASGI (uvicorn) traduit en shutdown
    gracieux — le `finally` du lifespan annule les drivers, ferme les
    ressources puis libère le bail si et seulement si l'autorité n'est pas
    déjà perdue. Sans handler installé (processus non supervisé par un
    serveur), SIGTERM termine le processus par défaut : l'arrêt est
    effectif dans tous les cas, jamais un simple changement d'état.
    """
    logger.critical(
        "perte du bail de contrôle Gateway — arrêt fail-closed du processus (SIGTERM)"
    )
    os.kill(os.getpid(), signal.SIGTERM)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    engine = make_engine()
    app.state.engine = engine
    app.state.sessionmaker = make_sessionmaker(engine)
    app.state.redis = make_redis()
    app.state.arq_pool = make_arq_pool()
    sessionmaker = app.state.sessionmaker

    async def _audit_control_event(action: str, params: dict[str, Any]) -> None:
        try:
            async with sessionmaker() as session:
                await append_audit(session, action=action, params=params)
                await session.commit()
        except Exception:  # noqa: BLE001 — audit best-effort, jamais bloquant
            logger.warning("audit du bail de contrôle échoué (%s)", action, exc_info=True)

    def _on_control_loss() -> None:
        # Perte d'autorité : les tâches de pilotage en cours sont annulées
        # immédiatement (leurs gates `assert_held` refuseraient de toute
        # façon tout nouvel effet). L'arrêt effectif du processus suit via
        # `fail_closed_stop`.
        logger.critical("bail de contrôle perdu — annulation des tâches de pilotage")
        tasks = getattr(app.state, "run_tasks", None)
        if isinstance(tasks, dict):
            for task in list(tasks.values()):
                if not task.done():
                    task.cancel()

    # --- Autorité exclusive de la Gateway (P1a.5.2-S5, D-10) ---
    # Acquisition du bail PostgreSQL AVANT toute exposition opérationnelle
    # (avant le `yield`, donc avant que le serveur n'accepte la moindre
    # requête) et avant la composition du parcours d'exécution. Connexion
    # dédiée asyncpg portée par le bail, jamais partagée avec le pool
    # SQLAlchemy applicatif ci-dessus. Échec (verrou détenu par une autre
    # instance ou PostgreSQL indisponible) : démarrage refusé, rien
    # d'exposé. Désactivation explicite (`GATEWAY_CONTROL_LOCK_REQUIRED=
    # false`, mode test des fixtures sans PostgreSQL) : `control_lock=None`
    # journalisé — jamais en production. Une fabrique injectée dans
    # `app.state` (tests d'intégration lifespan) remplace la construction
    # depuis les réglages.
    control_lock: GatewayControlLock | None = None
    lock_factory = getattr(app.state, "control_lock_factory", None)
    if lock_factory is not None or settings.gateway_control_lock_required:
        if lock_factory is not None:
            control_lock = lock_factory(
                audit=_audit_control_event,
                on_loss=_on_control_loss,
                fail_closed_stop=_default_fail_closed_stop,
            )
        else:
            control_lock = GatewayControlLock.from_settings(
                audit=_audit_control_event,
                on_loss=_on_control_loss,
                fail_closed_stop=_default_fail_closed_stop,
            )
        try:
            await control_lock.acquire()
        except BaseException:
            await app.state.arq_pool.aclose()
            await app.state.redis.aclose()
            await engine.dispose()
            raise
        app.state.control_lock = control_lock
        logger.info("bail de contrôle Gateway acquis — instance unique active")
    else:
        app.state.control_lock = None
        logger.warning(
            "bail de contrôle Gateway DÉSACTIVÉ (GATEWAY_CONTROL_LOCK_REQUIRED=false) "
            "— mode test sans PostgreSQL uniquement"
        )

    # --- Composition du parcours d'exécution (P1a.5.2-S4, §S4.4) ---
    # Une seule instance partagée par processus pour le verrou Egress et
    # l'adaptateur Arq ; le RunDriver/PhaseRunner sont construits par run
    # (session dédiée + bail pré-acquis de la Run API). L'audit des
    # événements de verrou passe par une session dédiée courte — un échec
    # d'audit ne casse jamais le verrou lui-même (best-effort journalisé).
    # Le `GatewayControlLock` acquis ci-dessus est transmis à la fabrique :
    # chaque PhaseRunner de production vérifie l'autorité avant
    # persistance/enqueue (S5, §7.4).

    async def _audit_lock_event(event: str, engagement_id: uuid.UUID, epoch: int) -> None:
        try:
            async with sessionmaker() as session:
                await append_audit(
                    session, action=event, engagement_id=engagement_id, params={"epoch": epoch}
                )
                await session.commit()
        except Exception:  # noqa: BLE001
            logger.warning("audit du verrou Egress échoué (%s)", event, exc_info=True)

    app.state.egress_lock = EgressLock(app.state.redis, on_event=_audit_lock_event)
    app.state.run_adapter = make_run_adapter()
    # Cycle Egress de production (P1a.5.3 / V1-E2) : câblé UNIQUEMENT en
    # mode dynamique explicitement déclaré et provisionné (clé privée,
    # volumes politiques/accusés, sources OSINT). `None` ailleurs :
    # comportement historique, garde S4.1/S5 R1 intacte. L'instance est
    # partagée par processus (une seule, jamais recréée par requête).
    app.state.egress_cycle = build_egress_policy_cycle(
        sessionmaker=sessionmaker,
        redis=app.state.redis,
        lock=app.state.egress_lock,
    )
    app.state.run_driver_factory = RunDriverFactory(
        sessionmaker,
        app.state.run_adapter,
        egress_lock=app.state.egress_lock,
        control_lock=control_lock,
        egress_cycle=app.state.egress_cycle,
    )
    # Baux Egress rétenu pour incident de révocation (A4 §10.3) : watchdog
    # vivant, récupération contrôlée via revoke-retry (opérateur) ou
    # réconciliateur (P1a.5.4). Jamais de libération sans preuve.
    app.state.retained_egress_leases = {}
    app.state.run_tasks = {}
    try:
        yield
    finally:
        # Shutdown ordonné (S5) : (1) plus aucune acceptation — le serveur
        # a déjà cessé de servir dès la sortie du `yield`, et le bail perdu
        # a annulé les tâches via `on_loss` ; (2) arrêt propre des tâches
        # applicatives (annulation + attente de leur fin) ; (3) libération
        # du bail uniquement si l'autorité n'est pas déjà perdue (`stop()`
        # ne tente aucun unlock sur une connexion morte — la session
        # PostgreSQL relâche alors le verrou d'elle-même) ; (4) fermeture
        # des ressources.
        tasks = list(app.state.run_tasks.values())
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        await app.state.run_adapter.close()
        await app.state.arq_pool.aclose()
        await app.state.redis.aclose()
        if control_lock is not None:
            await control_lock.stop()
        await engine.dispose()


app = FastAPI(title="TEGBESSOU API Gateway", version="0.3.0", lifespan=lifespan)
app.include_router(auth_router)
app.include_router(users_router)
app.include_router(admin_router)
app.include_router(engagements_router)
app.include_router(tasks_router)
app.include_router(runs_router)
app.include_router(runs_egress_router)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "gateway"}


@app.get("/health/ready")
async def ready(response: Response) -> dict[str, Any]:
    db_ok = False
    redis_ok = False
    try:
        async with app.state.sessionmaker() as session:
            await session.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False
    try:
        redis_ok = bool(await app.state.redis.ping())
    except Exception:
        redis_ok = False
    # S5 : une Gateway qui a perdu son bail de contrôle n'est jamais prête
    # (elle est en cours d'arrêt fail-closed). Endpoint purement déclaratif :
    # l'arrêt ne dépend pas de lui.
    lock = getattr(app.state, "control_lock", None)
    # None explicite = mode test sans bail (lifespan tourné avec
    # GATEWAY_CONTROL_LOCK_REQUIRED=false) : pas de fait déclaratif.
    control_lock_ok = lock.is_held() if lock is not None else None
    is_ready = db_ok and redis_ok and control_lock_ok is not False
    if not is_ready:
        response.status_code = 503
    return {
        "status": "ready" if is_ready else "not_ready",
        "db": db_ok,
        "redis": redis_ok,
        "control_lock": control_lock_ok,
    }
