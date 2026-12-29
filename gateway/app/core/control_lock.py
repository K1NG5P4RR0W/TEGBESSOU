"""Bail de contrôle PostgreSQL de l'instance Gateway (arbitrage D-10).

Conception de référence : `docs/P1A_5_0_CONCEPTION_PARCOURS_PHASE_RUNNER.md`
(révision P1a.5.0.3) §7.3, §7.4, §8, §15.0, §16 (P1a.5.2), §17.5 (Q-01).

Rôle : garantir qu'**une seule** instance Gateway exerce l'autorité de pilotage
en v1 (RunDriver, réconciliateur, watchdogs, publication/révocation, acceptation
des runs). Mécanisme : verrou consultatif PostgreSQL **de session**
(``pg_try_advisory_lock``) porté par une **connexion dédiée**, volontairement
distincte du pool applicatif (``core/db.py`` : ``make_engine``/``make_sessionmaker``).

Distinction normative des trois entités (correction C2/P1a.5.0.3, §7.4) — à ne
jamais confondre :

1. la **connexion dédiée** qui détient le verrou advisory de session : elle porte
   l'autorité de pilotage ;
2. les **autres connexions du pool applicatif** : indépendantes de la connexion
   dédiée ; leurs écritures métier **réussissent** même après la perte de la
   connexion de contrôle ;
3. les **opérations métier/persistantes** exécutées via le pool : une écriture
   réussie via une autre connexion du pool **ne constitue pas** une preuve de
   détention du verrou.

Deux exigences dérivées (§7.4) :

- (a) une écriture via une autre connexion du pool n'est pas une preuve de
  détention ;
- (b) toute opération sensible nécessitant l'autorité de la Gateway doit être
  protégée par une **vérification effective** de cette autorité
  (``assert_held``/``verify_held``) avant d'engager son effet. Cette vérification
  laisse une **fenêtre résiduelle** entre le contrôle et l'effet, qu'une simple
  vérification préalable **n'élimine pas** (Q-01, §17.5 — fencing Gateway distinct
  non arbitré, non introduit ici).

Comportement (D-10/C4, §7.3–7.4) :

- acquisition au démarrage, **avant** tout composant de pilotage ; une seconde
  instance (verrou déjà détenu) est **refusée** (``GatewayInstanceRefused`` +
  audit ``gateway.instance.refused``) — pas de mode dégradé silencieux ;
- PostgreSQL indisponible à l'acquisition : refus fail-closed
  (``ControlLockUnavailable``) ;
- la connexion dédiée est **surveillée** pendant toute la durée de détention
  (sonde bornée ``SELECT 1`` à intervalle borné) ; sa perte détecée => arrêt
  **fail-closed** : ``lost`` positionné (``assert_held`` refuse désormais),
  audit ``gateway.control_lock.lost``, rappel ``on_loss``, ``shutdown_requested``
  posé, puis ``fail_closed_stop`` déclenché (l'arrêt effectif du processus est
  laissé à l'intégrateur — limitation ASGI assumée, §4 mission) ;
- libération propre à l'arrêt normal (``stop``) : ``pg_advisory_unlock`` sur la
  **même** connexion dédiée (protection contre une libération par une autre
  connexion), puis fermeture.

Limites assumées (à ne pas masquer) :

- l'advisory lock **n'est pas un fencing token** : il ne porte aucune valeur
  monotone et sa libération ne prouve pas l'arrêt effectif de l'ancien processus
  (§7.4-1, §7.4-3, Q-01) ;
- la **fenêtre résiduelle** entre la perte physique de la connexion (fait 1) et
  sa détection par ce processus (fait 2) est bornée par
  ``probe_interval + probe_timeout`` mais **non nulle** ; elle est mesurée et
  tracée par les tests, pas niée (§15.0) ;
- **aucun failover automatique** n'est implémenté ; **aucun** mécanisme de preuve
  de neutralisation de l'ancien pilote n'est inventé ici (Q-01, §17.5).
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import Any

import asyncpg  # type: ignore[import-untyped]

logger = logging.getLogger(__name__)

# Clé du verrou consultatif de session dédié au bail de contrôle Gateway.
# Volontairement distincte de la clé de la chaîne d'audit
# (`security/audit.py` : `_AUDIT_LOCK_KEY = 0x7E6BAD17`, verrou
# transactionnel `pg_advisory_xact_lock` — mécanisme et portée différents).
GATEWAY_CONTROL_LOCK_KEY = 0x4757434C_00000001

# Événements d'audit émis par ce mécanisme (conception §17.4).
AUDIT_EVENT_INSTANCE_REFUSED = "gateway.instance.refused"
AUDIT_EVENT_CONTROL_LOCK_LOST = "gateway.control_lock.lost"

AuditFn = Callable[[str, dict[str, Any]], Awaitable[None]]
StopFn = Callable[[], None]


class GatewayControlLockError(Exception):
    """Erreur du bail de contrôle Gateway."""


class GatewayInstanceRefused(GatewayControlLockError):
    """Verrou déjà détenu par une autre instance : démarrage refusé (D-10)."""


class ControlLockUnavailable(GatewayControlLockError):
    """PostgreSQL indisponible à l'acquisition : refus fail-closed."""


class ControlLockLostError(GatewayControlLockError):
    """Autorité de contrôle perdue : opération sensible interdite."""


class GatewayControlLock:
    """Bail de contrôle PostgreSQL de session porté par une connexion dédiée.

    Une instance par processus Gateway. L'acquisition (`acquire`) doit réussir
    **avant** le démarrage des composants de pilotage ; la surveillance
    (`_monitor`) tourne tant que la détention dure ; `stop` libère proprement.
    """

    def __init__(
        self,
        *,
        host: str,
        port: int,
        user: str,
        password: str,
        database: str,
        lock_key: int = GATEWAY_CONTROL_LOCK_KEY,
        probe_interval: float = 0.5,
        probe_timeout: float = 0.4,
        audit_timeout: float = 1.0,
        audit: AuditFn | None = None,
        on_loss: StopFn | None = None,
        fail_closed_stop: StopFn | None = None,
    ) -> None:
        if probe_interval <= 0 or probe_timeout <= 0:
            raise ValueError("probe_interval et probe_timeout doivent être positifs")
        self._host = host
        self._port = int(port)
        self._user = user
        self._password = password
        self._database = database
        self._lock_key = int(lock_key)
        self._probe_interval = float(probe_interval)
        self._probe_timeout = float(probe_timeout)
        self._audit_timeout = float(audit_timeout)
        self._audit = audit
        self._on_loss = on_loss
        self._fail_closed_stop = fail_closed_stop

        self._conn: asyncpg.Connection | None = None
        self._backend_pid: int | None = None
        self._held = False
        self._lost = False
        self._released = False
        self._monitor_task: asyncio.Task[None] | None = None
        #: Posé dès la perte confirmée de l'autorité de contrôle.
        self.shutdown_requested = asyncio.Event()

    # ------------------------------------------------------------------ #
    # Construction depuis la configuration
    # ------------------------------------------------------------------ #

    @classmethod
    def from_settings(
        cls,
        *,
        lock_key: int = GATEWAY_CONTROL_LOCK_KEY,
        probe_interval: float = 0.5,
        probe_timeout: float = 0.4,
        audit: AuditFn | None = None,
        on_loss: StopFn | None = None,
        fail_closed_stop: StopFn | None = None,
    ) -> GatewayControlLock:
        """Construit le bail à partir de `app.core.config.settings` (PostgreSQL).

        Import paresseux de la configuration pour garder le module importable
        et testable sans dépendance à l'environnement d'exécution.
        """
        from app.core.config import settings

        return cls(
            host=settings.postgres_host,
            port=settings.postgres_port,
            user=settings.postgres_user,
            password=settings.postgres_password,
            database=settings.postgres_db,
            lock_key=lock_key,
            probe_interval=probe_interval,
            probe_timeout=probe_timeout,
            audit=audit,
            on_loss=on_loss,
            fail_closed_stop=fail_closed_stop,
        )

    # ------------------------------------------------------------------ #
    # Acquisition / libération
    # ------------------------------------------------------------------ #

    async def acquire(self) -> GatewayControlLock:
        """Acquisition du verrou advisory de session sur la connexion dédiée.

        Raises:
            GatewayInstanceRefused: le verrou est déjà détenu par une autre
                instance (audit ``gateway.instance.refused`` émis).
            ControlLockUnavailable: PostgreSQL injoignable (refus fail-closed).
        """
        if self._held:
            raise GatewayControlLockError("bail de contrôle déjà acquis")
        if self._released:
            raise GatewayControlLockError("bail de contrôle déjà libéré")

        try:
            self._conn = await asyncpg.connect(
                host=self._host,
                port=self._port,
                user=self._user,
                password=self._password,
                database=self._database,
            )
        except Exception as exc:  # noqa: BLE001 — PG injoignable : refus fail-closed
            await self._close_conn()
            await self._audit_event(
                AUDIT_EVENT_INSTANCE_REFUSED,
                {"reason": "postgres_unavailable", "error": type(exc).__name__},
            )
            raise ControlLockUnavailable(
                f"PostgreSQL indisponible à l'acquisition du bail de contrôle : {exc}"
            ) from exc

        try:
            acquired = await self._conn.fetchval(
                "SELECT pg_try_advisory_lock($1)", self._lock_key
            )
            self._backend_pid = await self._conn.fetchval("SELECT pg_backend_pid()")
        except Exception as exc:  # noqa: BLE001
            await self._close_conn()
            await self._audit_event(
                AUDIT_EVENT_INSTANCE_REFUSED,
                {"reason": "postgres_unavailable", "error": type(exc).__name__},
            )
            raise ControlLockUnavailable(
                f"Échec de l'advisory lock sur la connexion dédiée : {exc}"
            ) from exc

        if not acquired:
            # Verrou déjà détenu : une autre instance exerce l'autorité (D-10).
            await self._audit_event(
                AUDIT_EVENT_INSTANCE_REFUSED,
                {"reason": "held_by_another_instance", "lock_key": str(self._lock_key)},
            )
            await self._close_conn()
            raise GatewayInstanceRefused(
                "bail de contrôle Gateway déjà détenu par une autre instance — "
                "démarrage refusé (instance unique v1, D-10)"
            )

        self._held = True
        logger.info(
            "bail de contrôle Gateway acquis (pid=%s, epoch clé=%s)",
            self._backend_pid,
            self._lock_key,
        )
        self._start_monitor()
        return self

    async def stop(self) -> None:
        """Libération propre à l'arrêt normal : unlock + fermeture + fin de surveillance.

        Idempotent. La libération n'utilise **que** la connexion dédiée qui a
        acquis le verrou (protection contre une libération par une autre
        connexion) ; si l'autorité est déjà perdue, la connexion est simplement
        fermée (le verrou de session est relâché par PostgreSQL à la mort de la
        session — fait 1, §7.4).
        """
        if self._released:
            return
        self._released = True
        self._cancel_monitor()

        conn = self._conn
        if conn is not None and not conn.is_closed() and self._held and not self._lost:
            try:
                current_pid = await conn.fetchval("SELECT pg_backend_pid()")
                if current_pid == self._backend_pid:
                    unlocked = await conn.fetchval(
                        "SELECT pg_advisory_unlock($1)", self._lock_key
                    )
                    if not unlocked:
                        logger.error(
                            "pg_advisory_unlock a refusé la libération (pid=%s) — "
                            "verrou non détenu par cette session",
                            current_pid,
                        )
                else:
                    # Garde-fou : on ne libère jamais via une autre connexion.
                    logger.error(
                        "libération du bail refusée : connexion pid=%s ≠ acquéreur pid=%s",
                        current_pid,
                        self._backend_pid,
                    )
            except Exception as exc:  # noqa: BLE001
                logger.error("libération du bail de contrôle impossible : %s", exc)

        await self._close_conn()
        self._held = False
        logger.info("bail de contrôle Gateway libéré (arrêt normal)")

    # alias asyncio
    async def aclose(self) -> None:
        await self.stop()

    # ------------------------------------------------------------------ #
    # Introspection / ergonomique
    # ------------------------------------------------------------------ #

    @property
    def backend_pid(self) -> int | None:
        """PID PostgreSQL de la session dédiée (None si jamais acquises)."""
        return self._backend_pid

    async def __aenter__(self) -> GatewayControlLock:
        return await self.acquire()

    async def __aexit__(self, *exc: object) -> None:
        await self.stop()

    # ------------------------------------------------------------------ #
    # Vérification d'autorité (opérations sensibles)
    # ------------------------------------------------------------------ #

    def is_held(self) -> bool:
        """Contrôle local rapide : détention connue, non perdue, connexion ouverte.

        Ne contacte **pas** PostgreSQL : c'est le gate bon marché que les
        opérations sensibles appellent avant d'engager un effet. Il reflète l'état
        known-lost du moniteur, pas une preuve fraîche de détention (voir
        `verify_held` pour la vérification profonde). Une écriture réussie via le
        pool applicatif n'est **jamais** une preuve de détention (C2, §7.4).
        """
        return (
            self._held
            and not self._lost
            and not self._released
            and self._conn is not None
            and not self._conn.is_closed()
        )

    def assert_held(self) -> None:
        """Lève `ControlLockLostError` si l'autorité de contrôle n'est pas détenue.

        Interface réutilisable des opérations sensibles (§7.4-b). Contrôle local
        (voir `is_held`) : il laisse une fenêtre résiduelle entre le contrôle et
        l'effet, non éliminée par cette vérification préalable (Q-01, §17.5).
        """
        if not self.is_held():
            raise ControlLockLostError(
                "autorité de contrôle Gateway non détenue — opération sensible refusée "
                "(bail de contrôle perdu ou non acquis)"
            )

    async def verify_held(self) -> bool:
        """Vérification profonde (asynchrone) : sonde vivante + détention en `pg_locks`.

        Confirme que la session dédiée est vivante **et** qu'elle détient encore
        un verrou advisory (la connexion dédiée n'en acquire qu'un seul : le bail
        de contrôle — donc la présence d'un advisory lock granted pour ce backend
        prouve la détention du bail). Positionne la perte si la vérification
        échoue. Retourne `True` si l'autorité est détenue.
        """
        if not self.is_held():
            await self._confirm_loss(reason="not_held_fast_path")
            return False
        conn = self._conn
        if conn is None:
            await self._confirm_loss(reason="no_dedicated_connection")
            return False
        try:
            await asyncio.wait_for(conn.fetchval("SELECT 1"), timeout=self._probe_timeout)
            held_rows = await conn.fetchval(
                "SELECT count(*) FROM pg_locks "
                "WHERE locktype = 'advisory' AND pid = $1 AND granted",
                self._backend_pid,
            )
        except Exception as exc:  # noqa: BLE001
            await self._confirm_loss(reason=f"verify_probe_failed:{type(exc).__name__}")
            return False
        if int(held_rows or 0) < 1:
            await self._confirm_loss(reason="control_lock_absent_from_pg_locks")
            return False
        return True

    # ------------------------------------------------------------------ #
    # Surveillance bornée de la connexion dédiée
    # ------------------------------------------------------------------ #

    def _start_monitor(self) -> None:
        self._monitor_task = asyncio.create_task(
            self._monitor(), name="gateway-control-lock-monitor"
        )

    def _cancel_monitor(self) -> None:
        task = self._monitor_task
        self._monitor_task = None
        if task is not None and not task.done() and task is not asyncio.current_task():
            task.cancel()

    async def _monitor(self) -> None:
        """Sonde bornée : `SELECT 1` sur la connexion dédiée à intervalle borné.

        Échec (connexion morte, serveur injoignable, dépassement de sonde) =>
        perte confirmée. La détection est bornée par `probe_interval +
        probe_timeout` (fenêtre résiduelle fait 1 → fait 2, §15.0 — non nulle).
        """
        while self._held and not self._lost and not self._released:
            await asyncio.sleep(self._probe_interval)
            if not (self._held and not self._lost and not self._released):
                break
            conn = self._conn
            if conn is None or conn.is_closed():
                await self._confirm_loss(reason="dedicated_connection_closed")
                break
            try:
                await asyncio.wait_for(conn.fetchval("SELECT 1"), timeout=self._probe_timeout)
            except Exception as exc:  # noqa: BLE001
                await self._confirm_loss(reason=f"probe_failed:{type(exc).__name__}")
                break

    async def _confirm_loss(self, *, reason: str) -> None:
        """Confirme la perte d'autorité : drapeau, audit, rappel, arrêt fail-closed.

        Ordre : (1) `lost` positionné immédiatement — `assert_held` refuse dès
        lors toute opération sensible (interdiction effective) ; (2) arrêt de la
        surveillance ; (3) audit `gateway.control_lock.lost` (best-effort, borné) ;
        (4) rappel `on_loss` ; (5) `shutdown_requested` posé ; (6) `fail_closed_stop`
        déclenché (arrêt effectif du processus — laissé à l'intégrateur).
        """
        if self._lost or self._released:
            return
        self._lost = True
        self._cancel_monitor()
        logger.critical(
            "autorité de contrôle Gateway perdue (%s) — arrêt fail-closed demandé", reason
        )
        await self._audit_event(
            AUDIT_EVENT_CONTROL_LOCK_LOST,
            {"reason": reason, "lock_key": str(self._lock_key), "backend_pid": self._backend_pid},
        )
        if self._on_loss is not None:
            try:
                self._on_loss()
            except Exception:  # noqa: BLE001
                logger.exception("rappel on_loss échoué")
        self.shutdown_requested.set()
        if self._fail_closed_stop is not None:
            try:
                self._fail_closed_stop()
            except Exception:  # noqa: BLE001
                logger.exception("fail_closed_stop échoué")

    # ------------------------------------------------------------------ #
    # Internes
    # ------------------------------------------------------------------ #

    async def _close_conn(self) -> None:
        conn = self._conn
        self._conn = None
        if conn is not None and not conn.is_closed():
            try:
                await conn.close()
            except Exception:  # noqa: BLE001
                logger.debug("fermeture de la connexion dédiée ignorée", exc_info=True)

    async def _audit_event(self, action: str, params: dict[str, Any]) -> None:
        if self._audit is None:
            return
        try:
            await asyncio.wait_for(self._audit(action, params), timeout=self._audit_timeout)
        except Exception:  # noqa: BLE001 — l'audit ne doit jamais bloquer le bail
            logger.exception("audit %s échoué (best-effort)", action)

    def __repr__(self) -> str:  # pragma: no cover - diagnostic
        state = "lost" if self._lost else ("held" if self._held else "idle")
        return f"<GatewayControlLock key={self._lock_key} state={state} pid={self._backend_pid}>"


def assert_state_control_held(state: Any) -> None:
    """Gate d'autorité pour les opérations sensibles acceptées via HTTP (S5).

    Lit `state.control_lock` (posé par le lifespan de `main.py`) :
    - attribut absent : le lifespan n'a pas tourné (clients ASGI de test
      qui posent `app.state` à la main, harnais) — aucun gate, comportement
      historique préservé ;
    - attribut présent valant `None` : mode explicite sans bail (désactivé
      par configuration de test, `GATEWAY_CONTROL_LOCK_REQUIRED=false`) —
      aucun gate ;
    - bail présent : `assert_held()` fait foi — autorité perdue =
      `ControlLockLostError`, l'appelant HTTP convertit en 503 fail-closed.
    """
    if not hasattr(state, "control_lock"):
        return
    lock = state.control_lock
    if lock is None:
        return
    lock.assert_held()


__all__ = [
    "GATEWAY_CONTROL_LOCK_KEY",
    "AUDIT_EVENT_INSTANCE_REFUSED",
    "AUDIT_EVENT_CONTROL_LOCK_LOST",
    "GatewayControlLock",
    "GatewayControlLockError",
    "GatewayInstanceRefused",
    "ControlLockUnavailable",
    "ControlLockLostError",
    "assert_state_control_held",
]
