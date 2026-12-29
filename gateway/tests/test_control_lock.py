"""Tests du bail de contrôle PostgreSQL Gateway (P1a.5.2-S1, arbitrage D-10).

Niveau de preuve : INTÉGRATION sur PostgreSQL RÉEL (pgserver — base
`tegbessou_test`, migrations Alembic à jour). Le verrou advisory de session, sa
connexion dédiée, sa perte physique (``pg_terminate_backend``), sa détection
bornée et la fenêtre résiduelle sont testés sur le vrai serveur — pas sur des
mocks. Les événements d'audit (``gateway.instance.refused``,
``gateway.control_lock.lost``) sont vérifiés écrits dans ``audit_log`` réel.

Référence : conception P1a.5.0 §7.3, §7.4 (C2/C4), §15.0 (six faits), §16
(P1a.5.2), §17.5 (Q-01). Mission P1a.5.2-S1 §5.

Distinction normative des faits (§15.0) préservée dans ces tests :
- fait 1 (perte physique de la connexion) : ``pg_terminate_backend`` ;
- fait 2 (détection par ce processus) : moniteur borné — fenêtre mesurée ;
- fait 3 (neutralisation effective de l'ancien processus) : NON démontrée par ce
  mécanisme (Q-01 ouvert) — jamais prétendue ici ;
- fait 4 (effets déjà engagés) : pistés en PG (hors périmètre S1) ;
- fait 5 (effets tardifs dans la fenêtre) : possibles, fenêtre non nulle — mesurée.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import asyncpg
import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.control_lock import (
    AUDIT_EVENT_CONTROL_LOCK_LOST,
    AUDIT_EVENT_INSTANCE_REFUSED,
    GATEWAY_CONTROL_LOCK_KEY,
    ControlLockLostError,
    ControlLockUnavailable,
    GatewayControlLock,
    GatewayInstanceRefused,
)
from app.models.tables import AuditLog
from app.security.audit import append_audit

# Sondes rapides pour tenir les tests bornés sans sacrifier la démonstration de
# fenêtre résiduelle (le mécanisme de production utilise 0,5 s / 0,4 s).
_FAST = {"probe_interval": 0.1, "probe_timeout": 0.2}
# Borne de détection attendue en test : intervalle + sonde + marge d'ordonnancement.
_DETECT_BOUND = _FAST["probe_interval"] + _FAST["probe_timeout"] + 1.0


def _params(engine: Any) -> dict[str, Any]:
    """Paramètres asyncpg dérivés de l'URL du moteur de test (pgserver).

    Miroir de la construction du `engine` de conftest : socket unix (hôte =
    répertoire absolu) + port par défaut 5432, utilisateur postgres, base
    `tegbessou_test`. asyncpg traite un `host` commençant par `/` comme un
    répertoire de socket unix (`.s.PGSQL.<port>`).
    """
    url = engine.url
    host = url.query.get("host") or url.host
    return {
        "host": host,
        "port": url.port or 5432,
        "user": url.username or "postgres",
        "password": url.password or "",
        "database": url.database or "tegbessou_test",
    }


def _lock(
    engine: Any,
    *,
    audit: Any = None,
    on_loss: Any = None,
    fail_closed_stop: Any = None,
    **over: Any,
) -> GatewayControlLock:
    kw = {**_FAST, **over}
    return GatewayControlLock(
        **_params(engine),
        lock_key=GATEWAY_CONTROL_LOCK_KEY,
        audit=audit,
        on_loss=on_loss,
        fail_closed_stop=fail_closed_stop,
        **kw,
    )


def _audit_closure(engine: Any):
    maker = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

    async def _audit(action: str, params: dict[str, Any]) -> None:
        async with maker() as s:
            await append_audit(s, action=action, params=params)
            await s.commit()

    return _audit


async def _terminate_backend(params: dict[str, Any], pid: int) -> None:
    """Fait 1 : perte physique de la session dédiée (côté PostgreSQL)."""
    conn = await asyncpg.connect(**params)
    try:
        await conn.execute("SELECT pg_terminate_backend($1)", pid)
    finally:
        await conn.close()


async def _wait_for(predicate: Any, timeout: float, interval: float = 0.01) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        await asyncio.sleep(interval)
    return bool(predicate())


async def _audit_rows(engine: Any, action: str) -> list[AuditLog]:
    maker = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with maker() as s:
        return list(
            (await s.execute(select(AuditLog).where(AuditLog.action == action))).scalars().all()
        )


# --------------------------------------------------------------------------- #
# Acquisition / libération
# --------------------------------------------------------------------------- #


async def test_acquire_success_and_clean_close(engine) -> None:
    lock = _lock(engine)
    async with lock:
        assert lock.is_held() is True
        assert lock.backend_pid is not None
        # vérification profonde : sonde vivante + détention en pg_locks
        assert await lock.verify_held() is True
        lock.assert_held()  # ne lève pas
    # arrêt normal : libéré, pas de perte
    assert lock.is_held() is False
    assert lock.shutdown_requested.is_set() is False


async def test_second_acquire_refused(engine) -> None:
    params = _params(engine)
    async with GatewayControlLock(**params, lock_key=GATEWAY_CONTROL_LOCK_KEY) as lock1:
        assert lock1.is_held() is True
        lock2 = GatewayControlLock(**params, lock_key=GATEWAY_CONTROL_LOCK_KEY)
        with pytest.raises(GatewayInstanceRefused):
            await lock2.acquire()
        # lock1 toujours détenu ; lock2 n'a jamais acquis (conn fermée)
        assert lock1.is_held() is True
        assert lock2.is_held() is False


async def test_release_then_reacquire_by_other(engine) -> None:
    params = _params(engine)
    lock1 = GatewayControlLock(**params, lock_key=GATEWAY_CONTROL_LOCK_KEY)
    await lock1.acquire()
    await lock1.stop()
    assert lock1.is_held() is False
    # une autre instance peut acquérir après libération propre
    lock2 = GatewayControlLock(**params, lock_key=GATEWAY_CONTROL_LOCK_KEY)
    async with lock2:
        assert lock2.is_held() is True


async def test_clean_close_releases_lock(engine) -> None:
    lock = _lock(engine)
    await lock.acquire()
    pid = lock.backend_pid
    await lock.stop()
    assert lock.is_held() is False
    assert lock._conn is None  # connexion dédiée fermée
    # le verrou est libéré : une nouvelle session l'acquiert
    check = await asyncpg.connect(**_params(engine))
    try:
        got = await check.fetchval("SELECT pg_try_advisory_lock($1)", GATEWAY_CONTROL_LOCK_KEY)
        assert got is True
        await check.execute("SELECT pg_advisory_unlock($1)", GATEWAY_CONTROL_LOCK_KEY)
    finally:
        await check.close()
    assert pid is not None


async def test_acquire_when_postgres_unavailable_refuses() -> None:
    """PG injoignable à l'acquisition => refus fail-closed (ControlLockUnavailable).

    L'audit `gateway.instance.refused` est tenté (best-effort) — vérifié par un
    enregistreur, car PostgreSQL étant injoignable l'audit réel ne peut aboutir.
    """
    calls: list[tuple[str, dict[str, Any]]] = []

    async def _rec(action: str, params: dict[str, Any]) -> None:
        calls.append((action, params))

    lock = GatewayControlLock(
        host="127.0.0.1",
        port=1,  # port fermé : connexion refusée immédiatement
        user="postgres",
        password="",
        database="tegbessou_test",
        lock_key=GATEWAY_CONTROL_LOCK_KEY,
        audit=_rec,
        **_FAST,
    )
    with pytest.raises(ControlLockUnavailable):
        await lock.acquire()
    assert lock.is_held() is False
    assert any(
        a == AUDIT_EVENT_INSTANCE_REFUSED and p.get("reason") == "postgres_unavailable"
        for a, p in calls
    )


# --------------------------------------------------------------------------- #
# Connexion dédiée distincte du pool applicatif
# --------------------------------------------------------------------------- #


async def test_dedicated_connection_distinct_from_pool(engine) -> None:
    lock = _lock(engine)
    async with lock:
        control_pid = lock.backend_pid
        # pid de la connexion du pool applicatif (SQLAlchemy) — distinct
        async with engine.connect() as conn:
            pool_pid = (await conn.execute(text("SELECT pg_backend_pid()"))).scalar()
        assert control_pid != pool_pid
        # la connexion dédiée est une connexion asyncpg brute (hors pool SQLAlchemy)
        assert isinstance(lock._conn, asyncpg.Connection)
        # pendant que lock détient le verrou, une tierce session ne l'acquiert pas
        third = await asyncpg.connect(**_params(engine))
        try:
            got = await third.fetchval(
                "SELECT pg_try_advisory_lock($1)", GATEWAY_CONTROL_LOCK_KEY
            )
            assert got is False
        finally:
            await third.close()


async def test_verify_held_deep_check_confirms_advisory_lock(engine) -> None:
    lock = _lock(engine)
    async with lock:
        assert await lock.verify_held() is True
        # confirmation indépendante : pg_locks montre un advisory lock granted
        # détenu par la session dédiée (la seule verrou acquise par cette session)
        async with engine.connect() as conn:
            n = (
                await conn.execute(
                    text(
                        "SELECT count(*) FROM pg_locks "
                        "WHERE locktype = 'advisory' AND pid = :pid AND granted"
                    ),
                    {"pid": lock.backend_pid},
                )
            ).scalar()
        assert int(n) >= 1


# --------------------------------------------------------------------------- #
# Perte physique, détection bornée, fenêtre résiduelle (six faits §15.0)
# --------------------------------------------------------------------------- #


async def test_physical_loss_detected_window_bounded(engine) -> None:
    """Fait 1 (perte physique) => fait 2 (détection bornée) ; fenêtre non nulle.

    Mesure la fenêtre résiduelle perte→détection et vérifie qu'elle est bornée
    par `probe_interval + probe_timeout` (+ marge d'ordonnancement). Elle n'est
    PAS prétendue inexistante. La neutralisation effective (fait 3) n'est pas
    démontrée par ce mécanisme (Q-01) — non prétendue ici.
    """
    lock = _lock(engine)
    await lock.acquire()
    pid = lock.backend_pid
    t0 = time.monotonic()
    await _terminate_backend(_params(engine), pid)  # fait 1 : perte physique
    detected = await _wait_for(lambda: lock.shutdown_requested.is_set(), timeout=3.0)
    t1 = time.monotonic()
    window = t1 - t0
    print(f"\n[control_lock] fenêtre résiduelle mesurée (perte→détection) : {window*1000:.1f} ms")
    assert detected, "perte non détectée dans la fenêtre bornée"
    assert window <= _DETECT_BOUND, (
        f"fenêtre résiduelle non bornée : {window:.3f}s > {_DETECT_BOUND}s"
    )
    # après détection : autorité refusée
    assert lock.is_held() is False
    assert lock._lost is True
    await lock.stop()


async def test_verify_and_assert_after_loss(engine) -> None:
    lock = _lock(engine)
    await lock.acquire()
    await _terminate_backend(_params(engine), lock.backend_pid)
    assert await _wait_for(lambda: lock.shutdown_requested.is_set(), timeout=3.0)
    # vérification d'autorité après perte : refus
    assert lock.is_held() is False
    with pytest.raises(ControlLockLostError):
        lock.assert_held()
    assert await lock.verify_held() is False
    await lock.stop()


async def test_fail_closed_stop_triggered_on_loss(engine) -> None:
    """Arrêt fail-closed DÉCLECHÉ sur perte confirmée (hook injecté, pas d'os._exit)."""
    calls: list[str] = []
    lock = _lock(
        engine,
        on_loss=lambda: calls.append("on_loss"),
        fail_closed_stop=lambda: calls.append("fail_closed_stop"),
    )
    await lock.acquire()
    await _terminate_backend(_params(engine), lock.backend_pid)
    assert await _wait_for(lambda: lock.shutdown_requested.is_set(), timeout=3.0)
    # ordre : rappel d'autorité puis arrêt fail-closed
    assert calls == ["on_loss", "fail_closed_stop"]
    assert lock.is_held() is False
    await lock.stop()


async def test_sensitive_operation_refused_after_loss(engine) -> None:
    """Opération sensible gardée par `assert_held` : aboutit avant perte, refusée après."""
    lock = _lock(engine)
    await lock.acquire()
    effects: list[str] = []

    async def sensitive_operation() -> None:
        lock.assert_held()  # vérification effective d'autorité avant l'effet (C2)
        effects.append("effect")

    await sensitive_operation()
    assert effects == ["effect"]
    await _terminate_backend(_params(engine), lock.backend_pid)
    assert await _wait_for(lambda: lock.shutdown_requested.is_set(), timeout=3.0)
    with pytest.raises(ControlLockLostError):
        await sensitive_operation()
    assert effects == ["effect"]  # aucun second effet engagé après la perte
    await lock.stop()


async def test_c2_pool_write_succeeds_but_authority_lost(engine) -> None:
    """C2 (§7.4) : une écriture via une AUTRE connexion du pool réussit (PG vivant)

    mais ne constitue PAS une preuve de détention du bail de contrôle : après la
    perte, l'écriture pool aboutit tandis que `assert_held` refuse.
    """
    lock = _lock(engine)
    await lock.acquire()
    await _terminate_backend(_params(engine), lock.backend_pid)
    assert await _wait_for(lambda: lock.shutdown_requested.is_set(), timeout=3.0)
    # écriture réelle via le pool applicatif (indépendant de la connexion dédiée)
    maker = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with maker() as s:
        await append_audit(s, action="test.pool_write_after_control_loss", params={})
        await s.commit()  # réussit : PG vivant, pool intact
    # l'autorité de contrôle est pourtant perdue
    assert lock.is_held() is False
    with pytest.raises(ControlLockLostError):
        lock.assert_held()
    await lock.stop()


# --------------------------------------------------------------------------- #
# Course entre deux démarrages
# --------------------------------------------------------------------------- #


async def test_startup_race_two_instances(engine) -> None:
    """Deux instances démarrant simultanément : exactement une acquire l'autorité."""
    params = _params(engine)
    lock_a = GatewayControlLock(**params, lock_key=GATEWAY_CONTROL_LOCK_KEY)
    lock_b = GatewayControlLock(**params, lock_key=GATEWAY_CONTROL_LOCK_KEY)

    async def _try(lock: GatewayControlLock) -> str:
        try:
            await lock.acquire()
            return "acquired"
        except GatewayInstanceRefused:
            return "refused"

    results = await asyncio.gather(_try(lock_a), _try(lock_b))
    assert results.count("acquired") == 1
    assert results.count("refused") == 1
    holder = lock_a if results[0] == "acquired" else lock_b
    other = lock_b if holder is lock_a else lock_a
    assert holder.is_held() is True
    assert other.is_held() is False
    await holder.stop()


# --------------------------------------------------------------------------- #
# Audit (événements conçevés §17.4) sur audit_log réel
# --------------------------------------------------------------------------- #


async def test_audit_instance_refused_written(engine) -> None:
    audit = _audit_closure(engine)
    params = _params(engine)
    lock1 = GatewayControlLock(**params, lock_key=GATEWAY_CONTROL_LOCK_KEY, audit=audit)
    await lock1.acquire()
    try:
        lock2 = GatewayControlLock(**params, lock_key=GATEWAY_CONTROL_LOCK_KEY, audit=audit)
        with pytest.raises(GatewayInstanceRefused):
            await lock2.acquire()
        rows = await _audit_rows(engine, AUDIT_EVENT_INSTANCE_REFUSED)
        assert len(rows) >= 1
        assert any(
            (r.params_json or {}).get("reason") == "held_by_another_instance" for r in rows
        )
    finally:
        await lock1.stop()


async def test_audit_control_lock_lost_written(engine) -> None:
    audit = _audit_closure(engine)
    lock = _lock(engine, audit=audit)
    await lock.acquire()
    await _terminate_backend(_params(engine), lock.backend_pid)
    assert await _wait_for(lambda: lock.shutdown_requested.is_set(), timeout=3.0)
    # _confirm_loss a awaité l'audit avant de poser shutdown_requested : déjà écrit
    rows = await _audit_rows(engine, AUDIT_EVENT_CONTROL_LOCK_LOST)
    assert len(rows) >= 1
    assert all((r.params_json or {}).get("backend_pid") for r in rows)
    await lock.stop()


# --------------------------------------------------------------------------- #
# Motif d'intégration du lifespan (activation production : S5)
# --------------------------------------------------------------------------- #


async def test_lifespan_integration_pattern(engine) -> None:
    """Motif d'intégration main.py (S5) : acquisition au démarrage, refus d'une
    seconde instance, libération à l'arrêt, ré-acquisition par une instance
    redémarrée — sur PostgreSQL réel.
    """
    params = _params(engine)
    # « démarrage » : acquisition AVANT tout composant de pilotage
    lock = GatewayControlLock(**params, lock_key=GATEWAY_CONTROL_LOCK_KEY)
    await lock.acquire()
    assert lock.is_held() is True
    # seconde instance refusée au démarrage (D-10, pas de mode dégradé)
    second = GatewayControlLock(**params, lock_key=GATEWAY_CONTROL_LOCK_KEY)
    with pytest.raises(GatewayInstanceRefused):
        await second.acquire()
    await second.stop()
    # « arrêt » : libération propre
    await lock.stop()
    assert lock.is_held() is False
    # instance redémarrée : ré-acquisition possible
    restarted = GatewayControlLock(**params, lock_key=GATEWAY_CONTROL_LOCK_KEY)
    async with restarted:
        assert restarted.is_held() is True
