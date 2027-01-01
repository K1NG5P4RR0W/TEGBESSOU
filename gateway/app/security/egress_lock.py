"""Verrou distribué Egress et fencing token (B5.2.1.6, DEC-010).

Séquentialité v1 : un seul engagement détient le réseau Egress partagé à
la fois. Acquisition **atomique** par script Lua : si la clé de verrou
existe, refus ; sinon incrément du compteur d'epoch et pose du bail dans
la même exécution Lua (aucune fenêtre pour deux détenteurs). Renouvellement
et libération sont conditionnels au token exact (jamais de DEL aveugle).
Expiration du bail = récupération après crash ; l'ancien détenteur échoue
ensuite sur renew/release/verify (token périmé) et les opérations sensibles
(publiation, exécution) revérifient le fencing avant d'agir.

Redis indisponible => ``EgressLockUnavailable`` (fail-closed), jamais
d'acquisition silencieuse. Un watchdog renouvelle le bail du détenteur
légitime et signale la perte ; il ne renouvelle jamais un bail perdu,
révoqué ou libéré.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

try:
    from redis.asyncio import Redis
    from redis.exceptions import RedisError
except ImportError:  # pragma: no cover - redis est une dépendance du projet
    Redis = object  # type: ignore[assignment,misc]
    RedisError = Exception  # type: ignore[assignment,misc]

LOCK_KEY = "egress:lock"
EPOCH_KEY = "egress:lock:epoch"

_ACQUIRE_LUA = """
if redis.call('EXISTS', KEYS[1]) == 1 then
  return 0
end
local epoch = redis.call('INCR', KEYS[2])
redis.call('SET', KEYS[1], ARGV[1] .. ':' .. epoch .. ':' .. ARGV[3], 'PX', ARGV[2])
return epoch
"""

_RENEW_LUA = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('PEXPIRE', KEYS[1], ARGV[2])
end
return 0
"""

_RELEASE_LUA = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
"""

AuditCallback = Callable[[str, uuid.UUID, int], Awaitable[None]]


class EgressLockUnavailable(Exception):
    """Redis indisponible ou erreur de verrou : refus fail-closed."""


@dataclass(frozen=True, slots=True)
class LockLease:
    engagement_id: uuid.UUID
    epoch: int
    token: str
    lease_ms: int


@dataclass(slots=True)
class EgressLeaseHandle:
    lease: LockLease
    lost: asyncio.Event = field(default_factory=asyncio.Event)
    _released: bool = False
    _task: asyncio.Task[None] | None = None

    @property
    def is_lost(self) -> bool:
        return self.lost.is_set()

    @property
    def is_current(self) -> bool:
        return not self.lost.is_set() and not self._released


class EgressLock:
    """Verrou Egress distribué sur Redis, avec fencing token monotone."""

    def __init__(
        self,
        redis_client: Redis,
        *,
        on_event: AuditCallback | None = None,
    ) -> None:
        self._redis = redis_client
        self._on_event = on_event

    def set_event_callback(self, callback: AuditCallback | None) -> None:
        self._on_event = callback

    async def _emit(self, event: str, engagement_id: uuid.UUID, epoch: int) -> None:
        if self._on_event is not None:
            await self._on_event(event, engagement_id, epoch)

    async def acquire(
        self, engagement_id: uuid.UUID, *, lease_ms: int = 30_000
    ) -> EgressLeaseHandle | None:
        """Acquiert le bail de façon atomique. None si détenu par un autre."""
        if lease_ms <= 0:
            raise ValueError("lease_ms doit être positif")
        suffix = uuid.uuid4().hex
        try:
            epoch_raw = await self._redis.eval(  # type: ignore[misc]
                _ACQUIRE_LUA, 2, LOCK_KEY, EPOCH_KEY, str(engagement_id), str(lease_ms), suffix
            )
        except Exception as exc:
            raise EgressLockUnavailable(f"Redis indisponible à l'acquisition : {exc}") from exc
        epoch = int(epoch_raw)
        if epoch == 0:
            await self._emit("egress.lock.refused", engagement_id, 0)
            return None
        token = f"{engagement_id}:{epoch}:{suffix}"
        lease = LockLease(
            engagement_id=engagement_id, epoch=epoch, token=token, lease_ms=lease_ms
        )
        handle = EgressLeaseHandle(lease=lease)
        await self._emit("egress.lock.acquired", engagement_id, epoch)
        return handle

    async def acquire_with_watchdog(
        self, engagement_id: uuid.UUID, *, lease_ms: int = 30_000
    ) -> EgressLeaseHandle | None:
        """Acquisition + watchdog de renouvellement (lease_ms/3)."""
        handle = await self.acquire(engagement_id, lease_ms=lease_ms)
        if handle is None:
            return None
        handle._task = asyncio.create_task(self._watchdog(handle))
        return handle

    async def _watchdog(self, handle: EgressLeaseHandle) -> None:
        interval = max(handle.lease.lease_ms / 3000.0, 0.05)
        while not handle._released:
            await asyncio.sleep(interval)
            if handle._released:
                return
            try:
                renewed = await self.renew(handle.lease)
            except EgressLockUnavailable:
                renewed = False
            if not renewed:
                handle.lost.set()
                await self._emit(
                    "egress.lock.lost", handle.lease.engagement_id, handle.lease.epoch
                )
                return

    async def renew(self, lease: LockLease) -> bool:
        """Prolonge le bail si et seulement si le token est toujours courant."""
        try:
            result = await self._redis.eval(  # type: ignore[misc]
                _RENEW_LUA, 1, LOCK_KEY, lease.token, str(lease.lease_ms)
            )
        except Exception as exc:
            raise EgressLockUnavailable(f"Redis indisponible au renouvellement : {exc}") from exc
        return int(result) == 1

    async def verify(self, lease: LockLease) -> bool:
        """Vrai si le token du bail est toujours celui du verrou courant."""
        try:
            current = await self._redis.get(LOCK_KEY)
        except Exception as exc:
            raise EgressLockUnavailable(f"Redis indisponible à la vérification : {exc}") from exc
        if isinstance(current, bytes):
            current = current.decode("utf-8")
        return bool(current == lease.token)

    async def current_holder(self) -> dict[str, object] | None:
        """Détenteur courant du verrou, sans jamais exposer le token.

        Retourne `{"engagement_id": ..., "epoch": ...}` lu depuis la valeur
        du bail Redis (`<engagement_id>:<epoch>:<suffix>`), ou None si le
        verrou est libre/illisible. Sert au diagnostic 409 de la Run API
        (§11.1 : holder disclosed) — le suffixe secret du token n'est
        JAMAIS retourné. Lève `EgressLockUnavailable` si Redis est
        indisponible (fail-closed côté appelant).
        """
        try:
            current = await self._redis.get(LOCK_KEY)
        except Exception as exc:
            raise EgressLockUnavailable(
                f"Redis indisponible à la lecture du détenteur : {exc}"
            ) from exc
        if isinstance(current, bytes):
            current = current.decode("utf-8")
        if not current:
            return None
        parts = str(current).split(":")
        if len(parts) < 3:
            return None
        try:
            epoch = int(parts[1])
        except ValueError:
            return None
        return {"engagement_id": parts[0], "epoch": epoch}

    async def assert_current(self, lease: LockLease) -> None:
        """Lève EgressLockLost si le bail n'est plus courant (fencing)."""
        if not await self.verify(lease):
            raise EgressLockLostError(
                f"bail périmé pour l'engagement {lease.engagement_id} (epoch {lease.epoch})"
            )

    async def release(self, handle_or_lease: EgressLeaseHandle | LockLease) -> bool:
        """Libération conditionnelle au token. False si ancien détenteur."""
        if isinstance(handle_or_lease, EgressLeaseHandle):
            handle = handle_or_lease
            lease = handle.lease
            handle._released = True
            task = handle._task
            handle._task = None
            if task is not None and task is not asyncio.current_task():
                task.cancel()
        else:
            lease = handle_or_lease
        try:
            result = await self._redis.eval(  # type: ignore[misc]
                _RELEASE_LUA, 1, LOCK_KEY, lease.token
            )
        except Exception as exc:
            raise EgressLockUnavailable(f"Redis indisponible à la libération : {exc}") from exc
        released = int(result) == 1
        if released:
            await self._emit("egress.lock.released", lease.engagement_id, lease.epoch)
        else:
            await self._emit("egress.lock.release_refused", lease.engagement_id, lease.epoch)
        return released


async def fencing_current(redis_client: object, fencing: object) -> bool:
    """Vrai si le fencing transmis correspond encore au bail Redis courant.

    ``fencing`` = dict ``{engagement_id, epoch, token}``. DEC-013 : ``None``
    n'est JAMAIS un fencing valide (écart G1 refermé) — toute incohérence,
    absence de champ, valeur non booléenne/cohérente ou indisponibilité
    Redis => False (fail-closed côté appelant). L'exemption locale ne
    passe pas par cette fonction : elle est décidée en amont par la
    classification technique contrôlée (``ModuleSpec.requires_network``).
    """
    if fencing is None:
        return False
    if not isinstance(fencing, dict):
        return False
    token = fencing.get("token")
    engagement = fencing.get("engagement_id")
    epoch = fencing.get("epoch")
    if not isinstance(token, str) or not token:
        return False
    if not isinstance(engagement, str) or not engagement:
        return False
    if isinstance(epoch, bool) or not isinstance(epoch, int):
        return False
    parts = str(token).split(":")
    if len(parts) < 3 or parts[0] != str(engagement) or parts[1] != str(epoch):
        return False
    try:
        current = await redis_client.get(LOCK_KEY)  # type: ignore[attr-defined]
    except Exception:
        return False
    if isinstance(current, bytes):
        current = current.decode("utf-8")
    return bool(current == token)


class EgressLockLostError(Exception):
    """Le bail invoqué n'est plus le détenteur courant (fencing expiré)."""


def log_fencing_refusal(
    logger: object,
    *,
    component: str,
    engagement_id: object = None,
    epoch: object = None,
    task_id: object = None,
    reason: str,
) -> None:
    """Journalise un refus de fencing (DEC-013 TC-7), sans jamais divulguer
    le token ni le suffixe secret : engagement, epoch, tâche, composant et
    motif uniquement. ``logger`` doit exposer ``warning(msg)``."""
    warning = getattr(logger, "warning", None)
    if not callable(warning):
        return
    warning(
        "egress.fencing.refused component=%s engagement=%s epoch=%s task=%s reason=%s",
        component,
        engagement_id if engagement_id is not None else "-",
        epoch if epoch is not None else "-",
        task_id if task_id is not None else "-",
        reason,
    )
