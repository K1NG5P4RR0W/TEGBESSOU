"""Cycle de vie Egress de production (P1a.5.3 / V1-E2, conception §8–§10).

Câble bout en bout, sous le bail DEC-010, les composants existants :

1. `activate(engagement_id, lease)` — génération de la politique depuis le
   scope PG de l'engagement (séquence `policy_version`), signature Ed25519,
   publication atomique sous fencing, ATTENTE BORNÉE de l'accusé watcher
   (§9.2/§9.3), pose de la clé Redis informative (§9.4), journal PG
   (`egress_policy_log`) et audit. Une publication réussie NE vaut jamais
   activation : seule l'accusé horodaté liant version + contenu confirme.
2. `revoke(engagement_id, lease)` — publication de la révocation signée
   (réessais bornés), attente bornée de l'accusé de désactivation OU de
   non-activation (§10.2/C1), suppression de la clé informative, journal PG.
   Échec => `RevocationResult(confirmed=False)` : l'appelant RETIENT le
   verrou (A4), jamais d'assimilation échec/succès.
3. Hooks PhaseRunner (`activate_hook`/`revoke_hook`/`probe_hook`) — contrats
   de la composition de production.

Fail-closed partout : clé privée absente, volume inaccessible, accusé
absent/ambigu, timeout dépassé, Redis indisponible => refus/incident,
jamais d'ouverture. La clé Redis informative n'est JAMAIS une autorité
(C3) : les autorités restent la politique signée + le fencing Redis.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn, cast

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from redis.asyncio import Redis
from sqlalchemy import select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import settings
from app.execution.agent_task_gate import AgentTaskGate
from app.execution.phase_state import PhaseExecutionStatus
from app.models.tables import EgressPolicyLog, PhaseExecution
from app.security.audit import append_audit
from app.security.egress_lock import (
    EgressLock,
    EgressLockLostError,
    EgressLockUnavailable,
    LockLease,
)
from app.security.egress_policy import EgressPolicy
from app.security.egress_policy_activation import (
    POLICY_INFO_KEY_MARGIN_SECONDS,
    policy_active_key,
)
from app.security.egress_policy_generator import (
    EgressPolicyGenerationError,
    EgressPolicyGenerator,
    load_approved_osint_sources,
)
from app.security.egress_policy_publisher import (
    EgressPolicyPublicationError,
    EgressPolicyPublisher,
    PublicationUncertainError,
)

logger = logging.getLogger(__name__)

#: Skew d'horloge toléré (Gateways/watcher sur le même hôte Docker) pour
#: comparer `activated_at` de l'accusé à l'instant de publication.
_RECEIPT_CLOCK_SKEW_SECONDS = 2.0

#: Réessais bornés de publication de la révocation (§10.3 : 5 essais,
#: backoff 0,2 → 2 s, patron `_retry_redis` de ResilientWorker).
_REVOCATION_MAX_ATTEMPTS = 5
_REVOCATION_BACKOFF_START_SECONDS = 0.2
_REVOCATION_BACKOFF_MAX_SECONDS = 2.0

#: Poll des fichiers d'accusé (§9.3 : 0,5 s).
_RECEIPT_POLL_SECONDS = 0.5

#: Scripts Lua de la clé informative (R3) : lecture + écriture/suppression
#: conditionnelles à l'epoch en UNE exécution atomique côté Redis — la
#: séquence GET-puis-DEL/SET du cycle laissait une fenêtre où un successeur
#: pouvait poser sa clé entre le contrôle et l'action de l'ancien
#: propriétaire. Même patron que `EgressLock` (token-conditionnel).
_CLEAR_INFO_KEY_LUA = """
local v = redis.call('GET', KEYS[1])
if not v then return 0 end
local ok, p = pcall(cjson.decode, v)
if not ok then return 0 end
if p.epoch == tonumber(ARGV[1]) then return redis.call('DEL', KEYS[1]) end
return 0
"""

_SET_INFO_KEY_LUA = """
local v = redis.call('GET', KEYS[1])
if v then
  local ok, p = pcall(cjson.decode, v)
  if not ok then return 0 end
  if type(p.epoch) == 'number' and p.epoch > tonumber(ARGV[3]) then return 0 end
end
return redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2])
"""


class EgressCycleError(Exception):
    """Échec du cycle Egress de production (refus fail-closed)."""


class EgressCycleProvisionError(EgressCycleError):
    """Provisionnement du cycle incomplet (clés, volumes, sources OSINT)."""


@dataclass(frozen=True, slots=True)
class PolicyActivation:
    """Résultat d'une activation confirmée par accusé (§9.3)."""

    engagement_id: uuid.UUID
    policy: EgressPolicy
    published_at: dt.datetime

    @property
    def policy_context(self) -> dict[str, Any]:
        """Contexte de tâche propagé au Worker (§9.4, C3)."""
        return {
            "engagement_id": str(self.engagement_id),
            "policy_version": self.policy.policy_version,
            "content_hash": self.policy.content_hash,
        }


@dataclass(frozen=True, slots=True)
class RevocationResult:
    """Résultat d'une révocation : `confirmed` n'est vrai QUE sur accusé
    prouvant la désactivation ou la non-activation (A4/C1)."""

    confirmed: bool
    reason: str
    policy_version: int | None = None
    policy_id: uuid.UUID | None = None


@dataclass(frozen=True, slots=True)
class _RunSnapshot:
    """Instantané CAS d'un run pour ses écritures de révocation (R3).

    `revocation_state` + `egress_epoch`/`egress_token` lus AVANT l'opération :
    toute écriture de finalisation/compensation conditionne son `UPDATE` sur
    ce triplet exact (`IS NULL` inclus). Si un successeur a réécrit l'un des
    trois champs entre-temps, le CAS affecte 0 ligne — l'ancien propriétaire
    ne touche jamais l'état du successeur (fail-closed, jamais d'écriture
    aveugle). Le stamp `egress_epoch`/`egress_token` estampillé par le commit
    provisoire lie le run à l'opération (epoch/token du bail) sans nouveau
    schéma ni second verrou : ce sont les champs d'autorité déjà persistés à
    la création du run (`runs.py`, `create_run`).
    """

    run_id: uuid.UUID | None
    state: str | None = None
    epoch: int | None = None
    token: str | None = None


def _utc_now() -> dt.datetime:
    return dt.datetime.now(tz=dt.UTC)


def _dml_rowcount(result: Any) -> int:
    """Rowcount d'un UPDATE via `session.execute` (CursorResult runtime) —
    même motif typé que `execution.phase_state`."""
    return int(cast("CursorResult[Any]", result).rowcount or 0)


def _fencing_epoch_mismatch(receipt_epoch: object, lease_epoch: int) -> bool:
    """True si l'epoch porté par un accusé ne correspond PAS à l'epoch du bail
    courant (ou est invalide : booléen, non-entier, <= 0, absent).

    R1-B2 (V1-E2-R1) : comparaison d'ancrage fencing partagée par la
    finalisation d'activation et la confirmation de révocation. Un epoch
    invalide ou différent est toujours un désaccord (fail-closed) — jamais une
    autorité implicite.
    """
    return (
        isinstance(receipt_epoch, bool)
        or not isinstance(receipt_epoch, int)
        or receipt_epoch != lease_epoch
    )


def _read_receipt(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001 — accusé illisible = absent (fail-closed)
        return None


class EgressPolicyCycle:
    """Cycle publication → accusé → clé informative → révocation prouvée."""

    def __init__(
        self,
        *,
        sessionmaker: async_sessionmaker[AsyncSession],
        redis: Redis,
        policy_dir: Path,
        receipts_dir: Path,
        private_key: Ed25519PrivateKey,
        approved_osint_sources: list[str],
        ttl_seconds: int | None = None,
        activation_timeout_seconds: float | None = None,
        lock: EgressLock | None = None,
    ) -> None:
        self._sessions = sessionmaker
        self._redis = redis
        self._policy_dir = policy_dir
        self._receipts_dir = receipts_dir
        self._private_key = private_key
        self._osint_sources = approved_osint_sources
        self._ttl = dt.timedelta(seconds=ttl_seconds or settings.egress_policy_ttl_seconds)
        self._activation_timeout = (
            activation_timeout_seconds
            if activation_timeout_seconds is not None
            else settings.egress_activation_timeout_seconds
        )
        self._lock = lock
        self._publisher = EgressPolicyPublisher(policy_dir, public_key=private_key.public_key())
        # Anti-rejeu Gateway : dernier horizon d'accusé accepté par
        # engagement (mémoire de processus ; la preuve durable est
        # `egress_policy_log.activated_at`).
        self._last_horizon: dict[str, int] = {}
        # Dernière activation confirmée par engagement (pour la probe).
        self._last_activation: dict[str, PolicyActivation] = {}

    # ------------------------------------------------------------------ #
    # Génération + publication                                            #
    # ------------------------------------------------------------------ #

    async def _generate_and_publish(
        self,
        session: AsyncSession,
        engagement_id: uuid.UUID,
        lease: LockLease,
        *,
        revoke: bool,
        run_id: uuid.UUID | None,
    ) -> tuple[EgressPolicy, dt.datetime, EgressPolicyLog]:
        """Génère (politique ou révocation) et publie sous fencing.

        Retourne (politique signée, instant de publication, ligne journal).
        Lève `EgressCycleError` sur tout échec — l'ancien `current` du
        volume est préservé par le publisher (sauf incertitude post-bascule,
        traitée comme échec : jamais de succès annoncé sur durabilité
        incertaine).
        """
        generator = EgressPolicyGenerator(
            session,
            approved_osint_sources=self._osint_sources,
            private_key=self._private_key,
        )
        if revoke:
            policy = await generator.generate_revocation(engagement_id, ttl=self._ttl)
        else:
            policy = await generator.generate_for_engagement(
                engagement_id, ttl=self._ttl
            )
        gate = AgentTaskGate(session)
        scope_rules = await gate.load_scope_rules(engagement_id)

        log_row = EgressPolicyLog(
            engagement_id=engagement_id,
            policy_version=policy.policy_version,
            policy_id=policy.policy_id,
            content_hash=policy.content_hash,
            status="published",
            run_id=run_id,
        )
        session.add(log_row)
        await session.flush()
        published_at = _utc_now()
        try:
            await self._publisher.publish(
                policy,
                scope_rules=scope_rules,
                approved_osint_sources=self._osint_sources,
                now=published_at,
                audit_session=session,
                lock=self._lock,
                lease=lease,
            )
        except PublicationUncertainError as exc:
            log_row.status = "failed"
            await session.commit()
            raise EgressCycleError(
                f"publication Egress incertaine (durabilité non confirmée), "
                f"échec fermé : {exc}"
            ) from exc
        except EgressPolicyPublicationError as exc:
            log_row.status = "failed"
            await session.commit()
            raise EgressCycleError(f"publication Egress refusée : {exc}") from exc
        await session.commit()
        return policy, published_at, log_row

    async def _active_run(
        self, session: AsyncSession, engagement_id: uuid.UUID
    ) -> PhaseExecution | None:
        return cast(
            "PhaseExecution | None",
            await session.scalar(
                select(PhaseExecution)
                .where(
                    PhaseExecution.engagement_id == engagement_id,
                    PhaseExecution.status.in_(
                        [
                            s.value
                            for s in (
                                PhaseExecutionStatus.PENDING,
                                PhaseExecutionStatus.RUNNING,
                            )
                        ]
                    ),
                )
                .order_by(PhaseExecution.created_at.desc())
                .limit(1)
            ),
        )

    async def _revoke_target_run(
        self, session: AsyncSession, engagement_id: uuid.UUID
    ) -> PhaseExecution | None:
        """Run dont l'état de révocation doit être soldé.

        Le run actif d'abord ; sinon (le run est déjà SOLDÉ — cas nominal
        P1a.5.3 : la PhaseRunner révoque dans son `finally`, APRÈS que le
        run a été soldé `completed`/`failed`) le run le plus récent encore
        en `revocation_state='pending'`. Sans ce repli, l'état resterait
        `pending` après une révocation prouvée et le gate de libération
        (A4/M9) retiendrait le verrou à tort.
        """
        run = await self._active_run(session, engagement_id)
        if run is not None:
            return run
        return cast(
            "PhaseExecution | None",
            await session.scalar(
                select(PhaseExecution)
                .where(
                    PhaseExecution.engagement_id == engagement_id,
                    PhaseExecution.revocation_state == "pending",
                )
                .order_by(PhaseExecution.created_at.desc())
                .limit(1)
            ),
        )

    async def _run_snapshot(
        self,
        session: AsyncSession,
        engagement_id: uuid.UUID,
        run_id: uuid.UUID | None = None,
    ) -> _RunSnapshot:
        """Capture (run_id, revocation_state, egress_epoch, egress_token).

        `run_id` fourni (revoke-retry) : la ligne visée fait foi. Sinon :
        le run cible de révocation de l'engagement, s'il existe. À capturer
        AVANT toute attente/publication : c'est l'identité d'état contre
        laquelle les écritures conditionnelles (CAS) de l'opération seront
        gardées (R3, invariants 1-4).
        """
        run = None
        if run_id is not None:
            run = await session.get(PhaseExecution, run_id)
        if run is None:
            run = await self._revoke_target_run(session, engagement_id)
        if run is None:
            return _RunSnapshot(run_id=None)
        return _RunSnapshot(
            run_id=run.id,
            state=run.revocation_state,
            epoch=run.egress_epoch,
            token=run.egress_token,
        )

    @staticmethod
    def _eq(column: Any, value: Any) -> Any:
        """Condition SQL `colonne = valeur` ou `colonne IS NULL` (CAS exact)."""
        return column.is_(None) if value is None else column == value

    async def _cas_run_revocation_state(
        self,
        session: AsyncSession,
        *,
        run_id: uuid.UUID,
        expected_state: str | None,
        expected_epoch: int | None,
        expected_token: str | None,
        new_state: str,
        stamp_epoch: int | None,
        stamp_token: str | None,
    ) -> int:
        """`UPDATE` conditionnel du run (CAS R3) : 1 si l'état appartient
        toujours à l'opération, 0 si un successeur l'a réécrit entre-temps.
        Ne commit jamais (l'appelant décide de la transaction)."""
        result = await session.execute(
            update(PhaseExecution)
            .where(
                PhaseExecution.id == run_id,
                self._eq(PhaseExecution.revocation_state, expected_state),
                self._eq(PhaseExecution.egress_epoch, expected_epoch),
                self._eq(PhaseExecution.egress_token, expected_token),
            )
            .values(
                revocation_state=new_state,
                egress_epoch=stamp_epoch,
                egress_token=stamp_token,
            )
        )
        return _dml_rowcount(result)

    async def _transition_run_revocation(
        self,
        snapshot: _RunSnapshot,
        new_state: str,
        *,
        lease: LockLease | None = None,
    ) -> bool:
        """Transition CAS du run vers `new_state` (session dédiée).

        Conditionnée au triplet capturé dans `snapshot` ; si `lease` est
        fourni, le run est (re)stampé à son epoch/token (liaison d'autorité).
        Retourne False — sans toucher la ligne — si le run a disparu ou si
        son état ne correspond plus au snapshot (successeur entre-temps) :
        jamais d'écriture aveugle sur l'état d'autrui (R3).
        """
        if snapshot.run_id is None:
            return False
        async with self._sessions() as session:
            applied = await self._cas_run_revocation_state(
                session,
                run_id=snapshot.run_id,
                expected_state=snapshot.state,
                expected_epoch=snapshot.epoch,
                expected_token=snapshot.token,
                new_state=new_state,
                stamp_epoch=lease.epoch if lease is not None else snapshot.epoch,
                stamp_token=lease.token if lease is not None else snapshot.token,
            )
            await session.commit()
            return applied == 1

    # ------------------------------------------------------------------ #
    # Accusés (§9.2/§9.3)                                                 #
    # ------------------------------------------------------------------ #

    def _receipt_candidates(self, engagement_id: uuid.UUID | str) -> list[Path]:
        try:
            return sorted(self._receipts_dir.glob(f"receipt-{engagement_id}-v*.json"))
        except OSError:
            return []

    async def _wait_receipt(
        self,
        engagement_id: uuid.UUID,
        *,
        predicate: Any,
        published_at: dt.datetime,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any] | None:
        """Attend (borné, poll 0,5 s) un accusé satisfaisant `predicate`.

        Anti-rejeu Gateway : un accusé dont l'horizon est inférieur au
        dernier accepté pour cet engagement, ou antérieur à la publication
        (skew borné), est ignoré — jamais une preuve de fraîcheur inventée.
        """
        timeout = (
            timeout_seconds if timeout_seconds is not None else self._activation_timeout
        )
        deadline = time.monotonic() + timeout
        lower = published_at - dt.timedelta(seconds=_RECEIPT_CLOCK_SKEW_SECONDS)
        while time.monotonic() < deadline:
            for path in self._receipt_candidates(engagement_id):
                data = _read_receipt(path)
                if data is None or not predicate(data):
                    continue
                horizon = data.get("horizon")
                if not isinstance(horizon, int):
                    continue
                if horizon <= self._last_horizon.get(str(engagement_id), -1):
                    continue  # accusé plus ancien qu'un traitement déjà accepté
                activated_at_raw = data.get("activated_at")
                if not isinstance(activated_at_raw, str):
                    continue
                try:
                    activated_at = dt.datetime.fromisoformat(
                        activated_at_raw.replace("Z", "+00:00")
                    )
                except ValueError:
                    continue
                if activated_at < lower:
                    continue  # accusé antérieur à la publication : pas la preuve
                self._last_horizon[str(engagement_id)] = horizon
                return data
            await asyncio.sleep(_RECEIPT_POLL_SECONDS)
        return None

    async def _wait_activation_receipt(
        self,
        engagement_id: uuid.UUID,
        policy: EgressPolicy,
        published_at: dt.datetime,
    ) -> dict[str, Any] | None:
        def _is_activation(data: dict[str, Any]) -> bool:
            return (
                data.get("outcome") == "activated"
                and data.get("engagement_id") == str(engagement_id)
                and data.get("policy_id") == str(policy.policy_id)
                and data.get("policy_version") == policy.policy_version
                and data.get("content_hash") == policy.content_hash
                and data.get("status") == "active"
            )

        return await self._wait_receipt(
            engagement_id, predicate=_is_activation, published_at=published_at
        )

    async def _wait_deactivation_receipt(
        self,
        engagement_id: uuid.UUID,
        revocation: EgressPolicy,
        active_policy: EgressPolicy | None,
        published_at: dt.datetime,
    ) -> dict[str, Any] | None:
        """Accusé prouvant la désactivation OU la non-activation (C1) :

        - `deactivated_revoked` portant l'identité de la révocation publiée
          (le watcher a désactivé la politique active sous cette révocation) ;
        - `deactivated_expired` portant l'identité de la politique active
          (expiration naturelle pendant la fenêtre de révocation) ;
        - `rejected` portant l'identité de la révocation avec motif « statut
          révoqué » : le watcher a vu la révocation signée sans politique
          active => preuve de NON-activation (libération légitime, §9.3).

        Une révocation FORGÉE (signature invalide) est un rejet simple côté
        watcher qui n'écrit pas d'accusé de désactivation : sans accusé,
        l'incident reste bloquant.
        """
        revocation_id = str(revocation.policy_id)
        active_id = str(active_policy.policy_id) if active_policy is not None else None

        def _is_deactivation(data: dict[str, Any]) -> bool:
            outcome = data.get("outcome")
            if data.get("engagement_id") != str(engagement_id):
                return False
            if outcome == "deactivated_revoked":
                return data.get("policy_id") == revocation_id
            if outcome == "deactivated_expired":
                return active_id is not None and data.get("policy_id") == active_id
            if outcome == "rejected":
                return (
                    data.get("policy_id") == revocation_id
                    and data.get("reason") == "statut révoqué"
                )
            return False

        return await self._wait_receipt(
            engagement_id, predicate=_is_deactivation, published_at=published_at
        )

    # ------------------------------------------------------------------ #
    # Ancrage fencing de la finalisation (R1-B2, V1-E2-R1)                #
    # ------------------------------------------------------------------ #

    async def _activation_fencing_rejection(
        self, receipt: dict[str, Any] | None, lease: LockLease
    ) -> str | None:
        """Raison de refus de finalisation d'activation, ou ``None`` si la
        finalisation est autorisée.

        R1-B2 (V1-E2-R1) : la finalisation exige que l'accusé soit lié à
        l'autorité (epoch) qui a publié la politique **et** que le bail soit
        TOUJOURS courant au moment de la finalisation — pas seulement à la
        publication. Un accusé d'une ancienne/autre autorité, un epoch
        invalide, un bail perdu ou remplacé pendant l'attente, ou Redis
        indisponible à la revérification ⇒ refus fail-closed (jamais une
        activation finalisée sur un accusé d'un ancien epoch).
        """
        if receipt is None:
            return f"accusé absent sous {self._activation_timeout}s"
        epoch = receipt.get("fencing_epoch")
        if _fencing_epoch_mismatch(epoch, lease.epoch):
            return (
                f"epoch de fencing de l'accusé ({epoch!r}) différent de l'epoch "
                f"du bail ({lease.epoch}) — accusé d'une autre autorité"
            )
        if self._lock is not None:
            try:
                await self._lock.assert_current(lease)
            except EgressLockLostError as exc:
                return f"bail perdu ou remplacé pendant l'attente : {exc}"
            except EgressLockUnavailable as exc:
                return f"Redis indisponible à la revérification du bail : {exc}"
        return None

    async def _revocation_fencing_rejection(
        self,
        receipt: dict[str, Any] | None,
        lease: LockLease,
        *,
        active_policy: EgressPolicy | None,
    ) -> str | None:
        """Raison de refus de finalisation de révocation, ou ``None``.

        R2-A (V1-E2-R2) : corrige le défaut où `revoke()` ne revérifiait pas
        le bail après l'attente de l'accusé de désactivation — un ancien
        propriétaire pouvait finaliser administrative­ment une révocation
        après expiration/remplacement de son bail. Ordre fail-closed :

        1. correspondance d'epoch de l'accusé (revoked/rejected : epoch du
           bail de révocation ; expired : epoch de la politique active
           désactivée, sinon epoch du bail) — epoch invalide/absent = refus ;
        2. `assert_current(lease)` **après** l'attente : bail expiré, perdu,
           remplacé (nouvel epoch) ou Redis indisponible = refus. L'accusé
           peut être authentique et l'epoch concordant avec l'ancien bail :
           seul le bail courant fait autorité pour finaliser.
        """
        if receipt is None:
            return "accusé de désactivation absent (timeout borné)"
        outcome = receipt.get("outcome")
        epoch = receipt.get("fencing_epoch")
        if outcome in ("deactivated_revoked", "rejected"):
            if _fencing_epoch_mismatch(epoch, lease.epoch):
                return (
                    f"epoch de l'accusé de désactivation ({epoch!r}) "
                    f"≠ epoch du bail ({lease.epoch})"
                )
        elif outcome == "deactivated_expired":
            expected = lease.epoch
            if active_policy is not None and active_policy.fencing_epoch is not None:
                expected = active_policy.fencing_epoch
            if _fencing_epoch_mismatch(epoch, expected):
                return (
                    f"epoch de l'accusé d'expiration ({epoch!r}) "
                    f"≠ epoch attendu ({expected})"
                )
        if self._lock is not None:
            try:
                await self._lock.assert_current(lease)
            except EgressLockLostError as exc:
                return f"bail perdu ou remplacé pendant l'attente de l'accusé : {exc}"
            except EgressLockUnavailable as exc:
                return f"Redis indisponible à la revérification du bail : {exc}"
        return None

    async def _reject_activation(
        self,
        session: AsyncSession,
        engagement_id: uuid.UUID,
        policy: EgressPolicy,
        lease: LockLease,
        run_id: uuid.UUID | None,
        *,
        receipt_epoch: object,
        reason: str,
        snapshot: _RunSnapshot,
    ) -> NoReturn:
        """Échec fermé d'activation : état de révocation `pending`, audit,
        puis `EgressCycleError`. Ne retourne JAMAIS (NoReturn) : l'appelant
        peut ensuite traiter `receipt` comme nécessairement présent.

        La transition du run est un CAS sur le snapshot capturé avant
        publication (R3) : si un successeur a réécrit le run entre-temps,
        son état n'est jamais écrasé par l'ancien propriétaire.
        """
        if snapshot.run_id is not None:
            await self._cas_run_revocation_state(
                session,
                run_id=snapshot.run_id,
                expected_state=snapshot.state,
                expected_epoch=snapshot.epoch,
                expected_token=snapshot.token,
                new_state="pending",
                stamp_epoch=lease.epoch,
                stamp_token=lease.token,
            )
        await append_audit(
            session,
            action="egress.policy.activation_unconfirmed",
            engagement_id=engagement_id,
            target=str(policy.policy_id),
            params={
                "policy_version": policy.policy_version,
                "content_hash": policy.content_hash,
                "timeout_seconds": self._activation_timeout,
                "receipt_epoch": receipt_epoch,
                "lease_epoch": lease.epoch,
                "reason": reason,
            },
        )
        await session.commit()
        raise EgressCycleError(
            f"activation de la politique Egress non confirmée "
            f"({reason}) — échec fermé"
        )

    # ------------------------------------------------------------------ #
    # Clé Redis informative (§9.4 — JAMAIS une autorité)                  #
    # ------------------------------------------------------------------ #

    async def _set_info_key(self, lease: LockLease, policy: EgressPolicy) -> None:
        # R2-C : ne jamais écraser la clé informative d'un propriétaire
        # successor (epoch supérieur déjà posé) — l'ancien propriétaire ne
        # peut pas réimposer son contexte au worker du nouveau bail
        # (fail-closed : au pire l'absence/successeur fait foi).
        try:
            existing_raw = await self._redis.get(policy_active_key(str(policy.engagement_id)))
            if existing_raw is not None:
                existing_text = (
                    existing_raw.decode("utf-8", "replace")
                    if isinstance(existing_raw, bytes)
                    else str(existing_raw)
                )
                try:
                    existing_epoch = json.loads(existing_text).get("epoch")
                except Exception:  # noqa: BLE001 — illisible : on ne l'écrase pas
                    existing_epoch = None
                    logger.warning(
                        "clé informative Egress existante illisible, pose ignorée "
                        "(engagement=%s)",
                        policy.engagement_id,
                    )
                    return
                if isinstance(existing_epoch, int) and existing_epoch > lease.epoch:
                    logger.warning(
                        "clé informative Egress d'un epoch supérieur (%s > %s) "
                        "préservée, pose ignorée (engagement=%s)",
                        existing_epoch,
                        lease.epoch,
                        policy.engagement_id,
                    )
                    return
        except Exception:  # noqa: BLE001 — lecture best-effort (voir pose ci-dessous)
            logger.debug(
                "lecture de la clé informative existante échouée (best-effort)",
                exc_info=True,
            )
        payload = {
            "engagement_id": str(policy.engagement_id),
            "policy_version": policy.policy_version,
            "content_hash": policy.content_hash,
            "epoch": lease.epoch,
        }
        ttl_seconds = int((policy.expires_at - _utc_now()).total_seconds())
        ttl_seconds = max(ttl_seconds + POLICY_INFO_KEY_MARGIN_SECONDS, 1)
        try:
            try:
                # R3 : pose atomique conditionnée à l'epoch (Lua) — un
                # successeur qui pose sa clé entre la lecture ci-dessus et
                # la pose n'est jamais écrasé.
                await self._redis.eval(  # type: ignore[misc]
                    _SET_INFO_KEY_LUA,
                    1,
                    policy_active_key(str(policy.engagement_id)),
                    json.dumps(payload),
                    str(ttl_seconds * 1000),
                    str(lease.epoch),
                )
            except Exception:  # noqa: BLE001 — repli contrôlé (voir garde ci-dessus)
                await self._redis.set(
                    policy_active_key(str(policy.engagement_id)),
                    json.dumps(payload),
                    ex=ttl_seconds,
                )
        except Exception as exc:  # noqa: BLE001 — Redis indisponible : l'activation
            # reste prouvée par l'accusé volume ; la clé est un complément
            # informatif — son absence refusera côté worker (fail-closed).
            logger.error(
                "pose de la clé informative Egress échouée (engagement=%s) : %s",
                policy.engagement_id,
                exc,
            )

    async def _clear_info_key(
        self, engagement_id: uuid.UUID, expected_epoch: int | None = None
    ) -> None:
        """Suppression CONDITIONNELLE de la clé informative (R2-A/R2-C).

        Sans epoch attendu : suppression historique inconditionnelle.
        Avec epoch attendu : la clé n'est supprimée que si son payload
        porte cet epoch — un ancien propriétaire finalisant après perte
        du bail ne peut pas effacer la clé posée par le successeur.
        Payload illisible ou d'un autre epoch => clé préservée (le TTL
        borné purge) : jamais de suppression aveugle d'une autorité.
        """
        key = policy_active_key(str(engagement_id))
        try:
            if expected_epoch is not None:
                try:
                    # R3 : suppression atomique conditionnelle à l'epoch
                    # (Lua) — aucun GET/DEL non atomique où le successeur
                    # pourrait poser sa clé entre contrôle et suppression.
                    await self._redis.eval(  # type: ignore[misc]
                        _CLEAR_INFO_KEY_LUA, 1, key, str(expected_epoch)
                    )
                    return
                except Exception:  # noqa: BLE001 — repli contrôlé ci-dessous
                    logger.debug(
                        "eval de suppression conditionnelle indisponible "
                        "(engagement=%s), repli GET+DEL contrôlé",
                        engagement_id,
                        exc_info=True,
                    )
                raw = await self._redis.get(key)
                if raw is None:
                    return
                text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
                try:
                    payload_epoch = json.loads(text).get("epoch")
                except Exception:  # noqa: BLE001 — illisible : ne pas supprimer
                    payload_epoch = None
                if payload_epoch != expected_epoch:
                    logger.warning(
                        "clé informative Egress préservée (epoch=%r ≠ %s, "
                        "engagement=%s) : suppression refusée",
                        payload_epoch,
                        expected_epoch,
                        engagement_id,
                    )
                    return
            await self._redis.delete(key)
        except Exception:  # noqa: BLE001 — best-effort ; le TTL borné suffit
            logger.warning(
                "suppression de la clé informative Egress échouée (engagement=%s)",
                engagement_id,
                exc_info=True,
            )

    # ------------------------------------------------------------------ #
    # Cycle public                                                        #
    # ------------------------------------------------------------------ #

    async def activate(
        self, engagement_id: uuid.UUID, lease: LockLease, *, run_id: uuid.UUID | None = None
    ) -> PolicyActivation:
        """Génère, publie sous fencing, confirme par accusé, pose la clé
        informative. Lève `EgressCycleError` sur tout échec (fail-closed)."""
        if lease.engagement_id != engagement_id:
            raise EgressCycleError(
                "bail Egress incohérent avec l'engagement de la politique"
            )
        async with self._sessions() as session:
            if run_id is None:
                run = await self._active_run(session, engagement_id)
                run_id = run.id if run is not None else None
            # R3 : snapshot CAS du run AVANT publication — identité d'état
            # contre laquelle toutes les écritures de l'opération seront
            # conditionnées (jamais d'écriture aveugle post-takeover).
            snapshot = await self._run_snapshot(session, engagement_id, run_id)
            run_id = snapshot.run_id
            try:
                policy, published_at, log_row = await self._generate_and_publish(
                    session, engagement_id, lease, revoke=False, run_id=run_id
                )
            except EgressPolicyGenerationError as exc:
                raise EgressCycleError(f"génération de politique refusée : {exc}") from exc

            receipt = await self._wait_activation_receipt(
                engagement_id, policy, published_at
            )
            # R1-B2 (V1-E2-R1) : la finalisation est conditionnée à l'ancrage
            # fencing — epoch de l'accusé == epoch du bail ET bail toujours
            # courant APRÈS l'attente. Timeout / accusé absent / accusé d'une
            # autre autorité / bail perdu ou remplacé pendant l'attente ⇒
            # échec fermé : la politique peut être sur le volume mais JAMAIS
            # considérée activée ; l'appelant tentera la révocation.
            if receipt is None:
                await self._reject_activation(
                    session,
                    engagement_id,
                    policy,
                    lease,
                    run_id,
                    receipt_epoch=None,
                    reason=f"accusé absent sous {self._activation_timeout}s",
                    snapshot=snapshot,
                )
            fencing_rejection = await self._activation_fencing_rejection(
                receipt, lease
            )
            if fencing_rejection is not None:
                await self._reject_activation(
                    session,
                    engagement_id,
                    policy,
                    lease,
                    run_id,
                    receipt_epoch=receipt.get("fencing_epoch"),
                    reason=fencing_rejection,
                    snapshot=snapshot,
                )

            # R3 — commit PROVISOIRE horodaté (identité d'opération) : CAS
            # sur la ligne journal (activated_at encore NULL, identité
            # engagement/version/politique). Aucun audit définitif ici ;
            # le run n'est pas touché (le gate A4/M9 reste fermé).
            activated_at = _utc_now()
            provisional = await session.execute(
                update(EgressPolicyLog)
                .where(
                    EgressPolicyLog.id == log_row.id,
                    EgressPolicyLog.engagement_id == engagement_id,
                    EgressPolicyLog.policy_version == policy.policy_version,
                    EgressPolicyLog.policy_id == policy.policy_id,
                    EgressPolicyLog.activated_at.is_(None),
                )
                .values(
                    activated_at=activated_at,
                    ack_content_hash=receipt.get("content_hash"),
                )
            )
            if _dml_rowcount(provisional) != 1:
                await self._reject_activation(
                    session,
                    engagement_id,
                    policy,
                    lease,
                    run_id,
                    receipt_epoch=receipt.get("fencing_epoch"),
                    reason="ligne journal déjà finalisée (CAS provisoire refusé)",
                    snapshot=snapshot,
                )
            await append_audit(
                session,
                action="egress.policy.activation_provisional",
                engagement_id=engagement_id,
                target=str(policy.policy_id),
                params={
                    "policy_version": policy.policy_version,
                    "content_hash": policy.content_hash,
                    "ack_content_hash": receipt.get("content_hash"),
                    "watcher_instance": receipt.get("watcher_instance"),
                    "horizon": receipt.get("horizon"),
                    "lease_epoch": lease.epoch,
                    "provisional_at": activated_at.isoformat(),
                    "stage": "provisional",
                },
            )
            await session.commit()

        # R3 — revérification du bail APRÈS le commit provisoire. Perte ou
        # indisponibilité ⇒ compensation CONDITIONNELLE (CAS sur
        # l'horodatage exact écrit ci-dessus) : seules nos écritures sont
        # retirées, l'état d'un successeur n'est jamais effacé.
        post_commit_rejection: str | None = None
        if self._lock is not None:
            try:
                await self._lock.assert_current(lease)
            except EgressLockLostError as exc:
                post_commit_rejection = f"bail perdu avant confirmation finale : {exc}"
            except EgressLockUnavailable as exc:
                post_commit_rejection = (
                    f"Redis indisponible à la confirmation finale : {exc}"
                )
        if post_commit_rejection is not None:
            compensated = await self._compensate_activation_provisional(
                log_row_id=log_row.id,
                engagement_id=engagement_id,
                policy=policy,
                activated_at=activated_at,
                reason=post_commit_rejection,
            )
            comp_note = (
                "appliquée aux seules écritures de l'opération"
                if compensated
                else "sans effet (état successeur préservé)"
            )
            raise EgressCycleError(
                f"activation de la politique Egress non confirmée "
                f"({post_commit_rejection}) — compensation {comp_note}"
                f" — échec fermé"
            )

        # R3 — confirmation DÉFINITIVE : audit `activated` + transition CAS
        # du run (`pending` stampée epoch/token du bail) dans une même
        # transaction. Si le successeur a stampé le run entre-temps, le CAS
        # affecte 0 ligne ⇒ même compensation conditionnelle, jamais
        # d'écrasement.
        async with self._sessions() as session:
            run_applied = True
            if snapshot.run_id is not None:
                applied = await self._cas_run_revocation_state(
                    session,
                    run_id=snapshot.run_id,
                    expected_state=snapshot.state,
                    expected_epoch=snapshot.epoch,
                    expected_token=snapshot.token,
                    new_state="pending",
                    stamp_epoch=lease.epoch,
                    stamp_token=lease.token,
                )
                run_applied = applied == 1
            if not run_applied:
                await session.rollback()
            else:
                await append_audit(
                    session,
                    action="egress.policy.activated",
                    engagement_id=engagement_id,
                    target=str(policy.policy_id),
                    params={
                        "policy_version": policy.policy_version,
                        "content_hash": policy.content_hash,
                        "ack_content_hash": receipt.get("content_hash"),
                        "watcher_instance": receipt.get("watcher_instance"),
                        "horizon": receipt.get("horizon"),
                        "lease_epoch": lease.epoch,
                        "provisional_at": activated_at.isoformat(),
                        "stage": "definitive",
                    },
                )
                await session.commit()
        if not run_applied:
            await self._compensate_activation_provisional(
                log_row_id=log_row.id,
                engagement_id=engagement_id,
                policy=policy,
                activated_at=activated_at,
                reason="run réécrit par un successeur avant confirmation définitive (CAS refusé)",
            )
            raise EgressCycleError(
                "activation de la politique Egress non confirmée "
                "(run réécrit par un successeur avant confirmation définitive) "
                "— échec fermé"
            )

        await self._set_info_key(lease, policy)
        activation = PolicyActivation(
            engagement_id=engagement_id, policy=policy, published_at=published_at
        )
        self._last_activation[str(engagement_id)] = activation
        return activation

    async def _compensate_activation_provisional(
        self,
        *,
        log_row_id: int,
        engagement_id: uuid.UUID,
        policy: EgressPolicy,
        activated_at: dt.datetime,
        reason: str,
    ) -> bool:
        """Compensation CONDITIONNELLE du commit provisoire d'activation (R3).

        Ne retire `activated_at`/`ack_content_hash` que si la ligne porte
        encore EXACTEMENT l'horodatage et l'identité écrits par cette
        opération (CAS). Idempotente : un second appel (déjà compensé ou
        ligne réécrite par un successeur) affecte 0 ligne et ne touche rien.
        L'incident est audité avec le résultat réel de la compensation.
        """
        async with self._sessions() as session:
            result = await session.execute(
                update(EgressPolicyLog)
                .where(
                    EgressPolicyLog.id == log_row_id,
                    EgressPolicyLog.engagement_id == engagement_id,
                    EgressPolicyLog.policy_version == policy.policy_version,
                    EgressPolicyLog.policy_id == policy.policy_id,
                    EgressPolicyLog.activated_at == activated_at,
                )
                .values(activated_at=None, ack_content_hash=None)
            )
            applied = _dml_rowcount(result) == 1
            await append_audit(
                session,
                action="egress.policy.activation_unconfirmed",
                engagement_id=engagement_id,
                target=str(policy.policy_id),
                params={
                    "policy_version": policy.policy_version,
                    "reason": reason,
                    "stage": "post_commit_compensation",
                    "provisional_at": activated_at.isoformat(),
                    "compensation_applied": applied,
                },
            )
            await session.commit()
            return applied

    async def _compensate_revocation_provisional(
        self,
        *,
        engagement_id: uuid.UUID,
        revocation: EgressPolicy,
        log_row_id: int,
        provisional_at: dt.datetime,
        snapshot: _RunSnapshot,
        lease: LockLease,
        reason: str,
        outcome: object,
        receipt_epoch: object = None,
    ) -> dict[str, Any]:
        """Compensation CONDITIONNELLE du commit provisoire de révocation (R3).

        Une seule transaction, deux CAS atomiques ordonnés ligne journal
        puis run :

        1. ligne journal : `revoked_at`/`deactivated_at` effacés UNIQUEMENT
           si la ligne porte encore exactement l'horodatage provisoire de
           CETTE opération et son identité (engagement/version/politique).
           Jamais de `NULL` aveugle : une ligne réécrite (confirmée ou
           re-provisoisée) par un successeur n'est jamais touchée.
        2. run : transition vers `failed_incident` UNIQUEMENT si (a) le CAS
           journal a appliqué (l'état incriminé est bien le nôtre) ET
           (b) le triplet (revocation_state, egress_epoch, egress_token)
           est encore celui stampé par le commit provisoire de cette
           opération. Si le successeur a stampé/réécrit le run, son état
           reste intact.

        Idempotente : rejeu (déjà compensé) ou état successeur ⇒ CAS à 0
        ligne, aucun effet, résultat audité tel quel (`already_compensated`
        / `superseded_by_successor` / `applied` / `log_only`) — jamais un
        succès inventé, jamais un échec masqué par un simple logging.
        """
        async with self._sessions() as session:
            log_result = await session.execute(
                update(EgressPolicyLog)
                .where(
                    EgressPolicyLog.id == log_row_id,
                    EgressPolicyLog.engagement_id == engagement_id,
                    EgressPolicyLog.policy_version == revocation.policy_version,
                    EgressPolicyLog.policy_id == revocation.policy_id,
                    EgressPolicyLog.revoked_at == provisional_at,
                    EgressPolicyLog.deactivated_at == provisional_at,
                )
                .values(revoked_at=None, deactivated_at=None)
            )
            log_applied = _dml_rowcount(log_result) == 1
            run_applied = False
            if log_applied and snapshot.run_id is not None:
                run_applied = (
                    await self._cas_run_revocation_state(
                        session,
                        run_id=snapshot.run_id,
                        # État laissé par le commit provisoire (snapshot, ou
                        # 'pending' s'il était NULL — voir revoke()).
                        expected_state=snapshot.state or "pending",
                        expected_epoch=lease.epoch,
                        expected_token=lease.token,
                        new_state="failed_incident",
                        stamp_epoch=lease.epoch,
                        stamp_token=lease.token,
                    )
                    == 1
                )
            if not log_applied:
                current = await session.scalar(
                    select(EgressPolicyLog.revoked_at).where(
                        EgressPolicyLog.id == log_row_id
                    )
                )
                # Ligne absente ou NULL (déjà compensée par un rejeu) vs
                # horodatage d'un successeur (jamais le nôtre).
                result_kind = (
                    "already_compensated" if current is None else "superseded_by_successor"
                )
            elif snapshot.run_id is None or run_applied:
                result_kind = "applied"
            else:
                result_kind = "log_only_successor_run_preserved"
            await append_audit(
                session,
                action="egress.policy.revocation_failed",
                engagement_id=engagement_id,
                target=str(revocation.policy_id),
                params={
                    "policy_version": revocation.policy_version,
                    "outcome": outcome,
                    "reason": reason,
                    "receipt_epoch": receipt_epoch,
                    "lease_epoch": lease.epoch,
                    "stage": "post_commit_compensation",
                    "operation_id": str(revocation.policy_id),
                    "provisional_at": provisional_at.isoformat(),
                    "compensation_result": result_kind,
                    "log_compensated": log_applied,
                    "run_compensated": run_applied,
                },
            )
            await session.commit()
            return {
                "result": result_kind,
                "log_compensated": log_applied,
                "run_compensated": run_applied,
            }

    async def revoke(
        self,
        engagement_id: uuid.UUID,
        lease: LockLease,
        *,
        run_id: uuid.UUID | None = None,
        active_policy: EgressPolicy | None = None,
    ) -> RevocationResult:
        """Révocation signée avec réessais bornés + attente bornée de
        l'accusé de désactivation/non-activation (A4/C1).

        `confirmed=True` UNIQUEMENT sur accusé prouvant l'effet. Toute
        panne (publication, fencing, accusé) => `confirmed=False` :
        l'appelant retient le verrou (rétention volontaire §10.3).
        """
        if lease.engagement_id != engagement_id:
            return RevocationResult(False, "lease_engagement_mismatch")
        # Court-circuit : aucune politique publiée dans ce run (état PG
        # `not_needed` posé à la création par la Run API) => rien à révoquer,
        # libération légitime immédiate. Un état inconnu/absent procède
        # normalement (révocation défensive, accusé exigé).
        # R3 : snapshot CAS du run cible AVANT publication/attente — toutes
        # les écritures de cette opération (échecs, provisoire, définitive,
        # compensation) seront conditionnées à ce triplet exact.
        async with self._sessions() as session:
            snapshot = await self._run_snapshot(session, engagement_id, run_id)
        if snapshot.run_id is not None:
            run_id = snapshot.run_id
        if snapshot.state == "not_needed":
            return RevocationResult(True, "aucune_politique_publiee")
        last_error = "révocation non publiée"
        revocation: EgressPolicy | None = None
        published_at: dt.datetime | None = None
        for attempt in range(1, _REVOCATION_MAX_ATTEMPTS + 1):
            # Fencing revérifié AVANT chaque tentative : un ancien
            # détenteur ne publie jamais (décision de rétention immédiate).
            if self._lock is not None:
                try:
                    await self._lock.assert_current(lease)
                except EgressLockLostError as exc:
                    return RevocationResult(False, f"fencing_perdu : {exc}")
                except EgressLockUnavailable as exc:
                    return RevocationResult(False, f"redis_indisponible : {exc}")
            try:
                async with self._sessions() as session:
                    if run_id is None:
                        run = await self._active_run(session, engagement_id)
                        run_id = run.id if run is not None else None
                    revocation, published_at, _log = await self._generate_and_publish(
                        session, engagement_id, lease, revoke=True, run_id=run_id
                    )
                break
            except EgressCycleError as exc:
                last_error = str(exc)
            except EgressPolicyGenerationError as exc:
                last_error = str(exc)
            except EgressLockUnavailable as exc:
                return RevocationResult(False, f"redis_indisponible : {exc}")
            if attempt < _REVOCATION_MAX_ATTEMPTS:
                backoff = min(
                    _REVOCATION_BACKOFF_START_SECONDS * (2 ** (attempt - 1)),
                    _REVOCATION_BACKOFF_MAX_SECONDS,
                )
                await asyncio.sleep(backoff)
        if revocation is None or published_at is None:
            async with self._sessions() as session:
                await append_audit(
                    session,
                    action="egress.policy.revocation_failed",
                    engagement_id=engagement_id,
                    params={"attempts": _REVOCATION_MAX_ATTEMPTS, "error": last_error[:512]},
                )
                await session.commit()
            await self._transition_run_revocation(
                snapshot, "failed_incident", lease=lease
            )
            return RevocationResult(False, last_error)

        receipt = await self._wait_deactivation_receipt(
            engagement_id, revocation, active_policy, published_at
        )
        if receipt is None:
            async with self._sessions() as session:
                await append_audit(
                    session,
                    action="egress.policy.revocation_failed",
                    engagement_id=engagement_id,
                    target=str(revocation.policy_id),
                    params={
                        "policy_version": revocation.policy_version,
                        "reason": "accusé de désactivation absent (timeout borné)",
                    },
                )
                await session.commit()
            await self._transition_run_revocation(
                snapshot, "failed_incident", lease=lease
            )
            return RevocationResult(
                False,
                "accusé de désactivation absent sous le timeout borné — "
                "verrou conservé (A4)",
                policy_version=revocation.policy_version,
                policy_id=revocation.policy_id,
            )

        # R1-B2 + R2-A (V1-E2-R2) : la finalisation administrative exige
        # (1) l'accusé lié à l'autorité (epoch concordant, cf.
        # `deactivated_revoked`/`rejected` = epoch du bail de révocation,
        # `deactivated_expired` = epoch de la politique active expirée) ET
        # (2) le bail TOUJOURS courant APRÈS l'attente — pas seulement avant
        # publication. Bail expiré/perdu/remplacé pendant l'attente ou Redis
        # indisponible ⇒ refus fail-closed : aucune mise à jour PG de
        # confirmation, aucune suppression de clé informative, verrou
        # conservé (A4). L'application effective du deny par le watcher
        # (dataplane) reste vraie mais n'est plus présentée comme une
        # confirmation administrative par un ancien propriétaire.
        fencing_rejection = await self._revocation_fencing_rejection(
            receipt, lease, active_policy=active_policy
        )
        if fencing_rejection is not None:
            async with self._sessions() as session:
                await append_audit(
                    session,
                    action="egress.policy.revocation_failed",
                    engagement_id=engagement_id,
                    target=str(revocation.policy_id),
                    params={
                        "policy_version": revocation.policy_version,
                        "outcome": receipt.get("outcome"),
                        "reason": fencing_rejection,
                        "receipt_epoch": receipt.get("fencing_epoch"),
                        "lease_epoch": lease.epoch,
                    },
                )
                await session.commit()
            await self._transition_run_revocation(
                snapshot, "failed_incident", lease=lease
            )
            return RevocationResult(
                False,
                f"{fencing_rejection} — verrou conservé (A4)",
                policy_version=revocation.policy_version,
                policy_id=revocation.policy_id,
            )

        # R3 — commit PROVISOIRE (identité d'opération = horodatage unique) :
        # - ligne journal : CAS `revoked_at/deactivated_at IS NULL` (avec
        #   engagement/version/politique) → les deux = `provisional_at` ;
        # - run : CAS sur le snapshot d'entrée → état inchangé, stampé
        #   epoch/token du bail (le gate A4/M9 ne s'ouvre PAS : l'état reste
        #   celui d'avant, typiquement `pending`) ;
        # - audit PROVISOIRE seulement : aucun `egress.policy.revoked`
        #   définitif n'est émis avant la confirmation finale.
        # Refus de l'un des CAS ⇒ rollback complet du provisoire, incident
        # audité, état du successeur (s'il a stampé le run) intouché.
        provisional_at = _utc_now()
        log_row_id: int | None = None
        provisional_rejection: str | None = None
        async with self._sessions() as session:
            log_row = await session.scalar(
                select(EgressPolicyLog).where(
                    EgressPolicyLog.engagement_id == engagement_id,
                    EgressPolicyLog.policy_version == revocation.policy_version,
                    EgressPolicyLog.policy_id == revocation.policy_id,
                )
            )
            if log_row is None:
                provisional_rejection = "ligne journal de révocation absente"
            else:
                log_row_id = log_row.id
                log_cas = await session.execute(
                    update(EgressPolicyLog)
                    .where(
                        EgressPolicyLog.id == log_row.id,
                        EgressPolicyLog.engagement_id == engagement_id,
                        EgressPolicyLog.policy_version == revocation.policy_version,
                        EgressPolicyLog.policy_id == revocation.policy_id,
                        EgressPolicyLog.revoked_at.is_(None),
                        EgressPolicyLog.deactivated_at.is_(None),
                    )
                    .values(revoked_at=provisional_at, deactivated_at=provisional_at)
                )
                if _dml_rowcount(log_cas) != 1:
                    provisional_rejection = (
                        "ligne journal déjà finalisée (CAS provisoire refusé)"
                    )
                elif snapshot.run_id is not None:
                    run_cas = await self._cas_run_revocation_state(
                        session,
                        run_id=snapshot.run_id,
                        expected_state=snapshot.state,
                        expected_epoch=snapshot.epoch,
                        expected_token=snapshot.token,
                        new_state=snapshot.state or "pending",
                        stamp_epoch=lease.epoch,
                        stamp_token=lease.token,
                    )
                    # `new_state` ci-dessus vaut l'état snapshot (ou 'pending'
                    # s'il était NULL) : le CAS compare l'état AVANT update.
                    if run_cas != 1:
                        provisional_rejection = (
                            "run réécrit par un successeur avant le commit "
                            "provisoire (CAS refusé)"
                        )
            if provisional_rejection is not None:
                await session.rollback()
            else:
                await append_audit(
                    session,
                    action="egress.policy.revocation_provisional",
                    engagement_id=engagement_id,
                    target=str(revocation.policy_id),
                    params={
                        "policy_version": revocation.policy_version,
                        "outcome": receipt.get("outcome"),
                        "deactivated_policy_version": receipt.get(
                            "deactivated_policy_version"
                        ),
                        "watcher_instance": receipt.get("watcher_instance"),
                        "receipt_epoch": receipt.get("fencing_epoch"),
                        "lease_epoch": lease.epoch,
                        "operation_id": str(revocation.policy_id),
                        "provisional_at": provisional_at.isoformat(),
                        "stage": "provisional",
                    },
                )
                await session.commit()
        if provisional_rejection is not None:
            async with self._sessions() as session:
                await append_audit(
                    session,
                    action="egress.policy.revocation_failed",
                    engagement_id=engagement_id,
                    target=str(revocation.policy_id),
                    params={
                        "policy_version": revocation.policy_version,
                        "outcome": receipt.get("outcome"),
                        "reason": provisional_rejection,
                        "receipt_epoch": receipt.get("fencing_epoch"),
                        "lease_epoch": lease.epoch,
                        "stage": "provisional_refused",
                    },
                )
                await session.commit()
            await self._transition_run_revocation(
                snapshot, "failed_incident", lease=lease
            )
            return RevocationResult(
                False,
                f"{provisional_rejection} — verrou conservé (A4)",
                policy_version=revocation.policy_version,
                policy_id=revocation.policy_id,
            )

        # R3 — revérification du bail APRÈS le commit provisoire. Perte ou
        # indisponibilité ⇒ compensation CONDITIONNELLE (voir helper) :
        # seules les écritures de cette opération sont retirées ; l'état
        # légitime d'un successeur (lignes modifiées entre-temps) est
        # préservé. Aucune confirmation définitive, aucune suppression de
        # clé, aucune purge d'activation en mémoire.
        if self._lock is not None:
            post_commit_rejection: str | None = None
            try:
                await self._lock.assert_current(lease)
            except EgressLockLostError as exc:
                post_commit_rejection = f"bail perdu avant confirmation finale : {exc}"
            except EgressLockUnavailable as exc:
                post_commit_rejection = (
                    f"Redis indisponible à la confirmation finale : {exc}"
                )
            if post_commit_rejection is not None:
                if log_row_id is None:  # provisoire appliqué ci-dessus : invariant
                    return RevocationResult(
                        False,
                        "ligne provisoire introuvable — verrou conservé (A4)",
                        policy_version=revocation.policy_version,
                        policy_id=revocation.policy_id,
                    )
                compensation = await self._compensate_revocation_provisional(
                    engagement_id=engagement_id,
                    revocation=revocation,
                    log_row_id=log_row_id,
                    provisional_at=provisional_at,
                    snapshot=snapshot,
                    lease=lease,
                    reason=post_commit_rejection,
                    outcome=receipt.get("outcome"),
                    receipt_epoch=receipt.get("fencing_epoch"),
                )
                return RevocationResult(
                    False,
                    f"{post_commit_rejection} — compensation "
                    f"{compensation['result']} — verrou conservé (A4)",
                    policy_version=revocation.policy_version,
                    policy_id=revocation.policy_id,
                )

        # R3 — confirmation DÉFINITIVE : CAS du run (triplet provisoire →
        # `confirmed`, stampé du bail) + audit définitif `revoked` dans la
        # même transaction. Si un successeur a stampé le run entre la
        # revérification et cette transaction, le CAS affecte 0 ligne :
        # rollback, compensation conditionnelle (journal seul si le run
        # appartient au successeur), refus — jamais d'audit définitif ni
        # d'écrasement.
        async with self._sessions() as session:
            run_applied = True
            if snapshot.run_id is not None:
                provisional_state = snapshot.state or "pending"
                applied = await self._cas_run_revocation_state(
                    session,
                    run_id=snapshot.run_id,
                    expected_state=provisional_state,
                    expected_epoch=lease.epoch,
                    expected_token=lease.token,
                    new_state="confirmed",
                    stamp_epoch=lease.epoch,
                    stamp_token=lease.token,
                )
                run_applied = applied == 1
            if not run_applied:
                await session.rollback()
            else:
                await append_audit(
                    session,
                    action="egress.policy.revoked",
                    engagement_id=engagement_id,
                    target=str(revocation.policy_id),
                    params={
                        "policy_version": revocation.policy_version,
                        "outcome": receipt.get("outcome"),
                        "deactivated_policy_version": receipt.get(
                            "deactivated_policy_version"
                        ),
                        "watcher_instance": receipt.get("watcher_instance"),
                        "receipt_epoch": receipt.get("fencing_epoch"),
                        "lease_epoch": lease.epoch,
                        "operation_id": str(revocation.policy_id),
                        "provisional_at": provisional_at.isoformat(),
                        "stage": "definitive",
                    },
                )
                await session.commit()
        if not run_applied:
            if log_row_id is None:  # provisoire appliqué ci-dessus : invariant
                return RevocationResult(
                    False,
                    "ligne provisoire introuvable — verrou conservé (A4)",
                    policy_version=revocation.policy_version,
                    policy_id=revocation.policy_id,
                )
            compensation = await self._compensate_revocation_provisional(
                engagement_id=engagement_id,
                revocation=revocation,
                log_row_id=log_row_id,
                provisional_at=provisional_at,
                snapshot=snapshot,
                lease=lease,
                reason=(
                    "run réécrit par un successeur avant confirmation "
                    "définitive (CAS refusé)"
                ),
                outcome=receipt.get("outcome"),
                receipt_epoch=receipt.get("fencing_epoch"),
            )
            return RevocationResult(
                False,
                "run réécrit par un successeur avant confirmation définitive — "
                f"compensation {compensation['result']} — verrou conservé (A4)",
                policy_version=revocation.policy_version,
                policy_id=revocation.policy_id,
            )
        await self._clear_info_key(engagement_id, expected_epoch=lease.epoch)
        self._last_activation.pop(str(engagement_id), None)
        return RevocationResult(
            True,
            f"désactivation prouvée par accusé ({receipt.get('outcome')})",
            policy_version=revocation.policy_version,
            policy_id=revocation.policy_id,
        )

    # ------------------------------------------------------------------ #
    # Hooks PhaseRunner (contrats de composition)                         #
    # ------------------------------------------------------------------ #

    async def activate_hook(
        self, engagement_id: uuid.UUID, lease: LockLease
    ) -> dict[str, Any]:
        """Contrat `egress_policy_activate` du PhaseRunner : retourne le
        contexte de tâche (§9.4) stampé ensuite sur les AgentTask réseau."""
        activation = await self.activate(engagement_id, lease)
        context = activation.policy_context
        context["epoch"] = lease.epoch
        return context

    async def revoke_hook(self, engagement_id: uuid.UUID, lease: LockLease) -> bool:
        """Contrat `egress_policy_revoke` du PhaseRunner : `True` =
        désactivation prouvée par accusé, `False` = non prouvée (le
        PhaseRunner retient alors le verrou, A4)."""
        result = await self.revoke(engagement_id, lease)
        if not result.confirmed:
            logger.error(
                "egress.policy.revocation_failed engagement=%s raison=%s — "
                "verrou conservé (A4)",
                engagement_id,
                result.reason,
            )
        return result.confirmed

    async def probe_hook(self) -> bool:
        """Contrat `egress_policy_probe` : l'accusé d'activation de la
        dernière activation confirmée de ce processus est-il présent ?
        (L'attente bornée est déjà faite par `activate` ; la probe sert de
        revérification légère dans `_await_policy_activation`.)"""
        for engagement_id, activation in list(self._last_activation.items()):
            policy = activation.policy
            for path in self._receipt_candidates(engagement_id):
                data = _read_receipt(path)
                if (
                    data is not None
                    and data.get("outcome") == "activated"
                    and data.get("policy_id") == str(policy.policy_id)
                    and data.get("content_hash") == policy.content_hash
                ):
                    return True
        # Aucune activation en mémoire : rien à confirmer (pas d'ouverture).
        return not self._last_activation


def build_egress_policy_cycle(
    *,
    sessionmaker: async_sessionmaker[AsyncSession],
    redis: Redis,
    lock: EgressLock | None = None,
) -> EgressPolicyCycle | None:
    """Fabrique de production (lifespan/composition) — fail-closed.

    Retourne `None` (aucun hook câblé = comportement historique, garde
    S4.1/S5 R1 en vigueur) tant que TOUTES les conditions ne sont pas
    remplies : mode dynamique déclaré (`EGRESS_DYNAMIC=1` canonique),
    clé privée Ed25519 présente, volumes politiques/accusés présents,
    sources OSINT curées lisibles. Aucune clé éphémère, aucun repli.
    """
    from app.core.config import egress_dynamic_enabled

    if not egress_dynamic_enabled():
        return None
    if settings.egress_policy_private_key_path and not Path(
        settings.egress_policy_private_key_path
    ).is_file():
        logger.warning(
            "cycle Egress non câblé : clé privée Egress absente (%s)",
            settings.egress_policy_private_key_path,
        )
        return None
    from app.security.egress_policy_generator import (
        EgressPolicyGenerationError,
        private_key_from_settings,
    )

    # Lecture de la clé AU DÉMARRAGE : un fichier présent mais illisible
    # (permissions, E/S) ne doit JAMAIS empêcher le Gateway de démarrer —
    # le fail-closed veut « refuser le réseau » (cycle non câblé, gardes
    # S4.1/S5 R1), pas « tomber en panne ». La correction de permissions
    # relève du provisionnement (provision_egress_runtime.sh env) ; un
    # redémarrage du Gateway resservira la clé corrigée.
    try:
        private_key = private_key_from_settings()
    except (EgressPolicyGenerationError, OSError) as exc:
        logger.warning(
            "cycle Egress non câblé : clé privée Ed25519 illisible (%s) — "
            "fail-closed (modules réseau refusés par les gardes S4.1/S5 R1) ; "
            "vérifier le provisionnement des clés",
            exc,
        )
        return None
    if private_key is None:
        logger.warning("cycle Egress non câblé : aucune clé privée Ed25519 fiable")
        return None
    policy_dir = Path(settings.egress_policy_dir)
    receipts_dir = Path(settings.egress_receipts_dir)
    if not policy_dir.is_dir() or not receipts_dir.is_dir():
        logger.warning(
            "cycle Egress non câblé : volumes Egress absents (policy=%s receipts=%s)",
            policy_dir,
            receipts_dir,
        )
        return None
    osint_path = Path(settings.egress_osint_allowlist_path)
    try:
        osint_sources = load_approved_osint_sources(osint_path)
    except (EgressPolicyGenerationError, OSError) as exc:
        logger.warning("cycle Egress non câblé : sources OSINT illisibles : %s", exc)
        return None
    logger.info(
        "cycle Egress de production câblé (mode dynamique, %d source(s) OSINT, "
        "TTL=%ss, timeout activation=%ss)",
        len(osint_sources),
        settings.egress_policy_ttl_seconds,
        settings.egress_activation_timeout_seconds,
    )
    return EgressPolicyCycle(
        sessionmaker=sessionmaker,
        redis=redis,
        policy_dir=policy_dir,
        receipts_dir=receipts_dir,
        private_key=private_key,
        approved_osint_sources=osint_sources,
        lock=lock,
    )


__all__ = [
    "EgressCycleError",
    "EgressCycleProvisionError",
    "EgressPolicyCycle",
    "PolicyActivation",
    "RevocationResult",
    "build_egress_policy_cycle",
]
