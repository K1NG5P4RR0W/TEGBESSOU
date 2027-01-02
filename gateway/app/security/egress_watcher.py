"""Watcher Egress : détection, validation et activation des politiques (B5.2.1.4, DEC-010).

Processus côté Egress Gateway (lecture seule sur le volume partagé) :
- scrute périodiquement les répertoires ``<engagement_id>/current`` du
  volume publié par la Gateway (polling : résistant aux événements
  dupliqués/perdus/désordonnés d'inotify, aucune dépendance nouvelle) ;
- relit chaque document et le valide **avant** toute activation :
  schéma strict du modèle B5.2.1.1, cohérence chemin/engagement/version,
  ``content_hash``, signature Ed25519 avec la clé **publique** provisionnée
  (jamais de clé privée côté sas, jamais de génération de remplacement,
  jamais de désactivation de la vérification en cas d'erreur), fenêtre
  temporelle et statut activable ;
- anti-rejeu : version strictement supérieure à la dernière version
  activée pour le même engagement (plancher persisté dans l'état local,
  ré-examen complet au redémarrage — l'état n'est jamais cru sur parole) ;
- séquentialité v1 : une seule politique d'engagement active ; une
  politique valide d'un second engagement pendant que la première est
  encore active et non expirée est refusée (ambigüité), jamais fusionnée.
  Le verrou Redis/fencing global relève de B5.2.1.6 : en son absence, le
  watcher refuse toute activation qui dépendrait de sa garantie ;
- activation = écriture atomique des artefacts locaux d'état
  (``active.json`` + maps nginx dérivées A∪B) dans un répertoire **local**
  au sas, jamais sur le volume partagé. Le rechargement nginx lui-même
  relève d'un lot ultérieur : ici, l'activation est l'état du processus.
- accusés d'activation (P1a.5.3, conception §9.2 / A3) : si un répertoire
  d'accusés est configuré (``--receipts-dir``, volume partagé Egress écrit
  / Gateway lu), le watcher y écrit APRÈS un ``_set_active`` réussi un
  fichier ``receipt-<engagement>-v<N>.json`` horodaté liant version ET
  contenu (``policy_version`` + ``content_hash``) au résultat effectif
  (activated | deactivated_revoked | deactivated_expired | rejected).
  L'accusé est une preuve fichier pour la Gateway ; il ne porte jamais le
  contenu de la politique et ne devient jamais une autorité (l'autorité
  reste la politique signée + le verrou). Un accusé plus ancien qu'un
  traitement déjà effectué est ignoré côté Gateway (horizon monotone).

Toute politique invalide laisse la dernière politique valide active
inchangée ; si cette dernière expire, elle est désactivée (deny) plutôt
que de continuer à autoriser implicitement. Fail-closed partout :
clé publique absente/invalide ⇒ aucune activation possible.
"""

from __future__ import annotations

# ruff: noqa: S607 - exécutables résolus (ss via which) ou appels système fixes
# (nginx/pgrep) sans shell, argv construits depuis des valeurs validées.
import argparse
import datetime as dt
import http.client
import ipaddress
import json
import logging
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from app.security.egress_policy import (
    EgressPolicy,
    PolicyStatus,
    parse_policy,
    verify_policy_signature,
)

logger = logging.getLogger("egress.watcher")
_VERSION_FILE_RE = re.compile(r"^v([0-9]+)\.yaml$")
_DNSMASQ_DIR = Path("/etc/dnsmasq.d")
_NGINX_CONF = Path("/etc/egress/nginx.conf")
_DNSMASQ_PIDFILE = Path("/run/dnsmasq.pid")


class WatcherConfigError(Exception):
    """Configuration du watcher inutilisable (fail-closed, rien n'est activé)."""


class EgressApplyError(Exception):
    """Échec d'application runtime : l'état précédent doit être restauré."""


class ScanOutcome(StrEnum):
    ACTIVATED = "activated"
    UNCHANGED = "unchanged"
    NO_POLICY = "no_policy"
    REJECTED = "rejected"
    DEACTIVATED_EXPIRED = "deactivated_expired"
    DEACTIVATED_REVOKED = "deactivated_revoked"
    AMBIGUOUS = "ambiguous"


@dataclass(frozen=True, slots=True)
class ActivePolicyRef:
    policy: EgressPolicy


def load_public_key(path: Path) -> Ed25519PublicKey:
    """Charge la clé publique Ed25519 de confiance depuis un PEM provisionné."""
    if not path.is_file():
        raise WatcherConfigError(f"clé publique Egress introuvable : {path}")
    try:
        loaded = load_pem_public_key(path.read_bytes())
    except Exception as exc:
        raise WatcherConfigError(f"clé publique Egress illisible : {exc}") from exc
    if not isinstance(loaded, Ed25519PublicKey):
        raise WatcherConfigError("la clé provisionnée n'est pas une clé publique Ed25519")
    return loaded


@dataclass
class _Floor:
    """Plancher anti-rejeu persisté localement (jamais cru sans revalidation)."""

    engagement_id: uuid.UUID
    policy_version: int
    content_hash: str
    expires_at: dt.datetime


class EgressPolicyWatcher:
    """Surveille le volume partagé et active au plus une politique à la fois."""

    def __init__(
        self,
        policy_dir: Path,
        state_dir: Path,
        *,
        public_key: Ed25519PublicKey,
        now_fn: Callable[[], dt.datetime] | None = None,
        on_activate: Callable[[EgressPolicy | None], None] | None = None,
        cutoff: Callable[[EgressPolicy, str], None] | None = None,
        receipts_dir: Path | None = None,
        require_fencing_epoch: bool = True,
    ) -> None:
        self._policy_dir = policy_dir
        self._state_dir = state_dir
        self._public_key = public_key
        self._now_fn = now_fn or (lambda: dt.datetime.now(tz=dt.UTC))
        self._on_activate = on_activate
        self._cutoff = cutoff
        self._receipts_dir = receipts_dir
        # R2-B (V1-E2-R2) : par défaut, une politique SANS epoch de fencing
        # (absent — invalide déjà rejeté par le modèle à la lecture) ne
        # peut jamais produire d'accusé positif d'activation ni ouvrir le
        # dataplane : l'epoch est l'ancre d'autorité de la publication.
        # `main()` (production) conserve l'exigence explicite ; seul un
        # harnais historique peut la relâcher en connaissance de cause.
        self._require_fencing_epoch = require_fencing_epoch
        self._receipt_horizon = self._read_receipt_horizon()
        self._active: EgressPolicy | None = None
        self._floor: _Floor | None = self._read_floor()

    # ---------------------------------------------------------- accusés (§9.2)

    @property
    def watcher_instance(self) -> str:
        return f"{socket.gethostname()}:{os.getpid()}"

    def _read_receipt_horizon(self) -> int:
        """Horizon monotone des accusés émis par ce watcher (compteur local
        au sas, jamais cru sans revalidation : illisible => 0, le plancher
        anti-rejeu `active.json` reste la barrière côté sas)."""
        if self._receipts_dir is None:
            return 0
        path = self._state_dir / "receipt-horizon.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            horizon = int(data["horizon"])
            return horizon if horizon >= 0 else 0
        except Exception:
            return 0

    def _persist_receipt_horizon(self) -> None:
        if self._receipts_dir is None:
            return
        self._state_dir.mkdir(parents=True, exist_ok=True)
        path = self._state_dir / "receipt-horizon.json"
        tmp = self._state_dir / f".receipt-horizon.{uuid.uuid4().hex}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        try:
            os.write(
                fd,
                json.dumps({"horizon": self._receipt_horizon}).encode("utf-8"),
            )
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)

    def _receipt_path(self, policy: EgressPolicy, outcome: str) -> Path:
        if self._receipts_dir is None:  # pragma: no cover — invariant d'appel
            raise RuntimeError("accusés désactivés : aucun chemin d'accusé")
        name = f"receipt-{policy.engagement_id}-v{policy.policy_version}-{outcome}.json"
        return self._receipts_dir / name

    def _write_receipt(
        self,
        policy: EgressPolicy,
        outcome: str,
        *,
        reason: str | None = None,
        deactivated: EgressPolicy | None = None,
    ) -> None:
        """Écrit un accusé APRÈS l'effet claimed (jamais avant) : l'accusé
        n'est écrit que si `_set_active` a réussi, ou pour un rejet effectif
        d'un candidat bien formé. Atomicité tmp+rename (patron `_write_state`).
        Déduplication : un accusé identique (même version + contenu + issue +
        motif) n'est jamais réécrit — bornes face au polling de 2 s.
        """
        if self._receipts_dir is None:
            return
        try:
            self._receipts_dir.mkdir(parents=True, exist_ok=True)
            path = self._receipt_path(policy, outcome)
            payload = {
                "engagement_id": str(policy.engagement_id),
                "policy_id": str(policy.policy_id),
                "policy_version": policy.policy_version,
                "content_hash": policy.content_hash,
                # R1-B2 (V1-E2-R1) : epoch de fencing de l'autorité ayant
                # publié la politique (recopié du document, champ non signé).
                # La Gateway le recroupe avec l'epoch du bail courant avant de
                # finaliser ; le token brut n'est jamais porté.
                "fencing_epoch": policy.fencing_epoch,
                "status": policy.status.value,
                "outcome": outcome,
                "reason": reason,
                "deactivated_policy_id": (
                    str(deactivated.policy_id) if deactivated is not None else None
                ),
                "deactivated_policy_version": (
                    deactivated.policy_version if deactivated is not None else None
                ),
                "activated_at": self._now_fn().astimezone(dt.UTC).isoformat().replace(
                    "+00:00", "Z"
                ),
                "horizon": self._receipt_horizon,
                "watcher_instance": self.watcher_instance,
            }
            if path.is_file():
                try:
                    existing = json.loads(path.read_text(encoding="utf-8"))
                except Exception:
                    existing = None
                if (
                    isinstance(existing, dict)
                    and existing.get("content_hash") == payload["content_hash"]
                    and existing.get("outcome") == outcome
                    and existing.get("reason") == reason
                    # R1-B2 : un accusé d'une AUTRE autorité (epoch différent)
                    # n'est jamais dédupliqué — il est réécrit pour refléter
                    # l'autorité courante (jamais une preuve d'un ancien epoch).
                    and existing.get("fencing_epoch") == payload["fencing_epoch"]
                ):
                    return  # accusé identique déjà émis : pas de réécriture
            self._receipt_horizon += 1
            tmp = self._receipts_dir / f".{path.name}.{uuid.uuid4().hex}.tmp"
            # Mode 0644 : les accusés sont lus par la Gateway (autre UID du
            # conteneur que le watcher du sas) — le contenu est PUBLIC par
            # construction (métadonnées signées vérifiables, jamais de
            # secret), comme les politiques du volume partagé.
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            try:
                os.write(fd, (json.dumps(payload, indent=2) + "\n").encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, path)
            self._persist_receipt_horizon()
        except Exception as exc:  # noqa: BLE001 — un accusé perdu n'ouvre rien :
            # la Gateway traite l'absence d'accusé comme activation incertaine
            # (fail-closed §9.2) ; l'effet sas, lui, est déjà effectif.
            logger.error("écriture de l'accusé Egress échouée (%s) : %s", outcome, exc)

    @property
    def active_policy(self) -> EgressPolicy | None:
        return self._active

    # ---------------------------------------------------------- état local

    def _floor_path(self) -> Path:
        return self._state_dir / "active.json"

    def _read_floor(self) -> _Floor | None:
        path = self._floor_path()
        if not path.is_file():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            expires = dt.datetime.fromisoformat(str(data["expires_at"]).replace("Z", "+00:00"))
            return _Floor(
                engagement_id=uuid.UUID(str(data["engagement_id"])),
                policy_version=int(data["policy_version"]),
                content_hash=str(data["content_hash"]),
                expires_at=expires,
            )
        except Exception:
            logger.warning("état local illisible/corrompu : aucun plancher restauré")
            return None

    def _write_state(self, policy: EgressPolicy | None) -> None:
        """Écrit maps + active.json de façon atomique par fichier (commit = active.json)."""
        self._state_dir.mkdir(parents=True, exist_ok=True)
        hosts: list[str] = []
        if policy is not None:
            hosts = sorted(set(policy.allowlist_a) | set(policy.allowlist_b))
        hosts_map = "".join(f"{h} 1;\n" for h in hosts)
        tls_map = "".join(f"{h} {h}:443;\n" for h in hosts)
        payload = {
            "engagement_id": str(policy.engagement_id) if policy else None,
            "policy_version": policy.policy_version if policy else None,
            "policy_id": str(policy.policy_id) if policy else None,
            "content_hash": policy.content_hash if policy else None,
            # R1-B2 (V1-E2-R1) : epoch de fencing de l'état runtime appliqué
            # (recopié de la politique activée) — l'état appliqué est lié à
            # l'autorité qui a publié la politique.
            "fencing_epoch": policy.fencing_epoch if policy else None,
            "expires_at": policy.expires_at.astimezone(dt.UTC).isoformat() if policy else None,
            "status": policy.status.value if policy else None,
        }
        for name, content in (
            ("allowed_hosts.map", hosts_map),
            ("allowed_tls_upstreams.map", tls_map),
            ("active.json", json.dumps(payload, indent=2) + "\n"),
        ):
            tmp = self._state_dir / f".{name}.{uuid.uuid4().hex}.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
            try:
                os.write(fd, content.encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, self._state_dir / name)
        dir_fd = os.open(self._state_dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    def _set_active(self, policy: EgressPolicy | None) -> bool:
        """Applique un état et restaure le précédent si l'application échoue.

        Retourne False si l'état précédent a dû être restauré ; l'appelant
        refuse alors de considérer la transition comme effectuée.
        """
        previous = self._active
        previous_floor = self._floor
        try:
            self._write_state(policy)
        except Exception as exc:
            self._active = previous
            self._floor = previous_floor
            logger.error("écriture de l'état Egress échouée, état précédent conservé : %s", exc)
            return False
        self._active = policy
        if policy is not None:
            self._floor = _Floor(
                engagement_id=policy.engagement_id,
                policy_version=policy.policy_version,
                content_hash=policy.content_hash,
                expires_at=policy.expires_at,
            )
        if self._on_activate is None:
            return True
        try:
            self._on_activate(policy)
            return True
        except Exception as exc:
            logger.error(
                "application runtime Egress échouée (%s), restauration de l'état précédent", exc
            )
        self._active = previous
        self._floor = previous_floor
        try:
            self._write_state(previous)
        except Exception as exc:
            logger.error("restauration de l'état précédent échouée : %s", exc)
        try:
            self._on_activate(previous)
        except Exception as exc:
            logger.error("restauration runtime précédente incomplète : %s", exc)
        return False

    # ---------------------------------------------------------- lecture publiée

    def _open_base(self) -> int:
        parts = [p for p in self._policy_dir.parts if p not in (os.sep, "")]
        anchor = os.sep if self._policy_dir.is_absolute() else "."
        fd = os.open(anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for part in parts:
                next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = next_fd
        except BaseException:
            os.close(fd)
            raise
        return fd

    def _read_current(self, eng_fd: int) -> tuple[EgressPolicy, int] | None:
        """Lit+parse le document désigné par `current`. None si illisible/incohérent."""
        target = os.readlink("current", dir_fd=eng_fd)
        if "/" in target or "\\" in target:
            logger.warning("cible current non conforme (chemin) : %r", target)
            return None
        match = _VERSION_FILE_RE.match(target)
        if match is None:
            logger.warning("cible current non conforme : %r", target)
            return None
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=eng_fd)
        try:
            chunks: list[bytes] = []
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
        finally:
            os.close(fd)
        try:
            data = json.loads(b"".join(chunks).decode("utf-8"))
            policy = parse_policy(data)
        except Exception as exc:
            logger.warning("document publié illisible/invalide : %s", exc)
            return None
        return policy, int(match.group(1))

    def _signature_ok(self, policy: EgressPolicy) -> bool:
        try:
            verify_policy_signature(policy, self._public_key)
            return True
        except Exception:
            return False

    def _candidate_ok(
        self,
        policy: EgressPolicy,
        *,
        dir_engagement: str,
        file_version: int,
        now: dt.datetime,
    ) -> str | None:
        """Retourne la raison de rejet, ou None si la politique est activable.

        La signature est vérifiée **avant** statut/temporalité : une
        révocation forgée (mauvaise signature) est un simple rejet et ne
        peut jamais désactiver la politique active.
        """
        if str(policy.engagement_id) != dir_engagement:
            return "engagement du document ≠ répertoire"
        if policy.policy_version != file_version:
            return "version du document ≠ nom de fichier"
        try:
            verify_policy_signature(policy, self._public_key)
        except Exception as exc:
            return f"signature/hash invalide : {exc}"
        # R2-B (V1-E2-R2) : epoch de fencing absent = autorité non ancrée.
        # Pour une politique activable : rejet (aucun accusé positif,
        # dataplane fermé). Pour une révocation signée : le motif retourné
        # ici n'empêche pas le chemin de désactivation de `scan_once`
        # (statut révoqué + signature + politique active ⇒ deny effectif,
        # sens sûr), mais l'accusé émis porte epoch=None et la Gateway
        # refuse toute finalisation administrative (R1-B2/R2-A).
        if self._require_fencing_epoch and policy.fencing_epoch is None:
            return "fencing_epoch absent (autorité de publication non ancrée)"
        if policy.status == PolicyStatus.REVOKED:
            return "statut révoqué"
        if policy.status == PolicyStatus.EXPIRED:
            return "statut expiré"
        if policy.expires_at <= now:
            return "politique expirée"
        if policy.created_at > now:
            return "politique datée dans le futur"
        floor = self._floor
        if floor is not None and floor.engagement_id == policy.engagement_id:
            if policy.policy_version < floor.policy_version:
                return "version inférieure au plancher anti-rejeu"
            if policy.policy_version == floor.policy_version and (
                policy.content_hash != floor.content_hash
            ):
                return "version égale au plancher mais contenu différent (rejeu)"
        return None

    # ---------------------------------------------------------- scan

    def _checked_now(self) -> dt.datetime:
        moment = self._now_fn()
        if moment.tzinfo is None:
            raise WatcherConfigError("horloge du watcher sans fuseau horaire")
        return moment.astimezone(dt.UTC)

    def _apply_cutoff(self, policy: EgressPolicy, reason: str) -> None:
        """Coupure active des connexions de la politique désactivée.

        Attribution v1 : séquentielle — toute connexion egress pendant le
        bail appartient à la politique active; la coupure lui est donc
        attribuable. Sans mécanisme configuré, incident journalisé au
        niveau ERROR (les nouvelles connexions restent niées par les maps
        vidées, les existantes ne sont pas tuées : limite explicite).
        Un échec de coupure ne réactive jamais rien.
        """
        if self._cutoff is None:
            logger.error(
                "coupure active NON configurée (reason=%s engagement=%s) : "
                "nouvelles connexions niées, connexions existantes non tuées",
                reason,
                policy.engagement_id,
            )
            return
        try:
            self._cutoff(policy, reason)
            logger.info("coupure active appliquée (reason=%s)", reason)
        except Exception as exc:
            logger.error(
                "coupure active échouée (reason=%s) : %s — nouvelles connexions "
                "niées par les maps, existantes possiblement survivantes",
                reason,
                exc,
            )

    def scan_once(self) -> ScanOutcome:
        """Un passage de surveillance complet. Idempotent et résilient.

        Horloge illisible/naïve = fail-closed : la politique active est
        désactivée (deny), jamais conservée sur une incertitude temporelle.
        """
        try:
            now = self._checked_now()
        except Exception as exc:
            logger.error("horloge du watcher indisponible, fail-closed : %s", exc)
            if self._active is not None:
                self._apply_cutoff(self._active, "clock_error")
                self._set_active(None)
            return ScanOutcome.REJECTED

        # Expiration de la politique active : désactivation explicite (deny),
        # jamais d'autorisation implicite prolongée.
        if self._active is not None and self._active.expires_at <= now:
            expired = self._active
            expired_engagement = expired.engagement_id
            self._apply_cutoff(expired, "expired")
            if not self._set_active(None):
                return ScanOutcome.REJECTED
            # Accusé APRÈS désactivation effective (jamais avant) : la Gateway
            # ne libère jamais son verrou sur une expiration non prouvée (C1).
            self._write_receipt(expired, ScanOutcome.DEACTIVATED_EXPIRED.value)
            logger.info("politique active expirée, désactivée : %s", expired_engagement)
            return ScanOutcome.DEACTIVATED_EXPIRED

        if not self._policy_dir.is_dir():
            logger.warning("répertoire de politiques absent : %s", self._policy_dir)
            return ScanOutcome.NO_POLICY

        candidates: dict[uuid.UUID, EgressPolicy] = {}
        revoked_engagements: set[uuid.UUID] = set()
        rejected = False
        base_fd = self._open_base()
        try:
            with os.scandir(base_fd) as entries:
                dir_names = [
                    e.name
                    for e in entries
                    if e.is_dir(follow_symlinks=False) and not e.is_symlink()
                ]
            for dir_name in dir_names:
                try:
                    engagement_id = uuid.UUID(dir_name)
                except ValueError:
                    logger.warning("répertoire non-engagement ignoré : %r", dir_name)
                    continue
                try:
                    eng_fd = os.open(
                        dir_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=base_fd
                    )
                except OSError as exc:
                    logger.warning("répertoire %s illisible : %s", dir_name, exc)
                    rejected = True
                    continue
                try:
                    read = self._read_current(eng_fd)
                except OSError as exc:
                    logger.warning("current illisible pour %s : %s", dir_name, exc)
                    rejected = True
                    continue
                finally:
                    os.close(eng_fd)
                if read is None:
                    rejected = True
                    continue
                policy, file_version = read
                reason = self._candidate_ok(
                    policy, dir_engagement=dir_name, file_version=file_version, now=now
                )
                if reason is not None:
                    if policy.status == PolicyStatus.REVOKED and self._signature_ok(policy):
                        revoked_engagements.add(engagement_id)
                    # Révocation **signée** publiée de la politique active :
                    # désactiver + coupure. Une révocation forgée (signature
                    # invalide) n'a aucun effet : rejet simple, active conservée.
                    if (
                        policy.status == PolicyStatus.REVOKED
                        and self._signature_ok(policy)
                        and self._active is not None
                        and self._active.engagement_id == policy.engagement_id
                        and self._floor is not None
                        and policy.policy_version >= self._floor.policy_version
                    ):
                        deactivated = self._active
                        self._apply_cutoff(deactivated, "revoked")
                        if not self._set_active(None):
                            return ScanOutcome.REJECTED
                        # Accusé de désactivation (A4/C1) : preuve horodatée
                        # requise avant toute libération du verrou côté Gateway.
                        self._write_receipt(
                            policy,
                            ScanOutcome.DEACTIVATED_REVOKED.value,
                            deactivated=deactivated,
                        )
                        logger.info("politique active révoquée, désactivée")
                        return ScanOutcome.DEACTIVATED_REVOKED
                    # Accusé de rejet d'un candidat bien formé (parse réussi) :
                    # preuve de NON-activation utilisable par la Gateway pour
                    # la libération conditionnelle (§9.3/C1). Dédupliqué par
                    # (version, contenu, issue, motif) — jamais réécrit.
                    self._write_receipt(
                        policy, ScanOutcome.REJECTED.value, reason=reason
                    )
                    logger.warning("candidat rejeté (%s) : %s", dir_name, reason)
                    rejected = True
                    continue
                candidates[engagement_id] = policy
        finally:
            os.close(base_fd)

        if not candidates:
            return ScanOutcome.REJECTED if rejected else ScanOutcome.NO_POLICY

        # Séquentialité v1 : jamais deux engagements actifs, jamais de fusion.
        if self._active is not None:
            active_id = self._active.engagement_id
            if set(candidates) - {active_id}:
                logger.warning(
                    "second engagement candidat pendant une politique active : refus ambigu"
                )
                return ScanOutcome.AMBIGUOUS
            candidate = candidates[active_id]
            if (
                candidate.policy_version == self._active.policy_version
                and candidate.content_hash == self._active.content_hash
            ):
                return ScanOutcome.UNCHANGED
            if not self._set_active(candidate):
                return ScanOutcome.REJECTED
            # Accusé d'activation APRÈS application runtime effective (maps +
            # nginx/dnsmasq rechargés) — jamais sur la seule publication (§4.4).
            self._write_receipt(candidate, ScanOutcome.ACTIVATED.value)
            logger.info(
                "politique activée : engagement=%s version=%s",
                candidate.engagement_id,
                candidate.policy_version,
            )
            return ScanOutcome.ACTIVATED

        if len(candidates) > 1:
            logger.warning("plusieurs engagements candidats sans politique active : refus ambigu")
            return ScanOutcome.AMBIGUOUS

        candidate = next(iter(candidates.values()))
        # Anti-rejeu inter-engagements sans verrou (B5.2.1.6) : si le plancher
        # restauré est d'un autre engagement et encore valide dans le temps,
        # l'activation dépendrait du fencing absent -> refus explicite.
        floor = self._floor
        if (
            floor is not None
            and floor.engagement_id != candidate.engagement_id
            and floor.engagement_id not in revoked_engagements
            and floor.expires_at > now
            and floor.content_hash != candidate.content_hash
        ):
            logger.warning(
                "plancher anti-rejeu d'un autre engagement encore en vigueur : "
                "activation refusée sans verrou/fencing (B5.2.1.6)"
            )
            return ScanOutcome.AMBIGUOUS

        if not self._set_active(candidate):
            return ScanOutcome.REJECTED
        # Accusé d'activation APRÈS application runtime effective (voir plus haut).
        self._write_receipt(candidate, ScanOutcome.ACTIVATED.value)
        logger.info(
            "politique activée : engagement=%s version=%s",
            candidate.engagement_id,
            candidate.policy_version,
        )
        return ScanOutcome.ACTIVATED

    def run_forever(self, *, interval_seconds: float = 2.0) -> None:
        """Boucle de polling (plafonnée par l'appelant/superviseur du conteneur)."""
        while True:
            try:
                self.scan_once()
            except Exception:
                logger.exception("erreur de scan du watcher (politique active inchangée)")
            time.sleep(interval_seconds)


class CutoffUnavailable(Exception):
    """Mécanisme de coupure indisponible sur cette plate-forme."""


class SsKillCutoff:
    """Coupure réelle par destruction de sockets (`ss -K`) dans le netns du sas.

    Résout les hôtes A∪B de la politique (résolveur local du sas) et tue
    les sockets TCP vers ces IP. La suppression conntrack seule ne ferme
    pas les sockets nginx : seul `ss -K` (sock_diag) termine le relayage.
    Exige `iproute2` dans l'image egress (lot de déploiement).
    """

    def __call__(self, policy: EgressPolicy, reason: str) -> None:
        ss_path = shutil.which("ss")
        if ss_path is None:
            raise CutoffUnavailable("ss (iproute2) absent de l'image egress")
        ips: set[str] = set()
        for host in [*policy.allowlist_a, *policy.allowlist_b]:
            name = host[2:] if host.startswith("*.") else host
            try:
                infos = socket.getaddrinfo(name, 443, proto=socket.IPPROTO_TCP)
            except OSError as exc:
                logger.warning("coupure: résolution échouée pour %s : %s", name, exc)
                continue
            for info in infos:
                ips.add(str(info[4][0]))
        if not ips:
            raise CutoffUnavailable("aucune IP résolue pour la politique à couper")
        failures = 0
        for ip in ips:
            # IP déjà validée par getaddrinfo ; aucun shell ; binaire résolu.
            proc = subprocess.run(  # noqa: S603, S607
                [ss_path, "-K", f"dst {ip}"], capture_output=True, timeout=10, check=False
            )
            if proc.returncode != 0:
                failures += 1
                logger.warning("ss -K dst %s a échoué (%s)", ip, proc.returncode)
        if failures == len(ips):
            raise CutoffUnavailable("ss -K a échoué pour toutes les destinations")


def validate_dns_upstream(value: str) -> str:
    """Valide l'amont DNS du sas : IPv4/IPv6 littéral + port optionnel ``#p``.

    Un seul amont est accepté (D4) ; toute valeur vide, espacée, un hostname
    ou un caractère permettant d'injecter une directive dnsmasq (saut de
    ligne, ``/``, ``,``, ``@``…) est refusée. Le port optionnel suit la
    syntaxe dnsmasq ``adresse#port`` (1..65535).
    """
    if not isinstance(value, str) or not value:
        raise ValueError("adresse d'amont DNS absente")
    if value != value.strip() or any(ch.isspace() for ch in value):
        raise ValueError("adresse d'amont DNS vide ou contenant un espace")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("adresse d'amont DNS contenant un caractère de contrôle")
    host, sep, port_text = value.partition("#")
    if "#" in port_text:
        raise ValueError("adresse d'amont DNS avec plusieurs séparateurs de port")
    if not host or "%" in host:
        raise ValueError("adresse d'amont DNS invalide")
    try:
        ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError(f"adresse d'amont DNS non littérale : {host!r}") from exc
    if sep and (not port_text.isdigit() or not 1 <= int(port_text) <= 65535):
        raise ValueError(f"port d'amont DNS invalide : {port_text!r}")
    return value


class RebindOkConfigError(ValueError):
    """Configuration ``EGRESS_DNS_REBIND_OK`` / ``EGRESS_ENVIRONMENT`` inutilisable.

    Garde de production B5.2.5.3 (DEC-011, DEC-012 D2) : toute configuration
    ambiguë ou dangereuse est refusée avant l'écriture de tout fragment —
    l'exception rebinding ne doit jamais être activée silencieusement.
    """


_EGRESS_ENVIRONMENTS = ("production", "development", "test")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def resolve_egress_environment(raw: str | None) -> str:
    """Classification d'environnement du sas (B5.2.5.3).

    Aucun mécanisme fiable ne distinguait jusqu'ici production et test
    côté sas (``docker-compose.prod.yml`` ne déploie pas l'egress-gateway ;
    ``EGRESS_DYNAMIC`` vaut aussi en test). Défaut fail-closed :
    absente ⇒ ``production`` ; valeur explicite hors
    {production, development, test} (casse, espaces, valeur libre) ⇒ refus.
    """
    if raw is None:
        return "production"
    if raw not in _EGRESS_ENVIRONMENTS:
        raise RebindOkConfigError(
            f"EGRESS_ENVIRONMENT invalide : {raw!r} (attendu : production, development ou test)"
        )
    return raw


def parse_rebind_ok(raw: str | None, *, environment: str) -> tuple[str, ...]:
    """Parse et valide ``EGRESS_DNS_REBIND_OK`` selon l'environnement (B5.2.5.3).

    Contrat strict, fail-closed :

    - absente ou chaîne vide ⇒ ``()``, comportement normal, tout environnement ;
    - toute autre valeur (y compris whitespace-only, jeton vide ``,,`` ou en
      tête/queue, espace interne, ``/``, ``;``, wildcard ``*``, newline)
      est refusée partout ;
    - non vide hors environnement ``test`` explicite ⇒ refusée (production
      ET développement : jamais peuplée hors test, DEC-011/DEC-012 D2) ;
    - en ``test``, chaque alias doit être un nom DNS valide en minuscules
      strictement sous le TLD réservé ``.test`` (RFC 6761 — jamais routable
      en production : ``target.test``, ``other.test``, ``exempt.test``).
      Aucun élargissement implicite : ``example.com``, ``test`` seul ou
      ``*.test`` sont refusés.

    Le séparateur est la virgule uniquement ; les espaces autour d'un jeton
    sont tolérés (``"a.test, b.test"``), jamais à l'intérieur.
    """
    if environment not in _EGRESS_ENVIRONMENTS:
        raise RebindOkConfigError(f"environnement inconnu : {environment!r}")
    if raw is None or raw == "":
        return ()
    aliases: list[str] = []
    for token in raw.split(","):
        alias = token.strip()
        if not alias:
            raise RebindOkConfigError(f"EGRESS_DNS_REBIND_OK avec entrée vide : {raw!r}")
        aliases.append(alias)
    if environment != "test":
        raise RebindOkConfigError(
            "EGRESS_DNS_REBIND_OK non vide refusé hors environnement de test "
            f"explicite (EGRESS_ENVIRONMENT={environment}) — garde de "
            "production B5.2.5.3 : vider la variable"
        )
    for alias in aliases:
        labels = alias.split(".")
        if (
            len(alias) > 253
            or len(labels) < 2
            or labels[-1] != "test"
            or any(_DNS_LABEL_RE.match(label) is None for label in labels)
        ):
            raise RebindOkConfigError(
                f"alias EGRESS_DNS_REBIND_OK invalide : {alias!r} "
                "(nom DNS minuscule sous .test requis, aucun wildcard)"
            )
    return tuple(dict.fromkeys(aliases))


def rebind_ok_from_environ(environ: os._Environ[str]) -> tuple[str, ...]:
    """Lit et valide le couple EGRESS_ENVIRONMENT / EGRESS_DNS_REBIND_OK."""
    environment = resolve_egress_environment(environ.get("EGRESS_ENVIRONMENT"))
    return parse_rebind_ok(environ.get("EGRESS_DNS_REBIND_OK"), environment=environment)


def write_dnsmasq_fragment(
    policy: EgressPolicy | None,
    *,
    upstream: str = "9.9.9.9",
    rebind_ok: tuple[str, ...] = (),
) -> str:
    """Fragment dnsmasq (conf-dir) : upstream uniquement pour les noms A∪B.

    Sans ligne `server=/nom/…` pour un domaine, dnsmasq (mode dynamique,
    aucun serveur par défaut) répond REFUSED. `bogus-priv` +
    `stop-dns-rebind` complètent : réponses privées/rebinding refusées.
    Un wildcard `*.d` couvre `d` et ses sous-domaines côté dnsmasq.

    Garde D2 (B5.2.3.2, comportement vérifié sur dnsmasq 2.90/2.91) :
    `stop-dns-rebind` vide les réponses amont portant une adresse privée
    ou non routable (RFC1918, loopback, link-local, ULA, mappées privées,
    plages documentation) — aucune adresse interdite n'est relayée ; une
    réponse mixte publique+privée est entièrement vidée (fail-closed).
    `bogus-priv` : requis par contrat ; son effet bloquant documenté sur
    les reverse lookups n'est pas observé en forme de serveur explicite —
    la protection reverse effective est `no-resolv` + l'absence de ligne
    server= pour in-addr.arpa. `rebind-localhost-ok` n'est jamais émis
    (loopback refusé).

    Chaînes CNAME (B5.2.3.1) : dnsmasq suit chaque saut de chaîne avec le
    même appariement `server=/nom/` ; un saut sans ligne correspondante
    n'a aucun serveur à interroger (`no-resolv`) et la chaîne échoue —
    chaque nom autorisé de A∪B doit donc porter sa propre ligne, y compris
    les cibles de CNAME légitimes. Le mapping `*.d` → `server=/d/` couvre
    aussi `d` lui-même côté dnsmasq : approximation documentée de la
    sémantique de scope (les sous-domaines seuls ne sont pas expressibles
    en dnsmasq) ; la frontière stricte Host/SNI relève de nginx, pas du DNS.

    Déduplication après mapping : `*.d` et `d` dans la même politique
    (ou mappant vers le même nom) produisent une seule ligne — l'union
    A∪B est calculée sur les noms dnsmasq effectifs, de façon
    déterministe (tri).

    `rebind_ok` (configuration du sas uniquement, jamais la politique) :
    exemptions explicites `rebind-domain-ok` pour les domaines de test
    locaux résolus vers des IP privées contrôlées — vide en production.
    En production, l'alimentation de ce paramètre passe par
    ``rebind_ok_from_environ`` (garde B5.2.5.3 : refus fail-closed hors
    environnement de test explicite et alias hors ``.test``) ; ce générateur
    pur reste agnostique et recopie les entrées qui lui sont fournies.
    """
    lines = ["bogus-priv", "stop-dns-rebind"]
    for domain in rebind_ok:
        lines.append(f"rebind-domain-ok=/{domain}/")
    if policy is not None:
        upstream = validate_dns_upstream(upstream)
        names = {
            host[2:] if host.startswith("*.") else host
            for host in set(policy.allowlist_a) | set(policy.allowlist_b)
        }
        for name in sorted(names):
            lines.append(f"server=/{name}/{upstream}")
    return "\n".join(lines) + "\n"


def _terminate_dnsmasq() -> None:
    """Envoie SIGTERM au dnsmasq supervisé pour recharger son conf-dir.

    Un dnsmasq déjà arrêté (pidfile obsolète, processus absent) n'est pas
    une erreur : la supervision le relancera avec le nouveau fragment. Les
    erreurs réelles (permission, pgrep indisponible, signal refusé) restent
    bloquantes et déclenchent le rollback.
    """

    def _pgrep_pid() -> int | None:
        try:
            out = subprocess.run(  # noqa: S603, S607
                ["pgrep", "-x", "dnsmasq"], capture_output=True, timeout=5, check=False
            )
        except Exception as exc:
            raise EgressApplyError(f"redémarrage dnsmasq impossible : {exc}") from exc
        if out.returncode == 1 and not out.stdout.strip():
            return None
        if out.returncode != 0:
            raise EgressApplyError(f"pgrep dnsmasq a échoué (code {out.returncode})")
        lines = out.stdout.decode().splitlines()
        if not lines:
            return None
        try:
            return int(lines[0])
        except ValueError as exc:
            raise EgressApplyError(f"redémarrage dnsmasq impossible : {exc}") from exc

    pid: int | None = None
    from_pidfile = False
    try:
        pid = int(_DNSMASQ_PIDFILE.read_text(encoding="utf-8").strip())
        from_pidfile = True
    except (FileNotFoundError, ValueError):
        pid = None
    except Exception as exc:
        raise EgressApplyError(f"redémarrage dnsmasq impossible : {exc}") from exc
    if pid is None:
        pid = _pgrep_pid()
        if pid is None:
            logger.info("dnsmasq déjà arrêté (aucun processus à redémarrer)")
            return
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        if from_pidfile:
            running = _pgrep_pid()
            if running is not None:
                try:
                    os.kill(running, signal.SIGTERM)
                    return
                except ProcessLookupError:
                    pass
                except Exception as exc:
                    raise EgressApplyError(f"redémarrage dnsmasq impossible : {exc}") from exc
        logger.info("dnsmasq (pid %s) déjà terminé", pid)
    except Exception as exc:
        raise EgressApplyError(f"redémarrage dnsmasq impossible : {exc}") from exc


# --------------------------------------------------------------------------- #
# R1-B1 (V1-E2-R1) — confirmation EFFECTIVE de l'application dataplane.       #
#                                                                             #
# Le reload nginx, le SIGTERM dnsmasq et l'existence des fichiers ne sont PAS #
# une preuve d'application. La confirmation ci-dessous exige, de façon bornée #
# dans le temps : nginx a rechargé (nouveaux workers), dnsmasq a redémarré    #
# (nouveau pid) avec le fragment attendu, les services répondent, et les      #
# règles effectives (maps + fragment + sondes deny) correspondent à la        #
# politique attendue. Toute erreur / timeout / ambiguïté lève                 #
# ``EgressApplyError`` : `_set_active` restaure l'état précédent et AUCUN     #
# accusé positif n'est émis.                                                  #
# --------------------------------------------------------------------------- #

#: Timeout borné de confirmation (reload nginx + redémarrage supervisé de
#: dnsmasq sont rapides ; au-delà, l'application est NON prouvée).
_DATAPLANE_CONFIRM_TIMEOUT_SECONDS = 8.0
_DATAPLANE_CONFIRM_POLL_SECONDS = 0.2
_NGINX_PIDFILE = Path("/run/nginx.pid")
_NGINX_HTTP_PORT = 8080
_DNSMASQ_INTERNAL_PORT = 5354  # dnsmasq boucle locale du mode dynamique
# Hôte de sonde jamais autorisé par aucune politique (TLD réservé RFC 2606,
# jamais routable) : prouve le chemin deny sans générer de trafic amont.
_DENY_PROBE_NAME = "egress-confirmation-probe.invalid"


def _read_pid_file(path: Path) -> int | None:
    """Lit un pidfile ; None si absent/illisible (jamais une erreur bloquante)."""
    try:
        return int(path.read_text(encoding="utf-8").strip())
    except Exception:  # noqa: BLE001 — pidfile absent/obsolète = None
        return None


def _proc_child_pids(parent_pid: int) -> set[int]:
    """PIDs enfants directs de `parent_pid` (scan /proc, portable Linux).

    Sert à détecter le rechargement nginx : le maître relance de nouveaux
    workers enfants après un reload réussi.
    """
    children: set[int] = set()
    try:
        entries = os.listdir("/proc")
    except OSError:
        return children
    for entry in entries:
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/stat", "rb") as fh:
                stat = fh.read().decode("ascii", errors="replace")
            rpar = stat.rfind(")")
            if rpar < 0:
                continue
            # après «) » : state, ppid, ...
            ppid = int(stat[rpar + 2 :].split()[1])
        except (OSError, ValueError, IndexError):
            continue
        if ppid == parent_pid:
            children.add(int(entry))
    return children


def _current_dnsmasq_pid() -> int | None:
    """Pid dnsmasq courant (pidfile s'il est vivant, sinon pgrep). None si
    aucun processus. Un pidfile obsolète (pid mort) est ignoré — sinon la
    détection de redémarrage comparatorait deux fois le même pid mort."""
    pid = _read_pid_file(_DNSMASQ_PIDFILE)
    if pid is not None and _pid_alive(pid):
        return pid
    try:
        out = subprocess.run(  # noqa: S603, S607
            ["pgrep", "-x", "dnsmasq"], capture_output=True, timeout=5, check=False
        )
    except Exception:  # noqa: BLE001
        return None
    if out.returncode != 0 or not out.stdout.strip():
        return None
    for line in out.stdout.decode().splitlines():
        try:
            candidate = int(line.strip())
        except ValueError:
            continue
        if _pid_alive(candidate):
            return candidate
    return None


def _build_dns_query(name: str) -> bytes:
    """Requête DNS minimale A/IN (RD=1) pour `name` (stdlib seule)."""
    tid = int.from_bytes(os.urandom(2), "big")
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(label)]) + label.encode("ascii")
        for label in name.split(".")
        if label
    )
    return header + qname + b"\x00" + struct.pack("!HH", 1, 1)


def _dns_probe_rcode(host: str, port: int, name: str, timeout: float) -> int | None:
    """RCODE de la réponse DNS à une requête A/IN pour `name`, ou None si
    pas de réponse. Une sonde sur un nom jamais autorisé ne déclenche aucun
    trafic amont (dnsmasq répond REFUSED sans interroger l'amont)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(_build_dns_query(name), (host, port))
        data, _ = sock.recvfrom(4096)
    except OSError:
        return None
    finally:
        sock.close()
    if len(data) < 6:
        return None
    return int(struct.unpack("!H", data[2:4])[0]) & 0x0F


def _http_probe_denied(host: str, port: int, denied_host: str, timeout: float) -> bool:
    """Vrai si nginx refuse `denied_host` sur le port HTTP (403 +
    ``X-Egress-Denied: 1``) — preuve que le filtrage Host est effectif. Un
    nom jamais autorisé n'est jamais relayé (aucun trafic amont)."""
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", "/", headers={"Host": denied_host})
        resp = conn.getresponse()
        resp.read()
        return resp.status == 403 and resp.getheader("X-Egress-Denied") == "1"
    except (OSError, http.client.HTTPException):
        return False
    finally:
        conn.close()


def _expected_nginx_maps(policy: EgressPolicy | None) -> tuple[str, str]:
    """Maps nginx attendues (même calcul que `_write_state`)."""
    hosts: list[str] = []
    if policy is not None:
        hosts = sorted(set(policy.allowlist_a) | set(policy.allowlist_b))
    return (
        "".join(f"{h} 1;\n" for h in hosts),
        "".join(f"{h} {h}:443;\n" for h in hosts),
    )


def _read_text_file(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return None


def _confirm_dataplane_applied(
    policy: EgressPolicy | None,
    state_dir: Path,
    *,
    fragment_text: str,
    nginx_master: int | None,
    nginx_workers_before: set[int],
    dnsmasq_before: int | None,
    timeout_seconds: float = _DATAPLANE_CONFIRM_TIMEOUT_SECONDS,
    poll_seconds: float = _DATAPLANE_CONFIRM_POLL_SECONDS,
) -> None:
    """Confirme que le dataplane applique EFFECTIVEMENT `policy` (ou le deny).

    Lève ``EgressApplyError`` sur la moindre erreur, timeout ou confirmation
    ambiguë — `_set_active` restaure alors l'état précédent et aucun accusé
    positif n'est émis. Borné dans le temps (`timeout_seconds`).
    """
    deadline = time.monotonic() + timeout_seconds
    expected_hosts, expected_tls = _expected_nginx_maps(policy)

    # Pré-requis fail-fast : configuration nginx valide (sans elle le reload
    # ne peut pas avoir abouti).
    test = subprocess.run(  # noqa: S603, S607
        ["nginx", "-t", "-c", str(_NGINX_CONF)],
        capture_output=True,
        timeout=10,
        check=False,
    )
    if test.returncode != 0:
        raise EgressApplyError(
            f"confirmation : nginx -t a échoué : {test.stderr.decode()[-300:]}"
        )

    # Attente bornée : TOUTES les conditions d'« application effective »
    # doivent être réunies. Chaque tour revérifie l'ensemble (reprise des
    # courses de redémarrage nginx/dnsmasq et des sondes) ; au timeout, la
    # dernière condition non réunie est rapportée (diagnostic).
    last_reason = "condition d'application dataplane non atteinte"
    while time.monotonic() < deadline:
        master = (
            nginx_master
            if nginx_master is not None
            else _read_pid_file(_NGINX_PIDFILE)
        )
        if master is None or not _pid_alive(master):
            last_reason = "maître nginx introuvable"
            time.sleep(poll_seconds)
            continue
        # Règles effectives (maps nginx + fragment dnsmasq) == attendues.
        if (
            _read_text_file(state_dir / "allowed_hosts.map") != expected_hosts
            or _read_text_file(state_dir / "allowed_tls_upstreams.map")
            != expected_tls
        ):
            last_reason = "maps nginx effectives ≠ politique attendue"
            time.sleep(poll_seconds)
            continue
        if _read_text_file(_DNSMASQ_DIR / "egress.conf") != fragment_text:
            last_reason = "fragment dnsmasq effectif ≠ politique attendue"
            time.sleep(poll_seconds)
            continue
        # Reload nginx réellement abouti : un nouveau worker enfant existe.
        if not (_proc_child_pids(master) - nginx_workers_before):
            last_reason = "reload nginx non prouvé (aucun nouveau worker)"
            time.sleep(poll_seconds)
            continue
        # dnsmasq a redémarré (nouveau pid) : il a rechargé le conf-dir
        # (donc le fragment attendu, écrit avant le redémarrage).
        current_dnsmasq = _current_dnsmasq_pid()
        if current_dnsmasq is None or current_dnsmasq == dnsmasq_before:
            last_reason = "redémarrage dnsmasq non prouvé (pid inchangé/absent)"
            time.sleep(poll_seconds)
            continue
        # Sondes opérationnelles (chemin deny, sans trafic amont) : dnsmasq
        # refuse un nom jamais autorisé, nginx refuse un Host jamais autorisé.
        # Une réponse ambiguë ou absente est un échec (jamais une ouverture).
        dns_rcode = _dns_probe_rcode(
            "127.0.0.1", _DNSMASQ_INTERNAL_PORT, _DENY_PROBE_NAME, 2.0
        )
        if dns_rcode != 5:  # 5 = REFUSED ; tout le reste (None, 0, ...) est ambigu
            last_reason = (
                f"dnsmasq ne refuse pas la cible de sonde "
                f"(rcode={dns_rcode!r}, REFUSED attendu)"
            )
            time.sleep(poll_seconds)
            continue
        if not _http_probe_denied(
            "127.0.0.1", _NGINX_HTTP_PORT, _DENY_PROBE_NAME, 3.0
        ):
            last_reason = (
                "nginx ne refuse pas la cible de sonde HTTP "
                "(403 X-Egress-Denied attendu)"
            )
            time.sleep(poll_seconds)
            continue
        return  # Application effective : tout est confirmé.

    raise EgressApplyError(
        f"confirmation : {last_reason} (timeout borné {timeout_seconds}s)"
    )


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # existe mais appartient à un autre UID
    except OSError:
        return False
    return True


def _apply_runtime(policy: EgressPolicy | None, state_dir: Path) -> str:
    """Applique l'état activé : fragment DNS + reload nginx + restart dnsmasq.

    Lève EgressApplyError si une étape échoue : le watcher restaure alors
    l'état runtime précédent, sans élargir la politique autorisée. Retourne
    le fragment dnsmasq écrit (consommé par la confirmation R1-B1 via
    `_apply_and_confirm`). La confirmation EFFECTIVE de l'application
    n'est PAS faite ici : elle relève de `_apply_and_confirm` (câblé comme
    `on_activate` en production) afin que cette pure fonction d'application
    reste testable indépendamment.
    """
    dnsmasq_dir = _DNSMASQ_DIR
    dnsmasq_dir.mkdir(parents=True, exist_ok=True)
    fragment = dnsmasq_dir / "egress.conf"
    # Amont DNS configurable par l'environnement du sas uniquement (jamais
    # par la politique publiée) : défaut public 9.9.9.9 ; les tests runtime
    # locaux pointent sur le résolveur Docker du réseau egress (127.0.0.11)
    # pour résoudre les alias locaux contrôlés sans host-record statique.
    # Une valeur vide explicite est invalide (pas de retour implicite au
    # défaut) ; le fragment deny (policy=None) n'a pas d'amont et n'est donc
    # jamais bloqué par une variable invalide (la révocation reste possible).
    upstream = "9.9.9.9" if policy is None else os.environ.get("EGRESS_DNS_UPSTREAM", "9.9.9.9")
    # Garde de production B5.2.5.3 : validation stricte à chaque activation,
    # AVANT toute écriture de fragment — un refus lève EgressApplyError et
    # l'état runtime précédent (deny ou dernière politique valide) est
    # conservé, sans exemption nouvelle. Le fragment deny (policy=None)
    # porte les mêmes lignes rebind-domain-ok : il est donc soumis à la
    # même garde, jamais contourné.
    try:
        rebind_ok = rebind_ok_from_environ(os.environ)
    except RebindOkConfigError as exc:
        raise EgressApplyError(f"configuration DNS rebinding refusée : {exc}") from exc
    try:
        fragment_text = write_dnsmasq_fragment(policy, upstream=upstream, rebind_ok=rebind_ok)
    except ValueError as exc:
        raise EgressApplyError(f"amont DNS invalide : {exc}") from exc
    test = subprocess.run(  # noqa: S603, S607
        ["nginx", "-t", "-c", str(_NGINX_CONF)],
        capture_output=True,
        timeout=10,
        check=False,
    )
    if test.returncode != 0:
        raise EgressApplyError(
            f"nginx -t a échoué, reload abandonné : {test.stderr.decode()[-500:]}"
        )
    reload_proc = subprocess.run(  # noqa: S603, S607
        ["nginx", "-c", str(_NGINX_CONF), "-s", "reload"],
        capture_output=True,
        timeout=10,
        check=False,
    )
    if reload_proc.returncode != 0:
        raise EgressApplyError(f"nginx reload échoué : {reload_proc.stderr.decode()[-500:]}")
    tmp = dnsmasq_dir / f".egress.{uuid.uuid4().hex}.tmp"
    tmp.write_text(fragment_text, encoding="utf-8")
    os.replace(tmp, fragment)
    _terminate_dnsmasq()
    return fragment_text


def _apply_and_confirm(policy: EgressPolicy | None, state_dir: Path) -> None:
    """Application runtime + confirmation EFFECTIVE du dataplane (R1-B1).

    Câblé comme ``on_activate`` du watcher en production. La capture de
    l'état PRÉ-application (workers nginx, pid dnsmasq) précède le reload /
    redémarrage ; la confirmation suit et exige que nginx ait rechargé,
    dnsmasq ait redémarré avec le fragment attendu, les services répondent et
    les règles effectives correspondent à la politique. Un échec, un timeout
    ou une confirmation ambiguë lève ``EgressApplyError`` : `_set_active`
    restaure l'état précédent et AUCUN accusé positif n'est émis.
    """
    nginx_master = _read_pid_file(_NGINX_PIDFILE)
    nginx_workers_before = _proc_child_pids(nginx_master) if nginx_master else set()
    dnsmasq_before = _current_dnsmasq_pid()
    fragment_text = _apply_runtime(policy, state_dir)
    _confirm_dataplane_applied(
        policy,
        state_dir,
        fragment_text=fragment_text,
        nginx_master=nginx_master,
        nginx_workers_before=nginx_workers_before,
        dnsmasq_before=dnsmasq_before,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Watcher Egress (B5.2.1.4)")
    parser.add_argument("--policy-dir", required=True, help="volume partagé (lecture seule)")
    parser.add_argument("--state-dir", required=True, help="répertoire d'état local au sas")
    parser.add_argument(
        "--public-key",
        required=True,
        help="PEM de la clé publique Ed25519 Gateway provisionnée",
    )
    parser.add_argument(
        "--receipts-dir",
        default=None,
        help=(
            "volume partagé des accusés (Egress écrit / Gateway lit, §9.2) ; "
            "absent = accusés désactivés (comportement historique)"
        ),
    )
    parser.add_argument("--interval", type=float, default=2.0)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    raw_upstream = os.environ.get("EGRESS_DNS_UPSTREAM")
    if raw_upstream is not None:
        try:
            validate_dns_upstream(raw_upstream)
        except ValueError as exc:
            logger.error("configuration de l'amont DNS inutilisable, arrêt : %s", exc)
            return 2
    # Garde de production B5.2.5.3 : refus au démarrage, avant toute
    # activation — même si l'entrypoint a été contourné (invocation directe
    # du watcher). Aucune exception rebinding ne peut être activée.
    try:
        rebind_ok_from_environ(os.environ)
    except RebindOkConfigError as exc:
        logger.error("configuration EGRESS_DNS_REBIND_OK inutilisable, arrêt : %s", exc)
        return 2
    try:
        public_key = load_public_key(Path(args.public_key))
    except WatcherConfigError as exc:
        logger.error("configuration du watcher inutilisable, arrêt : %s", exc)
        return 2
    state_dir = Path(args.state_dir)
    receipts_dir = Path(args.receipts_dir) if args.receipts_dir else None
    if receipts_dir is not None:
        try:
            receipts_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            logger.error(
                "répertoire d'accusés inaccessible (%s), accusés désactivés — "
                "la Gateway traitera toute activation comme incertaine : %s",
                receipts_dir,
                exc,
            )
            receipts_dir = None
    watcher = EgressPolicyWatcher(
        Path(args.policy_dir),
        state_dir,
        public_key=public_key,
        cutoff=SsKillCutoff(),
        on_activate=lambda policy: _apply_and_confirm(policy, state_dir),
        receipts_dir=receipts_dir,
        # R2-B : en production, aucun accusé positif sans epoch ancré.
        require_fencing_epoch=True,
    )
    watcher.run_forever(interval_seconds=args.interval)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
