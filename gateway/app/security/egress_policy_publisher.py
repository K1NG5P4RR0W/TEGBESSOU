"""Publication atomique des politiques Egress (B5.2.1.3, DEC-010).

Structure imposée par le contrat : ``<base>/<engagement_id>/v<N>.yaml``
plus un pointeur symbolique ``current`` par engagement désignant la
version publiée. Le document écrit est le JSON déterministe du modèle
(sous-ensemble valide de YAML, lisible par tout parseur YAML côté watcher).

Garanties recherchées, dans l'ordre :
1. validation complète avant toute écriture (validateur B5.2.1.1) ;
2. écriture du document dans un fichier temporaire du même système de
   fichiers, ``fsync`` du fichier ;
3. publication de la version par création de lien dur (``linkat``, échoue
   si la destination existe : jamais d'écrasement) puis suppression du
   temporaire, ``fsync`` du répertoire ;
4. bascule de ``current`` par lien symbolique temporaire + ``rename``
   atomique, ``fsync`` du répertoire.

Toute erreur avant l'étape 4 laisse l'ancien ``current`` et l'ancienne
politique intacts. Une erreur de ``fsync`` de répertoire *après* le
rename de ``current`` lève ``PublicationUncertainError`` : le pointeur
peut déjà désigner la nouvelle version, mais la durabilité n'est pas
confirmée — le succès n'est jamais annoncé. Aucun rollback n'est tenté
automatiquement (il pourrait détruire une publication concurrente ; la
sérialisation globale relève du verrou B5.2.1.6).

Accès aux chemins par ``dir_fd`` + ``O_NOFOLLOW`` : les composants
intermédiaires ne suivent jamais de lien symbolique ; un composant en
lien est refusé. Seul ``current`` est un lien, et sa cible est vérifiée
(basename ``v<N>.yaml`` uniquement) avant lecture.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import stat
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy.ext.asyncio import AsyncSession

from app.security.audit import append_audit
from app.security.egress_lock import EgressLock, EgressLockLostError, LockLease
from app.security.egress_policy import (
    EgressPolicy,
    EgressPolicyError,
    parse_policy,
    validate_policy,
)
from app.security.scope import ScopeRule

_DIR_MODE = 0o755  # lecture par le watcher du sas (signature = intégrité)
_FILE_MODE = 0o644
_VERSION_FILE_RE = re.compile(r"^v([0-9]+)\.yaml$")


class EgressPolicyPublicationError(Exception):
    """Publication refusée ou échouée ; l'ancien `current` est préservé
    (sauf sous-classe PublicationUncertainError après bascule)."""


class PublicationUncertainError(EgressPolicyPublicationError):
    """`current` a pu basculer mais la durabilité n'est pas confirmée."""


@dataclass(frozen=True, slots=True)
class PublishResult:
    engagement_id: uuid.UUID
    policy_version: int
    policy_id: uuid.UUID
    content_hash: str
    version_path: Path
    current_target: str


def _fsync_dir(fd: int) -> None:
    os.fsync(fd)


def _open_dir(name: str, parent_fd: int | None, *, create: bool) -> int:
    """Ouvre (et crée si demandé) un répertoire sans suivre de symlink."""
    if create:
        try:
            os.mkdir(name, _DIR_MODE, dir_fd=parent_fd)
        except FileExistsError:
            pass
    try:
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    except OSError as exc:
        raise EgressPolicyPublicationError(
            f"répertoire {(name)!r} inaccessible ou non sûr : {exc}"
        ) from exc
    try:
        info = os.fstat(fd)
    except OSError as exc:
        os.close(fd)
        raise EgressPolicyPublicationError(f"stat du répertoire {name!r} échouée : {exc}") from exc
    if not stat.S_ISDIR(info.st_mode):
        os.close(fd)
        raise EgressPolicyPublicationError(f"composant non-répertoire refusé : {name!r}")
    return fd


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("écriture courte sur le fichier temporaire de politique")
        view = view[written:]


class EgressPolicyPublisher:
    """Publie des politiques signées dans l'espace partagé (Gateway seule écrivaine)."""

    def __init__(self, base_path: Path, *, public_key: Ed25519PublicKey) -> None:
        self._base_path = base_path
        self._public_key = public_key

    async def publish(
        self,
        policy: EgressPolicy,
        *,
        scope_rules: Sequence[ScopeRule],
        approved_osint_sources: Sequence[str] | None = None,
        now: dt.datetime | None = None,
        audit_session: AsyncSession | None = None,
        lock: EgressLock | None = None,
        lease: LockLease | None = None,
    ) -> PublishResult:
        """Valide puis publie atomiquement `policy` comme version courante.

        La validation (B5.2.1.1) précède toute écriture. Refuse toute
        version déjà existante, même à contenu identique apparent.
        """
        try:
            validate_policy(
                policy,
                scope_rules=scope_rules,
                approved_osint_sources=approved_osint_sources,
                now=now,
                public_key=self._public_key,
                # Une révocation signée doit pouvoir être publiée (B5.2.1.5) ;
                # tout autre statut inactif (expired) reste refusé ici.
                allow_inactive_status=policy.status.value == "revoked",
            )
        except EgressPolicyError as exc:
            raise EgressPolicyPublicationError(
                f"politique refusée avant publication : {exc}"
            ) from exc

        # Fencing (B5.2.1.6) : un détenteur périmé ne publie jamais. La
        # vérification est refaite juste avant la bascule de `current`.
        if (lock is None) != (lease is None):
            raise EgressPolicyPublicationError(
                "fencing Egress : lock et lease doivent être fournis ensemble"
            )
        if lock is not None and lease is not None:
            if lease.engagement_id != policy.engagement_id:
                raise EgressPolicyPublicationError(
                    "fencing Egress : le bail ne correspond pas à l'engagement de la politique"
                )
            try:
                await lock.assert_current(lease)
            except EgressLockLostError as exc:
                raise EgressPolicyPublicationError(
                    f"fencing Egress : détenteur périmé, publication refusée : {exc}"
                ) from exc

        # R1-B2 (V1-E2-R1) : l'epoch du bail de fencing qui autorise la
        # publication est porté par le document écrit (champ de TRANSPORT non
        # signé — ni content_hash ni signature inchangés, contrat DEC-010
        # gelé préservé). Le watcher le recopie dans l'accusé ; la Gateway le
        # recroupe avec l'epoch du bail courant avant de finaliser. Le token
        # brut n'est JAMAIS écrit (seul l'epoch non secret l'est).
        document_policy = policy
        if lease is not None:
            document_policy = policy.model_copy(update={"fencing_epoch": lease.epoch})

        version_name = f"v{policy.policy_version}.yaml"
        engagement_name = str(policy.engagement_id)
        tmp_name: str | None = None
        tmp_link_name: str | None = None
        base_fd: int | None = None
        eng_fd: int | None = None
        current_replaced = False
        try:
            base_fd = self._traverse_base(create=True)
            eng_fd = _open_dir(engagement_name, base_fd, create=True)

            payload = (document_policy.model_dump_json(indent=2) + "\n").encode("utf-8")
            tmp_name = f".{version_name}.{uuid.uuid4().hex}.tmp"
            tmp_fd = os.open(
                tmp_name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                _FILE_MODE,
                dir_fd=eng_fd,
            )
            try:
                _write_all(tmp_fd, payload)
                os.fsync(tmp_fd)
            finally:
                os.close(tmp_fd)

            # Lien dur : échoue (EEXIST) si la version existe déjà — jamais d'écrasement.
            try:
                os.link(tmp_name, version_name, src_dir_fd=eng_fd, dst_dir_fd=eng_fd)
            except FileExistsError as exc:
                raise EgressPolicyPublicationError(
                    f"version déjà publiée, réécriture refusée : {engagement_name}/{version_name}"
                ) from exc
            os.unlink(tmp_name, dir_fd=eng_fd)
            tmp_name = None
            _fsync_dir(eng_fd)

            if lock is not None and lease is not None:
                try:
                    await lock.assert_current(lease)
                except EgressLockLostError as exc:
                    raise EgressPolicyPublicationError(
                        f"fencing Egress perdu avant bascule de current : {exc}"
                    ) from exc
            tmp_link_name = f".current.{uuid.uuid4().hex}.tmp"
            os.symlink(version_name, tmp_link_name, dir_fd=eng_fd)
            os.rename(tmp_link_name, "current", src_dir_fd=eng_fd, dst_dir_fd=eng_fd)
            tmp_link_name = None
            current_replaced = True
            try:
                _fsync_dir(eng_fd)
            except OSError as exc:
                raise PublicationUncertainError(
                    "current basculé mais fsync du répertoire échoué : "
                    "durabilité non confirmée, résultat incertain"
                ) from exc
        except PublicationUncertainError:
            raise
        except EgressPolicyPublicationError:
            await self._audit_failure(audit_session, policy, "publication refusée")
            raise
        except OSError as exc:
            if current_replaced:
                raise PublicationUncertainError(
                    f"erreur après bascule de current ({exc}) : résultat incertain"
                ) from exc
            await self._audit_failure(audit_session, policy, f"erreur E/S : {exc}")
            raise EgressPolicyPublicationError(
                f"publication échouée avant bascule de current : {exc}"
            ) from exc
        finally:
            # Nettoyage best-effort des temporaires (jamais de current/version publiée).
            if eng_fd is not None:
                for stale in (tmp_name, tmp_link_name):
                    if stale:
                        try:
                            os.unlink(stale, dir_fd=eng_fd)
                        except OSError:
                            pass
            if eng_fd is not None:
                os.close(eng_fd)
            if base_fd is not None:
                os.close(base_fd)

        result = PublishResult(
            engagement_id=policy.engagement_id,
            policy_version=policy.policy_version,
            policy_id=policy.policy_id,
            content_hash=policy.content_hash,
            version_path=self._base_path / engagement_name / version_name,
            current_target=version_name,
        )
        if audit_session is not None:
            await append_audit(
                audit_session,
                action="egress.policy.published",
                engagement_id=policy.engagement_id,
                target=str(policy.policy_id),
                params={
                    "policy_version": policy.policy_version,
                    "content_hash": policy.content_hash,
                    "outcome": "published",
                },
            )
            await audit_session.flush()
        return result

    def _open_base(self) -> int:
        return self._traverse_base(create=False)

    def _traverse_base(self, *, create: bool) -> int:
        """Ouvre la base en traversant chaque composant sans suivre de symlink.

        `mkdir(parents=True)` suivrait un composant intermédiaire en lien
        symbolique fourni par un tiers : ici chaque composant est créé
        (si demandé) puis ouvert en `O_DIRECTORY|O_NOFOLLOW` via `dir_fd`,
        donc un symlink sur le chemin — intermédiaire ou final — est
        refusé. L'ancre est `/` pour un chemin absolu, `.` sinon.
        """
        path = self._base_path
        anchor = os.sep if path.is_absolute() else "."
        parts = [p for p in path.parts if p not in (anchor, os.sep, "")]
        try:
            fd = os.open(anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError as exc:
            raise EgressPolicyPublicationError(
                f"ancre de la base de publication inaccessible : {exc}"
            ) from exc
        try:
            for part in parts:
                if create:
                    try:
                        os.mkdir(part, _DIR_MODE, dir_fd=fd)
                    except FileExistsError:
                        pass
                try:
                    next_fd = os.open(
                        part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd
                    )
                except OSError as exc:
                    raise EgressPolicyPublicationError(
                        f"composant de la base de publication refusé ou absent : {part!r}"
                    ) from exc
                os.close(fd)
                fd = next_fd
            if not stat.S_ISDIR(os.fstat(fd).st_mode):
                raise EgressPolicyPublicationError(
                    "la base de publication n'est pas un répertoire"
                )
        except BaseException:
            os.close(fd)
            raise
        return fd

    async def _audit_failure(
        self, session: AsyncSession | None, policy: EgressPolicy, reason: str
    ) -> None:
        if session is None:
            return
        await append_audit(
            session,
            action="egress.policy.published",
            engagement_id=policy.engagement_id,
            target=str(policy.policy_id),
            params={
                "policy_version": policy.policy_version,
                "content_hash": policy.content_hash,
                "outcome": "failed",
                "error": reason[:512],
            },
        )
        await session.flush()

    def load_published(
        self, engagement_id: uuid.UUID, *, version: int | None = None
    ) -> EgressPolicy:
        """Relit une politique publiée en vérifiant pointeur et cohérences.

        Sans `version`, résout `current` (cible basename `v<N>.yaml`
        uniquement). Le contenu relu est re-validé structurellement par
        `parse_policy` ; version du nom de fichier et engagement du
        répertoire doivent correspondre au contenu.
        """
        base_fd = self._open_base()
        eng_fd: int | None = None
        try:
            eng_fd = _open_dir(str(engagement_id), base_fd, create=False)
            if version is not None:
                if version <= 0:
                    raise EgressPolicyPublicationError("version invalide demandée")
                target_name = f"v{version}.yaml"
            else:
                try:
                    target_name = os.readlink("current", dir_fd=eng_fd)
                except OSError as exc:
                    raise EgressPolicyPublicationError(
                        f"pointeur current illisible : {exc}"
                    ) from exc
                if not _VERSION_FILE_RE.match(Path(target_name).name) or "/" in target_name:
                    raise EgressPolicyPublicationError(
                        f"cible de current non conforme : {target_name!r}"
                    )
            match = _VERSION_FILE_RE.match(target_name)
            if match is None:
                raise EgressPolicyPublicationError(f"nom de version non conforme : {target_name!r}")
            file_version = int(match.group(1))
            fd = os.open(target_name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=eng_fd)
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
                data: dict[str, Any] = json.loads(b"".join(chunks).decode("utf-8"))
            except (ValueError, UnicodeDecodeError) as exc:
                raise EgressPolicyPublicationError(f"document publié illisible : {exc}") from exc
            policy = parse_policy(data)
            if str(policy.engagement_id) != str(engagement_id):
                raise EgressPolicyPublicationError("engagement du document ≠ répertoire")
            if policy.policy_version != file_version:
                raise EgressPolicyPublicationError("version du document ≠ nom de fichier")
            return policy
        finally:
            if eng_fd is not None:
                os.close(eng_fd)
            os.close(base_fd)
