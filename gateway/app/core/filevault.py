"""Coffre de fichiers : contenu chiffré AES-256-GCM sur volume, référencé en base.

La base ne garde que la métadonnée + le hash (preuve d'intégrité) ; le contenu
vit ici, chiffré au repos. Le nom de fichier est un UUID non devinable, ce qui
évite l'énumération et la traversée de chemin.
"""

import os
import pathlib
import uuid

from app.core import crypto
from app.core.config import settings


class FileRefError(ValueError):
    pass


def _dir() -> pathlib.Path:
    d = pathlib.Path(settings.file_vault_dir)
    d.mkdir(parents=True, exist_ok=True)
    return d


def store(content: bytes) -> str:
    ref = uuid.uuid4().hex
    (_dir() / f"{ref}.enc").write_bytes(crypto.encrypt(content))
    return ref


def load(ref: str) -> bytes:
    try:
        uuid.UUID(hex=ref)
    except ValueError as exc:
        raise FileRefError("référence de fichier invalide") from exc
    path = _dir() / f"{ref}.enc"
    if not path.is_file():
        raise FileRefError("fichier introuvable")
    return crypto.decrypt(path.read_bytes())


def is_valid_ref(ref: object) -> bool:
    """Vrai si `ref` a exactement la forme produite par `store()` (UUID hex).

    Toute autre valeur (chemin, URL, texte libre) n'est pas une référence
    du coffre : les appelants ne doivent jamais en déduire un chemin.
    """
    if not isinstance(ref, str):
        return False
    try:
        uuid.UUID(hex=ref)
    except ValueError:
        return False
    return True


def delete(ref: str) -> bool:
    """Supprime le fichier du coffre référencé par `ref`.

    Écrase d'abord le contenu (zéros, taille conservée) puis désalloue le
    fichier. Cet écrasement est un effort best-effort : il ne garantit pas
    l'effacement physique définitif des octets (copie-sur-écriture,
    wear-leveling des SSD, snapshots, sauvegardes…).

    Retourne True si un fichier a été supprimé, False s'il était déjà
    absent (idempotent). Lève `FileRefError` si `ref` n'est pas une
    référence valide du coffre ; `OSError` se propage en cas d'échec
    d'écrasement ou de suppression.
    """
    if not is_valid_ref(ref):
        raise FileRefError("référence de fichier invalide")
    path = _dir() / f"{ref}.enc"
    if not path.is_file():
        return False
    size = path.stat().st_size
    with path.open("r+b") as handle:
        handle.write(b"\x00" * size)
        handle.flush()
        os.fsync(handle.fileno())
    path.unlink()
    return True
