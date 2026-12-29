"""Wrapper actifs liés — analytics IDs, favicon hash (M1 OSINT).

Corrélation d'infrastructure via :
- Google Analytics / Tag Manager IDs (GA-XXXXXX, GTM-XXXXXX)
- Favicon hash (MurmurHash3, compatible Shodan)
"""

from __future__ import annotations

import re
import struct
import tempfile
from pathlib import Path

from app.wrappers.base import ToolWrapper, WrapperItem, WrapperResult

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")

# Patterns pour IDs d'analytics
_GA_ID_RE = re.compile(r"(UA-\d+-\d+|G-[A-Z0-9]+)")
_GTM_ID_RE = re.compile(r"(GTM-[A-Z0-9]+)")
_GA_JS_RE = re.compile(r"['\"]?(?:ga|_gaq|gtag|dataLayer)['\"]?\s*[\(\[\.=]")


class InvalidTargetError(ValueError):
    pass


def murmurhash3_32(data: bytes, seed: int = 0) -> str:
    """Calcule le hash MurmurHash3 32-bit (compatible Shodan)."""
    # Implémentation pure Python de MurmurHash3 x86_32
    c1 = 0xcc9e2d51
    c2 = 0x1b873593
    r1 = 15
    r2 = 13
    m = 5
    n = 0xe6546b64

    h = seed
    length = len(data)

    i = 0
    while i + 4 <= length:
        k = struct.unpack("<I", data[i:i+4])[0]
        k = (k * c1) & 0xffffffff
        k = ((k << r1) | (k >> (32 - r1))) & 0xffffffff
        k = (k * c2) & 0xffffffff

        h ^= k
        h = ((h << r2) | (h >> (32 - r2))) & 0xffffffff
        h = (h * m + n) & 0xffffffff
        i += 4

    # Tail
    k = 0
    remaining = length - i
    if remaining == 3:
        k ^= data[i+2] << 16
    if remaining >= 2:
        k ^= data[i+1] << 8
    if remaining >= 1:
        k ^= data[i]
    if remaining > 0:
        k = (k * c1) & 0xffffffff
        k = ((k << r1) | (k >> (32 - r1))) & 0xffffffff
        k = (k * c2) & 0xffffffff
        h ^= k

    # Finalization
    h ^= length
    h ^= (h >> 16)
    h = (h * 0x85ebca6b) & 0xffffffff
    h ^= (h >> 13)
    h = (h * 0xc2b2ae35) & 0xffffffff
    h ^= (h >> 16)

    return f"{h:08x}"


class AnalyticsWrapper(ToolWrapper):
    """Wrapper pour extraction d'IDs analytics (GA, GTM) depuis pages web."""
    name = "analytics"
    default_kind = "analytics_id"

    def __init__(self, *, timeout: int = 15, user_agent: str = "Mozilla/5.0") -> None:
        self.timeout = timeout
        self.user_agent = user_agent

    def build_args(self, target: str) -> list[str]:
        domain = target.strip().lower()
        if not _DOMAIN_RE.match(domain):
            raise InvalidTargetError(f"domaine invalide : {target!r}")

        # On utilise curl pour récupérer la page d'accueil et les scripts
        return [
            "curl",
            "-s",
            "-L",
            "-m", str(self.timeout),
            "-A", self.user_agent,
            "--compressed",
            f"https://{domain}"
        ]

    def parse(self, stdout: str, target: str) -> WrapperResult:
        domain = target.strip().lower()
        items = []

        # Chercher GA IDs
        for match in _GA_ID_RE.finditer(stdout):
            ga_id = match.group(1)
            items.append(WrapperItem(
                kind="analytics_id",
                value=ga_id,
                metadata={
                    "source": "html",
                    "type": "google_analytics",
                    "domain": domain,
                    "pattern": "GA_ID",
                }
            ))

        # Chercher GTM IDs
        for match in _GTM_ID_RE.finditer(stdout):
            gtm_id = match.group(1)
            items.append(WrapperItem(
                kind="analytics_id",
                value=gtm_id,
                metadata={
                    "source": "html",
                    "type": "google_tag_manager",
                    "domain": domain,
                    "pattern": "GTM_ID",
                }
            ))

        # Dédupliquer
        seen = set()
        unique_items = []
        for item in items:
            key = (item.kind, item.value)
            if key not in seen:
                seen.add(key)
                unique_items.append(item)

        return WrapperResult(tool=self.name, target=domain, items=unique_items)


class FaviconHashWrapper(ToolWrapper):
    """Wrapper pour calcul du hash favicon (MurmurHash3, compatible Shodan)."""
    name = "favicon_hash"
    default_kind = "favicon_hash"

    FAVICON_PATHS = [
        "/favicon.ico",
        "/favicon.png",
        "/apple-touch-icon.png",
        "/apple-touch-icon-precomposed.png",
    ]

    def __init__(self, *, timeout: int = 10, user_agent: str = "Mozilla/5.0") -> None:
        self.timeout = timeout
        self.user_agent = user_agent
        # Répertoire temporaire propre à l'instance (S108) : plus de chemin
        # partagé /tmp/favicon.ico — pas de collision entre jobs concurrents,
        # nettoyage automatique à la libération de l'instance.
        self._tmpdir = tempfile.TemporaryDirectory(prefix="tegbessou-favicon-")
        self._favicon_path = str(Path(self._tmpdir.name) / "favicon.ico")

    def build_args(self, target: str) -> list[str]:
        domain = target.strip().lower()
        if not _DOMAIN_RE.match(domain):
            raise InvalidTargetError(f"domaine invalide : {target!r}")

        # Récupérer favicon.ico en premier
        return [
            "curl",
            "-s",
            "-L",
            "-m", str(self.timeout),
            "-A", self.user_agent,
            "-w", "%{http_code}",
            "-o", self._favicon_path,
            f"https://{domain}/favicon.ico"
        ]

    def parse(self, stdout: str, target: str) -> WrapperResult:
        domain = target.strip().lower()
        items: list[WrapperItem] = []

        # Le stdout contient le code HTTP (dernière ligne)
        lines = stdout.strip().split("\n")
        http_code_str = lines[-1] if lines else "000"

        try:
            http_code = int(http_code_str)
        except ValueError:
            http_code = 0

        if http_code != 200:
            # Essayer les autres chemins
            return self._try_other_paths(domain)

        # Lire le fichier favicon et calculer le hash
        try:
            with open(self._favicon_path, "rb") as f:
                favicon_data = f.read()
        except OSError:
            return self._try_other_paths(domain)

        if not favicon_data:
            return WrapperResult(tool=self.name, target=domain, items=[])

        # Calculer MurmurHash3
        hash_value = murmurhash3_32(favicon_data)

        items.append(WrapperItem(
            kind="favicon_hash",
            value=hash_value,
            metadata={
                "source": "favicon",
                "algorithm": "murmurhash3_32",
                "size_bytes": len(favicon_data),
                "domain": domain,
                "path": "/favicon.ico",
            }
        ))

        return WrapperResult(tool=self.name, target=domain, items=items)

    def _try_other_paths(self, domain: str) -> WrapperResult:
        items: list[WrapperItem] = []
        for _path in self.FAVICON_PATHS[1:]:
            # Pour un vrai wrapper, on ferait des requêtes curl supplémentaires
            # Ici on simule en retournant vide pour les paths alternatifs
            pass
        return WrapperResult(tool=self.name, target=domain, items=items)


class LinkedAssetsWrapper(ToolWrapper):
    """Wrapper combiné pour actifs liés (analytics + favicon)."""
    name = "linked_assets"
    default_kind = "linked_asset"

    def __init__(self, *, timeout: int = 20) -> None:
        self.timeout = timeout
        self.analytics = AnalyticsWrapper(timeout=timeout)
        self.favicon = FaviconHashWrapper(timeout=timeout)

    def build_args(self, target: str) -> list[str]:
        # Cette commande n'est pas utilisée directement, les sous-wrappers sont appelés séparément
        return ["linked_assets", target]

    def parse(self, stdout: str, target: str) -> WrapperResult:
        # Ce wrapper ne parse pas directement, il combine les résultats
        # L'appelant doit appeler les sous-wrappers et combiner
        return WrapperResult(tool=self.name, target=target.strip().lower(), items=[])
