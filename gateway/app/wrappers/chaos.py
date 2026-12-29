"""Wrapper Chaos — dataset ProjectDiscovery pour sous-domaines (M2 RECON).

Nécessite une clé API Chaos (ProjectDiscovery). Sources : dataset curaté
de sous-domaines connus.
"""

from __future__ import annotations

import re

from app.wrappers.base import ToolWrapper, WrapperItem, WrapperResult

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


class InvalidTargetError(ValueError):
    pass


class ChaosWrapper(ToolWrapper):
    """Wrapper Chaos — sous-domaines via dataset ProjectDiscovery."""
    name = "chaos"
    default_kind = "subdomain"

    def __init__(self, *, api_key: str | None = None, timeout: int = 30) -> None:
        self.api_key = api_key
        self.timeout = timeout

    def build_args(self, target: str) -> list[str]:
        domain = target.strip().lower()
        if not _DOMAIN_RE.match(domain):
            raise InvalidTargetError(f"domaine invalide : {target!r}")

        if not self.api_key:
            # Retourner une commande qui échouera proprement sans clé
            return ["echo", "ERROR: Chaos API key required"]

        return [
            "curl",
            "-s",
            "-m", str(self.timeout),
            "-H", f"Authorization: {self.api_key}",
            f"https://chaos.projectdiscovery.io/dns/{domain}?silent=true"
        ]

    def parse(self, stdout: str, target: str) -> WrapperResult:
        domain = target.strip().lower()
        items = []

        if stdout.strip().startswith("ERROR:"):
            return WrapperResult(tool=self.name, target=domain, items=[])

        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            sub = line.strip().lower()
            if not sub:
                continue
            if not sub.endswith("." + domain):
                continue

            items.append(WrapperItem(
                kind="subdomain",
                value=sub,
                metadata={"source": "chaos"}
            ))

        # Déduplication
        seen = set()
        unique_items = []
        for item in items:
            if item.value not in seen:
                seen.add(item.value)
                unique_items.append(item)

        return WrapperResult(
            tool=self.name,
            target=domain,
            items=unique_items
        )
