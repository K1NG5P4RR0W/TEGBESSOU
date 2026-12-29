"""Wrapper Censys Subdomains — énumération sous-domaines via Censys (M2 RECON).

Nécessite une clé API Censys (API ID + Secret). Interroge l'API Censys
pour l'énumération de sous-domaines.
"""

from __future__ import annotations

import json
import re

from app.wrappers.base import ToolWrapper, WrapperItem, WrapperResult

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


class InvalidTargetError(ValueError):
    pass


class CensysSubdomainWrapper(ToolWrapper):
    """Wrapper Censys — énumération sous-domaines via API Censys."""
    name = "censys"
    default_kind = "subdomain"

    def __init__(
        self,
        *,
        api_id: str | None = None,
        api_secret: str | None = None,
        timeout: int = 30
    ) -> None:
        self.api_id = api_id
        self.api_secret = api_secret
        self.timeout = timeout

    def build_args(self, target: str) -> list[str]:
        domain = target.strip().lower()
        if not _DOMAIN_RE.match(domain):
            raise InvalidTargetError(f"domaine invalide : {target!r}")

        if not self.api_id or not self.api_secret:
            return ["echo", "ERROR: Censys API credentials required"]

        import base64
        auth = base64.b64encode(f"{self.api_id}:{self.api_secret}".encode()).decode()

        return [
            "curl",
            "-s",
            "-m", str(self.timeout),
            "-H", f"Authorization: Basic {auth}",
            "-H", "Accept: application/json",
            f"https://search.censys.io/api/v2/hosts/search?q=parsed.names%3A{domain}&per_page=100"
        ]

    def parse(self, stdout: str, target: str) -> WrapperResult:
        domain = target.strip().lower()
        items = []

        if stdout.strip().startswith("ERROR:"):
            return WrapperResult(tool=self.name, target=domain, items=[])

        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return WrapperResult(tool=self.name, target=domain, items=[])

        if not isinstance(data, dict):
            return WrapperResult(tool=self.name, target=domain, items=[])

        hits = data.get("result", {}).get("hits", [])
        if not isinstance(hits, list):
            return WrapperResult(tool=self.name, target=domain, items=[])

        for hit in hits:
            if not isinstance(hit, dict):
                continue
            names = hit.get("parsed", {}).get("names", [])
            for name in names:
                if not isinstance(name, str):
                    continue
                sub = name.strip().lower()
                if not sub or not sub.endswith("." + domain):
                    continue
                items.append(WrapperItem(
                    kind="subdomain",
                    value=sub,
                    metadata={"source": "censys"}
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
