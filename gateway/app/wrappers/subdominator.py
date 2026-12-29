"""Wrapper Subdominator — énumération sous-domaines via CT logs (M2 RECON).

Subdominator interroge les logs Certificate Transparency (crt.sh, etc.)
pour découvrir des sous-domaines via les certificats SSL.
"""

from __future__ import annotations

import json
import re
from typing import Any

from app.wrappers.base import ToolWrapper, WrapperItem, WrapperResult

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


class InvalidTargetError(ValueError):
    pass


class SubdominatorWrapper(ToolWrapper):
    """Wrapper Subdominator — sous-domaines via Certificate Transparency."""
    name = "subdominator"
    default_kind = "subdomain"

    def __init__(self, *, timeout: int = 60) -> None:
        self.timeout = timeout

    def build_args(self, target: str) -> list[str]:
        domain = target.strip().lower()
        if not _DOMAIN_RE.match(domain):
            raise InvalidTargetError(f"domaine invalide : {target!r}")

        return [
            "subdominator",
            "-d", domain,
            "-silent",
            "-json",
        ]

    def parse(self, stdout: str, target: str) -> WrapperResult:
        _ = target.strip().lower()
        items = []

        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue

            if not isinstance(obj, dict):
                continue

            # Subdominator JSON output structure
            subdomain = obj.get("subdomain") or obj.get("name") or obj.get("domain")
            if not isinstance(subdomain, str) or not subdomain:
                continue

            sub = subdomain.strip().lower()
            if not sub or not sub.endswith("." + target.strip().lower()):
                continue

            source = obj.get("source", "")
            metadata: dict[str, Any] = {"source": "subdominator"}
            if source:
                metadata["source_detail"] = source

            items.append(WrapperItem(
                kind="subdomain",
                value=sub,
                metadata=metadata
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
            target=target.strip().lower(),
            items=unique_items
        )
