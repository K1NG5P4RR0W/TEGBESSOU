"""Wrapper assetfinder — découverte de sous-domaines via assetfinder (M2 RECON).

Assetfinder est un outil Go rapide pour la découverte de sous-domaines
via sources passives (crt.sh, Facebook CT, etc.).
"""

from __future__ import annotations

import re

from app.wrappers.base import ToolWrapper, WrapperItem, WrapperResult

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


class InvalidTargetError(ValueError):
    pass


class AssetfinderWrapper(ToolWrapper):
    """Wrapper assetfinder — découverte de sous-domaines passive."""
    name = "assetfinder"
    default_kind = "subdomain"

    def __init__(self, *, timeout: int = 60) -> None:
        self.timeout = timeout

    def build_args(self, target: str) -> list[str]:
        domain = target.strip().lower()
        if not _DOMAIN_RE.match(domain):
            raise InvalidTargetError(f"domaine invalide : {target!r}")

        return [
            "assetfinder",
            "--subs-only",
            domain,
        ]

    def parse(self, stdout: str, target: str) -> WrapperResult:
        domain = target.strip().lower()
        items = []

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
                metadata={"source": "assetfinder"}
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
