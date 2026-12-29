"""Wrapper amass enum — énumération de sous-domaines (M2 RECON).

Différent d'amass-intel (ASN/netblocks) : ici `amass enum` pour la découverte
de sous-domaines via sources passives et actives.
"""

from __future__ import annotations

import json
import re
from typing import Any

from app.wrappers.base import ToolWrapper, WrapperItem, WrapperResult

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


class InvalidTargetError(ValueError):
    pass


class AmassEnumWrapper(ToolWrapper):
    """Wrapper amass enum — énumération de sous-domaines multi-source."""
    name = "amass"
    default_kind = "subdomain"

    def __init__(
        self,
        *,
        config_path: str = "/etc/amass/config.yaml",
        timeout: int = 120,
        passive: bool = True,
        sources: list[str] | None = None,
        exclude_sources: list[str] | None = None,
        brute_force: bool = False,
        wordlist: str | None = None,
        max_depth: int | None = None,
    ) -> None:
        self.config_path = config_path
        self.timeout = timeout
        self.passive = passive
        self.sources = sources or []
        self.exclude_sources = exclude_sources or []
        self.brute_force = brute_force
        self.wordlist = wordlist
        self.max_depth = max_depth

    def build_args(self, target: str) -> list[str]:
        domain = target.strip().lower()
        if not _DOMAIN_RE.match(domain):
            raise InvalidTargetError(f"domaine invalide : {target!r}")

        args = [
            "amass",
            "enum",
            "-config", self.config_path,
            "-timeout", str(self.timeout),
            "-json",
            "-d", domain,
        ]

        if self.passive:
            args.append("-passive")
        else:
            # Mode actif : brute-force
            args.append("-brute")
            if self.wordlist:
                args.extend(["-w", self.wordlist])
            if self.max_depth is not None:
                args.extend(["-max-depth", str(self.max_depth)])

        if self.sources:
            args.extend(["-src", ",".join(self.sources)])

        if self.exclude_sources:
            args.extend(["-exclude-src", ",".join(self.exclude_sources)])

        return args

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

            # amass enum JSON output structure
            name = obj.get("name")
            if not isinstance(name, str) or not name:
                continue

            name = name.strip().lower()
            if not name or not name.endswith("." + target.strip().lower()):
                # Also accept exact domain match
                if name != target.strip().lower():
                    continue

            source = obj.get("source", "")
            tag = obj.get("tag", "")

            metadata: dict[str, Any] = {"source": "amass"}
            if source:
                metadata["source_detail"] = source
            if tag:
                metadata["tag"] = tag
            # Marquer si découverte active ou passive
            metadata["discovery_mode"] = "active" if not self.passive else "passive"

            items.append(WrapperItem(
                kind="subdomain",
                value=name,
                metadata=metadata
            ))

        # Déduplication par valeur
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
