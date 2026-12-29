"""Wrapper gau — récupération d'URLs historiques (E2-3).

Construit une commande gau à arguments typés (jamais shell=True) et parse
la sortie texte (une URL par ligne) en structure normalisée
`HistoricalUrl{url, source, timestamp}`.
L'exécution réelle est faite par le worker, à travers le sas d'egress.
gau est du trafic PASSIF (il interroge des sources tierces : Wayback,
CommonCrawl, AlienVault OTX, etc.).
"""

from __future__ import annotations

import json
import re
from typing import Any

from app.wrappers.base import ToolWrapper, WrapperItem, WrapperResult


class InvalidTargetError(ValueError):
    pass


class GauWrapper(ToolWrapper):
    name = "gau"
    default_kind = "historical_url"

    def __init__(
        self,
        *,
        providers: tuple[str, ...] = ("wayback", "commoncrawl", "otx", "urlscan"),
        include_subs: bool = True,
        timeout: int = 30,
        retries: int = 2,
    ) -> None:
        self.providers = providers
        self.include_subs = include_subs
        self.timeout = timeout
        self.retries = retries

    def build_args(self, target: str) -> list[str]:
        """Construit la commande gau en tableau typé."""
        domain = target.strip().lower()
        if not domain:
            raise InvalidTargetError("cible vide")
        # Validation domaine (gau attend un domaine, pas une URL complète)
        _DOMAIN_RE = re.compile(
            r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$"
        )
        if not _DOMAIN_RE.match(domain):
            raise InvalidTargetError(f"domaine invalide : {target!r}")
        if any(c in domain for c in (";", "&", "|", "`", "$", "(", ")", "<", ">", "/", ":", "@")):
            raise InvalidTargetError(f"domaine invalide (caractères interdits) : {target!r}")

        args = ["gau", domain]
        if self.include_subs:
            args.append("--subs")
        if self.providers:
            args += ["--providers", ",".join(self.providers)]
        args += ["--timeout", str(self.timeout), "--retries", str(self.retries)]
        # Sortie JSON pour parsing structuré (gau v2.2.0+)
        args.append("--json")
        return args

    def parse(self, stdout: str, target: str) -> WrapperResult:
        """Parse la sortie JSON Lines de gau (--json) en items HistoricalUrl."""
        items: list[WrapperItem] = []
        seen: set[str] = set()

        for raw_line in stdout.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                obj: Any = json.loads(line)
            except json.JSONDecodeError:
                # Fallback : lignes texte simples (ancienne version sans --json)
                if line.startswith("http"):
                    url = line.strip()
                    if url not in seen:
                        seen.add(url)
                        items.append(WrapperItem(
                            kind=self.default_kind,
                            value=url,
                            metadata={"source": "unknown"}
                        ))
                continue

            if not isinstance(obj, dict):
                continue

            # gau JSON output structure (v2.2.0+):
            # {"url": "...", "source": "wayback", "timestamp": "2023-01-01T00:00:00Z"}
            url_raw = obj.get("url")
            if not isinstance(url_raw, str) or not url_raw.strip():
                continue
            url = url_raw.strip()
            if url in seen:
                continue
            seen.add(url)

            metadata: dict[str, Any] = {}
            source = obj.get("source")
            if isinstance(source, str) and source:
                metadata["source"] = source
            timestamp = obj.get("timestamp")
            if isinstance(timestamp, str) and timestamp:
                metadata["timestamp"] = timestamp

            items.append(WrapperItem(kind=self.default_kind, value=url, metadata=metadata))

        return WrapperResult(tool=self.name, target=target, items=items)
