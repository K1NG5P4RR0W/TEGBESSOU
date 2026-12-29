"""Wrapper katana — crawling et découverte d'endpoints (E2-3).

Construit une commande katana à arguments typés (jamais shell=True) et parse
la sortie JSON Lines (-j) en structure normalisée `Endpoint{url, method, params, source_file}`.
L'exécution réelle est faite par le worker, à travers le sas d'egress.
katana est du trafic ACTIF (il touche la cible).
"""

from __future__ import annotations

import json
import re
from typing import Any

from app.wrappers.base import ToolWrapper, WrapperItem, WrapperResult


class InvalidTargetError(ValueError):
    pass


class KatanaWrapper(ToolWrapper):
    name = "katana"
    default_kind = "endpoint"

    def __init__(
        self,
        *,
        depth: int = 3,
        headless: bool = False,
        scope: str = "rdn",
        timeout: int = 10,
        rate_limit: int = 150,
        js_crawling: bool = True,
        form_extraction: bool = True,
    ) -> None:
        self.depth = depth
        self.headless = headless
        self.scope = scope
        self.timeout = timeout
        self.rate_limit = rate_limit
        self.js_crawling = js_crawling
        self.form_extraction = form_extraction

    def build_args(self, target: str) -> list[str]:
        """Construit la commande katana en tableau typé."""
        url = target.strip()
        if not url:
            raise InvalidTargetError("cible vide")
        # Validation basique : doit être une URL ou un domaine
        if not (url.startswith("http://") or url.startswith("https://")):
            # Si c'est un domaine, on préfixe avec https://
            if re.match(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$", url):
                url = "https://" + url
            else:
                raise InvalidTargetError(f"cible invalide (URL ou domaine attendu) : {target!r}")

        if any(c in url for c in (";", "&", "|", "`", "$", "(", ")", "<", ">")):
            raise InvalidTargetError(f"cible invalide (caractères interdits) : {target!r}")

        args = ["katana", "-u", url, "-j", "-silent"]
        args += ["-d", str(self.depth)]
        args += ["-scope", self.scope]
        args += ["-timeout", str(self.timeout)]
        args += ["-rate-limit", str(self.rate_limit)]
        if self.headless:
            args.append("-headless")
        if self.js_crawling:
            args.append("-jc")
        if self.form_extraction:
            args.append("-fx")
        return args

    def parse(self, stdout: str, target: str) -> WrapperResult:
        """Parse la sortie JSON Lines de katana (-j) en items Endpoint."""
        items: list[WrapperItem] = []
        seen: set[str] = set()

        for raw_line in stdout.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                obj: Any = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue

            # katana JSON output structure (v1.x):
            # {"url": "...", "method": "GET", "path": "/api/users", "query": "id=1", ...}
            # ou avec form extraction: {"url": "...", "method": "POST", "form": {...}}
            url = obj.get("url")
            if not isinstance(url, str) or not url.strip():
                continue
            url = url.strip()
            if url in seen:
                continue
            seen.add(url)

            metadata: dict[str, Any] = {}
            for key in ("method", "path", "query", "status_code", "content_length", "content_type"):
                if key in obj and obj[key] not in (None, ""):
                    metadata[key] = obj[key]

            # Form data si présent
            form = obj.get("form")
            if isinstance(form, dict) and form:
                metadata["form"] = {k: v for k, v in form.items() if v not in (None, "")}

            # Source file (si katana l'expose)
            source_file = obj.get("source")
            if isinstance(source_file, str) and source_file:
                metadata["source_file"] = source_file

            items.append(WrapperItem(kind=self.default_kind, value=url, metadata=metadata))

        return WrapperResult(tool=self.name, target=target, items=items)
