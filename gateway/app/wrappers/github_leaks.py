"""Wrapper fuites code public — GitHub subdomains, GitDorker (M1 OSINT).

Sources passives :
- github-subdomains (sous-domaines dans code GitHub)
- GitDorker (dorks GitHub pour secrets, endpoints)
- githound (recherche code GitHub)

Aucune clé API requise pour usage basique (rate limiting GitHub public).
"""

from __future__ import annotations

import json
import re

from app.wrappers.base import ToolWrapper, WrapperItem, WrapperResult

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


class InvalidTargetError(ValueError):
    pass


class GitHubSubdomainsWrapper(ToolWrapper):
    """Wrapper github-subdomains — extraction sous-domaines depuis code GitHub public."""
    name = "github-subdomains"
    default_kind = "subdomain"

    def __init__(self, *, timeout: int = 60, tokens: list[str] | None = None) -> None:
        self.timeout = timeout
        self.tokens = tokens or []

    def build_args(self, target: str) -> list[str]:
        domain = target.strip().lower()
        if not _DOMAIN_RE.match(domain):
            raise InvalidTargetError(f"domaine invalide : {target!r}")

        args = [
            "github-subdomains",
            "-d", domain,
            "-t", str(self.timeout),
            "-o", "json",
        ]
        if self.tokens:
            args.extend(["-token", ",".join(self.tokens)])

        return args

    def parse(self, stdout: str, target: str) -> WrapperResult:
        domain = target.strip().lower()
        items = []

        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return WrapperResult(tool=self.name, target=domain, items=[])

        if isinstance(data, list):
            for subdomain in data:
                if isinstance(subdomain, str):
                    sub = subdomain.strip().lower()
                    if sub and sub != domain and sub.endswith("." + domain):
                        items.append(WrapperItem(
                            kind="subdomain",
                            value=sub,
                            metadata={"source": "github-subdomains", "domain": domain}
                        ))
        elif isinstance(data, dict) and "subdomains" in data:
            for sub in data["subdomains"]:
                if isinstance(sub, str):
                    sub_clean = sub.strip().lower()
                    if sub_clean and sub_clean != domain and sub_clean.endswith("." + domain):
                        items.append(WrapperItem(
                            kind="subdomain",
                            value=sub_clean,
                            metadata={"source": "github-subdomains", "domain": domain}
                        ))

        # Dédupliquer
        seen = set()
        unique = []
        for item in items:
            if item.value not in seen:
                seen.add(item.value)
                unique.append(item)

        return WrapperResult(tool=self.name, target=domain, items=unique)


class GitDorkerWrapper(ToolWrapper):
    """Wrapper GitDorker — dorks GitHub pour secrets, endpoints, configs."""
    name = "gitdorker"
    default_kind = "github_leak"

    GITHUB_DORKS = [
        "filename:.env",
        "filename:config.json",
        "filename:settings.py",
        "filename:docker-compose.yml",
        "password",
        "api_key",
        "secret",
        "token",
        "AWS_ACCESS_KEY",
        "AWS_SECRET_KEY",
    ]

    def __init__(
        self,
        *,
        timeout: int = 120,
        tokens: list[str] | None = None,
        dorks: list[str] | None = None,
    ) -> None:
        self.timeout = timeout
        self.tokens = tokens or []
        self.dorks = dorks or self.GITHUB_DORKS

    def build_args(self, target: str) -> list[str]:
        domain = target.strip().lower()
        if not _DOMAIN_RE.match(domain):
            raise InvalidTargetError(f"domaine invalide : {target!r}")

        # GitDorker prend un fichier de dorks ou organisation cible
        args = [
            "gitdorker",
            "-target", domain,
            "-timeout", str(self.timeout),
            "-output", "json",
        ]
        if self.tokens:
            args.extend(["-token", ",".join(self.tokens)])
        if self.dorks:
            # Écrire dorks dans un fichier temporaire ou les passer
            import tempfile
            with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
                f.write("\n".join(self.dorks))
                dorks_file = f.name
            args.extend(["-dorks-file", dorks_file])

        return args

    def parse(self, stdout: str, target: str) -> WrapperResult:
        domain = target.strip().lower()
        items = []

        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return WrapperResult(tool=self.name, target=domain, items=[])

        if isinstance(data, list):
            for entry in data:
                if not isinstance(entry, dict):
                    continue
                # Structure typique: {"file": "...", "line": 123, "match": "...", "repo": "..."}
                file_path = entry.get("file", "")
                line = entry.get("line", 0)
                match = entry.get("match", "")
                repo = entry.get("repo", "")
                dork = entry.get("dork", "")

                items.append(WrapperItem(
                    kind="github_leak",
                    value=f"{repo}:{file_path}:{line}",
                    metadata={
                        "source": "gitdorker",
                        "domain": domain,
                        "repository": repo,
                        "file": file_path,
                        "line": line,
                        "match": match[:200] if match else "",  # Tronquer
                        "dork": dork,
                    }
                ))

        return WrapperResult(tool=self.name, target=domain, items=items)


class GithoundWrapper(ToolWrapper):
    """Wrapper githound — recherche code GitHub (alternative)."""
    name = "githound"
    default_kind = "github_leak"

    def __init__(self, *, timeout: int = 60, tokens: list[str] | None = None) -> None:
        self.timeout = timeout
        self.tokens = tokens or []

    def build_args(self, target: str) -> list[str]:
        domain = target.strip().lower()
        if not _DOMAIN_RE.match(domain):
            raise InvalidTargetError(f"domaine invalide : {target!r}")

        args = [
            "githound",
            "--org", domain,
            "--json",
            "--timeout", str(self.timeout),
        ]
        if self.tokens:
            args.extend(["--token", ",".join(self.tokens)])

        return args

    def parse(self, stdout: str, target: str) -> WrapperResult:
        domain = target.strip().lower()
        items = []

        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue

            if not isinstance(entry, dict):
                continue

            file_path = entry.get("file", "")
            line_num = entry.get("line", 0)
            match = entry.get("match", "")
            repo = entry.get("repo", "")

            items.append(WrapperItem(
                kind="github_leak",
                value=f"{repo}:{file_path}:{line_num}",
                metadata={
                    "source": "githound",
                    "domain": domain,
                    "repository": repo,
                    "file": file_path,
                    "line": line_num,
                    "match": match[:200] if match else "",
                }
            ))

        return WrapperResult(tool=self.name, target=domain, items=items)
