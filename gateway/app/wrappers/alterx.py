"""Wrapper alterx — génération de permutations de sous-domaines (M2 RECON actif).

alterx génère des permutations de sous-domaines basées sur des patterns
et des wordlists pour découvrir des sous-domaines non découverts passivement.
"""

from __future__ import annotations

import re

from app.wrappers.base import ToolWrapper, WrapperItem, WrapperResult

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


class InvalidTargetError(ValueError):
    pass


class AlterxWrapper(ToolWrapper):
    """Wrapper alterx — génération de permutations de sous-domaines."""
    name = "alterx"
    default_kind = "subdomain_permutation"

    def __init__(
        self,
        *,
        timeout: int = 60,
        wordlist: str | None = None,
        patterns: list[str] | None = None,
        enable_all: bool = False,
    ) -> None:
        self.timeout = timeout
        self.wordlist = wordlist
        self.patterns = patterns or []
        self.enable_all = enable_all

    def build_args(self, target: str) -> list[str]:
        domain = target.strip().lower()
        if not _DOMAIN_RE.match(domain):
            raise InvalidTargetError(f"domaine invalide : {target!r}")

        args = [
            "alterx",
            "-d", domain,
            "-silent",
        ]

        if self.wordlist:
            args.extend(["-w", self.wordlist])

        if self.patterns:
            args.extend(["-patterns", ",".join(self.patterns)])

        if self.enable_all:
            args.append("-all")

        return args

    def build_args_with_input(self, subdomains: list[str]) -> list[str]:
        """Génère des permutations à partir d'une liste de sous-domaines existants."""
        args = [
            "alterx",
            "-silent",
        ]
        if self.wordlist:
            args.extend(["-w", self.wordlist])
        if self.patterns:
            args.extend(["-patterns", ",".join(self.patterns)])
        if self.enable_all:
            args.append("-all")
        return args

    def parse(self, stdout: str, target: str) -> WrapperResult:
        domain = target.strip().lower()
        items = []

        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            subdomain = line.strip().lower()
            if not subdomain:
                continue
            # Vérifier que c'est un sous-domaine valide du domaine cible
            if not subdomain.endswith("." + domain) and subdomain != domain:
                continue

            items.append(WrapperItem(
                kind="subdomain_permutation",
                value=subdomain,
                metadata={
                    "source": "alterx",
                    "type": "permutation",
                }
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


class AlterxPermutationWrapper(ToolWrapper):
    """Wrapper alterx pour générer des permutations à partir d'une liste d'entrée."""
    name = "alterx-permute"
    default_kind = "subdomain_permutation"

    def __init__(
        self,
        *,
        timeout: int = 60,
        wordlist: str | None = None,
        patterns: list[str] | None = None,
    ) -> None:
        self.timeout = timeout
        self.wordlist = wordlist
        self.patterns = patterns or []

    def build_args(self, target: str) -> list[str]:
        # Ce wrapper prend les sous-domaines via stdin
        domain = target.strip().lower()
        if not _DOMAIN_RE.match(domain):
            raise InvalidTargetError(f"domaine invalide : {target!r}")

        args = [
            "alterx",
            "-silent",
        ]
        if self.wordlist:
            args.extend(["-w", self.wordlist])
        if self.patterns:
            args.extend(["-patterns", ",".join(self.patterns)])
        return args

    def parse(self, stdout: str, target: str) -> WrapperResult:
        domain = target.strip().lower()
        items = []

        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            subdomain = line.strip().lower()
            if not subdomain:
                continue
            if not subdomain.endswith("." + domain) and subdomain != domain:
                continue

            items.append(WrapperItem(
                kind="subdomain_permutation",
                value=subdomain,
                metadata={
                    "source": "alterx",
                    "type": "permutation",
                }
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
