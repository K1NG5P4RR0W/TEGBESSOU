"""Wrapper puredns — résolution DNS rapide et brute-force (M2 RECON actif).

puredns est un outil rapide pour la résolution DNS massive et le brute-force
de sous-domaines via wordlists.

Contrat résolveur (DEC-012 D3/D4, audit B5.2.3.6) : par défaut AUCUN
résolveur n'est passé à puredns (pas de liste publique codée en dur) — le
wrapper ne force aucun `--resolvers`. puredns n'est PAS installé dans le
Worker (DEC-012 D3 : périmètre dig/dnsx uniquement) ; si un jour il l'était,
tout son trafic :53 serait de toute façon intercepté par nftables vers le
résolveur contrôlé du sas (10.90.0.2). Un résolveur explicite n'est transmis
que si l'appelant le fournit (usage contrôlé), jamais par défaut.
"""

from __future__ import annotations

import re

from app.wrappers.base import ToolWrapper, WrapperItem, WrapperResult

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


class InvalidTargetError(ValueError):
    pass


class PurednsWrapper(ToolWrapper):
    """Wrapper puredns — résolution DNS et brute-force de sous-domaines."""
    name = "puredns"
    default_kind = "subdomain"

    def __init__(
        self,
        *,
        timeout: int = 60,
        resolvers: list[str] | None = None,
        rate_limit: int = 1000,
        wordlist: str | None = None,
    ) -> None:
        self.timeout = timeout
        self.resolvers = resolvers or []
        self.rate_limit = rate_limit
        self.wordlist = wordlist

    def build_args(self, target: str) -> list[str]:
        domain = target.strip().lower()
        if not _DOMAIN_RE.match(domain):
            raise InvalidTargetError(f"domaine invalide : {target!r}")

        args = [
            "puredns",
            "resolve",
            "--rate-limit", str(self.rate_limit),
        ]
        # Résolveur explicite uniquement (usage contrôlé) ; par défaut aucun
        # --resolvers (cf. docstring : pas de résolveur public codé en dur).
        if self.resolvers:
            args += ["--resolvers", ",".join(self.resolvers)]
        args += ["--write", "/dev/stdout"]

        # Mode brute-force si wordlist fournie
        if self.wordlist:
            args.extend(["-w", self.wordlist])
            args.insert(1, "bruteforce")
            args.insert(2, domain)
        else:
            # Mode résolution simple
            args.extend(["-d", domain])

        return args

    def build_args_bruteforce(self, domain: str, wordlist: str) -> list[str]:
        """Construit les arguments pour le mode brute-force explicite."""
        domain = domain.strip().lower()
        if not _DOMAIN_RE.match(domain):
            raise InvalidTargetError(f"domaine invalide : {domain!r}")

        args = [
            "puredns",
            "bruteforce",
            "-w", wordlist,
            domain,
            "--rate-limit", str(self.rate_limit),
        ]
        if self.resolvers:
            args += ["--resolvers", ",".join(self.resolvers)]
        args += ["--write", "/dev/stdout"]
        return args

    def parse(self, stdout: str, target: str) -> WrapperResult:
        domain = target.strip().lower()
        items = []

        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            # puredns output: subdomain.domain.com A 1.2.3.4
            parts = line.split()
            if len(parts) >= 2:
                subdomain = parts[0].strip().lower()
                if not subdomain.endswith("." + domain) and subdomain != domain:
                    continue
                # Type d'enregistrement (A, AAAA, CNAME, etc.)
                record_type = parts[1] if len(parts) > 1 else "A"
                items.append(WrapperItem(
                    kind="subdomain",
                    value=subdomain,
                    metadata={
                        "source": "puredns",
                        "record_type": record_type,
                        "resolved": True,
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


class PurednsResolverWrapper(ToolWrapper):
    """Wrapper puredns pour la résolution DNS pure (sans découverte)."""
    name = "puredns-resolve"
    default_kind = "dns_record"

    def __init__(
        self,
        *,
        timeout: int = 30,
        resolvers: list[str] | None = None,
        rate_limit: int = 1000,
    ) -> None:
        self.timeout = timeout
        self.resolvers = resolvers or []
        self.rate_limit = rate_limit

    def build_args(self, target: str) -> list[str]:
        _ = target.strip().lower()
        # Pour la résolution, on passe une liste de domaines via stdin
        # ou on utilise puredns resolve avec une liste.
        # Résolveur explicite uniquement (usage contrôlé) ; par défaut aucun
        # --resolvers (cf. docstring : pas de résolveur public codé en dur).
        args = [
            "puredns",
            "resolve",
            "--rate-limit", str(self.rate_limit),
        ]
        if self.resolvers:
            args += ["--resolvers", ",".join(self.resolvers)]
        return args

    def parse(self, stdout: str, target: str) -> WrapperResult:
        # puredns resolve output: subdomain A 1.2.3.4
        domain = target.strip().lower()
        items = []

        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) >= 3:
                subdomain = parts[0].strip().lower()
                record_type = parts[1]
                value = parts[2]
                if not subdomain.endswith("." + domain) and subdomain != domain:
                    continue
                kind = "ip" if record_type in ("A", "AAAA") else record_type.lower()
                items.append(WrapperItem(
                    kind=kind,
                    value=value,
                    metadata={
                        "source": "puredns",
                        "record_type": record_type,
                        "host": subdomain,
                        "resolved": True,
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
