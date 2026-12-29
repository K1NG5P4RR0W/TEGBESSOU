"""Wrapper Certificate Transparency — collecte certificats SSL (M1 OSINT).

Sources :
- crt.sh (JSON, pas de clé API, gratuit)
- Censys (nécessite clé API, optionnel)
- CT logs via `ctlog` / `certspotter` (optionnel)

Sortie : certificats avec SAN, émetteur, validité, empreinte SHA256.
"""

from __future__ import annotations

import json
import logging
import re

from app.wrappers.base import ToolWrapper, WrapperItem, WrapperResult

logger = logging.getLogger(__name__)

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


class InvalidTargetError(ValueError):
    pass


class CrtShWrapper(ToolWrapper):
    """Wrapper crt.sh — Certificate Transparency via crt.sh (JSON)."""
    name = "crt.sh"
    default_kind = "certificate"

    def __init__(self, *, timeout: int = 30, exclude_expired: bool = True) -> None:
        self.timeout = timeout
        self.exclude_expired = exclude_expired

    def build_args(self, target: str) -> list[str]:
        domain = target.strip().lower()
        if not _DOMAIN_RE.match(domain):
            raise InvalidTargetError(f"domaine invalide : {target!r}")

        # crt.sh API: ?q=%.domain&output=json
        # % est wildcard pour sous-domaines
        return [
            "curl",
            "-s",
            "-m", str(self.timeout),
            "-H", "Accept: application/json",
            f"https://crt.sh/?q=%25.{domain}&output=json"
        ]

    def parse(self, stdout: str, target: str) -> WrapperResult:
        domain = target.strip().lower()
        items = []

        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return WrapperResult(tool=self.name, target=domain, items=[])

        if not isinstance(data, list):
            return WrapperResult(tool=self.name, target=domain, items=[])

        seen_fingerprints = set()

        for entry in data:
            if not isinstance(entry, dict):
                continue

            # Champs principaux
            issuer_ca_id = entry.get("issuer_ca_id")
            issuer_name = entry.get("issuer_name", "")
            name_value = entry.get("name_value", "")
            not_before = entry.get("not_before", "")
            not_after = entry.get("not_after", "")
            serial_number = entry.get("serial_number", "")
            id_value = entry.get("id", "")

            # Filtrer expirés si demandé
            if self.exclude_expired and not_after:
                try:
                    from datetime import datetime
                    exp_date = datetime.fromisoformat(not_after.replace("Z", "+00:00"))
                    if exp_date < datetime.now(exp_date.tzinfo):
                        continue
                except Exception as exc:
                    # Date illisible : le filtre d'expiration ne s'applique
                    # pas à cette entrée — trace explicite (pas de pass
                    # silencieux, S110).
                    logger.debug(
                        "filtre expiration CT : date illisible %r (%s)", not_after, exc
                    )

            # name_value contient les SAN (souvent un par ligne)
            san_list = []
            for san in name_value.split("\n"):
                san = san.strip().lower()
                if san and san not in san_list and not san.startswith("*"):
                    san_list.append(san)

            # Empreinte pour dédup
            fingerprint = f"{serial_number}:{issuer_name}"
            if fingerprint in seen_fingerprints:
                continue
            seen_fingerprints.add(fingerprint)

            # Créer un item par SAN principal
            main_san = san_list[0] if san_list else domain

            items.append(WrapperItem(
                kind="certificate",
                value=main_san,
                metadata={
                    "source": "crt.sh",
                    "issuer_ca_id": issuer_ca_id,
                    "issuer_name": issuer_name,
                    "not_before": not_before,
                    "not_after": not_after,
                    "serial_number": serial_number,
                    "crt_sh_id": id_value,
                    "sans": san_list,
                    "domain": domain,
                    "fingerprint": fingerprint,
                }
            ))

            # Ajouter les SAN additionnels comme items séparés
            for san in san_list[1:]:
                if san != domain and not san.startswith("*."):
                    items.append(WrapperItem(
                        kind="certificate_san",
                        value=san,
                        metadata={
                            "source": "crt.sh",
                            "issuer_name": issuer_name,
                            "not_before": not_before,
                            "not_after": not_after,
                            "certificate_fingerprint": fingerprint,
                            "domain": domain,
                        }
                    ))

        return WrapperResult(tool=self.name, target=domain, items=items)


class CertSpotterWrapper(ToolWrapper):
    """Wrapper CertSpotter — alternative à crt.sh (nécessite clé API)."""
    name = "certspotter"
    default_kind = "certificate"

    def __init__(self, *, api_key: str | None = None, timeout: int = 30) -> None:
        self.api_key = api_key
        self.timeout = timeout

    def build_args(self, target: str) -> list[str]:
        domain = target.strip().lower()
        if not _DOMAIN_RE.match(domain):
            raise InvalidTargetError(f"domaine invalide : {target!r}")

        args = [
            "curl",
            "-s",
            "-m", str(self.timeout),
            "-H", "Accept: application/json",
        ]
        if self.api_key:
            args.extend(["-H", f"Authorization: Bearer {self.api_key}"])
        args.append(f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=details")
        return args

    def parse(self, stdout: str, target: str) -> WrapperResult:
        domain = target.strip().lower()
        items = []

        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return WrapperResult(tool=self.name, target=domain, items=[])

        if not isinstance(data, list):
            return WrapperResult(tool=self.name, target=domain, items=[])

        for entry in data:
            if not isinstance(entry, dict):
                continue

            dns_names = entry.get("dns_names", [])
            issuer = entry.get("issuer", {})
            not_before = entry.get("not_before", "")
            not_after = entry.get("not_after", "")
            serial = entry.get("serial_number", "")
            fingerprint = entry.get("sha256_fingerprint", "")

            if not dns_names:
                continue

            main_domain = dns_names[0] if dns_names else domain

            items.append(WrapperItem(
                kind="certificate",
                value=main_domain,
                metadata={
                    "source": "certspotter",
                    "issuer": issuer.get("name", ""),
                    "issuer_id": issuer.get("id", ""),
                    "not_before": not_before,
                    "not_after": not_after,
                    "serial_number": serial,
                    "sha256_fingerprint": fingerprint,
                    "sans": dns_names,
                    "domain": domain,
                }
            ))

        return WrapperResult(tool=self.name, target=domain, items=items)
