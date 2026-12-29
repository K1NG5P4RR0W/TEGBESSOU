"""Wrapper WHOIS/RDAP — lookup propriétaire et informations domaine (M1 OSINT).

Interroge les serveurs WHOIS/RDAP pour obtenir : titulaire, dates,
registrar, serveurs de noms, statut.
"""

from __future__ import annotations

import json
import re

from app.wrappers.base import ToolWrapper, WrapperItem, WrapperResult

# Regex pour domaine valide
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


class InvalidTargetError(ValueError):
    pass


class WhoisRdapWrapper(ToolWrapper):
    name = "whois"
    default_kind = "whois"

    # Serveurs WHOIS par TLD (échantillon, à étendre)
    WHOIS_SERVERS = {
        "com": "whois.verisign-grs.com",
        "net": "whois.verisign-grs.com",
        "org": "whois.pir.org",
        "io": "whois.nic.io",
        "fr": "whois.nic.fr",
        "de": "whois.denic.de",
        "uk": "whois.nic.uk",
    }

    # Serveurs RDAP (plus structuré, JSON)
    RDAP_BOOTSTRAP = "https://data.iana.org/rdap/dns.json"

    def __init__(self, *, use_rdap: bool = True, timeout: int = 10) -> None:
        self.use_rdap = use_rdap
        self.timeout = timeout

    def build_args(self, target: str) -> list[str]:
        domain = target.strip().lower()
        if not _DOMAIN_RE.match(domain):
            raise InvalidTargetError(f"domaine invalide : {target!r}")
        # Pour le wrapper, on retourne la commande qui sera exécutée par le worker
        # Le worker appellera soit whois, soit curl pour RDAP
        if self.use_rdap:
            return ["curl", "-s", "-m", str(self.timeout), f"https://rdap.org/domain/{domain}"]
        else:
            # Fallback WHOIS - le worker doit avoir whois installé
            return ["whois", domain]

    def parse(self, stdout: str, target: str) -> WrapperResult:
        items = []
        domain = target.strip().lower()

        if self.use_rdap:
            items.extend(self._parse_rdap(stdout, domain))
        else:
            items.extend(self._parse_whois(stdout, domain))

        return WrapperResult(
            tool=self.name,
            target=domain,
            items=items
        )

    def _parse_rdap(self, stdout: str, domain: str) -> list[WrapperItem]:
        items: list[WrapperItem] = []
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return items

        # Informations principales
        if "ldhName" in data:
            items.append(WrapperItem(
                kind="domain",
                value=data["ldhName"],
                metadata={"source": "rdap", "type": "domain_name"}
            ))

        # Événements (création, expiration, mise à jour)
        for event in data.get("events", []):
            action = event.get("eventAction")
            date = event.get("eventDate")
            if action and date:
                kind_map = {
                    "registration": "creation_date",
                    "expiration": "expiration_date",
                    "last changed": "updated_date",
                }
                kind = kind_map.get(action, action)
                items.append(WrapperItem(
                    kind=kind,
                    value=date,
                    metadata={"source": "rdap", "event_action": action}
                ))

        # Entités (registrar, contacts)
        for entity in data.get("entities", []):
            roles = entity.get("roles", [])
            if "registrar" in roles:
                vcard = entity.get("vcardArray", [])
                if len(vcard) > 1:
                    for field in vcard[1]:
                        if field[0] == "fn" and field[3]:
                            items.append(WrapperItem(
                                kind="registrar",
                                value=field[3],
                                metadata={"source": "rdap"}
                            ))

        # Serveurs de noms
        for ns in data.get("nameservers", []):
            if "ldhName" in ns:
                items.append(WrapperItem(
                    kind="nameserver",
                    value=ns["ldhName"],
                    metadata={"source": "rdap"}
                ))

        # Statut du domaine
        for status in data.get("status", []):
            items.append(WrapperItem(
                kind="domain_status",
                value=status,
                metadata={"source": "rdap"}
            ))

        return items

    def _parse_whois(self, stdout: str, domain: str) -> list[WrapperItem]:
        items: list[WrapperItem] = []
        lines = stdout.splitlines()

        current_key = None
        current_value = []

        for line in lines:
            line = line.strip()
            if not line or line.startswith("%") or line.startswith("#"):
                continue

            # Format clé: valeur
            if ":" in line:
                # Sauvegarder la précédente
                if current_key:
                    self._process_whois_field(current_key, "\n".join(current_value), domain, items)
                parts = line.split(":", 1)
                current_key = parts[0].strip().lower()
                current_value = [parts[1].strip()]
            elif current_key:
                current_value.append(line)

        # Dernier champ
        if current_key:
            self._process_whois_field(current_key, "\n".join(current_value), domain, items)

        return items

    def _process_whois_field(
        self, key: str, value: str, domain: str, items: list[WrapperItem]
    ) -> None:
        key_lower = key.lower()

        if any(k in key_lower for k in ("creation", "created", "registered")):
            items.append(
                WrapperItem(kind="creation_date", value=value, metadata={"source": "whois"})
            )
        elif any(k in key_lower for k in ("expir", "expires")):
            items.append(
                WrapperItem(kind="expiration_date", value=value, metadata={"source": "whois"})
            )
        elif any(k in key_lower for k in ("updated", "changed", "modified")):
            items.append(
                WrapperItem(kind="updated_date", value=value, metadata={"source": "whois"})
            )
        elif "registrar" in key_lower:
            items.append(WrapperItem(kind="registrar", value=value, metadata={"source": "whois"}))
        elif any(k in key_lower for k in ("name server", "nameserver", "nserver")):
            items.append(
                WrapperItem(kind="nameserver", value=value, metadata={"source": "whois"})
            )
        elif any(k in key_lower for k in ("status", "domain status")):
            items.append(
                WrapperItem(kind="domain_status", value=value, metadata={"source": "whois"})
            )
        elif any(
            k in key_lower for k in ("registrant", "owner", "admin", "tech")
        ) and "@" in value:
            # Email de contact
            items.append(
                WrapperItem(
                    kind="contact_email", value=value, metadata={"source": "whois", "field": key}
                )
            )


class RdapWrapper(ToolWrapper):
    """Wrapper RDAP dédié (plus structuré que WHOIS)."""
    name = "rdap"
    default_kind = "rdap"

    def __init__(self, *, timeout: int = 10) -> None:
        self.timeout = timeout

    def build_args(self, target: str) -> list[str]:
        domain = target.strip().lower()
        if not _DOMAIN_RE.match(domain):
            raise InvalidTargetError(f"domaine invalide : {target!r}")
        return ["curl", "-s", "-m", str(self.timeout), f"https://rdap.org/domain/{domain}"]

    def parse(self, stdout: str, target: str) -> WrapperResult:
        domain = target.strip().lower()
        items: list[WrapperItem] = []
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return WrapperResult(tool=self.name, target=domain, items=items)

        if "ldhName" in data:
            items.append(
                WrapperItem(kind="domain", value=data["ldhName"], metadata={"source": "rdap"})
            )

        for event in data.get("events", []):
            action = event.get("eventAction")
            date = event.get("eventDate")
            if action and date:
                kind_map = {
                    "registration": "creation_date",
                    "expiration": "expiration_date",
                    "last changed": "updated_date",
                }
                kind = kind_map.get(action, action)
                items.append(
                    WrapperItem(
                        kind=kind, value=date, metadata={"source": "rdap", "event_action": action}
                    )
                )

        for entity in data.get("entities", []):
            roles = entity.get("roles", [])
            if "registrar" in roles:
                vcard = entity.get("vcardArray", [])
                if len(vcard) > 1:
                    for field in vcard[1]:
                        if field[0] == "fn" and field[3]:
                            items.append(
                                WrapperItem(
                                    kind="registrar", value=field[3], metadata={"source": "rdap"}
                                )
                            )

        for ns in data.get("nameservers", []):
            if "ldhName" in ns:
                items.append(
                    WrapperItem(
                        kind="nameserver", value=ns["ldhName"], metadata={"source": "rdap"}
                    )
                )

        for status in data.get("status", []):
            items.append(
                WrapperItem(kind="domain_status", value=status, metadata={"source": "rdap"})
            )

        return WrapperResult(tool=self.name, target=domain, items=items)
