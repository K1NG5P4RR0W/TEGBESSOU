"""Wrapper ASN & plages IP — découverte infrastructure organisation (M1 OSINT).

Sources :
- `amass intel` (ASN, netblocks, CIDR)
- RDAP (IP ranges via registrars)
- `whois -h whois.radb.net` (IRR routing registry)

Sortie : ASN, organisation, plages CIDR, pays.
"""

from __future__ import annotations

import json
import re

from app.wrappers.base import ToolWrapper, WrapperItem, WrapperResult

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
_IP_CIDR_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}$")
_ASN_RE = re.compile(r"^AS\d+$", re.IGNORECASE)


class InvalidTargetError(ValueError):
    pass


class AmassIntelWrapper(ToolWrapper):
    """Wrapper amass intel — découverte ASN et netblocks."""
    name = "amass-intel"
    default_kind = "asn"

    def __init__(
        self,
        *,
        config_path: str = "/etc/amass/config.yaml",
        timeout: int = 60,
        active: bool = False
    ) -> None:
        self.config_path = config_path
        self.timeout = timeout
        self.active = active

    def build_args(self, target: str) -> list[str]:
        # Target peut être un domaine, une org, ou un ASN
        target_clean = target.strip().lower()
        if not target_clean:
            raise InvalidTargetError("cible vide pour amass intel")

        args = [
            "amass",
            "intel",
            "-config", self.config_path,
            "-timeout", str(self.timeout),
            "-json",
        ]

        # Déterminer le type de cible
        if _ASN_RE.match(target_clean):
            args.extend(["-asn", target_clean.upper()])
        elif _IP_CIDR_RE.match(target_clean):
            args.extend(["-cidr", target_clean])
        elif _DOMAIN_RE.match(target_clean):
            args.extend(["-d", target_clean])
        else:
            # Traiter comme organisation
            args.extend(["-org", target_clean])

        if self.active:
            args.append("-active")

        return args

    def parse(self, stdout: str, target: str) -> WrapperResult:
        items = []
        target_clean = target.strip().lower()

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

            # Type de résultat: asn, cidr, netblock, etc.
            result_type = obj.get("type", "")

            if result_type == "ASN":
                asn = obj.get("asn")
                desc = obj.get("description", "")
                if asn:
                    items.append(WrapperItem(
                        kind="asn",
                        value=f"AS{asn}",
                        metadata={
                            "source": "amass",
                            "description": desc,
                            "target": target_clean,
                        }
                    ))

            elif result_type in ("CIDR", "Netblock"):
                cidr = obj.get("cidr") or obj.get("netblock")
                asn = obj.get("asn")
                desc = obj.get("description", "")
                if cidr:
                    items.append(WrapperItem(
                        kind="cidr",
                        value=cidr,
                        metadata={
                            "source": "amass",
                            "asn": f"AS{asn}" if asn else None,
                            "description": desc,
                            "target": target_clean,
                        }
                    ))

            elif result_type == "Organization":
                org = obj.get("name", "")
                asn = obj.get("asn")
                if org:
                    items.append(WrapperItem(
                        kind="organization",
                        value=org,
                        metadata={
                            "source": "amass",
                            "asn": f"AS{asn}" if asn else None,
                            "target": target_clean,
                        }
                    ))

            else:
                # Autre type
                for key in ("asn", "cidr", "ip", "domain"):
                    val = obj.get(key)
                    if val:
                        items.append(WrapperItem(
                            kind=key,
                            value=str(val),
                            metadata={
                                "source": "amass",
                                "type": result_type,
                                "target": target_clean,
                            }
                        ))

        return WrapperResult(tool=self.name, target=target_clean, items=items)


class RdapIpWrapper(ToolWrapper):
    """Wrapper RDAP pour IPs — plages IP via registrars (RIPE, ARIN, APNIC, etc.)."""
    name = "rdap-ip"
    default_kind = "ip_range"

    def __init__(self, *, timeout: int = 10) -> None:
        self.timeout = timeout

    def build_args(self, target: str) -> list[str]:
        target_clean = target.strip().lower()
        # Validation basique IP ou CIDR
        if not re.match(r"^\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?$", target_clean):
            raise InvalidTargetError(f"IP/CIDR invalide : {target!r}")

        return [
            "curl",
            "-s",
            "-m", str(self.timeout),
            "-H", "Accept: application/json",
            f"https://rdap.arin.net/registry/ip/{target_clean}"
        ]

    def parse(self, stdout: str, target: str) -> WrapperResult:
        items = []
        target_clean = target.strip().lower()

        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return WrapperResult(tool=self.name, target=target_clean, items=[])

        # RDAP IP response structure
        start_address = data.get("startAddress")
        end_address = data.get("endAddress")
        cidr = data.get("cidr")
        name = data.get("name", "")
        handle = data.get("handle", "")
        country = data.get("country", "")

        if cidr:
            items.append(WrapperItem(
                kind="cidr",
                value=cidr,
                metadata={
                    "source": "rdap",
                    "name": name,
                    "handle": handle,
                    "country": country,
                    "start_address": start_address,
                    "end_address": end_address,
                    "target": target_clean,
                }
            ))
        elif start_address and end_address:
            items.append(WrapperItem(
                kind="ip_range",
                value=f"{start_address}-{end_address}",
                metadata={
                    "source": "rdap",
                    "name": name,
                    "handle": handle,
                    "country": country,
                    "target": target_clean,
                }
            ))

        # Entités (organisation)
        for entity in data.get("entities", []):
            roles = entity.get("roles", [])
            vcard = entity.get("vcardArray", [])
            if vcard and len(vcard) > 1:
                for field in vcard[1]:
                    if field[0] == "fn" and field[3]:
                        items.append(WrapperItem(
                            kind="organization",
                            value=field[3],
                            metadata={
                                "source": "rdap",
                                "roles": roles,
                                "handle": entity.get("handle", ""),
                                "target": target_clean,
                            }
                        ))

        return WrapperResult(tool=self.name, target=target_clean, items=items)


class IrrWrapper(ToolWrapper):
    """Wrapper IRR (Internet Routing Registry) via whois.radb.net."""
    name = "irr"
    default_kind = "cidr"

    def __init__(self, *, timeout: int = 15, source: str = "RADB") -> None:
        self.timeout = timeout
        self.source = source

    def build_args(self, target: str) -> list[str]:
        target_clean = target.strip().lower()
        if not target_clean:
            raise InvalidTargetError("cible vide pour IRR")

        # whois -h whois.radb.net -i origin AS12345
        # ou whois -h whois.radb.net domain.com
        if _ASN_RE.match(target_clean):
            return [
                "whois",
                "-h", "whois.radb.net",
                "-i", "origin", target_clean.upper()
            ]
        elif _DOMAIN_RE.match(target_clean):
            return [
                "whois",
                "-h", "whois.radb.net",
                target_clean
            ]
        else:
            # ASN ou org name
            return [
                "whois",
                "-h", "whois.radb.net",
                target_clean
            ]

    def parse(self, stdout: str, target: str) -> WrapperResult:
        items = []
        target_clean = target.strip().lower()

        for line in stdout.splitlines():
            line = line.strip()
            if not line or line.startswith("%") or line.startswith("#"):
                continue

            # Format: route: 1.2.3.0/24
            if line.lower().startswith("route:"):
                cidr = line.split(":", 1)[1].strip()
                if _IP_CIDR_RE.match(cidr):
                    items.append(WrapperItem(
                        kind="cidr",
                        value=cidr,
                        metadata={"source": "irr", "target": target_clean}
                    ))
            elif line.lower().startswith("origin:"):
                origin = line.split(":", 1)[1].strip()
                items.append(WrapperItem(
                    kind="asn",
                    value=origin,
                    metadata={"source": "irr", "target": target_clean}
                ))
            elif line.lower().startswith("descr:"):
                descr = line.split(":", 1)[1].strip()
                items.append(WrapperItem(
                    kind="description",
                    value=descr,
                    metadata={"source": "irr", "target": target_clean}
                ))

        return WrapperResult(tool=self.name, target=target_clean, items=items)
