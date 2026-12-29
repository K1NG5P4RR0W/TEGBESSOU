"""Wrapper DNS — collecte enregistrements DNS complets (M1 OSINT).

Interroge : A, AAAA, MX, TXT, NS, CNAME, SPF/DMARC, SOA.
Utilise `dig` ou `dnsx`.

Résolution (audit B5.2.3.6) : aucun résolveur public n'est codé en dur ni
passé aux binaires ; un résolveur explicite n'est accepté que si l'appelant
le fournit (tests/contrôle), jamais par défaut. Mécanismes effectifs par
outil — à ne pas confondre (mission B5.2.3.6 §A) :
- `dig` sans `@serveur` : lit le résolveur système du worker (10.90.0.2) ;
- `dnsx` sans `-r` : utilise ses résolveurs par défaut INTÉGRÉS au binaire
  (IP publiques) — mais tout trafic :53 émis par le worker est intercepté
  par nftables (DNAT vers dnsmasq:5353 du sas), donc la résolution aboutit
  exclusivement au résolveur contrôlé (prouvé B5.2.3.5 A8 et B5.2.3.6 C3 :
  dnsx résout target.test et refuse blocked.example.org malgré ses
  résolveurs intégrés publics). Ce n'est PAS un contournement : c'est
  l'interception L3/L4 du sas qui garantit le chemin contrôlé.
"""

from __future__ import annotations

import json
import re
from typing import Any

from app.wrappers.base import ToolWrapper, WrapperItem, WrapperResult

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


class InvalidTargetError(ValueError):
    pass


class DnsWrapper(ToolWrapper):
    """Wrapper pour collecte DNS via dig (sortie JSON) ou dnsx."""
    name = "dig"
    default_kind = "dns_record"

    RECORD_TYPES = ("A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "SPF", "DMARC")

    def __init__(self, *, resolver: str | None = None, timeout: int = 10) -> None:
        self.resolver = resolver
        self.timeout = timeout

    def build_args(self, target: str) -> list[str]:
        domain = target.strip().lower()
        if not _DOMAIN_RE.match(domain):
            raise InvalidTargetError(f"domaine invalide : {target!r}")

        # dig n'a pas de sortie JSON native : sortie texte (+noall +answer),
        # parsée par _parse_text. Sans @résolveur explicite, dig utilise le
        # résolveur système du worker (10.90.0.2 — résolveur contrôlé).
        args = ["dig"]
        if self.resolver:
            args.append("@" + self.resolver)
        args += [
            "+timeout=" + str(self.timeout),
            "+noall",
            "+answer",
            domain,
            "ANY"
        ]
        return args

    def parse(self, stdout: str, target: str) -> WrapperResult:
        domain = target.strip().lower()
        items = []

        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            # Fallback: parse texte si JSON échoue
            return self._parse_text(stdout, domain)

        # dig JSON structure: Status, Question, Answer, Authority, Additional
        for record in data.get("Answer", []):
            items.extend(self._parse_record(record, domain, "answer"))

        for record in data.get("Authority", []):
            items.extend(self._parse_record(record, domain, "authority"))

        for record in data.get("Additional", []):
            items.extend(self._parse_record(record, domain, "additional"))

        return WrapperResult(tool=self.name, target=domain, items=items)

    def _parse_record(self, record: dict[str, Any], domain: str, section: str) -> list[WrapperItem]:
        items: list[WrapperItem] = []
        _ = record.get("name", "").rstrip(".").lower()
        rtype = record.get("type")
        ttl = record.get("TTL")
        data = record.get("data")

        if not rtype or not data:
            return items

        rtype_str = str(rtype).upper()

        # Mapper les types numériques vers noms
        type_map = {
            1: "A", 28: "AAAA", 15: "MX", 16: "TXT",
            2: "NS", 5: "CNAME", 6: "SOA", 99: "SPF"
        }
        rtype_name = type_map.get(rtype, rtype_str)

        if rtype_name == "A":
            items.append(WrapperItem(
                kind="ip",
                value=str(data),
                metadata={
                    "source": "dig",
                    "record_type": "A",
                    "ttl": ttl,
                    "section": section,
                    "domain": domain,
                }
            ))
        elif rtype_name == "AAAA":
            items.append(WrapperItem(
                kind="ipv6",
                value=str(data),
                metadata={
                    "source": "dig",
                    "record_type": "AAAA",
                    "ttl": ttl,
                    "section": section,
                    "domain": domain,
                }
            ))
        elif rtype_name == "MX":
            # data = "preference exchange"
            if isinstance(data, str):
                parts = data.split()
                if len(parts) >= 2:
                    items.append(WrapperItem(
                        kind="mx",
                        value=parts[1].rstrip(".").lower(),
                        metadata={
                            "source": "dig",
                            "record_type": "MX",
                            "preference": parts[0],
                            "ttl": ttl,
                            "section": section,
                            "domain": domain,
                        }
                    ))
        elif rtype_name == "TXT":
            items.append(WrapperItem(
                kind="txt",
                value=str(data).strip('"'),
                metadata={
                    "source": "dig",
                    "record_type": "TXT",
                    "ttl": ttl,
                    "section": section,
                    "domain": domain,
                }
            ))
        elif rtype_name == "NS":
            items.append(WrapperItem(
                kind="nameserver",
                value=str(data).rstrip(".").lower(),
                metadata={
                    "source": "dig",
                    "record_type": "NS",
                    "ttl": ttl,
                    "section": section,
                    "domain": domain,
                }
            ))
        elif rtype_name == "CNAME":
            items.append(WrapperItem(
                kind="cname",
                value=str(data).rstrip(".").lower(),
                metadata={
                    "source": "dig",
                    "record_type": "CNAME",
                    "ttl": ttl,
                    "section": section,
                    "domain": domain,
                }
            ))
        elif rtype_name == "SOA":
            items.append(WrapperItem(
                kind="soa",
                value=str(data),
                metadata={
                    "source": "dig",
                    "record_type": "SOA",
                    "ttl": ttl,
                    "section": section,
                    "domain": domain,
                }
            ))
        else:
            items.append(WrapperItem(
                kind="dns_record",
                value=f"{rtype_name} {data}",
                metadata={
                    "source": "dig",
                    "record_type": rtype_name,
                    "ttl": ttl,
                    "section": section,
                    "domain": domain,
                }
            ))

        return items

    def _parse_text(self, stdout: str, domain: str) -> WrapperResult:
        items: list[WrapperItem] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line or line.startswith(";") or line.startswith("@"):
                continue
            # Format: name TTL CLASS TYPE DATA
            parts = line.split()
            if len(parts) >= 5:
                _ = parts[0].rstrip(".").lower()
                rtype = parts[3].upper()
                data = " ".join(parts[4:])
                items.append(WrapperItem(
                    kind=rtype.lower(),
                    value=data.rstrip(".").lower(),
                    metadata={"source": "dig_text", "record_type": rtype, "domain": domain}
                ))
        return WrapperResult(tool=self.name, target=domain, items=items)


class DnsxWrapper(ToolWrapper):
    """Wrapper dnsx — résolution DNS rapide multi-type (ProjectDiscovery)."""
    name = "dnsx"
    default_kind = "dns_record"

    def __init__(
        self,
        *,
        record_types: tuple[str, ...] = ("A", "AAAA", "CNAME", "NS", "MX", "TXT", "SOA"),
        resolvers: tuple[str, ...] = (),
        timeout: int = 5,
        retries: int = 1
    ) -> None:
        self.record_types = record_types
        self.resolvers = resolvers
        self.timeout = timeout
        self.retries = retries

    def build_args(self, target: str) -> list[str]:
        domain = target.strip().lower()
        if not _DOMAIN_RE.match(domain):
            raise InvalidTargetError(f"domaine invalide : {target!r}")

        # dnsx 1.3.x : -l = liste d'hôtes à résoudre (-d = base de
        # brute-force, exige -w) ; -timeout = délai par requête (-t =
        # threads). Sans -r explicite, dnsx utilise ses résolveurs par
        # défaut intégrés (IP publiques dans le binaire) — interceptés par
        # nftables vers le résolveur contrôlé du sas (cf. docstring module,
        # audit B5.2.3.6) : le chemin effectif reste contrôlé, le wrapper
        # ne force aucun résolveur public (DEC-012 D3/D4).
        args = [
            "dnsx",
            "-l", domain,
            "-a", "-aaaa", "-cname", "-ns", "-mx", "-txt", "-soa",
            "-json",
            "-timeout", f"{self.timeout}s",
            "-retry", str(self.retries),
            "-silent"
        ]
        if self.resolvers:
            args += ["-r", ",".join(self.resolvers)]
        return args

    def parse(self, stdout: str, target: str) -> WrapperResult:
        domain = target.strip().lower()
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

            host = obj.get("host", "").rstrip(".").lower()
            if not host:
                continue

            # A records
            for ip in obj.get("a", []):
                items.append(WrapperItem(
                    kind="ip",
                    value=ip,
                    metadata={"source": "dnsx", "record_type": "A", "host": host}
                ))

            # AAAA records
            for ip in obj.get("aaaa", []):
                items.append(WrapperItem(
                    kind="ipv6",
                    value=ip,
                    metadata={"source": "dnsx", "record_type": "AAAA", "host": host}
                ))

            # CNAME
            for cname in obj.get("cname", []):
                items.append(WrapperItem(
                    kind="cname",
                    value=cname.rstrip(".").lower(),
                    metadata={"source": "dnsx", "record_type": "CNAME", "host": host}
                ))

            # NS
            for ns in obj.get("ns", []):
                items.append(WrapperItem(
                    kind="nameserver",
                    value=ns.rstrip(".").lower(),
                    metadata={"source": "dnsx", "record_type": "NS", "host": host}
                ))

            # MX
            for mx in obj.get("mx", []):
                items.append(WrapperItem(
                    kind="mx",
                    value=mx.get("host", "").rstrip(".").lower(),
                    metadata={
                        "source": "dnsx",
                        "record_type": "MX",
                        "preference": mx.get("preference"),
                        "host": host,
                    }
                ))

            # TXT
            for txt in obj.get("txt", []):
                items.append(WrapperItem(
                    kind="txt",
                    value=txt,
                    metadata={"source": "dnsx", "record_type": "TXT", "host": host}
                ))

            # SOA
            soa = obj.get("soa")
            if soa:
                items.append(WrapperItem(
                    kind="soa",
                    value=json.dumps(soa),
                    metadata={"source": "dnsx", "record_type": "SOA", "host": host}
                ))

        return WrapperResult(tool=self.name, target=domain, items=items)


class SpfDmarcWrapper(ToolWrapper):
    """Wrapper pour SPF et DMARC (enregistrements TXT spécifiques)."""
    name = "spf_dmarc"
    default_kind = "txt"

    def __init__(self, *, resolver: str | None = None, timeout: int = 10) -> None:
        self.resolver = resolver
        self.timeout = timeout

    def build_args(self, target: str) -> list[str]:
        domain = target.strip().lower()
        if not _DOMAIN_RE.match(domain):
            raise InvalidTargetError(f"domaine invalide : {target!r}")

        # SPF: TXT @domain, DMARC: TXT _dmarc.domain. Sans @résolveur
        # explicite : résolveur système du worker (10.90.0.2 — contrôlé).
        args = ["dig"]
        if self.resolver:
            args.append("@" + self.resolver)
        args += [
            "+timeout=" + str(self.timeout),
            "+noall", "+answer",
            domain, "TXT",
            "_dmarc." + domain, "TXT"
        ]
        return args

    def parse(self, stdout: str, target: str) -> WrapperResult:
        domain = target.strip().lower()
        items = []

        for line in stdout.splitlines():
            line = line.strip()
            if not line or line.startswith(";"):
                continue
            parts = line.split()
            if len(parts) >= 5 and parts[3] == "TXT":
                name = parts[0].rstrip(".").lower()
                txt_data = " ".join(parts[4:]).strip('"')

                if name == "_dmarc." + domain or name == "_dmarc":
                    items.append(WrapperItem(
                        kind="dmarc",
                        value=txt_data,
                        metadata={"source": "dig", "record_type": "DMARC", "domain": domain}
                    ))
                elif "v=spf1" in txt_data:
                    items.append(WrapperItem(
                        kind="spf",
                        value=txt_data,
                        metadata={"source": "dig", "record_type": "SPF", "domain": domain}
                    ))
                else:
                    items.append(WrapperItem(
                        kind="txt",
                        value=txt_data,
                        metadata={"source": "dig", "record_type": "TXT", "domain": domain}
                    ))

        return WrapperResult(tool=self.name, target=domain, items=items)
