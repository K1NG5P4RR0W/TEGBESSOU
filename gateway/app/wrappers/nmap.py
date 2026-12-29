"""Wrapper nmap — scan de ports et services (E2-3).

Construit une commande nmap à arguments typés (jamais shell=True) et parse
la sortie XML (-oX -) en structure normalisée `HostPort{ip, port, service, version}`.
L'exécution réelle est faite par le worker, à travers le sas d'egress.
nmap est du trafic ACTIF (il touche la cible).
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

from app.wrappers.base import ToolWrapper, WrapperItem, WrapperResult


class InvalidTargetError(ValueError):
    pass


class NmapWrapper(ToolWrapper):
    name = "nmap"
    default_kind = "port"

    def __init__(
        self,
        *,
        ports: str = "1-1000",
        service_scan: bool = True,
        version_intensity: int = 7,
        timing: str = "T4",
        ping_scan: bool = False,
    ) -> None:
        self.ports = ports
        self.service_scan = service_scan
        self.version_intensity = version_intensity
        self.timing = timing
        self.ping_scan = ping_scan

    def build_args(self, target: str) -> list[str]:
        """Construit la commande nmap en tableau typé."""
        host = target.strip()
        if not host:
            raise InvalidTargetError("cible vide")
        # Validation basique : IPv4, IPv6, domaine ou CIDR
        # On laisse nmap faire la validation réelle, on évite juste l'injection
        if any(c in host for c in (";", "&", "|", "`", "$", "(", ")", "<", ">")):
            raise InvalidTargetError(f"cible invalide (caractères interdits) : {target!r}")

        args = ["nmap", "-oX", "-"]
        if self.ping_scan:
            args.append("-sn")
        else:
            args += ["-p", self.ports]
            if self.service_scan:
                args.append("-sV")
                args += ["--version-intensity", str(self.version_intensity)]
            args.append(f"-{self.timing}")
        args.append(host)
        return args

    def parse(self, stdout: str, target: str) -> WrapperResult:
        """Parse la sortie XML de nmap (-oX -) en items HostPort."""
        items: list[WrapperItem] = []
        seen: set[tuple[str, int, str]] = set()

        try:
            root = ET.fromstring(stdout)  # noqa: S314 - sortie nmap contrôlée
        except ET.ParseError:
            # Sortie non-XML (ex: erreur nmap, stderr mélangé) -> aucun item
            return WrapperResult(tool=self.name, target=target, items=[])

        for host_elem in root.findall(".//host"):
            # Trouver l'adresse IPv4 ou IPv6
            address_elem = host_elem.find("address[@addrtype='ipv4']")
            if address_elem is None:
                address_elem = host_elem.find("address[@addrtype='ipv6']")
            if address_elem is None:
                continue
            ip = address_elem.get("addr")
            if not ip:
                continue

            ports_elem = host_elem.find("ports")
            if ports_elem is None:
                continue

            for port_elem in ports_elem.findall("port"):
                port_id = port_elem.get("portid")
                protocol = port_elem.get("protocol")
                if not port_id or not protocol:
                    continue
                try:
                    port = int(port_id)
                except ValueError:
                    continue

                state_elem = port_elem.find("state")
                if state_elem is None or state_elem.get("state") != "open":
                    continue

                service_elem = port_elem.find("service")
                service_name = ""
                version = ""
                if service_elem is not None:
                    service_name = service_elem.get("name", "") or ""
                    # nmap met la version dans 'version' ou 'product'+'version'
                    prod = service_elem.get("product", "") or ""
                    ver = service_elem.get("version", "") or ""
                    extrainfo = service_elem.get("extrainfo", "") or ""
                    parts = [p for p in (prod, ver, extrainfo) if p]
                    version = " ".join(parts)

                key = (ip, port, protocol)
                if key in seen:
                    continue
                seen.add(key)

                metadata: dict[str, Any] = {
                    "ip": ip,
                    "port": port,
                    "protocol": protocol,
                    "service": service_name,
                }
                if version:
                    metadata["version"] = version

                # value format: "ip:port/protocol"
                value = f"{ip}:{port}/{protocol}"
                items.append(WrapperItem(kind=self.default_kind, value=value, metadata=metadata))

        return WrapperResult(tool=self.name, target=target, items=items)
