"""Contrat statique DoH/DoT du sas Egress — non-régression B5.2.5.4.

Niveau de preuve (DEC-012 D6) : TESTS UNITAIRES (audit de source des
configurations du sas). Ces tests figent le contrat qui rend les
comportements DoH/DoT possibles — redirections nftables limitées à
53/80/443, refus par défaut du SNI inconnu/absent, absence de terminaison
TLS — sans jamais prétendre prouver un blocage réseau réel : la preuve
runtime Docker relève de `runtime_dns_b5236.py` (câblé en CI par
B5.2.5.4, job egress-runtime-docker).

Frontière formalisée (DEC-010 / DEC-012 D5, jamais « tout DoH bloqué ») :
- DoT (:853) : aucun redirect, `forward policy drop` → refusé ;
- DoH/HTTPS (:443) : filtré sur le SNI lu en clair (`ssl_preread`),
  relayé en TCP brut si le SNI est dans la politique active, refusé
  sinon — y compris IP directe et SNI absent/illisible (ECH) ;
- aucun déchiffrement ni terminaison TLS, aucune CA injectée ;
- aucune liste de fournisseurs DoH à bloquer : seul le SNI décide.
"""

from __future__ import annotations

import re
from pathlib import Path

_REPO = Path(__file__).resolve().parents[2]
_EGRESS = _REPO / "egress-gateway"
_WATCHER = _REPO / "gateway" / "app" / "security" / "egress_watcher.py"
_WORKER_CHECK = _REPO / "gateway" / "tests" / "e2e_worker_check.py"
_RUNTIME = _REPO / "gateway" / "tests" / "runtime_dns_b5236.py"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


class TestNftablesDohDotContract:
    """nftables : seuls 53/80/443 sont interceptés ; le reste (dont 853) drop."""

    def test_only_53_80_443_redirected(self) -> None:
        nft = _read(_EGRESS / "nftables.conf")
        redirects = re.findall(r"dport (\d+) redirect to :(\d+)", nft)
        assert redirects == [
            ("53", "5353"),  # udp
            ("53", "5353"),  # tcp
            ("80", "8080"),
            ("443", "8443"),
        ]

    def test_no_853_anywhere(self) -> None:
        # Ni redirect ni accept : :853 tombe dans forward policy drop.
        assert "853" not in _read(_EGRESS / "nftables.conf")

    def test_forward_default_drop(self) -> None:
        nft = _read(_EGRESS / "nftables.conf")
        forward = nft.split("chain forward")[1].split("chain output")[0]
        assert "policy drop" in forward
        assert "reject" in forward

    def test_input_only_local_service_ports(self) -> None:
        nft = _read(_EGRESS / "nftables.conf")
        input_chain = nft.split("chain input")[1].split("chain forward")[0]
        accepted = re.findall(r"dport (\d+) accept", input_chain)
        assert accepted == ["5353", "5353", "8080", "8443"]


class TestNginxSniContract:
    """nginx stream : SNI lu sans terminaison, refus par défaut, pas de repli IP."""

    def test_ssl_preread_without_tls_termination(self) -> None:
        nginx = _read(_EGRESS / "nginx.conf")
        assert "ssl_preread on;" in nginx
        # Aucune terminaison TLS côté sas (DEC-010) : pas de certificat
        # chargé, pas de `listen ... ssl`, pas de proxy_ssl_*.
        for forbidden in (
            "ssl_certificate",
            "proxy_ssl_certificate",
            "proxy_ssl_session_cache",
            " listen ",
        ):
            if forbidden == " listen ":
                assert not re.search(r"listen\s+[^;]*\bssl\b", nginx)
            else:
                assert forbidden not in nginx

    def test_unknown_or_absent_sni_refused_by_default(self) -> None:
        nginx = _read(_EGRESS / "nginx.conf")
        # SNI hors map, SNI absent et SNI illisible (ECH) tombent tous sur
        # le même défaut : 127.0.0.1:1, rien n'écoute → refus immédiat.
        # Aucune autre entrée `default` ne doit apparaître dans le stream.
        stream = nginx.split("\nstream {", 1)[1]
        assert stream.count("default ") == 1
        assert "default 127.0.0.1:1;" in stream

    def test_upstream_relayed_raw_via_sni_variable(self) -> None:
        nginx = _read(_EGRESS / "nginx.conf")
        assert "map $ssl_preread_server_name $tls_egress_upstream" in nginx
        assert "proxy_pass $tls_egress_upstream;" in nginx

    def test_only_controlled_resolver(self) -> None:
        nginx = _read(_EGRESS / "nginx.conf")
        resolvers = re.findall(r"resolver\s+(\S+)", nginx)
        assert resolvers == ["127.0.0.1:5353", "127.0.0.1:5353"]


class TestPolicyToMapGeneration:
    """Maps SNI générées par nom (re-résolu par nginx), jamais par IP cliente."""

    def test_watcher_and_entrypoint_write_name_upstreams(self) -> None:
        watcher = _read(_WATCHER)
        entrypoint = _read(_EGRESS / "entrypoint.sh")
        # L'upstream est "<hote>:443" (un nom) — nginx le résout via le
        # résolveur contrôlé ; l'IP choisie par le client est ignorée
        # après le redirect :443 (pas de fallback IP CDN permissif).
        assert "{h} {h}:443;" in watcher
        assert "${host} ${host}:443;" in entrypoint

    def test_dnsmasq_dynamic_no_default_resolver(self) -> None:
        conf = _read(_EGRESS / "dnsmasq-dynamic.conf")
        assert "no-resolv" in conf
        assert not re.search(r"^server=", conf, re.MULTILINE)
        # S6-DNS-REMEDIATION (DEC-014) : le filtre de réponse DNS occupe le port
        # DNAT du worker (5353, UDP+TCP) et y applique l'autorisation par saut
        # CNAME. dnsmasq est confiné à la boucle locale sur un port interne
        # (5354), joignable uniquement par le filtre : il n'est plus directement
        # exposé au réseau worker (renforcement — le worker n'atteint le DNS que
        # via le filtre). Le contrat « aucun résolveur par défaut » est préservé.
        assert "listen-address=127.0.0.1" in conf
        assert "port=5354" in conf
        assert "port=5353" not in conf


class TestNoProviderBlocklistOrTermination:
    """Le contrôle DoH est le SNI politique, pas une liste de fournisseurs."""

    def test_no_doh_provider_names_in_gateway_configs(self) -> None:
        offenders = {}
        for name in ("nftables.conf", "nginx.conf", "entrypoint.sh", "dnsmasq-dynamic.conf"):
            text = _read(_EGRESS / name)
            hits = [
                marker
                for marker in ("cloudflare-dns", "dns.google", "1.1.1.1", "8.8.8.8")
                if marker in text
            ]
            if hits:
                offenders[name] = hits
        assert offenders == {}, f"listes fournisseurs DoH dans le sas : {offenders}"


class TestRuntimeHarnessCoverage:
    """Le harnais runtime B5.2.3.6 (câblé CI par B5.2.5.4) couvre les sondes."""

    def test_worker_check_modes_exist(self) -> None:
        check = _read(_WORKER_CHECK)
        modes = ('"doh"', '"doh_wire"', '"doh_wire_ip"', '"https_ip"', '"https_nosni"', '"direct"')
        for mode in modes:
            assert mode in check

    def test_runtime_scenarios_present(self) -> None:
        runtime = _read(_RUNTIME)
        for marker in (
            "doh_wire_ip",  # H6/H7 : SNI forcé sur IP arbitraire
            "https_nosni",  # H8 : SNI absent/illisible refusé
            '"@1.1.1.1"',  # C5 : dig vers résolveur public intercepté
            "+tls",  # DoT natif dig
        ):
            assert marker in runtime, marker
