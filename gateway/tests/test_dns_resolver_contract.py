"""Contrat résolveurs DNS des wrappers — audit et non-régression (B5.2.3.6).

Niveau de preuve (DEC-012 D6) : TESTS UNITAIRES — audit de source (aucun
résolveur public codé en dur, aucun indicateur DoH/DoT dans les wrappers) et
contrat des argv construits (résolveur système par défaut, paramètres
explicites conservés pour usage contrôlé uniquement).

Ces tests ne remplacent PAS les preuves runtime : le blocage DoT, le
comportement DoH selon le SNI et l'interception nftables relèvent du harness
`runtime_dns_b5236.py` (niveau runtime Docker).

Périmètre : DEC-012 D3 (outils/périmètre), D4 (upstream unique), D5 (limites
DoH/DoT de DEC-010), DEC-010 (pas de terminaison TLS côté sas).
"""

from __future__ import annotations

from pathlib import Path

from app.execution.inmemory_adapter import InMemoryAdapter
from app.modules.recon_m1_osint import OSINTModule
from app.wrappers.amass_enum import AmassEnumWrapper
from app.wrappers.asn_intel import AmassIntelWrapper
from app.wrappers.dns import DnsWrapper, DnsxWrapper, SpfDmarcWrapper
from app.wrappers.httpx import HttpxWrapper
from app.wrappers.nmap import NmapWrapper
from app.wrappers.puredns import PurednsResolverWrapper, PurednsWrapper
from app.wrappers.registry import get_wrapper
from app.wrappers.subfinder import SubfinderWrapper

_GATEWAY_DIR = Path(__file__).resolve().parents[1]
_WRAPPERS_DIR = _GATEWAY_DIR / "app" / "wrappers"
_MODULES_DIR = _GATEWAY_DIR / "app" / "modules"

# Résolveurs publics de secours historiquement codés en dur dans des wrappers
# (puredns.py avant B5.2.3.6 ; dns.py avant B5.2.3.5). Aucun ne doit revenir.
PUBLIC_RESOLVERS = (
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9",
    "208.67.222.222", "208.67.220.220", "64.6.64.6", "64.6.65.6",
)

# Indicateurs DoH/DoT : aucun wrapper ne doit invoquer de résolution chiffrée
# ou d'endpoint DoH (DEC-012 D5 : le sas ne fait ni terminaison TLS ni
# inspection ; aucun wrapper ne doit prétendre contourner ou forcer DoH/DoT).
DOH_DOT_INDICATORS = (
    "+tls", "dns-query", "cloudflare-dns", "dns.google", "--doh", "doh-url",
    ":853", "https://1.1.1.1", "https://dns.google", "https://cloudflare-dns",
)


def _sources(directory: Path) -> dict[str, str]:
    return {p.name: p.read_text(encoding="utf-8") for p in sorted(directory.glob("*.py"))}


class TestHardcodedResolverAudit:
    """Audit source (mission B5.2.3.6 §A) : plus aucun résolveur public codé
    en dur dans les wrappers ni les modules M1/M2."""

    def test_no_public_resolver_hardcoded_in_wrappers(self) -> None:
        offenders: dict[str, list[str]] = {}
        for name, source in _sources(_WRAPPERS_DIR).items():
            hits = [ip for ip in PUBLIC_RESOLVERS if ip in source]
            if hits:
                offenders[name] = hits
        assert offenders == {}, f"résolveurs publics codés en dur : {offenders}"

    def test_no_public_resolver_hardcoded_in_recon_modules(self) -> None:
        offenders: dict[str, list[str]] = {}
        for name in ("recon_m1_osint.py", "recon_m2_subdomains.py"):
            source = (_MODULES_DIR / name).read_text(encoding="utf-8")
            hits = [ip for ip in PUBLIC_RESOLVERS if ip in source]
            if hits:
                offenders[name] = hits
        assert offenders == {}, f"résolveurs publics codés en dur : {offenders}"

    def test_no_doh_dot_fallback_in_wrappers(self) -> None:
        offenders: dict[str, list[str]] = {}
        for name, source in _sources(_WRAPPERS_DIR).items():
            hits = [ind for ind in DOH_DOT_INDICATORS if ind in source]
            if hits:
                offenders[name] = hits
        assert offenders == {}, f"indicateurs DoH/DoT dans les wrappers : {offenders}"


class TestDefaultResolverContract:
    """Par défaut, aucun wrapper DNS ne force de résolveur : le binaire utilise
    le résolveur système du worker (10.90.0.2 — sas contrôlé). Un résolveur
    explicite reste possible (usage contrôlé), jamais par défaut."""

    def test_dns_wrapper_default_no_explicit_resolver(self) -> None:
        args = DnsWrapper().build_args("example.com")
        assert not any(a.startswith("@") for a in args), args
        assert "+json" not in args  # dig n'a pas de sortie JSON (B5.2.3.5)

    def test_dns_wrapper_explicit_resolver_passthrough(self) -> None:
        args = DnsWrapper(resolver="10.90.0.2").build_args("example.com")
        assert "@10.90.0.2" in args

    def test_dnsx_wrapper_default_no_resolver_flag(self) -> None:
        args = DnsxWrapper().build_args("example.com")
        assert "-r" not in args, args
        assert args[1] == "-l"  # dnsx 1.3.x : liste d'hôtes à résoudre
        assert "-timeout" in args

    def test_dnsx_wrapper_explicit_resolver_passthrough(self) -> None:
        args = DnsxWrapper(resolvers=("10.90.0.2",)).build_args("example.com")
        assert args[args.index("-r") + 1] == "10.90.0.2"

    def test_spf_dmarc_wrapper_default_no_explicit_resolver(self) -> None:
        args = SpfDmarcWrapper().build_args("example.com")
        assert not any(a.startswith("@") for a in args), args
        assert "@10.90.0.2" in SpfDmarcWrapper(resolver="10.90.0.2").build_args("example.com")

    def test_puredns_wrappers_default_no_resolvers_flag(self) -> None:
        for wrapper in (PurednsWrapper(), PurednsResolverWrapper()):
            args = wrapper.build_args("example.com")
            assert "--resolvers" not in args, args
        bruteforce = PurednsWrapper(wordlist="/w.txt").build_args_bruteforce(
            "example.com", "/w.txt"
        )
        assert "--resolvers" not in bruteforce, bruteforce

    def test_puredns_defaults_are_empty_not_public(self) -> None:
        assert PurednsWrapper().resolvers == []
        assert PurednsResolverWrapper().resolvers == []

    def test_puredns_explicit_resolver_passthrough(self) -> None:
        args = PurednsWrapper(resolvers=["10.90.0.2"]).build_args("example.com")
        assert args[args.index("--resolvers") + 1] == "10.90.0.2"
        bf = PurednsWrapper(resolvers=["10.90.0.2"]).build_args_bruteforce(
            "example.com", "/w.txt"
        )
        assert bf[bf.index("--resolvers") + 1] == "10.90.0.2"

    def test_non_dns_wrappers_have_no_resolver_flags(self) -> None:
        for wrapper, target in (
            (SubfinderWrapper(), "example.com"),
            (AmassEnumWrapper(), "example.com"),
            (AmassIntelWrapper(), "example.com"),
            (HttpxWrapper(), "example.com"),
            (NmapWrapper(), "example.com"),
        ):
            args = wrapper.build_args(target)
            joined = " ".join(args)
            assert "-r" not in args and "--resolvers" not in args, args
            assert not any(ip in joined for ip in PUBLIC_RESOLVERS), args


class TestM1M2FactoryDefaults:
    """Les points d'intégration M1/M2 (fabriques de wrappers) ne doivent plus
    injecter de résolveur public par défaut (corrections B5.2.3.5)."""

    def test_m1_dig_dnsx_spf_defaults(self) -> None:
        module = OSINTModule(InMemoryAdapter())
        dig = module._create_wrapper(module.WRAPPER_CLASSES["dig"], "dig", {})
        dnsx = module._create_wrapper(module.WRAPPER_CLASSES["dnsx"], "dnsx", {})
        spf = module._create_wrapper(module.WRAPPER_CLASSES["spf_dmarc"], "spf_dmarc", {})
        assert dig.resolver is None
        assert dnsx.resolvers == ()
        assert spf.resolver is None
        for wrapper in (dig, dnsx, spf):
            args = wrapper.build_args("example.com")
            joined = " ".join(args)
            assert not any(ip in joined for ip in PUBLIC_RESOLVERS), args
            assert not any(a.startswith("@") for a in args), args
            assert "-r" not in args, args

    def test_m2_puredns_config_default_is_none(self) -> None:
        # M2 : resolvers=puredns_config.get("resolvers") -> None par défaut
        # -> le wrapper puredns n'omet pas --resolvers (cf. tests ci-dessus).
        config: dict[str, object] = {}
        assert config.get("resolvers") is None
        wrapper = PurednsWrapper(resolvers=config.get("resolvers"))  # type: ignore[arg-type]
        assert wrapper.resolvers == []
        assert "--resolvers" not in wrapper.build_args("example.com")

    def test_registry_still_exposes_dns_wrappers(self) -> None:
        # Interfaces préservées (pas de casse M1/M2) : les wrappers DNS restent
        # enregistrés sous leur nom, y compris puredns (outil non installé,
        # DEC-012 D3 — le contrat de code reste cohérent).
        for name in ("dig", "dnsx", "spf_dmarc", "puredns", "puredns-resolve"):
            assert get_wrapper(name).name == name
