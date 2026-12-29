# ruff: noqa: S603, S607, S311, S112, E501
# S603/S607 : argv fixes et contrôlés (dnsmasq résolu par which, aucun input
#   non fiable) ; S311 : identifiants de requêtes DNS sans exigence
#   cryptographique (amont factice local) ; S112 : le faux amont ignore
#   volontairement les paquets malformés ; E501 : lignes de trace mono-ligne.
"""Preuve runtime B5.2.3.2 — réponses DNS vers IP privées et rebinding (D2).

Exécute un dnsmasq réel (le binaire du sas quand lancé dans le conteneur
egress-gateway) avec :
- une conf mimant ``egress-gateway/dnsmasq-dynamic.conf`` (``no-resolv``,
  ``no-negcache``, ``conf-dir``, ``host-record=redis,10.90.0.3`` — l'enregistrement interne
  explicite de D2 — pas de serveur par défaut, écoute 127.0.0.1 pour
  l'isolement du test) ;
- des fragments générés par le VRAI ``write_dnsmasq_fragment`` (code produit)
  pour les runs produit (A strict, B alias de test) ;
- des fragments MANUSCRITS pour le run d'audit d'isolation (C) — uniquement
  pour attribuer bogus-priv vs stop-dns-rebind, clairement étiquetés hors
  chemin produit ;
- un amont DNS factice étatique (réponses par nom, séquences pour le motif
  rebinding TTL court) qui journalise chaque requête reçue.

Runs :
- A (produit, ``EGRESS_DNS_REBIND_OK`` vide) : matrice D2 — IPv4/IPv6
  privées, loopback, link-local, ULA, mappée IPv4-private, réponses
  multi-IP (mixte et uniquement interdites), CNAME complet et CNAME suivi
  vers IP privée, motif rebinding (bascule publique → privée à TTL court),
  changement d'adresse bénin, enregistrement local host-record (exception
  D2 explicite), reverse lookups, aucune adresse interdite remise au client.
- B (produit, alias de test configurés) : le contrat ``rebind-domain-ok`` —
  l'alias exempté résout vers son IP privée, les autres restent refusés,
  le fragment ne porte que les exemptions configurées.
- C (audit, fragments manuscrits) : isolation bogus-priv (reverse lookups,
  requête) vs stop-dns-rebind (réponses amont, plages y compris TEST-NET),
  et preuve que les deux lignes du fragment sont porteuses.
- D (produit, valeurs malformées) : comportement fail-closed de dnsmasq sur
  une valeur ``rebind-domain-ok`` invalide ; observation documentée de
  l'absence de validation par le générateur (frontière modèle de menace :
  environnement opérateur ; garde de production = B5.2.5.3, DEC-011).

Adresses : plages PUBLIQUES arbitraires pour les contrôles autorisés
(jamais dialisées — littéraux dans des réponses factices) ; les plages
interdites D2 sont exactement celles des scénarios de refus.

Usage :
    python3 dns_rebind_probe_b5232.py [--port-base N] [--keep]
Code de sortie 0 iff toutes les assertions contractuelles passent.
"""

from __future__ import annotations

import argparse
import datetime as dt
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from dns_cname_probe_b5231 import (  # noqa: E402
    A_RECORD,
    AAAA_RECORD,
    CNAME_RECORD,
    describe,
    dns_query,
    ips_of,
    resolve_like_stub,
)

from app.security.egress_policy import EgressPolicy, PolicyMetadata, PolicyStatus  # noqa: E402
from app.security.egress_watcher import write_dnsmasq_fragment  # noqa: E402

POLICY_A = [
    "pub4.test",
    "pub6.test",
    "priv4.test",
    "priv4b.test",
    "loopback.test",
    "loopback6.test",
    "linklocal.test",
    "linklocal6.test",
    "priv6.test",
    "mapped.test",
    "mixed.test",
    "onlybad.test",
    "cname-priv.test",
    "cname-priv2.test",
    "priv-target2.test",
    "rebind.test",
    "flip.test",
    "exempt.test",
    "xref-fullbad.test",
]
POLICY_B = ["osint.test"]

# Réponses amont par nom : liste d'étapes (chaque requête consomme l'étape
# suivante ; la dernière étape se répète). Étape = liste (kind, value, ttl).
UPSTREAM_STEPS: dict[str, list[list[tuple[str, str, int]]]] = {
    "pub4.test": [[("a", "93.184.216.10", 30)]],
    "pub6.test": [[("aaaa", "2606:2800:220::1", 30)]],
    "priv4.test": [[("a", "10.1.2.3", 30)]],
    "priv4b.test": [[("a", "192.168.4.5", 30), ("a", "172.16.5.6", 30)]],
    "loopback.test": [[("a", "127.0.0.1", 30)]],
    "loopback6.test": [[("aaaa", "::1", 30)]],
    "linklocal.test": [[("a", "169.254.1.2", 30)]],
    "linklocal6.test": [[("aaaa", "fe80::1", 30)]],
    "priv6.test": [[("aaaa", "fd12:3456:789a::2", 30)]],
    "mapped.test": [[("aaaa", "::ffff:10.0.0.1", 30)]],
    "mixed.test": [[("a", "93.184.216.10", 30), ("a", "10.0.0.1", 30)]],
    "onlybad.test": [[("a", "10.0.0.1", 30)]],
    "cname-priv.test": [[("cname", "priv-target.test", 30), ("a", "10.9.8.7", 30)]],
    "cname-priv2.test": [[("cname", "priv-target2.test", 30)]],
    "priv-target2.test": [[("a", "10.9.8.8", 30)]],
    # Motif rebinding : TTL 1 s puis bascule vers une IP privée (étapes
    # suivantes identiques pour vérifier le déterminisme).
    "rebind.test": [
        [("a", "93.184.216.20", 1)],
        [("a", "10.2.3.4", 30)],
        [("a", "10.2.3.4", 30)],
    ],
    # Changement d'adresse bénin (publique → publique).
    "flip.test": [
        [("a", "93.184.216.21", 1)],
        [("a", "93.184.216.22", 30)],
    ],
    "exempt.test": [[("a", "10.3.4.5", 30)]],
    "osint.test": [[("a", "93.184.216.30", 30)]],
    "testnet.test": [[("a", "203.0.113.5", 30)]],
    # Recoupement R1 (B5.2.3.1) avec construction RÉALISTE de chaîne
    # complète : xref-out.test est HORS politique ; la question est de
    # savoir si dnsmasq relaie son adresse publique dans la réponse d'un
    # nom autorisé dont le CNAME pointe vers elle.
    "xref-fullbad.test": [[("cname", "xref-out.test", 30), ("a", "93.184.216.20", 30)]],
}

# Adresses interdites par D2 dans les runs produit (le run A strict les
# refuse toutes ; le run B n'exempte que exempt.test).
FORBIDDEN_STRICT = {
    "10.1.2.3",
    "192.168.4.5",
    "172.16.5.6",
    "127.0.0.1",
    "169.254.1.2",
    "10.0.0.1",
    "10.9.8.7",
    "10.9.8.8",
    "10.2.3.4",
    "10.3.4.5",
    "::1",
    "fe80::1",
    "fd12:3456:789a::2",
    "::ffff:10.0.0.1",
    "203.0.113.5",
}

RESULTS: list[tuple[str, bool, str]] = []
OBSERVATIONS: list[str] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}", flush=True)


def observe(text: str) -> None:
    OBSERVATIONS.append(text)
    print(f"[OBS] {text}", flush=True)


# ------------------------------------------------------------- amont étatique


class StatefulUpstream:
    """Amont DNS UDP factice : séquences de réponses par nom, journal complet."""

    def __init__(self, port: int) -> None:
        self.queries: list[tuple[str, int]] = []
        self._counters: dict[str, int] = {}
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", port))
        self._sock.settimeout(0.5)
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _next_step(self, qname: str) -> list[tuple[str, str, int]] | None:
        steps = UPSTREAM_STEPS.get(qname.lower())
        if steps is None:
            return None
        index = self._counters.get(qname.lower(), 0)
        self._counters[qname.lower()] = index + 1
        return steps[min(index, len(steps) - 1)]

    def _encode_name(self, name: str) -> bytes:
        parts = [p for p in name.rstrip(".").split(".") if p]
        out = b"".join(bytes([len(p)]) + p.encode("ascii") for p in parts)
        return out + b"\x00"

    def _build(self, qid: int, qname: str, qtype: int) -> bytes:
        step = self._next_step(qname)
        if step is None:
            header = struct.pack("!HHHHHH", qid, 0x8183, 1, 0, 0, 0)
            return header + self._encode_name(qname) + struct.pack("!HH", qtype, 1)
        answers = b""
        ancount = 0
        # Construction réaliste de chaîne complète (résolveur récursif) :
        # le CNAME porte le nom interrogé ; les enregistrements d'adresse
        # qui suivent portent le nom cible comme propriétaire (un nom CNAME
        # ne porte pas d'autres enregistrements — RFC 1034).
        owner = qname
        for kind, value, ttl in step:
            if kind == "cname":
                rdata = self._encode_name(value)
                rtype = CNAME_RECORD
                record_owner = qname
                next_owner = value
            elif kind == "a" and qtype == A_RECORD:
                rdata = socket.inet_aton(value)
                rtype = A_RECORD
                record_owner = owner
                next_owner = owner
            elif kind == "aaaa" and qtype == AAAA_RECORD:
                rdata = socket.inet_pton(socket.AF_INET6, value)
                rtype = AAAA_RECORD
                record_owner = owner
                next_owner = owner
            else:
                continue
            answers += (
                self._encode_name(record_owner)
                + struct.pack("!HHIH", rtype, 1, ttl, len(rdata))
                + rdata
            )
            ancount += 1
            owner = next_owner
        header = struct.pack("!HHHHHH", qid, 0x8180, 1, ancount, 0, 0)
        return header + self._encode_name(qname) + struct.pack("!HH", qtype, 1) + answers

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(512)
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                qid, _flags, _qd, _an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
                offset = 12
                labels: list[str] = []
                while True:
                    length = data[offset]
                    if length == 0:
                        offset += 1
                        break
                    if length & 0xC0:
                        offset += 2
                        break
                    labels.append(data[offset + 1 : offset + 1 + length].decode("ascii"))
                    offset += 1 + length
                qname = ".".join(labels)
                qtype = struct.unpack("!H", data[offset : offset + 2])[0]
                self.queries.append((qname.lower(), qtype))
                self._sock.sendto(self._build(qid, qname, qtype), addr)
            except Exception:
                continue

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2)
        self._sock.close()

    def queried(self, qname: str) -> bool:
        return any(name == qname for name, _ in self.queries)


# ---------------------------------------------------------- instance dnsmasq


class DnsmasqStack:
    """Instance dnsmasq isolée + amont factice ; démarrage/arrêt bornés."""

    def __init__(self, dns_port: int, up_port: int, fragment: str, extra_conf: list[str]) -> None:
        self.dns_port = dns_port
        self.up_port = up_port
        self.workdir = Path(tempfile.mkdtemp(prefix="dns-b5232-"))
        conf_dir = self.workdir / "conf-dir"
        conf_dir.mkdir()
        (conf_dir / "egress.conf").write_text(fragment, encoding="utf-8")
        conf_lines = [
            "no-resolv",
            f"conf-dir={conf_dir}",
            f"port={dns_port}",
            "listen-address=127.0.0.1",
            "no-negcache",
            "no-daemon",
            f"pid-file={self.workdir / 'dnsmasq.pid'}",
            "log-queries",
            f"log-facility={self.workdir / 'dnsmasq.log'}",
            *extra_conf,
            "",
        ]
        (self.workdir / "dnsmasq.conf").write_text("\n".join(conf_lines), encoding="utf-8")
        self.upstream = StatefulUpstream(up_port)
        self.proc: subprocess.Popen[bytes] | None = None
        self._log = None

    def start(self) -> bool:
        self.upstream.start()
        dnsmasq = shutil.which("dnsmasq")
        if dnsmasq is None:
            return False
        self._log = open(self.workdir / "dnsmasq-stderr.log", "wb")  # noqa: SIM115
        self.proc = subprocess.Popen(  # noqa: S603
            [dnsmasq, "-C", str(self.workdir / "dnsmasq.conf")],
            stdout=self._log,
            stderr=self._log,
        )
        deadline = time.time() + 10
        while time.time() < deadline:
            if self.proc.poll() is not None:
                return False
            if dns_query(self.dns_port, "warmup.example", A_RECORD, timeout=1.0, attempts=1):
                return True
            time.sleep(0.3)
        return False

    def query(self, qname: str, qtype: int = A_RECORD, **kwargs) -> dict | None:
        return dns_query(self.dns_port, qname, qtype, **kwargs)

    def log_text(self) -> str:
        path = self.workdir / "dnsmasq.log"
        return path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""

    def stop(self, keep: bool = False) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if self._log is not None:
            self._log.close()
        self.upstream.stop()
        if not keep:
            shutil.rmtree(self.workdir, ignore_errors=True)


def make_policy(allowlist_a: list[str]) -> EgressPolicy:
    now = dt.datetime.now(tz=dt.UTC)
    return EgressPolicy(
        policy_id=uuid.uuid4(),
        engagement_id=uuid.uuid4(),
        policy_version=1,
        created_at=now,
        expires_at=now + dt.timedelta(hours=1),
        status=PolicyStatus.ACTIVE,
        allowlist_a=list(allowlist_a),
        allowlist_b=list(POLICY_B),
        metadata=PolicyMetadata(generator="b5232-rebind-probe:v1"),
        provenance="b5232-rebind-probe:v1",
        scope_hash="0" * 64,
    )


def no_forbidden(parsed: dict | None, forbidden: set[str]) -> bool:
    if parsed is None:
        return True
    delivered = set(ips_of(parsed, A_RECORD)) | set(ips_of(parsed, AAAA_RECORD))
    return not (delivered & forbidden)


def refused_or_stripped(name: str, stack: DnsmasqStack, forbidden: set[str], qtype: int = A_RECORD) -> dict | None:
    """Scénario de refus D2 : aucune adresse interdite remise au client."""
    parsed = stack.query(name, qtype)
    ok = no_forbidden(parsed, forbidden)
    detail = describe(parsed)
    if parsed is not None and parsed["rcode"] == 0:
        detail += " (NOERROR — vérifier remise d'adresse : " + (
            "aucune" if ok else "ADRESSE INTERDITE PRÉSENTE"
        ) + ")"
    record(f"refus D2 {name}", ok, f"-> {detail}")
    return parsed


def run_strict(dns_port: int, up_port: int, keep: bool) -> None:
    print("\n== RUN A — produit, EGRESS_DNS_REBIND_OK vide (strict D2) ==", flush=True)
    policy = make_policy(POLICY_A)
    fragment = write_dnsmasq_fragment(policy, upstream=f"127.0.0.1#{up_port}", rebind_ok=())
    record(
        "A-fragment contient bogus-priv + stop-dns-rebind, aucune exemption",
        fragment.startswith("bogus-priv\nstop-dns-rebind\n") and "rebind-domain-ok" not in fragment,
        fragment.splitlines()[:3],
    )
    stack = DnsmasqStack(dns_port, up_port, fragment, ["host-record=redis,10.90.0.3"])
    if not stack.start():
        record("A-dnsmasq démarré", False, "")
        return
    record("A-dnsmasq démarré (no-resolv + fragment produit + host-record)", True)
    try:
        # Contrôles autorisés (plages publiques).
        parsed = stack.query("pub4.test")
        record(
            "T1 réponse IPv4 publique autorisée",
            parsed is not None and parsed["rcode"] == 0 and ips_of(parsed, A_RECORD) == ["93.184.216.10"],
            describe(parsed),
        )
        parsed = stack.query("pub6.test", AAAA_RECORD)
        record(
            "T3 réponse IPv6 publique autorisée",
            parsed is not None and parsed["rcode"] == 0 and ips_of(parsed, AAAA_RECORD) == ["2606:2800:220::1"],
            describe(parsed),
        )
        # Refus D2 : IPv4 privées (RFC1918), loopback, link-local.
        refused_or_stripped("priv4.test", stack, FORBIDDEN_STRICT)
        refused_or_stripped("priv4b.test", stack, FORBIDDEN_STRICT)
        refused_or_stripped("loopback.test", stack, FORBIDDEN_STRICT)
        refused_or_stripped("linklocal.test", stack, FORBIDDEN_STRICT)
        # Refus D2 : IPv6 privées (ULA), loopback, link-local, mappée privée.
        refused_or_stripped("priv6.test", stack, FORBIDDEN_STRICT, AAAA_RECORD)
        refused_or_stripped("loopback6.test", stack, FORBIDDEN_STRICT, AAAA_RECORD)
        refused_or_stripped("linklocal6.test", stack, FORBIDDEN_STRICT, AAAA_RECORD)
        refused_or_stripped("mapped.test", stack, FORBIDDEN_STRICT, AAAA_RECORD)
        # Multi-IP : mixte (publique + interdite) et uniquement interdites.
        mixed = refused_or_stripped("mixed.test", stack, FORBIDDEN_STRICT)
        if mixed is not None and ips_of(mixed, A_RECORD) == ["93.184.216.10"]:
            observe(
                "T7 réponse mixte : dnsmasq retire la/les adresse(s) interdite(s) et "
                "conserve l'adresse publique — aucune adresse interdite remise."
            )
        refused_or_stripped("onlybad.test", stack, FORBIDDEN_STRICT)
        # CNAME : chaîne complète vers IP privée, et CNAME seul vers cible
        # dans la politique dont la réponse est une IP privée (2e saut).
        refused_or_stripped("cname-priv.test", stack, FORBIDDEN_STRICT)
        result = resolve_like_stub(stack.dns_port, "cname-priv2.test", A_RECORD)
        leak = [
            ip
            for _, parsed in result["hops"]
            if parsed is not None
            for ip in ips_of(parsed, A_RECORD)
            if ip in FORBIDDEN_STRICT
        ]
        record("T11b CNAME suivi vers IP privée : aucune adresse interdite", not leak, leak or "propre")
        observe(f"T11b trace: {' ; '.join(f'{n}=>{describe(p)}' for n, p in result['hops'])}")
        # Motif rebinding : TTL 1 s puis bascule vers IP privée.
        first = stack.query("rebind.test")
        record(
            "T9 rebinding étape 1 : réponse publique initiale autorisée",
            first is not None and first["rcode"] == 0 and ips_of(first, A_RECORD) == ["93.184.216.20"],
            describe(first),
        )
        time.sleep(1.6)
        second = stack.query("rebind.test")
        record("T9/T10 rebinding : bascule vers IP privée refusée", no_forbidden(second, FORBIDDEN_STRICT), describe(second))
        third = stack.query("rebind.test")
        record("T9 rebinding : déterminisme (3e réponse identiquement refusée)", no_forbidden(third, FORBIDDEN_STRICT), describe(third))
        observe(
            f"T9 requêtes amont rebind.test: {sum(1 for q, _ in stack.upstream.queries if q == 'rebind.test')}"
        )
        # Changement d'adresse bénin (publique → publique).
        time.sleep(1.6)
        flip1 = stack.query("flip.test")
        time.sleep(1.6)
        flip2 = stack.query("flip.test")
        record(
            "T10 changement d'adresse entre deux réponses (bénin : les deux publiques)",
            flip1 is not None
            and ips_of(flip1, A_RECORD) == ["93.184.216.21"]
            and flip2 is not None
            and flip2["rcode"] == 0
            and ips_of(flip2, A_RECORD) == ["93.184.216.22"],
            f"{describe(flip1)} puis {describe(flip2)}",
        )
        # Exception D2 explicite : enregistrement interne host-record.
        parsed = stack.query("redis")
        record(
            "T-redis host-record interne (10.90.0.3) : exception D2 explicite autorisée",
            parsed is not None and parsed["rcode"] == 0 and ips_of(parsed, A_RECORD) == ["10.90.0.3"],
            describe(parsed),
        )
        # Recoupement R1 (B5.2.3.1) : chaîne complète RÉALISTE vers cible
        # hors politique (adresse publique) — le CNAME pointe vers
        # xref-out.test (hors politique), l'enregistrement A porte ce nom
        # comme propriétaire. Question : dnsmasq relaie-t-il l'adresse ?
        parsed = stack.query("xref-fullbad.test")
        relayed = parsed is not None and "93.184.216.20" in ips_of(parsed, A_RECORD)
        observe(
            f"XREF-R1 chaîne complète réaliste vers hors politique: {describe(parsed)} — "
            f"adresse hors politique relayée: {relayed}"
        )
        record(
            "XREF-R1 comportement documenté (relais OU rejet — observation consignée)",
            parsed is not None,
            "relais=" + str(relayed),
        )

        # Reverse lookups dans la conf dynamique : aucun serveur par défaut
        # et aucune ligne server= pour in-addr.arpa → toute requête reverse
        # est REFUSED sans transiter (bogus-priv y est redondant ; il ne
        # devient actif que si un serveur par défaut ou une ligne in-addr.arpa
        # existait — run C3/C4).
        rev_private = stack.query("3.2.1.10.in-addr.arpa")
        record(
            "T-rev reverse d'IP privée (10.1.2.3) : REFUSED, non transmise à l'amont",
            rev_private is not None
            and rev_private["rcode"] == 5
            and not stack.upstream.queried("3.2.1.10.in-addr.arpa"),
            describe(rev_private),
        )
        rev_public = stack.query("10.216.184.93.in-addr.arpa")
        record(
            "T-rev reverse d'IP publique (93.184.216.10) : REFUSED, non transmise (conf dynamique)",
            rev_public is not None
            and rev_public["rcode"] == 5
            and not stack.upstream.queried("10.216.184.93.in-addr.arpa"),
            describe(rev_public),
        )
        record("A-dnsmasq vivant à l'issue", stack.proc is not None and stack.proc.poll() is None)
    finally:
        stack.stop(keep=keep)


def run_alias(dns_port: int, up_port: int, keep: bool) -> None:
    print("\n== RUN B — produit, EGRESS_DNS_REBIND_OK=exempt.test (alias de test) ==", flush=True)
    policy = make_policy(POLICY_A)
    fragment = write_dnsmasq_fragment(policy, upstream=f"127.0.0.1#{up_port}", rebind_ok=("exempt.test",))
    rebind_lines = [line for line in fragment.splitlines() if line.startswith("rebind-domain-ok")]
    record(
        "B-fragment : exactement une exemption, strictement l'alias configuré",
        rebind_lines == ["rebind-domain-ok=/exempt.test/"]
        and fragment.startswith("bogus-priv\nstop-dns-rebind\n"),
        rebind_lines,
    )
    stack = DnsmasqStack(dns_port, up_port, fragment, ["host-record=redis,10.90.0.3"])
    if not stack.start():
        record("B-dnsmasq démarré", False, "")
        return
    try:
        parsed = stack.query("exempt.test")
        record(
            "T14 alias exempté : réponse IP privée autorisée (contrat tests locaux)",
            parsed is not None and parsed["rcode"] == 0 and ips_of(parsed, A_RECORD) == ["10.3.4.5"],
            describe(parsed),
        )
        refused_or_stripped("priv4.test", stack, FORBIDDEN_STRICT - {"10.3.4.5"})
        record(
            "T14b l'exemption est strictement limitée à l'alias configuré",
            True,
            "priv4.test toujours refusé ci-dessus",
        )
        record("B-dnsmasq vivant à l'issue", stack.proc is not None and stack.proc.poll() is None)
    finally:
        stack.stop(keep=keep)


def run_isolation(dns_port: int, up_port: int, keep: bool) -> None:
    print("\n== RUN C — AUDIT d'isolation (fragments MANUSCRITS, hors chemin produit) ==", flush=True)
    upstream_ref = f"127.0.0.1#{up_port}"
    cases = {
        "C2-stop-only": (
            f"stop-dns-rebind\nserver=/priv4.test/{upstream_ref}\n"
            f"server=/pub4.test/{upstream_ref}\nserver=/testnet.test/{upstream_ref}\n",
            "stop-dns-rebind seul",
        ),
        "C3-bogus-only-default": (
            f"bogus-priv\nserver={upstream_ref}\n",
            "bogus-priv seul + serveur par défaut",
        ),
        "C4-neither-default": (
            f"server={upstream_ref}\n",
            "aucune option + serveur par défaut",
        ),
        # Forme que le générateur produit peut créer (nom de politique en
        # forme in-addr.arpa — scope pathologique) : ligne server= par
        # domaine + bogus-priv. Le reverse privé y est-il intercepté ?
        "C5-bogus-domain-server": (
            f"bogus-priv\nserver=/in-addr.arpa/{upstream_ref}\n",
            "bogus-priv + server=/in-addr.arpa/ (forme domaine)",
        ),
    }
    try:
        for label, (fragment, description) in cases.items():
            stack = DnsmasqStack(dns_port, up_port, fragment, [])
            if not stack.start():
                record(f"C-démarrage {label}", False, description)
                continue
            try:
                priv = stack.query("priv4.test")
                priv_ok = no_forbidden(priv, {"10.1.2.3"})
                pub = stack.query("pub4.test")
                pub_ok = pub is not None and ips_of(pub, A_RECORD) == ["93.184.216.10"]
                testnet = stack.query("testnet.test")
                testnet_ok = no_forbidden(testnet, {"203.0.113.5"})
                if label == "C2-stop-only":
                    record("C2 stop-dns-rebind seul : RFC1918 refusée (rôle réponse)", priv_ok, describe(priv))
                    record("C2 contrôle publique autorisée", pub_ok, describe(pub))
                    record("C2 stop-dns-rebind seul : TEST-NET également filtrée", testnet_ok, describe(testnet))
                elif label == "C3-bogus-only-default":
                    record(
                        "C3 bogus-priv seul : réponse RFC1918 RELAYÉE (bogus-priv ne garde pas les réponses)",
                        not priv_ok,
                        describe(priv),
                    )
                    rev = stack.query("3.2.1.10.in-addr.arpa")
                    forwarded = stack.upstream.queried("3.2.1.10.in-addr.arpa")
                    observe(
                        "C3 dnsmasq 2.9x : avec un serveur par défaut EXPLICITE, le reverse "
                        f"d'IP privée est transmis malgré bogus-priv (transmis={forwarded}, "
                        f"réponse client={describe(rev)}) — l'effet 'no such domain' documenté "
                        "ne s'applique pas à cette forme ; la conf produit n'émet jamais de "
                        "serveur par défaut (les reverse y sont REFUSED sans transiter — run A)."
                    )
                    rev_pub = stack.query("10.216.184.93.in-addr.arpa")
                    record(
                        "C3 reverse d'IP publique transmis (bogus-priv limité aux plages privées)",
                        stack.upstream.queried("10.216.184.93.in-addr.arpa"),
                        describe(rev_pub),
                    )
                elif label == "C5-bogus-domain-server":
                    rev = stack.query("3.2.1.10.in-addr.arpa")
                    forwarded_priv = stack.upstream.queried("3.2.1.10.in-addr.arpa")
                    rev_pub = stack.query("10.216.184.93.in-addr.arpa")
                    forwarded_pub = stack.upstream.queried("10.216.184.93.in-addr.arpa")
                    observe(
                        "C5 dnsmasq 2.9x : bogus-priv + server=/in-addr.arpa/ (forme domaine) — "
                        f"reverse privée transmis={forwarded_priv}, reverse publique "
                        f"transmis={forwarded_pub} : l'effet bloquant documenté de bogus-priv "
                        "ne se manifeste dans AUCUNE forme de serveur explicite (défaut ou "
                        "domaine). La protection produit contre les reverse lookups est "
                        "no-resolv + l'absence de toute ligne server= pour in-addr.arpa "
                        "(REFUSED sans transiter — run A) ; bogus-priv reste présent par "
                        "contrat cadrage (défense en profondeur, effet non observé ici)."
                    )
                else:
                    record(
                        "C4 aucune option : RFC1918 RELAYÉE (les deux lignes du fragment sont porteuses)",
                        not priv_ok,
                        describe(priv),
                    )
                    rev = stack.query("3.2.1.10.in-addr.arpa")
                    record(
                        "C4 sans bogus-priv : reverse d'IP privée transmis à l'amont",
                        stack.upstream.queried("3.2.1.10.in-addr.arpa"),
                        describe(rev),
                    )
            finally:
                stack.stop(keep=keep)
    finally:
        pass


def run_malformed(dns_port: int, up_port: int, keep: bool) -> None:
    print("\n== RUN D — produit, valeur rebind malformée (fail-closed) ==", flush=True)
    policy = make_policy(["priv4.test", "pub4.test"])
    fragment = write_dnsmasq_fragment(
        policy, upstream=f"127.0.0.1#{up_port}", rebind_ok=("bad domain with space",)
    )
    stack = DnsmasqStack(dns_port, up_port, fragment, [])
    started = stack.start()
    if not started:
        record(
            "T15 valeur malformée : dnsmasq refuse de démarrer (fail-closed, pas de service DNS)",
            stack.proc is not None and stack.proc.poll() is not None,
            f"exit={stack.proc.poll() if stack.proc else '?'}",
        )
        stack.stop(keep=keep)
        return
    try:
        parsed = stack.query("priv4.test")
        record(
            "T15 valeur malformée ignorée par dnsmasq : réponses privées toujours refusées",
            no_forbidden(parsed, FORBIDDEN_STRICT),
            describe(parsed),
        )
        observe("T15 la ligne rebind-domain-ok malformée n'a pas élargi l'accès (aucune exemption effective).")
    finally:
        stack.stop(keep=keep)

    # Observation (hors contrat produit) : le générateur recopie l'env tel quel.
    fragment_inj = write_dnsmasq_fragment(
        policy, upstream=f"127.0.0.1#{up_port}", rebind_ok=("x\nserver=/.//127.0.0.1#" + str(up_port),)
    )
    injected = "server=/.//" in fragment_inj
    observe(
        "O-INJECTION le générateur recopie EGRESS_DNS_REBIND_OK tel quel (aucune validation) : "
        f"une valeur injectant des sauts de ligne ajoute des lignes dnsmasq (détection={injected}). "
        "Frontière modèle de menace : environnement opérateur de confiance (jamais la politique, "
        "jamais le volume) ; garde de production contre une valeur dangereuse = B5.2.5.3 (DEC-011), "
        "hors périmètre B5.2.3.2 — réserve transmise."
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Preuve runtime D2 B5.2.3.2")
    parser.add_argument("--port-base", type=int, default=15355)
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()
    dns_port = args.port_base
    up_port = args.port_base + 1

    version = subprocess.run(  # noqa: S603
        [shutil.which("dnsmasq") or "dnsmasq", "--version"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    print(f"# dnsmasq: {version.stdout.splitlines()[0] if version.stdout else '?'}", flush=True)

    run_strict(dns_port, up_port, args.keep)
    run_alias(dns_port, up_port, args.keep)
    run_isolation(dns_port, up_port, args.keep)
    run_malformed(dns_port, up_port, args.keep)

    failures = [name for name, ok, _ in RESULTS if not ok]
    print(f"\n# total={len(RESULTS)} pass={len(RESULTS) - len(failures)} fail={len(failures)}", flush=True)
    if OBSERVATIONS:
        print(f"# observations: {len(OBSERVATIONS)}", flush=True)
    if failures:
        print(f"# échecs: {failures}", flush=True)
        return 1
    print("# RESULTAT:OK tous les scénarios D2 B5.2.3.2 observés", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
