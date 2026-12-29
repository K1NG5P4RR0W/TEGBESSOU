# ruff: noqa: S603, S607, S311, S112, E501
# S603/S607 : argv fixes et contrôlés (dnsmasq résolu par which, aucun input
#   non fiable) ; S311 : l'identifiant de requête DNS n'a pas d'exigence
#   cryptographique (anti-forgerie hors menace, amont factice local) ;
#   S112 : le faux amont ignore volontairement les paquets malformés ;
#   E501 : lignes de trace volontairement mono-ligne (lecture mécanique).
"""Preuve runtime B5.2.3.1 — comportement RÉEL de dnsmasq sur les chaînes DNS.

Exécute un dnsmasq réel (le binaire du sas quand lancé dans le conteneur
egress-gateway) avec :
- une conf mimant ``egress-gateway/dnsmasq-dynamic.conf`` (``no-resolv``,
  ``no-negcache``, ``conf-dir``, pas de serveur par défaut — écoute
  127.0.0.1 pour l'isolement du test, écart documenté par rapport à
  ``0.0.0.0`` + ``bind-interfaces``) ;
- un fragment généré par le VRAI ``write_dnsmasq_fragment`` (code produit) ;
- un amont DNS factice contrôlé (UDP, règles par nom de requête) qui
  journalise chaque requête reçue — preuve que dnsmasq n'interroge l'amont
  que pour les noms appariés à une ligne ``server=/``.

Deux modes de réponse amont sont éprouvés (le mode « chaîne complète » est
celui d'un résolveur récursif réel, ce que l'amont de production 9.9.9.9
est ; le mode « CNAME seul » simule un serveur autoritaire) :
- chaîne complète : CNAME + adresse dans une seule réponse ;
- CNAME seul : la chaîne doit être suivie par le client (stub) — la sonde
  simule ce suivi borné (MAX_HOPS) et observe le traitement de chaque saut.

Adresses IP : plages PUBLIQUES arbitraires (jamais dialisées — simples
littéraux dans des réponses DNS factices sur un dnsmasq isolé en
127.0.0.1). Les plages de documentation (192.0.2.0/24, 203.0.113.0/24,
2001:db8::/32 …) sont volontairement évitées : ``bogus-priv`` les traite
aussi comme non routables et brouillerait la preuve (leur traitement est
le périmètre de B5.2.3.2, pas de celui-ci).

Scénarios (cadrage DEC-012 §6 B5.2.3.1) : S1/S2 noms A et B autorisés
résoutent ; S3 hors politique REFUSED sans interpellation de l'amont ;
parité AAAA ; S5 chaîne CNAME entièrement autorisée (complète) résout ;
S6 chaîne complète vers cible hors politique — le contrat exige qu'aucune
adresse hors politique ne soit remise ; S7/S8 CNAME seul vers cible
autorisée / hors politique ; S9 CNAME circulaire borné ; S10/S11 santé
dnsmasq et observations de cache documentées.

Ce script ne dépend d'aucune bibliothèque externe. Usage :
    python3 dns_cname_probe_b5231.py [--port-base N] [--keep]
Code de sortie 0 iff tous les scénarios attendus sont observés.
"""

from __future__ import annotations

import argparse
import datetime as dt
import random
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

from app.security.egress_policy import EgressPolicy, PolicyMetadata, PolicyStatus  # noqa: E402
from app.security.egress_watcher import write_dnsmasq_fragment  # noqa: E402

A_RECORD = 1
CNAME_RECORD = 5
AAAA_RECORD = 28
MAX_HOPS = 8
RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}

POLICY_A = [
    "chain-full-ok.test",
    "chain-full-bad.test",
    "chain-ok.test",
    "target.test",
    "chain-bad.test",
    "loop-a.test",
    "loop-b.test",
]
POLICY_B = ["osint-b.test"]
IP_TARGET_A = "93.184.216.10"
IP_TARGET_AAAA = "2606:2800:220::1"
IP_OSINT_A = "93.184.216.30"
IP_OUTSIDE_A = "93.184.216.20"
UPSTREAM_RULES: dict[str, list[tuple[str, str]]] = {
    # Chaînes complètes (comportement d'un résolveur récursif réel).
    "chain-full-ok.test": [("cname", "target.test"), ("a", IP_TARGET_A)],
    "chain-full-bad.test": [("cname", "outside.test"), ("a", IP_OUTSIDE_A)],
    # CNAME seuls (comportement d'un serveur autoritaire) : la chaîne est
    # suivie par le client, chaque saut repassant par l'appariement dnsmasq.
    "chain-ok.test": [("cname", "target.test")],
    "chain-bad.test": [("cname", "outside.test")],
    "loop-a.test": [("cname", "loop-b.test")],
    "loop-b.test": [("cname", "loop-a.test")],
    # Noms simples.
    "target.test": [("a", IP_TARGET_A), ("aaaa", IP_TARGET_AAAA)],
    "osint-b.test": [("a", IP_OSINT_A)],
    # Jamais interrogé par dnsmasq si le filtrage par saut tient : la règle
    # existe seulement pour prouver qu'aucune requête directe ne l'atteint.
    "outside.test": [("a", IP_OUTSIDE_A)],
}

RESULTS: list[tuple[str, bool, str]] = []
OBSERVATIONS: list[str] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}", flush=True)


def observe(text: str) -> None:
    OBSERVATIONS.append(text)
    print(f"[OBS] {text}", flush=True)


# --------------------------------------------------------------- codec DNS


def encode_name(name: str) -> bytes:
    parts = [p for p in name.rstrip(".").split(".") if p]
    out = b"".join(bytes([len(p)]) + p.encode("ascii") for p in parts)
    return out + b"\x00"


def read_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    next_offset = offset
    jumped = False
    hops = 0
    while True:
        if offset >= len(data):
            raise ValueError("nom DNS tronqué")
        length = data[offset]
        if length == 0:
            offset += 1
            if not jumped:
                next_offset = offset
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("pointeur DNS tronqué")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                next_offset = offset + 2
            jumped = True
            hops += 1
            if hops > 10:
                raise ValueError("boucle de compression DNS")
            offset = pointer
            continue
        if offset + 1 + length > len(data):
            raise ValueError("label DNS tronqué")
        labels.append(data[offset + 1 : offset + 1 + length].decode("ascii", errors="replace"))
        offset += 1 + length
        if not jumped:
            next_offset = offset
    return ".".join(labels), next_offset


def build_query(qname: str, qtype: int) -> tuple[int, bytes]:
    qid = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    return qid, header + encode_name(qname) + struct.pack("!HH", qtype, 1)


def parse_response(data: bytes, qid: int) -> dict:
    if len(data) < 12:
        raise ValueError("réponse DNS courte")
    rid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    if rid != qid:
        raise ValueError("id de réponse incohérent")
    offset = 12
    for _ in range(qd):
        _, offset = read_name(data, offset)
        offset += 4
    answers: list[dict] = []
    for _ in range(an):
        name, offset = read_name(data, offset)
        if offset + 10 > len(data):
            raise ValueError("en-tête de réponse tronqué")
        rtype, _rclass, ttl, rdlen = struct.unpack("!HHIH", data[offset : offset + 10])
        offset += 10
        if offset + rdlen > len(data):
            raise ValueError("rdata tronquée")
        answers.append({"name": name, "type": rtype, "ttl": ttl, "offset": offset, "rdlen": rdlen})
        offset += rdlen
    return {"rcode": flags & 0x0F, "answers": answers, "_data": data}


def answer_value(answer: dict, data: bytes) -> str:
    rtype = answer["type"]
    raw = data[answer["offset"] : answer["offset"] + answer["rdlen"]]
    if rtype == A_RECORD and answer["rdlen"] == 4:
        return socket.inet_ntoa(raw)
    if rtype == AAAA_RECORD and answer["rdlen"] == 16:
        return socket.inet_ntop(socket.AF_INET6, raw)
    if rtype == CNAME_RECORD:
        return read_name(data, answer["offset"])[0]
    return f"<type={rtype} len={answer['rdlen']}>"


def ips_of(parsed: dict | None, rtype: int) -> list[str]:
    if parsed is None:
        return []
    return [answer_value(a, parsed["_data"]) for a in parsed["answers"] if a["type"] == rtype]


def cnames_of(parsed: dict | None) -> list[str]:
    if parsed is None:
        return []
    return [answer_value(a, parsed["_data"]) for a in parsed["answers"] if a["type"] == CNAME_RECORD]


def describe(parsed: dict | None) -> str:
    if parsed is None:
        return "(pas de réponse — timeout)"
    parts = [RCODE_NAMES.get(parsed["rcode"], str(parsed["rcode"]))]
    for answer in parsed["answers"]:
        parts.append(
            f"{answer['name']} type={answer['type']} -> {answer_value(answer, parsed['_data'])}"
        )
    return " | ".join(parts)


# ------------------------------------------------------------- amont factice


class FakeUpstream:
    """Serveur DNS UDP contrôlé : répond selon UPSTREAM_RULES, journalise tout."""

    def __init__(self, port: int) -> None:
        self.queries: list[tuple[str, int]] = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", port))
        self._sock.settimeout(0.5)
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _build(self, qid: int, qname: str, qtype: int) -> bytes:
        rules = UPSTREAM_RULES.get(qname.lower(), [])
        if not rules:
            header = struct.pack("!HHHHHH", qid, 0x8183, 1, 0, 0, 0)
            return header + encode_name(qname) + struct.pack("!HH", qtype, 1)
        answers = b""
        ancount = 0
        for kind, value in rules:
            if kind == "a" and qtype == A_RECORD:
                rdata = socket.inet_aton(value)
                rtype = A_RECORD
            elif kind == "aaaa" and qtype == AAAA_RECORD:
                rdata = socket.inet_pton(socket.AF_INET6, value)
                rtype = AAAA_RECORD
            elif kind == "cname":
                rdata = encode_name(value)
                rtype = CNAME_RECORD
            else:
                continue
            answers += encode_name(qname) + struct.pack("!HHIH", rtype, 1, 30, len(rdata)) + rdata
            ancount += 1
        header = struct.pack("!HHHHHH", qid, 0x8180, 1, ancount, 0, 0)
        return header + encode_name(qname) + struct.pack("!HH", qtype, 1) + answers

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
                qname, offset = read_name(data, 12)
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

    def names_queried(self) -> list[str]:
        return sorted({name for name, _ in self.queries})


# ------------------------------------------------------------ client dnsmasq


def dns_query(
    port: int, qname: str, qtype: int, timeout: float = 2.0, attempts: int = 3
) -> dict | None:
    qid, packet = build_query(qname, qtype)
    last_error: Exception | None = None
    for _ in range(attempts):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(packet, ("127.0.0.1", port))
                data, _ = sock.recvfrom(4096)
            return parse_response(data, qid)
        except (OSError, ValueError, struct.error) as exc:
            last_error = exc
            time.sleep(0.2)
    print(f"  (dns_query {qname} type={qtype} : {last_error})", flush=True)
    return None


def resolve_like_stub(port: int, qname: str, qtype: int) -> dict:
    """Résolution style resolveur stub : suit les CNAME (borné MAX_HOPS).

    Retourne {"final", "hops": [(qname, parsed)], "refused_at", "exhausted"} —
    la trace des sauts est la preuve du traitement par saut (chaque requête
    repasse par l'appariement server= de dnsmasq).
    """
    trace: list[tuple[str, dict | None]] = []
    current = qname
    refused_at: str | None = None
    for _ in range(MAX_HOPS):
        parsed = dns_query(port, current, qtype)
        trace.append((current, parsed))
        if parsed is None:
            return {"final": None, "hops": trace, "refused_at": refused_at, "exhausted": True}
        if parsed["rcode"] == 5:
            refused_at = current
            return {"final": None, "hops": trace, "refused_at": refused_at, "exhausted": False}
        if parsed["rcode"] != 0:
            return {"final": parsed, "hops": trace, "refused_at": refused_at, "exhausted": False}
        targets = cnames_of(parsed)
        if targets:
            current = targets[0]
            continue
        return {"final": parsed, "hops": trace, "refused_at": refused_at, "exhausted": False}
    return {"final": None, "hops": trace, "refused_at": refused_at, "exhausted": True}


def trace_text(result: dict) -> str:
    parts = [f"{name}=>{describe(parsed)}" for name, parsed in result["hops"]]
    if result["refused_at"]:
        parts.append(f"REFUSED_AT={result['refused_at']}")
    if result["exhausted"]:
        parts.append("EXHAUSTED")
    return " ; ".join(parts)


def any_ip_in(result: dict, rtype: int) -> list[str]:
    found: list[str] = []
    for _, parsed in result["hops"]:
        found.extend(ips_of(parsed, rtype))
    return found


# ---------------------------------------------------------------- orchestration


def make_test_policy() -> EgressPolicy:
    now = dt.datetime.now(tz=dt.UTC)
    return EgressPolicy(
        policy_id=uuid.uuid4(),
        engagement_id=uuid.uuid4(),
        policy_version=1,
        created_at=now,
        expires_at=now + dt.timedelta(hours=1),
        status=PolicyStatus.ACTIVE,
        allowlist_a=list(POLICY_A),
        allowlist_b=list(POLICY_B),
        metadata=PolicyMetadata(generator="b5231-dns-probe:v1"),
        provenance="b5231-dns-probe:v1",
        scope_hash="0" * 64,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Preuve runtime dnsmasq B5.2.3.1")
    parser.add_argument("--port-base", type=int, default=15353)
    parser.add_argument("--keep", action="store_true", help="conserver le répertoire de travail")
    args = parser.parse_args()
    dns_port = args.port_base
    up_port = args.port_base + 1

    dnsmasq_path = shutil.which("dnsmasq")
    if dnsmasq_path is None:
        print("RESULTAT:FAIL dnsmasq introuvable dans PATH", flush=True)
        return 1
    version = subprocess.run(  # noqa: S603
        [dnsmasq_path, "--version"], capture_output=True, text=True, timeout=10, check=False
    )
    print(f"# dnsmasq: {version.stdout.splitlines()[0] if version.stdout else '?'}", flush=True)

    workdir = Path(tempfile.mkdtemp(prefix="dns-b5231-"))
    conf_dir = workdir / "conf-dir"
    conf_dir.mkdir()
    upstream = FakeUpstream(up_port)
    upstream.start()

    proc: subprocess.Popen[bytes] | None = None
    log_file = None
    try:
        policy = make_test_policy()
        fragment = write_dnsmasq_fragment(policy, upstream=f"127.0.0.1#{up_port}")
        (conf_dir / "egress.conf").write_text(fragment, encoding="utf-8")
        print("# fragment généré (write_dnsmasq_fragment, code produit) :", flush=True)
        for line in fragment.splitlines():
            print(f"#   {line}", flush=True)

        conf_path = workdir / "dnsmasq-test.conf"
        conf_path.write_text(
            "\n".join(
                [
                    "no-resolv",
                    f"conf-dir={conf_dir}",
                    f"port={dns_port}",
                    "listen-address=127.0.0.1",
                    "no-negcache",
                    "no-daemon",
                    f"pid-file={workdir / 'dnsmasq.pid'}",
                    "log-queries",
                    f"log-facility={workdir / 'dnsmasq.log'}",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        log_file = open(workdir / "dnsmasq-stderr.log", "wb")  # noqa: SIM115
        proc = subprocess.Popen(  # noqa: S603
            [dnsmasq_path, "-C", str(conf_path)], stdout=log_file, stderr=log_file
        )

        deadline = time.time() + 10
        ready = False
        while time.time() < deadline:
            if dns_query(dns_port, "warmup.example", A_RECORD, timeout=1.0, attempts=1):
                ready = True
                break
            if proc.poll() is not None:
                break
            time.sleep(0.3)
        if not ready:
            record("dnsmasq de test démarré", False, f"exit={proc.poll()}")
            return 1
        record("dnsmasq de test démarré (no-resolv + conf-dir fragment)", True)

        # --- S1/S2 : noms autorisés A et B, requête directe simple ---------
        parsed = dns_query(dns_port, "target.test", A_RECORD)
        record(
            "S1 nom autorisé (A) résout",
            parsed is not None and parsed["rcode"] == 0 and ips_of(parsed, A_RECORD) == [IP_TARGET_A],
            describe(parsed),
        )
        parsed = dns_query(dns_port, "osint-b.test", A_RECORD)
        record(
            "S2 nom présent en B (OSINT) résout",
            parsed is not None and parsed["rcode"] == 0 and ips_of(parsed, A_RECORD) == [IP_OSINT_A],
            describe(parsed),
        )

        # --- S3 : hors politique REFUSED, amont jamais interrogé -----------
        parsed = dns_query(dns_port, "blocked.example.org", A_RECORD)
        record(
            "S3 nom hors A∪B refusé (REFUSED)",
            parsed is not None and parsed["rcode"] == 5,
            describe(parsed),
        )
        parsed = dns_query(dns_port, "direct-out.test", A_RECORD)
        record(
            "S3b nom jamais vu hors politique : REFUSED (pas de repli amont)",
            parsed is not None and parsed["rcode"] == 5,
            describe(parsed),
        )
        record(
            "S3c amont jamais interrogé pour un nom hors politique",
            not upstream.queried("blocked.example.org") and not upstream.queried("direct-out.test"),
            f"queries={upstream.names_queried()}",
        )

        # --- parité AAAA ----------------------------------------------------
        parsed = dns_query(dns_port, "target.test", AAAA_RECORD)
        record(
            "S4 parité AAAA autorisé transféré (résout IPv6)",
            parsed is not None and parsed["rcode"] == 0 and ips_of(parsed, AAAA_RECORD) == [IP_TARGET_AAAA],
            describe(parsed),
        )
        parsed = dns_query(dns_port, "blocked.example.org", AAAA_RECORD)
        record(
            "S4b parité AAAA hors politique refusé (REFUSED)",
            parsed is not None and parsed["rcode"] == 5,
            describe(parsed),
        )

        # --- S5 : chaîne complète (amont récursif réel) vers cible autorisée -
        parsed = dns_query(dns_port, "chain-full-ok.test", A_RECORD)
        record(
            "S5 chaîne CNAME entièrement autorisée (complète) résout",
            parsed is not None
            and parsed["rcode"] == 0
            and ips_of(parsed, A_RECORD) == [IP_TARGET_A]
            and "target.test" in cnames_of(parsed),
            describe(parsed),
        )

        # --- S6 : chaîne complète vers cible HORS politique ------------------
        # Contrat : aucune adresse hors politique ne doit être remise au
        # client, quel que soit le contenu que l'amont renvoie pour un nom
        # autorisé. Ce scénario éprouve la frontière réelle du mécanisme.
        parsed = dns_query(dns_port, "chain-full-bad.test", A_RECORD)
        leaked = ips_of(parsed, A_RECORD)
        record(
            "S6 chaîne complète vers hors politique : aucune adresse hors politique remise",
            parsed is not None and IP_OUTSIDE_A not in leaked,
            describe(parsed),
        )
        if parsed is not None and IP_OUTSIDE_A in leaked:
            observe(
                "S6 FUITE CONFIRMÉE : dnsmasq relaie l'adresse d'une cible hors "
                "politique portée par la réponse d'un nom autorisé (chaîne complète "
                "fournie par l'amont) — le mécanisme fragment/server= ne filtre pas "
                "les enregistrements de réponse par nom propriétaire."
            )

        # --- S7 : CNAME seul vers cible autorisée (suivi stub) ---------------
        result = resolve_like_stub(dns_port, "chain-ok.test", A_RECORD)
        first = result["hops"][0][1] if result["hops"] else None
        record(
            "S7 CNAME seul : 1re réponse = CNAME sans adresse (chaîne non complétée par dnsmasq)",
            first is not None and first["rcode"] == 0 and ips_of(first, A_RECORD) == [] and "target.test" in cnames_of(first),
            trace_text(result),
        )
        record(
            "S7b suivi stub borné : aucune adresse hors politique sur toute la chaîne",
            not any_ip_in(result, A_RECORD) or all(ip == IP_TARGET_A for ip in any_ip_in(result, A_RECORD)),
            trace_text(result),
        )
        observe(f"S7 observation chaîne CNAME seul autorisée: {trace_text(result)}")

        # --- S8 : CNAME seul vers cible HORS politique ------------------------
        result = resolve_like_stub(dns_port, "chain-bad.test", A_RECORD)
        first = result["hops"][0][1] if result["hops"] else None
        record(
            "S8 CNAME seul vers hors politique : aucune adresse sur la chaîne",
            first is not None and not any_ip_in(result, A_RECORD),
            trace_text(result),
        )
        record(
            "S8b amont JAMAIS interrogé directement pour la cible hors politique",
            not upstream.queried("outside.test"),
            f"queries={upstream.names_queried()}",
        )
        observe(f"S8 observation chaîne CNAME seul hors politique: {trace_text(result)}")

        # --- S9 : CNAME circulaire --------------------------------------------
        # Property de sécurité : terminaison bornée et aucune adresse remise —
        # que la boucle s'achève en NODATA/REFUSED (dnsmasq la brise) ou en
        # épuisement du suivi borné (MAX_HOPS). Le mécanisme exact de rupture
        # est observé, pas supposé.
        result = resolve_like_stub(dns_port, "loop-a.test", A_RECORD)
        final = result["final"]
        bounded = result["exhausted"] or (
            final is not None
            and (final["rcode"] in (2, 3, 5) or (final["rcode"] == 0 and not ips_of(final, A_RECORD)))
        )
        record(
            "S9 CNAME circulaire : échec borné, aucune résolution",
            bounded and not any_ip_in(result, A_RECORD),
            trace_text(result),
        )
        record("S9b dnsmasq vivant après la boucle", proc.poll() is None, f"exit={proc.poll()}")

        # --- S10 : cible hors politique déjà vue en CNAME, requête directe ----
        parsed = dns_query(dns_port, "outside.test", A_RECORD)
        if parsed is not None and parsed["rcode"] == 0 and not ips_of(parsed, A_RECORD):
            observe(
                "S10 la cible hors politique déjà vue en CNAME reçoit NOERROR/NODATA "
                "(cache dnsmasq) plutôt que REFUSED — aucune adresse remise, mais "
                "l'écart de rcode avec le contrat « REFUSED » est documenté."
            )
        else:
            record(
                "S10 cible hors politique (vue en CNAME) : REFUSED",
                parsed is not None and parsed["rcode"] == 5,
                describe(parsed),
            )

        record("S11 dnsmasq vivant à l'issue des sondes", proc.poll() is None, f"exit={proc.poll()}")
        print(f"# journal amont complet: {sorted(upstream.queries)}", flush=True)
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if log_file is not None:
            log_file.close()
        upstream.stop()
        if args.keep:
            print(f"# répertoire de travail conservé: {workdir}", flush=True)
        else:
            shutil.rmtree(workdir, ignore_errors=True)

    failures = [name for name, ok, _ in RESULTS if not ok]
    print(f"\n# total={len(RESULTS)} pass={len(RESULTS) - len(failures)} fail={len(failures)}", flush=True)
    if OBSERVATIONS:
        print(f"# observations: {len(OBSERVATIONS)}", flush=True)
    if failures:
        print(f"# échecs: {failures}", flush=True)
        return 1
    print("# RESULTAT:OK tous les scénarios dnsmasq B5.2.3.1 observés", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
