# ruff: noqa: S603, S607, S311, S112, E501
# S603/S607 : argv fixes et contrôlés (dnsmasq résolu par which, aucun input
#   non fiable) ; S311 : identifiants DNS de requête sans exigence
#   cryptographique (amont factice local) ; S112 : le faux amont ignore
#   volontairement les paquets malformés ; E501 : traces mono-ligne.
"""Preuve runtime B5.2.3.3 — cache dnsmasq réel, NODATA CNAME et redémarrage.

Exécute un vrai dnsmasq isolé (127.0.0.1, amont UDP factice) avec les
fragments produits par le VRAI ``write_dnsmasq_fragment`` et une conf
mimant ``egress-gateway/dnsmasq-dynamic.conf`` (``no-resolv``,
``no-negcache``, ``conf-dir``, pas de serveur par défaut).

Scénarios :
- Legacy (sans ``no-negcache``, reproduction R2) : une chaîne CNAME seule
  vers une cible autorisée met en cache un NODATA qui masque la résolution
  directe de la cible jusqu'au TTL ; une cible hors politique déjà vue en
  CNAME répond NODATA au lieu de REFUSED (S10).
- Production (``no-negcache``) : cache positif actif (2e requête sans
  amont) ; la contamination NODATA disparaît (cible directe résolue) ;
  cible hors politique REFUSED ; cache positif borné par TTL ; redémarrage
  dnsmasq (même fragment) vide le cache positif ; redémarrage vers deny
  refuse immédiatement même avec TTL long ; remplacement de fragment
  n'expose plus l'ancien nom et résout le nouveau.

Usage : python3 dns_cache_probe_b5233.py [--keep]
Code de sortie 0 si tous les constats attendus sont observés.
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
RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
IP_TARGET = "93.184.216.20"
IP_LONG = "93.184.216.30"
IP_OTHER = "93.184.216.31"
IP_OUTSIDE = "93.184.216.55"

RESULTS: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}", flush=True)


# --------------------------------------------------------------- codec DNS


def encode_name(name: str) -> bytes:
    parts = [p for p in name.rstrip(".").split(".") if p]
    return b"".join(bytes([len(p)]) + p.encode("ascii") for p in parts) + b"\x00"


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
    raw = data[answer["offset"] : answer["offset"] + answer["rdlen"]]
    if answer["type"] == A_RECORD and answer["rdlen"] == 4:
        return socket.inet_ntoa(raw)
    if answer["type"] == CNAME_RECORD:
        return read_name(data, answer["offset"])[0]
    return f"<type={answer['type']} len={answer['rdlen']}>"


def ips_of(parsed: dict | None) -> list[str]:
    if parsed is None:
        return []
    return [answer_value(a, parsed["_data"]) for a in parsed["answers"] if a["type"] == A_RECORD]


def cnames_of(parsed: dict | None) -> list[str]:
    if parsed is None:
        return []
    return [
        answer_value(a, parsed["_data"]) for a in parsed["answers"] if a["type"] == CNAME_RECORD
    ]


def describe(parsed: dict | None) -> str:
    if parsed is None:
        return "(pas de réponse — timeout)"
    parts = [RCODE_NAMES.get(parsed["rcode"], str(parsed["rcode"]))]
    for answer in parsed["answers"]:
        parts.append(
            f"{answer['name']} type={answer['type']} ttl={answer['ttl']} -> {answer_value(answer, parsed['_data'])}"
        )
    return " | ".join(parts)


# ------------------------------------------------------------- amont factice

RULES: dict[str, list[tuple[str, str, int]]] = {}


class FakeUpstream:
    def __init__(self) -> None:
        self.queries: list[tuple[str, int]] = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.settimeout(0.2)
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def reset_queries(self) -> None:
        self.queries.clear()

    def count(self, qname: str) -> int:
        return sum(1 for name, _ in self.queries if name == qname)

    def _build(self, qid: int, qname: str, qtype: int) -> bytes:
        rules = RULES.get(qname.lower(), [])
        if not rules:
            header = struct.pack("!HHHHHH", qid, 0x8183, 1, 0, 0, 0)
            return header + encode_name(qname) + struct.pack("!HH", qtype, 1)
        answers = b""
        ancount = 0
        for kind, value, ttl in rules:
            if kind == "a" and qtype == A_RECORD:
                rdata = socket.inet_aton(value)
                rtype = A_RECORD
            elif kind == "cname":
                rdata = encode_name(value)
                rtype = CNAME_RECORD
            else:
                continue
            answers += encode_name(qname) + struct.pack("!HHIH", rtype, 1, ttl, len(rdata)) + rdata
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


# ------------------------------------------------------------ client dnsmasq


def dns_query(port: int, qname: str, qtype: int = A_RECORD, timeout: float = 1.0) -> dict | None:
    qid, packet = build_query(qname, qtype)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, ("127.0.0.1", port))
            data, _ = sock.recvfrom(4096)
        return parse_response(data, qid)
    except (OSError, ValueError, struct.error):
        return None


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class Dnsmasq:
    def __init__(self, workdir: Path, up_port: int, no_negcache: bool) -> None:
        self.root = workdir
        self.conf_dir = workdir / "conf-dir"
        self.conf_dir.mkdir(parents=True, exist_ok=True)
        self.up_port = up_port
        self.no_negcache = no_negcache
        self.port = free_udp_port()
        self.conf_path = workdir / "dnsmasq-test.conf"
        self.log = open(workdir / "dnsmasq.log", "ab")  # noqa: SIM115
        self.proc: subprocess.Popen[bytes] | None = None
        self._write_conf()

    def _write_conf(self) -> None:
        lines = [
            "no-resolv",
            f"conf-dir={self.conf_dir}",
            f"port={self.port}",
            "listen-address=127.0.0.1",
            "no-hosts",
        ]
        if self.no_negcache:
            lines.append("no-negcache")
        lines.extend(
            [
                "no-daemon",
                f"pid-file={self.root / 'dnsmasq.pid'}",
                "log-queries",
                f"log-facility={self.root / 'dnsmasq-query.log'}",
                "",
            ]
        )
        self.conf_path.write_text("\n".join(lines), encoding="utf-8")

    def set_fragment(self, fragment: str) -> None:
        tmp = self.conf_dir / ".egress.tmp"
        tmp.write_text(fragment, encoding="utf-8")
        tmp.replace(self.conf_dir / "egress.conf")

    def start(self) -> bool:
        dnsmasq = shutil.which("dnsmasq")
        if dnsmasq is None:
            return False
        self.proc = subprocess.Popen(  # noqa: S603
            [dnsmasq, "-C", str(self.conf_path)], stdout=self.log, stderr=self.log
        )
        deadline = time.time() + 5
        while time.time() < deadline:
            if self.proc.poll() is not None:
                return False
            if dns_query(self.port, "readiness.invalid", timeout=0.15) is not None:
                return True
            time.sleep(0.05)
        return False

    def stop(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None
        self.log.close()

    def restart(self, fragment: str | None = None) -> bool:
        if fragment is not None:
            self.set_fragment(fragment)
        self.stop()
        self.log = open(self.root / "dnsmasq.log", "ab")  # noqa: SIM115
        return self.start()


def make_fragment(names: list[str], allowed_upstream: str) -> str:
    now = time.time()
    policy = EgressPolicy(
        policy_id=uuid.uuid4(),
        engagement_id=uuid.uuid4(),
        policy_version=1,
        created_at=dt.datetime.fromtimestamp(now, tz=dt.UTC),
        expires_at=dt.datetime.fromtimestamp(now + 3600, tz=dt.UTC),
        status=PolicyStatus.ACTIVE,
        allowlist_a=list(names),
        allowlist_b=[],
        metadata=PolicyMetadata(generator="b5233-dns-probe:v1"),
        provenance="b5233-dns-probe:v1",
        scope_hash="0" * 64,
    )
    return write_dnsmasq_fragment(policy, upstream=allowed_upstream, rebind_ok=())


def main() -> int:
    parser = argparse.ArgumentParser(description="Preuve runtime dnsmasq B5.2.3.3")
    parser.add_argument("--keep", action="store_true", help="conserver le répertoire de travail")
    args = parser.parse_args()

    dynamic_conf = (
        Path(__file__).resolve().parents[2] / "egress-gateway" / "dnsmasq-dynamic.conf"
    ).read_text(encoding="utf-8")
    dynamic_lines = [line.strip() for line in dynamic_conf.splitlines()]
    record(
        "production dnsmasq-dynamic.conf porte no-negcache (NODATA non mis en cache)",
        "no-negcache" in dynamic_lines,
        f"options={[x for x in dynamic_lines if x.startswith('no-')]}",
    )
    record(
        "production dnsmasq-dynamic.conf : aucun serveur par défaut (deny par défaut)",
        "no-resolv" in dynamic_lines and not any(x.startswith("server=") for x in dynamic_lines),
    )

    dnsmasq_bin = shutil.which("dnsmasq")
    if dnsmasq_bin is None:
        print("RESULTAT:FAIL dnsmasq introuvable dans PATH", flush=True)
        return 1
    version = subprocess.run(  # noqa: S603
        [dnsmasq_bin, "--version"], capture_output=True, text=True, timeout=10, check=False
    )
    print(f"# dnsmasq: {version.stdout.splitlines()[0] if version.stdout else '?'}", flush=True)

    workdir = Path(tempfile.mkdtemp(prefix="dns-b5233-"))
    upstream = FakeUpstream()
    upstream.start()

    def upstream_addr() -> str:
        return f"127.0.0.1#{upstream.port}"

    legacy: Dnsmasq | None = None
    prod: Dnsmasq | None = None
    try:
        # ================= LEGACY SANS no-negcache : reproduction R2 =========
        print("\n== LEGACY (sans no-negcache) : reproduction de la contamination ==", flush=True)
        RULES.clear()
        RULES.update(
            {
                "chain-legacy.test": [("cname", "target-legacy.test", 3)],
                "target-legacy.test": [("a", IP_TARGET, 3)],
                "chain-out-legacy.test": [("cname", "outside-legacy.test", 3)],
                "outside-legacy.test": [("a", IP_OUTSIDE, 3)],
            }
        )
        legacy_fragment = make_fragment(
            [
                "chain-legacy.test",
                "target-legacy.test",
                "chain-out-legacy.test",
            ],
            upstream_addr(),
        )
        legacy_workdir = workdir / "legacy"
        legacy_workdir.mkdir()
        legacy = Dnsmasq(legacy_workdir, upstream.port, no_negcache=False)
        legacy.set_fragment(legacy_fragment)
        record("legacy dnsmasq démarré (sans no-negcache)", legacy.start())

        upstream.reset_queries()
        chain_reply = dns_query(legacy.port, "chain-legacy.test")
        record(
            "legacy R2a chaîne CNAME seule : réponse CNAME sans A",
            chain_reply is not None
            and chain_reply["rcode"] == 0
            and cnames_of(chain_reply) == ["target-legacy.test"]
            and not ips_of(chain_reply),
            describe(chain_reply),
        )
        direct_contaminated = dns_query(legacy.port, "target-legacy.test")
        record(
            "legacy R2b cible autorisée directement : NODATA contaminé depuis le cache (zéro requête amont)",
            direct_contaminated is not None
            and direct_contaminated["rcode"] == 0
            and not ips_of(direct_contaminated)
            and upstream.count("target-legacy.test") == 0,
            f"{describe(direct_contaminated)} | upstream_target={upstream.count('target-legacy.test')}",
        )
        outside_chain = dns_query(legacy.port, "chain-out-legacy.test")
        outside_direct = dns_query(legacy.port, "outside-legacy.test")
        record(
            "legacy R3 cible hors politique vue en CNAME : NODATA au lieu de REFUSED (cache négatif)",
            outside_chain is not None
            and cnames_of(outside_chain) == ["outside-legacy.test"]
            and outside_direct is not None
            and outside_direct["rcode"] == 0
            and not ips_of(outside_direct)
            and upstream.count("outside-legacy.test") == 0,
            f"chain={describe(outside_chain)} | direct={describe(outside_direct)} | upstream_outside={upstream.count('outside-legacy.test')}",
        )
        time.sleep(3.8)
        after_ttl = dns_query(legacy.port, "target-legacy.test")
        record(
            "legacy R2c après expiration du TTL : la cible directe résout (cache négatif borné par TTL)",
            after_ttl is not None
            and after_ttl["rcode"] == 0
            and ips_of(after_ttl) == [IP_TARGET]
            and upstream.count("target-legacy.test") == 1,
            f"{describe(after_ttl)} | upstream_target={upstream.count('target-legacy.test')}",
        )
        legacy.stop()

        # ================= PRODUCTION AVEC no-negcache ========================
        print("\n== PRODUCTION (no-negcache) : cache positif, R2 corrigée, TTL ==", flush=True)
        RULES.clear()
        RULES.update(
            {
                "chain-prod.test": [("cname", "target-prod.test", 3)],
                "target-prod.test": [("a", IP_TARGET, 3)],
                "chain2-prod.test": [("cname", "target2-prod.test", 3)],
                "target2-prod.test": [("a", IP_TARGET, 3)],
                "chain-out-prod.test": [("cname", "outside-prod.test", 3)],
                "outside-prod.test": [("a", IP_OUTSIDE, 3)],
                "long-prod.test": [("a", IP_LONG, 120)],
                "other-prod.test": [("a", IP_OTHER, 120)],
            }
        )
        fragment_prod = make_fragment(
            [
                "chain-prod.test",
                "target-prod.test",
                "chain2-prod.test",
                "target2-prod.test",
                "chain-out-prod.test",
                "long-prod.test",
            ],
            upstream_addr(),
        )
        prod_workdir = workdir / "production"
        prod_workdir.mkdir()
        prod = Dnsmasq(prod_workdir, upstream.port, no_negcache=True)
        prod.set_fragment(fragment_prod)
        record("production dnsmasq démarré (no-negcache)", prod.start())

        upstream.reset_queries()
        first = dns_query(prod.port, "target-prod.test")
        second = dns_query(prod.port, "target-prod.test")
        record(
            "prod P1 cache positif actif (2e requête servie sans amont)",
            first is not None
            and ips_of(first) == [IP_TARGET]
            and second is not None
            and ips_of(second) == [IP_TARGET]
            and upstream.count("target-prod.test") == 1,
            f"first={describe(first)} | second={describe(second)} | upstream_target={upstream.count('target-prod.test')}",
        )

        upstream.reset_queries()
        chain_prod = dns_query(prod.port, "chain2-prod.test")
        direct_prod = dns_query(prod.port, "target2-prod.test")
        record(
            "prod P2 R2 corrigée : après CNAME seule, cible autorisée directe résout A",
            chain_prod is not None
            and cnames_of(chain_prod) == ["target2-prod.test"]
            and direct_prod is not None
            and direct_prod["rcode"] == 0
            and ips_of(direct_prod) == [IP_TARGET]
            and upstream.count("target2-prod.test") == 1,
            f"chain={describe(chain_prod)} | direct={describe(direct_prod)} | upstream_target={upstream.count('target2-prod.test')}",
        )

        upstream.reset_queries()
        chain_out = dns_query(prod.port, "chain-out-prod.test")
        outside_reply = dns_query(prod.port, "outside-prod.test")
        record(
            "prod P3 cible hors politique vue en CNAME : REFUSED, jamais interrogée",
            chain_out is not None
            and cnames_of(chain_out) == ["outside-prod.test"]
            and outside_reply is not None
            and outside_reply["rcode"] == 5
            and upstream.count("outside-prod.test") == 0,
            f"chain={describe(chain_out)} | direct={describe(outside_reply)} | upstream_outside={upstream.count('outside-prod.test')}",
        )

        upstream.reset_queries()
        first_target = dns_query(prod.port, "target-prod.test")
        upstream.reset_queries()
        time.sleep(3.8)
        after_ttl_prod = dns_query(prod.port, "target-prod.test")
        record(
            "prod P4 cache positif borné par TTL : après expiration, amont réinterrogé",
            first_target is not None
            and after_ttl_prod is not None
            and ips_of(after_ttl_prod) == [IP_TARGET]
            and upstream.count("target-prod.test") == 1,
            f"after_ttl={describe(after_ttl_prod)} | upstream_target={upstream.count('target-prod.test')}",
        )

        upstream.reset_queries()
        dns_query(prod.port, "long-prod.test")
        dns_query(prod.port, "long-prod.test")
        before_restart = upstream.count("long-prod.test")
        record(
            "prod P5a cible TTL long mise en cache (une requête amont pour deux appels)",
            before_restart == 1,
            f"upstream_long={before_restart}",
        )
        record("prod P5b redémarrage dnsmasq même fragment", prod.restart())
        after_restart = dns_query(prod.port, "long-prod.test")
        record(
            "prod P5c redémarrage dnsmasq vide le cache positif (amont réinterrogé avant TTL)",
            after_restart is not None
            and ips_of(after_restart) == [IP_LONG]
            and upstream.count("long-prod.test") == 2,
            f"{describe(after_restart)} | upstream_long={upstream.count('long-prod.test')}",
        )

        dns_query(prod.port, "long-prod.test")
        deny_fragment = write_dnsmasq_fragment(None, upstream=upstream_addr(), rebind_ok=())
        record("prod P6a redémarrage vers fragment deny", prod.restart(deny_fragment))
        upstream.reset_queries()
        after_deny = dns_query(prod.port, "long-prod.test")
        record(
            "prod P6b deny après redémarrage : REFUSED immédiat malgré TTL long, zéro amont",
            after_deny is not None
            and after_deny["rcode"] == 5
            and upstream.count("long-prod.test") == 0,
            f"{describe(after_deny)} | upstream_long={upstream.count('long-prod.test')}",
        )
        record(
            "prod P6c fragment deny sans ligne server=",
            "server=" not in deny_fragment,
            deny_fragment.replace("\n", " ; "),
        )

        replacement_fragment = make_fragment(["other-prod.test"], upstream_addr())
        record("prod P7a redémarrage vers fragment de remplacement", prod.restart(replacement_fragment))
        upstream.reset_queries()
        old_after_replace = dns_query(prod.port, "long-prod.test")
        new_after_replace = dns_query(prod.port, "other-prod.test")
        record(
            "prod P7b remplacement : ancien nom REFUSED, nouveau nom résout (aucun résidu)",
            old_after_replace is not None
            and old_after_replace["rcode"] == 5
            and new_after_replace is not None
            and ips_of(new_after_replace) == [IP_OTHER]
            and upstream.count("long-prod.test") == 0,
            f"old={describe(old_after_replace)} | new={describe(new_after_replace)}",
        )
        prod.stop()
    finally:
        if legacy is not None:
            legacy.stop()
        if prod is not None:
            prod.stop()
        upstream.stop()
        if args.keep:
            print(f"# répertoire de travail conservé: {workdir}", flush=True)
        else:
            shutil.rmtree(workdir, ignore_errors=True)

    failures = [name for name, ok, _ in RESULTS if not ok]
    print(f"\n# total={len(RESULTS)} pass={len(RESULTS) - len(failures)} fail={len(failures)}")
    if failures:
        print(f"# échecs: {failures}")
        return 1
    print("# RESULTAT:OK cache dnsmasq, R2 et redémarrage B5.2.3.3 vérifiés")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
