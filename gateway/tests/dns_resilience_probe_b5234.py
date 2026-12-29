# ruff: noqa: S603, S607, S311, S112, E501
# S603/S607 : argv fixes et contrôlés (dnsmasq résolu par which, aucun input
#   non fiable) ; S311 : identifiants DNS de requête sans exigence
#   cryptographique (amont factice local) ; S112 : le faux amont ignore
#   volontairement les paquets malformés ; E501 : traces mono-ligne.
"""Preuve runtime B5.2.3.4 — résilience dnsmasq et amont DNS.

Exécute un vrai dnsmasq isolé (127.0.0.1, amont UDP factice contrôlable) avec
les fragments produits par le VRAI ``write_dnsmasq_fragment`` et la conf
dynamique de production (``no-resolv``, ``no-negcache``, aucun serveur par
défaut).

Scénarios :
- validation stricte de l'amont (un seul littéral IPv4/IPv6 + port optionnel,
  injection refusée) ;
- panne de l'amont : une réponse en cache positif reste servie, un nom non
  mis en cache échoue fail-closed (SERVFAIL/timeout, jamais de réponse
  positive) ;
- reprise de l'amont sur le même port : le nom non caché résout à nouveau
  sans redémarrage de dnsmasq ;
- redémarrage dnsmasq sur nouveau fragment : ancien nom REFUSED, nouveau nom
  résout ; fragment deny refuse immédiatement.

Usage : python3 dns_resilience_probe_b5234.py [--keep]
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
from app.security.egress_watcher import (  # noqa: E402
    validate_dns_upstream,
    write_dnsmasq_fragment,
)

A_RECORD = 1
RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
IP_CACHED = "93.184.216.20"
IP_RECOVERY = "93.184.216.21"
IP_NEW = "93.184.216.22"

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


def ips_of(parsed: dict | None) -> list[str]:
    if parsed is None:
        return []
    result: list[str] = []
    for answer in parsed["answers"]:
        if answer["type"] == A_RECORD and answer["rdlen"] == 4:
            raw = parsed["_data"][answer["offset"] : answer["offset"] + 4]
            result.append(socket.inet_ntoa(raw))
    return result


def describe(parsed: dict | None) -> str:
    if parsed is None:
        return "(pas de réponse — timeout)"
    parts = [RCODE_NAMES.get(parsed["rcode"], str(parsed["rcode"]))]
    parts.extend(ips_of(parsed))
    return " | ".join(parts)


# ------------------------------------------------------------- amont factice

RULES: dict[str, tuple[str, int]] = {}


class FakeUpstream:
    def __init__(self, port: int = 0) -> None:
        self.port = port
        self.queries: list[str] = []
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._stop.clear()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", self.port))
        self.port = sock.getsockname()[1]
        sock.settimeout(0.2)
        self._sock = sock
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def reset_queries(self) -> None:
        self.queries.clear()

    def count(self, qname: str) -> int:
        return sum(1 for name in self.queries if name == qname)

    def _build(self, qid: int, qname: str, qtype: int) -> bytes:
        rule = RULES.get(qname.lower())
        if rule is None or qtype != A_RECORD:
            header = struct.pack("!HHHHHH", qid, 0x8183, 1, 0, 0, 0)
            return header + encode_name(qname) + struct.pack("!HH", qtype, 1)
        ip, ttl = rule
        rdata = socket.inet_aton(ip)
        answer = encode_name(qname) + struct.pack("!HHIH", A_RECORD, 1, ttl, len(rdata)) + rdata
        header = struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0)
        return header + encode_name(qname) + struct.pack("!HH", qtype, 1) + answer

    def _serve(self) -> None:
        assert self._sock is not None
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
                self.queries.append(qname.lower())
                self._sock.sendto(self._build(qid, qname, qtype), addr)
            except Exception:
                continue

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
        if self._sock is not None:
            self._sock.close()
        self._sock = None
        self._thread = None


# ------------------------------------------------------------ client dnsmasq


def dns_query(port: int, qname: str, timeout: float = 2.0) -> dict | None:
    qid, packet = build_query(qname, A_RECORD)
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
    def __init__(self, workdir: Path) -> None:
        self.root = workdir
        self.conf_dir = workdir / "conf-dir"
        self.conf_dir.mkdir(parents=True, exist_ok=True)
        self.port = free_udp_port()
        self.conf_path = workdir / "dnsmasq-test.conf"
        self.log = open(workdir / "dnsmasq.log", "ab")  # noqa: SIM115
        self.proc: subprocess.Popen[bytes] | None = None
        self.conf_path.write_text(
            "\n".join(
                [
                    "no-resolv",
                    f"conf-dir={self.conf_dir}",
                    f"port={self.port}",
                    "listen-address=127.0.0.1",
                    "no-hosts",
                    "no-negcache",
                    "no-daemon",
                    f"pid-file={self.root / 'dnsmasq.pid'}",
                    "log-queries",
                    f"log-facility={self.root / 'dnsmasq-query.log'}",
                    "",
                ]
            ),
            encoding="utf-8",
        )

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
            if dns_query(self.port, "readiness.invalid", timeout=0.2) is not None:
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


def make_fragment(names: list[str], upstream: str) -> str:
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
        metadata=PolicyMetadata(generator="b5234-dns-probe:v1"),
        provenance="b5234-dns-probe:v1",
        scope_hash="0" * 64,
    )
    return write_dnsmasq_fragment(policy, upstream=upstream, rebind_ok=())


def main() -> int:
    parser = argparse.ArgumentParser(description="Preuve runtime résilience dnsmasq B5.2.3.4")
    parser.add_argument("--keep", action="store_true", help="conserver le répertoire de travail")
    args = parser.parse_args()

    dynamic_conf = (
        Path(__file__).resolve().parents[2] / "egress-gateway" / "dnsmasq-dynamic.conf"
    ).read_text(encoding="utf-8")
    dynamic_lines = [line.strip() for line in dynamic_conf.splitlines()]
    record(
        "production dnsmasq-dynamic.conf : no-resolv + no-negcache + aucun serveur par défaut",
        "no-resolv" in dynamic_lines
        and "no-negcache" in dynamic_lines
        and not any(x.startswith("server=") for x in dynamic_lines),
    )

    valid = ["9.9.9.9", "127.0.0.11", "127.0.0.1#5353", "2001:db8::1", "2001:db8::1#5353"]
    invalid = ["", "resolver.example.com", "9.9.9.9/24", "9.9.9.9\nserver=/.//127.0.0.1", "9.9.9.9#0"]
    record(
        "validation amont : littéraux IPv4/IPv6 + port acceptés",
        all(validate_dns_upstream(v) == v for v in valid),
        f"valeurs={valid}",
    )
    rejected = 0
    for value in invalid:
        try:
            validate_dns_upstream(value)
        except ValueError:
            rejected += 1
    record(
        "validation amont : vide/hostname/injection/port invalide refusés",
        rejected == len(invalid),
        f"rejetes={rejected}/{len(invalid)}",
    )
    injection_fragment_rejected = False
    try:
        write_dnsmasq_fragment(
            EgressPolicy(
                policy_id=uuid.uuid4(),
                engagement_id=uuid.uuid4(),
                policy_version=1,
                created_at=dt.datetime.now(dt.UTC),
                expires_at=dt.datetime.now(dt.UTC) + dt.timedelta(hours=1),
                status=PolicyStatus.ACTIVE,
                allowlist_a=["target.test"],
                allowlist_b=[],
                metadata=PolicyMetadata(generator="b5234-dns-probe:v1"),
                provenance="b5234-dns-probe:v1",
                scope_hash="0" * 64,
            ),
            upstream="9.9.9.9\nserver=/.//127.0.0.1",
        )
    except ValueError:
        injection_fragment_rejected = True
    record("fragment actif : injection dnsmasq refusée avant écriture", injection_fragment_rejected)

    dnsmasq_bin = shutil.which("dnsmasq")
    if dnsmasq_bin is None:
        print("RESULTAT:FAIL dnsmasq introuvable dans PATH", flush=True)
        return 1
    version = subprocess.run(  # noqa: S603
        [dnsmasq_bin, "--version"], capture_output=True, text=True, timeout=10, check=False
    )
    print(f"# dnsmasq: {version.stdout.splitlines()[0] if version.stdout else '?'}", flush=True)

    workdir = Path(tempfile.mkdtemp(prefix="dns-b5234-"))
    upstream = FakeUpstream()
    upstream.start()
    dnsmasq: Dnsmasq | None = None
    try:
        RULES.clear()
        RULES.update(
            {
                "cached.test": (IP_CACHED, 120),
                "outage.test": (IP_CACHED, 120),
                "recovery.test": (IP_RECOVERY, 120),
                "new.test": (IP_NEW, 120),
            }
        )
        upstream_ref = f"127.0.0.1#{upstream.port}"
        fragment = make_fragment(
            ["cached.test", "outage.test", "recovery.test"], upstream_ref
        )
        dnsmasq = Dnsmasq(workdir)
        dnsmasq.set_fragment(fragment)
        started = dnsmasq.start()
        record("dnsmasq réel démarré avec le fragment produit", started)
        if not started:
            return finish()

        warm = dns_query(dnsmasq.port, "cached.test")
        record(
            "amont nominal : cached.test résout via l'amont contrôlé",
            ips_of(warm) == [IP_CACHED] and upstream.count("cached.test") == 1,
            f"{describe(warm)} | upstream={upstream.count('cached.test')}",
        )

        upstream.stop()
        cached_after_down = dns_query(dnsmasq.port, "cached.test", timeout=1.5)
        record(
            "panne amont : réponse positive déjà en cache toujours servie (TTL respecté)",
            ips_of(cached_after_down) == [IP_CACHED],
            describe(cached_after_down),
        )
        outage_reply = dns_query(dnsmasq.port, "outage.test", timeout=3.0)
        record(
            "panne amont : nom non caché échoue fail-closed (SERVFAIL/timeout, aucune IP)",
            outage_reply is None
            or (outage_reply["rcode"] != 0 and ips_of(outage_reply) == []),
            describe(outage_reply),
        )

        upstream.start()
        upstream.reset_queries()
        recovered = dns_query(dnsmasq.port, "recovery.test", timeout=3.0)
        record(
            "reprise amont sur le même port : le nom non caché résout sans redémarrage dnsmasq",
            ips_of(recovered) == [IP_RECOVERY] and upstream.count("recovery.test") == 1,
            f"{describe(recovered)} | upstream={upstream.count('recovery.test')}",
        )

        deny_fragment = write_dnsmasq_fragment(None, upstream=upstream_ref, rebind_ok=())
        record("redémarrage dnsmasq vers fragment deny", dnsmasq.restart(deny_fragment))
        upstream.reset_queries()
        denied = dns_query(dnsmasq.port, "cached.test")
        record(
            "deny après redémarrage : ancien nom REFUSED, zéro interrogation amont",
            denied is not None and denied["rcode"] == 5 and upstream.count("cached.test") == 0,
            f"{describe(denied)} | upstream={upstream.count('cached.test')}",
        )

        replacement = make_fragment(["new.test"], upstream_ref)
        record("redémarrage dnsmasq vers nouveau fragment", dnsmasq.restart(replacement))
        old_reply = dns_query(dnsmasq.port, "recovery.test")
        new_reply = dns_query(dnsmasq.port, "new.test")
        record(
            "remplacement : ancien nom REFUSED, nouveau nom résout",
            old_reply is not None
            and old_reply["rcode"] == 5
            and ips_of(new_reply) == [IP_NEW],
            f"old={describe(old_reply)} | new={describe(new_reply)}",
        )
    finally:
        if dnsmasq is not None:
            dnsmasq.stop()
        upstream.stop()
        if args.keep:
            print(f"# répertoire de travail conservé: {workdir}", flush=True)
        else:
            shutil.rmtree(workdir, ignore_errors=True)
    return finish()


def finish() -> int:
    failures = [name for name, ok, _ in RESULTS if not ok]
    print(f"\n# total={len(RESULTS)} pass={len(RESULTS) - len(failures)} fail={len(failures)}")
    if failures:
        print(f"# échecs: {failures}")
        return 1
    print("# RESULTAT:OK résilience dnsmasq et amont B5.2.3.4 vérifiée")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
