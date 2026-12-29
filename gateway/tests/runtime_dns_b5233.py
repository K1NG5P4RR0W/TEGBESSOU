# ruff: noqa: S603, S607, S108, E501
# S603/S607 : argv fixes et contrôlés ("docker", "compose", "python3"), aucun
#   input non fiable ; S108 : "/tmp/driver.py" est un chemin DANS le conteneur
#   gateway (destination de `docker compose cp`) ; E501 : lignes de sonde
#   mono-ligne (contrat du parseur RESULTAT/PROBE).
"""Scénario runtime B5.2.3.3 — cache DNS, révocation, expiration, fenêtres.

Sur la stack Docker live (egress-gateway reconstruit avec ``no-negcache`` et
le watcher transactionnel) :
- prévol deny + conf dnsmasq sans cache négatif ;
- activation mesurée (publication → première résolution A) et politique
  active : cache positif observé dans le journal dnsmasq, TTL résiduel lu
  depuis la réponse Worker, aucun nom hors politique résolu ;
- révocation publiée pendant le bail : fenêtre publication → REFUSED
  mesurée, PID dnsmasq changé (redémarrage = cache vidé), fragment deny,
  REFUSED malgré un TTL résiduel supérieur à la fenêtre ;
- expiration : politique à TTL court (driver ``hold-ttl``, bail maintenu),
  fenêtre expires_at → deny mesurée, fragment deny, mappe/active.json null,
  REFUSED sur A et hors politique, PID dnsmasq changé (cache vidé).

Pré-requis (voir egress-gateway/README.md) :
  image egress-gateway reconstruite et stack lancée avec
  EGRESS_DYNAMIC=1 EGRESS_WATCHER_ENABLED=1 EGRESS_DNS_UPSTREAM=127.0.0.11
  EGRESS_ENVIRONMENT=test (garde B5.2.5.3) \
  EGRESS_DNS_REBIND_OK=target.test,other.test (alias de test uniquement).

Usage (racine du dépôt) :
  python3 gateway/tests/runtime_dns_b5233.py
Code de sortie 0 iff toutes les vérifications attendues passent.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import time

REPO = pathlib.Path(__file__).resolve().parents[2]
DRIVER = REPO / "gateway" / "tests" / "e2e_b5219_driver.py"
DYNAMIC = REPO / "egress-gateway" / "dynamic"
FRAGMENT = "/etc/dnsmasq.d/egress.conf"
ACTIVE_STATE = "/etc/nginx/generated/active.json"
DNSMASQ_LOG = "/var/log/egress/dnsmasq.log"
DNSMASQ_DYNAMIC_CONF = "/etc/egress/dnsmasq-dynamic.conf"
ENG_A = "907a1cfa-1fa5-5a65-ae08-a090385c3dc1"
MARKER = DYNAMIC / ".activation-ok"

WORKER_DNS_PROBE = r"""
import socket, struct, sys
name, qtype = sys.argv[1], int(sys.argv[2])
qid = 0x4242
pkt = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
for label in name.split("."):
    pkt += bytes([len(label)]) + label.encode("ascii")
pkt += b"\x00" + struct.pack("!HH", qtype, 1)
last = None
for _ in range(2):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(5)
        s.sendto(pkt, ("10.90.0.2", 53))
        data, _addr = s.recvfrom(4096)
        s.close()
        last = data
        break
    except OSError:
        last = None
if last is None:
    print(f"PROBE {name} TIMEOUT")
    sys.exit(0)
flags = struct.unpack("!H", last[2:4])[0]
rcode = flags & 0xF
ancount = struct.unpack("!H", last[6:8])[0]
offset = 12
while True:
    length = last[offset]
    if length == 0:
        offset += 1
        break
    if length & 0xC0:
        offset += 2
        break
    offset += 1 + length
offset += 4
first = "-"
ttl = "-"
if ancount:
    length = last[offset]
    if length & 0xC0:
        offset += 2
    else:
        while last[offset] != 0:
            offset += 1 + last[offset]
        offset += 1
    rtype = struct.unpack("!H", last[offset:offset + 2])[0]
    ttl = struct.unpack("!I", last[offset + 4:offset + 8])[0]
    rdlen = struct.unpack("!H", last[offset + 8:offset + 10])[0]
    rdata = last[offset + 10:offset + 10 + rdlen]
    value = "?"
    if rtype == 1 and rdlen == 4:
        value = socket.inet_ntoa(rdata)
    elif rtype == 28 and rdlen == 16:
        value = socket.inet_ntop(socket.AF_INET6, rdata)
    elif rtype == 5:
        value = "cname"
    first = f"{rtype}:{value}"
print(f"PROBE {name} rcode={rcode} ancount={ancount} ttl={ttl} first={first}")
"""

RCODE_NAMES = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
RESULTS: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}", flush=True)


def compose(
    *args: str, input_text: str | None = None, timeout: int = 120
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", "compose", *args],
        cwd=REPO,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def dns_probe(name: str, qtype: int = 1) -> dict[str, str]:
    out = compose(
        "exec", "-T", "worker", "python3", "-", name, str(qtype),
        input_text=WORKER_DNS_PROBE, timeout=30,
    )
    line = (out.stdout or out.stderr or "").strip()
    line = line.splitlines()[-1] if line else f"ERREUR {out.returncode}"
    fields = {"raw": line}
    for token in line.split():
        if "=" in token:
            key, value = token.split("=", 1)
            fields[key] = value
    return fields


def dns_rcode(probe: dict[str, str]) -> int | None:
    value = probe.get("rcode")
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def dns_ttl(probe: dict[str, str]) -> int | None:
    value = probe.get("ttl")
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def has_answer(probe: dict[str, str]) -> bool:
    return probe.get("ancount", "0") not in ("0", "-", "TIMEOUT")


def fragment_server_lines() -> list[str]:
    out = compose("exec", "-T", "egress-gateway", "cat", FRAGMENT, timeout=30)
    return [line for line in (out.stdout or "").splitlines() if line.startswith("server=")]


def active_state() -> dict[str, object]:
    out = compose("exec", "-T", "egress-gateway", "cat", ACTIVE_STATE, timeout=30)
    try:
        return json.loads(out.stdout or "{}")
    except json.JSONDecodeError:
        return {}


def dnsmasq_pids() -> set[str]:
    out = compose("exec", "-T", "egress-gateway", "pgrep", "-x", "dnsmasq", timeout=30)
    return {line.strip() for line in (out.stdout or "").splitlines() if line.strip()}


def dnsmasq_log_tail(lines: int = 120) -> str:
    out = compose(
        "exec", "-T", "egress-gateway", "tail", "-n", str(lines), DNSMASQ_LOG, timeout=30
    )
    return out.stdout or ""


def dnsmasq_conf_text() -> str:
    out = compose("exec", "-T", "egress-gateway", "cat", DNSMASQ_DYNAMIC_CONF, timeout=30)
    return out.stdout or ""


def driver(*args: str, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    return compose(
        "exec", "-T", "-e", "PYTHONPATH=/app", "gateway",
        "python3", "/tmp/driver.py", *args, timeout=timeout,
    )


def driver_bg(*args: str) -> subprocess.Popen[str]:
    return subprocess.Popen(
        ["docker", "compose", "exec", "-T", "-e", "PYTHONPATH=/app", "gateway",
         "python3", "/tmp/driver.py", *args],
        cwd=REPO,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def read_until(proc: subprocess.Popen[str], needle: str, timeout: float = 120) -> str:
    assert proc.stdout is not None
    deadline = time.time() + timeout
    collected: list[str] = []
    while time.time() < deadline:
        line = proc.stdout.readline()
        if not line:
            if proc.poll() is not None:
                break
            time.sleep(0.2)
            continue
        collected.append(line)
        if needle in line or "RESULTAT:REFUSE" in line:
            break
    return "".join(collected).strip()


def wait_target_rcode(expected: int, timeout: float) -> tuple[bool, float, dict[str, str]]:
    start = time.monotonic()
    deadline = time.time() + timeout
    last = dns_probe("target.test")
    while time.time() < deadline:
        last = dns_probe("target.test")
        if dns_rcode(last) == expected:
            return True, time.monotonic() - start, last
        time.sleep(0.05)
    return False, time.monotonic() - start, last


def expect_refused(name: str, dns_name: str) -> None:
    probe = dns_probe(dns_name)
    record(name, dns_rcode(probe) == 5, f"({probe['raw']})")


def main() -> int:
    parser = argparse.ArgumentParser(description="Runtime DNS B5.2.3.3 (stack live)")
    parser.add_argument("--hold-seconds", type=int, default=12)
    parser.add_argument("--ttl-seconds", type=int, default=10)
    parser.add_argument("--ttl-hold-seconds", type=int, default=20)
    args = parser.parse_args()
    if args.ttl_hold_seconds <= args.ttl_seconds + 4:
        parser.error("--ttl-hold-seconds doit dépasser --ttl-seconds d'au moins 5 s")

    compose("cp", str(DRIVER), "gateway:/tmp/driver.py", timeout=60)

    print("== Prévol : deny + configuration dnsmasq attendus ==")
    servers = fragment_server_lines()
    record("prévol fragment sans ligne server= (deny)", servers == [], f"server={servers}")
    conf_lines = [line.strip() for line in dnsmasq_conf_text().splitlines()]
    record(
        "prévol conf dnsmasq conteneur porte no-negcache (image à jour)",
        "no-negcache" in conf_lines,
        f"options={[x for x in conf_lines if x.startswith('no-')]}",
    )
    if servers or "no-negcache" not in conf_lines:
        print("# État live inattendu — arrêt sans modification.", flush=True)
        return finish()
    expect_refused("prévol baseline target.test refusé", "target.test")
    expect_refused("prévol baseline blocked.example.org refusé", "blocked.example.org")

    hold: subprocess.Popen[str] | None = None
    hold2: subprocess.Popen[str] | None = None
    try:
        print("\n== 1. Activation, cache positif, TTL, révocation pendant le bail ==")
        MARKER.unlink(missing_ok=True)
        pid_before = dnsmasq_pids()
        hold = driver_bg("hold", ENG_A, str(args.hold_seconds))
        hold_out = read_until(hold, "politique publiee", timeout=120)
        t_pub = time.monotonic()
        published = "politique publiee" in hold_out
        record(
            "activation : politique publiée par le driver (verrou détenu)",
            published,
            hold_out.splitlines()[-1] if hold_out else "",
        )
        if not published:
            return finish()

        activated, activation_poll_s, activation_line = wait_target_rcode(0, timeout=30)
        t_active = time.monotonic()
        activation_window = (t_active - t_pub) if activated else activation_poll_s
        record(
            "activation : target.test résout (fenêtre mesurée < 10 s)",
            activated and has_answer(activation_line) and activation_window < 10.0,
            f"fenetre={activation_window:.3f}s sonde={activation_line['raw']}",
        )
        if not activated:
            return finish()

        expect_refused("activé : nom hors politique blocked.example.org REFUSED", "blocked.example.org")
        expect_refused("activé : alias Docker hors politique other.test REFUSED", "other.test")

        cached_probe = dns_probe("target.test")
        cached_probe2 = dns_probe("target.test")
        ttl_observed = dns_ttl(cached_probe) or dns_ttl(cached_probe2) or 0
        log_tail = dnsmasq_log_tail()
        cached_line = next(
            (line for line in log_tail.splitlines() if "cached target.test" in line), ""
        )
        record(
            "cache positif runtime : 2e requête servie depuis le cache dnsmasq (journal)",
            dns_rcode(cached_probe2) == 0 and has_answer(cached_probe2) and bool(cached_line),
            f"ttl_observe={ttl_observed} journal={cached_line.strip()[-160:]}",
        )

        MARKER.touch()
        time.sleep(0.1)

        t_revoke_start = time.monotonic()
        revoke = driver("revoke", ENG_A, timeout=180)
        revoke_out = (revoke.stdout or revoke.stderr or "").strip()
        revoke_published = "RESULTAT:OK revoke-publish" in revoke_out
        record(
            "révocation : publiée par le driver",
            revoke_published,
            revoke_out.splitlines()[-1] if revoke_out else "",
        )
        if not revoke_published:
            return finish()

        refused, refused_poll_s, refused_line = wait_target_rcode(5, timeout=25)
        t_refused = time.monotonic()
        revoke_window = (t_refused - t_revoke_start) if refused else refused_poll_s
        record(
            "révocation pendant le bail : target.test REFUSED (fenêtre mesurée < 10 s)",
            refused and revoke_window < 10.0,
            f"fenetre={revoke_window:.3f}s sonde={refused_line['raw']}",
        )
        if not refused:
            return finish()
        expect_refused("révocation : nom hors politique toujours REFUSED", "blocked.example.org")
        servers = fragment_server_lines()
        record("révocation : fragment sans ligne server=", servers == [], f"server={servers}")
        state = active_state()
        record(
            "révocation : active.json sans engagement actif",
            state.get("engagement_id") is None and state.get("policy_version") is None,
            f"active={state}",
        )
        time.sleep(0.6)
        pid_after_revoke = dnsmasq_pids()
        record(
            "révocation : dnsmasq redémarré (PID changé, cache vidé)",
            bool(pid_before) and pid_after_revoke.isdisjoint(pid_before),
            f"avant={sorted(pid_before)} apres={sorted(pid_after_revoke)}",
        )
        record(
            "révocation effective avant le TTL résiduel positif (TTL > fenêtre)",
            ttl_observed > revoke_window,
            f"ttl_observe={ttl_observed}s fenetre_revocation={revoke_window:.3f}s",
        )
        expect_refused("révocation : target.test reste REFUSED (deny durable)", "target.test")

        if hold is not None:
            hold_out_tail = hold.communicate(timeout=max(30, args.hold_seconds + 15))[0]
            record(
                "bail libéré proprement après la révocation",
                "bail libere" in (hold_out_tail or ""),
                (hold_out_tail or "").strip().splitlines()[-1] if (hold_out_tail or "").strip() else "",
            )
            hold = None
        expect_refused("après bail libéré : target.test reste REFUSED", "target.test")

        print("\n== 2. Expiration d'une politique à TTL court pendant le bail ==")
        MARKER.unlink(missing_ok=True)
        pid_before2 = dnsmasq_pids()
        hold2 = driver_bg(
            "hold-ttl", ENG_A, str(args.ttl_hold_seconds), str(args.ttl_seconds)
        )
        hold2_out = read_until(hold2, "politique publiee", timeout=120)
        published2 = "politique publiee" in hold2_out
        record(
            "expiration : politique TTL court publiée (bail maintenu)",
            published2,
            hold2_out.splitlines()[-1] if hold2_out else "",
        )
        if not published2:
            return finish()
        match = re.search(r"expires_at=([0-9]+(?:\.[0-9]+)?)", hold2_out)
        expires_at = float(match.group(1)) if match else None
        record(
            "expiration : échéance expires_at sérialisée par le driver",
            expires_at is not None,
            f"expires_at={expires_at}",
        )
        if expires_at is None:
            return finish()

        activated2, activation2_s, active2_line = wait_target_rcode(0, timeout=15)
        record(
            "expiration : target.test actif avant échéance",
            activated2 and has_answer(active2_line),
            f"apres={activation2_s:.3f}s sonde={active2_line['raw']}",
        )
        if not activated2:
            return finish()
        expect_refused("expiration : blocked.example.org REFUSED pendant la politique active", "blocked.example.org")
        MARKER.touch()

        remaining = expires_at - time.time()
        deadline = time.time() + max(remaining, 0) + 30
        expired_probe = dns_probe("target.test")
        while time.time() < deadline:
            expired_probe = dns_probe("target.test")
            if dns_rcode(expired_probe) == 5:
                break
            time.sleep(0.05)
        t_expired = time.time()
        expired = dns_rcode(expired_probe) == 5
        expiry_window = t_expired - expires_at
        record(
            "expiration : target.test REFUSED après échéance (fenêtre mesurée < 12 s)",
            expired and 0 <= expiry_window < 12.0,
            f"fenetre_expiration={expiry_window:.3f}s sonde={expired_probe['raw']}",
        )
        if not expired:
            return finish()
        expect_refused("expiration : blocked.example.org REFUSED", "blocked.example.org")
        servers = fragment_server_lines()
        record("expiration : fragment sans ligne server=", servers == [], f"server={servers}")
        state = active_state()
        record(
            "expiration : active.json sans engagement actif",
            state.get("engagement_id") is None and state.get("policy_version") is None,
            f"active={state}",
        )
        time.sleep(0.6)
        pid_after_expiry = dnsmasq_pids()
        record(
            "expiration : dnsmasq redémarré (PID changé, cache vidé)",
            bool(pid_before2) and pid_after_expiry.isdisjoint(pid_before2),
            f"avant={sorted(pid_before2)} apres={sorted(pid_after_expiry)}",
        )
        expect_refused("expiration : target.test reste REFUSED (deny durable)", "target.test")

        if hold2 is not None:
            hold2_out_tail = hold2.communicate(timeout=max(30, args.ttl_hold_seconds + 15))[0]
            record(
                "bail libéré proprement après expiration",
                "bail libere" in (hold2_out_tail or ""),
                (hold2_out_tail or "").strip().splitlines()[-1] if (hold2_out_tail or "").strip() else "",
            )
            hold2 = None
        expect_refused("fin de scénario : target.test REFUSED", "target.test")
        expect_refused("fin de scénario : blocked.example.org REFUSED", "blocked.example.org")
    finally:
        for proc in (hold, hold2):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
        MARKER.unlink(missing_ok=True)
        if fragment_server_lines():
            print("# Nettoyage : révocation de secours pour restaurer deny", flush=True)
            driver("revoke", ENG_A, timeout=120)
            deadline = time.time() + 15
            while time.time() < deadline and fragment_server_lines():
                time.sleep(0.5)

    return finish()


def finish() -> int:
    failures = [name for name, ok, _ in RESULTS if not ok]
    print(f"\n# total={len(RESULTS)} pass={len(RESULTS) - len(failures)} fail={len(failures)}", flush=True)
    if failures:
        print(f"# échecs: {failures}", flush=True)
        return 1
    print("# RESULTAT:OK scénario runtime DNS B5.2.3.3 complet", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
