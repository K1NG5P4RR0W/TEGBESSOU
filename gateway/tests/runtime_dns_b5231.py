# ruff: noqa: S603, S607, S108, E501
# S603/S607 : argv fixes et contrôlés ("docker", "compose", "python3"), aucun
#   input non fiable ; S108 : "/tmp/driver.py" est un chemin DANS le conteneur
#   gateway (destination de `docker compose cp`, patron du harnais B5.2.1.9),
#   pas un /tmp hôte partagé ; E501 : lignes de sonde mono-ligne (contrat du
#   parseur RESULTAT/PROBE).
"""Scénario runtime B5.2.3.1 — filtrage DNS A∪B sur la stack Docker live.

Orchestre les conteneurs réels (docker compose, profil egress-test) :
politique signée publiée via le driver B5.2.1.9 existant (verrou Egress
détenu, publication atomique), sondes DNS brutes depuis le Worker vers le
résolveur contrôlé (10.90.0.2:53 → redirection nftables → dnsmasq:5353),
puis révocation signée et retour au deny.

Vérifications (cadrage DEC-012 §6 B5.2.3.1 + exigences de tests B5.2.3.1) :
- baseline deny : aucun nom ne résout sans politique active (pas de
  résolution générale en mode dynamique) ;
- nom de A résout ; nom de B (source OSINT) est traité comme autorisé
  (non REFUSED — la résolution effective dépend de l'amont, périmètre
  B5.2.3.4) ; nom hors A∪B refusé ; alias Docker hors politique refusé
  (le filtrage est piloté par la politique, pas par le plan de nommage) ;
- parité AAAA (autorisé transféré / hors politique refusé) ;
-worker : seul le résolveur contrôlé figure aux ExtServers du résolveur
  interne Docker (aucun résolveur public parallèle) ;
- révocation : deny restauré (fragment sans ligne server=).

Pré-requis (voir egress-gateway/README.md et runtime_egress_b5219.py) :
  EGRESS_DYNAMIC=1 EGRESS_WATCHER_ENABLED=1 EGRESS_DNS_UPSTREAM=127.0.0.11
  clés Ed25519 provisionnées ; engagements B5.2.1.9 setup (ENG_A).
N'écrase aucune politique publiée existante : la publication incremente
la version courante de ENG_A (vN+1), la révocation vN+2 restaure le deny.
Aucun fichier du dépôt de suivi n'est modifié ; les seules écritures runtime
sont les versions publiées par le publisher dans egress-gateway/dynamic/
(non suivies par Git, comme les v1–v6 existantes) et le marqueur de
coordination .activation-ok (consommé/supprimé).

Usage (depuis la racine du dépôt) :
  python3 gateway/tests/runtime_dns_b5231.py [--hold-seconds N]
Code de sortie 0 iff toutes les vérifications attendues passent.
"""

from __future__ import annotations

import argparse
import pathlib
import subprocess
import time

REPO = pathlib.Path(__file__).resolve().parents[2]
DRIVER = REPO / "gateway" / "tests" / "e2e_b5219_driver.py"
DYNAMIC = REPO / "egress-gateway" / "dynamic"
FRAGMENT = "/etc/dnsmasq.d/egress.conf"
ENG_A = "907a1cfa-1fa5-5a65-ae08-a090385c3dc1"
MARKER = DYNAMIC / ".activation-ok"

# Sonde DNS brute exécutée DANS le Worker (stdlib uniquement) : requête UDP
# vers 10.90.0.2:53 (redirection nftables vers dnsmasq:5353), lecture du
# rcode et des réponses. Sortie : PROBE <name> rcode=<N> ancount=<N> first=<...>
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
    except OSError as exc:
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
if ancount:
    length = last[offset]
    if length & 0xC0:
        offset += 2
    else:
        while last[offset] != 0:
            offset += 1 + last[offset]
        offset += 1
    rtype = struct.unpack("!H", last[offset:offset + 2])[0]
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
print(f"PROBE {name} rcode={rcode} ancount={ancount} first={first}")
"""

RCODE_NAMES = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
RESULTS: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}", flush=True)


def compose(*args: str, input_text: str | None = None, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", "compose", *args],
        cwd=REPO,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def dns_probe(name: str, qtype: int = 1) -> str:
    """Sonde DNS depuis le Worker ; retourne la ligne PROBE (ou erreur)."""
    out = compose("exec", "-T", "worker", "python3", "-", name, str(qtype), input_text=WORKER_DNS_PROBE, timeout=60)
    line = (out.stdout or out.stderr or "").strip()
    return line.splitlines()[-1] if line else f"ERREUR {out.returncode}"


def probe_rcode(line: str) -> int | None:
    for token in line.split():
        if token.startswith("rcode="):
            try:
                return int(token.split("=", 1)[1])
            except ValueError:
                return None
    return None


def expect_refused(name: str, dns_name: str, qtype: int = 1) -> None:
    line = dns_probe(dns_name, qtype)
    record(name, probe_rcode(line) == 5, f"({line})")


def expect_not_refused(name: str, dns_name: str, qtype: int = 1) -> None:
    line = dns_probe(dns_name, qtype)
    rcode = probe_rcode(line)
    record(name, rcode is not None and rcode != 5, f"({line})")


def expect_resolves(name: str, dns_name: str, qtype: int = 1) -> None:
    line = dns_probe(dns_name, qtype)
    rcode = probe_rcode(line)
    has_answer = "ancount=0" not in line
    record(name, rcode == 0 and has_answer, f"({line})")


def fragment_server_lines() -> list[str]:
    out = compose("exec", "-T", "egress-gateway", "cat", FRAGMENT, timeout=30)
    return [line for line in (out.stdout or "").splitlines() if line.startswith("server=")]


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
    """Lit la sortie du driver jusqu'à `needle` (borné) ; retourne tout lu."""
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
        if needle in line:
            break
        if "RESULTAT:REFUSE" in line:
            break
    return "".join(collected).strip()


def wait_for(predicate, timeout: float, interval: float = 1.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = predicate()
        if last:
            return last
        time.sleep(interval)
    return last


def main() -> int:
    parser = argparse.ArgumentParser(description="Runtime DNS B5.2.3.1 (stack live)")
    parser.add_argument("--hold-seconds", type=int, default=30)
    args = parser.parse_args()

    compose("cp", str(DRIVER), "gateway:/tmp/driver.py", timeout=60)

    print("== Prévol : état deny attendu (aucune politique active) ==")
    servers = fragment_server_lines()
    record("prévol fragment sans ligne server= (deny)", servers == [], f"server={servers}")
    if servers:
        print("# État live inattendu (politique active) — arrêt sans modification.", flush=True)
        return 1

    print("== Baseline sans politique : pas de résolution générale (mode dynamique) ==")
    expect_refused("baseline target.test refusé", "target.test")
    expect_refused("baseline blocked.example.org refusé", "blocked.example.org")
    expect_refused("baseline other.test refusé", "other.test")

    out = compose("exec", "-T", "worker", "cat", "/etc/resolv.conf", timeout=30)
    resolv = out.stdout or ""
    record(
        "worker : résolveur contrôlé seul en ExtServers (pas de DNS public parallèle)",
        "10.90.0.2" in resolv and "9.9.9.9" not in resolv and "1.1.1.1" not in resolv,
        f"({' | '.join(line for line in resolv.splitlines() if line.strip() and not line.startswith('# Generated') )[:120]})",
    )

    print("== Activation : politique signée ENG_A (verrou détenu, publication driver) ==")
    hold = driver_bg("hold", ENG_A, str(args.hold_seconds))
    hold_output = read_until(hold, "politique publiee", timeout=120)
    published = "politique publiee" in hold_output
    record("politique publiée par le driver (verrou + publication)", published, hold_output.splitlines()[-1] if hold_output else "")
    if not published:
        hold.terminate()
        return finish()

    activated = wait_for(lambda: probe_rcode(dns_probe("target.test")) == 0, timeout=40)
    record("activation watcher : nom de A résout (délai borné)", bool(activated), "")
    MARKER.unlink(missing_ok=True)
    MARKER.touch()

    print("== Sondes avec politique active (A=[target.test], B=OSINT approuvées) ==")
    expect_resolves("S-live-1 nom de A résout (target.test)", "target.test")
    expect_not_refused("S-live-2 nom de B traité comme autorisé (api.hackertarget.com, non REFUSED)", "api.hackertarget.com")
    expect_refused("S-live-3 nom hors A∪B refusé (blocked.example.org)", "blocked.example.org")
    expect_refused("S-live-4 alias Docker hors politique refusé (other.test)", "other.test")
    expect_not_refused("S-live-5 parité AAAA autorisé transféré (target.test AAAA)", "target.test", qtype=28)
    expect_refused("S-live-6 parité AAAA hors politique refusé (blocked.example.org AAAA)", "blocked.example.org", qtype=28)

    print("== Fin du bail puis révocation signée : retour au deny ==")
    try:
        hold.wait(timeout=60)
    except subprocess.TimeoutExpired:
        hold.terminate()
    revoke = driver("revoke", ENG_A, timeout=180)
    record("révocation publiée", "RESULTAT:OK revoke-publish" in (revoke.stdout or ""), (revoke.stdout or revoke.stderr or "").strip().splitlines()[-1] if (revoke.stdout or revoke.stderr) else "")

    deactivated = wait_for(lambda: probe_rcode(dns_probe("target.test")) == 5, timeout=40)
    record("révocation : nom de A refusé après désactivation", bool(deactivated), "")
    servers = fragment_server_lines()
    record("révocation : fragment sans ligne server=", servers == [], f"server={servers}")
    MARKER.unlink(missing_ok=True)
    return finish()


def finish() -> int:
    failures = [name for name, ok, _ in RESULTS if not ok]
    print(f"\n# total={len(RESULTS)} pass={len(RESULTS) - len(failures)} fail={len(failures)}", flush=True)
    if failures:
        print(f"# échecs: {failures}", flush=True)
        return 1
    print("# RESULTAT:OK scénario runtime DNS B5.2.3.1 complet", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
