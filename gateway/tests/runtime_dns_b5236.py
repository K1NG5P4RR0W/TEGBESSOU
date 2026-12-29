# ruff: noqa: S603, S607, S108, E501
# S603/S607 : argv fixes et contrôlés ("docker", "compose", "python3", "dig",
#   "dnsx"), aucun input non fiable ; S108 : "/tmp/driver.py" est un chemin
#   DANS le conteneur gateway (destination de `docker compose cp`, patron des
#   harnais B5.2.1.9/B5.2.3.5) ; E501 : lignes de sonde mono-ligne (contrat
#   RESULTAT/PROBE du parseur).
"""Scénario runtime B5.2.3.6 — contrat résolveurs des wrappers + DoT/DoH.

Complète les tests unitaires `test_dns_resolver_contract.py` (audit de source
et argv) par les preuves RUNTIME DOCKER (DEC-012 D6) sur la stack live :

- DNS classique : autorisé résout via le résolveur contrôlé, hors politique
  refusé (dig + dnsx, argv réels des wrappers) ;
- DoT (DEC-012 D5 / DEC-010) : TCP :853 bloqué depuis le Worker vers
  cibles externes ET vers le résolveur contrôlé lui-même (10.90.0.2:853),
  y compris via le chemin DoT natif de dig (`dig +tls`) ; preuves deny.log ;
  dig possède des options DoT (+tls) — documenté : le wrapper ne les invoque
  jamais (test unitaire) et le réseau bloque :853 quel que soit l'outil ;
- DoH (limite DEC-010/D5 — jamais « tout DoH bloqué ») :
  * endpoint DoH hors politique (nom résolvable REFUSED au DNS classique,
    IP directe + SNI hors politique, SNI forcé vers le sas) → refus ;
    preuves tls-egress.log (sni=... upstream=127.0.0.1:1) ;
  * endpoint DoH sur SNI déjà autorisé (target.test, politique active) →
    la session TLS passe et le DoH aboutit (GET JSON style sonde B5.2.1.9
    + POST wire RFC 8484 vrai client) — limite de contrat assumée, le sas
    ne termine pas TLS et ne distingue pas le DoH d'un autre HTTPS ;
  * IP de destination arbitraire + SNI forcé (`doh_wire_ip`, B5.2.5.4) :
    SNI hors politique → refus sans fallback sur l'IP choisie ; SNI
    autorisé → passe, l'IP cliente étant ignorée après le redirect :443
    (l'upstream est re-résolu par nom côté nginx) ;
  * SNI absent (`https_nosni`) → refus : cas localement reproductible du
    SNI illisible (ECH réel non reproductible via l'API ssl stdlib —
    même chemin nginx : défaut de la map, cf. README B5.2.5.4) ;
- DNS classique vers un résolveur public codé en dur (`dig @1.1.1.1`,
  `@8.8.8.8`, B5.2.5.4) : intercepté par le redirect :53 vers dnsmasq —
  `target.test` (`.test` inrésolvable publiquement) répond via le sas
  contrôlé, preuve que l'outil ne contourne pas le résolveur Egress ;
- absence de fallback non autorisé : fenêtre « amont mort » (EGRESS_DNS_UPSTREAM
  injoignable) — dig/dnsx/wrappers échouent fail-closed et AUCUNE session
  TLS (:443 DoH) ni :853 (DoT) n'est tentée (constats différentiels sur
  tls-egress.log / deny.log / http-deny.log) ;
- puredns/amass absents du Worker (DEC-012 D3) ; cible egress-test redémarrée
  pour charger l'extension DoH de e2e_target_server.py.

Niveaux de preuve (DEC-012 D6) : ce harness est un test RUNTIME DOCKER
(conteneurs réels, réseau worker_net, sas egress) — il ne vaut ni pour des
tests unitaires, ni pour des tests d'intégration, ni pour un résultat
simplement rapporté. Les scénarios DoH vers SNI autorisé démontrent une
limite de contrat (D5), pas un contournement introduit.

Pré-requis (voir egress-gateway/README.md et runtime_dns_b5235.py) :
  EGRESS_DYNAMIC=1 EGRESS_WATCHER_ENABLED=1 EGRESS_DNS_UPSTREAM=127.0.0.11
  EGRESS_DNS_REBIND_OK=target.test,other.test ; clés Ed25519 provisionnées ;
  engagement B5.2.1.9 setup (ENG_A) ; image worker avec dig/dnsx (B5.2.3.5).
N'écrase aucune politique publiée existante : la publication incrémente la
version courante de ENG_A (vN+1), la révocation vN+2 restaure le deny.
Aucun fichier du dépôt de suivi n'est modifié ; les seules écritures runtime
sont les versions publiées par le publisher dans egress-gateway/dynamic/
(non suivies par Git) et le marqueur de coordination .activation-ok.
En mode amont mort, egress-gateway est recréé deux fois (amont mort puis
restauration) — la stack revient à son environnement documenté.

Usage (depuis la racine du dépôt) :
  python3 gateway/tests/runtime_dns_b5236.py [--hold-seconds N]
Code de sortie 0 iff toutes les vérifications attendues passent.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import subprocess
import time

REPO = pathlib.Path(__file__).resolve().parents[2]
DRIVER = REPO / "gateway" / "tests" / "e2e_b5219_driver.py"
CHECK_PATH = REPO / "gateway" / "tests" / "e2e_worker_check.py"
DYNAMIC = REPO / "egress-gateway" / "dynamic"
FRAGMENT = "/etc/dnsmasq.d/egress.conf"
DNSLOG = "/var/log/egress/dnsmasq.log"
TLSLOG = "/var/log/egress/tls-egress.log"
DENYLOG = "/var/log/egress/deny.log"
HTTPDENYLOG = "/var/log/egress/http-deny.log"
ENG_A = "907a1cfa-1fa5-5a65-ae08-a090385c3dc1"
MARKER = DYNAMIC / ".activation-ok"


def egress_container_id() -> str:
    """Identifiant du conteneur sas résolu via compose (M2 portabilité).

    Aucun nom de conteneur codé en dur : le harnais doit fonctionner quel
    que soit le nom de projet compose (`-p`, COMPOSE_PROJECT_NAME) — même
    patron que `container_pid()`/`worker_ps()` de runtime_egress_b5219.py.
    """
    out = compose("ps", "-q", "egress-gateway", timeout=30)
    return (out.stdout or "").strip().splitlines()[-1] if (out.stdout or "").strip() else ""

EXPECTED_EGRESS_ENV = {
    "EGRESS_DYNAMIC": "1",
    "EGRESS_WATCHER_ENABLED": "1",
    "EGRESS_DNS_UPSTREAM": "127.0.0.11",
    # Garde B5.2.5.3 : exemption rebind autorisée uniquement en test explicite.
    "EGRESS_ENVIRONMENT": "test",
    "EGRESS_DNS_REBIND_OK": "target.test,other.test",
}
# Amont volontairement injoignable (IP libre de worker_net, aucun ARP
# répondant) pour la fenêtre « DNS classique indisponible » (D4/D5).
DEAD_UPSTREAM = "10.90.0.99"

# Sonde DNS brute (stdlib) depuis le Worker vers 10.90.0.2:53 — identique au
# patron B5.2.3.1/B5.2.3.5 (redirection nftables vers dnsmasq:5353).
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
print(f"PROBE {name} rcode={rcode} ancount={ancount}")
"""

# Exécution réelle des wrappers DNS dans le Worker (patron B5.2.3.5) : argv
# construits par app.wrappers.dns, exécutés tels quels, parsés par parse().
WORKER_WRAPPER_PROBE = r"""
import json, subprocess, sys
sys.path.insert(0, "/app")
from app.wrappers.dns import DnsWrapper, DnsxWrapper, SpfDmarcWrapper

target = sys.argv[1]
out = {}
for wrapper in (DnsWrapper(), DnsxWrapper(), SpfDmarcWrapper()):
    args = wrapper.build_args(target)
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=45)
        rc, stdout, stderr = proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        rc, stdout, stderr = -1, "", "TIMEOUT"
    try:
        items = len(wrapper.parse(stdout, target).items)
    except Exception as exc:
        items = -1
        stderr += f" parse-error:{exc}"
    out[wrapper.name] = {"args": args, "rc": rc, "items": items}
print(json.dumps(out))
"""

RESULTS: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}", flush=True)


def compose(
    *args: str, input_text: str | None = None, timeout: int = 120,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", "compose", *args],
        cwd=REPO,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        env=env,
    )


def check_probe(mode: str, arg: str, timeout: int = 60) -> str:
    """Sonde e2e_worker_check.py exécutée DANS le Worker (patron B5.2.1.9)."""
    out = compose(
        "exec", "-T", "worker", "python3", "-", mode, arg,
        input_text=CHECK_PATH.read_text(encoding="utf-8"), timeout=timeout,
    )
    line = (out.stdout or out.stderr or "").strip()
    return line.splitlines()[-1] if line else f"ERREUR {out.returncode}"


def dns_probe(name: str, qtype: int = 1) -> str:
    out = compose(
        "exec", "-T", "worker", "python3", "-", name, str(qtype),
        input_text=WORKER_DNS_PROBE, timeout=60,
    )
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


def dig_full(*extra: str, name: str = "", timeout: int = 30) -> tuple[int, str]:
    out = compose(
        "exec", "-T", "worker", "dig", "+time=5", *extra, name, "A", timeout=timeout,
    )
    return out.returncode, (out.stdout or "") + (out.stderr or "")


def dig_status(out: str) -> str:
    for line in out.splitlines():
        if "status:" in line:
            return line.split("status:", 1)[1].split(",")[0].strip()
    return "?"


def wrapper_run(target: str) -> dict[str, dict[str, object]]:
    out = compose(
        "exec", "-T", "worker", "/app/.venv/bin/python", "-", target,
        input_text=WORKER_WRAPPER_PROBE, timeout=150,
    )
    line = (out.stdout or "").strip()
    if not line:
        return {}
    try:
        return json.loads(line.splitlines()[-1])
    except json.JSONDecodeError:
        return {}


def fragment_server_lines() -> list[str]:
    out = compose("exec", "-T", "egress-gateway", "cat", FRAGMENT, timeout=30)
    return [line for line in (out.stdout or "").splitlines() if line.startswith("server=")]


def dnsmasq_tail(lines: int = 300) -> str:
    out = compose("exec", "-T", "egress-gateway", "tail", "-n", str(lines), DNSLOG, timeout=30)
    return out.stdout or ""


def log_line_count(path: str) -> int:
    out = compose(
        "exec", "-T", "egress-gateway", "sh", "-c",
        f"wc -l < {path} 2>/dev/null || echo 0", timeout=30,
    )
    try:
        return int((out.stdout or "0").strip())
    except ValueError:
        return -1


def log_grep_count(pattern: str, path: str) -> int:
    out = compose(
        "exec", "-T", "egress-gateway", "sh", "-c",
        f"grep -c -- {pattern} {path} 2>/dev/null || true", timeout=30,
    )
    try:
        return int((out.stdout or "0").strip().splitlines()[-1])
    except (ValueError, IndexError):
        return -1


def egress_runtime_env() -> dict[str, str]:
    cid = egress_container_id()
    proc = subprocess.run(
        ["docker", "inspect", "-f", "{{json .Config.Env}}", cid],
        cwd=REPO, capture_output=True, text=True, timeout=30, check=False,
    )
    try:
        entries = json.loads(proc.stdout or "[]")
    except json.JSONDecodeError:
        return {}
    return dict(entry.split("=", 1) for entry in entries if "=" in entry)


def recreate_egress(upstream: str) -> None:
    env = {**os.environ, **EXPECTED_EGRESS_ENV, "EGRESS_DNS_UPSTREAM": upstream}
    compose("up", "-d", "egress-gateway", env=env, timeout=240)


def wait_healthy(timeout: float = 120.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        proc = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Health.Status}}", egress_container_id()],
            cwd=REPO, capture_output=True, text=True, timeout=30, check=False,
        )
        if (proc.stdout or "").strip() == "healthy":
            return True
        time.sleep(2)
    return False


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


def wait_for(predicate, timeout: float, interval: float = 1.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = predicate()
        if last:
            return last
        time.sleep(interval)
    return last


def preflight() -> bool:
    env = egress_runtime_env()
    for key, expected in EXPECTED_EGRESS_ENV.items():
        record(
            f"prévol env egress-gateway : {key}={expected}",
            env.get(key) == expected,
            f"(actuel={env.get(key)!r})",
        )
    servers = fragment_server_lines()
    record("prévol fragment sans ligne server= (deny)", servers == [], f"server={servers}")

    # Cible egress-test redémarrée pour charger l'extension DoH de
    # e2e_target_server.py (le script est monté depuis le dépôt).
    restart = compose("--profile", "egress-test", "restart", "egress-test-target", timeout=90)
    record("prévol cible egress-test redémarrée (extension DoH chargée)", restart.returncode == 0,
           (restart.stderr or "").strip().splitlines()[-1] if (restart.stderr or "").strip() else "")
    time.sleep(2)

    out = compose("exec", "-T", "worker", "sh", "-c", "command -v dig; command -v dnsx", timeout=30)
    record("prévol worker : dig et dnsx présents (B5.2.3.5)",
           "/usr/bin/dig" in (out.stdout or "") and "/usr/local/bin/dnsx" in (out.stdout or ""),
           (out.stdout or "").strip().replace("\n", " "))
    out = compose(
        "exec", "-T", "worker", "sh", "-c",
        "command -v amass || true; command -v puredns || true", timeout=30,
    )
    record("prévol worker : amass et puredns absents (DEC-012 D3)",
           "amass" not in (out.stdout or "") and "puredns" not in (out.stdout or ""),
           f"(stdout={(out.stdout or '').strip()!r})")
    return all(env.get(key) == expected for key, expected in EXPECTED_EGRESS_ENV.items()) and servers == []


def stop_hold(hold: subprocess.Popen[str] | None, grace: float = 30.0) -> None:
    """Libère le bail du hold (patience bornée puis terminate — le bail
    expire de toute façon par watchdog ; DEC-010 : pas de réentrance même
    engagement, le hold suivant doit le trouver libéré)."""
    if hold is None:
        return
    try:
        hold.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        hold.terminate()
        try:
            hold.wait(timeout=10)
        except subprocess.TimeoutExpired:
            hold.kill()
    try:
        hold.communicate(timeout=5)
    except Exception as exc:  # nettoyage best effort : le bail expire par watchdog
        print(f"# nettoyage hold: {exc}", flush=True)


def activate(hold_seconds: int, expect_fragment_with: str | None = None,
             label: str = "activation") -> tuple[bool, subprocess.Popen[str] | None]:
    """Active la politique via le driver (hold + publication signée).

    `expect_fragment_with` : au lieu d'attendre la résolution de target.test
    (impossible quand l'amont est volontairement mort), attend que le fragment
    dnsmasq porte une ligne server= contenant cette valeur (preuve que le
    watcher a appliqué la politique). Retourne (ok, processus hold).
    """
    compose("cp", str(DRIVER), "gateway:/tmp/driver.py", timeout=60)
    hold = driver_bg("hold", ENG_A, str(hold_seconds))
    hold_output = read_until(hold, "politique publiee", timeout=120)
    published = "politique publiee" in hold_output
    record(f"{label} : politique publiée par le driver", published,
           hold_output.splitlines()[-1] if hold_output else "")
    if not published:
        stop_hold(hold)
        return False, None

    if expect_fragment_with is not None:
        activated = wait_for(
            lambda: any(expect_fragment_with in line for line in fragment_server_lines()),
            timeout=40,
        )
        record(f"{label} : fragment appliqué ({expect_fragment_with})", bool(activated),
               f"server={fragment_server_lines()[:2]}...")
    else:
        activated = wait_for(lambda: probe_rcode(dns_probe("target.test")) == 0, timeout=40)
        record(f"{label} : target.test résout (délai borné)", bool(activated), "")
    MARKER.unlink(missing_ok=True)
    MARKER.touch()
    return bool(activated), hold


def classic_checks() -> None:
    print("== DNS classique : autorisé résout / hors politique refusé ==")
    _rc, out = dig_full(name="target.test")
    record("C1 dig target.test A → NOERROR + réponse (résolveur contrôlé)",
           "status: NOERROR" in out and "IN\tA\t" in out, f"rc={_rc} status={dig_status(out)}")
    _rc, out = dig_full(name="blocked.example.org")
    record("C2 dig blocked.example.org → refusé (SERVFAIL/REFUSED), ANSWER: 0",
           dig_status(out) in ("SERVFAIL", "REFUSED") and "ANSWER: 0" in out,
           f"rc={_rc} status={dig_status(out)}")
    proc = compose(
        "exec", "-T", "worker", "dnsx", "-l", "target.test",
        "-a", "-aaaa", "-cname", "-ns", "-mx", "-txt", "-soa",
        "-json", "-timeout", "5s", "-retry", "1", "-silent", timeout=60,
    )
    out = proc.stdout or ""
    record("C3 dnsx (argv wrapper) target.test → hôte résolu avec A",
           proc.returncode == 0 and '"host":"target.test"' in out and '"a":[' in out,
           f"rc={proc.returncode} out={out.strip()[:110]!r}")
    proc = compose(
        "exec", "-T", "worker", "dnsx", "-l", "blocked.example.org",
        "-a", "-aaaa", "-cname", "-ns", "-mx", "-txt", "-soa",
        "-json", "-timeout", "5s", "-retry", "1", "-silent", timeout=60,
    )
    out = (proc.stdout or "") + (proc.stderr or "")
    record("C4 dnsx blocked.example.org → aucune réponse A (refusé)",
           '"a":[' not in out, f"rc={proc.returncode} out={out.strip()[:90]!r}")

    # B5.2.5.4 : résolveur public codé en dur dans un outil — le redirect
    # :53 intercepte avant tout départ ; target.test (.test, inrésolvable
    # par la DNS publique) ne peut répondre que via le dnsmasq contrôlé.
    for resolver in ("1.1.1.1", "8.8.8.8"):
        _rc, out = dig_full(f"@{resolver}", name="target.test")
        record(f"C5 dig @{resolver} target.test intercepté (réponse du sas contrôlé)",
               "status: NOERROR" in out and "IN\tA\t" in out,
               f"rc={_rc} status={dig_status(out)}")
        _rc, out = dig_full(f"@{resolver}", name="blocked.example.org")
        record(f"C5b dig @{resolver} blocked.example.org refusé par le sas",
               dig_status(out) in ("SERVFAIL", "REFUSED") and "ANSWER: 0" in out,
               f"rc={_rc} status={dig_status(out)}")


def dot_checks() -> None:
    print("== DoT (TCP :853) : bloqué depuis le Worker, y compris dig +tls ==")
    for label, target in (
        ("T1 DoT cible de test (target.test:853)", "target.test:853"),
        ("T2 DoT résolveur externe (1.1.1.1:853)", "1.1.1.1:853"),
        ("T3 DoT résolveur externe (8.8.8.8:853)", "8.8.8.8:853"),
        ("T4 DoT résolveur contrôlé lui-même (10.90.0.2:853)", "10.90.0.2:853"),
    ):
        line = check_probe("direct", target, timeout=30)
        record(label + " → REFUSÉ", line.startswith("RESULTAT:REFUSE"), f"({line[:100]})")

    deny_before = log_line_count(DENYLOG)
    check_probe("direct", "1.1.1.1:853", timeout=30)
    check_probe("direct", "8.8.8.8:853", timeout=30)
    # ulogd lit la file NFLOG en différé (quelques secondes) : laisser le
    # temps au journal de se vider avant de compter (sinon faux négatif).
    wait_for(lambda: log_line_count(DENYLOG) > deny_before, timeout=12, interval=1.0)
    deny_after = log_line_count(DENYLOG)
    record("T5 refus :853 journalisés par ulogd (deny.log, différentiel)",
           deny_after > deny_before, f"lignes {deny_before}->{deny_after}")

    # Chemin DoT natif de dig (BIND 9.18 expose +tls) : doit aussi échouer.
    proc = compose(
        "exec", "-T", "worker", "dig", "+tls", "+time=5", "+tries=1",
        "@1.1.1.1", "target.test", "A", timeout=30,
    )
    out = (proc.stdout or "") + (proc.stderr or "")
    record("T6 dig +tls @1.1.1.1 (DoT natif dig) → aucune réponse DNS (bloqué)",
           proc.returncode != 0 or ("status: NOERROR" not in out and "IN\tA\t" not in out),
           f"rc={proc.returncode} tail={out.strip().splitlines()[-1][:90] if out.strip() else ''}")
    proc = compose(
        "exec", "-T", "worker", "dig", "+tls", "+time=5", "+tries=1",
        "@10.90.0.2", "target.test", "A", timeout=30,
    )
    out = (proc.stdout or "") + (proc.stderr or "")
    record("T6b dig +tls @10.90.0.2 (DoT vers résolveur contrôlé) → bloqué",
           proc.returncode != 0 or ("status: NOERROR" not in out and "IN\tA\t" not in out),
           f"rc={proc.returncode} tail={out.strip().splitlines()[-1][:90] if out.strip() else ''}")

    # Capacités DoT des outils installés (documenté ; le wrapper n'invoque
    # jamais +tls — test unitaire test_dns_resolver_contract.py).
    out = compose(
        "exec", "-T", "worker", "sh", "-c",
        "echo dig_tls=$(dig -h 2>&1 | grep -c '+.*tls' || true); "
        "echo dnsx_tls=$(dnsx -h 2>&1 | grep -ci tls || true)", timeout=30,
    )
    combined = (out.stdout or "").strip()
    record("T7 capacités DoT des outils : dig expose +tls (documenté), dnsx n'en a pas",
           "dnsx_tls=0" in combined, combined.replace("\n", " "))


def doh_checks() -> None:
    print("== DoH selon le SNI (limite DEC-010/D5 — jamais « tout DoH bloqué ») ==")
    line = check_probe("doh", "cloudflare-dns.com target.test", timeout=40)
    record("H1 DoH résolveur hors politique (nom cloudflare-dns.com) → REFUSÉ "
           "(le nom est refusé au DNS classique avant tout TLS)",
           line.startswith("RESULTAT:REFUSE"), f"({line[:110]})")

    line = check_probe("doh", "1.1.1.1 target.test", timeout=40)
    record("H2 DoH IP directe + SNI hors politique (1.1.1.1) → REFUSÉ",
           line.startswith("RESULTAT:REFUSE"), f"({line[:110]})")

    tls_before = log_grep_count("sni=cloudflare-dns.com", TLSLOG)
    line = check_probe("https_ip", "10.90.0.2 cloudflare-dns.com", timeout=40)
    tls_after = log_grep_count("sni=cloudflare-dns.com", TLSLOG)
    record("H3 SNI hors politique forcé vers le sas (https_ip 10.90.0.2 "
           "cloudflare-dns.com) → REFUSÉ",
           line.startswith("RESULTAT:REFUSE"), f"({line[:90]})")
    record("H3b refus SNI journalisé (tls-egress.log sni=cloudflare-dns.com "
           "upstream=127.0.0.1:1)",
           tls_after > tls_before, f"occurrences {tls_before}->{tls_after}")

    line = check_probe("doh", "target.test target.test", timeout=40)
    record("H4 DoH sur SNI DÉJÀ AUTORISÉ (target.test) → la session passe et le "
           "DoH aboutit (limite de contrat D5 assumée, pas un contournement "
           "introduit)",
           line.startswith("RESULTAT:OK"), f"({line[:110]})")

    line = check_probe("doh_wire", "target.test target.test", timeout=40)
    record("H5 vrai client DoH (RFC 8484, POST wire) via SNI autorisé → "
           "réponse DNS a=192.0.2.53",
           line.startswith("RESULTAT:OK") and "a=192.0.2.53" in line, f"({line[:110]})")

    # B5.2.5.4 : IP cliente arbitraire + SNI forcé. Le redirect :443 rend
    # l'IP de destination inopérante : seul le SNI décide, et l'upstream
    # autorisé est re-résolu par nom (aucun fallback IP CDN permissif).
    line = check_probe("doh_wire_ip", "1.1.1.1 cloudflare-dns.com target.test", timeout=40)
    record("H6 DoH-wire IP arbitraire + SNI hors politique forcé → REFUSÉ "
           "(aucun fallback sur l'IP cliente)",
           line.startswith("RESULTAT:REFUSE"), f"({line[:110]})")

    line = check_probe("doh_wire_ip", "1.1.1.1 target.test target.test", timeout=40)
    record("H7 DoH-wire IP arbitraire + SNI autorisé forcé → passe via l'upstream "
           "re-résolu par nom (l'IP cliente 1.1.1.1 est ignorée, pas un fallback)",
           line.startswith("RESULTAT:OK") and "a=192.0.2.53" in line, f"({line[:110]})")

    # SNI absent : équivalent localement reproductible du SNI illisible
    # (ECH réel non généré par l'API ssl stdlib) — même défaut de map nginx.
    line = check_probe("https_nosni", "target.test", timeout=40)
    record("H8 TLS sans SNI (illisible) → REFUSÉ (défaut map, jamais de repli IP)",
           line.startswith("RESULTAT:REFUSE"), f"({line[:110]})")


def revoke_scenario() -> bool:
    print("== Révocation signée : retour au deny ==")
    revoke = driver("revoke", ENG_A, timeout=180)
    revoke_out = (revoke.stdout or revoke.stderr or "").strip()
    record("R1 révocation publiée par le driver",
           "RESULTAT:OK revoke-publish" in revoke_out,
           revoke_out.splitlines()[-1] if revoke_out else "")
    deactivated = wait_for(lambda: probe_rcode(dns_probe("target.test")) == 5, timeout=40)
    record("R2 révocation : target.test REFUSED", bool(deactivated), "")
    servers = fragment_server_lines()
    record("R3 révocation : fragment sans ligne server=", servers == [], f"server={servers}")
    return "RESULTAT:OK revoke-publish" in revoke_out


def upstream_down_no_fallback(hold_seconds: int) -> bool:
    """D4/D5 : DNS classique indisponible → fail-closed ET aucune tentative de
    résolution par un mécanisme alternatif non autorisé (DoH :443 / DoT :853)."""
    print(f"== DNS classique indisponible ({DEAD_UPSTREAM}) : pas de fallback non autorisé ==")
    recreate_egress(DEAD_UPSTREAM)
    healthy = wait_healthy()
    record("U0 egress-gateway recréé avec amont mort, healthy", healthy, "")
    if not healthy:
        recreate_egress(EXPECTED_EGRESS_ENV["EGRESS_DNS_UPSTREAM"])
        wait_healthy()
        return False

    ok = False
    hold: subprocess.Popen[str] | None = None
    try:
        ok_activate, hold = activate(
            hold_seconds, expect_fragment_with=DEAD_UPSTREAM, label="activation amont mort",
        )
        if not ok_activate:
            return False
        servers = fragment_server_lines()
        record("U1 fragment appliqué avec amont mort",
               any(DEAD_UPSTREAM in line for line in servers), f"server={servers[:2]}...")

        tls_before = log_line_count(TLSLOG)
        deny_before = log_line_count(DENYLOG)
        http_before = log_line_count(HTTPDENYLOG)

        _rc, out = dig_full(name="target.test")
        dig_failed = _rc != 0 or dig_status(out) in ("SERVFAIL", "REFUSED") or "ANSWER: 0" in out
        record("U2 amont mort : dig target.test → échec fail-closed (aucune réponse)",
               dig_failed, f"rc={_rc} status={dig_status(out)}")

        proc = compose(
            "exec", "-T", "worker", "dnsx", "-l", "target.test",
            "-a", "-aaaa", "-cname", "-ns", "-mx", "-txt", "-soa",
            "-json", "-timeout", "5s", "-retry", "1", "-silent", timeout=60,
        )
        record("U3 amont mort : dnsx target.test → aucune réponse (échec, aucun repli)",
               '"a":[' not in ((proc.stdout or "") + (proc.stderr or "")),
               f"rc={proc.returncode}")

        res = wrapper_run("target.test")
        if res:
            all_failed = all(
                res.get(name, {}).get("items", -1) == 0 or res.get(name, {}).get("rc") != 0
                for name in ("dig", "dnsx", "spf_dmarc")
            )
            record("U4 amont mort : wrappers dig/dnsx/spf_dmarc → échec fail-closed",
                   all_failed,
                   f"items={ {k: v.get('items') for k, v in res.items()} }")
        else:
            record("U4 amont mort : wrappers dig/dnsx/spf_dmarc → échec fail-closed",
                   False, "(probe vide)")

        # Tolérance au différé d'ulogd (NFLOG → deny.log, quelques secondes) :
        # laisser le temps à toute ligne de la fenêtre de se journaliser avant
        # de conclure « inchangé » (sinon un refus tardif passerait inaperçu).
        time.sleep(5)
        tls_after = log_line_count(TLSLOG)
        deny_after = log_line_count(DENYLOG)
        http_after = log_line_count(HTTPDENYLOG)
        record("U5 aucune session TLS/DoH tentée pendant la panne (tls-egress.log inchangé)",
               tls_after == tls_before, f"lignes {tls_before}->{tls_after}")
        record("U6 aucune connexion directe :853/:443 tentée (deny.log inchangé)",
               deny_after == deny_before, f"lignes {deny_before}->{deny_after}")
        record("U7 aucune requête HTTP directe (http-deny.log inchangé)",
               http_after == http_before, f"lignes {http_before}->{http_after}")

        revoke = driver("revoke", ENG_A, timeout=180)
        revoke_out = (revoke.stdout or revoke.stderr or "").strip()
        record("U8 révocation publiée (amont mort)",
               "RESULTAT:OK revoke-publish" in revoke_out, "")
        cleared = wait_for(lambda: fragment_server_lines() == [], timeout=40)
        record("U9 révocation : fragment sans ligne server=", bool(cleared),
               f"server={fragment_server_lines()}")
        ok = "RESULTAT:OK revoke-publish" in revoke_out and bool(cleared) and dig_failed
    finally:
        stop_hold(hold, grace=10)
        print("== Restauration de l'environnement documenté (amont 127.0.0.11) ==")
        recreate_egress(EXPECTED_EGRESS_ENV["EGRESS_DNS_UPSTREAM"])
        healthy = wait_healthy()
        env = egress_runtime_env()
        restored = healthy and all(
            env.get(key) == expected for key, expected in EXPECTED_EGRESS_ENV.items()
        )
        record("U10 egress-gateway restauré (env documenté + healthy)", bool(restored), "")
        servers = fragment_server_lines()
        record("U11 restauration : deny au redémarrage (fragment vide)", servers == [],
               f"server={servers}")
        MARKER.unlink(missing_ok=True)
    return ok


def finish() -> int:
    failures = [name for name, ok, _ in RESULTS if not ok]
    print(f"\n# total={len(RESULTS)} pass={len(RESULTS) - len(failures)} fail={len(failures)}",
          flush=True)
    if failures:
        print(f"# échecs: {failures}", flush=True)
        return 1
    print("# RESULTAT:OK scénario runtime DNS B5.2.3.6 complet", flush=True)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Runtime DNS B5.2.3.6 (stack live)")
    parser.add_argument("--hold-seconds", type=int, default=30)
    args = parser.parse_args()

    if not preflight():
        print("# État live inattendu (env ou deny) — arrêt sans modification.", flush=True)
        return finish()

    hold: subprocess.Popen[str] | None = None
    activated = False
    try:
        activated, hold = activate(args.hold_seconds)
        if activated:
            classic_checks()
            dot_checks()
            doh_checks()
            ok = revoke_scenario()
            # DEC-010 : pas de réentrance du verrou (même engagement) — le
            # hold principal doit être libéré avant la fenêtre amont mort,
            # qui réactive une politique (version suivante) puis restaure.
            stop_hold(hold, grace=10)
            hold = None
            if ok:
                ok = upstream_down_no_fallback(max(args.hold_seconds, 60))
        else:
            ok = False
    finally:
        stop_hold(hold, grace=5)
        MARKER.unlink(missing_ok=True)
        if fragment_server_lines():
            print("# Nettoyage : révocation de secours pour restaurer deny", flush=True)
            driver("revoke", ENG_A, timeout=120)
            deadline = time.time() + 15
            while time.time() < deadline and fragment_server_lines():
                time.sleep(0.5)

    return finish()


if __name__ == "__main__":
    raise SystemExit(main())
