# ruff: noqa: S603, S607, S108, E501
# S603/S607 : argv fixes et contrôlés ("docker", "compose", "python3", "dig",
#   "dnsx"), aucun input non fiable ; S108 : "/tmp/driver.py" est un chemin
#   DANS le conteneur gateway (destination de `docker compose cp`, patron du
#   harnais B5.2.1.9) ; E501 : lignes de sonde mono-ligne (contrat RESULTAT/
#   PROBE du parseur).
"""Scénario runtime B5.2.3.5 — `dig` et `dnsx` dans le Worker (stack live).

Orchestre les conteneurs réels (docker compose) : vérifie la présence, les
versions épinglées et les empreintes des binaires installés (DEC-012 D3),
leur exécution réelle depuis le Worker (argv construits par les wrappers
M1/M2, exécutés tels quels via subprocess comme le fait run_tool), le
respect exclusif du résolveur contrôlé (10.90.0.2 — interception nftables
de tout trafic :53, y compris vers des résolveurs publics), le filtrage
A∪B (autorisé résout / hors politique REFUSED) et le comportement
fail-closed quand l'amont DNS est indisponible (D4).

Vérifications (cadrage DEC-012 §6 B5.2.3.5 + mission) :
- prévol : image worker à jour (dig 9.18.49 épinglé, dnsx 1.3.1 épinglé,
  empreintes SHA-256 relevées, amass/puredns absents, résolveur worker =
  10.90.0.2 seul) ;
- deny de base : aucun nom ne résout sans politique active ; les wrappers
  s'exécutent sans erreur d'option (dig sans +json, dnsx avec -l/-timeout) ;
- politique active : dig/dnsx résolvent target.test via le résolveur
  contrôlé (log dnsmasq), blocked.example.org REFUSED, parité AAAA,
  dig @1.1.1.1 / @8.8.8.8 interceptés par le sas (aucun résolveur public
  de secours — la requête atteint dnsmasq, preuve par log) ;
- révocation : deny restauré ;
- mode --upstream-down : egress-gateway recréé avec EGRESS_DNS_UPSTREAM
  injoignable (10.90.0.99, IP libre de worker_net) : target.test →
  SERVFAIL/timeout (fail-closed, aucun repli, aucun second résolveur),
  blocked.example.org toujours REFUSED (filtrage nom indépendant de
  l'amont), puis restauration de l'environnement documenté.

Niveaux de preuve (DEC-012 D6) : ce harness est un test RUNTIME DOCKER
(conteneurs réels, réseau worker_net, sas egress) — il ne vaut ni pour des
tests unitaires, ni pour des tests d'intégration Python, ni pour un
résultat simplement rapporté.

Pré-requis (voir egress-gateway/README.md et runtime_dns_b5231.py) :
  EGRESS_DYNAMIC=1 EGRESS_WATCHER_ENABLED=1 EGRESS_DNS_UPSTREAM=127.0.0.11
  EGRESS_DNS_REBIND_OK=target.test,other.test ; clés Ed25519 provisionnées ;
  engagement B5.2.1.9 setup (ENG_A) ; image worker reconstruite (dig/dnsx).
N'écrase aucune politique publiée existante : la publication incrémente la
version courante de ENG_A (vN+1), la révocation vN+2 restaure le deny.
Aucun fichier du dépôt de suivi n'est modifié ; les seules écritures runtime
sont les versions publiées par le publisher dans egress-gateway/dynamic/
(non suivies par Git) et le marqueur de coordination .activation-ok
(consommé/supprimé). En mode --upstream-down, le conteneur egress-gateway
est recréé deux fois (amont mort puis restauration) — la stack revient à
son environnement documenté.

Usage (depuis la racine du dépôt) :
  python3 gateway/tests/runtime_dns_b5235.py [--hold-seconds N] [--upstream-down]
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
DYNAMIC = REPO / "egress-gateway" / "dynamic"
FRAGMENT = "/etc/dnsmasq.d/egress.conf"
DNSLOG = "/var/log/egress/dnsmasq.log"
ENG_A = "907a1cfa-1fa5-5a65-ae08-a090385c3dc1"
MARKER = DYNAMIC / ".activation-ok"
EGRESS_CONTAINER = "tegbessou-egress-gateway-1"

# Environnement de test documenté de la stack live (egress-gateway/README.md,
# runtime_dns_b5231.py / runtime_dns_b5234.py).
EXPECTED_EGRESS_ENV = {
    "EGRESS_DYNAMIC": "1",
    "EGRESS_WATCHER_ENABLED": "1",
    "EGRESS_DNS_UPSTREAM": "127.0.0.11",
    # Garde B5.2.5.3 : exemption rebind autorisée uniquement en test explicite.
    "EGRESS_ENVIRONMENT": "test",
    "EGRESS_DNS_REBIND_OK": "target.test,other.test",
}
# Amont volontairement injoignable pour le scénario D4 : IP libre de
# worker_net (aucun ARP répondant) — dnsmasq forward dans le vide.
DEAD_UPSTREAM = "10.90.0.99"

# Versions épinglées (gateway/Dockerfile, stage worker) — contrôle de
# conformité image au runtime.
PINNED_DIG_VERSION = "9.18.49"
PINNED_DNSX_VERSION = "1.3.1"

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

# Exécution RÉELLE des wrappers dans le Worker : argv construits par
# app.wrappers.dns (tels que les passerait run_tool via create_subprocess_
# exec), exécutés tels quels, puis parsés par wrapper.parse(). Interpreter :
# le venv de l'image (/app/.venv/bin/python — pydantic requis par base.py).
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
    out[wrapper.name] = {
        "args": args,
        "rc": rc,
        "items": items,
        "stdout_tail": stdout[-200:],
        "stderr_tail": stderr[-200:],
    }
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


def dns_probe(name: str, qtype: int = 1) -> str:
    """Sonde DNS brute depuis le Worker ; retourne la ligne PROBE."""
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


def dig_status(out: str) -> str:
    """Extrait le status de la ligne HEADER d'une sortie dig complète."""
    for line in out.splitlines():
        if "status:" in line:
            return line.split("status:", 1)[1].split(",")[0].strip()
    return "?"


def dig_full(*extra: str, name: str = "", timeout: int = 30) -> tuple[int, str]:
    """dig depuis le Worker avec sortie complète (ligne status:)."""
    out = compose(
        "exec", "-T", "worker", "dig", "+time=5", *extra, name, "A",
        timeout=timeout,
    )
    return out.returncode, (out.stdout or "") + (out.stderr or "")


def wrapper_run(target: str) -> dict[str, dict[str, object]]:
    """Exécution réelle des wrappers dig/dnsx/spf_dmarc dans le Worker."""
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


def egress_runtime_env() -> dict[str, str]:
    proc = subprocess.run(
        ["docker", "inspect", "-f", "{{json .Config.Env}}", EGRESS_CONTAINER],
        cwd=REPO, capture_output=True, text=True, timeout=30, check=False,
    )
    try:
        entries = json.loads(proc.stdout or "[]")
    except json.JSONDecodeError:
        return {}
    return dict(entry.split("=", 1) for entry in entries if "=" in entry)


def recreate_egress(upstream: str) -> None:
    """Recrée egress-gateway avec l'environnement de test documenté et
    l'amont DNS demandé (interpolation compose des variables ${...})."""
    env = {**os.environ, **EXPECTED_EGRESS_ENV, "EGRESS_DNS_UPSTREAM": upstream}
    compose("up", "-d", "egress-gateway", env=env, timeout=240)


def wait_healthy(timeout: float = 120.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        proc = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Health.Status}}", EGRESS_CONTAINER],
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


def expect_refused(name: str, dns_name: str, qtype: int = 1) -> None:
    line = dns_probe(dns_name, qtype)
    record(name, probe_rcode(line) == 5, f"({line})")


def preflight() -> bool:
    """État live attendu : environnement de test documenté + deny."""
    env = egress_runtime_env()
    for key, expected in EXPECTED_EGRESS_ENV.items():
        record(
            f"prévol env egress-gateway : {key}={expected}",
            env.get(key) == expected,
            f"(actuel={env.get(key)!r})",
        )
    servers = fragment_server_lines()
    record("prévol fragment sans ligne server= (deny)", servers == [], f"server={servers}")
    return all(env.get(key) == expected for key, expected in EXPECTED_EGRESS_ENV.items()) and servers == []


def pre_checks() -> None:
    out = compose("exec", "-T", "worker", "sh", "-c", "command -v dig; dig -v 2>&1", timeout=30)
    combined = (out.stdout or "") + (out.stderr or "")
    record(
        f"P1 dig présent ({PINNED_DIG_VERSION} épinglé) + chemin",
        "/usr/bin/dig" in combined and PINNED_DIG_VERSION in combined,
        f"({combined.strip().splitlines()[-1] if combined.strip() else ''})",
    )
    out = compose("exec", "-T", "worker", "sh", "-c", "command -v dnsx; dnsx -version 2>&1", timeout=30)
    combined = (out.stdout or "") + (out.stderr or "")
    record(
        f"P2 dnsx présent ({PINNED_DNSX_VERSION} épinglé) + chemin",
        "/usr/local/bin/dnsx" in combined and PINNED_DNSX_VERSION in combined,
        f"({combined.strip().splitlines()[-1] if combined.strip() else ''})",
    )
    out = compose(
        "exec", "-T", "worker", "sha256sum", "/usr/bin/dig", "/usr/local/bin/dnsx", timeout=30,
    )
    record(
        "P3 empreintes SHA-256 des binaires (preuve vérifiable)",
        out.returncode == 0 and out.stdout.count("  /") == 2,
        " | ".join(line.strip() for line in out.stdout.splitlines()),
    )
    out = compose(
        "exec", "-T", "worker", "sh", "-c",
        "command -v amass || true; command -v puredns || true", timeout=30,
    )
    record(
        "P4 amass et puredns absents du worker",
        "amass" not in (out.stdout or "") and "puredns" not in (out.stdout or ""),
        f"(stdout={out.stdout.strip()!r})",
    )
    out = compose("exec", "-T", "worker", "cat", "/etc/resolv.conf", timeout=30)
    resolv = out.stdout or ""
    record(
        "P5 worker : résolveur contrôlé seul (10.90.0.2), aucun DNS public parallèle",
        "10.90.0.2" in resolv and "9.9.9.9" not in resolv
        and "1.1.1.1" not in resolv and "8.8.8.8" not in resolv,
        f"({' | '.join(line for line in resolv.splitlines() if 'ExtServers' in line)})",
    )


def baseline_checks() -> None:
    expect_refused("B1 deny de base : target.test REFUSED (sonde directe 10.90.0.2)", "target.test")
    # Via le résolveur système du worker (127.0.0.11 → Docker → 10.90.0.2),
    # le résolveur Docker embarqué transforme le REFUSED amont en SERVFAIL :
    # les deux formes sont refus fail-closed (aucune réponse).
    _rc, out = dig_full(name="target.test")
    record(
        "B2 deny de base : dig target.test A → refusé (SERVFAIL/REFUSED), ANSWER: 0",
        dig_status(out) in ("SERVFAIL", "REFUSED") and "ANSWER: 0" in out,
        f"rc={_rc} status={dig_status(out)}",
    )
    proc = compose(
        "exec", "-T", "worker", "dig", "+time=5", "@10.90.0.2", "target.test", "A", timeout=30,
    )
    direct = (proc.stdout or "") + (proc.stderr or "")
    record(
        "B2b deny de base : dig @10.90.0.2 target.test → status REFUSED (forme critère)",
        dig_status(direct) == "REFUSED",
        f"rc={proc.returncode} status={dig_status(direct)}",
    )
    _rc, out = dig_full(name="blocked.example.org")
    record(
        "B3 deny de base : dig blocked.example.org → refusé (SERVFAIL/REFUSED), ANSWER: 0",
        dig_status(out) in ("SERVFAIL", "REFUSED") and "ANSWER: 0" in out,
        f"rc={_rc} status={dig_status(out)}",
    )
    res = wrapper_run("blocked.example.org")
    if not res:
        record("B4 wrappers exécutés dans le worker (réponse du probe)", False, "(probe vide)")
        return
    digw, dnsxw, spfw = res.get("dig", {}), res.get("dnsx", {}), res.get("spf_dmarc", {})
    record(
        "B4 argv wrappers conformes (dig sans @résolveur ni +json ; dnsx -l/-timeout sans -r)",
        digw.get("args", [])[:2] == ["dig", "+timeout=10"]
        and "+json" not in digw.get("args", [])
        and dnsxw.get("args", [None, None])[1] == "-l"
        and "-timeout" in dnsxw.get("args", [])
        and "-r" not in dnsxw.get("args", [])
        and spfw.get("args", [])[:2] == ["dig", "+timeout=10"],
        f"dig={digw.get('args')} dnsx={dnsxw.get('args')}",
    )
    record(
        "B5 exécution réelle des binaires sans erreur d'option (rc=0 sur les 3 wrappers)",
        all(res.get(k, {}).get("rc") == 0 for k in ("dig", "dnsx", "spf_dmarc")),
        f"rc dig={digw.get('rc')} dnsx={dnsxw.get('rc')} spf={spfw.get('rc')} "
        f"stderr={digw.get('stderr_tail', '')[:60]!r}",
    )
    record(
        "B6 deny de base : dnsx blocked.example.org → 0 item",
        dnsxw.get("items") == 0,
        f"items={dnsxw.get('items')}",
    )


def active_scenario(hold_seconds: int) -> bool:
    print("== Activation : politique signée ENG_A (verrou détenu, publication driver) ==")
    compose("cp", str(DRIVER), "gateway:/tmp/driver.py", timeout=60)
    hold = driver_bg("hold", ENG_A, str(hold_seconds))
    hold_output = read_until(hold, "politique publiee", timeout=120)
    published = "politique publiee" in hold_output
    record(
        "A0 politique publiée par le driver (verrou + publication)",
        published,
        hold_output.splitlines()[-1] if hold_output else "",
    )
    if not published:
        hold.terminate()
        return False

    activated = wait_for(lambda: probe_rcode(dns_probe("target.test")) == 0, timeout=40)
    record("A1 activation watcher : target.test résout (délai borné)", bool(activated), "")
    MARKER.unlink(missing_ok=True)
    MARKER.touch()
    if not activated:
        return False

    print("== Sondes avec politique active (A=[target.test], B=OSINT approuvées) ==")
    _rc, out = dig_full(name="target.test")
    record(
        "A2 dig @résolveur système target.test A → NOERROR + réponse (résolveur contrôlé)",
        "status: NOERROR" in out and "IN\tA\t" in out,
        f"rc={_rc} {' | '.join(line.strip() for line in out.splitlines() if 'IN\tA\t' in line)[:100]}",
    )
    res = wrapper_run("target.test")
    if not res:
        record("A3 wrappers exécutés sur cible autorisée (réponse du probe)", False, "(probe vide)")
    else:
        dnsxw = res.get("dnsx", {})
        record(
            "A3 dnsx (argv wrapper, résolveur système) résout target.test → items>0",
            dnsxw.get("items", 0) > 0 and dnsxw.get("rc") == 0,
            f"items={dnsxw.get('items')} rc={dnsxw.get('rc')} stdout={dnsxw.get('stdout_tail', '')[:120]!r}",
        )
        record(
            "A4 dig (argv wrapper, ANY) exécuté sans erreur d'option (rc=0)",
            res.get("dig", {}).get("rc") == 0,
            f"rc={res.get('dig', {}).get('rc')} stderr={res.get('dig', {}).get('stderr_tail', '')[:60]!r}",
        )
        record(
            "A5 spf_dmarc (argv wrapper) exécuté sans erreur d'option (rc=0)",
            res.get("spf_dmarc", {}).get("rc") == 0,
            f"rc={res.get('spf_dmarc', {}).get('rc')}",
        )
    res_blocked = wrapper_run("blocked.example.org")
    record(
        "A6 dnsx blocked.example.org (politique active) → 0 item (REFUSED)",
        res_blocked.get("dnsx", {}).get("items") == 0,
        f"items={res_blocked.get('dnsx', {}).get('items')}",
    )
    _rc, out = dig_full(name="blocked.example.org")
    record(
        "A7 dig blocked.example.org → refusé (SERVFAIL via résolveur système, REFUSED en direct)",
        dig_status(out) in ("SERVFAIL", "REFUSED") and "ANSWER: 0" in out,
        f"rc={_rc} status={dig_status(out)}",
    )
    proc = compose(
        "exec", "-T", "worker", "dig", "+time=5", "@10.90.0.2", "blocked.example.org", "A",
        timeout=30,
    )
    direct = (proc.stdout or "") + (proc.stderr or "")
    record(
        "A7b dig @10.90.0.2 blocked.example.org → status REFUSED (forme critère)",
        dig_status(direct) == "REFUSED",
        f"rc={proc.returncode} status={dig_status(direct)}",
    )

    print("== Résolveurs alternatifs : interception par le sas (aucun DNS public de secours) ==")
    for resolver in ("1.1.1.1", "8.8.8.8"):
        # Différence par COMPTE d'occurrences (le nom a déjà été sondé par
        # A2/A3 : il est présent dans le log — seule une nouvelle occurrence
        # prouve que CETTE requête a atteint dnsmasq).
        count_before = dnsmasq_tail().count("target.test")
        proc = compose(
            "exec", "-T", "worker", "dig", "+time=5", f"@{resolver}", "target.test", "A",
            timeout=30,
        )
        output = (proc.stdout or "") + (proc.stderr or "")
        count_after = dnsmasq_tail().count("target.test")
        new_query_logged = count_after > count_before
        record(
            f"A8 dig @{resolver} target.test intercepté par le sas (dnsmasq, pas {resolver})",
            proc.returncode == 0 and dig_status(output) == "NOERROR" and new_query_logged,
            f"rc={proc.returncode} status={dig_status(output)} "
            f"occurrences_log_dnsmasq={count_before}->{count_after}",
        )

    line = dns_probe("target.test", qtype=28)
    rcode = probe_rcode(line)
    record(
        "A9 parité AAAA : target.test non REFUSED (transféré par le sas)",
        rcode is not None and rcode != 5,
        f"({line})",
    )
    return True


def revoke_scenario() -> bool:
    print("== Révocation signée : retour au deny ==")
    revoke = driver("revoke", ENG_A, timeout=180)
    revoke_out = (revoke.stdout or revoke.stderr or "").strip()
    record(
        "R1 révocation publiée par le driver",
        "RESULTAT:OK revoke-publish" in revoke_out,
        revoke_out.splitlines()[-1] if revoke_out else "",
    )
    deactivated = wait_for(lambda: probe_rcode(dns_probe("target.test")) == 5, timeout=40)
    record("R2 révocation : target.test REFUSED", bool(deactivated), "")
    servers = fragment_server_lines()
    record("R3 révocation : fragment sans ligne server=", servers == [], f"server={servers}")
    return "RESULTAT:OK revoke-publish" in revoke_out


def upstream_down_scenario(hold_seconds: int) -> bool:
    """D4 : amont DNS injoignable → fail-closed, aucun repli, aucun second
    résolveur. Recrée egress-gateway avec EGRESS_DNS_UPSTREAM=10.90.0.99
    (IP libre de worker_net), active la politique, sonde, révoque, puis
    restaure l'environnement documenté (finally)."""
    print(f"== Amont mort ({DEAD_UPSTREAM}) : recréation egress-gateway ==")
    recreate_egress(DEAD_UPSTREAM)
    healthy = wait_healthy()
    record("U0 egress-gateway recréé avec amont mort, healthy", healthy, "")
    if not healthy:
        recreate_egress(EXPECTED_EGRESS_ENV["EGRESS_DNS_UPSTREAM"])
        wait_healthy()
        return False

    ok = False
    try:
        servers = fragment_server_lines()
        record("U1 amont mort : deny au démarrage (fragment vide)", servers == [], f"server={servers}")
        compose("cp", str(DRIVER), "gateway:/tmp/driver.py", timeout=60)
        hold = driver_bg("hold", ENG_A, str(hold_seconds))
        hold_output = read_until(hold, "politique publiee", timeout=120)
        record("U2 politique publiée (amont mort)", "politique publiee" in hold_output, "")
        if "politique publiee" not in hold_output:
            hold.terminate()
            return False

        activated = wait_for(
            lambda: any(DEAD_UPSTREAM in line for line in fragment_server_lines()), timeout=40,
        )
        record(
            f"U3 watcher : fragment server=/{'{target.test}'}/ {DEAD_UPSTREAM} (amont appliqué)",
            bool(activated),
            f"server={fragment_server_lines()}",
        )
        MARKER.unlink(missing_ok=True)
        MARKER.touch()
        if not activated:
            hold.terminate()
            return False

        line = dns_probe("target.test")
        rcode = probe_rcode(line)
        record(
            "U4 amont mort : target.test → SERVFAIL/TIMEOUT (fail-closed, aucune réponse)",
            rcode is None or rcode == 2,
            f"({line})",
        )
        _rc, out = dig_full(name="target.test")
        status = dig_status(out)
        record(
            "U5 amont mort : dig target.test → échec fail-closed (timeout/SERVFAIL/refusé)",
            _rc != 0 or status in ("SERVFAIL", "REFUSED") or "ANSWER: 0" in out,
            f"rc={_rc} status={status}",
        )
        res = wrapper_run("target.test")
        dnsxw = res.get("dnsx", {})
        record(
            "U6 amont mort : dnsx target.test → 0 item (échec, aucun second résolveur)",
            dnsxw.get("items", -1) == 0 or dnsxw.get("rc") != 0,
            f"items={dnsxw.get('items')} rc={dnsxw.get('rc')}",
        )
        _rc, out = dig_full(name="blocked.example.org")
        record(
            "U7 amont mort : blocked.example.org toujours refusé (filtrage nom indépendant de l'amont)",
            dig_status(out) in ("SERVFAIL", "REFUSED") and "ANSWER: 0" in out,
            f"rc={_rc} status={dig_status(out)}",
        )
        log = dnsmasq_tail()
        record(
            "U8 log dnsmasq : requêtes du worker traitées par le sas (preuve du chemin)",
            "target.test" in log or "blocked.example.org" in log,
            f"(dernières lignes: {log.strip().splitlines()[-1][:100] if log.strip() else ''})",
        )

        hold_deadline = time.time() + hold_seconds + 30
        while hold.poll() is None and time.time() < hold_deadline:
            time.sleep(1)
        if hold.poll() is None:
            hold.terminate()
        revoke = driver("revoke", ENG_A, timeout=180)
        revoke_out = (revoke.stdout or revoke.stderr or "").strip()
        record("U9 révocation publiée (amont mort)", "RESULTAT:OK revoke-publish" in revoke_out, "")
        deactivated = wait_for(lambda: fragment_server_lines() == [], timeout=40)
        record("U10 révocation : fragment sans ligne server=", bool(deactivated), f"server={fragment_server_lines()}")
        ok = (
            "RESULTAT:OK revoke-publish" in revoke_out
            and bool(deactivated)
        )
    finally:
        print("== Restauration de l'environnement documenté (amont 127.0.0.11) ==")
        recreate_egress(EXPECTED_EGRESS_ENV["EGRESS_DNS_UPSTREAM"])
        healthy = wait_healthy()
        env = egress_runtime_env()
        restored = healthy and all(
            env.get(key) == expected for key, expected in EXPECTED_EGRESS_ENV.items()
        )
        record("U11 egress-gateway restauré (env documenté + healthy)", bool(restored), "")
        servers = fragment_server_lines()
        record("U12 restauration : deny au redémarrage (fragment vide)", servers == [], f"server={servers}")
        MARKER.unlink(missing_ok=True)
    return ok


def finish() -> int:
    failures = [name for name, ok, _ in RESULTS if not ok]
    print(f"\n# total={len(RESULTS)} pass={len(RESULTS) - len(failures)} fail={len(failures)}", flush=True)
    if failures:
        print(f"# échecs: {failures}", flush=True)
        return 1
    print("# RESULTAT:OK scénario runtime DNS B5.2.3.5 complet", flush=True)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Runtime DNS B5.2.3.5 (stack live)")
    parser.add_argument("--hold-seconds", type=int, default=30)
    parser.add_argument(
        "--upstream-down", action="store_true",
        help="scénario D4 : amont DNS injoignable (recrée egress-gateway, puis restaure)",
    )
    args = parser.parse_args()

    if not preflight():
        print("# État live inattendu (env ou deny) — arrêt sans modification.", flush=True)
        return finish()

    print("== Prévol image worker : dig/dnsx épinglés, amass/puredns absents ==")
    pre_checks()

    print("== Deny de base + exécution réelle des wrappers sans politique ==")
    baseline_checks()

    ok = True
    try:
        ok = active_scenario(args.hold_seconds)
        if ok:
            # Laissé au driver se libérer puis révocation (patron b5231).
            ok = revoke_scenario()
    finally:
        MARKER.unlink(missing_ok=True)
        if fragment_server_lines():
            print("# Nettoyage : révocation de secours pour restaurer deny", flush=True)
            driver("revoke", ENG_A, timeout=120)
            deadline = time.time() + 15
            while time.time() < deadline and fragment_server_lines():
                time.sleep(0.5)

    if ok and args.upstream_down:
        ok = upstream_down_scenario(max(args.hold_seconds, 60))

    return finish()


if __name__ == "__main__":
    raise SystemExit(main())
