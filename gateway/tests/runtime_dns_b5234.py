# ruff: noqa: S603, S607, S108, E501
# S603/S607 : argv fixes et contrôlés ("docker", "compose", "python3"), aucun
#   input non fiable ; S108 : "/tmp/..." est un chemin DANS le conteneur
#   egress-gateway ; E501 : lignes de sonde mono-ligne (contrat RESULTAT/PROBE).
"""Scénario runtime B5.2.3.4 — résilience dnsmasq et rejet d'amont invalide.

Sur la stack Docker live (egress-gateway reconstruit avec la validation
d'amont et la supervision dnsmasq corrigée) :
- prévol deny + image à jour ;
- démarrage du watcher avec ``EGRESS_DNS_UPSTREAM`` vide/invalide : code 2,
  aucun état activé (fail-closed) ;
- activation normale : ``target.test`` résout, ``blocked.example.org`` REFUSED ;
- panne dnsmasq (SIGKILL) pendant la politique active : la boucle de
  supervision relance dnsmasq (nouveau PID) sans arrêter nginx ni le
  conteneur, et le filtrage A∪B reste effectif ;
- révocation : deny restauré, nom hors politique REFUSED.

Pré-requis (voir egress-gateway/README.md) :
  image egress-gateway reconstruite et stack lancée avec
  EGRESS_DYNAMIC=1 EGRESS_WATCHER_ENABLED=1 EGRESS_DNS_UPSTREAM=127.0.0.11
  EGRESS_ENVIRONMENT=test (garde B5.2.5.3) \
  EGRESS_DNS_REBIND_OK=target.test,other.test (alias de test uniquement).

Usage (racine du dépôt) :
  python3 gateway/tests/runtime_dns_b5234.py
Code de sortie 0 iff toutes les vérifications attendues passent.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import time

REPO = pathlib.Path(__file__).resolve().parents[2]
DRIVER = REPO / "gateway" / "tests" / "e2e_b5219_driver.py"
DYNAMIC = REPO / "egress-gateway" / "dynamic"
FRAGMENT = "/etc/dnsmasq.d/egress.conf"
ACTIVE_STATE = "/etc/nginx/generated/active.json"
ENG_A = "907a1cfa-1fa5-5a65-ae08-a090385c3dc1"
MARKER = DYNAMIC / ".activation-ok"
CONTAINER = "tegbessou-egress-gateway-1"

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


def pids(process: str) -> set[str]:
    out = compose("exec", "-T", "egress-gateway", "ps", "-eo", "pid=,comm=", timeout=30)
    found: set[str] = set()
    for line in (out.stdout or "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == process:
            found.add(parts[0])
    return found


def container_restart_count() -> str:
    proc = subprocess.run(
        ["docker", "inspect", "-f", "{{.RestartCount}}", CONTAINER],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return (proc.stdout or "").strip()


def container_running() -> bool:
    proc = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Running}}", CONTAINER],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return (proc.stdout or "").strip() == "true"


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


def wait_target(expected: int, timeout: float) -> tuple[bool, float, dict[str, str]]:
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


def expect_invalid_upstream_rejected(value: str) -> None:
    out = compose(
        "exec", "-T", "-e", f"EGRESS_DNS_UPSTREAM={value}", "egress-gateway",
        "python3", "-m", "app.security.egress_watcher",
        "--policy-dir", "/etc/egress/dynamic",
        "--state-dir", "/tmp/b5234-invalid-state",
        "--public-key", "/etc/egress/keys/egress-policy.pub",
        timeout=30,
    )
    combined = (out.stdout or "") + (out.stderr or "")
    created = compose(
        "exec", "-T", "egress-gateway", "test", "-e", "/tmp/b5234-invalid-state"
    )
    record(
        f"démarrage watcher avec EGRESS_DNS_UPSTREAM={value!r} : code 2, aucun état",
        out.returncode == 2 and created.returncode != 0 and "amont DNS" in combined,
        f"rc={out.returncode} detail={combined.strip().splitlines()[-1] if combined.strip() else ''}",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Runtime DNS B5.2.3.4 (stack live)")
    parser.add_argument("--hold-seconds", type=int, default=12)
    args = parser.parse_args()

    compose("cp", str(DRIVER), "gateway:/tmp/driver.py", timeout=60)

    print("== Prévol : deny, image à jour, validation d'amont ==")
    servers = fragment_server_lines()
    record("prévol fragment sans ligne server= (deny)", servers == [], f"server={servers}")
    entrypoint = compose(
        "exec", "-T", "egress-gateway", "cat", "/usr/local/bin/entrypoint.sh", timeout=30
    )
    record(
        "prévol image contient la supervision dnsmasq corrigée",
        "_dnsmasq_rc=$?" in (entrypoint.stdout or ""),
    )
    watcher_src = compose(
        "exec", "-T", "egress-gateway", "cat",
        "/opt/egress-watcher/app/security/egress_watcher.py", timeout=30,
    )
    record(
        "prévol image contient la validation d'amont",
        "def validate_dns_upstream" in (watcher_src.stdout or ""),
    )
    if servers or "_dnsmasq_rc=$?" not in (entrypoint.stdout or ""):
        print("# État live inattendu — arrêt sans modification.", flush=True)
        return finish()
    expect_refused("prévol baseline target.test refusé", "target.test")

    expect_invalid_upstream_rejected("")
    expect_invalid_upstream_rejected("resolver.example.com")
    expect_invalid_upstream_rejected("9.9.9.9/24")
    compose(
        "exec", "-T", "egress-gateway", "rm", "-rf", "/tmp/b5234-invalid-state", timeout=30
    )

    hold: subprocess.Popen[str] | None = None
    try:
        print("\n== 1. Activation et panne dnsmasq sous supervision ==")
        MARKER.unlink(missing_ok=True)
        hold = driver_bg("hold", ENG_A, str(args.hold_seconds))
        hold_out = read_until(hold, "politique publiee", timeout=120)
        published = "politique publiee" in hold_out
        record(
            "activation : politique publiée par le driver",
            published,
            hold_out.splitlines()[-1] if hold_out else "",
        )
        if not published:
            return finish()
        activated, activation_s, activation_line = wait_target(0, timeout=30)
        record(
            "activation : target.test résout",
            activated and has_answer(activation_line),
            f"apres={activation_s:.3f}s sonde={activation_line['raw']}",
        )
        if not activated:
            return finish()
        expect_refused("activé : blocked.example.org REFUSED", "blocked.example.org")
        servers = fragment_server_lines()
        record(
            "activé : fragment porte les lignes server= attendues",
            bool(servers) and all("127.0.0.11" in line for line in servers),
            f"server={servers}",
        )
        pid_before = pids("dnsmasq")
        nginx_before = pids("nginx")
        restarts_before = container_restart_count()
        if not pid_before:
            record("PID dnsmasq détecté après activation", False)
            return finish()
        victim = sorted(pid_before)[0]
        killed_at = time.monotonic()
        kill_out = compose(
            "exec", "-T", "egress-gateway", "python3", "-c",
            "import os, signal, sys; os.kill(int(sys.argv[1]), signal.SIGKILL)",
            victim, timeout=30,
        )
        record(
            "panne dnsmasq : SIGKILL envoyé au processus supervisé",
            kill_out.returncode == 0,
            f"pid={victim} rc={kill_out.returncode}",
        )
        new_pids: set[str] = set()
        recovered_at = time.monotonic()
        deadline = time.time() + 12
        while time.time() < deadline:
            new_pids = pids("dnsmasq")
            if new_pids and new_pids.isdisjoint(pid_before):
                recovered_at = time.monotonic()
                break
            time.sleep(0.2)
        record(
            "supervision : dnsmasq relancé avec un nouveau PID après SIGKILL",
            bool(new_pids) and new_pids.isdisjoint(pid_before),
            f"avant={sorted(pid_before)} apres={sorted(new_pids)} delai={recovered_at - killed_at:.3f}s",
        )
        resumed, resume_s, resume_line = wait_target(0, timeout=15)
        record(
            "reprise dnsmasq : target.test résout à nouveau",
            resumed and has_answer(resume_line),
            f"apres_supervision={resume_s:.3f}s sonde={resume_line['raw']}",
        )
        expect_refused("après panne : blocked.example.org reste REFUSED", "blocked.example.org")
        nginx_after = pids("nginx")
        restarts_after = container_restart_count()
        record(
            "supervision : conteneur et nginx inchangés (pas d'arrêt critique)",
            bool(nginx_before)
            and container_running()
            and nginx_before == nginx_after
            and restarts_before == restarts_after,
            f"nginx_avant={sorted(nginx_before)} nginx_apres={sorted(nginx_after)} "
            f"restarts={restarts_before}->{restarts_after} running={container_running()}",
        )

        print("\n== 2. Révocation et retour au deny ==")
        MARKER.touch()
        time.sleep(0.1)
        revoke = driver("revoke", ENG_A, timeout=180)
        revoke_out = (revoke.stdout or revoke.stderr or "").strip()
        record(
            "révocation : publiée par le driver",
            "RESULTAT:OK revoke-publish" in revoke_out,
            revoke_out.splitlines()[-1] if revoke_out else "",
        )
        refused, refused_s, refused_line = wait_target(5, timeout=25)
        record(
            "révocation : target.test REFUSED",
            refused,
            f"apres={refused_s:.3f}s sonde={refused_line['raw']}",
        )
        servers = fragment_server_lines()
        record("révocation : fragment sans ligne server=", servers == [], f"server={servers}")
        state = active_state()
        record(
            "révocation : active.json sans engagement actif",
            state.get("engagement_id") is None and state.get("policy_version") is None,
            f"active={state}",
        )
        expect_refused("révocation : blocked.example.org REFUSED", "blocked.example.org")
        if hold is not None:
            try:
                hold_out_tail = hold.communicate(timeout=max(30, args.hold_seconds + 15))[0]
            except subprocess.TimeoutExpired:
                hold.kill()
                hold_out_tail = ""
            record(
                "bail libéré proprement par le driver après révocation",
                "bail libere" in (hold_out_tail or ""),
                (hold_out_tail or "").strip().splitlines()[-1] if (hold_out_tail or "").strip() else "",
            )
            hold = None
    finally:
        if hold is not None:
            hold.terminate()
            try:
                hold.wait(timeout=10)
            except subprocess.TimeoutExpired:
                hold.kill()
            try:
                hold.communicate(timeout=5)
            except Exception as exc:
                print(f"# nettoyage hold: {exc}", flush=True)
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
    print("# RESULTAT:OK résilience runtime DNS B5.2.3.4 complète", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
