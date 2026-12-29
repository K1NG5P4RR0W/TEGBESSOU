# ruff: noqa: S603, S607, S108, E501
# S603/S607 : argv fixes et contrôlés ("docker", "compose", "curl", "python3"),
#   aucun input non fiable ; S108 : "/tmp/..." chemins DANS les conteneurs
#   gateway/worker (destinations de `docker compose cp`, patron B5.2.1.9) ;
#   E501 : lignes de sonde/URI mono-ligne (contrat RESULTAT du parseur).
"""Runtime E2E B5.2.3.7 — cycle de vie DNS Egress via les composants réels.

Démonstre (niveaux de preuve DEC-012 D6 — ce fichier est un test RUNTIME
DOCKER + E2E API, jamais une simulation) que le cycle de vie des politiques
DNS Egress est piloté par les véritables composants de production de TEGBESSOU
de l'activation à la révocation/expiration, sans réactivation possible d'une
autorisation obsolète :

- EgressLock (verrou Redis + fencing), EgressPolicyGenerator (signature
  Ed25519), EgressPolicyPublisher (publication atomique + fencing), watcher
  Egress (application fragment dnsmasq + expiration/révocation → cutoff),
  PhaseRunner.run_phase (séquence verrou → activation → modules → révocation
  → libération), worker Arq (exécution réelle via le sas), et les VÉRITABLES
  points d'entrée HTTP de production (auth, engagements create/scope/
  authorization/activate, tasks/httpx) pilotés par curl depuis l'hôte.

Scénarios (§5 mission) :
  D0  engagement réel créé + activé via la VRAIE API HTTP (auth inclus) ;
  D1a run_phase(ENG_A) — chaîne complète avec module M2 (subfinder passif) ;
  D1b run_phase(ENG_API1) — cycle de vie sur l'engagement créé via l'API ;
  D2  fenêtre active (verrou détenu) : dig autorisé/hors politique, tâche
      worker réelle via POST /tasks/httpx, second engagement REFUSÉ
      (séquentialité v1), révocation → deny ;
  D3  expiration par le mécanisme prévu (TTL court → watcher cutoff → deny) ;
  D4  échec d'activation (scope vide) sans aucune ouverture DNS (fail-closed) ;
  D5  perte du mécanisme de verrouillage (Redis injoignable) → refus fail-closed ;
  D6  fencing : un ancien détenteur (epoch périmé) ne peut pas republier.

AUDIT B5.2.3.7 (constat central, cf. rapport) : aucun point d'entrée de
production ne déclenche PhaseRunner.run_phase — le cycle de vie n'est appelé
que par ce harnais/driver (composition des hooks). Le câblage production
(root de composition + déclencheur) FAIT DÉFAUT et est documenté précisément
conformément à DEC-012 D1 (« documenter le blocage, ne pas simuler »). Ce
harnais démontre le fonctionnement du cycle de vie par les composants réels,
pas l'existence d'un déclencheur production.

Pré-requis : stack live (EGRESS_DYNAMIC=1, watcher, amont 127.0.0.11, clés
Ed25519), image worker dig/dnsx (B5.2.3.5), engagements driver ENG_A/ENG_B.
N'écrase aucune politique existante (versions incrémentées). Aucune opération
Git. Usage (racine du dépôt) :
  python3 gateway/tests/runtime_egress_b5237.py
Code de sortie 0 iff toutes les vérifications passent.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import time
import uuid

REPO = pathlib.Path(__file__).resolve().parents[2]
DRIVER = REPO / "gateway" / "tests" / "e2e_b5219_driver.py"
LIFECYCLE = REPO / "gateway" / "tests" / "b5237_lifecycle.py"
DYNAMIC = REPO / "egress-gateway" / "dynamic"
FRAGMENT = "/etc/dnsmasq.d/egress.conf"
MARKER = DYNAMIC / ".activation-ok"
# M2 portabilité : plus de nom de conteneur codé en dur — résolu via compose
# (egress_container_id(), même patron que runtime_dns_b5236.py /
# runtime_egress_b5219.py). API_BASE reste le port hôte publié du service
# gateway (127.0.0.1:8001, docker-compose.yml) — ce harnais pilote l'API
# HTTP réelle depuis l'hôte et n'est pas câblé au workflow CI.
API_BASE = "http://127.0.0.1:8001"


def egress_container_id() -> str:
    """Identifiant du conteneur sas résolu via compose (quel que soit le
    nom de projet compose : `-p`, COMPOSE_PROJECT_NAME)."""
    out = compose("ps", "-q", "egress-gateway", timeout=30)
    return (out.stdout or "").strip().splitlines()[-1] if (out.stdout or "").strip() else ""

# Engagements du driver (uuid5 déterministes — identiques à e2e_b5219_driver).
_NS = uuid.UUID("52195219-5219-4521-8521-952195219521")
ENG_A = uuid.uuid5(_NS, "b5219-engagement-a")  # scope target.test
ENG_B = uuid.uuid5(_NS, "b5219-engagement-b")  # scope other.test

EXPECTED_EGRESS_ENV = {
    "EGRESS_DYNAMIC": "1",
    "EGRESS_WATCHER_ENABLED": "1",
    "EGRESS_DNS_UPSTREAM": "127.0.0.11",
    # Garde B5.2.5.3 : exemption rebind autorisée uniquement en test explicite.
    "EGRESS_ENVIRONMENT": "test",
    "EGRESS_DNS_REBIND_OK": "target.test,other.test",
}

# Domaine acceptable par EmailStr (pydantic/email-validator) — .local est
# rejeté (nom réservé). example.com = domaine de documentation RFC 2606.
TEST_USER_EMAIL = "b5237-admin@example.com"
TEST_USER_PASSWORD = "B5237-runtime!test"

RESULTS: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}", flush=True)


def compose(*args: str, input_text: str | None = None, timeout: int = 120,
            env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", "compose", *args], cwd=REPO, input=input_text,
        capture_output=True, text=True, timeout=timeout, check=False, env=env,
    )


def lifecycle(*args: str, timeout: int = 300) -> str:
    """Exécute b5237_lifecycle.py dans le conteneur gateway ; retourne la ligne RESULTAT."""
    out = compose(
        "exec", "-T", "-e", "PYTHONPATH=/app", "gateway",
        "python3", "/tmp/b5237_lifecycle.py", *args, timeout=timeout,
    )
    line = ((out.stdout or "") + (out.stderr or "")).strip()
    return line.splitlines()[-1] if line else f"ERREUR rc={out.returncode}"


def driver(*args: str, timeout: int = 300) -> str:
    out = compose(
        "exec", "-T", "-e", "PYTHONPATH=/app", "gateway",
        "python3", "/tmp/driver.py", *args, timeout=timeout,
    )
    line = ((out.stdout or "") + (out.stderr or "")).strip()
    return line.splitlines()[-1] if line else f"ERREUR rc={out.returncode}"


def driver_bg(*args: str) -> subprocess.Popen[str]:
    return subprocess.Popen(
        ["docker", "compose", "exec", "-T", "-e", "PYTHONPATH=/app", "gateway",
         "python3", "/tmp/driver.py", *args],
        cwd=REPO, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True,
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


def api(method: str, path: str, token: str | None = None,
        json_body: dict | None = None, form: dict[str, str] | None = None,
        timeout: int = 40) -> tuple[int, dict]:
    cmd = ["curl", "-s", "-X", method, f"{API_BASE}{path}", "-w", "\n%{http_code}"]
    if token:
        cmd += ["-H", f"Authorization: Bearer {token}"]
    if json_body is not None:
        cmd += ["-H", "Content-Type: application/json", "-d", json.dumps(json_body)]
    for key, value in (form or {}).items():
        cmd += ["-F", f"{key}={value}"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    out = proc.stdout or ""
    body, _, code = out.rpartition("\n")
    try:
        http_code = int(code.strip())
    except ValueError:
        http_code, body = 0, out
    try:
        data = json.loads(body) if body.strip() else {}
    except json.JSONDecodeError:
        data = {"_raw": body[:200]}
    return http_code, data


def dig_full(*extra: str, name: str = "", timeout: int = 30) -> tuple[int, str]:
    out = compose("exec", "-T", "worker", "dig", "+time=5", *extra, name, "A",
                  timeout=timeout)
    return out.returncode, (out.stdout or "") + (out.stderr or "")


def dig_status(out: str) -> str:
    for line in out.splitlines():
        if "status:" in line:
            return line.split("status:", 1)[1].split(",")[0].strip()
    return "?"


def fragment_server_lines() -> list[str]:
    out = compose("exec", "-T", "egress-gateway", "cat", FRAGMENT, timeout=30)
    return [line for line in (out.stdout or "").splitlines() if line.startswith("server=")]


def egress_runtime_env() -> dict[str, str]:
    proc = subprocess.run(
        ["docker", "inspect", "-f", "{{json .Config.Env}}", egress_container_id()],
        cwd=REPO, capture_output=True, text=True, timeout=30, check=False,
    )
    try:
        entries = json.loads(proc.stdout or "[]")
    except json.JSONDecodeError:
        return {}
    return dict(entry.split("=", 1) for entry in entries if "=" in entry)


def preflight() -> bool:
    env = egress_runtime_env()
    for key, expected in EXPECTED_EGRESS_ENV.items():
        record(f"prévol env egress-gateway : {key}={expected}",
               env.get(key) == expected, f"(actuel={env.get(key)!r})")
    servers = fragment_server_lines()
    record("prévol fragment sans ligne server= (deny)", servers == [], f"server={servers}")
    out = compose("exec", "-T", "worker", "sh", "-c", "command -v dig; command -v dnsx",
                  timeout=30)
    record("prévol worker : dig et dnsx présents",
           "/usr/bin/dig" in (out.stdout or "") and "/usr/local/bin/dnsx" in (out.stdout or ""),
           (out.stdout or "").strip().replace("\n", " "))
    compose("cp", str(DRIVER), "gateway:/tmp/driver.py", timeout=60)
    compose("cp", str(LIFECYCLE), "gateway:/tmp/b5237_lifecycle.py", timeout=60)
    return all(env.get(key) == expected for key, expected in EXPECTED_EGRESS_ENV.items()) and servers == []


def main() -> int:
    parser = argparse.ArgumentParser(description="Runtime E2E B5.2.3.7 (stack live)")
    parser.add_argument("--skip-slow", action="store_true",
                        help="saute D1a (run_phase ENG_A avec module M2 subfinder)")
    args = parser.parse_args()

    if not preflight():
        print("# État live inattendu — arrêt sans modification.", flush=True)
        return finish()

    print("== Setup : engagements driver + utilisateur test + engagement via API réelle ==")
    setup_out = driver("setup", timeout=180)
    record("setup driver (ENG_A/ENG_B + agents + module M2)", "RESULTAT:OK" in setup_out,
           setup_out[:100])
    user_out = lifecycle("setup-user", TEST_USER_EMAIL, TEST_USER_PASSWORD, timeout=60)
    record("utilisateur test admin créé (hash argon2)", "RESULTAT:OK setup-user" in user_out,
           user_out[:100])

    code, data = api("POST", "/auth/login",
                     json_body={"email": TEST_USER_EMAIL, "password": TEST_USER_PASSWORD})
    token = data.get("access_token", "")
    record("D0a login API réelle → jeton d'accès", code == 200 and bool(token),
           f"http={code}")
    if not token:
        return finish()

    code, data = api("POST", "/engagements", token,
                     json_body={"name": "B5.2.3.7 runtime", "mode": "pentest",
                                "client": "b5237-runtime"})
    api1 = data.get("id", "")
    record("D0b engagement créé via POST /engagements (réel)", code == 201 and bool(api1),
           f"http={code} id={api1[:8]}")
    if not api1:
        return finish()

    code, _ = api("POST", f"/engagements/{api1}/scope", token,
                  json_body={"kind": "domain", "value": "target.test",
                             "disposition": "in_scope"})
    record("D0c scope target.test ajouté via POST /scope (réel)", code == 201, f"http={code}")
    code, _ = api("POST", f"/engagements/{api1}/authorization", token,
                  form={"source_kind": "program_text",
                        "rules_text": "B5.2.3.7 runtime authorization (test contrôlé)"})
    record("D0d autorisation via POST /authorization (réel)", code == 201, f"http={code}")
    code, data = api("POST", f"/engagements/{api1}/activate", token)
    record("D0e activation via POST /activate (réel) → status active",
           code == 200 and data.get("status") == "active", f"http={code} status={data.get('status')}")

    print("== D1a : run_phase(ENG_A) — chaîne complète (module M2 subfinder passif) ==")
    if args.skip_slow:
        record("D1a run_phase(ENG_A) [skip-slow]", True, "(sauté)")
    else:
        out = lifecycle("run-phase", str(ENG_A), "recon", "pentest", timeout=300)
        ok = ("RESULTAT:OK run-phase" in out and "lock_released=True" in out
              and "revoked=vNone" not in out)
        record("D1a run_phase(ENG_A) : verrou→publication→modules→révocation→libération",
               ok, out[:220])
        time.sleep(3)
        servers = fragment_server_lines()
        record("D1a après run : fragment deny (révocation appliquée)", servers == [],
               f"server={servers}")
        _rc, dout = dig_full(name="target.test")
        record("D1a après run : dig target.test refusé (deny restauré)",
               dig_status(dout) in ("SERVFAIL", "REFUSED"), f"status={dig_status(dout)}")

    print("== D1b : run_phase(ENG_API1) — cycle de vie sur l'engagement créé via l'API ==")
    out = lifecycle("run-phase", api1, "recon", "pentest", timeout=120)
    # Le run peut se poser au checkpoint humain de m01 (comportement PhaseRunner
    # correct) ; l'essentiel est que le cycle de vie Egress soit complet et
    # démantelé (publié + révoqué + verrou libéré) — aucune autorisation obsolète.
    record("D1b run_phase(ENG_API1) : cycle de vie Egress complet et démantelé "
           "(publié+révoqué+verrou libéré), même si pause au checkpoint humain",
           "run-phase" in out and "lock_released=True" in out
           and "published=vNone" not in out and "revoked=vNone" not in out, out[:240])

    print("== D2 : fenêtre active — dig, tâche worker réelle (API), séquentialité, révocation ==")
    hold = driver_bg("hold", str(ENG_A), "90")
    hold_out = read_until(hold, "politique publiee", timeout=120)
    record("D2a politique publiée sous verrou (driver hold)", "politique publiee" in hold_out,
           hold_out.splitlines()[-1][:100] if hold_out else "")
    activated = wait_for(lambda: bool(fragment_server_lines()), timeout=40)
    record("D2b watcher a appliqué le fragment (activation DNS)", bool(activated),
           f"server={fragment_server_lines()[:1]}")
    MARKER.unlink(missing_ok=True)
    MARKER.touch()

    _rc, dout = dig_full(name="target.test")
    record("D2c dig target.test (autorisé) → NOERROR + réponse via résolveur contrôlé",
           "status: NOERROR" in dout and "IN\tA\t" in dout, f"status={dig_status(dout)}")
    _rc, dout = dig_full(name="blocked.example.org")
    record("D2d dig blocked.example.org (hors politique) → refusé",
           dig_status(dout) in ("SERVFAIL", "REFUSED") and "ANSWER: 0" in dout,
           f"status={dig_status(dout)}")

    code, data = api("POST", f"/engagements/{api1}/tasks/httpx", token,
                     json_body={"target": "target.test", "timeout_seconds": 30})
    task_id = data.get("id", "")
    record("D2e tâche worker httpx mise en file via POST /tasks/httpx (réel)",
           code == 201 and bool(task_id), f"http={code} task={task_id[:8]}")
    if task_id:
        final = ""
        deadline = time.time() + 75
        while time.time() < deadline:
            _code, tdata = api("GET", f"/engagements/{api1}/tasks/{task_id}", token)
            final = str(tdata.get("status", ""))
            if final in ("done", "failed", "killed"):
                break
            time.sleep(2)
        record("D2f tâche worker httpx exécutée par le Worker via le sas → done",
               final == "done", f"status={final}")

    lock_out = driver("lock-attempt", str(ENG_B), timeout=60)
    record("D2g second engagement incompatible REFUSÉ (séquentialité v1)",
           "RESULTAT:REFUSE" in lock_out, lock_out[:120])

    try:
        hold.wait(timeout=120)
    except subprocess.TimeoutExpired:
        hold.terminate()
    revoke_out = driver("revoke", str(ENG_A), timeout=120)
    record("D2h révocation publiée (véritable chemin run/hold → revoke)",
           "RESULTAT:OK revoke-publish" in revoke_out, revoke_out[:100])
    cleared = wait_for(lambda: fragment_server_lines() == [], timeout=40)
    record("D2i après révocation : fragment deny", bool(cleared),
           f"server={fragment_server_lines()}")
    _rc, dout = dig_full(name="target.test")
    record("D2j après révocation : dig target.test refusé",
           dig_status(dout) in ("SERVFAIL", "REFUSED"), f"status={dig_status(dout)}")

    print("== D3 : expiration par le mécanisme prévu (TTL court → watcher cutoff → deny) ==")
    out = lifecycle("expire-publish", str(ENG_A), "6", timeout=90)
    record("D3a politique publiée TTL=6s (verrou acquis puis libéré)",
           "RESULTAT:OK expire-publish" in out, out[:120])
    activated = wait_for(lambda: bool(fragment_server_lines()), timeout=20)
    record("D3b watcher a activé la politique courte", bool(activated),
           f"server={fragment_server_lines()[:1]}")
    expired = wait_for(lambda: fragment_server_lines() == [], timeout=25)
    record("D3c expiration → watcher cutoff → fragment deny (mécanisme prévu)",
           bool(expired), f"server={fragment_server_lines()}")
    _rc, dout = dig_full(name="target.test")
    record("D3d après expiration : dig target.test refusé",
           dig_status(dout) in ("SERVFAIL", "REFUSED"), f"status={dig_status(dout)}")

    print("== D4 : échec d'activation (scope vide) sans aucune ouverture DNS ==")
    code, data = api("POST", "/engagements", token,
                     json_body={"name": "B5.2.3.7 no-scope", "mode": "pentest",
                                "client": "b5237-runtime"})
    api2 = data.get("id", "")
    if api2:
        api("POST", f"/engagements/{api2}/authorization", token,
            form={"source_kind": "program_text", "rules_text": "no-scope test"})
        api("POST", f"/engagements/{api2}/activate", token)
        out = lifecycle("run-phase", api2, "recon", "pentest", timeout=90)
        record("D4 run_phase(scope vide) → REFUSÉ (génération impossible, fail-closed)",
               "RESULTAT:REFUSE run-phase" in out, out[:160])
        servers = fragment_server_lines()
        record("D4b échec d'activation → aucune ouverture DNS (fragment deny)",
               servers == [], f"server={servers}")
        _rc, dout = dig_full(name="target.test")
        record("D4c dig target.test toujours refusé après échec",
               dig_status(dout) in ("SERVFAIL", "REFUSED"), f"status={dig_status(dout)}")
    else:
        record("D4 engagement sans scope créé via API", False, "création échouée")

    print("== D5 : perte du mécanisme de verrouillage (Redis injoignable) → fail-closed ==")
    out = lifecycle("redis-down-lock", str(ENG_A), timeout=60)
    record("D5 acquisition verrou sur Redis injoignable → refus fail-closed",
           "RESULTAT:OK redis-down-lock refus fail-closed" in out, out[:160])

    print("== D6 : fencing — ancien détenteur (epoch périmé) ne peut pas republier ==")
    out = lifecycle("fencing-test", str(ENG_A), str(ENG_B), timeout=90)
    record("D6 publication par bail périmé REFUSÉE (fencing publisher)",
           "RESULTAT:OK fencing-test détenteur périmé refusé" in out, out[:160])

    print("== Nettoyage / état final ==")
    servers = fragment_server_lines()
    record("état final : fragment deny (aucune politique active)", servers == [],
           f"server={servers}")
    env = egress_runtime_env()
    record("état final : env egress-gateway documenté préservé",
           all(env.get(key) == expected for key, expected in EXPECTED_EGRESS_ENV.items()), "")
    MARKER.unlink(missing_ok=True)
    if hold.poll() is None:
        hold.terminate()
    return finish()


def finish() -> int:
    failures = [name for name, ok, _ in RESULTS if not ok]
    print(f"\n# total={len(RESULTS)} pass={len(RESULTS) - len(failures)} "
          f"fail={len(failures)}", flush=True)
    if failures:
        print(f"# échecs: {failures}", flush=True)
        return 1
    print("# RESULTAT:OK scénario runtime E2E B5.2.3.7 complet", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
