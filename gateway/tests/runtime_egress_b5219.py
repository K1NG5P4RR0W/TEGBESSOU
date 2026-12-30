# Harness de tests runtime (B5.2.1.9), exécuté sur l'hôte de développement :
# - S603/S607 : argv fixes et contrôlés ("docker", "compose", "python3"),
#   aucun input non fiable ;
# - S608 : SQL construit uniquement depuis des constantes UUID figées
#   (ENG_A/ENG_B), jamais depuis une entrée externe ;
# - S108 : "/tmp/driver.py" est un chemin DANS le conteneur gateway
#   (destination de `docker compose cp`), pas un /tmp hôte partagé ;
# - E501 : lignes de sonde volontairement mono-ligne (lecture mécanique
#   des RESULTAT: par l'orchestrateur), dette tolérée comme le reste du
#   dépôt (cf. rapport B5.2.1.8 « dette E501 historique »).
# ruff: noqa: S603, S607, S608, S108, E501, S110
"""Scénario runtime B5.2.1.9 — Intégration finale du sas Egress (hôte).

Orchestre les conteneurs réels (docker compose) : verrou + politique
signée (driver dans la Gateway), sondes réseau depuis le Worker
(e2e_worker_check.py via stdin), séquentialité A/B, révocation avec
coupure active, PhaseRunner complet, fencing périmé, perte Redis.

Pré-requis (voir egress-gateway/README.md) :
  EGRESS_DYNAMIC=1 EGRESS_WATCHER_ENABLED=1 EGRESS_DNS_UPSTREAM=127.0.0.11
  docker compose --profile egress-test up -d ...
  clés Ed25519 provisionnées dans egress-gateway/keys/ (gitignored)

Usage (depuis la racine du dépôt) :
  python3 gateway/tests/runtime_egress_b5219.py [--skip-redis-loss] [--junit PATH]

B5.2.5.2 : ce harnais est aussi exécuté par le job CI « runtime Docker »
(.github/workflows/egress-ci.yml) sur la stack réelle ; la section perte
Redis attend la survie du Worker résilient (B5.2.5.1), sans redémarrage
manuel — seul Redis est rétabli et un job neuf prouve la reprise du polling.
Code de sortie 0 iff toutes les vérifications attendues passent.
Aucun secret affiché ; aucune cible publique (alias locaux uniquement).
"""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import time

REPO = pathlib.Path(__file__).resolve().parents[2]
CHECK = REPO / "gateway" / "tests" / "e2e_worker_check.py"
DRIVER = REPO / "gateway" / "tests" / "e2e_b5219_driver.py"
DYNAMIC = REPO / "egress-gateway" / "dynamic"
ENG_A = "907a1cfa-1fa5-5a65-ae08-a090385c3dc1"
ENG_B = "b1a166d9-c8ac-50db-82c4-b476f099d87d"

ENV = {
    **os.environ,
    "EGRESS_DYNAMIC": os.environ.get("EGRESS_DYNAMIC", "1"),
    "EGRESS_WATCHER_ENABLED": os.environ.get("EGRESS_WATCHER_ENABLED", "1"),
    "EGRESS_DNS_UPSTREAM": os.environ.get("EGRESS_DNS_UPSTREAM", "127.0.0.11"),
    # Garde B5.2.5.3 : ce harnais est un environnement de test explicite ;
    # sans ce marqueur, le sas refuse EGRESS_DNS_REBIND_OK non vide.
    "EGRESS_ENVIRONMENT": os.environ.get("EGRESS_ENVIRONMENT", "test"),
    # Alias locaux résolus vers des IP Docker privées contrôlées : exemption
    # rebind explicite pour ces seuls noms (désactivée par défaut en prod).
    "EGRESS_DNS_REBIND_OK": os.environ.get("EGRESS_DNS_REBIND_OK", "target.test,other.test"),
}

RESULTS: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}", flush=True)


def compose(*args: str, input_path: pathlib.Path | None = None, timeout: int = 180) -> subprocess.CompletedProcess[str]:
    stdin = open(input_path, "rb") if input_path else subprocess.DEVNULL
    try:
        return subprocess.run(
            ["docker", "compose", *args],
            cwd=REPO, env=ENV, stdin=stdin,
            capture_output=True, text=True, timeout=timeout, check=False,
        )
    finally:
        if input_path:
            stdin.close()  # type: ignore[union-attr]


def probe(mode: str, arg: str) -> str:
    out = compose("exec", "-T", "worker", "python3", "-", mode, arg, input_path=CHECK, timeout=60)
    return (out.stdout or out.stderr or "").strip().splitlines()[-1] if (out.stdout or out.stderr) else ""


def expect(name: str, mode: str, arg: str, want: str) -> None:
    line = probe(mode, arg)
    record(name, line.startswith(f"RESULTAT:{want}"), f"({line})")


def expect_eventually(name: str, mode: str, arg: str, want: str, timeout: float = 30) -> None:
    """Sonde bornée : l'activation (active.json -> fragment dnsmasq -> reload
    nginx -> restart dnsmasq) est éventuellement cohérente en ~2-4 s ; une
    sonde unique juste après wait_active peut tomber dans cette fenêtre."""
    deadline = time.time() + timeout
    line = ""
    while time.time() < deadline:
        line = probe(mode, arg)
        if line.startswith(f"RESULTAT:{want}"):
            record(name, True, f"({line})")
            return
        time.sleep(1)
    record(name, False, f"({line}) après {timeout}s")


def _wait_serving(domain: str, timeout: float = 30.0) -> bool:
    """Attend (borné, SANS enregistrer de vérification) que le sas serve
    réellement `domain` depuis le Worker : DNS résolu (dnsmasq), HTTP (:80)
    et HTTPS (:443/SNI) servis — exactement les chemins dont le sous-job
    httpx a besoin (`httpx -u <hôte>` sonde les deux schémas).

    M2 — race d'activation corrigée : le marqueur `.activation-ok`
    (coordination hôte↔driver) ne doit être levé qu'après cette
    vérification. Sinon le sous-job httpx peut courir dans la fenêtre
    publication→activation du watcher (~2 s de polling + rechargement
    dnsmasq/nginx) et ne découvrir aucun hôte (items=0 — constaté en CI
    run 52635982560, 58/60 ; le run push 52633836666 avait réussi par
    chance de timing). Les flux hold/phase-run vérifiaient déjà le service
    (wait_active + sondes) avant touch_activation ; cette garde aligne le
    flux httpx-task sur le même contrat. Le bail du driver est renouvelé
    par son watchdog (lease/3) pendant l'attente.
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        if probe("dns", domain).startswith("RESULTAT:OK"):
            if probe("http", domain).startswith("RESULTAT:OK") and probe(
                "https", domain
            ).startswith("RESULTAT:OK"):
                return True
        time.sleep(1)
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
        cwd=REPO, env=ENV, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )


def read_bg(proc: subprocess.Popen[str], needle: str, timeout: float = 120) -> str:
    """Lit la sortie du driver jusqu'à la ligne contenant `needle` (borné)."""
    deadline = time.time() + timeout
    buf: list[str] = []
    assert proc.stdout is not None
    while time.time() < deadline:
        if proc.poll() is not None:
            buf.append(proc.stdout.read() or "")
            break
        line = proc.stdout.readline()
        if line:
            buf.append(line)
            if needle in line:
                break
    return "".join(buf)


def wait_active(engagement: str, timeout: float = 60) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        out = compose("exec", "-T", "egress-gateway", "cat", "/etc/nginx/generated/active.json", timeout=30)
        try:
            data = json.loads(out.stdout)
        except Exception:
            data = {}
        if str(data.get("engagement_id")) == engagement and data.get("status") == "active":
            return True
        time.sleep(1)
    return False


def touch_activation() -> None:
    (DYNAMIC / ".activation-ok").write_text("ok\n", encoding="utf-8")


def wait_inactive(engagement: str, timeout: float = 30) -> bool:
    """Attend que le sas ait désactivé la politique de `engagement`
    (révocation/expiration traitée par le watcher, polling ~2 s)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        out = compose("exec", "-T", "egress-gateway", "cat", "/etc/nginx/generated/active.json", timeout=30)
        try:
            data = json.loads(out.stdout)
        except Exception:
            data = {}
        if data.get("engagement_id") != engagement:
            return True
        time.sleep(1)
    return False


def psql_scalar(query: str) -> str:
    out = compose(
        "exec", "-T", "postgres",
        "psql", "-U", "tegbessou_app", "-d", "tegbessou", "-t", "-A", "-c", query,
        timeout=60,
    )
    return (out.stdout or "").strip()


def wait_worker_up(timeout: float = 120) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        out = subprocess.run(
            ["docker", "compose", "exec", "-T", "worker", "python3", "-c", "pass"],
            cwd=REPO, env=ENV, capture_output=True, text=True, timeout=30, check=False,
        )
        if out.returncode == 0:
            return True
        time.sleep(2)
    return False


def target_ip() -> str:
    out = compose("exec", "-T", "egress-test-target", "python3", "-", "dns", "target.test", input_path=CHECK)
    # dns mode prints the resolved IP for the alias itself
    for token in (out.stdout or "").replace("->", " ").split():
        if token.count(".") == 3 and token.replace(".", "").isdigit():
            return token
    return ""


def container_pid(service: str) -> str:
    """PID hôte du processus d'init du conteneur d'un service (docker compose).

    Sert à prouver la survie du Worker à une perte Redis (B5.2.5.1) : si le
    conteneur est recréé/redémarré, ce PID change ; inchangé = aucun restart.
    """
    out = compose("ps", "-q", service, timeout=30)
    cid = (out.stdout or "").strip().splitlines()[-1] if (out.stdout or "").strip() else ""
    if not cid:
        return ""
    insp = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Pid}}", cid],
        capture_output=True, text=True, timeout=30, check=False,
    )
    return (insp.stdout or "").strip()


def write_junit(path_str: str) -> None:
    """Sérialise RESULTS en JUnit XML (rapport CI exploitable, B5.2.5.2)."""
    import xml.etree.ElementTree as ET

    failed = [r for r in RESULTS if not r[1]]
    suite = ET.Element(
        "testsuite", {
            "name": "runtime_egress_b5219",
            "tests": str(len(RESULTS)),
            "failures": str(len(failed)),
            "errors": "0",
        },
    )
    for name, ok, detail in RESULTS:
        tc = ET.SubElement(suite, "testcase", {"classname": "b5219", "name": name})
        if not ok:
            failure = ET.SubElement(tc, "failure", {"message": detail or name})
            failure.text = detail
    path = pathlib.Path(path_str)
    path.parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(suite).write(path, encoding="utf-8", xml_declaration=True)


def worker_ps() -> str:
    # Identifiant résolu via compose (pas de nom de conteneur codé en dur) :
    # le harnais doit fonctionner quel que soit le nom de projet compose
    # (`-p`, COMPOSE_PROJECT_NAME) — portabilité M2.
    out = compose("ps", "-q", "worker", timeout=30)
    cid = (out.stdout or "").strip().splitlines()[-1] if (out.stdout or "").strip() else ""
    if not cid:
        return ""
    top = subprocess.run(
        ["docker", "top", cid], capture_output=True, text=True, timeout=30, check=False
    )
    return top.stdout or ""


def main() -> int:
    skip_redis_loss = "--skip-redis-loss" in sys.argv
    junit_path = ""
    if "--junit" in sys.argv:
        idx = sys.argv.index("--junit")
        if idx + 1 < len(sys.argv):
            junit_path = sys.argv[idx + 1]
    compose("cp", "gateway/tests/e2e_b5219_driver.py", "gateway:/tmp/driver.py")
    out = driver("setup")
    record("setup engagements A/B + agents + module M2", "RESULTAT:OK setup" in out.stdout, out.stdout.strip().splitlines()[-1] if out.stdout else out.stderr[-200:])

    # M2 — garde de cause primaire : si le setup échoue (provisionnement PG
    # absent : schéma non migré / utilisateur manquant, ou clé illisible),
    # les 59 vérifications suivantes échoueraient en cascade sans valeur
    # diagnostique. Arrêt explicite avec la cause et la correction attendu.
    if "RESULTAT:OK setup" not in out.stdout:
        print(
            "\n[ABORT] Setup du driver échoué — cause PRIMAIRE (provisionnement),\n"
            "        pas une défaillance Egress. Vérifier la sortie du driver ci-dessus,\n"
            "        puis : bash gateway/scripts/provision_egress_runtime.sh keys\n"
            "        (avant l'up) et … env (après la stack démarrée) — la correction\n"
            "        attendue est le provisionnement complet, pas un contournement.\n",
            file=sys.stderr,
        )
        failed = [r for r in RESULTS if not r[1]]
        if junit_path:
            write_junit(junit_path)
        print(f"\n== BILAN : {len(RESULTS) - len(failed)}/{len(RESULTS)} vérifications (arrêt anticipé) ==")
        for name, _ok, detail in failed:
            print(f"  ÉCHEC : {name} {detail}")
        return 1

    # État propre : repartir de maps vides (deny) et d'aucune politique résiduelle des runs précédents.
    for eng in (ENG_A, ENG_B):
        shutil.rmtree(DYNAMIC / eng, ignore_errors=True)
    (DYNAMIC / ".activation-ok").unlink(missing_ok=True)
    compose("restart", "egress-gateway", timeout=120)
    time.sleep(6)

    ip = target_ip()
    record("cible locale résout (alias egress_net)", bool(ip), ip)

    print("== Baseline sans politique (fail-closed) ==")
    expect("baseline DNS target.test refusé", "dns", "target.test", "REFUSE")
    expect("baseline HTTP target.test refusé", "http", "target.test", "REFUSE")

    print("== Engagement A : bail + politique, séquentialité ==")
    hold_a = driver_bg("hold", ENG_A, "40")
    buf = read_bg(hold_a, "politique publiee", timeout=90)
    ok_active = wait_active(ENG_A)
    record("A politique activée par le watcher", ok_active, buf.strip().splitlines()[-1] if buf else "")
    expect_eventually("A DNS target.test autorisé", "dns", "target.test", "OK")
    expect("A DNS other.test refusé", "dns", "other.test", "REFUSE")
    expect("A DNS nom hors politique refusé", "dns", "blocked.example.org", "REFUSE")
    expect_eventually("A HTTP target.test autorisé", "http", "target.test", "OK")
    expect_eventually("A HTTPS target.test (SNI) autorisé", "https", "target.test", "OK")
    expect("A HTTP other.test refusé", "http", "other.test", "REFUSE")
    expect("A HTTPS other.test (mauvais SNI) refusé", "https", "other.test", "REFUSE")
    expect("A HTTPS sans SNI refusé", "https_nosni", "target.test", "REFUSE")
    if ip:
        expect_eventually("A HTTPS IP directe + bon SNI autorisé", "https_ip", f"{ip} target.test", "OK")
        expect("A HTTPS IP directe + mauvais SNI refusé", "https_ip", f"{ip} other.test", "REFUSE")
    expect("A DoH résolveur hors politique refusé", "doh", "other.test other.test", "REFUSE")
    expect("A DoH résolveur IP directe refusé (SNI hors politique)", "doh", "1.1.1.1 target.test", "REFUSE")
    expect("A port hors politique refusé (direct :22)", "direct", "target.test:22", "REFUSE")
    # Chemin DNS alternatif : DoT (853) n'est pas redirigé par nftables
    # (seuls :53/:80/:443 le sont) => forward deny + log, jamais de sortie.
    expect("A DoT (853) refusé (non redirigé)", "direct", "target.test:853", "REFUSE")
    touch_activation()
    read_bg(hold_a, "activation confirmee", timeout=30)

    out = driver("lock-attempt", ENG_B)
    record("B verrou refusé pendant bail A", "RESULTAT:REFUSE lock-attempt" in out.stdout, out.stdout.strip())
    out = driver("lock-attempt", ENG_A)
    record("A second bail refusé (même engagement, pas de réentrance)", "RESULTAT:REFUSE" in out.stdout, out.stdout.strip())

    print("== Révocation A en cours : coupure active ==")
    hold_probe = subprocess.Popen(
        ["docker", "compose", "exec", "-T", "worker", "python3", "-", "hold", "target.test"],
        cwd=REPO, env=ENV, stdin=open(CHECK, "rb"),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    ready = read_bg(hold_probe, "HOLD_READY", timeout=30)
    record("connexion HTTP maintenue avant révocation", "first_ok=True" in ready, ready.strip())
    out = driver("revoke", ENG_A)
    record("révocation signée A publiée", "RESULTAT:OK revoke-publish" in out.stdout, out.stdout.strip())
    rest = ""
    try:
        rest, _ = hold_probe.communicate(timeout=60)
    except subprocess.TimeoutExpired:
        hold_probe.kill()
        rest, _ = hold_probe.communicate()
    record("connexion active coupée après révocation", "RESULTAT:REFUSE hold-second" in rest, rest.strip())
    record("sas désactivé après révocation A", wait_inactive(ENG_A))
    expect("après révocation DNS target.test refusé (R-3)", "dns", "target.test", "REFUSE")
    expect("après révocation HTTP target.test refusé", "http", "target.test", "REFUSE")
    try:
        hold_a.communicate(timeout=60)
    except subprocess.TimeoutExpired:
        hold_a.kill()
        hold_a.communicate()

    print("== Engagement B : remplacement de politique ==")
    hold_b = driver_bg("hold", ENG_B, "30")
    buf = read_bg(hold_b, "politique publiee", timeout=90)
    ok_b = wait_active(ENG_B)
    record("B politique activée après libération A", ok_b, buf.strip().splitlines()[-1] if buf else "")
    expect_eventually("B DNS other.test autorisé", "dns", "other.test", "OK")
    expect_eventually("B HTTP other.test autorisé", "http", "other.test", "OK")
    expect("B DNS target.test (ancien A) refusé", "dns", "target.test", "REFUSE")
    expect("B HTTP target.test (ancien A) refusé", "http", "target.test", "REFUSE")
    touch_activation()
    read_bg(hold_b, "activation confirmee", timeout=30)
    out = driver("revoke", ENG_B)
    record("révocation signée B publiée", "RESULTAT:OK revoke-publish" in out.stdout, out.stdout.strip())
    record("sas désactivé après révocation B", wait_inactive(ENG_B))
    expect("après révocation B DNS other.test refusé", "dns", "other.test", "REFUSE")
    try:
        hold_b.communicate(timeout=60)
    except subprocess.TimeoutExpired:
        hold_b.kill()
        hold_b.communicate()

    print("== Redémarrage du sas : aucune réactivation spontanée ==")
    compose("restart", "egress-gateway", timeout=120)
    time.sleep(6)
    expect("après restart sas DNS other.test toujours refusé", "dns", "other.test", "REFUSE")
    out = driver("lock-attempt", ENG_A)
    record("A reprend le verrou après B (epoch monotone)", "RESULTAT:OK lock-attempt" in out.stdout, out.stdout.strip())

    print("== Chaîne complète PhaseRunner -> Arq -> Worker -> M2 -> sas ==")
    phase = driver_bg("phase-run", ENG_A)
    buf = read_bg(phase, "politique publiee", timeout=120)
    ok_p = wait_active(ENG_A)
    record("PhaseRunner politique activée avant modules", ok_p, buf.strip().splitlines()[-1] if buf else "")
    expect_eventually("PhaseRunner DNS target.test autorisé", "dns", "target.test", "OK")
    expect_eventually("PhaseRunner HTTP target.test autorisé", "http", "target.test", "OK")
    out = driver("lock-attempt", ENG_B)
    record("B verrou refusé pendant run PhaseRunner A", "RESULTAT:REFUSE lock-attempt" in out.stdout, out.stdout.strip())
    touch_activation()
    try:
        rest, _ = phase.communicate(timeout=600)
    except subprocess.TimeoutExpired:
        phase.kill()
        rest, _ = phase.communicate()
    record(
        "PhaseRunner run terminé (status completed)",
        "RESULTAT:OK phase-run status=completed" in rest,
        rest.strip().splitlines()[-1] if rest.strip() else "",
    )
    phase_exec_status = psql_scalar(
        "select pe.status from phase_execution pe join engagements e on e.id=pe.engagement_id "
        f"where e.id='{ENG_A}' order by pe.started_at desc limit 1;"
    )
    record("PhaseExecution persistée completed (PG)", phase_exec_status == "completed", phase_exec_status)
    record("sas désactivé après run (révocation de fin)", wait_inactive(ENG_A))
    expect("après run DNS target.test refusé (révocation de fin)", "dns", "target.test", "REFUSE")

    print("== Sous-job httpx réel + persistance d'asset ==")
    assets_before = psql_scalar(
        f"select count(*) from eng_{ENG_A.replace('-', '')}.assets where in_scope;"
    )
    httpx_task = driver_bg("httpx-task", ENG_A)
    buf = read_bg(httpx_task, "politique publiee", timeout=120)
    record("httpx-task politique publiée", "RESULTAT:OK httpx-task politique publiee" in buf, buf.strip().splitlines()[-1] if buf.strip() else "")
    # M2 — garde d'activation (voir `_wait_serving`) : ne lever le marqueur
    # que lorsque le sas sert réellement la politique (dns+http+https), sinon
    # le sous-job httpx peut s'exécuter avant l'application du fragment
    # (items=0 — race constatée en CI run 52635982560).
    if not _wait_serving("target.test"):
        print(
            "[WARN] sas pas confirmé servant target.test en 30 s — marqueur "
            "levé quand même ; un échec httpx-task aurait cette cause racine.",
            file=sys.stderr,
        )
    touch_activation()
    try:
        rest, _ = httpx_task.communicate(timeout=300)
    except subprocess.TimeoutExpired:
        httpx_task.kill()
        rest, _ = httpx_task.communicate()
    record(
        "httpx-task exécuté via Arq+fencing (outil réel, sortie parsée)",
        "RESULTAT:OK httpx-task" in rest and "status=done" in rest and "items=0" not in rest,
        rest.strip().splitlines()[-1] if rest.strip() else "",
    )
    assets = psql_scalar(
        f"select count(*) from eng_{ENG_A.replace('-', '')}.assets where in_scope;"
    )
    fresh = "inserted=1" in rest
    dedup_ok = assets not in ("", "0") and (assets_before not in ("", "0") or fresh)
    record(
        "asset in-scope persisté dans le schéma engagement"
        + (" (insertion fraîche)" if fresh else " (dédup : déjà persisté antérieurement)"),
        fresh or dedup_ok,
        f"before={assets_before} after={assets} fresh={fresh}",
    )
    out = driver("revoke", ENG_A)
    record("révocation de fin httpx-task publiée", "RESULTAT:OK revoke-publish" in out.stdout, out.stdout.strip())
    record("sas désactivé après httpx-task", wait_inactive(ENG_A))

    print("== Fencing périmé côté Worker ==")
    out = driver("stale-tool", timeout=120)
    record(
        "run_tool fencing périmé refusé avant exécution",
        "status=failed" in out.stdout and "fencing_lost" in out.stdout,
        out.stdout.strip(),
    )

    if not skip_redis_loss:
        # B5.2.5.2 (ex-B5.2.1.9 §Redis-loss adapté à B5.2.5.1) : le Worker
        # résilient SURVIT à la perte Redis — aucun redémarrage manuel de
        # `worker`/`worker-netinit` n'est attendu ni effectué. Seul Redis est
        # rétabli ; la reprise du polling est prouvée par un job NEUF traité
        # par le même conteneur (PID inchangé).
        print("== Perte Redis pendant un sous-job : fail-closed, Worker survivant (B5.2.5.1) ==")
        pid_before = container_pid("worker")
        record("PID conteneur worker connu avant perte Redis", bool(pid_before), pid_before)
        sleeper = driver_bg("enqueue-sleep", ENG_A, "60")
        buf = read_bg(sleeper, "enqueue-sleep", timeout=60)
        record("sous-job sleep enqueued avec fencing valide", "RESULTAT:OK enqueue-sleep" in buf, buf.strip())
        time.sleep(3)
        ps_before = worker_ps()
        record("processus sleep présent dans le Worker", "/bin/sleep 60" in ps_before or "sleep 60" in ps_before, "")
        compose("stop", "redis", timeout=120)
        deadline = time.time() + 30
        ps_after = worker_ps()
        while "sleep 60" in ps_after and time.time() < deadline:
            time.sleep(1)
            ps_after = worker_ps()
        record("sleep tué après perte Redis (fail-closed)", "sleep 60" not in ps_after, "")
        try:
            sleeper.kill()
            sleeper.communicate(timeout=30)
        except Exception:
            pass
        # M2 — passation propre au harnais suivant (b5236) : `sleeper.kill()`
        # ne tue que le client hôte `docker compose exec` ; le processus
        # driver DANS le conteneur gateway peut survivre (comportement
        # Docker exec non déterministe) et son watchdog renouvelle alors le
        # bail d'ENG_A pendant toute la fenêtre sleep+35 s — le hold de
        # b5236 pouvait être refusé « verrou indisponible » (CI run
        # 52727674256 : hold 15 s après le kill, 9/10). Le processus
        # conteneur est tué ici, immédiatement (classe de caractères
        # `enqueue[-]sleep` : le motif ne s'auto-atteche pas dans la cmdline
        # du shell) — le watchdog cesse alors de renouveler. L'attente de
        # libération du bail est faite PLUS BAS, après le redémarrage de
        # Redis : le TTL du bail est gelé pendant la panne (Redis stoppé),
        # il ne peut expire que Redis de nouveau opérationnel.
        compose(
            "exec", "-T", "gateway", "sh", "-c",
            "for p in /proc/[0-9]*/cmdline; do "
            "if grep -q 'enqueue[-]sleep' \"$p\" 2>/dev/null; then "
            "pid=${p#/proc/}; pid=${pid%/cmdline}; kill -9 \"$pid\" 2>/dev/null; "
            "fi; done; true",
            timeout=30,
        )
        pid_after_loss = container_pid("worker")
        record(
            "Worker SURVIT à la perte Redis (même PID conteneur, aucun redémarrage)",
            bool(pid_before) and pid_after_loss == pid_before,
            f"before={pid_before} after={pid_after_loss}",
        )
        compose("up", "-d", "redis", timeout=180)
        worker_up = wait_worker_up(timeout=120)
        record("Worker répond après rétablissement Redis (sans redémarrage manuel)", worker_up)
        # M2 — attente de la libération NATURELLE du bail d'ENG_A (expiration
        # TTL ≤ lease après la mort du watchdog, Redis operationnel) : la
        # clé de verrou n'est JAMAIS supprimée de force (invariant
        # fencing/DEC-010). `lock-attempt` acquire+release immédiat : vérifie
        # ET laisse le verrou libre pour le harnais suivant.
        for _ in range(30):
            out = driver("lock-attempt", ENG_A, timeout=30)
            if "RESULTAT:OK lock-attempt" in out.stdout:
                break
            time.sleep(1)
        else:
            print(
                "[WARN] bail ENG_A non libéré après 30 s (Redis opérationnel) "
                "— processus driver orphelin possible dans le conteneur "
                "gateway ; b5236 pourrait être refusé « verrou indisponible ».",
                file=sys.stderr,
            )
        pid_final = container_pid("worker")
        record("PID conteneur worker toujours inchangé", pid_final == pid_before and bool(pid_before), f"before={pid_before} after={pid_final}")
        out = driver("enqueue-echo", timeout=120)
        record(
            "nouveau job traité après récupération (reprise automatique du polling)",
            "RESULTAT:OK enqueue-echo" in out.stdout
            and "status=done" in out.stdout
            and "b5252-recovery-ok" in out.stdout,
            out.stdout.strip(),
        )
        line = probe("dns", "target.test")
        record("Redis restauré, Worker répond (DNS toujours refusé sans politique)", line.startswith("RESULTAT:REFUSE"), f"({line})")

    failed = [r for r in RESULTS if not r[1]]
    if junit_path:
        write_junit(junit_path)
    print(f"\n== BILAN : {len(RESULTS) - len(failed)}/{len(RESULTS)} vérifications ==")
    for name, _ok, detail in failed:
        print(f"  ÉCHEC : {name} {detail}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
