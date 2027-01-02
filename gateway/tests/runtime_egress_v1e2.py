"""Harnais runtime V1-E2 (P1a.5.3) — cycle Egress de production, stack réelle.

Exécuté sur l'hôte de développement : orchestre les conteneurs réels
(docker compose) et démontre la chaîne complète du parcours officiel :

    verrou DEC-010 → politique générée+signée → publication atomique →
    activation confirmée par ACCUSÉ watcher (§9.2) → clé informative →
    sonde Worker avec contexte de politique (§9.4) → tâche réseau fencée
    → révocation prouvée par accusé (A4) → deny effectif.

Niveaux de preuve (DEC-012 D6) : ce harnais est la preuve RUNTIME Docker
(R) et E2E du parcours Run API. Les niveaux U/I relèvent des suites
pytest (`test_egress_cycle_v1e2.py`, `test_runs_api_v1e2.py`).

Prérequis (voir egress-gateway/README.md) :
  EGRESS_DYNAMIC=1 EGRESS_WATCHER_ENABLED=1 EGRESS_DNS_UPSTREAM=127.0.0.11
  docker compose --profile egress-test up -d --build ...
  clés Ed25519 provisionnées dans egress-gateway/keys/ (gitignored)
  (bash gateway/scripts/provision_egress_runtime.sh keys|env)

Usage (depuis la racine du dépôt) :
  python3 gateway/tests/runtime_egress_v1e2.py [--junit PATH]

Environnement de TEST isolé explicitement identifié (EGRESS_ENVIRONMENT=test,
alias `.test` RFC 6761 uniquement, aucune cible externe, aucun engagement
réel). Trafic limité aux sources OSINT passives de l'allowlist B (motif
subfinder passif, precedent harnais B5.2.1.9) et à la cible locale de test.
Code de sortie 0 ssi toutes les vérifications attendues passent.
Aucun secret affiché ; empreintes de politiques tronquées (publiques).
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

# ruff: noqa: S603, S607, S608, S310, S112, S108, E501 — argv contrôlés
# ("docker", "compose", "python3", "psql"), chemins dans les conteneurs,
# sondes mono-ligne, URL locale fixe (127.0.0.1), SQL construit depuis des
# UUID de test figés + run_id retourné par l'API locale, poll d'accusés en
# cours d'écriture (continue journalisé par le bilan).
REPO = pathlib.Path(__file__).resolve().parents[2]
CHECK = REPO / "gateway" / "tests" / "e2e_worker_check.py"
DRIVER = REPO / "gateway" / "tests" / "e2e_v1e2_driver.py"
DYNAMIC = REPO / "egress-gateway" / "dynamic"
RECEIPTS = REPO / "egress-gateway" / "receipts"
NS = uuid.UUID("65132651-6513-4651-8651-651365136513")
ENG_A = str(uuid.uuid5(NS, "v1e2-engagement-a"))
ENG_B = str(uuid.uuid5(NS, "v1e2-engagement-b"))
GATEWAY_URL = "http://127.0.0.1:8001"

ENV = {
    **os.environ,
    "EGRESS_DYNAMIC": os.environ.get("EGRESS_DYNAMIC", "1"),
    "EGRESS_WATCHER_ENABLED": os.environ.get("EGRESS_WATCHER_ENABLED", "1"),
    "EGRESS_DNS_UPSTREAM": os.environ.get("EGRESS_DNS_UPSTREAM", "127.0.0.11"),
    # Garde B5.2.5.3 : environnement de test explicite (jamais production).
    "EGRESS_ENVIRONMENT": os.environ.get("EGRESS_ENVIRONMENT", "test"),
    # Alias locaux contrôlés résolus vers des IP Docker privées : exemption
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


def read_bg(proc: subprocess.Popen[str], needle: str, timeout: float = 180) -> str:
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


def wait_proc(proc: subprocess.Popen[str], timeout: float = 300) -> str:
    assert proc.stdout is not None
    try:
        return proc.stdout.read() or ""
    except Exception:  # noqa: BLE001
        return ""


def receipt_files(engagement: str) -> list[pathlib.Path]:
    return sorted(RECEIPTS.glob(f"receipt-{engagement}-v*.json"))


def read_receipt(path: pathlib.Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def wait_receipt(engagement: str, outcome: str, timeout: float = 60) -> dict | None:
    """Attend (borné) un accusé d'issue donnée pour l'engagement (poll 1 s
    côté hôte — le watcher du sas poll à ~2 s)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        for path in receipt_files(engagement):
            try:
                data = read_receipt(path)
            except Exception:  # noqa: BLE001 — accusé en cours d'écriture
                continue
            if data.get("outcome") == outcome:
                return data
        time.sleep(1)
    return None


def redis_get(key: str) -> str:
    out = compose("exec", "-T", "redis", "redis-cli", "get", key, timeout=30)
    return (out.stdout or "").strip()


def psql_scalar(query: str) -> str:
    out = compose(
        "exec", "-T", "postgres",
        "psql", "-U", "tegbessou_app", "-d", "tegbessou", "-t", "-A", "-c", query,
        timeout=60,
    )
    return (out.stdout or "").strip()


def wait_serving(domain: str, timeout: float = 40.0) -> bool:
    """Attend (borné) que le sas serve réellement `domain` depuis le Worker
    (DNS + HTTP + HTTPS) — exactement les chemins du sous-processus httpx."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if probe("dns", domain).startswith("RESULTAT:OK"):
            if probe("http", domain).startswith("RESULTAT:OK") and probe(
                "https", domain
            ).startswith("RESULTAT:OK"):
                return True
        time.sleep(1)
    return False


def wait_not_serving(domain: str, timeout: float = 40.0) -> bool:
    """Attend (borné) le DENY effectif (nouvelles connexions refusées)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not probe("dns", domain).startswith("RESULTAT:OK"):
            return True
        time.sleep(1)
    return False


def api_login() -> str:
    body = json.dumps(
        {"email": "v1e2-runtime@tegbessou-v1e2.dev", "password": "v1e2-runtime-pw"}
    ).encode()
    req = urllib.request.Request(
        f"{GATEWAY_URL}/auth/login",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 — URL locale fixe
        data = json.loads(resp.read().decode())
    return str(data["access_token"])


def api_post(path: str, token: str, payload: dict | None = None) -> tuple[int, dict]:
    body = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        f"{GATEWAY_URL}{path}",
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310
            return resp.status, json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read().decode() or "{}")
        except Exception:  # noqa: BLE001
            return exc.code, {}


def api_get(path: str, token: str) -> tuple[int, dict]:
    req = urllib.request.Request(
        f"{GATEWAY_URL}{path}",
        headers={"Authorization": f"Bearer {token}"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
            return resp.status, json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read().decode() or "{}")
        except Exception:  # noqa: BLE001
            return exc.code, {}


def pre_clean() -> None:
    """Pré-nettoyage du volume de TEST (gitignored, éphémère par design).

    Une politique ACTIVE résiduelle (run interrompu avant révocation —
    p. ex. échec de confirmation d'activation) est un candidat valide que
    le watcher refuse de désactiver seul : la séquentialité v1 la maintient
    en état AMBIGUOUS fail-closed tant qu'elle n'expire pas (contrat DEC-010
    — jamais de fusion, jamais de désactivation silencieuse). Le harnais
    doit donc démarrer sur un volume propre : suppression des politiques et
    accusés résiduels (TOUS engagements — volume de test dédié aux
    harnais), puis recréation du sas pour un état watcher neuf (état
    mémoire `active` + plancher anti-rejeu `active.json`).
    """
    removed = 0
    for path in sorted(DYNAMIC.iterdir()):
        if path.is_dir():
            shutil.rmtree(path, ignore_errors=True)
            removed += 1
        elif path.name != ".gitkeep":
            path.unlink(missing_ok=True)
    for path in sorted(RECEIPTS.iterdir()):
        if path.name != ".gitkeep":
            path.unlink(missing_ok=True)
    # Un bail retenu d'une exécution précédente (incident de révocation A4,
    # watchdog vivant dans le processus Gateway) bloquerait la séquentialité
    # v1 : le processus Gateway est redémarré ( watchdog mort) et l'expiration
    # du bail (≤ durée du lease) est attendue — jamais de suppression aveugle
    # d'un verrou potentially détenu.
    compose("restart", "gateway")
    deadline = time.time() + 90
    while time.time() < deadline:
        holder = compose("exec", "-T", "redis", "redis-cli", "get", "egress:lock", timeout=30)
        if (holder.stdout or "").strip() in ("", "(nil)"):
            break
        time.sleep(2)
    if removed:
        compose("up", "-d", "--force-recreate", "egress-gateway")
    deadline = time.time() + 120
    while time.time() < deadline:
        out = compose("ps", "egress-gateway", "--format", "{{.Status}}", timeout=30)
        if "healthy" in (out.stdout or ""):
            break
        time.sleep(2)
    record(
        "S-pre nettoyage volume test + état watcher neuf",
        True,
        f"{removed} répertoire(s) d'engagement supprimé(s)",
    )


def main() -> int:
    junit_path = ""
    if "--junit" in sys.argv:
        idx = sys.argv.index("--junit")
        if idx + 1 < len(sys.argv):
            junit_path = sys.argv[idx + 1]

    pre_clean()
    compose("cp", "gateway/tests/e2e_v1e2_driver.py", "gateway:/tmp/driver.py")
    out = driver("setup")
    record(
        "S0 setup engagements V1-E2 + agent runtime",
        "RESULTAT:OK setup" in out.stdout,
        out.stdout.strip().splitlines()[-1] if out.stdout else out.stderr[-200:],
    )
    if "RESULTAT:OK setup" not in out.stdout:
        print("\n[ABORT] Setup échoué — vérifier le provisionnement "
              "(provision_egress_runtime.sh keys/env) et la stack dynamique.",
              file=sys.stderr)
        return _bilan(junit_path)

    # ------------------------------------------------------------------ #
    # S1 — Chaîne complète : verrou → cycle (publication+accusé) →      #
    #       service réel → clé informative → révocation prouvée → deny. #
    # ------------------------------------------------------------------ #
    hold = driver_bg("cycle-hold", ENG_A, "50")
    activation_line = read_bg(hold, "RESULTAT:", timeout=120)
    record(
        "S1a cycle-activate (fabrication production, accusé attendu)",
        "RESULTAT:OK cycle-activate" in activation_line,
        activation_line.strip().splitlines()[-1] if activation_line.strip() else "",
    )
    activated = wait_receipt(ENG_A, "activated", timeout=60)
    record(
        "S1b accusé watcher 'activated' sur volume partagé",
        activated is not None,
        f"hash={str(activated.get('content_hash'))[:12]}" if activated else "absent",
    )
    if activated is not None:
        record(
            "S1c accusé lié version+contenu+instance",
            activated.get("engagement_id") == ENG_A
            and isinstance(activated.get("policy_version"), int)
            and bool(activated.get("content_hash"))
            and bool(activated.get("watcher_instance"))
            and activated.get("status") == "active",
            f"version={activated.get('policy_version')}",
        )
    # R1-B2 (V1-E2-R1) : l'accusé watcher est ancré à l'epoch du bail qui a
    # publié la politique (epoch publié par le driver dans la ligne d'activation).
    _m_epoch = re.search(r"epoch=(\d+)", activation_line or "")
    lease_epoch = int(_m_epoch.group(1)) if _m_epoch else None
    record(
        "S1k accusé ancré à l'epoch du bail (R1-B2)",
        activated is not None
        and lease_epoch is not None
        and activated.get("fencing_epoch") == lease_epoch,
        f"accusé_epoch={activated.get('fencing_epoch') if activated else '-'} "
        f"bail_epoch={lease_epoch}",
    )
    record(
        "S1d service réel depuis le Worker (DNS+HTTP+HTTPS target.test)",
        wait_serving("target.test"),
        "",
    )
    record(
        "S1e deny de la cible hors politique (other.test)",
        not probe("dns", "other.test").startswith("RESULTAT:OK"),
        probe("dns", "other.test"),
    )
    info_key = redis_get(f"egress:policy:active:{ENG_A}")
    record(
        "S1f clé informative posée (complément — jamais autorité)",
        info_key not in ("", "(nil)") and json.loads(info_key or "{}").get("engagement_id") == ENG_A,
        info_key[:80],
    )
    # Révocation par le même cycle (accusé de désactivation attendu).
    revoke_line = read_bg(hold, "RESULTAT:", timeout=180)
    record(
        "S1g cycle-revoke confirmé par accusé (A4)",
        "RESULTAT:OK cycle-revoke confirmed=True" in revoke_line,
        revoke_line.strip().splitlines()[-1] if revoke_line.strip() else "",
    )
    deactivated = wait_receipt(ENG_A, "deactivated_revoked", timeout=30)
    record(
        "S1h accusé 'deactivated_revoked' sur volume partagé",
        deactivated is not None,
        f"version={deactivated.get('policy_version') if deactivated else '-'}",
    )
    record(
        "S1i deny effectif après révocation (nouvelles connexions refusées)",
        wait_not_serving("target.test"),
        "",
    )
    time.sleep(2)
    info_key_after = redis_get(f"egress:policy:active:{ENG_A}")
    record(
        "S1j clé informative supprimée à la révocation prouvée",
        info_key_after in ("", "(nil)"),
        info_key_after[:40],
    )
    wait_proc(hold, timeout=60)

    # ------------------------------------------------------------------ #
    # S2 — Tâche réseau fencée AVEC contexte de politique (sonde §9.4). #
    # ------------------------------------------------------------------ #
    out = driver("net-task", ENG_B, timeout=300)
    net_lines = [ln for ln in out.stdout.splitlines() if "net-task job=" in ln]
    _items_ok = False
    if net_lines:
        line = net_lines[0]
        match = re.search(r"items=(\d+)", line)
        _items_ok = bool(match) and line.startswith("RESULTAT:OK") and int(match.group(1)) > 0
    record(
        "S2 tâche réseau fencée + contexte politique (httpx réel via sas)",
        _items_ok,
        net_lines[0] if net_lines else (out.stderr[-200:] if out.stderr else ""),
    )

    # ------------------------------------------------------------------ #
    # S3 — Sondes worker négatives : clé absente / clé incohérente.     #
    # ------------------------------------------------------------------ #
    out = driver("policy-probe-negative", timeout=240)
    record(
        "S3 sondes worker : policy_activation_unconfirmed + policy_context_mismatch",
        "RESULTAT:OK policy-probe" in out.stdout,
        out.stdout.strip().splitlines()[-1] if out.stdout else out.stderr[-200:],
    )

    # ------------------------------------------------------------------ #
    # S4 — Ancien détenteur republiant avec son ancien bail : refus.    #
    # ------------------------------------------------------------------ #
    out = driver("stale-republish", ENG_A, timeout=120)
    record(
        "S4 ancien bail (token périmé) : publication refusée (fencing)",
        "RESULTAT:OK stale-republish refusée" in out.stdout,
        out.stdout.strip().splitlines()[-1] if out.stdout else out.stderr[-200:],
    )

    # ------------------------------------------------------------------ #
    # S4b — R1-B2 : finalisation refusée si l'accusé n'est pas ancré au  #
    #       fencing courant (epoch autre/invalide), acceptée sinon.      #
    # ------------------------------------------------------------------ #
    out = driver("epoch-negative", ENG_A, timeout=120)
    record(
        "S4b epoch négatif : accusé d'une autre autorité / epoch invalide refusés",
        "RESULTAT:OK epoch-negative" in out.stdout,
        out.stdout.strip().splitlines()[-1] if out.stdout else out.stderr[-200:],
    )

    # ------------------------------------------------------------------ #
    # S4c — R2-A : bail remplacé pendant l'attente de l'accusé de       #
    # révocation ⇒ finalisation administrative refusée par l'ancien     #
    # propriétaire (PG non confirmée, clé informative préservée).       #
    # ------------------------------------------------------------------ #
    out = driver("revoke-lease-replaced", ENG_A, timeout=240)
    record(
        "S4c R2-A bail remplacé pendant révocation : finalisation refusée (fail-closed)",
        "RESULTAT:OK revoke-lease-replaced" in out.stdout,
        out.stdout.strip().splitlines()[-1] if out.stdout else out.stderr[-200:],
    )

    # ------------------------------------------------------------------ #
    # S4f — R3 : takeover APRÈS commit provisoire de A. B (epoch N+1)    #
    # réalise activate+revoke définitifs réels (sa ligne journal et le  #
    # run lui appartiennent), puis A tente sa confirmation post-commit  #
    # ⇒ refusée, compensation limitée à la ligne de A, état de B intact.#
    # ------------------------------------------------------------------ #
    out = driver("revoke-postcommit-takeover", ENG_A, timeout=300)
    record(
        "S4f R3 takeover post-commit : compensation conditionnelle, état successeur intact",
        "RESULTAT:OK revoke-postcommit-takeover" in out.stdout,
        out.stdout.strip().splitlines()[-1] if out.stdout else out.stderr[-200:],
    )

    # ------------------------------------------------------------------ #
    # S4d — R2-B : epoch retiré du document publié ⇒ watcher réel       #
    # rejette (aucun accusé positif) ; epoch restauré ⇒ activation      #
    # avec accusé portant exactement l'epoch du bail.                   #
    # ------------------------------------------------------------------ #
    out = driver("epoch-tamper", ENG_B, timeout=240)
    record(
        "S4d R2-B document altéré (epoch absent) rejeté, restauré activé",
        "RESULTAT:OK epoch-tamper" in out.stdout,
        out.stdout.strip().splitlines()[-1] if out.stdout else out.stderr[-200:],
    )

    # ------------------------------------------------------------------ #
    # S4e — R2-B frontières de volume effectives (montages réels) :     #
    # le sas ne peut pas écrire les politiques, la Gateway ne peut pas  #
    # écrire les accusés. L'altération de l'epoch exige donc l'accès   #
    # écrivain Gateway (domaine de confiance du publisher signataire). #
    # ------------------------------------------------------------------ #
    # Tentatives d'ÉCRITURE réelles (sonde) : `test -w` busybox en root
    # suit les bits de mode et ment sur un montage RO — seul le touch fait
    # foi (EROFS attendu côté sas sur le volume politiques, côté Gateway
    # sur le volume accusés).
    sas_write = compose(
        "exec", "-T", "egress-gateway", "touch", "/etc/egress/dynamic/.probe-s4e",
        timeout=60,
    )
    gw_write_policy = compose(
        "exec", "-T", "gateway", "touch", "/etc/egress/dynamic/.probe-s4e", timeout=60
    )
    compose("exec", "-T", "gateway", "rm", "-f", "/etc/egress/dynamic/.probe-s4e", timeout=60)
    gw_write_receipts = compose(
        "exec", "-T", "gateway", "touch", "/etc/egress/receipts/.probe-s4e", timeout=60
    )
    record(
        "S4e frontières volume : sas RO sur politiques, Gateway RW policy / RO receipts",
        sas_write.returncode != 0
        and gw_write_policy.returncode == 0
        and gw_write_receipts.returncode != 0,
        f"sas_policy_touch={sas_write.returncode} gw_policy_touch={gw_write_policy.returncode} "
        f"gw_receipts_touch={gw_write_receipts.returncode}",
    )

    # ------------------------------------------------------------------ #
    # S5 — E2E Run API officiel : lancement réseau → cycle → run soldé  #
    #       → journal PG (activation prouvée, révocation confirmée).    #
    # ------------------------------------------------------------------ #
    try:
        token = api_login()
    except Exception as exc:  # noqa: BLE001
        token = ""
        record("S5a login API runtime", False, str(exc)[:120])
    if token:
        record("S5a login API runtime (lead)", True)
        status, body = api_post(
            f"/engagements/{ENG_A}/runs",
            token,
            {"phase": "recon", "egress": {"lease_ms": 30000}},
        )
        record(
            "S5b lancement Run API (module réseau, mode dynamique + cycle)",
            status == 202,
            f"HTTP {status} {str(body)[:120]}",
        )
        run_id = body.get("run_id", "")
        final: dict = {}
        if run_id:
            deadline = time.time() + 240
            while time.time() < deadline:
                st, data = api_get(f"/engagements/{ENG_A}/runs/{run_id}", token)
                final = data if st == 200 else {}
                if final.get("status") in ("completed", "failed"):
                    break
                time.sleep(2)
            record(
                "S5c run réseau soldé completed via le parcours officiel",
                final.get("status") == "completed",
                f"status={final.get('status')} error={str(final.get('error'))[:100]}",
            )
        log_row = psql_scalar(
            "SELECT policy_version || '|' || COALESCE(activated_at::text,'NULL') || '|' "
            "|| COALESCE(ack_content_hash,'NULL') FROM egress_policy_log "
            f"WHERE engagement_id = '{ENG_A}' AND activated_at IS NOT NULL "
            "ORDER BY policy_version DESC LIMIT 1"
        )
        parts = log_row.split("|") if log_row else []
        record(
            "S5d egress_policy_log : activation prouvée (activated_at + ack)",
            len(parts) == 3 and parts[1] != "NULL" and parts[2] != "NULL",
            log_row[:120],
        )
        # La révocation prouvée (PhaseRunner `finally`) est soldée APRÈS le
        # statut `completed` du run : attendre (borné) la confirmation, puis
        # la libération effective du verrou — pas de course sur l'état.
        rev_state = "pending"
        deadline = time.time() + 90
        while time.time() < deadline:
            rev_state = psql_scalar(
                (
                    "SELECT COALESCE(revocation_state,'NULL') FROM phase_execution "
                    f"WHERE id = '{run_id}'"
                )
                if run_id
                else "SELECT 'no-run'"
            )
            if rev_state != "pending":
                break
            time.sleep(1)
        record(
            "S5e release gate : run révoqué 'confirmed' (libération légitime)",
            rev_state == "confirmed",
            rev_state[:80],
        )
        # Libération effective : `_drive_and_release` libère après le gate
        # d'état — polling borné (pas de course).
        holder = redis_get("egress:lock")
        deadline = time.time() + 60
        while time.time() < deadline and holder not in ("", "(nil)"):
            time.sleep(1)
            holder = redis_get("egress:lock")
        record(
            "S5f verrou libéré après run (pas de rétention fantôme)",
            holder in ("", "(nil)"),
            holder[:80],
        )

    return _bilan(junit_path)


def _bilan(junit_path: str) -> int:
    failed = [r for r in RESULTS if not r[1]]
    if junit_path:
        import xml.etree.ElementTree as ET

        suite = ET.Element(
            "testsuite",
            {
                "name": "runtime_egress_v1e2",
                "tests": str(len(RESULTS)),
                "failures": str(len(failed)),
                "errors": "0",
            },
        )
        for name, ok, detail in RESULTS:
            tc = ET.SubElement(suite, "testcase", {"classname": "v1e2", "name": name})
            if not ok:
                failure = ET.SubElement(tc, "failure", {"message": detail or name})
                failure.text = detail
        path = pathlib.Path(junit_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        ET.ElementTree(suite).write(path, encoding="utf-8", xml_declaration=True)
    print(f"\n== BILAN V1-E2 : {len(RESULTS) - len(failed)}/{len(RESULTS)} vérifications ==")
    for name, _ok, detail in failed:
        print(f"  ÉCHEC : {name} {detail}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
