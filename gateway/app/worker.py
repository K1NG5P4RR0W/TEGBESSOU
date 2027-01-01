"""Worker arq isolé — E1 (plomberie) + E3b (subfinder réel) + E3 final (httpx réel) + AgentTask.

Ce worker ne connaît QUE Redis (pas de credentials PostgreSQL, pas de secret).
Il exécute une commande via un tableau d'arguments typé (jamais `shell=True`),
la normalise, et renvoie le résultat à la gateway via le résultat du job arq.
C'est la gateway (voir `app/services/execution.py`) qui persiste en base et
journalise — le worker n'écrit jamais en base.

`run_noop` (E1) n'ouvre aucun réseau externe. `run_subfinder` (E3b, passif) et
`run_httpx` (E3 final, actif) sortent réellement vers le réseau — via le sas
d'egress (E3a), jamais en direct (le worker n'a aucune route Internet
directe) : subfinder par l'allowlist B (sources OSINT), httpx par l'allowlist
A (cible in-scope de l'engagement). Les trois tâches partagent le même modèle
d'exécution (`_run_subprocess`) : timeout + kill switch identiques.

`run_agent_task` exécute une AgentTask complète : récupère le contexte,
vérifie les permissions, exécute le module autorisé, retourne un AgentResult.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import signal
import stat
import time
import uuid
from typing import Any

from arq.connections import RedisSettings
from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.agents.contracts import (
    AgentContext,
    AgentError,
    AgentResult,
    AgentResultStatus,
    AgentTask,
)
from app.core.config import settings
from app.execution.agent_task_gate import AgentTaskGate
from app.execution.arq_adapter import (
    AGENT_TASK_CANCEL_PREFIX,
    _agent_context_key,
)
from app.execution.module_registry import (
    KNOWN_NETWORK_MODULE_IDS,
    requires_network_from_config,
)
from app.execution.worker_resilience import (
    ResilientWorker,
    resume_refusal_reason,
)
from app.execution.worker_tool_adapter import WorkerToolAdapter
from app.modules.recon_m1_osint import OSINTModule
from app.modules.recon_m2_subdomains import SubdomainModule
from app.security.agent_permissions import AgentPermissionError, AgentPermissions
from app.security.egress_lock import fencing_current, log_fencing_refusal
from app.security.egress_policy_activation import (
    check_policy_activation,
    valid_policy_context,
)

logger = logging.getLogger(__name__)

_CANCEL_POLL_SECONDS = 0.2
_MAX_STDOUT_BYTES = 64 * 1024

# DEC-013 TC-5 / V1-E1-R1 : l'exemption locale de `run_noop` repose sur
# l'IDENTITÉ de l'exécutable, pas sur son nom. Seuls ces chemins système
# EXACTS (les trois commandes réellement exposées par `POST /tasks/noop`,
# dans leurs deux formes canoniques Debian — `/bin` étant un lien vers
# `/usr/bin`) peuvent bénéficier de l'exemption. Tout autre argv passé à
# `run_noop` — nom nu, chemin relatif, chemin `..`, même nom dans /tmp, lien
# symbolique hors liste, binaire inconnu — est classé réseau et exige un
# fencing vérifiable (refus par défaut).
_LOCAL_NOOP_EXECUTABLES = frozenset(
    {
        "/bin/echo",
        "/usr/bin/echo",
        "/bin/id",
        "/usr/bin/id",
        "/bin/sleep",
        "/usr/bin/sleep",
    }
)

# Tâches de coupure de groupe planifiées en arrière-plan (cas annulation :
# voir `_schedule_group_kill`). Référence forte obligatoire — asyncio ne
# conserve que des références faibles sur les tâches fire-and-forget.
_BACKGROUND_KILLS: set[asyncio.Task[None]] = set()


def _schedule_group_kill(proc: asyncio.subprocess.Process) -> None:
    """Planifie la coupe du groupe de processus sans point d'attente.

    Utilisé sur les chemins où aucun `await` n'est fiable (annulation en
    cours, `finally`) : la coupe (SIGTERM borné, SIGKILL, reap) s'achève en
    tâche de fond — aucun orphelin même si la tâche englobante meurt
    (B5.2.5.1).
    """
    task = asyncio.ensure_future(_kill_process_group(proc))
    _BACKGROUND_KILLS.add(task)
    task.add_done_callback(_BACKGROUND_KILLS.discard)


def _cancel_key(job_id: str) -> str:
    return f"job:cancel:{job_id}"


async def _watch_stop(
    redis: Redis, key: str, fencing: dict[str, Any] | None = None
) -> str:
    """Surveille annulation, kill switch global et validité du fencing.

    Retourne la raison d'arrêt. Poll à période fixe (0.2 s, alignée sur
    le watchdog de bail) : toute indisponibilité Redis rend le fencing
    non confirmé => arrêt fail-closed avec raison explicite
    ``redis_unavailable`` (B5.2.5.1) — jamais de poursuite d'opération
    réseau sans autorisation vérifiable.
    """
    while True:
        try:
            if await redis.get(key):
                return "cancelled"
            if await redis.get("system:kill_switch"):
                return "kill_switch"
            if fencing is not None and not await fencing_current(redis, fencing):
                return "fencing_lost"
        except (RedisError, OSError):
            # Redis injoignable : autorisation non vérifiable => arrêt.
            return "redis_unavailable"
        await asyncio.sleep(_CANCEL_POLL_SECONDS)


async def _watch_cancel(redis: Redis, key: str) -> None:
    """Compat : boucle jusqu'à ce que le kill switch soit posé par la gateway."""
    await _watch_stop(redis, key)


async def _kill_process_group(proc: asyncio.subprocess.Process) -> None:
    """SIGTERM au groupe, grâce bornée, SIGKILL, puis reap (aucun orphelin)."""
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        try:
            proc.terminate()
        except ProcessLookupError:
            return
    try:
        await asyncio.wait_for(proc.wait(), timeout=2.0)
        return
    except TimeoutError:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        proc.kill()
    await proc.wait()


def _system_executable_identity(path: str) -> bool:
    """V1-E1-R1 : identité d'exécutable système de confiance.

    Vrai seulement si `path` (déjà restreint à la liste exacte ci-dessus)
    est un fichier RÉGULIER, exécutable, propriété de root (uid 0), NON
    inscriptible par le groupe/les autres, et si tous ses répertoires
    parents sont également propriété de root et non inscriptibles — de
    sorte qu'un attaquant avec accès à la file (non-root) ne puisse ni
    usurper ni remplacer l'exécutable entre validation et lancement.
    Toute ambiguïté => False (refus de l'exemption => fencing requis).
    """
    try:
        st = os.stat(path)  # identité finale (lien symbolique résolu)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode):
        return False
    if not (st.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)):
        return False
    if st.st_uid != 0:
        return False
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return False
    if not os.access(path, os.X_OK):
        return False
    parent = os.path.dirname(path)
    while parent and parent != "/":
        try:
            dst = os.stat(parent)
        except OSError:
            return False
        if dst.st_uid != 0 or (dst.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
            return False
        parent = os.path.dirname(parent)
    return True


def _noop_local_identity_ok(candidate: str) -> bool:
    """V1-E1-R1 : exemption locale de `run_noop` fondée sur l'identité.

    Exige un chemin ABSOLU canonique (aucun composant vide/`.`/`..`, pas de
    barre finale), présent dans la liste EXACTE des exécutables approuvés,
    ET dont la cible résolue (`realpath`) reste dans cette liste (le lien
    `/bin -> /usr/bin` de Debian est donc toléré, tout lien sortant de la
    liste est refusé), ET une identité système de confiance (`_system_
    executable_identity`). Un nom nu, un chemin relatif, un même nom dans
    /tmp ou un lien substitué échouent => classé réseau (fencing requis).
    """
    if not candidate.startswith("/"):
        return False
    parts = candidate.split("/")
    if any(part in ("", ".", "..") for part in parts[1:-1]):
        return False
    if not parts[-1] or parts[-1] in (".", ".."):
        return False
    if candidate not in _LOCAL_NOOP_EXECUTABLES:
        return False
    resolved = os.path.realpath(candidate)
    if resolved not in _LOCAL_NOOP_EXECUTABLES:
        return False
    return _system_executable_identity(resolved)


def _noop_requires_network(args: object) -> bool:
    """DEC-013 TC-1/TC-5 + V1-E1-R1 : `run_noop` n'est local que pour un
    argv dont le premier élément est un EXÉCUTABLE SYSTÈME APPROUVÉ à son
    chemin exact et vérifié par identité (pas par nom). Tout le reste —
    argv vide, non-typé, nom nu, chemin relatif/`..`, même nom dans un
    répertoire non approuvé, lien substitué, binaire inconnu — est classé
    réseau (fencing obligatoire)."""
    if not isinstance(args, list) or not args or not all(isinstance(a, str) for a in args):
        return True
    return not _noop_local_identity_ok(args[0])


def _fencing_epoch(fencing: object) -> object:
    if isinstance(fencing, dict):
        epoch = fencing.get("epoch")
        if isinstance(epoch, int) and not isinstance(epoch, bool):
            return epoch
    return None


async def _run_subprocess(
    ctx: dict[str, Any],
    args: list[str],
    timeout_seconds: float,
    fencing: dict[str, Any] | None = None,
    *,
    requires_network: bool = True,
    policy_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Exécute une commande (args typés) et renvoie un résultat normalisé.

    Résultat : {status, stdout, exit_code, duration_ms, error}. status ∈
    {done, failed, killed}. Surveille en parallèle annulation, kill switch
    global et perte du fencing Egress (poll 0.2 s) ; toute perte tue le
    **groupe de processus** (SIGTERM borné puis SIGKILL, reap). Le réseau
    éventuellement ouvert par `args` passe par le sas d'egress (E3a),
    jamais en direct — le worker n'a aucune route Internet propre.
    """
    redis: Redis = ctx["redis"]
    job_id: str = str(ctx["job_id"])
    key = _cancel_key(job_id)
    start = time.monotonic()

    # Garde de reprise après perte Redis (B5.2.5.1) : un job enfilé avant
    # une perte connue et porteur d'aucun fencing vérifiable est refusé avec
    # un résultat explicite — aucun processus n'est lancé (reprise réseau
    # aveugle impossible). Un job porteur d'un fencing poursuit vers la
    # revérification existante ci-dessous (fail-closed).
    refusal = resume_refusal_reason(ctx, fencing)
    if refusal is not None:
        return {
            "status": "killed",
            "stdout": "",
            "exit_code": None,
            "duration_ms": 0,
            "error": refusal,
        }

    # DEC-013 TC-2/TC-4/TC-6 — autorité finale du worker : toute tâche
    # classée réseau exige un fencing présent ET courant MAINTENANT
    # (Redis injoignable => fencing_current False => refus). `None`
    # n'est jamais valide pour une tâche réseau, y compris après un
    # redémarrage worker (l'historique mémoire de perte ne fait pas foi).
    # Seule la classification locale contrôlée (TC-1/TC-5) exempte.
    if requires_network and not await fencing_current(redis, fencing):
        reason = "fencing_missing" if fencing is None else "fencing_lost"
        log_fencing_refusal(
            logger,
            component="worker._run_subprocess",
            engagement_id=(
                fencing.get("engagement_id") if isinstance(fencing, dict) else None
            ),
            epoch=_fencing_epoch(fencing),
            task_id=job_id,
            reason=reason,
        )
        return {
            "status": "failed",
            "stdout": "",
            "exit_code": None,
            "duration_ms": 0,
            "error": f"{reason}: fencing Egress absent, invalide ou périmé avant exécution",
        }

    # P1a.5.3 §9.4 (C3) — sonde complémentaire du worker : un job réseau
    # porteur d'un contexte de tâche de politique doit voir la clé
    # informative d'activation (posée par la Gateway APRÈS accusé watcher)
    # et ses champs cohérents avec le contexte et le fencing. La clé n'est
    # JAMAIS une autorité (la politique signée + le fencing Redis font
    # foi) : son absence refuse (fail-closed), comme son incohérence. Un
    # job SANS contexte de politique (harnais/chemin legacy) conserve le
    # comportement fencing seul de DEC-013 — limite documentée.
    if requires_network and policy_context is not None:
        if valid_policy_context(policy_context):
            _policy_ok, policy_reason = await check_policy_activation(
                redis, fencing=fencing, policy_context=policy_context
            )
        else:
            _policy_ok, policy_reason = False, "policy_context_mismatch"
        if not _policy_ok:
            log_fencing_refusal(
                logger,
                component="worker._run_subprocess",
                engagement_id=(
                    fencing.get("engagement_id") if isinstance(fencing, dict) else None
                ),
                epoch=_fencing_epoch(fencing),
                task_id=job_id,
                reason=policy_reason or "policy_probe_failed",
            )
            return {
                "status": "failed",
                "stdout": "",
                "exit_code": None,
                "duration_ms": int((time.monotonic() - start) * 1000),
                "error": (
                    f"{policy_reason}: activation de la politique Egress non "
                    "confirmée ou contexte incohérent avant exécution "
                    "(fail-closed, P1a.5.3 §9.4)"
                ),
            }

    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            start_new_session=True,
        )
    except (FileNotFoundError, PermissionError, OSError) as exc:
        return {
            "status": "failed",
            "stdout": "",
            "exit_code": None,
            "duration_ms": int((time.monotonic() - start) * 1000),
            "error": f"exécutable introuvable ou refusé : {exc}",
        }
    comm_task: asyncio.Task[tuple[bytes, bytes | None]] = asyncio.ensure_future(proc.communicate())
    watch_task: asyncio.Task[str] = asyncio.ensure_future(
        _watch_stop(redis, key, fencing if requires_network else None)
    )
    try:
        done, _pending = await asyncio.wait(
            {comm_task, watch_task}, timeout=timeout_seconds, return_when=asyncio.FIRST_COMPLETED
        )
        duration_ms = int((time.monotonic() - start) * 1000)

        if comm_task in done and proc.returncode is not None:
            if not watch_task.done():
                watch_task.cancel()
            stdout_bytes, _ = comm_task.result()
            status = "done" if proc.returncode == 0 else "failed"
            return {
                "status": status,
                "stdout": stdout_bytes[:_MAX_STDOUT_BYTES].decode("utf-8", errors="replace"),
                "exit_code": proc.returncode,
                "duration_ms": duration_ms,
                "error": None if status == "done" else f"exit_code={proc.returncode}",
            }

        # Arrêt demandé (watch) ou timeout : coupure réelle du groupe.
        reason = "timeout"
        if watch_task in done:
            try:
                reason = watch_task.result()
            except Exception:
                reason = "fencing_lost"  # Redis injoignable pendant la surveillance
        if not comm_task.done():
            comm_task.cancel()
        if not watch_task.done():
            watch_task.cancel()
        await _kill_process_group(proc)
        return {
            "status": "killed" if reason != "timeout" else "failed",
            "stdout": "",
            "exit_code": proc.returncode,
            "duration_ms": duration_ms,
            "error": reason,
        }
    finally:
        for t in (comm_task, watch_task):
            if not t.done():
                t.cancel()
        if proc.returncode is None:
            # Annulation (timeout arq `job_timeout`, abort, arrêt du worker)
            # ou exception inattendue : couper quand même le groupe de
            # processus — aucun orphelin, y compris les descendants
            # (B5.2.5.1). La coupe s'achève en tâche de fond.
            _schedule_group_kill(proc)
        with contextlib.suppress(Exception, asyncio.CancelledError):
            await redis.delete(key)


async def run_noop(
    ctx: dict[str, Any],
    args: list[str],
    timeout_seconds: float = 5.0,
    fencing: dict[str, Any] | None = None,
    policy_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """E1 : commande locale triviale et sûre, aucun réseau externe.

    DEC-013 : l'exemption locale n'est reconnue que pour un argv trivial
    allowlisté (`_noop_requires_network`) ; tout autre argv est réseau
    et exige un fencing vérifiable — vérifié ici, autorité finale.
    """
    requires_network = _noop_requires_network(args)
    if not requires_network:
        logger.info(
            "egress.fencing.exempt component=worker.run_noop task=%s "
            "reason=local_pure_classification",
            ctx.get("job_id"),
        )
    return await _run_subprocess(
        ctx,
        args,
        timeout_seconds,
        fencing,
        requires_network=requires_network,
        policy_context=policy_context,
    )


async def run_tool(
    ctx: dict[str, Any],
    args: list[str],
    timeout_seconds: float = 60.0,
    fencing: dict[str, Any] | None = None,
    policy_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Sous-job d'outil générique (B5.2.1.7) : argv produit par un wrapper M1/M2.

    Même surveillance que les autres fonctions (annulation + fencing +
    kill switch, coupure du groupe de processus). L'autorisation de
    l'outil/cible a été revérifiée par `WorkerToolAdapter` à l'enqueue
    et par le parent avant exécution. P1a.5.3 : le contexte de politique
    du parent est hérité et revérifié (§9.4) avant tout processus réseau.
    """
    return await _run_subprocess(
        ctx, args, timeout_seconds, fencing, policy_context=policy_context
    )


async def run_subfinder(
    ctx: dict[str, Any],
    args: list[str],
    timeout_seconds: float = 60.0,
    fencing: dict[str, Any] | None = None,
    policy_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """E3b : exécute la commande produite par `SubfinderWrapper.build_args`.

    Même modèle que `run_noop` (timeout + kill switch). La sortie brute
    (JSON lines) est renvoyée telle quelle ; c'est la gateway qui la parse
    (`SubfinderWrapper.parse`) et persiste les sous-domaines découverts.
    """
    return await _run_subprocess(
        ctx, args, timeout_seconds, fencing, policy_context=policy_context
    )


async def run_httpx(
    ctx: dict[str, Any],
    args: list[str],
    timeout_seconds: float = 60.0,
    fencing: dict[str, Any] | None = None,
    policy_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """E3 final : exécute la commande produite par `HttpxWrapper.build_args`.

    httpx est du trafic ACTIF : il touche la cible in-scope de l'engagement,
    contrairement à subfinder (passif). Même modèle que `run_noop`/
    `run_subfinder` (timeout + kill switch) ; la sortie brute (JSON lines) est
    renvoyée telle quelle, c'est la gateway qui la parse (`HttpxWrapper.parse`)
    et persiste les hôtes vivants.
    """
    return await _run_subprocess(
        ctx, args, timeout_seconds, fencing, policy_context=policy_context
    )


async def run_agent_task(
    ctx: dict[str, Any], task_json: str, timeout_seconds: float = 300.0
) -> dict[str, Any]:
    """Exécute une AgentTask complète.

    Étapes :
    1. Désérialise l'AgentTask.
    2. Récupère le AgentContext associé depuis Redis.
    3. Vérifie l'intégrité du contexte (engagement, agent, task_id).
    4. Vérifie le kill-switch global et l'annulation individuelle.
    5. Vérifie que la cible et les outils sont autorisés par les permissions.
    6. Instancie le module approprié avec un adaptateur d'exécution
       (sous-jobs Arq réels via `WorkerToolAdapter`).
    7. Exécute le module et collecte les assets.
    4. Retourne un AgentResult normalisé.

    Le kill-switch global (`system:kill_switch`) et l'annulation individuelle
    (`agent:task:cancel:<task_id>`) sont surveillés pendant l'exécution.
    """
    redis: Redis = ctx["redis"]
    task_id_str: str = str(ctx["job_id"])
    task_id = uuid.UUID(task_id_str)
    cancel_key = f"{AGENT_TASK_CANCEL_PREFIX}{task_id_str}"
    global_kill_key = "system:kill_switch"

    start = time.monotonic()

    # 1. Désérialiser l'AgentTask
    try:
        task = AgentTask.from_json(task_json)
    except Exception as exc:
        # `task` est non lié si la désérialisation a échoué : replis
        # explicites (jamais de référence à `task` non défini).
        return _agent_result_error(
            task_id, "unknown", uuid.uuid4(), f"AgentTask invalide: {exc}"
        )

    # 1bis. Garde de reprise après perte Redis (B5.2.5.1) : une tâche enfilée
    # avant une perte connue et sans fencing vérifiable n'est PAS reprise —
    # reprise réseau aveugle refusée (fail-closed), résultat explicite.
    fencing_input = task.input.get("egress_fencing")
    refusal = resume_refusal_reason(
        ctx, fencing_input if isinstance(fencing_input, dict) else None
    )
    if refusal is not None:
        return _agent_result_error(
            task_id,
            task.agent_id,
            task.engagement_id,
            refusal,
            AgentResultStatus.KILLED,
        )

    # 2. Récupérer le AgentContext (Redis indisponible => refus fail-closed
    # explicite, B5.2.5.1 — jamais de poursuite sans état vérifiable)
    context_key = _agent_context_key(task.context_ref)
    try:
        context_data = await redis.get(context_key)
    except (RedisError, OSError) as exc:
        return _agent_result_error(
            task_id,
            task.agent_id,
            task.engagement_id,
            f"Redis indisponible au démarrage de la tâche — refus fail-closed : {exc}",
        )
    if context_data is None:
        return _agent_result_error(
            task_id, task.agent_id, task.engagement_id,
            f"Contexte agent introuvable: {task.context_ref}",
        )

    try:
        context = AgentContext.from_json(context_data)
    except Exception as exc:
        return _agent_result_error(
            task_id, task.agent_id, task.engagement_id, f"Contexte invalide: {exc}"
        )

    # 3. Vérifier l'intégrité du contexte
    if context.task_id != task.id:
        return _agent_result_error(
            task_id, task.agent_id, task.engagement_id,
            "task_id du contexte ne correspond pas à la tâche",
        )
    if context.engagement_id != task.engagement_id:
        return _agent_result_error(
            task_id, task.agent_id, task.engagement_id,
            "engagement_id du contexte ne correspond pas à la tâche",
        )
    if context.agent_id != task.agent_id:
        return _agent_result_error(
            task_id, task.agent_id, task.engagement_id,
            "agent_id du contexte ne correspond pas à la tâche",
        )

    # 4/5. Vérifier le kill-switch global et l'annulation individuelle
    # (Redis indisponible => refus fail-closed explicite, B5.2.5.1)
    try:
        if await redis.get(global_kill_key):
            return _agent_result_error(
                task_id, task.agent_id, task.engagement_id, "Kill-switch global actif"
            )
        if await redis.get(cancel_key):
            return _agent_result_error(
                task_id, task.agent_id, task.engagement_id, "Tâche annulée"
            )
    except (RedisError, OSError) as exc:
        return _agent_result_error(
            task_id,
            task.agent_id,
            task.engagement_id,
            f"Redis indisponible à la vérification d'annulation — refus fail-closed : {exc}",
        )

    # 6. Récupérer les permissions du contexte
    permissions_data = context.permissions
    if not isinstance(permissions_data, dict) or not permissions_data:
        return _agent_result_error(
            task_id, task.agent_id, task.engagement_id, "Permissions absentes du contexte"
        )

    try:
        permissions = AgentPermissions.model_validate(permissions_data)
    except Exception as exc:
        return _agent_result_error(
            task_id, task.agent_id, task.engagement_id, f"Permissions invalides: {exc}"
        )

    # 7. Vérifier la cible
    target = task.input.get("target")
    targets = task.input.get("targets", [])
    if target:
        if not _target_allowed(target, permissions):
            return _agent_result_error(
                task_id, task.agent_id, task.engagement_id, f"Cible non autorisée: {target}"
            )
    for t in targets:
        if not _target_allowed(t, permissions):
            return _agent_result_error(
                task_id, task.agent_id, task.engagement_id, f"Cible non autorisée: {t}"
            )

    # 8. Vérifier les outils demandés
    module_id = task.input.get("module_id")
    module_config = task.input.get("module_config", {})
    if not isinstance(module_config, dict):
        # DEC-013 : config absente/malformée = réseau (classification), jamais
        # un crash ni une exemption. {} reclasse réseau ci-dessous.
        module_config = {}
    requested_tools = module_config.get("tools", [])
    for tool in requested_tools:
        if tool not in permissions.allowed_tools:
            return _agent_result_error(
                task_id, task.agent_id, task.engagement_id, f"Outil non autorisé: {tool}"
            )

    # 8bis. Classification + fencing Egress (DEC-013 TC-1/TC-2, autorité
    # finale du worker) : la nature réseau est RECALCULÉE ici depuis la
    # `module_config` portée par la tâche avec la règle C-R1a unique
    # (`requires_network_from_config`) — jamais crue sur un booléen libre
    # de l'appelant (`egress_requires_network`/`requires_network` dans
    # l'input sont ignorés). Les modules réseau connus le sont par
    # construction. Absent/ambigu/non-booléen => réseau => fencing
    # présent, cohérent avec l'engagement de la tâche et courant
    # MAINTENANT (Redis injoignable => refus). Exemption locale
    # uniquement si la classification contrôlée dit explicitement local
    # de façon cohérente (TC-5), journalisée.
    fencing = task.input.get("egress_fencing")
    _module_id_eff = module_id or task.module_id
    agent_requires_network = _module_id_eff in KNOWN_NETWORK_MODULE_IDS or (
        requires_network_from_config(module_config)
    )
    if agent_requires_network:
        if not isinstance(fencing, dict) or fencing.get("engagement_id") != str(
            task.engagement_id
        ):
            log_fencing_refusal(
                logger,
                component="worker.run_agent_task",
                engagement_id=task.engagement_id,
                epoch=_fencing_epoch(fencing),
                task_id=task.id,
                reason="fencing_missing_or_engagement_mismatch",
            )
            return _agent_result_error(
                task_id, task.agent_id, task.engagement_id,
                "fencing Egress absent ou incohérent avec l'engagement de la tâche "
                "(DEC-013 : exécution réseau refusée, fail-closed)",
            )
        if not await fencing_current(redis, fencing):
            log_fencing_refusal(
                logger,
                component="worker.run_agent_task",
                engagement_id=task.engagement_id,
                epoch=_fencing_epoch(fencing),
                task_id=task.id,
                reason="fencing_lost",
            )
            return _agent_result_error(
                task_id, task.agent_id, task.engagement_id,
                "fencing Egress invalide ou périmé : exécution refusée (fail-closed)",
            )
    else:
        logger.info(
            "egress.fencing.exempt component=worker.run_agent_task engagement=%s "
            "task=%s reason=local_pure_classification",
            task.engagement_id,
            task.id,
        )

    # 8bis-bis. Sonde de cohérence de politique (P1a.5.3 §9.4, C3) : une
    # tâche réseau classée porteur d'un contexte de politique (stampé par
    # le PhaseRunner après accusé d'activation) doit voir la clé
    # informative correspondante, cohérente avec son contexte et son
    # fencing. La clé n'est jamais une autorité ; son absence ou son
    # incohérence refusent AVANT toute exécution de module (fail-closed).
    # Un job sans contexte de politique conserve le comportement fencing
    # seul de DEC-013 (limite documentée : harnais/chemin legacy).
    policy_context = task.input.get("egress_policy")
    if agent_requires_network and policy_context is not None:
        if valid_policy_context(policy_context):
            _policy_ok, policy_reason = await check_policy_activation(
                redis, fencing=fencing, policy_context=policy_context
            )
        else:
            _policy_ok, policy_reason = False, "policy_context_mismatch"
        if not _policy_ok:
            log_fencing_refusal(
                logger,
                component="worker.run_agent_task",
                engagement_id=task.engagement_id,
                epoch=_fencing_epoch(fencing),
                task_id=task.id,
                reason=policy_reason or "policy_probe_failed",
            )
            return _agent_result_error(
                task_id,
                task.agent_id,
                task.engagement_id,
                f"{policy_reason}: activation de la politique Egress non confirmée "
                "ou contexte incohérent — exécution refusée (fail-closed, P1a.5.3)",
                AgentResultStatus.KILLED,
            )

    # 9. Gate local adossé aux permissions du parent (déjà autorisées par la
    # Gateway) : les modules exigent un gate pour chaque outil ; celui-ci
    # revérifie engagement/cible/outil contre les permissions du contexte
    # Redis du parent — jamais contre les seuls arguments du module.
    class _ParentGate(AgentTaskGate):
        def __init__(self) -> None:
            pass  # adossé au contexte parent, aucun accès DB propre

        async def authorize(self, gate_task: Any, **_kwargs: Any) -> AgentPermissions:  # type: ignore[override]
            if getattr(gate_task, "engagement_id", None) != task.engagement_id:
                raise AgentPermissionError("gate worker : engagement incohérent")
            gate_target = gate_task.input.get("target") if hasattr(gate_task, "input") else None
            if gate_target and not _target_allowed(gate_target, permissions):
                raise AgentPermissionError(f"gate worker : cible refusée {gate_target!r}")
            gate_tool = gate_task.input.get("tool") if hasattr(gate_task, "input") else None
            if gate_tool and gate_tool not in permissions.allowed_tools:
                raise AgentPermissionError(f"gate worker : outil refusé {gate_tool!r}")
            return permissions

    parent_gate = _ParentGate()

    # 8ter. Règles de scope pour les modules (B5.2.1.9) : le worker n'a
    # AUCUN accès DB (DEC-008) — les règles viennent du contexte Redis
    # stocké par le PhaseRunner (qui, lui, a la session DB et les a
    # chargées via AgentTaskGate.load_scope_rules avant l'enqueue).
    from app.security.scope import ScopeRule

    scope_rules: list[ScopeRule] = []
    for t in context.scope.allowed_targets:
        scope_rules.append(ScopeRule(kind="domain", value=t, disposition="in_scope"))
    for t in context.scope.excluded_targets:
        scope_rules.append(ScopeRule(kind="domain", value=t, disposition="exclusion"))

    # 10. Surveiller kill-switch et annulation pendant l'exécution
    # Nous allons exécuter le module dans une tâche et surveiller en parallèle.
    async def _execute_module() -> AgentResult:
        # Sous-jobs réels via Arq (B5.2.1.7) : même pool Redis, fonction
        # run_tool, révérification outil/cible/fencing à chaque enqueue.
        adapter = WorkerToolAdapter(
            RedisSettings.from_dsn(settings.redis_url),
            permissions=permissions,
            fencing=fencing if isinstance(fencing, dict) else None,
            parent_task_id=task.id,
            engagement_id=task.engagement_id,
            # P1a.5.3 §9.4 : les sous-jobs héritent du contexte de politique
            # du parent (fencing déjà hérité) — revérifié à chaque enqueue.
            policy_context=(
                policy_context if isinstance(policy_context, dict) else None
            ),
        )

        # Instancier le module selon module_id
        if module_id == "recon.m01_osint":
            module: Any = OSINTModule(adapter, agent_task_gate=parent_gate)
            assets = await module.run(
                engagement_id=str(task.engagement_id),
                scope_rules=scope_rules,
                config={**module_config, "target": target or targets[0] if targets else ""},
            )
        elif module_id == "recon.m02_subdomains":
            module = SubdomainModule(adapter, agent_task_gate=parent_gate)
            assets = await module.run(
                engagement_id=str(task.engagement_id),
                scope_rules=scope_rules,
                config={
                    **module_config,
                    "target": target or targets[0] if targets else "",
                    "passive_only": module_config.get("passive_only", True),
                },
            )
        else:
            return AgentResult.model_validate(
                _agent_result_error(
                    task_id, task.agent_id, task.engagement_id,
                    f"Module non supporté: {module_id}",
                )
            )

        await adapter.close()
        # Construire AgentResult : les assets des modules (dicts normalisés
        # kind/value ou fqdn) deviennent des AssetRef persistables côté
        # Gateway (B5.2.1.9 : résultat persisté en fin de chaîne).
        from app.agents.contracts import AssetRef

        asset_refs: list[AssetRef] = []
        for item in assets:
            if not isinstance(item, dict):
                continue
            value = item.get("value") or item.get("fqdn")
            if not value:
                continue
            kind = item.get("kind") or getattr(module, "default_kind", None) or "asset"
            asset_refs.append(
                AssetRef(
                    kind=str(kind),
                    value=str(value),
                    metadata={
                        k: v
                        for k, v in item.items()
                        if k not in ("kind", "value", "fqdn")
                    },
                )
            )
        return AgentResult(
            task_id=task.id,
            agent_id=task.agent_id,
            engagement_id=task.engagement_id,
            status=AgentResultStatus.DONE,
            output={"module": module_id, "assets_count": len(asset_refs)},
            assets_created=asset_refs,
            findings_created=[],
            hypotheses=[],
            confidence=1.0,
            duration_ms=int((time.monotonic() - start) * 1000),
        )

    # Exécuter avec surveillance kill-switch/annulation
    exec_task = asyncio.create_task(_execute_module())
    watch_task = asyncio.create_task(
        _watch_agent_cancel(
            redis,
            cancel_key,
            global_kill_key,
            fencing
            if agent_requires_network and isinstance(fencing, dict)
            else None,
        )
    )

    try:
        done, pending = await asyncio.wait(
            {exec_task, watch_task},
            timeout=timeout_seconds,
            return_when=asyncio.FIRST_COMPLETED,
        )

        duration_ms = int((time.monotonic() - start) * 1000)

        if exec_task in done:
            watch_task.cancel()
            result = exec_task.result()
            result.duration_ms = duration_ms
            return result.to_dict()

        # Timeout ou kill-switch/annulation
        exec_task.cancel()
        watch_task.cancel()
        try:
            await exec_task
        except asyncio.CancelledError:
            pass

        if watch_task in done:
            return _agent_result_error(
                task_id, task.agent_id, task.engagement_id,
                "Tâche tuée (kill-switch ou annulation)", AgentResultStatus.KILLED,
            )
        else:
            return _agent_result_error(
                task_id, task.agent_id, task.engagement_id, "Timeout", AgentResultStatus.FAILED
            )

    except Exception as exc:
        return _agent_result_error(
            task_id, task.agent_id, task.engagement_id, f"Erreur interne: {exc}"
        )
    finally:
        # Redis peut être indisponible à ce stade (perte en cours de job) :
        # la suppression de la clé d'annulation est best-effort — elle ne
        # doit jamais faire échouer la finalisation du job (B5.2.5.1).
        with contextlib.suppress(Exception, asyncio.CancelledError):
            await redis.delete(cancel_key)


async def _watch_agent_cancel(
    redis: Redis,
    cancel_key: str,
    global_kill_key: str,
    fencing: dict[str, Any] | None = None,
) -> None:
    """Surveille kill-switch, annulation individuelle et perte du fencing.

    Redis injoignable => sortie immédiate : l'appelant traite la fin du
    watcher comme un arrêt demandé (fail-closed, B5.2.5.1) — jamais de
    poursuite d'exécution sans autorisation vérifiable.
    """
    while True:
        try:
            if await redis.get(cancel_key) or await redis.get(global_kill_key):
                return
            if fencing is not None and not await fencing_current(redis, fencing):
                return
        except (RedisError, OSError):
            return
        await asyncio.sleep(_CANCEL_POLL_SECONDS)


def _target_allowed(target: str, permissions: AgentPermissions) -> bool:
    """Vérifie qu'une cible est dans l'allowlist egress effective."""
    if not permissions.scope_read or not permissions.egress_targets:
        return False
    from app.security.agent_permissions import _target_in_list
    return _target_in_list(target, permissions.egress_targets)


def _agent_result_error(
    task_id: uuid.UUID,
    agent_id: str,
    engagement_id: uuid.UUID,
    error: str,
    status: AgentResultStatus = AgentResultStatus.FAILED,
) -> dict[str, Any]:
    """Construit un AgentResult d'erreur."""
    result = AgentResult(
        task_id=task_id,
        agent_id=agent_id,
        engagement_id=engagement_id,
        status=status,
        output={},
        errors=[error],
        error_details=[AgentError(code="agent_task_error", message=error)],
        duration_ms=0,
    )
    return result.to_dict()


class WorkerSettings:
    functions = (run_noop, run_subfinder, run_httpx, run_tool, run_agent_task)
    redis_settings = RedisSettings.from_dsn(settings.redis_url)
    max_jobs = 4
    job_timeout = 90
    # D-09 (conception P1a.5.0 §13.2, arbitrage accepté) : conservation
    # explicite du résultat Arq pendant 24 h. Vérifié sur arq 0.28.0
    # installé : `enqueue_job` n'expose AUCUN paramètre `_keep_result`
    # par job (ses **kwargs sont les arguments de la fonction appelée) ;
    # la rétention est portée par le Worker (`Worker(keep_result=...)`,
    # défaut 3600 s) ou par fonction (`@worker(keep_result=...)`). Le
    # niveau Worker est donc le mécanisme réel et unique de D-09 ici.
    # Le résultat durable (ligne agent_task + assets PG) reste distinct
    # de ce résultat temporaire Redis.
    keep_result = 86400
    allow_abort_jobs = True
    # B5.2.5.1 : aucune réexécution automatique à l'aveugle. Le défaut arq
    # (`retry_jobs=True`) re-file tout job interrompu par un CancelledError
    # (timeout `job_timeout`, arrêt) et le relance sans revérification —
    # dangereux pour une opération non idempotente. Désactivé : un job
    # interrompu est finalisé en échec explicite ; la reprise n'existe que
    # via la garde de reprise (resume_refusal_reason) ou le re-file par le
    # propriétaire du travail (Gateway/PhaseRunner).
    retry_jobs = False


def create_resilient_worker() -> ResilientWorker:
    """Construit le worker de production depuis `WorkerSettings`.

    Même configuration que `arq app.worker.WorkerSettings`, mais avec le
    `ResilientWorker` : le processus survit aux pertes Redis et se rétablit
    automatiquement (B5.2.5.1) au lieu de se terminer sur la ConnectionError
    de finalisation (réserve B5.2.1.9 §7 n°2).
    """
    from arq.worker import get_kwargs

    # `get_kwargs` est annoté `dict[str, NameError]` dans arq 0.28 (annotation
    # erronée en amont) : les erreurs arg-type de déballage sont un artefact
    # du typage arq, pas de ce code.
    return ResilientWorker(**get_kwargs(WorkerSettings))  # type: ignore[arg-type]


def main() -> None:
    """Point d'entrée du worker de production : `python -m app.worker`.

    Reproduit la configuration de logging de la CLI `arq` (sinon les traces
    job disparaîtraient) et l'étend aux loggers applicatifs : les traces de
    résilience (pertes/rétablissement Redis, gardes de reprise) doivent être
    visibles dans les logs du conteneur — exigence « trace exploitable »
    (B5.2.5.1).
    """
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s: %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )
    create_resilient_worker().run()


if __name__ == "__main__":
    main()
