"""Tests B5.2.5.1 — récupération du Worker arq après perte de Redis.

Niveaux de preuve distingués conformément à DEC-012 D6 (aucun ne vaut pour
les autres ; aucun test simulé n'est présenté comme preuve runtime) :

- **Unitaires (fakeredis / stubs, aucune I/O réseau)** : garde de reprise
  (refus explicite d'un job traversé sans fencing), réessai borné de la
  finalisation sans mort du processus, coupe des processus en cas
  d'annulation (processus réels + scan /proc), watchers fail-closed avec
  raison explicite ``redis_unavailable``, configuration du worker de
  production (``retry_jobs=False``).
- **Intégration (redis-server réel avec persistance AOF + vrai processus
  ResilientWorker)** : perte de Redis pendant un job actif (job tué, aucun
  orphelin via /proc, worker survit — cœur de B5.2.5.1), rétablissement
  automatique sans intervention manuelle, finalisation gracieuse (résultat
  préservé, aucune réexécution), classification explicite d'un job traversé
  sans fencing, rejet d'un ancien fencing token au runtime.

Aucun test Docker/stack complète n'est prétendu ici : les scénarios compose
(stack réelle, sas d'egress, worker-netinit) restent la compétence des
harnais B5.2.1.9/B5.2.3.8.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import uuid
from collections.abc import AsyncIterator, Callable

import fakeredis.aioredis
import pytest
import pytest_asyncio
from arq import create_pool
from arq.connections import ArqRedis, RedisSettings
from arq.jobs import Job
from arq.worker import Worker
from redis.asyncio import Redis as RealRedis

from app.execution import worker_resilience
from app.execution.worker_resilience import (
    REDIS_OUTAGE_TRACKER,
    OutageTracker,
    ResilientWorker,
    resume_refusal_reason,
)
from app.security.egress_lock import LOCK_KEY
from app.worker import (
    _watch_agent_cancel,
    _watch_stop,
    run_noop,
    run_tool,
)

ENG = uuid.UUID("55555555-5555-4555-8555-555555555555")
GATEWAY_DIR = pathlib.Path(__file__).resolve().parent.parent
# Score arq « jamais périmé » pour les tests unitaires sans perte connue.
_FRESH_SCORE = 2**40


# ------------------------------------------------------------------ helpers


def _proc_cmdlines() -> list[str]:
    cmdlines: list[str] = []
    for pid_dir in pathlib.Path("/proc").glob("[0-9]*"):
        with contextlib.suppress(OSError):
            cmdlines.append(
                (pid_dir / "cmdline").read_bytes().replace(b"\x00", b" ").decode()
            )
    return cmdlines


def _find_procs(fragment: str) -> list[str]:
    return [c for c in _proc_cmdlines() if fragment in c and "pgrep" not in c]


def _fencing(token: str, epoch: int = 1) -> dict:
    return {"engagement_id": str(ENG), "epoch": epoch, "token": token}


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


async def _wait_for(predicate: Callable[[], bool], timeout_s: float) -> bool:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_s
    while loop.time() < deadline:
        if predicate():
            return True
        await asyncio.sleep(0.1)
    return predicate()


async def _wait_proc(fragment: str, timeout_s: float = 15.0) -> bool:
    return await _wait_for(lambda: bool(_find_procs(fragment)), timeout_s)


async def _wait_redis_up(url: str, timeout_s: float = 20.0) -> bool:
    probe = RealRedis.from_url(url)
    try:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_s
        while loop.time() < deadline:
            with contextlib.suppress(Exception):
                if await probe.ping():
                    return True
            await asyncio.sleep(0.2)
        return False
    finally:
        await probe.aclose()


async def _job_result(pool: ArqRedis, job_id: str, timeout_s: float = 30.0) -> dict | None:
    job = Job(job_id, pool)
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_s
    while loop.time() < deadline:
        try:
            info = await job.result_info()
        except TypeError:  # pragma: no cover - compat arq sans timeout
            info = None
        if info is not None:
            return info.result if isinstance(info.result, dict) else None
        await asyncio.sleep(0.2)
    return None


# ------------------------------------------------- unitaires : garde reprise


def test_outage_tracker_marks_stale_jobs() -> None:
    tracker = OutageTracker()
    assert tracker.is_stale(500) is False
    tracker.note_outage_start(now_ms=1_000)
    assert tracker.ongoing is True
    # enfilé avant la perte => traversé => périmé (reprise soumise à la garde)
    assert tracker.is_stale(500) is True
    # enfilé après le début de la fenêtre => pas traversé
    assert tracker.is_stale(1_500) is False
    tracker.note_outage_end(now_ms=2_000)
    assert tracker.ongoing is False
    assert tracker.is_stale(500) is True
    assert tracker.is_stale(2_500) is False
    # double start ignoré (fenêtre déjà ouverte)
    tracker.note_outage_start(now_ms=3_000)
    tracker.note_outage_start(now_ms=3_500)
    assert len(tracker.describe()) == 2
    # bornes mémoire constantes
    for i in range(50):
        tracker.note_outage_end(now_ms=4_000 + i)
        tracker.note_outage_start(now_ms=5_000 + i)
    assert len(tracker.describe()) <= worker_resilience._MAX_OUTAGE_WINDOWS


def test_resume_refusal_reason_matrix() -> None:
    REDIS_OUTAGE_TRACKER.reset()
    try:
        # aucune perte connue => tout job suit son cours
        assert resume_refusal_reason({"score": 10, "job_id": "j"}, None) is None
        REDIS_OUTAGE_TRACKER.note_outage_start(now_ms=1_000)
        REDIS_OUTAGE_TRACKER.note_outage_end(now_ms=2_000)
        # job enfilé avant la perte, SANS fencing => refus explicite
        reason = resume_refusal_reason({"score": 999, "job_id": "j"}, None)
        assert reason is not None and "resume_refused_redis_outage" in reason
        # job enfilé avant la perte, AVEC fencing => pas de refus ici :
        # la revérification existante (fencing_current) décidera
        assert (
            resume_refusal_reason({"score": 999, "job_id": "j"}, _fencing("t")) is None
        )
        # job enfilé après la perte => normal
        assert resume_refusal_reason({"score": 3_000, "job_id": "j"}, None) is None
        # score absent => traité comme 0 => périmé si perte connue (fail-closed)
        assert resume_refusal_reason({"job_id": "j"}, None) is not None
    finally:
        REDIS_OUTAGE_TRACKER.reset()


async def test_stale_unfenced_job_refused_without_subprocess() -> None:
    """Job traversé une perte Redis sans fencing : refusé, AUCUN processus."""
    REDIS_OUTAGE_TRACKER.reset()
    REDIS_OUTAGE_TRACKER.note_outage_start(now_ms=1_000)
    REDIS_OUTAGE_TRACKER.note_outage_end(now_ms=2_000)
    redis = fakeredis.aioredis.FakeRedis()
    ctx = {"redis": redis, "job_id": "stale-unfenced", "score": 500}
    try:
        result = await run_tool(
            ctx, ["/bin/sleep", "37"], timeout_seconds=30.0, fencing=None
        )
        assert result["status"] == "killed"
        assert "resume_refused_redis_outage" in (result.get("error") or "")
        assert _find_procs("sleep 37") == []
    finally:
        REDIS_OUTAGE_TRACKER.reset()
        await redis.aclose()


async def test_stale_fenced_job_resumes_when_fence_current() -> None:
    """Job traversé une perte Redis porteur d'un fencing courant : reprise
    automatique après revérification (tâche récupérable)."""
    REDIS_OUTAGE_TRACKER.reset()
    REDIS_OUTAGE_TRACKER.note_outage_start(now_ms=1_000)
    REDIS_OUTAGE_TRACKER.note_outage_end(now_ms=2_000)
    redis = fakeredis.aioredis.FakeRedis()
    token = f"{ENG}:1:courant"
    await redis.set(LOCK_KEY, token)
    ctx = {"redis": redis, "job_id": "stale-fenced-ok", "score": 500}
    try:
        result = await run_tool(
            ctx,
            ["/bin/echo", "resume-ok"],
            timeout_seconds=10.0,
            fencing=_fencing(token),
        )
        assert result["status"] == "done"
        assert "resume-ok" in result["stdout"]
    finally:
        REDIS_OUTAGE_TRACKER.reset()
        await redis.aclose()


async def test_stale_fenced_job_refused_when_fence_stale() -> None:
    """Job traversé une perte Redis avec fencing périmé : refus fail-closed,
    aucun processus (un ancien détenteur ne peut pas continuer à agir)."""
    REDIS_OUTAGE_TRACKER.reset()
    REDIS_OUTAGE_TRACKER.note_outage_start(now_ms=1_000)
    REDIS_OUTAGE_TRACKER.note_outage_end(now_ms=2_000)
    redis = fakeredis.aioredis.FakeRedis()
    # verrou détenu par un AUTRE token : le fencing du job est périmé
    await redis.set(LOCK_KEY, f"{ENG}:2:autre")
    ctx = {"redis": redis, "job_id": "stale-fenced-stale", "score": 500}
    try:
        result = await run_tool(
            ctx, ["/bin/sleep", "37"], timeout_seconds=30.0,
            fencing=_fencing(f"{ENG}:1:ancien"),
        )
        assert result["status"] == "failed"
        assert "fencing_lost" in (result.get("error") or "")
        assert _find_procs("sleep 37") == []
    finally:
        REDIS_OUTAGE_TRACKER.reset()
        await redis.aclose()


async def test_fresh_unfenced_job_runs_normally_after_outage() -> None:
    """Pas de faux positif : un job enfilé APRÈS la reprise s'exécute
    normalement (récupération automatique du fonctionnement ordinaire)."""
    REDIS_OUTAGE_TRACKER.reset()
    REDIS_OUTAGE_TRACKER.note_outage_start(now_ms=1_000)
    REDIS_OUTAGE_TRACKER.note_outage_end(now_ms=2_000)
    redis = fakeredis.aioredis.FakeRedis()
    token = f"{ENG}:1:fresh"
    await redis.set(LOCK_KEY, token)
    ctx = {"redis": redis, "job_id": "fresh", "score": 3_000}
    try:
        # DEC-013 : job réseau frais mais fencé — pas de faux positif de la
        # garde de reprise, exécution normale.
        result = await run_tool(
            ctx, ["/bin/echo", "fresh-ok"], timeout_seconds=10.0, fencing=_fencing(token)
        )
        assert result["status"] == "done"
        assert "fresh-ok" in result["stdout"]
    finally:
        REDIS_OUTAGE_TRACKER.reset()
        await redis.aclose()


# ------------------------------------------- unitaires : watchers fail-closed


async def test_watch_stop_redis_unavailable_explicit_reason() -> None:
    class Broken:
        async def get(self, key: str) -> None:
            raise ConnectionError("down")

    reason = await asyncio.wait_for(_watch_stop(Broken(), "job:cancel:x"), timeout=2.0)
    assert reason == "redis_unavailable"


async def test_watch_agent_cancel_redis_down_returns() -> None:
    class Broken:
        async def get(self, key: str) -> None:
            raise ConnectionError("down")

    # doit retourner (arrêt fail-closed) sans lever d'exception
    await asyncio.wait_for(
        _watch_agent_cancel(Broken(), "cancel", "system:kill_switch"), timeout=2.0
    )


async def test_run_subprocess_redis_down_kills_with_explicit_reason() -> None:
    """Redis indisponible pendant l'exécution : arrêt sécurisé avec raison
    explicite, processus tué (pas d'orphelin)."""

    class Broken:
        async def get(self, key: str) -> None:
            raise ConnectionError("down")

        async def delete(self, key: str) -> None:
            raise ConnectionError("down")

    ctx = {"redis": Broken(), "job_id": "redis-down", "score": _FRESH_SCORE}
    # DEC-013 : Redis injoignable AVANT exécution => fencing non vérifiable
    # => refus fail-closed explicite, aucun processus (plus fort que l'ancien
    # killed/redis_unavailable, qui reste le chemin pendant l'exécution).
    result = await run_tool(
        ctx, ["/bin/sleep", "37"], timeout_seconds=30.0, fencing=_fencing(f"{ENG}:1:x")
    )
    assert result["status"] == "failed"
    assert "fencing_lost" in (result.get("error") or "")
    assert _find_procs("sleep 37") == []


async def test_run_tool_cancelled_kills_process_group_no_orphan() -> None:
    """Annulation de la tâche (timeout arq / abort / arrêt worker) : le
    groupe de processus est coupé — aucun orphelin (B5.2.5.1)."""
    redis = fakeredis.aioredis.FakeRedis()
    token = f"{ENG}:1:cancel-kill"
    await redis.set(LOCK_KEY, token)
    ctx = {"redis": redis, "job_id": "cancel-kill", "score": _FRESH_SCORE}
    task = asyncio.create_task(
        run_tool(ctx, ["/bin/sleep", "37"], timeout_seconds=30.0, fencing=_fencing(token))
    )
    try:
        assert await _wait_proc("sleep 37"), "le processus sleep n'a pas démarré"
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        # la coupe de groupe est planifiée en tâche de fond : borner l'attente
        assert await _wait_for(lambda: not _find_procs("sleep 37"), 5.0), (
            "processus sleep orphelin après annulation"
        )
    finally:
        await redis.aclose()


# ------------------------------------- unitaires : résilience finalisation


class _StubPipeline:
    """Pipeline Redis factice : échoue jusqu'à `fail_until` exécutions."""

    def __init__(self, pool: _StubPool) -> None:
        self._pool = pool

    async def __aenter__(self) -> _StubPipeline:
        return self

    async def __aexit__(self, *exc: object) -> bool:
        return False

    def __getattr__(self, name: str) -> Callable[..., _StubPipeline]:
        def _cmd(*args: object, **kwargs: object) -> _StubPipeline:
            return self

        return _cmd

    async def execute(self) -> list[object]:
        self._pool.executed += 1
        if self._pool.executed <= self._pool.fail_until:
            raise ConnectionError("redis down")
        return []


class _StubPool:
    def __init__(self, fail_until: int) -> None:
        self.fail_until = fail_until
        self.executed = 0

    def pipeline(self, transaction: bool = True) -> _StubPipeline:
        return _StubPipeline(self)


def _make_resilient_worker() -> ResilientWorker:
    return ResilientWorker(
        functions=[run_noop],
        # port 1 : jamais connecté en unitaire (pool stubbé après coup)
        redis_settings=RedisSettings(host="127.0.0.1", port=1),
        max_jobs=4,
        job_timeout=90,
        allow_abort_jobs=True,
        handle_signals=False,
    )


@pytest.fixture
def _fast_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(worker_resilience, "_FINISH_RETRY_BASE_DELAY_S", 0.01)
    monkeypatch.setattr(worker_resilience, "_FINISH_RETRY_MAX_DELAY_S", 0.02)


async def test_finish_job_retries_on_redis_error_then_succeeds(
    _fast_retry: None,
) -> None:
    """Perte Redis pendant la finalisation : réessai borné, jamais de crash
    du processus (cœur de la réserve B5.2.1.9 §7 n°2)."""
    worker = _make_resilient_worker()
    pool = _StubPool(fail_until=2)
    worker._pool = pool  # type: ignore[assignment]
    # ne doit jamais lever (sinon main() meurt et le worker exige un
    # redémarrage manuel — comportement corrigé par B5.2.5.1)
    await worker.finish_job("job-1", True, None, 60.0, False, None, None)
    assert pool.executed == 3


async def test_finish_job_exhaustion_does_not_kill_worker(
    _fast_retry: None, caplog: pytest.LogCaptureFixture
) -> None:
    """Épuisement du réessai : trace ERROR explicite, aucune exception — le
    job reste en file et sera classé explicitement à la reprise."""
    worker = _make_resilient_worker()
    pool = _StubPool(fail_until=10**9)
    worker._pool = pool  # type: ignore[assignment]
    resilience_logger = logging.getLogger("app.worker.resilience")
    # Artefact d'environnement de test : le fixture de session `pg_host`
    # déclenche alembic (alembic/env.py appelle `fileConfig`, dont
    # disable_existing_loggers=True) qui peut désactiver ce logger — créé à
    # la collecte — avant ce test. Réactivation explicite pour que l'assert
    # de trace soit significatif (le worker de production ne fait pas
    # tourner alembic ; ce désactivation n'est pas un comportement produit).
    was_disabled = resilience_logger.disabled
    resilience_logger.disabled = False
    caplog.set_level(logging.ERROR, logger="app.worker.resilience")
    try:
        await worker.finish_job("job-2", True, None, 60.0, False, None, None)
        assert "épuisé" in caplog.text
        assert pool.executed == worker_resilience._FINISH_RETRY_ATTEMPTS
    finally:
        resilience_logger.disabled = was_disabled


async def test_run_job_swallows_residual_redis_error() -> None:
    """Erreur Redis résiduelle dans run_job : avalée — `_poll_iteration`
    re-lève les exceptions des tâches via `t.result()` et tuerait main()."""
    worker = _make_resilient_worker()

    async def _boom(self: Worker, job_id: str, score: int) -> None:
        raise ConnectionError("redis down")

    original = Worker.run_job
    Worker.run_job = _boom  # type: ignore[assignment]
    try:
        await worker.run_job("job-3", 123)  # ne doit pas lever
    finally:
        Worker.run_job = original  # type: ignore[assignment]


def test_production_entrypoint_uses_resilient_worker() -> None:
    """Le worker de production est un ResilientWorker sans réexécution
    automatique à l'aveugle (retry_jobs=False, B5.2.5.1)."""
    from app.worker import WorkerSettings, create_resilient_worker

    worker = create_resilient_worker()
    assert isinstance(worker, ResilientWorker)
    assert worker.retry_jobs is False
    assert worker.allow_abort_jobs is True
    assert worker.job_timeout_s == WorkerSettings.job_timeout
    assert set(worker.functions) == {
        "run_noop",
        "run_subfinder",
        "run_httpx",
        "run_tool",
        "run_agent_task",
    }


# ------------------------------- intégration : redis-server réel + worker réel


class _RedisControl:
    """redis-server réel avec persistance AOF : les données (file, verrou)
    survivent au redémarrage — indispensable pour observer la garde de
    reprise au runtime."""

    def __init__(self, redis_bin: str, port: int, datadir: pathlib.Path) -> None:
        self._bin = redis_bin
        self._port = port
        self._datadir = datadir
        self.proc: subprocess.Popen[bytes] | None = None

    def start(self) -> None:
        self.proc = subprocess.Popen(  # noqa: S603
            [
                self._bin,
                "--port",
                str(self._port),
                "--dir",
                str(self._datadir),
                "--appendonly",
                "yes",
                "--save",
                "",
                "--bind",
                "127.0.0.1",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def stop(self) -> None:
        if self.proc is None:
            return
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
        self.proc = None

    def restart(self) -> None:
        self.stop()
        self.start()


@pytest_asyncio.fixture
async def stack() -> AsyncIterator[
    tuple[str, _RedisControl, subprocess.Popen[bytes], pathlib.Path]
]:
    """(url, contrôle redis, processus worker ResilientWorker, fichier log).

    Vrai redis-server (AOF) + vrai processus worker (`ResilientWorker`,
    mêmes fonctions que la production, `job_timeout=5` pour borner les
    tests). Aucune cible externe : outils factices locaux uniquement.
    """
    import shutil

    redis_bin = shutil.which("redis-server")
    assert redis_bin is not None, "redis-server requis pour l'intégration réelle B5.2.5.1"
    port = _free_port()
    datadir = pathlib.Path(tempfile.mkdtemp(prefix="b5251-redis-"))
    control = _RedisControl(redis_bin, port, datadir)
    control.start()
    url = f"redis://127.0.0.1:{port}/0"
    log_path = datadir / "worker.log"
    probe = RealRedis.from_url(url)
    worker_proc: subprocess.Popen[bytes] | None = None
    try:
        assert await _wait_redis_up(url, timeout_s=10.0), "redis-server ne répond pas"
        with log_path.open("wb") as logfh:
            worker_proc = subprocess.Popen(  # noqa: S603
                [sys.executable, "-m", "tests._b5251_worker_launcher"],
                cwd=str(GATEWAY_DIR),
                env={**os.environ, "REDIS_URL": url, "HOME": "/tmp"},  # noqa: S108
                stdout=logfh,
                stderr=subprocess.STDOUT,
            )
            yield url, control, worker_proc, log_path
    finally:
        await probe.aclose()
        if worker_proc is not None:
            worker_proc.terminate()
            try:
                worker_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                worker_proc.kill()
        control.stop()
        with contextlib.suppress(OSError):
            for child in datadir.rglob("*"):
                if child.is_file():
                    child.unlink()
            datadir.rmdir()


async def test_integration_redis_loss_active_job_killed_worker_survives(
    stack: tuple[str, _RedisControl, subprocess.Popen[bytes], pathlib.Path],
) -> None:
    """Perte Redis pendant un job actif : job tué (fail-closed), aucun
    orphelin (scan /proc), et le worker SURVIT — avant B5.2.5.1, il se
    terminait sur la ConnectionError de finalisation (redémarrage manuel)."""
    url, control, worker_proc, log_path = stack
    redis = RealRedis.from_url(url, decode_responses=True)
    pool = await create_pool(RedisSettings.from_dsn(url))
    try:
        token = f"{ENG}:1:b5251-loss"
        await redis.set(LOCK_KEY, token)
        await pool.enqueue_job(
            "run_tool",
            ["/bin/sleep", "60"],
            30.0,
            _fencing(token),
            _job_id="b5251-job-loss",
        )
        assert await _wait_proc("sleep 60"), "le job sleep n'a pas démarré"
        assert worker_proc.poll() is None, "worker mort avant la perte Redis"

        # --- perte de Redis pendant le job actif ---
        control.stop()
        await asyncio.sleep(3.0)

        # fail-closed : job tué, aucun orphelin
        assert _find_procs("sleep 60") == [], "processus sleep orphelin après perte Redis"
        # B5.2.5.1 : le worker survit à la perte (avant : il mourait)
        assert worker_proc.poll() is None, (
            f"worker terminé sur perte Redis (code {worker_proc.poll()}) — "
            f"voir {log_path}"
        )
        # trace exploitable de la perte
        log_text = log_path.read_text(errors="replace")
        assert "perte Redis" in log_text or "Redis" in log_text
    finally:
        await pool.aclose()
        await redis.aclose()


async def test_integration_recovery_graceful_finalize_and_auto_resume(
    stack: tuple[str, _RedisControl, subprocess.Popen[bytes], pathlib.Path],
) -> None:
    """Rétablissement de Redis : finalisation gracieuse du job interrompu
    (résultat préservé, AUCUNE réexécution) + reprise automatique du worker
    (nouveau job traité sans intervention manuelle) + trace de reprise."""
    url, control, worker_proc, log_path = stack
    redis = RealRedis.from_url(url, decode_responses=True)
    pool = await create_pool(RedisSettings.from_dsn(url))
    try:
        token = f"{ENG}:1:b5251-recovery"
        await redis.set(LOCK_KEY, token)
        await pool.enqueue_job(
            "run_tool",
            ["/bin/sleep", "60"],
            30.0,
            _fencing(token),
            _job_id="b5251-job-recovery",
        )
        assert await _wait_proc("sleep 60")

        # perte puis rétablissement rapide (< budget de réessai de la
        # finalisation) : la finalisation du job interrompu aboutit
        control.stop()
        await asyncio.sleep(3.0)
        assert _find_procs("sleep 60") == [], "job non tué après perte Redis"
        control.restart()
        assert await _wait_redis_up(url), "redis ne revient pas"

        # finalisation gracieuse : résultat du job interrompu préservé
        result = await _job_result(pool, "b5251-job-recovery", timeout_s=15.0)
        assert result is not None, "résultat du job interrompu jamais finalisé"
        assert result.get("status") == "killed"
        assert result.get("error") in ("redis_unavailable", "fencing_lost")

        # AUCUNE réexécution du job interrompu (pas de doublon)
        await asyncio.sleep(2.0)
        assert _find_procs("sleep 60") == [], "job interrompu réexécuté à l'aveugle"

        # reprise automatique : un nouveau job (enfilé après la reprise)
        # aboutit normalement — sans redémarrage manuel du worker.
        # DEC-013 : job réseau fencé (bail reposé après redémarrage Redis).
        await redis.set(LOCK_KEY, token)
        await pool.enqueue_job(
            "run_tool",
            ["/bin/echo", "recovery-ok"],
            10.0,
            _fencing(token),
            _job_id="b5251-job-after",
        )
        result_after = await _job_result(pool, "b5251-job-after", timeout_s=20.0)
        assert result_after is not None, "worker incapable de traiter un job après reprise"
        assert result_after.get("status") == "done"
        assert "recovery-ok" in str(result_after.get("stdout", ""))
        assert worker_proc.poll() is None, "worker mort pendant la reprise"

        # trace exploitable : perte puis reprise visibles dans les logs
        log_text = log_path.read_text(errors="replace")
        assert "perte Redis" in log_text
        assert "rétabli" in log_text or "reprise" in log_text
    finally:
        await pool.aclose()
        await redis.aclose()


async def test_integration_stale_unfenced_job_explicitly_classified(
    stack: tuple[str, _RedisControl, subprocess.Popen[bytes], pathlib.Path],
) -> None:
    """Job sans fencing : DEC-013 le refuse AVANT toute exécution (le worker
    ne lance jamais le processus), donc a fortiori aucune reprise aveugle
    après une perte Redis. Après le cycle de perte/rétablissement, il reste
    classé explicitement et n'est jamais ré-exécuté."""
    url, control, worker_proc, _log_path = stack
    pool = await create_pool(RedisSettings.from_dsn(url))
    try:
        # job SANS fencing (chemin alternatif direct), enfilé avant la perte
        await pool.enqueue_job(
            "run_tool", ["/bin/sleep", "45"], 30.0, None, _job_id="b5251-job-stale"
        )
        # DEC-013 autorité finale : refus immédiat, aucun processus lancé.
        result = await _job_result(pool, "b5251-job-stale", timeout_s=30.0)
        assert result is not None, "job sans fencing jamais classé explicitement"
        assert result.get("status") == "failed"
        assert "fencing_missing" in str(result.get("error", ""))
        assert _find_procs("sleep 45") == [], "job sans fencing exécuté à l'aveugle"

        # perte prolongée puis rétablissement : aucune résurrection du job.
        control.stop()
        await asyncio.sleep(9.0)
        control.restart()
        assert await _wait_redis_up(url)
        await asyncio.sleep(2.0)
        assert _find_procs("sleep 45") == [], "job sans fencing réexécuté après reprise"
        assert worker_proc.poll() is None
    finally:
        await pool.aclose()


async def test_integration_stale_fencing_token_refused_at_runtime(
    stack: tuple[str, _RedisControl, subprocess.Popen[bytes], pathlib.Path],
) -> None:
    """Un ancien fencing token (verrou détenu par un autre epoch) est rejeté
    au runtime par le worker résilient : refus avant exécution, aucun
    processus."""
    url, _control, worker_proc, _log_path = stack
    redis = RealRedis.from_url(url, decode_responses=True)
    pool = await create_pool(RedisSettings.from_dsn(url))
    try:
        await redis.set(LOCK_KEY, f"{ENG}:999:autre-detenteur")
        await pool.enqueue_job(
            "run_tool",
            ["/bin/sleep", "37"],
            30.0,
            _fencing(f"{ENG}:1:ancien", epoch=1),
            _job_id="b5251-job-stale-token",
        )
        result = await _job_result(pool, "b5251-job-stale-token", timeout_s=20.0)
        assert result is not None, "job à fencing périmé jamais finalisé"
        assert result.get("status") == "failed"
        assert "fencing_lost" in str(result.get("error", ""))
        assert _find_procs("sleep 37") == []
        assert worker_proc.poll() is None
    finally:
        await pool.aclose()
        await redis.aclose()
