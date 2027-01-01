"""Tests B5.2.1.7 : fencing Worker, interruption réelle, sous-jobs Arq réels.

- Unitaires fakeredis : `fencing_current`, refus avant exécution, validation
  outil/cible de `WorkerToolAdapter` — étiquetés simulés dans le rapport.
- Processus réels locaux : `sleep` tué par perte de fencing (groupe de
  processus, absence d'orphelin vérifiée via /proc).
- Intégration réelle : redis-server éphémère + vrai processus worker arq
  (`app.worker.WorkerSettings`) consommant parent M2 et sous-jobs `run_tool`.
  Aucune cible externe : outils factices locaux uniquement.
"""

from __future__ import annotations

import asyncio
import os
import pathlib
import socket
import subprocess
import sys
import uuid
from collections.abc import AsyncIterator

import fakeredis.aioredis
import pytest
import pytest_asyncio
from arq.connections import RedisSettings
from redis.asyncio import Redis as RealRedis

from app.execution.adapter import AdapterUnavailableError, JobSpec
from app.execution.worker_tool_adapter import WorkerToolAdapter
from app.security.agent_permissions import AgentPermissions
from app.security.egress_lock import LOCK_KEY, fencing_current
from app.worker import run_tool

ENG = uuid.UUID("11111111-1111-4111-8111-111111111111")
ENG2 = uuid.UUID("33333333-3333-4333-8333-333333333333")
GATEWAY_DIR = pathlib.Path(__file__).resolve().parent.parent


def _fencing(token: str, engagement: uuid.UUID = ENG, epoch: int = 7) -> dict:
    return {"engagement_id": str(engagement), "epoch": epoch, "token": token}


async def test_fencing_current_variants() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    token = f"{ENG}:7:abc123"
    await redis.set(LOCK_KEY, token)
    assert await fencing_current(redis, _fencing(token)) is True
    assert await fencing_current(redis, None) is False  # DEC-013 G1 : None jamais valide
    assert await fencing_current(redis, _fencing("mauvais")) is False
    assert await fencing_current(redis, _fencing(token, engagement=ENG2)) is False
    assert await fencing_current(redis, _fencing(token, epoch=8)) is False
    assert await fencing_current(redis, {"token": token}) is False  # champs manquants
    await redis.delete(LOCK_KEY)
    assert await fencing_current(redis, _fencing(token)) is False
    await redis.aclose()


async def test_fencing_current_redis_down_is_false() -> None:
    class Broken:
        async def get(self, key: str) -> None:
            raise ConnectionError("down")

    assert await fencing_current(Broken(), _fencing(f"{ENG}:1:x")) is False


async def test_stale_fencing_refuses_before_execution() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    ctx = {"redis": redis, "job_id": "job-stale"}
    result = await run_tool(
        ctx, ["/bin/sleep", "37"], timeout_seconds=30.0,
        fencing=_fencing(f"{ENG}:1:ancien"),
    )
    assert result["status"] == "failed"
    assert "fencing_lost" in (result.get("error") or "")
    await redis.aclose()


async def test_fencing_loss_mid_run_kills_process_group_no_orphan() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    token = f"{ENG}:7:vivant"
    await redis.set(LOCK_KEY, token)
    ctx = {"redis": redis, "job_id": "job-fencing-loss"}

    async def _lose_lease_soon() -> None:
        await asyncio.sleep(0.3)
        await redis.delete(LOCK_KEY)

    started = asyncio.get_running_loop().time()
    result, _ = await asyncio.gather(
        run_tool(ctx, ["/bin/sleep", "37"], timeout_seconds=30.0, fencing=_fencing(token)),
        _lose_lease_soon(),
    )
    elapsed = asyncio.get_running_loop().time() - started
    assert result["status"] == "killed"
    assert result.get("error") == "fencing_lost"
    assert elapsed < 5
    # Aucun processus `sleep 37` orphelin (scan /proc local).
    orphans = []
    for pid_dir in pathlib.Path("/proc").glob("[0-9]*"):
        try:
            cmdline = (pid_dir / "cmdline").read_bytes().replace(b"\x00", b" ").decode()
        except OSError:
            continue
        if "sleep 37" in cmdline and "pgrep" not in cmdline:
            orphans.append(cmdline.strip())
    assert orphans == []
    await redis.aclose()


async def test_kill_switch_mid_run_kills_process() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    token = f"{ENG}:7:killed"
    await redis.set(LOCK_KEY, token)
    ctx = {"redis": redis, "job_id": "job-killswitch"}

    async def _kill_soon() -> None:
        await asyncio.sleep(0.3)
        await redis.set("system:kill_switch", "1")

    result, _ = await asyncio.gather(
        run_tool(ctx, ["/bin/sleep", "37"], timeout_seconds=30.0, fencing=_fencing(token)),
        _kill_soon(),
    )
    assert result["status"] == "killed"
    assert result.get("error") == "kill_switch"
    await redis.aclose()


async def test_adapter_validation_rules() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    token = f"{ENG}:7:tok"
    await redis.set(LOCK_KEY, token)

    class FakePool:
        def __init__(self) -> None:
            self.redis = redis
            self.enqueued: list[tuple] = []

        async def enqueue_job(self, *args: object, **kwargs: object) -> None:
            self.enqueued.append((args, kwargs))

    pool = FakePool()
    permissions = AgentPermissions(
        egress_targets=["example.com"], allowed_tools=["subfinder"]
    )
    adapter = WorkerToolAdapter(
        RedisSettings.from_dsn("redis://localhost:6379/0"),
        permissions=permissions,
        fencing=_fencing(token),
        parent_task_id=uuid.uuid4(),
        engagement_id=ENG,
        pool=pool,
    )
    base = JobSpec(
        module="recon.m02_subdomains", tool="subfinder", target="example.com",
        args_json={"args": ["subfinder", "-d", "example.com"]},
        timeout_seconds=10.0, phase="recon",
    )
    job_id = await adapter.enqueue(base)
    assert pool.enqueued and pool.enqueued[0][0][0] == "run_tool"
    assert pool.enqueued[0][1]["_job_id"] == str(job_id)

    bad_tool = JobSpec(
        module="m", tool="nmap", target="example.com",
        args_json={"args": ["nmap", "example.com"]}, timeout_seconds=5.0, phase="recon",
    )
    with pytest.raises(AdapterUnavailableError):
        await adapter.enqueue(bad_tool)
    bad_target = JobSpec(
        module="m", tool="subfinder", target="hors-scope.example.org",
        args_json={"args": ["subfinder", "-d", "x"]}, timeout_seconds=5.0, phase="recon",
    )
    with pytest.raises(AdapterUnavailableError):
        await adapter.enqueue(bad_target)
    await redis.delete(LOCK_KEY)
    with pytest.raises(AdapterUnavailableError, match="fencing"):
        await adapter.enqueue(base)
    await redis.aclose()


# ---------------------------------------------------------- intégration réelle

def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


@pytest_asyncio.fixture(scope="module")
async def real_stack() -> AsyncIterator[tuple[str, subprocess.Popen[bytes]]]:
    import shutil

    port = _free_port()
    redis_bin = shutil.which("redis-server")
    assert redis_bin is not None, "redis-server requis pour l'intégration réelle"
    redis_proc = subprocess.Popen(  # noqa: S603
        [redis_bin, "--port", str(port), "--save", "", "--appendonly", "no",
         "--bind", "127.0.0.1"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    url = f"redis://127.0.0.1:{port}/0"
    probe = RealRedis.from_url(url)
    try:
        for _ in range(100):
            try:
                if await probe.ping():
                    break
            except Exception:
                await asyncio.sleep(0.05)
        env = {**os.environ, "REDIS_URL": url, "HOME": "/tmp"}  # noqa: S108
        worker_proc = subprocess.Popen(  # noqa: S603
            [sys.executable, "-m", "arq", "app.worker.WorkerSettings"],
            cwd=str(GATEWAY_DIR), env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        yield url, worker_proc
    finally:
        await probe.aclose()
        try:
            worker_proc.terminate()
            worker_proc.wait(timeout=5)
        except Exception:
            worker_proc.kill()
        redis_proc.terminate()
        redis_proc.wait(timeout=5)


async def _set_real_lock(url: str, token: str) -> None:
    """Pose le bail courant dans le Redis réel du harnais (DEC-013)."""
    client = RealRedis.from_url(url)
    try:
        await client.set(LOCK_KEY, token)
    finally:
        await client.aclose()


def _permissions() -> AgentPermissions:
    return AgentPermissions(
        egress_targets=["example.com"], egress_osint_sources=["api.hackertarget.com"],
        allowed_tools=["subfinder", "httpx", "echo", "sleep"],
    )


async def test_real_arq_child_echo_via_worker_tool_adapter(
    real_stack: tuple[str, subprocess.Popen[bytes]],
) -> None:
    url, _proc = real_stack
    permissions = _permissions()
    token = f"{ENG}:7:child-ok"
    await _set_real_lock(url, token)
    adapter = WorkerToolAdapter(
        RedisSettings.from_dsn(url), permissions=permissions,
        fencing=_fencing(token),
        parent_task_id=uuid.uuid4(), engagement_id=ENG,
    )
    try:
        job_id = await adapter.enqueue(
            JobSpec(
                module="test", tool="echo", target="example.com",
                args_json={"args": ["/bin/echo", "child-ok"]},
                timeout_seconds=10.0, phase="recon",
            )
        )
        result = await adapter.get_result(job_id, timeout_seconds=15.0)
        assert result.status == "done"
        assert "child-ok" in result.stdout
    finally:
        await adapter.close()


async def test_real_parent_m2_empty_tools_completes(
    real_stack: tuple[str, subprocess.Popen[bytes]],
) -> None:
    """Chaîne parent réelle via arq : PhaseRunner-like AgentTask -> Worker -> AgentResult."""
    from app.agents.contracts import AgentContext, AgentTask, ScopeConfig
    from app.execution.arq_adapter import ArqAdapter

    url, _proc = real_stack
    token = f"{ENG}:7:parent-m2"
    await _set_real_lock(url, token)
    adapter = ArqAdapter(RedisSettings.from_dsn(url))
    parent_id = uuid.uuid4()
    task = AgentTask(
        id=parent_id, engagement_id=ENG, agent_id="recon", phase="recon",
        module_id="recon.m02_subdomains",
        input={
            "module_id": "recon.m02_subdomains", "target": "example.com",
            "targets": ["example.com"],
            "module_config": {"tools": [], "passive_only": True},
            "egress_fencing": _fencing(token),
        },
        context_ref=AgentContext.reference_for(ENG, "recon", parent_id),
        timeout_ms=60_000,
    )
    context = AgentContext.for_task(task)
    context.permissions = _permissions().context_permissions()
    context.scope = ScopeConfig(
        engagement_id=ENG, allowed_targets=["example.com"], excluded_targets=[]
    )
    await adapter.store_agent_context(context)
    try:
        await adapter.enqueue_agent_task(task)
        result = await adapter.get_agent_result(parent_id, timeout_seconds=30.0)
        assert result.status.value == "done"
        assert result.output.get("assets_count") == 0
    finally:
        await adapter.close()


async def test_real_parent_with_stale_fencing_refused(
    real_stack: tuple[str, subprocess.Popen[bytes]],
) -> None:
    """Parent portant un fencing périmé : refus à l'admission (DEC-013) ET,
    par bypass direct du pool (chemin alternatif), refus côté Worker."""
    from app.agents.contracts import AgentContext, AgentTask, ScopeConfig
    from app.execution.adapter import AdapterUnavailableError
    from app.execution.arq_adapter import ArqAdapter

    url, _proc = real_stack
    adapter = ArqAdapter(RedisSettings.from_dsn(url))
    parent_id = uuid.uuid4()
    task = AgentTask(
        id=parent_id, engagement_id=ENG, agent_id="recon", phase="recon",
        module_id="recon.m02_subdomains",
        input={
            "module_id": "recon.m02_subdomains", "target": "example.com",
            "targets": ["example.com"],
            "module_config": {"tools": []},
            "egress_fencing": _fencing(f"{ENG}:999:ancien"),
        },
        context_ref=AgentContext.reference_for(ENG, "recon", parent_id),
        timeout_ms=60_000,
    )
    context = AgentContext.for_task(task)
    context.permissions = _permissions().context_permissions()
    context.scope = ScopeConfig(
        engagement_id=ENG, allowed_targets=["example.com"], excluded_targets=[]
    )
    await adapter.store_agent_context(context)
    try:
        # Admission DEC-013 : refus avant enqueue.
        with pytest.raises(AdapterUnavailableError, match="fencing"):
            await adapter.enqueue_agent_task(task)
        # Bypass TC-6 : enqueue direct dans le pool, sans passer par
        # l'adaptateur — le worker (autorité finale) refuse quand même.
        pool = await adapter._get_pool()
        await pool.enqueue_job(
            "run_agent_task", task.to_json(), task.timeout_ms / 1000.0,
            _job_id=str(parent_id),
        )
        result = await adapter.get_agent_result(parent_id, timeout_seconds=30.0)
        assert result.status.value == "failed"
        assert any("fencing" in e for e in result.errors)
    finally:
        await adapter.close()


async def test_real_child_cancel_no_orphan(
    real_stack: tuple[str, subprocess.Popen[bytes]],
) -> None:
    """Annulation pendant get_result : le sous-job sleep est tué, pas d'orphelin."""
    url, _proc = real_stack
    token = f"{ENG}:7:cancel-child"
    await _set_real_lock(url, token)
    adapter = WorkerToolAdapter(
        RedisSettings.from_dsn(url), permissions=_permissions(),
        fencing=_fencing(token),
        parent_task_id=uuid.uuid4(), engagement_id=ENG,
    )
    try:
        job_id = await adapter.enqueue(
            JobSpec(
                module="test", tool="sleep", target="example.com",
                args_json={"args": ["/bin/sleep", "37"]},
                timeout_seconds=30.0, phase="recon",
            )
        )

        async def _cancel_soon() -> None:
            await asyncio.sleep(0.5)
            await adapter.cancel(job_id)

        result, _ = await asyncio.gather(
            adapter.get_result(job_id, timeout_seconds=15.0), _cancel_soon()
        )
        assert result.status == "killed"
        orphans = []
        for pid_dir in pathlib.Path("/proc").glob("[0-9]*"):
            try:
                cmdline = (pid_dir / "cmdline").read_bytes().replace(b"\x00", b" ").decode()
            except OSError:
                continue
            if "sleep 37" in cmdline:
                orphans.append(cmdline.strip())
        assert orphans == []
    finally:
        await adapter.close()
