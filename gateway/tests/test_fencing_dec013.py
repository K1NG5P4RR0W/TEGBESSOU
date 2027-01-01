"""V1-E1 / DEC-013 : conformité fencing de bout en bout (TC-1..TC-7, M4 §4.6).

Couverture :
- TC-1 classification contrôlée (C-R1a) : absente/non-booléenne/
  contradictoire/forgée par l'appelant = réseau ; local explicite
  cohérent = exempté.
- TC-2 admission + worker : réseau sans fencing / périmé / divergent /
  Redis down = refus, aucun processus.
- TC-3 surveillance : perte en cours (couvert par test_worker_fencing_arq).
- TC-4 reprise : fencing revérifié inconditionnellement (score stale +
  nouveau détenteur = refus) ; redémarrage worker sans mémoire = refus.
- TC-5 exemption locale : run_noop allowlisté, module local explicite.
- TC-6 chemins alternatifs : enqueue direct pool, ArqAdapter JobSpec,
  WorkerToolAdapter sans fencing parent, PhaseRunner sans bail.
- TC-7 traçabilité : log `egress.fencing.refused` sans secret.
Niveaux D6 : U (fakeredis/mocks) + I (vrai worker arq + redis-server réel).
"""

from __future__ import annotations

import asyncio
import logging
import os
import pathlib
import socket
import subprocess
import sys
import uuid
from collections.abc import AsyncIterator
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import fakeredis.aioredis
import pytest
import pytest_asyncio
from arq import create_pool
from arq.connections import RedisSettings
from arq.jobs import Job
from redis.asyncio import Redis as RealRedis

from app.agents.contracts import (
    AgentContext,
    AgentResult,
    AgentResultStatus,
    AgentTask,
    ScopeConfig,
)
from app.execution.adapter import AdapterUnavailableError, JobSpec
from app.execution.agent_task_gate import AgentTaskGate
from app.execution.arq_adapter import ArqAdapter, _agent_context_key
from app.execution.module_registry import ModuleSpec, requires_network_from_config
from app.execution.phase_runner import PhaseRunner, PhaseRunnerError
from app.execution.worker_tool_adapter import WorkerToolAdapter
from app.security.agent_permissions import (
    AgentPermissions,
    inject_permissions_into_args,
)
from app.security.egress_lock import (
    LOCK_KEY,
    EgressLock,
    LockLease,
    fencing_current,
)
from app.security.scope import ScopeRule
from app.worker import run_agent_task, run_httpx, run_noop, run_subfinder, run_tool

ENG = uuid.UUID("11111111-1111-4111-8111-111111111111")
ENG2 = uuid.UUID("33333333-3333-4333-8333-333333333333")
GATEWAY_DIR = pathlib.Path(__file__).resolve().parent.parent


def _fencing(token: str, engagement: uuid.UUID = ENG, epoch: int = 7) -> dict:
    return {"engagement_id": str(engagement), "epoch": epoch, "token": token}


# ---------------------------------------------------------------- TC-1

@pytest.mark.parametrize(
    "config",
    [
        None,
        "pas-un-dict",
        {},
        {"tools": []},  # absence d'attestation
        {"requires_network": None, "tools": []},
        {"requires_network": "false", "tools": []},
        {"requires_network": 0, "tools": []},
        {"requires_network": "", "tools": []},
        {"requires_network": False, "network": True, "tools": []},  # contradictoire
        {"requires_network": False, "tools": ["subfinder"]},  # local contredit
        {"requires_network": False},  # tools absent = défauts réseau M1/M2
        {"requires_network": True, "tools": []},
    ],
)
def test_classification_ambiguity_is_network(config: object) -> None:
    assert requires_network_from_config(config) is True


def test_classification_explicit_consistent_local() -> None:
    assert requires_network_from_config({"requires_network": False, "tools": []}) is False
    assert (
        requires_network_from_config(
            {"requires_network": False, "network": False, "egress": False, "tools": []}
        )
        is False
    )
    spec = ModuleSpec(
        id="recon.m06a_cve_local", agent="recon", title="CVE local", ordering=60,
        version="2026.08", status="active", enabled_by_default=True,
        config_json={"requires_network": False, "tools": []},
    )
    assert spec.requires_network is False


# ---------------------------------------------------------------- TC-2 (socle)

async def test_fencing_current_none_and_malformed_are_false() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    token = f"{ENG}:7:abc"
    await redis.set(LOCK_KEY, token)
    assert await fencing_current(redis, None) is False
    assert await fencing_current(redis, "token-brut") is False
    assert await fencing_current(redis, _fencing(token, epoch=True)) is False  # bool
    assert await fencing_current(redis, {**_fencing(token), "epoch": "7"}) is False
    assert await fencing_current(redis, _fencing(token)) is True
    await redis.aclose()


async def test_two_engagements_one_winner_old_holder_neutralised() -> None:
    """Matrice #9/#14 : séquentialité + ancien détenteur neutralisé."""
    redis = fakeredis.aioredis.FakeRedis()
    lock = EgressLock(redis)  # type: ignore[arg-type]
    h1 = await lock.acquire(ENG)
    assert h1 is not None
    assert await lock.acquire(ENG2) is None
    old = _fencing(h1.lease.token, epoch=h1.lease.epoch)
    assert await fencing_current(redis, old) is True
    await lock.release(h1)
    h2 = await lock.acquire(ENG2)
    assert h2 is not None and h2.lease.epoch > h1.lease.epoch
    assert await fencing_current(redis, old) is False
    await redis.aclose()


# ---------------------------------------------------------------- TC-2/TC-5 worker subprocess

async def test_network_functions_without_fencing_refused_no_process() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    ctx = {"redis": redis, "job_id": "dec013-nofence"}
    for fn, name in ((run_subfinder, "subfinder"), (run_httpx, "httpx"), (run_tool, "tool")):
        result = await fn(ctx, ["/bin/echo", f"do-not-run-{name}"], timeout_seconds=5.0)
        assert result["status"] == "failed", name
        assert "fencing_missing" in (result.get("error") or ""), name
        assert "do-not-run" not in (result.get("stdout") or "")
    await redis.aclose()


async def test_run_tool_stale_and_redis_down_refused() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    await redis.set(LOCK_KEY, f"{ENG}:8:autre")
    ctx = {"redis": redis, "job_id": "dec013-stale"}
    result = await run_tool(
        ctx, ["/bin/echo", "stale"], timeout_seconds=5.0,
        fencing=_fencing(f"{ENG}:7:ancien"),
    )
    assert result["status"] == "failed"
    assert "fencing_lost" in (result.get("error") or "")

    class Broken:
        async def get(self, key: str) -> None:
            raise ConnectionError("down")

    result = await run_tool(
        {"redis": Broken(), "job_id": "dec013-down"},
        ["/bin/echo", "down"], timeout_seconds=5.0,
        fencing=_fencing(f"{ENG}:7:x"),
    )
    assert result["status"] == "failed"
    assert "fencing" in (result.get("error") or "")
    await redis.aclose()


async def test_run_noop_local_allowlist_exempt_and_forged_argv_refused() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    ctx = {"redis": redis, "job_id": "dec013-noop"}
    ok = await run_noop(ctx, ["/bin/echo", "hello-local"], timeout_seconds=5.0)
    assert ok["status"] == "done" and "hello-local" in ok["stdout"]
    forged = await run_noop(ctx, ["/bin/cat", "/etc/hostname"], timeout_seconds=5.0)
    assert forged["status"] == "failed"
    assert "fencing_missing" in (forged.get("error") or "")
    empty = await run_noop(ctx, [], timeout_seconds=5.0)  # type: ignore[arg-type]
    assert empty["status"] == "failed"
    await redis.aclose()


async def test_fencing_refusal_logged_without_secret() -> None:
    """TC-7 : engagement/epoch/motif journalisés, suffixe jamais divulgué.
    Capture directe sur le logger (caplog est pollué en suite complète)."""
    redis = fakeredis.aioredis.FakeRedis()
    await redis.set(LOCK_KEY, f"{ENG}:9:detenteur")
    secret = "SECRET-SUFFIX-XYZ"
    records: list[str] = []

    class _H(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record.getMessage())

    wlogger = logging.getLogger("app.worker")
    handler = _H()
    old_level = wlogger.level
    was_disabled = wlogger.disabled  # alembic/fileConfig peut le désactiver
    wlogger.disabled = False
    wlogger.addHandler(handler)
    wlogger.setLevel(logging.WARNING)
    try:
        result = await run_tool(
            {"redis": redis, "job_id": "dec013-log"},
            ["/bin/echo", "x"], timeout_seconds=5.0,
            fencing=_fencing(f"{ENG}:7:{secret}"),
        )
    finally:
        wlogger.removeHandler(handler)
        wlogger.setLevel(old_level)
        wlogger.disabled = was_disabled
    assert "fencing_lost" in (result.get("error") or "")
    text = "\n".join(records)
    assert "egress.fencing.refused" in text
    assert str(ENG) in text and "epoch=7" in text
    assert secret not in text
    assert "detenteur" not in text
    await redis.aclose()


# ---------------------------------------------------------------- worker AgentTask

def _permissions() -> AgentPermissions:
    return AgentPermissions(
        egress_targets=["example.com"], allowed_tools=["subfinder", "echo"]
    )


async def _agent_task_setup(
    redis: Any, *, module_id: str, module_config: Any, extra_input: dict | None = None,
    fencing: Any = "ABSENT",
) -> AgentTask:
    task_id = uuid.uuid4()
    inp: dict[str, Any] = {
        "module_id": module_id, "target": "example.com", "targets": ["example.com"],
        "module_config": module_config,
    }
    if extra_input:
        inp.update(extra_input)
    if fencing != "ABSENT":
        inp["egress_fencing"] = fencing
    task = AgentTask(
        id=task_id, engagement_id=ENG, agent_id="recon", phase="recon",
        module_id=module_id, input=inp,
        context_ref=AgentContext.reference_for(ENG, "recon", task_id),
        timeout_ms=60_000,
    )
    context = AgentContext.for_task(task)
    context.permissions = _permissions().context_permissions()
    context.scope = ScopeConfig(
        engagement_id=ENG, allowed_targets=["example.com"], excluded_targets=[]
    )
    await redis.set(_agent_context_key(task.context_ref), context.to_json())
    return task


async def _run_agent(task: AgentTask, redis: Any) -> dict:
    return await run_agent_task(
        {"redis": redis, "job_id": str(task.id)}, task.to_json(), 30.0
    )


def _errors(result: dict) -> str:
    return " ".join(str(e) for e in result.get("errors", []))


async def test_agent_task_network_without_fencing_refused() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    task = await _agent_task_setup(
        redis, module_id="recon.m02_subdomains", module_config={"tools": []}
    )
    result = await _run_agent(task, redis)
    assert "fencing" in _errors(result)
    await redis.aclose()


async def test_agent_task_forged_local_and_caller_bool_ignored() -> None:
    """TC-1/TC-6 : ni une config forgée locale ni un booléen d'entrée ne
    peuvent exempter un module réseau connu."""
    redis = fakeredis.aioredis.FakeRedis()
    forged = await _agent_task_setup(
        redis, module_id="recon.m02_subdomains",
        module_config={"requires_network": False, "tools": []},
    )
    assert "fencing" in _errors(await _run_agent(forged, redis))
    caller = await _agent_task_setup(
        redis, module_id="recon.m02_subdomains", module_config=None,
        extra_input={"egress_requires_network": False, "requires_network": False},
    )
    assert "fencing" in _errors(await _run_agent(caller, redis))
    await redis.aclose()


async def test_agent_task_unknown_module_absent_classification_is_network() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    task = await _agent_task_setup(
        redis, module_id="module.inconnu", module_config={}
    )
    assert "fencing" in _errors(await _run_agent(task, redis))
    await redis.aclose()


async def test_agent_task_local_explicit_passes_fencing_gate() -> None:
    """TC-5 : classification locale explicite cohérente => pas de refus
    fencing (l'échec ultérieur est « module non supporté », pas fencing)."""
    redis = fakeredis.aioredis.FakeRedis()
    task = await _agent_task_setup(
        redis, module_id="module.inexistant_local",
        module_config={"requires_network": False, "tools": []},
    )
    result = await _run_agent(task, redis)
    assert "Module non supporté" in _errors(result)
    assert "fencing" not in _errors(result)
    await redis.aclose()


async def test_agent_task_fencing_changed_between_enqueue_and_execution() -> None:
    """Matrice course enqueue→exéc : le bail a tourné entre-temps => refus."""
    redis = fakeredis.aioredis.FakeRedis()
    token_v1 = f"{ENG}:7:v1"
    await redis.set(LOCK_KEY, token_v1)  # valide à l'enqueue
    task = await _agent_task_setup(
        redis, module_id="recon.m02_subdomains", module_config={"tools": []},
        fencing=_fencing(token_v1),
    )
    await redis.set(LOCK_KEY, f"{ENG}:8:v2")  # remplacement du propriétaire
    result = await _run_agent(task, redis)
    assert "fencing" in _errors(result)
    await redis.aclose()


async def test_agent_task_fencing_engagement_mismatch_refused() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    token = f"{ENG2}:7:autre-engagement"
    await redis.set(LOCK_KEY, token)
    task = await _agent_task_setup(
        redis, module_id="recon.m02_subdomains", module_config={"tools": []},
        fencing=_fencing(token, engagement=ENG2),
    )
    assert "fencing" in _errors(await _run_agent(task, redis))
    await redis.aclose()


# ---------------------------------------------------------------- adaptateurs (admission)

class _FakePool:
    def __init__(self, redis: Any) -> None:
        self.redis = redis
        self.enqueued: list[tuple] = []

    async def enqueue_job(self, *args: object, **kwargs: object) -> None:
        self.enqueued.append((args, kwargs))


async def test_arq_adapter_jobspec_admission() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    token = f"{ENG}:7:admission"
    await redis.set(LOCK_KEY, token)
    pool = _FakePool(redis)
    adapter = ArqAdapter(RedisSettings.from_dsn("redis://localhost:6379/0"))
    adapter._pool = pool  # type: ignore[assignment]
    base = dict(
        module="recon.m02_subdomains", target="example.com",
        args_json={"args": ["subfinder", "-d", "example.com"]},
        timeout_seconds=10.0, phase="recon",
    )
    with pytest.raises(AdapterUnavailableError, match="fencing"):
        await adapter.enqueue(JobSpec(tool="subfinder", **base))
    assert pool.enqueued == []
    job_id = await adapter.enqueue(JobSpec(tool="subfinder", fencing=_fencing(token), **base))
    assert pool.enqueued[0][0][0] == "run_subfinder"
    assert pool.enqueued[0][0][3] == _fencing(token)
    assert str(job_id)
    # local pur : noop sans fencing admis
    await adapter.enqueue(JobSpec(
        module="m", tool="noop", target="echo",
        args_json={"args": ["/bin/echo", "x"]}, timeout_seconds=5.0, phase="recon",
    ))
    assert pool.enqueued[-1][0][0] == "run_noop"
    await redis.aclose()


async def test_arq_adapter_agent_task_admission_and_forged_local() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    pool = _FakePool(redis)
    adapter = ArqAdapter(RedisSettings.from_dsn("redis://localhost:6379/0"))
    adapter._pool = pool  # type: ignore[assignment]

    async def _mk(module_id: str, cfg: Any, extra: dict | None = None) -> AgentTask:
        tid = uuid.uuid4()
        inp: dict[str, Any] = {"module_config": cfg, "target": "example.com"}
        if extra:
            inp.update(extra)
        task = AgentTask(
            id=tid, engagement_id=ENG, agent_id="recon", phase="recon",
            module_id=module_id, input=inp,
            context_ref=AgentContext.reference_for(ENG, "recon", tid),
        )
        await redis.set(_agent_context_key(task.context_ref), "{}")
        return task

    with pytest.raises(AdapterUnavailableError, match="fencing"):
        await adapter.enqueue_agent_task(
            await _mk("recon.m02_subdomains", {"requires_network": False, "tools": []})
        )
    assert pool.enqueued == []
    # module local explicite cohérent : admis sans fencing
    local = await _mk("recon.m06a_cve_local", {"requires_network": False, "tools": []})
    assert await adapter.enqueue_agent_task(local) == local.id
    assert pool.enqueued
    await redis.aclose()


async def test_worker_tool_adapter_requires_parent_fencing() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    pool = _FakePool(redis)
    spec = JobSpec(
        module="m", tool="subfinder", target="example.com",
        args_json={"args": ["subfinder", "-d", "example.com"]},
        timeout_seconds=10.0, phase="recon",
    )
    no_fence = WorkerToolAdapter(
        RedisSettings.from_dsn("redis://localhost:6379/0"),
        permissions=_permissions(), fencing=None,
        parent_task_id=uuid.uuid4(), engagement_id=ENG, pool=pool,
    )
    with pytest.raises(AdapterUnavailableError, match="fencing"):
        await no_fence.enqueue(spec)
    assert pool.enqueued == []
    await redis.aclose()


# ---------------------------------------------------------------- PhaseRunner

class _FakeGate(AgentTaskGate):
    def __init__(self) -> None:
        super().__init__(MagicMock())

    async def authorize(self, task: Any, **_: Any) -> AgentPermissions:
        return _permissions()

    async def prepare_worker_args(
        self, task: Any, args_json: dict[str, Any]
    ) -> dict[str, Any]:
        return inject_permissions_into_args(args_json, _permissions())

    async def load_scope_rules(self, engagement_id: uuid.UUID) -> list[ScopeRule]:
        return [ScopeRule(kind="domain", value="example.com", disposition="in_scope")]


def _module_spec(module_id: str, config: dict) -> ModuleSpec:
    return ModuleSpec(
        id=module_id, agent="recon", title="t", ordering=1, version="1",
        status="active", enabled_by_default=True, config_json=config,
    )


def _mock_adapter() -> Any:
    adapter = MagicMock()
    adapter.store_agent_context = AsyncMock()
    adapter.enqueue_agent_task = AsyncMock(side_effect=lambda t: t.id)
    adapter.get_agent_result = AsyncMock(
        return_value=AgentResult(
            task_id=uuid.uuid4(), agent_id="recon", engagement_id=ENG,
            status=AgentResultStatus.DONE,
        )
    )
    return adapter


async def test_phase_runner_network_without_lease_refused_before_gate() -> None:
    adapter = _mock_adapter()
    runner = PhaseRunner(
        MagicMock(), adapter, MagicMock(), agent_task_gate=_FakeGate(),
        egress_policy_cycle_available=True,
    )
    with pytest.raises(PhaseRunnerError, match="sans bail"):
        await runner._execute_module_as_agent_task(
            engagement_id=ENG, phase_name="recon", agent_id="recon", agent_spec=None,
            module=_module_spec("recon.m02_subdomains", {"tools": ["subfinder"]}),
            workflow_execution_id=uuid.uuid4(),
        )
    adapter.enqueue_agent_task.assert_not_called()


async def test_phase_runner_network_with_lease_stamps_fencing_and_classification() -> None:
    adapter = _mock_adapter()
    lease = LockLease(
        engagement_id=ENG, epoch=5, token=f"{ENG}:5:lease-test", lease_ms=30_000
    )
    runner = PhaseRunner(
        MagicMock(), adapter, MagicMock(), agent_task_gate=_FakeGate(),
        egress_policy_cycle_available=True, egress_lease=lease,
    )
    await runner._execute_module_as_agent_task(
        engagement_id=ENG, phase_name="recon", agent_id="recon", agent_spec=None,
        module=_module_spec("recon.m02_subdomains", {"tools": ["subfinder"]}),
        workflow_execution_id=uuid.uuid4(),
    )
    task = adapter.enqueue_agent_task.await_args.args[0]
    assert task.input["egress_requires_network"] is True
    assert task.input["egress_fencing"]["token"] == f"{ENG}:5:lease-test"
    assert task.input["egress_fencing"]["epoch"] == 5


async def test_phase_runner_local_module_without_lease_admitted() -> None:
    adapter = _mock_adapter()
    runner = PhaseRunner(
        MagicMock(), adapter, MagicMock(), agent_task_gate=_FakeGate(),
        egress_policy_cycle_available=True,
    )
    await runner._execute_module_as_agent_task(
        engagement_id=ENG, phase_name="recon", agent_id="recon", agent_spec=None,
        module=_module_spec(
            "recon.m06a_cve_local", {"requires_network": False, "tools": []}
        ),
        workflow_execution_id=uuid.uuid4(),
    )
    task = adapter.enqueue_agent_task.await_args.args[0]
    assert task.input["egress_requires_network"] is False
    assert "egress_fencing" not in task.input


# ---------------------------------------------------------------- runtime réel (I/R)

def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


@pytest_asyncio.fixture(scope="module")
async def real_worker_stack() -> AsyncIterator[tuple[str, subprocess.Popen[bytes]]]:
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
        worker_proc.terminate()
        worker_proc.wait(timeout=5)
        redis_proc.terminate()
        redis_proc.wait(timeout=5)


async def _pool_result(pool: Any, job_id: str, timeout_s: float = 20.0) -> Any:
    job = Job(job_id, pool)
    deadline = asyncio.get_running_loop().time() + timeout_s
    while asyncio.get_running_loop().time() < deadline:
        info = await job.result_info()
        if info is not None and info.result is not None:
            return info.result
        await asyncio.sleep(0.1)
    return None


async def test_runtime_direct_enqueue_network_without_fencing_refused_by_worker(
    real_worker_stack: tuple[str, subprocess.Popen[bytes]],
) -> None:
    """TC-6 runtime : enqueue arq direct (bypass adaptateurs) d'une fonction
    réseau sans fencing => le worker refuse, aucun processus exécuté."""
    url, _proc = real_worker_stack
    pool = await create_pool(RedisSettings.from_dsn(url))
    try:
        await pool.enqueue_job(
            "run_subfinder", ["/bin/echo", "runtime-no-fence"], 10.0,
            _job_id="dec013-runtime-nofence",
        )
        result = await _pool_result(pool, "dec013-runtime-nofence")
        assert result is not None
        assert result["status"] == "failed"
        assert "fencing_missing" in (result.get("error") or "")
        assert "runtime-no-fence" not in (result.get("stdout") or "")
    finally:
        await pool.aclose()


async def test_runtime_noop_local_direct_enqueue_runs(
    real_worker_stack: tuple[str, subprocess.Popen[bytes]],
) -> None:
    """TC-5 runtime : run_noop local pur accepté sans fencing (exemption)."""
    url, _proc = real_worker_stack
    pool = await create_pool(RedisSettings.from_dsn(url))
    try:
        await pool.enqueue_job(
            "run_noop", ["/bin/echo", "runtime-local-ok"], 10.0,
            _job_id="dec013-runtime-noop",
        )
        result = await _pool_result(pool, "dec013-runtime-noop")
        assert result is not None
        assert result["status"] == "done"
        assert "runtime-local-ok" in (result.get("stdout") or "")
    finally:
        await pool.aclose()
