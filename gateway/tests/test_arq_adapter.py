"""Tests unitaires pour ArqAdapter (avec mocks)."""

import asyncio
import uuid
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from arq.jobs import JobStatus

from app.agents.contracts import AgentResult, AgentResultStatus, AgentTask
from app.execution.adapter import (
    AdapterUnavailableError,
    AgentTaskNotFoundError,
    JobNotFoundError,
    JobResult,
    JobSpec,
    JobTimeoutError,
)
from app.execution.arq_adapter import ArqAdapter


@pytest.fixture
def arq_adapter() -> ArqAdapter:
    """Fournit un ArqAdapter avec un pool mocké."""
    adapter = ArqAdapter()
    # Mock the pool creation
    mock_pool = AsyncMock()
    adapter._pool = mock_pool
    return adapter


@pytest.fixture
def valid_job_spec() -> JobSpec:
    # DEC-013 : outil réseau => fencing requis, vérifié via Redis mocké
    # (`_get_redis` du mock renvoie le token courant du pool mocké).
    return JobSpec(
        module="recon.m02_subdomains",
        tool="subfinder",
        target="example.com",
        args_json={"args": ["subfinder", "-d", "example.com"], "timeout_seconds": 60.0},
        timeout_seconds=60.0,
        phase="recon",
        fencing={
            "engagement_id": "11111111-1111-4111-8111-111111111111",
            "epoch": 7,
            "token": "11111111-1111-4111-8111-111111111111:7:tok",
        },
    )


@pytest.fixture
def valid_agent_task() -> AgentTask:
    # DEC-013 : m02 est réseau => fencing courant requis à l'admission.
    eng = uuid.UUID("22222222-2222-4222-8222-222222222222")
    return AgentTask(
        id=uuid.uuid4(),
        engagement_id=eng,
        agent_id="recon",
        phase="recon",
        module_id="recon.m02_subdomains",
        input={
            "target": "example.com",
            "targets": ["example.com"],
            "module_config": {"tools": ["subfinder"]},
            "egress_fencing": {
                "engagement_id": str(eng),
                "epoch": 3,
                "token": f"{eng}:3:tok-agent",
            },
        },
        context_ref=f"agentctx:{uuid.uuid4()}:recon:{uuid.uuid4()}",
        timeout_ms=60000,
    )


# --- Tests enqueue JobSpec ---

async def test_enqueue_job_spec_returns_uuid(
    arq_adapter: ArqAdapter, valid_job_spec: JobSpec
) -> None:
    mock_pool = arq_adapter._pool
    mock_pool.enqueue_job = AsyncMock()
    mock_pool.redis.get = AsyncMock(
        return_value="11111111-1111-4111-8111-111111111111:7:tok"
    )

    job_id = await arq_adapter.enqueue(valid_job_spec)
    assert isinstance(job_id, uuid.UUID)
    mock_pool.enqueue_job.assert_awaited_once()


async def test_enqueue_job_spec_invalid_timeout(
    arq_adapter: ArqAdapter, valid_job_spec: JobSpec
) -> None:
    invalid_spec = JobSpec(
        module=valid_job_spec.module,
        tool=valid_job_spec.tool,
        target=valid_job_spec.target,
        args_json=valid_job_spec.args_json,
        timeout_seconds=0.0,
        phase=valid_job_spec.phase,
    )
    with pytest.raises(ValueError, match="timeout_seconds doit être > 0"):
        await arq_adapter.enqueue(invalid_spec)


async def test_enqueue_job_spec_missing_fields(arq_adapter: ArqAdapter) -> None:
    for field_name in ("module", "tool", "target"):
        kwargs = {
            "module": "m",
            "tool": "t",
            "target": "example.com",
            "args_json": {},
            "timeout_seconds": 10.0,
            "phase": "recon",
        }
        kwargs[field_name] = ""
        with pytest.raises(ValueError, match="sont requis"):
            await arq_adapter.enqueue(JobSpec(**kwargs))


async def test_enqueue_job_spec_unhealthy(arq_adapter: ArqAdapter, valid_job_spec: JobSpec) -> None:
    arq_adapter._pool = None
    arq_adapter._redis_settings = None
    # Simulate unhealthy by making create_pool raise
    with patch('app.execution.arq_adapter.create_pool', side_effect=Exception("Redis down")):
        with pytest.raises(AdapterUnavailableError):
            await arq_adapter.enqueue(valid_job_spec)


# --- Tests get_result JobSpec ---

async def test_get_result_job_spec_done(arq_adapter: ArqAdapter, valid_job_spec: JobSpec) -> None:
    job_id = uuid.uuid4()

    mock_job = AsyncMock()
    mock_job.result_info = AsyncMock(return_value=MagicMock(
        status="done",
        result={
            "status": "done",
            "stdout": "output",
            "exit_code": 0,
            "duration_ms": 100,
            "error": None,
        }
    ))

    with patch('app.execution.arq_adapter.Job', return_value=mock_job):
        result = await arq_adapter.get_result(job_id)

    assert isinstance(result, JobResult)
    assert result.job_id == job_id
    assert result.status == "done"
    assert result.stdout == "output"


async def test_get_result_job_spec_not_found(arq_adapter: ArqAdapter) -> None:
    job_id = uuid.uuid4()
    mock_job = AsyncMock()
    mock_job.result_info = AsyncMock(return_value=None)
    mock_job.status = AsyncMock(return_value=JobStatus.not_found)

    with patch('app.execution.arq_adapter.Job', return_value=mock_job):
        with pytest.raises(JobNotFoundError):
            await arq_adapter.get_result(job_id)


async def test_get_result_job_spec_timeout(arq_adapter: ArqAdapter) -> None:
    job_id = uuid.uuid4()
    mock_job = AsyncMock()
    mock_job.result_info = AsyncMock(side_effect=asyncio.TimeoutError)

    with patch('app.execution.arq_adapter.Job', return_value=mock_job):
        with pytest.raises(JobTimeoutError):
            await arq_adapter.get_result(job_id, timeout_seconds=0.01)


# --- Tests cancel JobSpec ---

async def test_cancel_job_spec_queued(arq_adapter: ArqAdapter) -> None:
    job_id = uuid.uuid4()
    mock_job = AsyncMock()
    mock_job.status = AsyncMock(return_value=JobStatus.queued)

    mock_redis = AsyncMock()
    mock_redis.set = AsyncMock()

    with patch('app.execution.arq_adapter.Job', return_value=mock_job), \
         patch.object(arq_adapter, '_get_redis', return_value=mock_redis):
        cancelled = await arq_adapter.cancel(job_id)

    assert cancelled is True
    mock_redis.set.assert_awaited_once_with(f"job:cancel:{job_id}", "1", ex=3600)


async def test_cancel_job_spec_done(arq_adapter: ArqAdapter) -> None:
    job_id = uuid.uuid4()
    mock_job = AsyncMock()
    mock_job.status = AsyncMock(return_value=JobStatus.complete)

    with patch('app.execution.arq_adapter.Job', return_value=mock_job):
        cancelled = await arq_adapter.cancel(job_id)

    assert cancelled is False


# --- Tests AgentTask ---

async def test_enqueue_agent_task_success(
    arq_adapter: ArqAdapter, valid_agent_task: AgentTask
) -> None:
    mock_pool = arq_adapter._pool
    mock_pool.enqueue_job = AsyncMock()

    mock_redis = AsyncMock()
    mock_redis.exists = AsyncMock(return_value=1)
    mock_redis.get = AsyncMock(
        return_value=f"{valid_agent_task.engagement_id}:3:tok-agent"
    )

    with patch.object(arq_adapter, '_get_redis', return_value=mock_redis):
        task_id = await arq_adapter.enqueue_agent_task(valid_agent_task)

    assert task_id == valid_agent_task.id
    mock_pool.enqueue_job.assert_awaited_once()


async def test_enqueue_agent_task_context_missing(
    arq_adapter: ArqAdapter, valid_agent_task: AgentTask
) -> None:
    mock_redis = AsyncMock()
    mock_redis.exists = AsyncMock(return_value=0)

    with patch.object(arq_adapter, '_get_redis', return_value=mock_redis):
        with pytest.raises(ValueError, match="Contexte agent introuvable"):
            await arq_adapter.enqueue_agent_task(valid_agent_task)


async def test_get_agent_result_success(
    arq_adapter: ArqAdapter, valid_agent_task: AgentTask
) -> None:
    task_id = valid_agent_task.id
    mock_job = AsyncMock()
    mock_result = AgentResult(
        task_id=task_id,
        agent_id="recon",
        engagement_id=valid_agent_task.engagement_id,
        status=AgentResultStatus.DONE,
        output={"module": "recon.m02_subdomains"},
    )
    mock_job.result_info = AsyncMock(return_value=MagicMock(
        status="done",
        result=mock_result.to_json(),
    ))

    with patch('app.execution.arq_adapter.Job', return_value=mock_job):
        result = await arq_adapter.get_agent_result(task_id)

    assert isinstance(result, AgentResult)
    assert result.task_id == task_id
    assert result.status == AgentResultStatus.DONE


async def test_get_agent_result_not_found(arq_adapter: ArqAdapter) -> None:
    task_id = uuid.uuid4()
    mock_job = AsyncMock()
    mock_job.result_info = AsyncMock(return_value=None)
    mock_job.status = AsyncMock(return_value=MagicMock(value="not_found"))

    with patch('app.execution.arq_adapter.Job', return_value=mock_job):
        with pytest.raises(AgentTaskNotFoundError):
            await arq_adapter.get_agent_result(task_id)


async def test_cancel_agent_task_success(arq_adapter: ArqAdapter) -> None:
    task_id = uuid.uuid4()
    mock_job = AsyncMock()
    mock_job.status = AsyncMock(return_value=MagicMock(value="queued"))

    mock_redis = AsyncMock()
    mock_redis.set = AsyncMock()

    with patch('app.execution.arq_adapter.Job', return_value=mock_job), \
         patch.object(arq_adapter, '_get_redis', return_value=mock_redis):
        cancelled = await arq_adapter.cancel_agent_task(task_id)

    assert cancelled is True
    mock_redis.set.assert_awaited_once_with(f"agent:task:cancel:{task_id}", "1", ex=3600)


# --- Tests health_check ---

async def test_health_check_healthy(arq_adapter: ArqAdapter) -> None:
    mock_redis = AsyncMock()
    mock_redis.ping = AsyncMock(return_value=True)

    with patch.object(arq_adapter, '_get_redis', return_value=mock_redis):
        healthy = await arq_adapter.health_check()

    assert healthy is True


async def test_health_check_unhealthy(arq_adapter: ArqAdapter) -> None:
    mock_redis = AsyncMock()
    mock_redis.ping = AsyncMock(side_effect=Exception("Redis down"))

    with patch.object(arq_adapter, '_get_redis', return_value=mock_redis):
        healthy = await arq_adapter.health_check()

    assert healthy is False


# --- Tests store/get/delete agent context ---

async def test_store_agent_context(arq_adapter: ArqAdapter) -> None:
    mock_redis = AsyncMock()
    mock_redis.set = AsyncMock()

    from app.agents.contracts import AgentContext
    context = AgentContext(
        task_id=uuid.uuid4(),
        engagement_id=uuid.uuid4(),
        agent_id="recon",
    )

    with patch.object(arq_adapter, '_get_redis', return_value=mock_redis):
        await arq_adapter.store_agent_context(context)

    mock_redis.set.assert_awaited_once()


async def test_get_agent_context(arq_adapter: ArqAdapter) -> None:
    mock_redis = AsyncMock()
    context_ref = f"agentctx:{uuid.uuid4()}:recon:{uuid.uuid4()}"
    from app.agents.contracts import AgentContext
    context = AgentContext(
        task_id=uuid.uuid4(),
        engagement_id=uuid.uuid4(),
        agent_id="recon",
    )
    mock_redis.get = AsyncMock(return_value=context.to_json())

    with patch.object(arq_adapter, '_get_redis', return_value=mock_redis):
        retrieved = await arq_adapter.get_agent_context(context_ref)

    assert retrieved is not None
    assert retrieved.agent_id == "recon"


async def test_delete_agent_context(arq_adapter: ArqAdapter) -> None:
    mock_redis = AsyncMock()
    mock_redis.delete = AsyncMock(return_value=1)
    context_ref = f"agentctx:{uuid.uuid4()}:recon:{uuid.uuid4()}"

    with patch.object(arq_adapter, '_get_redis', return_value=mock_redis):
        deleted = await arq_adapter.delete_agent_context(context_ref)

    assert deleted is True
    mock_redis.delete.assert_awaited_once()
