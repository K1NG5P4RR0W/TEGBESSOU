"""Tests unitaires des contrats inter-agents (P1b.10)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from app.agents.contracts import (
    AgentContext,
    AgentError,
    AgentResult,
    AgentResultStatus,
    AgentTask,
    AgentTaskStatus,
    AssetRef,
    ContextIsolationError,
    FindingRef,
    Hypothesis,
    KnowledgeChunk,
    LLMOverride,
    LLMUsage,
    MCPTool,
    ScopeConfig,
    TaskLifecycleError,
)


def _task(**overrides: object) -> AgentTask:
    engagement_id = uuid.uuid4()
    task_id = uuid.uuid4()
    values: dict[str, object] = {
        "id": task_id,
        "engagement_id": engagement_id,
        "agent_id": "recon",
        "agent_version": "1.0.0",
        "phase": "recon",
        "module_id": "recon.m02_subdomains",
        "input": {"target": "example.com"},
        "context_ref": AgentContext.reference_for(engagement_id, "recon", task_id),
        "token_budget": 4000,
        "timeout_ms": 30_000,
        "priority": 10,
        "idempotency_key": "eng:recon:m02:target",
        "metadata": {"source": "test"},
    }
    values.update(overrides)
    return AgentTask(**values)  # type: ignore[arg-type]


def test_agent_task_defaults_and_traceability() -> None:
    task = AgentTask(
        engagement_id=uuid.uuid4(),
        agent_id="scan",
        phase="scan",
        context_ref="agentctx:eng:scan:adhoc",
    )
    assert task.status == AgentTaskStatus.QUEUED
    assert task.attempt == 1
    assert task.correlation_id == task.id
    assert task.effective_idempotency_key == str(task.id)
    assert task.created_at.tzinfo is not None
    assert task.started_at is None
    assert task.completed_at is None


def test_agent_task_preserves_explicit_ids_and_override() -> None:
    task = _task(
        correlation_id=uuid.uuid4(),
        causation_id=uuid.uuid4(),
        llm_override={"provider": "ollama", "model": "llama3.1:8b", "temperature": 0.1},
    )
    assert task.correlation_id != task.id
    assert task.causation_id is not None
    assert isinstance(task.llm_override, LLMOverride)
    assert task.llm_override.provider == "ollama"
    assert task.effective_idempotency_key == "eng:recon:m02:target"


def test_agent_task_validation_rejects_invalid_contract() -> None:
    with pytest.raises(ValidationError):
        AgentTask(
            engagement_id=uuid.uuid4(),
            agent_id="recon",
            phase="recon",
            context_ref="ctx",
            timeout_ms=0,
        )
    with pytest.raises(ValidationError):
        AgentTask(
            engagement_id=uuid.uuid4(),
            agent_id="recon",
            phase="recon",
            context_ref="ctx",
            token_budget=-1,
        )
    with pytest.raises(ValidationError):
        AgentTask(
            engagement_id=uuid.uuid4(),
            agent_id="recon",
            phase="recon",
            context_ref="ctx",
            priority=101,
        )

    task_id = uuid.uuid4()
    with pytest.raises(ValidationError):
        AgentTask(
            id=task_id,
            engagement_id=uuid.uuid4(),
            agent_id="recon",
            phase="recon",
            context_ref="ctx",
            depends_on=[task_id],
        )
    dep = uuid.uuid4()
    with pytest.raises(ValidationError):
        AgentTask(
            engagement_id=uuid.uuid4(),
            agent_id="recon",
            phase="recon",
            context_ref="ctx",
            depends_on=[dep, dep],
        )


def test_agent_task_lifecycle_and_requeue() -> None:
    task = _task()
    task.start()
    assert task.status == AgentTaskStatus.RUNNING
    assert task.started_at is not None

    task.mark_terminal("done")
    assert task.is_terminal
    assert task.completed_at is not None
    with pytest.raises(TaskLifecycleError):
        task.start()
    with pytest.raises(TaskLifecycleError):
        task.requeue()


def test_agent_task_failure_and_bounded_retry() -> None:
    task = _task(max_attempts=2)
    task.start()
    task.fail("timeout outil")
    assert task.status == AgentTaskStatus.FAILED
    assert task.last_error == "timeout outil"
    assert task.can_retry

    task.requeue(reason="reprise après timeout")
    assert task.status == AgentTaskStatus.QUEUED
    assert task.attempt == 2
    assert task.started_at is None
    assert task.completed_at is None

    task.start()
    task.fail("échec définitif")
    assert not task.can_retry
    with pytest.raises(TaskLifecycleError):
        task.requeue()


def test_agent_task_cancel_only_from_queue() -> None:
    task = _task()
    task.cancel()
    assert task.status == AgentTaskStatus.CANCELLED
    assert task.is_terminal

    other = _task()
    other.start()
    with pytest.raises(TaskLifecycleError):
        other.cancel()


def test_agent_result_serialization_and_error_sync() -> None:
    task = _task()
    result = AgentResult(
        task_id=task.id,
        agent_id="recon",
        engagement_id=task.engagement_id,
        status=AgentResultStatus.DONE,
        output={"subdomains": ["api.example.com"]},
        assets_created=[AssetRef(id="a1", kind="domain", value="api.example.com")],
        findings_created=[FindingRef(id="f1", title="CVE", severity="high")],
        hypotheses=[Hypothesis(statement="api exposé", confidence=0.8)],
        evidence_refs=["vault://ev/1"],
        llm_usage=LLMUsage(provider="anthropic", model="claude", input_tokens=10, output_tokens=5),
        confidence=0.9,
        errors=["avertissement non bloquant"],
        correlation_id=task.correlation_id,
        idempotency_key=task.effective_idempotency_key,
    )
    assert result.llm_usage.total_tokens == 15
    assert result.error_details == [
        AgentError(code="agent_error", message="avertissement non bloquant")
    ]

    raw = result.to_json()
    restored = AgentResult.from_json(raw)
    assert restored == result
    data = result.to_dict()
    assert data["task_id"] == str(task.id)
    assert data["status"] == "done"
    assert AgentResult.from_dict(data) == result


def test_agent_result_failed_requires_error() -> None:
    task_id = uuid.uuid4()
    with pytest.raises(ValidationError):
        AgentResult(task_id=task_id, agent_id="recon", status="failed")

    result = AgentResult(
        task_id=task_id,
        agent_id="recon",
        status="failed",
        errors=["boom"],
    )
    assert result.status == AgentResultStatus.FAILED
    assert result.error_details[0].message == "boom"

    with pytest.raises(ValidationError):
        AgentResult(
            task_id=task_id,
            agent_id="recon",
            status="done",
            output={},
            confidence=1.5,
        )


def test_agent_result_structured_error_fields() -> None:
    result = AgentResult(
        task_id=uuid.uuid4(),
        agent_id="scan",
        status="failed",
        error_details=[
            AgentError(code="EGRESS_DENIED", message="hôte hors scope", retryable=False)
        ],
    )
    assert result.errors == []
    assert result.error_details[0].code == "EGRESS_DENIED"
    assert not result.error_details[0].retryable


def _context(task: AgentTask) -> AgentContext:
    return AgentContext.for_task(
        task,
        llm_budget_remaining=2.5,
        scope=ScopeConfig(
            engagement_id=task.engagement_id,
            allowed_targets=["example.com"],
            excluded_targets=["internal.example.com"],
            mode="pentest",
        ),
        permissions={"scope": "read", "egress": "allowlist_osint", "llm_budget_usd": 5.0},
        rag_chunks=[
            KnowledgeChunk(
                id="chunk-1",
                content="méthodologie reconnaissance",
                source_id="wstg",
                locator="sec-1",
                trust_level="curated",
                provenance={"document": "WSTG-v42"},
            )
        ],
        mcp_tools=[MCPTool(name="subfinder", phase="recon")],
    )


def test_agent_context_isolation_and_provenance() -> None:
    task = _task()
    context = _context(task)

    assert context.task_id == task.id
    assert context.conversation_id == f"{task.engagement_id}:recon:{task.id}"
    assert context.correlation_id == task.correlation_id
    assert context.context_ref == task.context_ref
    assert context.validate_for_task(task) is None
    assert context.rag_chunks[0].provenance["document"] == "WSTG-v42"
    assert context.rag_chunks[0].trust_level == "curated"
    assert context.scope.excluded_targets == ["internal.example.com"]
    assert context.permissions["egress"] == "allowlist_osint"

    restored = AgentContext.from_json(context.to_json())
    assert restored == context
    assert restored.context_ref == context.context_ref


def test_agent_context_rejects_identity_mismatch() -> None:
    task = _task()
    other_task = _task()
    context = _context(task)

    with pytest.raises(ContextIsolationError):
        context.validate_for_task(other_task)

    with pytest.raises(ValidationError):
        AgentContext(
            task_id=task.id,
            engagement_id=task.engagement_id,
            agent_id="recon",
            conversation_id="conversation-partagée",
        )

    with pytest.raises(ValidationError):
        AgentContext(
            engagement_id=task.engagement_id,
            agent_id="recon",
            scope=ScopeConfig(engagement_id=uuid.uuid4()),
        )


def test_agent_task_terminal_status_guards() -> None:
    task = _task()
    with pytest.raises(TaskLifecycleError):
        task.mark_terminal("done")
    with pytest.raises(TaskLifecycleError):
        task.mark_terminal("cancelled")
    task.start()
    with pytest.raises(TaskLifecycleError):
        task.mark_terminal("cancelled")


def test_agent_context_requires_isolated_conversation_id_without_task() -> None:
    engagement_id = uuid.uuid4()
    expected = f"{engagement_id}:recon:adhoc"
    context = AgentContext(engagement_id=engagement_id, agent_id="recon")
    assert context.conversation_id == expected
    assert context.context_ref == f"agentctx:{engagement_id}:recon:adhoc"

    with pytest.raises(ValidationError):
        AgentContext(
            engagement_id=engagement_id,
            agent_id="recon",
            conversation_id="conversation-partagée-entre-engagements",
        )


def test_agent_context_for_task_cannot_escape_task_binding() -> None:
    task = _task()
    other_task = _task()
    with pytest.raises(ContextIsolationError):
        AgentContext.for_task(task, task_id=other_task.id)
    with pytest.raises(ContextIsolationError):
        AgentContext.for_task(task, engagement_id=other_task.engagement_id)
    with pytest.raises(ContextIsolationError):
        AgentContext.for_task(task, agent_id="scan")
    with pytest.raises(ContextIsolationError):
        AgentContext.for_task(task, conversation_id="conversation-partagée")
    with pytest.raises(ContextIsolationError):
        AgentContext.for_task(task, correlation_id=uuid.uuid4())

    custom_correlation = uuid.uuid4()
    correlated_task = _task(correlation_id=custom_correlation)
    correlated_context = AgentContext.for_task(correlated_task)
    assert correlated_context.correlation_id == custom_correlation
    assert correlated_context.validate_for_task(correlated_task) is None


def test_agent_context_rejects_mcp_tool_from_other_phase() -> None:
    task = _task()
    with pytest.raises(ContextIsolationError):
        AgentContext.for_task(
            task,
            mcp_tools=[MCPTool(name="nuclei", phase="scan")],
        )
    context = AgentContext.for_task(
        task,
        mcp_tools=[
            MCPTool(name="subfinder", phase="recon"),
            MCPTool(name="outil-global", phase=None),
        ],
    )
    assert len(context.mcp_tools) == 2


def test_agent_task_and_context_serialization_normalizes_timestamps() -> None:
    naive = datetime(2026, 12, 23, 10, 0, 0)
    task = _task(created_at=naive, updated_at=naive + timedelta(seconds=1))
    assert task.created_at == datetime(2026, 12, 23, 10, 0, 0, tzinfo=UTC)
    assert task.created_at.tzinfo is UTC
    restored = AgentTask.from_dict(task.to_dict())
    assert restored == task
    assert AgentTask.from_json(task.to_json().encode("utf-8")) == task

    offset = timezone(timedelta(hours=2))
    aware = datetime(2026, 12, 23, 12, 0, 0, tzinfo=offset)
    normalized = _task(created_at=aware, updated_at=aware)
    assert normalized.created_at.tzinfo is UTC
    assert normalized.created_at.hour == 10
    assert normalized.to_dict()["created_at"] == "2026-12-23T10:00:00Z"
