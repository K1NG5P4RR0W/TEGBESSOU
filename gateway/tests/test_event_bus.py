"""Tests du bus d'événements Redis (P1b.10) — fakeredis, vrais pub/sub."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import fakeredis.aioredis
import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

from app.agents.contracts import (
    AgentContext,
    AgentResult,
    AgentResultStatus,
    AgentTask,
)
from app.agents.event_bus import (
    AgentEvent,
    AgentEventType,
    EventBus,
    EventBusUnavailableError,
    EventValidationError,
)


def _task(engagement_id: uuid.UUID, **overrides: Any) -> AgentTask:
    task_id = uuid.uuid4()
    values: dict[str, Any] = {
        "id": task_id,
        "engagement_id": engagement_id,
        "agent_id": "recon",
        "agent_version": "1.0.0",
        "phase": "recon",
        "module_id": "recon.m02_subdomains",
        "input": {"target": "example.com"},
        "context_ref": AgentContext.reference_for(engagement_id, "recon", task_id),
        "attempt": 1,
    }
    values.update(overrides)
    return AgentTask(**values)


async def _anext_with_timeout(agen: Any, timeout: float = 3.0) -> AgentEvent:
    return await asyncio.wait_for(anext(agen), timeout=timeout)


async def test_channel_name_and_event_defaults() -> None:
    engagement_id = uuid.uuid4()
    event = AgentEvent(event_type="task.started", engagement_id=engagement_id)
    assert AgentEvent.channel_for(engagement_id) == f"agent.events.{engagement_id}"
    assert event.channel == f"agent.events.{engagement_id}"
    assert event.correlation_id == event.event_id
    assert event.effective_idempotency_key == str(event.event_id)


async def test_publish_subscribe_roundtrip_and_correlation() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    bus = EventBus(redis)
    engagement_id = uuid.uuid4()
    task = _task(engagement_id)
    causation = uuid.uuid4()
    event = AgentEvent.for_task(
        AgentEventType.TASK_STARTED,
        task,
        causation_id=causation,
        payload={"step": "start"},
        producer="phase_runner",
    )

    agen = bus.subscribe(engagement_id, consumer_id="c1", poll_timeout=0.05)
    pending = asyncio.create_task(_anext_with_timeout(agen))
    await asyncio.sleep(0.05)

    assert await bus.publish(event) is True
    received = await pending
    await agen.aclose()

    assert received == event
    assert received.task_id == task.id
    assert received.correlation_id == task.correlation_id
    assert received.causation_id == causation
    assert received.payload == {"step": "start"}
    assert received.event_type in (AgentEventType.TASK_STARTED, "task.started")


async def test_engagement_isolation() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    bus = EventBus(redis)
    eng_a = uuid.uuid4()
    eng_b = uuid.uuid4()

    raw_pubsub = redis.pubsub()
    await raw_pubsub.subscribe(AgentEvent.channel_for(eng_b))

    await bus.publish(AgentEvent(event_type="task.started", engagement_id=eng_a))
    message = await raw_pubsub.get_message(ignore_subscribe_messages=True, timeout=0.1)
    assert message is None

    await raw_pubsub.unsubscribe()
    await raw_pubsub.aclose()


async def test_publish_is_idempotent_on_key_and_cleans_up_after_failure() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    bus = EventBus(redis)
    engagement_id = uuid.uuid4()
    task = _task(engagement_id)

    event = AgentEvent.for_task(AgentEventType.TASK_STARTED, task)
    assert await bus.publish(event) is True
    assert await bus.publish(event) is False

    # Même clé d'idempotence avec un nouvel event_id => toujours dédupliqué.
    duplicate = event.model_copy(update={"event_id": uuid.uuid4()})
    assert await bus.publish(duplicate) is False

    # Sans déduplication, le message repart.
    assert await bus.publish(duplicate, dedupe=False) is True


async def test_publish_failure_removes_dedupe_key_and_raises() -> None:
    class FlakyRedis:
        def __init__(self, error: BaseException) -> None:
            self.error = error
            self.deleted: list[str] = []

        async def set(self, *args: Any, **kwargs: Any) -> bool:
            return True

        async def publish(self, *_args: Any) -> int:
            raise self.error

        async def delete(self, key: str) -> int:
            self.deleted.append(key)
            return 1

    event = AgentEvent(event_type="task.started", engagement_id=uuid.uuid4(), idempotency_key="k1")

    redis = FlakyRedis(RedisConnectionError("redis down"))
    bus = EventBus(redis)  # type: ignore[arg-type]
    with pytest.raises(EventBusUnavailableError):
        await bus.publish(event)
    assert redis.deleted == [bus._published_key(event.engagement_id, "k1")]

    cancelled_redis = FlakyRedis(asyncio.CancelledError())
    cancelled_bus = EventBus(cancelled_redis)  # type: ignore[arg-type]
    with pytest.raises(asyncio.CancelledError):
        await cancelled_bus.publish(event)
    assert cancelled_redis.deleted == [
        cancelled_bus._published_key(event.engagement_id, "k1")
    ]


async def test_publish_set_failure_raises_unavailable() -> None:
    class DownRedis:
        async def set(self, *_args: Any, **_kwargs: Any) -> bool:
            raise RedisConnectionError("redis down")

    bus = EventBus(DownRedis())  # type: ignore[arg-type]
    event = AgentEvent(event_type="task.started", engagement_id=uuid.uuid4())
    with pytest.raises(EventBusUnavailableError):
        await bus.publish(event)


async def test_consumer_dedupes_redelivered_events_per_consumer() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    bus = EventBus(redis)
    engagement_id = uuid.uuid4()
    event = AgentEvent(event_type="task.completed", engagement_id=engagement_id)

    agen = bus.subscribe(engagement_id, consumer_id="c1", poll_timeout=0.05)
    pending = asyncio.create_task(_anext_with_timeout(agen))
    await asyncio.sleep(0.05)

    payload = event.to_json()
    channel = event.channel
    # Redistribution brute (comme un retry broker) du même événement.
    await redis.publish(channel, payload)
    await redis.publish(channel, payload)
    received = await pending

    # Un second message identique est ignoré par le consommateur c1.
    second = asyncio.create_task(anext(agen))
    await asyncio.sleep(0.05)
    await redis.publish(channel, payload)
    await asyncio.sleep(0.1)
    assert not second.done()
    second.cancel()
    with pytest.raises(asyncio.CancelledError):
        await second
    await agen.aclose()

    assert received.event_id == event.event_id


async def test_malformed_and_mismatched_messages_are_reported_not_fatal() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    bus = EventBus(redis)
    engagement_id = uuid.uuid4()
    other_engagement = uuid.uuid4()
    invalid: list[tuple[str, Exception]] = []

    def on_invalid(raw: str, error: Exception) -> None:
        invalid.append((raw, error))

    agen = bus.subscribe(
        engagement_id,
        consumer_id="c1",
        on_invalid=on_invalid,
        poll_timeout=0.05,
    )
    pending = asyncio.create_task(_anext_with_timeout(agen))
    await asyncio.sleep(0.05)

    # 1) JSON invalide
    await redis.publish(AgentEvent.channel_for(engagement_id), "not-json")
    # 2) événement valide mais d'un autre engagement injecté sur le canal
    foreign = AgentEvent(event_type="task.started", engagement_id=other_engagement)
    await redis.publish(AgentEvent.channel_for(engagement_id), foreign.to_json())
    # 3) événement valide attendu
    valid = AgentEvent(event_type="agent.escalation", engagement_id=engagement_id)
    await bus.publish(valid)
    received = await pending
    await agen.aclose()

    assert received.event_id == valid.event_id
    assert len(invalid) == 2
    assert "not-json" == invalid[0][0]
    assert str(other_engagement) in invalid[1][0]


async def test_subscribe_filters_event_types() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    bus = EventBus(redis)
    engagement_id = uuid.uuid4()

    agen = bus.subscribe(
        engagement_id,
        consumer_id="c1",
        event_types=[AgentEventType.TASK_STARTED],
        poll_timeout=0.05,
    )
    pending = asyncio.create_task(_anext_with_timeout(agen))
    await asyncio.sleep(0.05)

    await bus.publish(AgentEvent(event_type="task.completed", engagement_id=engagement_id))
    started = AgentEvent(
        event_type="task.started", engagement_id=engagement_id, idempotency_key="s"
    )
    await bus.publish(started)
    received = await pending
    await agen.aclose()

    assert received.event_type == AgentEventType.TASK_STARTED
    assert received.event_id == started.event_id


async def test_task_lifecycle_events_integration() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    bus = EventBus(redis)
    engagement_id = uuid.uuid4()
    task = _task(engagement_id)

    agen = bus.subscribe(engagement_id, consumer_id="dashboard", poll_timeout=0.05)
    started_pending = asyncio.create_task(_anext_with_timeout(agen))
    await asyncio.sleep(0.05)

    task.start()
    assert await bus.publish_task_started(task, payload={"module": task.module_id}) is True
    started = await started_pending

    completed_pending = asyncio.create_task(_anext_with_timeout(agen))
    await asyncio.sleep(0.05)
    task.mark_terminal("done")
    result = AgentResult(
        task_id=task.id,
        agent_id=task.agent_id,
        engagement_id=engagement_id,
        status=AgentResultStatus.DONE,
        output={"assets": 2},
        confidence=0.85,
        correlation_id=task.correlation_id,
    )
    assert await bus.publish_task_result(task, result) is True
    completed = await completed_pending
    await agen.aclose()

    assert started.event_type == AgentEventType.TASK_STARTED
    assert started.correlation_id == task.correlation_id
    assert completed.event_type == AgentEventType.TASK_COMPLETED
    assert completed.causation_id is None
    assert completed.correlation_id == task.correlation_id
    assert completed.payload["status"] == "done"
    assert completed.payload["confidence"] == 0.85


async def test_publish_task_result_rejects_inconsistent_result() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    bus = EventBus(redis)
    engagement_id = uuid.uuid4()
    task = _task(engagement_id)

    wrong_task = AgentResult(
        task_id=uuid.uuid4(),
        agent_id=task.agent_id,
        status=AgentResultStatus.DONE,
    )
    with pytest.raises(EventValidationError):
        await bus.publish_task_result(task, wrong_task)

    wrong_agent = AgentResult(
        task_id=task.id,
        agent_id="scan",
        status=AgentResultStatus.DONE,
    )
    with pytest.raises(EventValidationError):
        await bus.publish_task_result(task, wrong_agent)

    wrong_engagement = AgentResult(
        task_id=task.id,
        agent_id=task.agent_id,
        engagement_id=uuid.uuid4(),
        status=AgentResultStatus.DONE,
    )
    with pytest.raises(EventValidationError):
        await bus.publish_task_result(task, wrong_engagement)

    wrong_correlation = AgentResult(
        task_id=task.id,
        agent_id=task.agent_id,
        engagement_id=engagement_id,
        correlation_id=uuid.uuid4(),
        status=AgentResultStatus.DONE,
    )
    with pytest.raises(EventValidationError):
        await bus.publish_task_result(task, wrong_correlation)


async def test_publish_task_result_maps_partial_and_killed_statuses() -> None:
    engagement_id = uuid.uuid4()
    task = _task(engagement_id)

    partial = AgentResult(
        task_id=task.id,
        agent_id=task.agent_id,
        status=AgentResultStatus.PARTIAL,
        errors=["partiel"],
    )
    assert AgentEvent.event_type_for_result(partial) == AgentEventType.TASK_COMPLETED
    killed = AgentResult(
        task_id=task.id,
        agent_id=task.agent_id,
        status=AgentResultStatus.KILLED,
        error_details=[{"code": "KILLED", "message": "kill switch"}],
    )
    assert AgentEvent.event_type_for_result(killed) == AgentEventType.TASK_FAILED


async def test_checkpoint_and_escalation_helpers() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    bus = EventBus(redis)
    engagement_id = uuid.uuid4()
    task = _task(engagement_id)

    agen = bus.subscribe(engagement_id, consumer_id="c1", poll_timeout=0.05)
    checkpoint_pending = asyncio.create_task(_anext_with_timeout(agen))
    await asyncio.sleep(0.05)
    await bus.publish_phase_checkpoint(
        engagement_id,
        "recon",
        task=task,
        checkpoint_id=uuid.uuid4(),
        status="pending",
    )
    checkpoint = await checkpoint_pending

    escalation_pending = asyncio.create_task(_anext_with_timeout(agen))
    await asyncio.sleep(0.05)
    await bus.publish_agent_escalation(
        engagement_id, "recon", "scope ambigu", task=task
    )
    escalation = await escalation_pending
    await agen.aclose()

    assert checkpoint.event_type == AgentEventType.PHASE_CHECKPOINT
    assert checkpoint.phase == "recon"
    assert checkpoint.payload["status"] == "pending"
    assert escalation.event_type == AgentEventType.AGENT_ESCALATION
    assert escalation.payload["reason"] == "scope ambigu"
    assert escalation.agent_id == "recon"


async def test_checkpoint_and_escalation_helpers_reject_mismatched_task() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    bus = EventBus(redis)
    engagement_id = uuid.uuid4()
    task = _task(engagement_id)

    with pytest.raises(EventValidationError):
        await bus.publish_phase_checkpoint(
            uuid.uuid4(), task.phase, task=task, checkpoint_id=uuid.uuid4()
        )
    with pytest.raises(EventValidationError):
        await bus.publish_phase_checkpoint(
            engagement_id, "scan", task=task, checkpoint_id=uuid.uuid4()
        )
    with pytest.raises(EventValidationError):
        await bus.publish_agent_escalation(
            uuid.uuid4(), task.agent_id, "raison", task=task
        )
    with pytest.raises(EventValidationError):
        await bus.publish_agent_escalation(
            engagement_id, "scan", "raison", task=task
        )


async def test_publish_phase_checkpoint_and_escalation_with_task() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    bus = EventBus(redis)
    engagement_id = uuid.uuid4()
    task = _task(engagement_id)

    assert await bus.publish_phase_checkpoint(
        engagement_id, task.phase, task=task, checkpoint_id=uuid.uuid4(), status="pending"
    )
    assert await bus.publish_agent_escalation(
        engagement_id, task.agent_id, "scope ambigu", task=task
    )


async def test_subscribe_rejects_invalid_arguments() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    bus = EventBus(redis)
    with pytest.raises(ValueError):
        async for _ in bus.subscribe(uuid.uuid4(), dedupe_ttl_seconds=0):
            pass
    with pytest.raises(ValueError):
        async for _ in bus.subscribe(uuid.uuid4(), consumer_id=""):
            pass
    await bus.close()
    await redis.aclose()
