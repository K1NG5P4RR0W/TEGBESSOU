"""Bus d'événements Redis Pub/Sub inter-agents (P1b.10).

Canal : `agent.events.{engagement_id}` (ARCHITECTURE_MULTI_AGENTS §4.4).
Événements : `task.started`, `task.completed`, `task.failed`,
`phase.checkpoint`, `agent.escalation`.

Redis est le transport éphémère des événements ; PostgreSQL reste la source
de vérité persistante. Pour supporter les reprises et livraisons dupliquées,
chaque événement porte une identité (`event_id`), une corrélation
(`correlation_id`, `causation_id`) et une clé d'idempotence
(`idempotency_key`). Le bus applique une déduplication à l'émission et, par
consommateur, à la réception.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from contextlib import suppress
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Self

from pydantic import Field, model_validator
from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.agents.contracts import (
    AgentContract,
    AgentResult,
    AgentResultStatus,
    AgentTask,
)
from app.core.redis_client import make_redis


class EventBusError(Exception):
    """Erreur de base du bus d'événements."""


class EventBusUnavailableError(EventBusError):
    """Redis est indisponible ou n'a pas accepté l'opération."""


class EventValidationError(EventBusError):
    """Événement reçu invalide ou incohérent avec le canal."""


class AgentEventType(StrEnum):
    """Types d'événements inter-agents du canal `agent.events.*`."""

    TASK_STARTED = "task.started"
    TASK_COMPLETED = "task.completed"
    TASK_FAILED = "task.failed"
    PHASE_CHECKPOINT = "phase.checkpoint"
    AGENT_ESCALATION = "agent.escalation"


class AgentEvent(AgentContract):
    """Enveloppe normalisée d'un événement inter-agents."""

    event_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    event_type: AgentEventType
    engagement_id: uuid.UUID
    occurred_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    task_id: uuid.UUID | None = None
    agent_id: str | None = Field(default=None, max_length=100)
    phase: str | None = Field(default=None, max_length=100)
    correlation_id: uuid.UUID | None = None
    causation_id: uuid.UUID | None = None
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=255)
    attempt: int | None = Field(default=None, ge=1)
    producer: str | None = Field(default=None, max_length=100)
    payload: dict[str, Any] = Field(default_factory=dict)
    schema_version: str = "1.0"

    @model_validator(mode="before")
    @classmethod
    def _default_identity_and_correlation(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        values = dict(data)
        if values.get("event_id") is None:
            values["event_id"] = uuid.uuid4()
        if values.get("correlation_id") is None:
            values["correlation_id"] = values.get("task_id") or values["event_id"]
        return values

    @property
    def channel(self) -> str:
        return self.channel_for(self.engagement_id)

    @property
    def effective_idempotency_key(self) -> str:
        return self.idempotency_key or str(self.event_id)

    @staticmethod
    def channel_for(engagement_id: uuid.UUID | str) -> str:
        return f"agent.events.{engagement_id}"

    @classmethod
    def for_task(
        cls,
        event_type: AgentEventType | str,
        task: AgentTask,
        *,
        payload: dict[str, Any] | None = None,
        producer: str | None = "phase_runner",
        causation_id: uuid.UUID | None = None,
        idempotency_key: str | None = None,
        attempt: int | None = None,
    ) -> AgentEvent:
        """Construit un événement corrélé à une tâche."""
        et = AgentEventType(event_type)
        return cls(
            event_type=et,
            engagement_id=task.engagement_id,
            task_id=task.id,
            agent_id=task.agent_id,
            phase=task.phase,
            correlation_id=task.correlation_id,
            causation_id=causation_id,
            idempotency_key=idempotency_key or f"{task.id}:{et.value}:{task.attempt}",
            attempt=attempt if attempt is not None else task.attempt,
            producer=producer,
            payload=payload or {},
        )

    @classmethod
    def event_type_for_result(cls, result: AgentResult) -> AgentEventType:
        if result.status in {AgentResultStatus.DONE, AgentResultStatus.PARTIAL}:
            return AgentEventType.TASK_COMPLETED
        return AgentEventType.TASK_FAILED


InvalidEventCallback = Callable[[str, Exception], None | Awaitable[None]]


def _decode_message(data: Any) -> str:
    if isinstance(data, bytes):
        return data.decode("utf-8")
    if isinstance(data, str):
        return data
    return str(data)


class EventBus:
    """Client Redis Pub/Sub pour les événements inter-agents.

    Le client Redis peut être injecté (tests, partage de connexion) ou créé
    depuis la configuration (`settings.redis_url`). Par défaut, un client
    injecté n'est pas fermé par `close()`.
    """

    def __init__(
        self,
        redis: Redis | None = None,
        *,
        owns_redis: bool | None = None,
    ) -> None:
        if redis is None:
            self._redis = make_redis()
            self._owns_redis = True
        else:
            self._redis = redis
            self._owns_redis = bool(owns_redis) if owns_redis is not None else False

    @property
    def redis(self) -> Redis:
        return self._redis

    async def close(self) -> None:
        """Ferme le client Redis si le bus en est propriétaire."""
        if self._owns_redis:
            await self._redis.aclose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    @staticmethod
    def _published_key(engagement_id: uuid.UUID | str, token: str) -> str:
        return f"agent.events.published:{engagement_id}:{token}"

    @staticmethod
    def _consumed_key(
        engagement_id: uuid.UUID | str, consumer_id: str, token: str
    ) -> str:
        return f"agent.events.consumed:{engagement_id}:{consumer_id}:{token}"

    async def publish(
        self,
        event: AgentEvent,
        *,
        dedupe: bool = True,
        dedupe_ttl_seconds: int = 86_400,
    ) -> bool:
        """Publie un événement sur `agent.events.{engagement_id}`.

        Returns:
            True si l'événement a été publié ; False s'il s'agit d'un doublon
            idempotent déjà publié (déduplication émission).

        Raises:
            EventBusUnavailableError: si Redis échoue (la clé de dédup est
                nettoyée pour permettre une reprise).
        """
        if dedupe_ttl_seconds <= 0:
            raise ValueError("dedupe_ttl_seconds doit être > 0")

        channel = event.channel
        dedupe_key: str | None = None
        try:
            if dedupe:
                dedupe_key = self._published_key(
                    event.engagement_id, event.effective_idempotency_key
                )
                acquired = await self._redis.set(
                    dedupe_key, "1", nx=True, ex=dedupe_ttl_seconds
                )
                if not acquired:
                    return False

            try:
                await self._redis.publish(channel, event.to_json())
            except BaseException:
                # Ne pas laisser une clé de dédup orpheline après un échec
                # ou une annulation : la reprise doit pouvoir réémettre.
                if dedupe_key is not None:
                    with suppress(Exception):
                        await self._redis.delete(dedupe_key)
                raise
        except RedisError as exc:
            raise EventBusUnavailableError(
                f"publication d'événement impossible sur {channel}: {exc}"
            ) from exc
        except EventBusError:
            raise
        except Exception as exc:
            raise EventBusUnavailableError(
                f"publication d'événement impossible sur {channel}: {exc}"
            ) from exc
        return True

    async def subscribe(
        self,
        engagement_id: uuid.UUID | str,
        *,
        event_types: Iterable[AgentEventType | str] | None = None,
        consumer_id: str = "default",
        dedupe: bool = True,
        dedupe_ttl_seconds: int = 86_400,
        on_invalid: InvalidEventCallback | None = None,
        poll_timeout: float = 1.0,
    ) -> AsyncIterator[AgentEvent]:
        """Écoute les événements d'un engagement.

        Les messages invalides (JSON/schéma/engagement incohérent) ne tuent
        pas l'abonnement : ils sont signalés via `on_invalid` puis ignorés.
        Les doublons reçus sont ignorés par consommateur (`consumer_id`).
        """
        if dedupe_ttl_seconds <= 0:
            raise ValueError("dedupe_ttl_seconds doit être > 0")
        if not consumer_id:
            raise ValueError("consumer_id ne doit pas être vide")

        engagement_key = str(engagement_id)
        channel = AgentEvent.channel_for(engagement_key)
        allowed = (
            {AgentEventType(et) for et in event_types} if event_types is not None else None
        )

        pubsub = self._redis.pubsub()
        try:
            await pubsub.subscribe(channel)
        except Exception as exc:
            await self._safe_pubsub_close(pubsub)
            raise EventBusUnavailableError(
                f"abonnement impossible sur {channel}: {exc}"
            ) from exc

        try:
            while True:
                try:
                    message = await pubsub.get_message(
                        ignore_subscribe_messages=True, timeout=poll_timeout
                    )
                except RedisError as exc:
                    raise EventBusUnavailableError(
                        f"lecture d'événements impossible sur {channel}: {exc}"
                    ) from exc
                if message is None or message.get("type") != "message":
                    continue

                raw_text = _decode_message(message.get("data"))
                try:
                    event = AgentEvent.from_json(raw_text)
                    if str(event.engagement_id) != engagement_key:
                        raise EventValidationError(
                            "engagement_id de l'événement incohérent avec le canal"
                        )
                except Exception as exc:
                    await self._notify_invalid(on_invalid, raw_text, exc)
                    continue

                if allowed is not None and event.event_type not in allowed:
                    continue

                if dedupe:
                    key = self._consumed_key(
                        engagement_key, consumer_id, event.effective_idempotency_key
                    )
                    try:
                        acquired = await self._redis.set(
                            key, "1", nx=True, ex=dedupe_ttl_seconds
                        )
                    except RedisError as exc:
                        raise EventBusUnavailableError(
                            f"déduplication consommateur impossible: {exc}"
                        ) from exc
                    if not acquired:
                        continue

                yield event
        finally:
            await self._safe_pubsub_close(pubsub)

    # --- Émetteurs de convenance (corrélation + idempotence normalisées) ---

    async def publish_task_started(
        self,
        task: AgentTask,
        *,
        producer: str | None = "phase_runner",
        payload: dict[str, Any] | None = None,
        causation_id: uuid.UUID | None = None,
    ) -> bool:
        event = AgentEvent.for_task(
            AgentEventType.TASK_STARTED,
            task,
            payload=payload,
            producer=producer,
            causation_id=causation_id,
        )
        return await self.publish(event)

    async def publish_task_result(
        self,
        task: AgentTask,
        result: AgentResult,
        *,
        producer: str | None = "phase_runner",
        causation_id: uuid.UUID | None = None,
    ) -> bool:
        """Publie task.completed/task.failed après vérification de cohérence."""
        if result.task_id != task.id or result.agent_id != task.agent_id:
            raise EventValidationError(
                "AgentResult incohérent avec l'AgentTask (task_id/agent_id)"
            )
        if result.engagement_id is not None and result.engagement_id != task.engagement_id:
            raise EventValidationError(
                "AgentResult incohérent avec l'AgentTask (engagement_id)"
            )
        if result.correlation_id is not None and result.correlation_id != task.correlation_id:
            raise EventValidationError(
                "AgentResult incohérent avec l'AgentTask (correlation_id)"
            )
        event_type = AgentEvent.event_type_for_result(result)
        payload: dict[str, Any] = {
            "status": result.status.value,
            "confidence": result.confidence,
            "assets_created": len(result.assets_created),
            "findings_created": len(result.findings_created),
            "hypotheses": len(result.hypotheses),
            "errors": list(result.errors),
        }
        event = AgentEvent.for_task(
            event_type,
            task,
            payload=payload,
            producer=producer,
            causation_id=causation_id,
        )
        return await self.publish(event)

    async def publish_phase_checkpoint(
        self,
        engagement_id: uuid.UUID,
        phase: str,
        *,
        task: AgentTask | None = None,
        checkpoint_id: uuid.UUID | str | None = None,
        status: str | None = None,
        payload: dict[str, Any] | None = None,
        producer: str | None = "phase_runner",
        causation_id: uuid.UUID | None = None,
        idempotency_key: str | None = None,
    ) -> bool:
        if task is not None:
            if task.engagement_id != engagement_id:
                raise EventValidationError(
                    "AgentTask incohérente avec l'engagement du checkpoint"
                )
            if task.phase != phase:
                raise EventValidationError(
                    "AgentTask incohérente avec la phase du checkpoint"
                )
        body: dict[str, Any] = dict(payload or {})
        if checkpoint_id is not None:
            body["checkpoint_id"] = str(checkpoint_id)
        if status is not None:
            body["status"] = status
        key = idempotency_key or (
            f"phase.checkpoint:{engagement_id}:{phase}:{checkpoint_id or status or 'event'}"
        )
        event = AgentEvent(
            event_type=AgentEventType.PHASE_CHECKPOINT,
            engagement_id=engagement_id,
            phase=phase,
            task_id=task.id if task else None,
            agent_id=task.agent_id if task else None,
            correlation_id=task.correlation_id if task else None,
            causation_id=causation_id,
            idempotency_key=key,
            producer=producer,
            payload=body,
        )
        return await self.publish(event)

    async def publish_agent_escalation(
        self,
        engagement_id: uuid.UUID,
        agent_id: str,
        reason: str,
        *,
        task: AgentTask | None = None,
        payload: dict[str, Any] | None = None,
        producer: str | None = None,
        causation_id: uuid.UUID | None = None,
        idempotency_key: str | None = None,
    ) -> bool:
        if task is not None:
            if task.engagement_id != engagement_id:
                raise EventValidationError(
                    "AgentTask incohérente avec l'engagement de l'escalade"
                )
            if task.agent_id != agent_id:
                raise EventValidationError(
                    "AgentTask incohérente avec l'agent de l'escalade"
                )
        body: dict[str, Any] = {"reason": reason}
        if payload:
            body.update(payload)
        event = AgentEvent(
            event_type=AgentEventType.AGENT_ESCALATION,
            engagement_id=engagement_id,
            task_id=task.id if task else None,
            agent_id=agent_id,
            phase=task.phase if task else None,
            correlation_id=task.correlation_id if task else None,
            causation_id=causation_id,
            idempotency_key=idempotency_key
            or f"agent.escalation:{engagement_id}:{agent_id}:{task.id if task else reason}",
            producer=producer or agent_id,
            payload=body,
        )
        return await self.publish(event)

    @staticmethod
    async def _notify_invalid(
        callback: InvalidEventCallback | None, raw: str, error: Exception
    ) -> None:
        if callback is None:
            return
        try:
            result = callback(raw, error)
            if isinstance(result, Awaitable):
                await result
        except Exception:
            # Un callback défaillant ne doit pas interrompre l'abonnement.
            return

    @staticmethod
    async def _safe_pubsub_close(pubsub: Any) -> None:
        with suppress(Exception):
            await pubsub.unsubscribe()
        with suppress(Exception):
            await pubsub.aclose()


# Alias explicite pour les appelants qui préfèrent nommer le backend.
RedisEventBus = EventBus
