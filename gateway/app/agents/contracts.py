"""Contrats inter-agents : AgentTask, AgentResult, AgentContext (P1b.10).

Modèles Pydantic normalisés et sérialisables pour la délégation de tâches
aux agents. Ces contrats portent l'identification, le cycle de vie, la
traçabilité (corrélation, causation, idempotence, provenance) et l'isolation
du contexte. PostgreSQL reste la source de vérité persistante ; ces modèles
ne remplacent aucune persistance métier.

Compatibilité futur Knowledge Engine : les chunks de contexte exposent des
champs de provenance (source, locator, trust_level) sans implémenter le
Knowledge Engine.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_SCHEMA_VERSION = "1.0"


class AgentContractError(Exception):
    """Erreur de base des contrats inter-agents."""


class TaskLifecycleError(AgentContractError):
    """Transition de cycle de vie AgentTask invalide."""


class ContextIsolationError(AgentContractError):
    """Contexte d'exécution non conforme à la tâche/l'agent demandé."""


class AgentContract(BaseModel):
    """Base commune : sérialisation JSON stable et normalisation UTC."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    @field_validator("*", mode="after")
    @classmethod
    def _normalize_datetime(cls, value: Any) -> Any:
        if isinstance(value, datetime):
            if value.tzinfo is None:
                return value.replace(tzinfo=UTC)
            return value.astimezone(UTC)
        return value

    def to_dict(self, *, exclude_none: bool = False) -> dict[str, Any]:
        """Retourne une représentation JSON-compatible (UUID/datetime en str)."""
        return self.model_dump(mode="json", exclude_none=exclude_none)

    def to_json(self, *, exclude_none: bool = False) -> str:
        """Sérialise le contrat en JSON canonique Pydantic."""
        return self.model_dump_json(exclude_none=exclude_none)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        """Désérialise depuis un dictionnaire JSON-compatible."""
        return cls.model_validate(dict(data))

    @classmethod
    def from_json(cls, raw: str | bytes) -> Self:
        """Désérialise depuis une chaîne (ou bytes UTF-8) JSON."""
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        return cls.model_validate_json(raw)


# --- AgentTask ---


class AgentTaskStatus(StrEnum):
    """Cycle de vie d'une tâche déléguée à un agent."""

    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    PARTIAL = "partial"
    KILLED = "killed"
    CANCELLED = "cancelled"


_TERMINAL_TASK_STATUSES = frozenset(
    {
        AgentTaskStatus.DONE,
        AgentTaskStatus.FAILED,
        AgentTaskStatus.PARTIAL,
        AgentTaskStatus.KILLED,
        AgentTaskStatus.CANCELLED,
    }
)

# Transitions autorisées. Une reprise (retry) passe par requeue(), qui
# n'autorise que failed/partial/killed -> queued et incrémente attempt.
_TASK_TRANSITIONS: dict[AgentTaskStatus, frozenset[AgentTaskStatus]] = {
    AgentTaskStatus.QUEUED: frozenset(
        {AgentTaskStatus.RUNNING, AgentTaskStatus.KILLED, AgentTaskStatus.CANCELLED}
    ),
    AgentTaskStatus.RUNNING: frozenset(
        {
            AgentTaskStatus.DONE,
            AgentTaskStatus.FAILED,
            AgentTaskStatus.PARTIAL,
            AgentTaskStatus.KILLED,
        }
    ),
    AgentTaskStatus.FAILED: frozenset({AgentTaskStatus.QUEUED}),
    AgentTaskStatus.PARTIAL: frozenset({AgentTaskStatus.QUEUED}),
    AgentTaskStatus.KILLED: frozenset({AgentTaskStatus.QUEUED}),
    AgentTaskStatus.DONE: frozenset(),
    AgentTaskStatus.CANCELLED: frozenset(),
}


class LLMOverride(AgentContract):
    """Surcharge LLM temporaire attachée à une tâche (compatible P1b.11)."""

    model_config = ConfigDict(extra="allow", validate_assignment=True)

    provider: str | None = None
    model: str | None = None
    gateway: str | None = None
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)
    max_tokens: int | None = Field(default=None, gt=0)


class AgentTask(AgentContract):
    """Contrat de délégation d'une unité de travail à un agent.

    Identification stable (`id`), rattachement (`engagement_id`, `agent_id`,
    `agent_version`, `phase`, `module_id`), entrées, référence de contexte,
    budgets/contraintes, dépendances et traçabilité complète.
    """

    id: uuid.UUID = Field(default_factory=uuid.uuid4)
    engagement_id: uuid.UUID
    agent_id: str = Field(min_length=1, max_length=100)
    agent_version: str | None = Field(default=None, max_length=50)
    phase: str = Field(min_length=1, max_length=100)
    module_id: str | None = Field(default=None, max_length=200)
    input: dict[str, Any] = Field(default_factory=dict)
    context_ref: str = Field(min_length=1)
    llm_override: LLMOverride | None = None
    token_budget: int = Field(default=0, ge=0)
    timeout_ms: int = Field(default=60_000, gt=0)
    priority: int = Field(default=0, ge=0, le=100)
    depends_on: list[uuid.UUID] = Field(default_factory=list)

    # Cycle de vie et reprise
    status: AgentTaskStatus = AgentTaskStatus.QUEUED
    attempt: int = Field(default=1, ge=1)
    max_attempts: int = Field(default=3, ge=1)
    last_error: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    started_at: datetime | None = None
    completed_at: datetime | None = None

    # Traçabilité / corrélation / idempotence
    correlation_id: uuid.UUID | None = None
    causation_id: uuid.UUID | None = None
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=255)
    schema_version: str = _SCHEMA_VERSION
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _default_identity_and_correlation(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        values = dict(data)
        if values.get("id") is None:
            values["id"] = uuid.uuid4()
        if values.get("correlation_id") is None:
            values["correlation_id"] = values["id"]
        return values

    @field_validator("depends_on")
    @classmethod
    def _validate_depends_on(cls, value: list[uuid.UUID]) -> list[uuid.UUID]:
        if len(set(value)) != len(value):
            raise ValueError("depends_on ne doit pas contenir de doublons")
        return value

    @model_validator(mode="after")
    def _validate_task(self) -> Self:
        if self.id in self.depends_on:
            raise ValueError("une tâche ne peut pas dépendre d'elle-même")
        if self.attempt > self.max_attempts:
            raise ValueError("attempt ne peut pas dépasser max_attempts")
        if self.completed_at is not None and self.status not in _TERMINAL_TASK_STATUSES:
            raise ValueError("completed_at n'est permis que pour un statut terminal")
        return self

    @property
    def is_terminal(self) -> bool:
        return self.status in _TERMINAL_TASK_STATUSES

    @property
    def can_retry(self) -> bool:
        return (
            self.status in {AgentTaskStatus.FAILED, AgentTaskStatus.PARTIAL, AgentTaskStatus.KILLED}
            and self.attempt < self.max_attempts
        )

    @property
    def effective_idempotency_key(self) -> str:
        """Clé d'idempotence explicite ou identifiant de tâche par défaut."""
        return self.idempotency_key or str(self.id)

    def _transition(self, target: AgentTaskStatus) -> None:
        allowed = _TASK_TRANSITIONS.get(self.status, frozenset())
        if target not in allowed:
            raise TaskLifecycleError(
                f"transition AgentTask invalide: {self.status.value} -> {target.value}"
            )
        now = datetime.now(UTC)
        if target == AgentTaskStatus.RUNNING and self.started_at is None:
            self.started_at = now
        self.status = target
        if target in _TERMINAL_TASK_STATUSES:
            self.completed_at = now
        self.updated_at = now

    def start(self) -> AgentTask:
        """Passe la tâche de queued à running."""
        self._transition(AgentTaskStatus.RUNNING)
        return self

    def mark_terminal(
        self,
        status: AgentTaskStatus | str,
        *,
        error: str | None = None,
    ) -> AgentTask:
        """Clôt la tâche vers done/failed/partial/killed."""
        target = AgentTaskStatus(status)
        if target not in _TERMINAL_TASK_STATUSES or target == AgentTaskStatus.CANCELLED:
            raise TaskLifecycleError(f"statut terminal invalide: {target.value}")
        if error is not None:
            self.last_error = error
        self._transition(target)
        return self

    def fail(self, error: str) -> AgentTask:
        """Marque la tâche en échec avec le message d'erreur."""
        return self.mark_terminal(AgentTaskStatus.FAILED, error=error)

    def cancel(self) -> AgentTask:
        """Annule une tâche encore en file (jamais une tâche déjà clôturée)."""
        if self.status != AgentTaskStatus.QUEUED:
            raise TaskLifecycleError(
                f"annulation impossible depuis le statut {self.status.value}"
            )
        self._transition(AgentTaskStatus.CANCELLED)
        return self

    def requeue(self, *, reason: str | None = None) -> AgentTask:
        """Prépare une reprise (retry) après échec/partial/kill."""
        if not self.can_retry:
            raise TaskLifecycleError(
                f"reprise impossible (status={self.status.value}, "
                f"attempt={self.attempt}/{self.max_attempts})"
            )
        if reason is not None:
            self.last_error = reason
        self.attempt += 1
        self.started_at = None
        self.completed_at = None
        self._transition(AgentTaskStatus.QUEUED)
        return self


# --- AgentResult ---


class AgentResultStatus(StrEnum):
    """Statuts normalisés d'un résultat d'agent."""

    DONE = "done"
    FAILED = "failed"
    PARTIAL = "partial"
    KILLED = "killed"


class AgentError(AgentContract):
    """Erreur structurée d'exécution d'agent."""

    code: str = Field(min_length=1, max_length=100)
    message: str = Field(min_length=1)
    retryable: bool = False
    details: dict[str, Any] = Field(default_factory=dict)


class LLMUsage(AgentContract):
    """Consommation LLM normalisée d'une tâche (tokens, coût, modèle)."""

    provider: str | None = None
    model: str | None = None
    gateway: str | None = None
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    cost_usd: float = Field(default=0.0, ge=0.0)
    latency_ms: int | None = Field(default=None, ge=0)
    fallback_used: bool = False

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens


class AssetRef(AgentContract):
    """Référence normalisée vers un actif créé/mis à jour par un agent."""

    model_config = ConfigDict(extra="allow", validate_assignment=True)

    id: str | None = None
    kind: str | None = None
    value: str | None = None
    uri: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class FindingRef(AgentContract):
    """Référence normalisée vers un finding créé/mis à jour par un agent."""

    model_config = ConfigDict(extra="allow", validate_assignment=True)

    id: str | None = None
    title: str | None = None
    severity: str | None = None
    status: str | None = None
    location: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class Hypothesis(AgentContract):
    """Hypothèse priorisée produite par un agent (RECON/SCAN)."""

    model_config = ConfigDict(extra="allow", validate_assignment=True)

    id: str | None = None
    statement: str = ""
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    status: str | None = None
    evidence_refs: list[str] = Field(default_factory=list)
    provenance: dict[str, Any] = Field(default_factory=dict)


class AgentResult(AgentContract):
    """Résultat structuré et normalisé retourné par un agent."""

    task_id: uuid.UUID
    agent_id: str = Field(min_length=1, max_length=100)
    engagement_id: uuid.UUID | None = None
    agent_version: str | None = Field(default=None, max_length=50)
    status: AgentResultStatus = AgentResultStatus.DONE
    output: dict[str, Any] = Field(default_factory=dict)
    assets_created: list[AssetRef] = Field(default_factory=list)
    findings_created: list[FindingRef] = Field(default_factory=list)
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    llm_usage: LLMUsage = Field(default_factory=LLMUsage)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    errors: list[str] = Field(default_factory=list)
    error_details: list[AgentError] = Field(default_factory=list)
    completed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    duration_ms: int | None = Field(default=None, ge=0)

    # Traçabilité cohérente avec la tâche/les événements
    correlation_id: uuid.UUID | None = None
    causation_id: uuid.UUID | None = None
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=255)
    schema_version: str = _SCHEMA_VERSION
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_result(self) -> Self:
        if self.status == AgentResultStatus.FAILED and not (self.errors or self.error_details):
            raise ValueError("un résultat 'failed' doit contenir au moins une erreur")
        if self.errors and not self.error_details:
            # Les messages simples restent la forme canonique (doc §4.2).
            self.__dict__["error_details"] = [
                AgentError(code="agent_error", message=message) for message in self.errors
            ]
        return self


# --- AgentContext ---


class KnowledgeChunk(AgentContract):
    """Chunk de connaissance injecté dans un contexte (provenance préservée).

    Le Knowledge Engine n'est pas implémenté ici : le modèle est compatible
    avec ses futurs champs de provenance (source_id, locator, trust_level).
    """

    model_config = ConfigDict(extra="allow", validate_assignment=True)

    id: str | None = None
    content: str = ""
    source_id: str | None = None
    document_id: str | None = None
    locator: str | None = None
    trust_level: str | None = None
    score: float | None = None
    provenance: dict[str, Any] = Field(default_factory=dict)


class MCPTool(AgentContract):
    """Outil MCP exposé à cet agent/phase (borné par le contexte)."""

    model_config = ConfigDict(extra="allow", validate_assignment=True)

    name: str = Field(min_length=1, max_length=200)
    description: str | None = None
    phase: str | None = None
    input_schema: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ConversationTurn(AgentContract):
    """Tour de conversation isolé dans le contexte d'un agent."""

    model_config = ConfigDict(extra="allow", validate_assignment=True)

    role: str = Field(min_length=1, max_length=50)
    content: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    tool_call_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ScopeConfig(AgentContract):
    """Scope effectif résolu pour une tâche (cibles autorisées/exclues)."""

    model_config = ConfigDict(extra="allow", validate_assignment=True)

    engagement_id: uuid.UUID | None = None
    allowed_targets: list[str] = Field(default_factory=list)
    excluded_targets: list[str] = Field(default_factory=list)
    mode: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentContext(AgentContract):
    """Contexte d'exécution isolé, contrôlé et traçable d'un agent.

    Isolation :
    - `conversation_id` unique par engagement/agent/tâche (format doc §4.3) ;
    - `rag_chunks` bornés au domaine de l'agent avec provenance ;
    - `mcp_tools` bornés à la phase ;
    - `permissions` effectives résolues par le Gateway (jamais décidées
      par l'agent ; validation détaillée en P1b.12) ;
    - budget LLM restant comptabilisé par agent + engagement.
    """

    task_id: uuid.UUID | None = None
    engagement_id: uuid.UUID
    agent_id: str = Field(min_length=1, max_length=100)
    conversation_id: str = ""
    rag_chunks: list[KnowledgeChunk] = Field(default_factory=list)
    mcp_tools: list[MCPTool] = Field(default_factory=list)
    llm_budget_remaining: float = Field(default=0.0, ge=0.0)
    scope: ScopeConfig = Field(default_factory=ScopeConfig)
    permissions: dict[str, Any] = Field(default_factory=dict)
    history: list[ConversationTurn] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    # Traçabilité / corrélation
    correlation_id: uuid.UUID | None = None
    schema_version: str = _SCHEMA_VERSION
    metadata: dict[str, Any] = Field(default_factory=dict)

    @classmethod
    def conversation_for(
        cls,
        engagement_id: uuid.UUID | str,
        agent_id: str,
        task_id: uuid.UUID | str | None,
    ) -> str:
        task_part = task_id if task_id is not None else "adhoc"
        return f"{engagement_id}:{agent_id}:{task_part}"

    @classmethod
    def reference_for(
        cls,
        engagement_id: uuid.UUID | str,
        agent_id: str,
        task_id: uuid.UUID | str | None,
    ) -> str:
        """Référence de contexte (clé Redis/PG) déterministe et isolée."""
        task_part = task_id if task_id is not None else "adhoc"
        return f"agentctx:{engagement_id}:{agent_id}:{task_part}"

    @property
    def context_ref(self) -> str:
        return self.reference_for(self.engagement_id, self.agent_id, self.task_id)

    @classmethod
    def for_task(cls, task: AgentTask, **overrides: Any) -> AgentContext:
        """Construit le contexte isolé d'une tâche (identités liées)."""
        values: dict[str, Any] = {
            "task_id": task.id,
            "engagement_id": task.engagement_id,
            "agent_id": task.agent_id,
            "conversation_id": cls.conversation_for(
                task.engagement_id, task.agent_id, task.id
            ),
            "correlation_id": task.correlation_id,
        }
        values.update(overrides)
        protected = (
            ("task_id", task.id),
            ("engagement_id", task.engagement_id),
            ("agent_id", task.agent_id),
            (
                "conversation_id",
                cls.conversation_for(task.engagement_id, task.agent_id, task.id),
            ),
            ("correlation_id", task.correlation_id),
        )
        for field_name, expected in protected:
            if field_name in overrides and overrides[field_name] != expected:
                raise ContextIsolationError(
                    f"for_task ne peut pas altérer l'identité du contexte ({field_name})"
                )
        context = cls(**values)
        context.validate_for_task(task)
        return context

    def validate_for_task(self, task: AgentTask) -> None:
        """Vérifie que le contexte est bien isolé pour cette tâche."""
        if (
            self.engagement_id != task.engagement_id
            or self.agent_id != task.agent_id
            or self.task_id != task.id
        ):
            raise ContextIsolationError(
                "contexte incompatible avec la tâche "
                f"(engagement/agent/task mismatch pour task {task.id})"
            )
        expected_conversation = self.conversation_for(
            task.engagement_id, task.agent_id, task.id
        )
        if self.conversation_id != expected_conversation:
            raise ContextIsolationError("conversation_id non isolé pour cette tâche")
        if self.correlation_id != task.correlation_id:
            raise ContextIsolationError("correlation_id incohérent avec la tâche")
        if self.context_ref != task.context_ref:
            raise ContextIsolationError("context_ref ne correspond pas au contexte")
        for tool in self.mcp_tools:
            if tool.phase is not None and tool.phase != task.phase:
                raise ContextIsolationError(
                    f"outil MCP {tool.name!r} hors phase {task.phase!r} "
                    f"(phase déclarée: {tool.phase!r})"
                )

    @model_validator(mode="before")
    @classmethod
    def _default_conversation_id(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        values = dict(data)
        if not values.get("conversation_id"):
            values["conversation_id"] = cls.conversation_for(
                values.get("engagement_id", ""),
                values.get("agent_id", ""),
                values.get("task_id"),
            )
        return values

    @model_validator(mode="after")
    def _validate_context(self) -> Self:
        expected_conversation = self.conversation_for(
            self.engagement_id, self.agent_id, self.task_id
        )
        if self.conversation_id != expected_conversation:
            raise ValueError(
                "conversation_id doit respecter le format "
                "engagement:agent:task pour ce contexte"
            )
        if (
            self.scope.engagement_id is not None
            and self.scope.engagement_id != self.engagement_id
        ):
            raise ValueError("scope.engagement_id incohérent avec le contexte")
        if self.correlation_id is None and self.task_id is not None:
            self.__dict__["correlation_id"] = self.task_id
        return self
