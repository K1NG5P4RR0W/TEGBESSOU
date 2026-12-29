"""Package agents — AgentSpec YAML, contrats inter-agents et bus d'événements (P1b.9/P1b.10)."""

from app.agents.contracts import (
    AgentContext,
    AgentContract,
    AgentContractError,
    AgentError,
    AgentResult,
    AgentResultStatus,
    AgentTask,
    AgentTaskStatus,
    AssetRef,
    ContextIsolationError,
    ConversationTurn,
    FindingRef,
    Hypothesis,
    KnowledgeChunk,
    LLMOverride,
    LLMUsage,
    MCPTool,
    ScopeConfig,
    TaskLifecycleError,
)
from app.agents.event_bus import (
    AgentEvent,
    AgentEventType,
    EventBus,
    EventBusError,
    EventBusUnavailableError,
    EventValidationError,
    RedisEventBus,
)
from app.agents.loader import AgentSpecLoader, AgentSpecLoadError
from app.agents.schemas import (
    AgentConfigSchemaSchema,
    AgentLLMConfigSchema,
    AgentPermissionSchema,
    AgentSpecFile,
    AgentSpecYAML,
)
from app.agents.sync import AgentSpecSyncer, SyncResult, SyncSummary

__all__ = [
    # Schémas AgentSpec
    "AgentSpecYAML",
    "AgentSpecFile",
    "AgentPermissionSchema",
    "AgentLLMConfigSchema",
    "AgentConfigSchemaSchema",
    # Contrats inter-agents
    "AgentTask",
    "AgentTaskStatus",
    "AgentResult",
    "AgentResultStatus",
    "AgentContext",
    "AgentContract",
    "AgentContractError",
    "TaskLifecycleError",
    "ContextIsolationError",
    "AgentError",
    "LLMOverride",
    "LLMUsage",
    "AssetRef",
    "FindingRef",
    "Hypothesis",
    "KnowledgeChunk",
    "MCPTool",
    "ConversationTurn",
    "ScopeConfig",
    # Bus d'événements
    "AgentEvent",
    "AgentEventType",
    "EventBus",
    "RedisEventBus",
    "EventBusError",
    "EventBusUnavailableError",
    "EventValidationError",
    # Loader
    "AgentSpecLoader",
    "AgentSpecLoadError",
    # Sync
    "AgentSpecSyncer",
    "SyncResult",
    "SyncSummary",
]
