"""Modèles ORM du schéma public (§11). Source de vérité côté application.

La création physique des tables est faite par la migration Alembic V001,
écrite pour correspondre exactement à ces modèles.
"""

from __future__ import annotations

import datetime as dt
import uuid
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import BYTEA, JSONB, TIMESTAMP, TSRANGE, UUID
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base

UUIDpk = UUID(as_uuid=True)


class User(Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, primary_key=True, server_default=text("gen_random_uuid()")
    )
    email: Mapped[str] = mapped_column(Text, unique=True)
    password_hash: Mapped[str] = mapped_column(Text)
    totp_secret: Mapped[bytes] = mapped_column(BYTEA)
    role: Mapped[str] = mapped_column(Text)
    is_active: Mapped[bool] = mapped_column(Boolean, server_default=text("true"))
    created_at: Mapped[dt.datetime] = mapped_column(
        TIMESTAMP(timezone=True), server_default=text("now()")
    )
    __table_args__ = (
        CheckConstraint("role IN ('admin','lead','analyst','viewer')", name="users_role_chk"),
    )


class ModuleRegistry(Base):
    __tablename__ = "module_registry"
    id: Mapped[str] = mapped_column(Text, primary_key=True)
    agent: Mapped[str] = mapped_column(Text)
    title: Mapped[str] = mapped_column(Text)
    ordering: Mapped[int] = mapped_column(Integer)
    version: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(Text, server_default=text("'active'"))
    enabled_by_default: Mapped[bool] = mapped_column(Boolean, server_default=text("true"))
    config_json: Mapped[dict[str, Any]] = mapped_column(JSONB)
    updated_at: Mapped[dt.datetime] = mapped_column(
        TIMESTAMP(timezone=True), server_default=text("now()")
    )
    __table_args__ = (
        CheckConstraint(
            "status IN ('active','deprecated','disabled')", name="module_registry_status_chk"
        ),
    )


class Engagement(Base):
    __tablename__ = "engagements"
    id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, primary_key=True, server_default=text("gen_random_uuid()")
    )
    name: Mapped[str] = mapped_column(Text)
    mode: Mapped[str] = mapped_column(Text)
    client: Mapped[str | None] = mapped_column(Text, nullable=True)
    schema_name: Mapped[str] = mapped_column(Text, unique=True)
    status: Mapped[str] = mapped_column(Text, server_default=text("'draft'"))
    current_phase: Mapped[str | None] = mapped_column(Text, nullable=True)
    methodology_version: Mapped[str | None] = mapped_column(Text, nullable=True)
    owner_id: Mapped[uuid.UUID] = mapped_column(UUIDpk, ForeignKey("users.id"))
    created_at: Mapped[dt.datetime] = mapped_column(
        TIMESTAMP(timezone=True), server_default=text("now()")
    )
    closed_at: Mapped[dt.datetime | None] = mapped_column(TIMESTAMP(timezone=True), nullable=True)
    __table_args__ = (
        CheckConstraint(
            "mode IN ('pentest','bug_bounty','ctf','audit_code')", name="engagements_mode_chk"
        ),
        CheckConstraint(
            "status IN ('draft','active','paused','closed')", name="engagements_status_chk"
        ),
    )


class Authorization(Base):
    __tablename__ = "authorizations"
    id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, ForeignKey("engagements.id", ondelete="CASCADE")
    )
    source_kind: Mapped[str] = mapped_column(Text)
    document_name: Mapped[str | None] = mapped_column(Text, nullable=True)
    program_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    rules_text_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    parsed_rules: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    content_hash: Mapped[str] = mapped_column(Text)
    storage_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    validated_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDpk, ForeignKey("users.id"), nullable=True
    )
    validated_at: Mapped[dt.datetime | None] = mapped_column(
        TIMESTAMP(timezone=True), nullable=True
    )
    __table_args__ = (
        UniqueConstraint("engagement_id", name="authorizations_engagement_uq"),
        CheckConstraint(
            "source_kind IN ('sow','program_url','program_text')", name="authorizations_source_chk"
        ),
    )


class ForbiddenTechnique(Base):
    __tablename__ = "forbidden_techniques"
    id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, ForeignKey("engagements.id", ondelete="CASCADE")
    )
    label: Mapped[str] = mapped_column(Text)
    blocks_module: Mapped[str | None] = mapped_column(
        Text, ForeignKey("module_registry.id"), nullable=True
    )
    source: Mapped[str] = mapped_column(Text, server_default=text("'program'"))


class ScopeEntry(Base):
    __tablename__ = "scope_entries"
    id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, ForeignKey("engagements.id", ondelete="CASCADE")
    )
    kind: Mapped[str] = mapped_column(Text)
    value: Mapped[str] = mapped_column(Text)
    disposition: Mapped[str] = mapped_column(Text)
    chain: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(
        TIMESTAMP(timezone=True), server_default=text("now()")
    )
    __table_args__ = (
        CheckConstraint("kind IN ('domain','ip','cidr','contract')", name="scope_kind_chk"),
        CheckConstraint(
            "disposition IN ('in_scope','out_of_scope','exclusion')", name="scope_disp_chk"
        ),
    )


class TrafficConfig(Base):
    __tablename__ = "traffic_configs"
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, ForeignKey("engagements.id", ondelete="CASCADE"), primary_key=True
    )
    max_rps: Mapped[Decimal] = mapped_column(Numeric, server_default=text("5"))
    max_concurrency: Mapped[int] = mapped_column(Integer, server_default=text("3"))
    delay_ms: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    allowed_window: Mapped[Any | None] = mapped_column(TSRANGE, nullable=True)


class CustomHeader(Base):
    __tablename__ = "custom_headers"
    id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, ForeignKey("engagements.id", ondelete="CASCADE")
    )
    header_key: Mapped[str] = mapped_column(Text)
    header_value: Mapped[str] = mapped_column(Text)


class LLMConfig(Base):
    __tablename__ = "llm_configs"
    id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, primary_key=True, server_default=text("gen_random_uuid()")
    )
    scope_level: Mapped[str] = mapped_column(Text)
    engagement_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDpk, ForeignKey("engagements.id", ondelete="CASCADE"), nullable=True
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDpk, ForeignKey("users.id", ondelete="CASCADE"), nullable=True
    )
    provider: Mapped[str] = mapped_column(Text)
    model: Mapped[str] = mapped_column(Text)
    api_key_enc: Mapped[bytes | None] = mapped_column(BYTEA, nullable=True)
    key_fingerprint: Mapped[str | None] = mapped_column(Text, nullable=True)
    temperature: Mapped[Decimal] = mapped_column(Numeric, server_default=text("0.2"))
    budget_cap_usd: Mapped[Decimal | None] = mapped_column(Numeric, nullable=True)
    fallback_provider: Mapped[str | None] = mapped_column(Text, nullable=True)
    __table_args__ = (
        CheckConstraint(
            "scope_level IN ('global','engagement','user')", name="llm_configs_scope_chk"
        ),
    )


class EngagementModule(Base):
    __tablename__ = "engagement_modules"
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, ForeignKey("engagements.id", ondelete="CASCADE"), primary_key=True
    )
    module_id: Mapped[str] = mapped_column(Text, ForeignKey("module_registry.id"), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean)


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    ts: Mapped[dt.datetime] = mapped_column(TIMESTAMP(timezone=True), server_default=text("now()"))
    actor_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDpk, ForeignKey("users.id"), nullable=True
    )
    engagement_id: Mapped[uuid.UUID | None] = mapped_column(UUIDpk, nullable=True)
    action: Mapped[str] = mapped_column(Text)
    target: Mapped[str | None] = mapped_column(Text, nullable=True)
    params_json: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    prev_hash: Mapped[str] = mapped_column(Text)
    entry_hash: Mapped[str] = mapped_column(Text)


class LLMUsage(Base):
    __tablename__ = "llm_usage"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    engagement_id: Mapped[uuid.UUID] = mapped_column(UUIDpk)
    agent: Mapped[str] = mapped_column(Text)
    provider: Mapped[str] = mapped_column(Text)
    model: Mapped[str] = mapped_column(Text)
    input_tokens: Mapped[int] = mapped_column(Integer)
    output_tokens: Mapped[int] = mapped_column(Integer)
    cost_usd: Mapped[Decimal] = mapped_column(Numeric)
    ts: Mapped[dt.datetime] = mapped_column(TIMESTAMP(timezone=True), server_default=text("now()"))




class AgentRegistry(Base):
    """Registre des agents (AgentSpec versionnés) — distinct de ModuleRegistry (DEC-004)."""

    __tablename__ = "agent_registry"
    id: Mapped[str] = mapped_column(Text, primary_key=True)
    version: Mapped[str] = mapped_column(Text, primary_key=True)
    agent_type: Mapped[str] = mapped_column(Text, index=True)
    title: Mapped[str] = mapped_column(Text)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    prompt_system: Mapped[str] = mapped_column(Text)
    modules: Mapped[list[str]] = mapped_column(JSONB, server_default=text("'[]'"))
    tools_mcp: Mapped[list[str]] = mapped_column(JSONB, server_default=text("'[]'"))
    permissions: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'"))
    depends_on: Mapped[list[str]] = mapped_column(JSONB, server_default=text("'[]'"))
    provenance: Mapped[str] = mapped_column(
        Text, server_default=text("'native'")
    )  # native | external | adapted | user:<id>
    llm_config: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'"))
    config_schema: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'"))
    status: Mapped[str] = mapped_column(Text, server_default=text("'active'"))
    is_native: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    created_at: Mapped[dt.datetime] = mapped_column(
        TIMESTAMP(timezone=True), server_default=text("now()")
    )
    updated_at: Mapped[dt.datetime] = mapped_column(
        TIMESTAMP(timezone=True), server_default=text("now()")
    )
    __table_args__ = (
        CheckConstraint(
            "status IN ('active','deprecated','disabled')",
            name="agent_registry_status_chk",
        ),
        CheckConstraint(
            "provenance IN ('native','external','adapted') OR provenance LIKE 'user:%'",
            name="agent_registry_provenance_chk",
        ),
    )


class AgentVersion(Base):
    """Historique immuable des versions d'agents (provenance, hash, signature)."""

    __tablename__ = "agent_versions"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    agent_id: Mapped[str] = mapped_column(
        Text, ForeignKey("agent_registry.id", ondelete="CASCADE"), index=True
    )
    version: Mapped[str] = mapped_column(Text)
    prompt_system: Mapped[str] = mapped_column(Text)
    modules: Mapped[list[str]] = mapped_column(JSONB, server_default=text("'[]'"))
    tools_mcp: Mapped[list[str]] = mapped_column(JSONB, server_default=text("'[]'"))
    permissions: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'"))
    depends_on: Mapped[list[str]] = mapped_column(JSONB, server_default=text("'[]'"))
    provenance: Mapped[str] = mapped_column(Text)
    llm_config: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'"))
    config_schema: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'"))
    content_hash: Mapped[str] = mapped_column(Text, index=True)
    signature: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDpk, ForeignKey("users.id"), nullable=True
    )
    created_at: Mapped[dt.datetime] = mapped_column(
        TIMESTAMP(timezone=True), server_default=text("now()")
    )
    __table_args__ = (
        UniqueConstraint("agent_id", "version", name="agent_versions_agent_version_uq"),
    )

class RefreshToken(Base):
    __tablename__ = "refresh_tokens"
    jti: Mapped[uuid.UUID] = mapped_column(UUIDpk, primary_key=True)
    session_id: Mapped[uuid.UUID] = mapped_column(UUIDpk)
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, ForeignKey("users.id", ondelete="CASCADE")
    )
    issued_at: Mapped[dt.datetime] = mapped_column(
        TIMESTAMP(timezone=True), server_default=text("now()")
    )
    expires_at: Mapped[dt.datetime] = mapped_column(TIMESTAMP(timezone=True))
    used_at: Mapped[dt.datetime | None] = mapped_column(
        TIMESTAMP(timezone=True), nullable=True
    )
    revoked_at: Mapped[dt.datetime | None] = mapped_column(
        TIMESTAMP(timezone=True), nullable=True
    )
    replaced_by: Mapped[uuid.UUID | None] = mapped_column(UUIDpk, nullable=True)


class PhaseExecution(Base):
    """Exécution réelle d'une phase (conception P1a.5.0 §4/§5.1a — P1a.5.1).

    Une ligne par exécution réelle : l'unicité totale (engagement_id, phase)
    est remplacée par un index partiel UNIQUE sur les états actifs — au plus
    un run actif par phase, historique complet des runs passés (A7). Les
    états soldés (completed/failed/cancelled/resumed) sortent de l'ensemble
    actif ; la reprise explicite (D-01/C2) crée une exécution successeure
    référencée par `resumed_from` (lignée), l'ancienne étant conservée sans
    réécriture d'historique. Machine à états : app/execution/phase_state.py.
    """

    __tablename__ = "phase_execution"
    id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, ForeignKey("engagements.id", ondelete="CASCADE")
    )
    phase: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(
        Text, server_default=text("'pending'")
    )
    methodology_version: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[dt.datetime | None] = mapped_column(
        TIMESTAMP(timezone=True), nullable=True
    )
    completed_at: Mapped[dt.datetime | None] = mapped_column(
        TIMESTAMP(timezone=True), nullable=True
    )
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    checkpoint_data: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(
        TIMESTAMP(timezone=True), server_default=text("now()")
    )
    updated_at: Mapped[dt.datetime] = mapped_column(
        TIMESTAMP(timezone=True), server_default=text("now()")
    )
    # --- P1a.5.1 (v007) : historique, reprise, idempotence, liaison Egress ---
    # Colonnes renseignées par les missions P1a.5.2+ (Run API, RunDriver,
    # réconciliateur) ; défauts additifs sans changement de comportement.
    heartbeat_at: Mapped[dt.datetime | None] = mapped_column(
        TIMESTAMP(timezone=True), nullable=True
    )
    workflow_execution_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDpk, ForeignKey("workflow_execution.id"), nullable=True
    )
    egress_epoch: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    egress_token: Mapped[str | None] = mapped_column(Text, nullable=True)
    policy_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    revocation_state: Mapped[str | None] = mapped_column(Text, nullable=True)
    cancel_requested_at: Mapped[dt.datetime | None] = mapped_column(
        TIMESTAMP(timezone=True), nullable=True
    )
    idempotency_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    attempt: Mapped[int] = mapped_column(Integer, server_default=text("1"))
    resumed_from: Mapped[uuid.UUID | None] = mapped_column(
        UUIDpk, ForeignKey("phase_execution.id"), nullable=True
    )
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending','running','completed','failed','paused',"
            "'interrupted','cancelled','resumed')",
            name="phase_execution_status_chk",
        ),
        CheckConstraint(
            "revocation_state IS NULL OR revocation_state IN "
            "('not_needed','pending','confirmed','confirmed_by_reconciler',"
            "'failed_incident')",
            name="phase_execution_revocation_state_chk",
        ),
        # Unicité partielle (§5.1a) : au plus un run actif par phase ;
        # les états soldés libèrent la place (historique complet, A7).
        Index(
            "phase_execution_active_uq",
            "engagement_id",
            "phase",
            unique=True,
            postgresql_where=text(
                "status IN ('pending','running','paused','interrupted')"
            ),
        ),
        # Clé d'idempotence client par engagement (§5.1a, §7.1-1) :
        # rejeu identique = même run ; NULL multiples autorisés.
        Index(
            "phase_execution_idempotency_key_uq",
            "engagement_id",
            "idempotency_key",
            unique=True,
            postgresql_where=text("idempotency_key IS NOT NULL"),
        ),
    )


class WorkflowExecution(Base):
    __tablename__ = "workflow_execution"
    id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, ForeignKey("engagements.id", ondelete="CASCADE")
    )
    workflow_id: Mapped[str] = mapped_column(Text)
    version: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(
        Text, server_default=text("'pending'")
    )
    current_module: Mapped[str | None] = mapped_column(Text, nullable=True)
    completed_modules: Mapped[list[str]] = mapped_column(JSONB, server_default=text("'[]'"))
    failed_module: Mapped[str | None] = mapped_column(Text, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    context: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    started_at: Mapped[dt.datetime | None] = mapped_column(
        TIMESTAMP(timezone=True), nullable=True
    )
    completed_at: Mapped[dt.datetime | None] = mapped_column(
        TIMESTAMP(timezone=True), nullable=True
    )
    created_at: Mapped[dt.datetime] = mapped_column(
        TIMESTAMP(timezone=True), server_default=text("now()")
    )
    updated_at: Mapped[dt.datetime] = mapped_column(
        TIMESTAMP(timezone=True), server_default=text("now()")
    )
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending','running','completed','failed','paused')",
            name="workflow_execution_status_chk",
        ),
    )


class Checkpoint(Base):
    __tablename__ = "checkpoint"
    id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, ForeignKey("engagements.id", ondelete="CASCADE")
    )
    phase_execution_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDpk, ForeignKey("phase_execution.id"), nullable=True
    )
    workflow_execution_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDpk, ForeignKey("workflow_execution.id"), nullable=True
    )
    kind: Mapped[str] = mapped_column(Text)
    module_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(
        Text, server_default=text("'pending'")
    )
    validator_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDpk, ForeignKey("users.id"), nullable=True
    )
    validated_at: Mapped[dt.datetime | None] = mapped_column(
        TIMESTAMP(timezone=True), nullable=True
    )
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    context: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(
        TIMESTAMP(timezone=True), server_default=text("now()")
    )
    __table_args__ = (
        CheckConstraint(
            "kind IN ('human','auto')",
            name="checkpoint_kind_chk",
        ),
        CheckConstraint(
            "status IN ('pending','approved','rejected')",
            name="checkpoint_status_chk",
        ),
    )


class AgentTaskRecord(Base):
    """Ligne `agent_task` — persistance PostgreSQL d'une AgentTask (P1a.5.1).

    Une ligne par (run, module, tentative) (conception §5.1b) : identité
    stable (`id` = AgentTask.id = job_id arq), idempotence par clé dérivée
    `"{phase_execution_id}:{module_id}:{attempt}"`, historique des tentatives
    conservé (une nouvelle tentative est une NOUVELLE ligne, jamais la
    ré-ouverture d'une ligne terminée — A1, §7.1-3). PostgreSQL fait foi
    (DEC-002) : la tâche est persistée AVANT sa soumission à Arq ;
    Redis/arq ne sont que le plan d'exécution. Opérations :
    app/services/agent_tasks.py ; machine à états : phase_state.py.
    """

    __tablename__ = "agent_task"
    id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, primary_key=True, server_default=text("gen_random_uuid()")
    )
    phase_execution_id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, ForeignKey("phase_execution.id", ondelete="CASCADE")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, ForeignKey("engagements.id", ondelete="CASCADE")
    )
    workflow_execution_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDpk, ForeignKey("workflow_execution.id"), nullable=True
    )
    module_id: Mapped[str] = mapped_column(Text, ForeignKey("module_registry.id"))
    agent_id: Mapped[str] = mapped_column(Text)
    agent_version: Mapped[str | None] = mapped_column(Text, nullable=True)
    attempt: Mapped[int] = mapped_column(Integer, server_default=text("1"))
    status: Mapped[str] = mapped_column(Text, server_default=text("'pending'"))
    idempotency_key: Mapped[str] = mapped_column(Text)
    task_input: Mapped[dict[str, Any]] = mapped_column(JSONB)
    context_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    enqueued_at: Mapped[dt.datetime | None] = mapped_column(
        TIMESTAMP(timezone=True), nullable=True
    )
    started_at: Mapped[dt.datetime | None] = mapped_column(
        TIMESTAMP(timezone=True), nullable=True
    )
    finished_at: Mapped[dt.datetime | None] = mapped_column(
        TIMESTAMP(timezone=True), nullable=True
    )
    result_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    assets_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    fencing_epoch: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending','queued','running','done','failed','killed',"
            "'partial','cancelled','unknown','skipped')",
            name="agent_task_status_chk",
        ),
        UniqueConstraint(
            "phase_execution_id",
            "module_id",
            "attempt",
            name="agent_task_phase_module_attempt_uq",
        ),
        UniqueConstraint("idempotency_key", name="agent_task_idempotency_key_uq"),
        Index("agent_task_phase_execution_status_ix", "phase_execution_id", "status"),
    )


class EgressPolicyLog(Base):
    """Journal Egress par run (P1a.5.1, conception §5.1c).

    Allocation monotone de `policy_version` (`SELECT COALESCE(MAX(...),0)+1`
    dans la transaction de run) et preuve persistante
    publication/activation/révocation (A3/A4/A7). Le volume publié reste la
    preuve physique ; ce journal ne la remplace pas. L'allocation effective
    et le cycle d'accusés relèvent de P1a.5.3.
    """

    __tablename__ = "egress_policy_log"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUIDpk, ForeignKey("engagements.id", ondelete="CASCADE")
    )
    policy_version: Mapped[int] = mapped_column(Integer)
    policy_id: Mapped[uuid.UUID] = mapped_column(UUIDpk)
    content_hash: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(Text)
    published_at: Mapped[dt.datetime] = mapped_column(
        TIMESTAMP(timezone=True), server_default=text("now()")
    )
    activated_at: Mapped[dt.datetime | None] = mapped_column(
        TIMESTAMP(timezone=True), nullable=True
    )
    ack_content_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    revoked_at: Mapped[dt.datetime | None] = mapped_column(
        TIMESTAMP(timezone=True), nullable=True
    )
    deactivated_at: Mapped[dt.datetime | None] = mapped_column(
        TIMESTAMP(timezone=True), nullable=True
    )
    run_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDpk, ForeignKey("phase_execution.id"), nullable=True
    )
    __table_args__ = (
        CheckConstraint(
            "status IN ('published','revoked','expired','failed')",
            name="egress_policy_log_status_chk",
        ),
        UniqueConstraint(
            "engagement_id",
            "policy_version",
            name="egress_policy_log_engagement_version_uq",
        ),
    )


@dataclass(frozen=True)
class ModuleSeed:
    id: str
    agent: str
    title: str
    ordering: int
    version: str
    enabled_by_default: bool
    config_json: dict[str, Any]


@dataclass(frozen=True)
class SeedSummary:
    inserted: int
    updated: int
    unchanged: int


RECON_MODULE_SEEDS: tuple[ModuleSeed, ...] = (
    ModuleSeed(
        id="recon.m01_osint",
        agent="recon",
        title="OSINT et intelligence organisationnelle (passif)",
        ordering=10,
        version="2026.08",
        enabled_by_default=True,
        config_json={
            "tools": [
                "whois",
                "rdap",
                "amass-intel",
                "crt.sh",
                "censys",
                "github-subdomains",
                "gitdorker",
                "githound",
            ],
            "llm_step": True,
            "produces": ["asset.domain", "asset.ip", "asset.asn", "asset.organization"],
            "guards": ["scope", "rate_limit"],
            "requires_mode": ["pentest", "bug_bounty", "ctf"],
        },
    ),
    ModuleSeed(
        id="recon.m02_subdomains",
        agent="recon",
        title="Enumeration de sous-domaines (multi-source)",
        ordering=20,
        version="2026.08",
        enabled_by_default=True,
        config_json={
            "tools": [
                "subfinder",
                "amass",
                "assetfinder",
                "findomain",
                "chaos",
                "github-subdomains",
                "crt.sh",
                "censys",
                "subdominator",
                "puredns",
                "dnsx",
                "alterx",
            ],
            "llm_step": False,
            "produces": ["asset.subdomain"],
            "guards": ["scope", "rate_limit"],
            "requires_mode": ["pentest", "bug_bounty", "ctf"],
        },
    ),
    ModuleSeed(
        id="recon.m03_origin_ip",
        agent="recon",
        title="Decouverte d'infrastructure et IP d'origine",
        ordering=30,
        version="2026.08",
        enabled_by_default=True,
        config_json={
            "tools": [
                "favUp",
                "favirecon",
                "favfreak",
                "originiphunter",
                "hakoriginfinder",
                "ffuf",
            ],
            "llm_step": False,
            "produces": ["asset.ip", "asset.port", "asset.vhost"],
            "guards": ["scope", "rate_limit"],
            "requires_mode": ["pentest", "bug_bounty", "ctf"],
        },
    ),
    ModuleSeed(
        id="recon.m04_fingerprint",
        agent="recon",
        title="Sondage des hotes vivants et fingerprinting initial",
        ordering=40,
        version="2026.08",
        enabled_by_default=True,
        config_json={
            "tools": ["httpx", "gowitness", "aquatone"],
            "llm_step": False,
            "produces": ["asset.host", "asset.screenshot"],
            "guards": ["scope", "rate_limit"],
            "requires_mode": ["pentest", "bug_bounty", "ctf"],
        },
    ),
    ModuleSeed(
        id="recon.m05_technologies",
        agent="recon",
        title="Identification technologique fine et versions",
        ordering=50,
        version="2026.08",
        enabled_by_default=True,
        config_json={
            "tools": ["whatweb", "wappalyzer-cli", "truestack", "favicon-hash"],
            "llm_step": False,
            "produces": ["asset.technology"],
            "guards": ["scope", "rate_limit"],
            "requires_mode": ["pentest", "bug_bounty", "ctf"],
        },
    ),
    ModuleSeed(
        id="recon.m06a_cve_local",
        agent="recon",
        title="Mapping CVE local deterministe",
        ordering=60,
        version="2026.08",
        enabled_by_default=True,
        config_json={
            # Attestation locale explicite (C-R1a) : `tools: []` seul ne
            # suffit plus à classer non-réseau — ce mapping CVE local est
            # le seul module seedé sans aucun outil ni déclencheur réseau.
            "requires_network": False,
            "tools": [],
            "llm_step": False,
            "produces": ["cve.candidate"],
            "guards": ["scope", "rate_limit"],
            "requires_mode": ["pentest", "bug_bounty", "ctf"],
        },
    ),
    ModuleSeed(
        id="recon.m07_js_mining",
        agent="recon",
        title="Crawling et analyse du code source des pages (JS mining)",
        ordering=70,
        version="2026.08",
        enabled_by_default=True,
        config_json={
            "tools": [
                "gau",
                "waybackurls",
                "katana",
                "hakrawler",
                "gospider",
                "getjs",
                "linkfinder",
                "sourcemapper",
                "secretfinder",
                "trufflehog",
                "gf",
            ],
            "llm_step": True,
            "produces": ["asset.endpoint", "asset.param", "finding.candidate.secret"],
            "guards": ["scope", "rate_limit"],
            "requires_mode": ["pentest", "bug_bounty", "ctf"],
        },
    ),
    ModuleSeed(
        id="recon.m08_entry_points",
        agent="recon",
        title="Cartographie des points d'entree",
        ordering=80,
        version="2026.08",
        enabled_by_default=True,
        config_json={
            "tools": ["arjun", "feroxbuster", "ffuf"],
            "llm_step": True,
            "produces": ["asset.endpoint", "asset.param", "asset.entry_point"],
            "guards": ["scope", "rate_limit"],
            "requires_mode": ["pentest", "bug_bounty", "ctf"],
        },
    ),
    ModuleSeed(
        id="recon.m09_dorking",
        agent="recon",
        title="Dorking et OSINT cible sur identifiants decouverts",
        ordering=90,
        version="2026.08",
        enabled_by_default=True,
        config_json={
            "tools": ["google", "bing", "duckduckgo", "public-leak-indexes"],
            "llm_step": True,
            "produces": ["asset.document", "asset.endpoint", "finding.candidate"],
            "guards": ["scope", "rate_limit", "osint_authorization"],
            "requires_mode": ["ctf", "pentest", "bug_bounty"],
        },
    ),
)


async def seed_module_registry(session: AsyncSession) -> SeedSummary:
    """Insere/met a jour le registre RECON sans supprimer ni reactiver un module.

    Rejouable : un second appel sans changement ne modifie aucune ligne
    (updated_at inchange). Le statut administrateur (active/deprecated/disabled)
    n'est jamais ecrase par le seed.
    """
    inserted = 0
    updated = 0
    unchanged = 0
    for seed in RECON_MODULE_SEEDS:
        existing = await session.get(ModuleRegistry, seed.id)
        if existing is None:
            session.add(
                ModuleRegistry(
                    id=seed.id,
                    agent=seed.agent,
                    title=seed.title,
                    ordering=seed.ordering,
                    version=seed.version,
                    enabled_by_default=seed.enabled_by_default,
                    config_json=dict(seed.config_json),
                )
            )
            inserted += 1
            continue

        changed = False
        values: dict[str, Any] = {
            "agent": seed.agent,
            "title": seed.title,
            "ordering": seed.ordering,
            "version": seed.version,
            "enabled_by_default": seed.enabled_by_default,
            "config_json": seed.config_json,
        }
        for field, value in values.items():
            current = getattr(existing, field)
            if current != value:
                setattr(existing, field, dict(value) if field == "config_json" else value)
                changed = True
        if changed:
            existing.updated_at = dt.datetime.now(dt.UTC)
            updated += 1
        else:
            unchanged += 1
    return SeedSummary(inserted=inserted, updated=updated, unchanged=unchanged)


async def _seed_cli() -> None:
    from app.core.db import make_engine, make_sessionmaker

    engine = make_engine()
    try:
        maker = make_sessionmaker(engine)
        async with maker() as session:
            summary = await seed_module_registry(session)
            await session.commit()
    finally:
        await engine.dispose()
    print(
        "module_registry: "
        f"{summary.inserted} ajoutes, {summary.updated} mis a jour, "
        f"{summary.unchanged} inchanges"
    )


if __name__ == "__main__":
    import asyncio

    asyncio.run(_seed_cli())
