"""Endpoints d'administration — journaux d'audit et registre d'agents (§9.10, §13.4, P1b.8)."""

from __future__ import annotations

import datetime as dt
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser, get_session, require_role
from app.execution.agent_registry import (
    AgentNotFoundError,
    AgentProtectedError,
    AgentRegistryService,
)
from app.models.tables import AgentRegistry, AgentVersion
from app.security.audit import append_audit
from app.services.audit import AuditIntegrity
from app.services.audit import read_audit_log as read_audit_log_page

router = APIRouter(prefix="/admin", tags=["admin"])


class AuditIntegrityOut(BaseModel):
    ok: bool
    table_present: bool
    chain_valid: bool
    truncate_guard_enabled: bool
    entries: int


class AuditEntryOut(BaseModel):
    id: int
    ts: dt.datetime
    actor_id: str | None
    engagement_id: str | None
    action: str
    target: str | None
    params: dict[str, Any] | None
    prev_hash: str
    entry_hash: str


class AdminAuditOut(BaseModel):
    integrity: AuditIntegrityOut
    entries: list[AuditEntryOut]


def _integrity_out(integrity: AuditIntegrity) -> AuditIntegrityOut:
    return AuditIntegrityOut(
        ok=integrity.ok,
        table_present=integrity.table_present,
        chain_valid=integrity.chain_valid,
        truncate_guard_enabled=integrity.truncate_guard_enabled,
        entries=integrity.entries,
    )


@router.get("/audit")
async def get_audit_log(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _: CurrentUser = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_session),
) -> AdminAuditOut:
    page = await read_audit_log_page(session, limit=limit, offset=offset)
    return AdminAuditOut(
        integrity=_integrity_out(page.integrity),
        entries=[
            AuditEntryOut(
                id=row.id,
                ts=row.ts,
                actor_id=str(row.actor_id) if row.actor_id is not None else None,
                engagement_id=(
                    str(row.engagement_id) if row.engagement_id is not None else None
                ),
                action=row.action,
                target=row.target,
                params=row.params_json,
                prev_hash=row.prev_hash,
                entry_hash=row.entry_hash,
            )


# --- Agent Registry Admin Endpoints (P1b.8) ---


class AgentSpecOut(BaseModel):
    id: str
    version: str
    agent_type: str
    title: str
    description: str | None
    prompt_system: str
    modules: list[str]
    tools_mcp: list[str]
    permissions: dict[str, Any]
    depends_on: list[str]
    provenance: str
    llm_config: dict[str, Any]
    config_schema: dict[str, Any]
    status: str
    is_native: bool
    created_at: dt.datetime
    updated_at: dt.datetime


class AgentVersionOut(BaseModel):
    id: int
    agent_id: str
    version: str
    prompt_system: str
    modules: list[str]
    tools_mcp: list[str]
    permissions: dict[str, Any]
    depends_on: list[str]
    provenance: str
    llm_config: dict[str, Any]
    config_schema: dict[str, Any]
    content_hash: str
    signature: str | None
    created_by: str | None
    created_at: dt.datetime


class AgentCreateIn(BaseModel):
    id: str = Field(..., min_length=1, max_length=100)
    version: str = Field(..., min_length=1, max_length=50)
    agent_type: str = Field(..., min_length=1, max_length=50)
    title: str = Field(..., min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=1000)
    prompt_system: str = Field(..., min_length=1)
    modules: list[str] = Field(default_factory=list)
    tools_mcp: list[str] = Field(default_factory=list)
    permissions: dict[str, Any] = Field(default_factory=dict)
    depends_on: list[str] = Field(default_factory=list)
    provenance: str = Field(default="external")
    llm_config: dict[str, Any] = Field(default_factory=dict)
    config_schema: dict[str, Any] = Field(default_factory=dict)
    status: str = Field(default="active")
    is_native: bool = False


class AgentUpdateIn(BaseModel):
    title: str | None = Field(default=None, max_length=200)
    description: str | None = Field(default=None, max_length=1000)
    prompt_system: str | None = None
    modules: list[str] | None = None
    tools_mcp: list[str] | None = None
    permissions: dict[str, Any] | None = None
    depends_on: list[str] | None = None
    llm_config: dict[str, Any] | None = None
    config_schema: dict[str, Any] | None = None
    status: str | None = Field(default=None, pattern="^(active|deprecated|disabled)$")


class AgentVersionCreateIn(BaseModel):
    version: str = Field(..., min_length=1, max_length=50)
    prompt_system: str | None = None
    modules: list[str] | None = None
    tools_mcp: list[str] | None = None
    permissions: dict[str, Any] | None = None
    depends_on: list[str] | None = None
    llm_config: dict[str, Any] | None = None
    config_schema: dict[str, Any] | None = None
    title: str | None = Field(default=None, max_length=200)
    description: str | None = Field(default=None, max_length=1000)


class SeedSummaryOut(BaseModel):
    inserted: int
    updated: int
    unchanged: int


def _spec_out(row: AgentRegistry) -> AgentSpecOut:
    return AgentSpecOut(
        id=row.id,
        version=row.version,
        agent_type=row.agent_type,
        title=row.title,
        description=row.description,
        prompt_system=row.prompt_system,
        modules=list(row.modules),
        tools_mcp=list(row.tools_mcp),
        permissions=dict(row.permissions),
        depends_on=list(row.depends_on),
        provenance=row.provenance,
        llm_config=dict(row.llm_config),
        config_schema=dict(row.config_schema),
        status=row.status,
        is_native=row.is_native,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _version_out(row: AgentVersion) -> AgentVersionOut:
    return AgentVersionOut(
        id=row.id,
        agent_id=row.agent_id,
        version=row.version,
        prompt_system=row.prompt_system,
        modules=list(row.modules),
        tools_mcp=list(row.tools_mcp),
        permissions=dict(row.permissions),
        depends_on=list(row.depends_on),
        provenance=row.provenance,
        llm_config=dict(row.llm_config),
        config_schema=dict(row.config_schema),
        content_hash=row.content_hash,
        signature=row.signature,
        created_by=str(row.created_by) if row.created_by is not None else None,
        created_at=row.created_at,
    )


@router.get("/agents")
async def list_agents(
    agent_type: str | None = Query(default=None),
    status: str | None = Query(default=None),
    provenance: str | None = Query(default=None),
    _: CurrentUser = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_session),
) -> list[AgentSpecOut]:
    """Liste tous les agents avec filtres optionnels."""
    service = AgentRegistryService(session)
    specs = await service.load_all(agent_type=agent_type, status=status, provenance=provenance)
    result = []
    for s in specs:
        row = await session.get(AgentRegistry, (s.id, s.version))
        if row is not None:
            result.append(_spec_out(row))
    return result


@router.get("/agents/{agent_id}")
async def get_agent(
    agent_id: str,
    version: str | None = Query(default=None),
    _: CurrentUser = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_session),
) -> AgentSpecOut:
    """Récupère un agent par ID et version (dernière active si version omise)."""
    service = AgentRegistryService(session)
    try:
        spec = await service.get(agent_id, version)
    except AgentNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    row = await session.get(AgentRegistry, (spec.id, spec.version))
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent introuvable")
    return _spec_out(row)


@router.get("/agents/{agent_id}/versions")
async def list_agent_versions(
    agent_id: str,
    _: CurrentUser = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_session),
) -> list[AgentSpecOut]:
    """Liste toutes les versions d'un agent."""
    service = AgentRegistryService(session)
    specs = await service.get_versions(agent_id)
    if not specs:
        msg = f"Agent {agent_id!r} introuvable"
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=msg)
    result = []
    for s in specs:
        row = await session.get(AgentRegistry, (s.id, s.version))
        if row is not None:
            result.append(_spec_out(row))
    return result


@router.get("/agents/{agent_id}/history")
async def get_agent_history(
    agent_id: str,
    _: CurrentUser = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_session),
) -> list[AgentVersionOut]:
    """Récupère l'historique immuable des versions (table agent_versions)."""
    service = AgentRegistryService(session)
    # Vérifier que l'agent existe
    stmt = select(AgentRegistry).where(AgentRegistry.id == agent_id).limit(1)
    result = await session.execute(stmt)
    if result.scalar_one_or_none() is None:
        msg = f"Agent {agent_id!r} introuvable"
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=msg)
    history = await service.get_version_history(agent_id)
    return [_version_out(v) for v in history]


@router.post("/agents", status_code=status.HTTP_201_CREATED)
async def create_agent(
    body: AgentCreateIn,
    actor: CurrentUser = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_session),
) -> AgentSpecOut:
    """Crée un nouvel agent (nouvel ID) ou une nouvelle version."""
    service = AgentRegistryService(session)
    try:
        spec = await service.create(
            agent_id=body.id,
            version=body.version,
            agent_type=body.agent_type,
            title=body.title,
            description=body.description,
            prompt_system=body.prompt_system,
            modules=body.modules,
            tools_mcp=body.tools_mcp,
            permissions=body.permissions,
            depends_on=body.depends_on,
            provenance=body.provenance,
            llm_config=body.llm_config,
            config_schema=body.config_schema,
            created_by=actor.id,
            status=body.status,
            is_native=body.is_native,
        )
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    await append_audit(
        session,
        action="agent.create",
        actor_id=actor.id,
        target=f"{spec.id}:{spec.version}",
        params={"agent_type": spec.agent_type, "provenance": spec.provenance},
    )
    await session.commit()
    row = await session.get(AgentRegistry, (spec.id, spec.version))
    if row is None:
        msg = "Agent introuvable après création"
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=msg)
    return _spec_out(row)


@router.post("/agents/{agent_id}/versions", status_code=status.HTTP_201_CREATED)
async def create_agent_version(
    agent_id: str,
    body: AgentVersionCreateIn,
    actor: CurrentUser = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_session),
) -> AgentSpecOut:
    """Crée une nouvelle version d'un agent existant."""
    service = AgentRegistryService(session)
    try:
        spec = await service.create_version(
            agent_id=agent_id,
            new_version=body.version,
            prompt_system=body.prompt_system,
            modules=body.modules,
            tools_mcp=body.tools_mcp,
            permissions=body.permissions,
            depends_on=body.depends_on,
            llm_config=body.llm_config,
            config_schema=body.config_schema,
            title=body.title,
            description=body.description,
            created_by=actor.id,
        )
    except AgentNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    await append_audit(
        session,
        action="agent.version_create",
        actor_id=actor.id,
        target=f"{spec.id}:{spec.version}",
        params={"agent_type": spec.agent_type},
    )
    await session.commit()
    row = await session.get(AgentRegistry, (spec.id, spec.version))
    if row is None:
        msg = "Agent introuvable après création"
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=msg)
    return _spec_out(row)


@router.post("/agents/{agent_id}/versions/{version}/activate")
async def activate_agent_version(
    agent_id: str,
    version: str,
    actor: CurrentUser = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_session),
) -> AgentSpecOut:
    """Active une version existante (désactive les autres)."""
    service = AgentRegistryService(session)
    try:
        spec = await service.activate_version(agent_id, version)
    except AgentNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    await append_audit(
        session,
        action="agent.version_activate",
        actor_id=actor.id,
        target=f"{spec.id}:{spec.version}",
        params={},
    )
    await session.commit()
    row = await session.get(AgentRegistry, (spec.id, spec.version))
    if row is None:
        msg = "Agent introuvable après activation"
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=msg)
    return _spec_out(row)


@router.patch("/agents/{agent_id}/versions/{version}")
async def update_agent_version(
    agent_id: str,
    version: str,
    body: AgentUpdateIn,
    actor: CurrentUser = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_session),
) -> AgentSpecOut:
    """Met à jour une version existante (crée entrée historique si changement de contenu)."""
    service = AgentRegistryService(session)
    try:
        spec = await service.update(
            agent_id=agent_id,
            version=version,
            title=body.title,
            description=body.description,
            prompt_system=body.prompt_system,
            modules=body.modules,
            tools_mcp=body.tools_mcp,
            permissions=body.permissions,
            depends_on=body.depends_on,
            llm_config=body.llm_config,
            config_schema=body.config_schema,
            status=body.status,
            created_by=actor.id,
        )
    except AgentNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except AgentProtectedError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    await append_audit(
        session,
        action="agent.update",
        actor_id=actor.id,
        target=f"{spec.id}:{spec.version}",
        params={},
    )
    await session.commit()
    row = await session.get(AgentRegistry, (spec.id, spec.version))
    if row is None:
        msg = "Agent introuvable après mise à jour"
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=msg)
    return _spec_out(row)


@router.post("/agents/{agent_id}/versions/{version}/deprecate")
async def deprecate_agent_version(
    agent_id: str,
    version: str,
    actor: CurrentUser = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_session),
) -> AgentSpecOut:
    """Marque une version comme deprecated."""
    service = AgentRegistryService(session)
    try:
        spec = await service.deprecate(agent_id, version)
    except AgentNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except AgentProtectedError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    await append_audit(
        session,
        action="agent.deprecate",
        actor_id=actor.id,
        target=f"{spec.id}:{spec.version}",
        params={},
    )
    await session.commit()
    row = await session.get(AgentRegistry, (spec.id, spec.version))
    if row is None:
        msg = "Agent introuvable après dépréciation"
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=msg)
    return _spec_out(row)


@router.post("/agents/{agent_id}/versions/{version}/disable")
async def disable_agent_version(
    agent_id: str,
    version: str,
    actor: CurrentUser = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_session),
) -> AgentSpecOut:
    """Marque une version comme disabled."""
    service = AgentRegistryService(session)
    try:
        spec = await service.disable(agent_id, version)
    except AgentNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except AgentProtectedError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    await append_audit(
        session,
        action="agent.disable",
        actor_id=actor.id,
        target=f"{spec.id}:{spec.version}",
        params={},
    )
    await session.commit()
    row = await session.get(AgentRegistry, (spec.id, spec.version))
    if row is None:
        msg = "Agent introuvable après désactivation"
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=msg)
    return _spec_out(row)


@router.delete(
    "/agents/{agent_id}/versions/{version}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_model=None,
)
async def delete_agent_version(
    agent_id: str,
    version: str,
    actor: CurrentUser = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_session),
) -> None:
    """Supprime une version (interdit pour agents natifs)."""
    service = AgentRegistryService(session)
    try:
        await service.delete(agent_id, version)
    except AgentNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except AgentProtectedError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    await append_audit(
        session,
        action="agent.delete",
        actor_id=actor.id,
        target=f"{agent_id}:{version}",
        params={},
    )
    await session.commit()


@router.post("/agents/seed", status_code=status.HTTP_201_CREATED)
async def seed_native_agents(
    actor: CurrentUser = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_session),
) -> SeedSummaryOut:
    """Seed idempotent des six agents natifs (recon, scan, pentest, analyse, report, coordinateur)."""  # noqa: E501
    service = AgentRegistryService(session)
    summary = await service.seed_native_agents(created_by=actor.id)
    await session.commit()
    return SeedSummaryOut(
        inserted=summary.inserted,
        updated=summary.updated,
        unchanged=summary.unchanged,
    )
            for row in page.entries
        ],
    )
