"""Endpoints d'administration — journaux d'audit en lecture seule (§9.10, §13.4)."""

from __future__ import annotations

import datetime as dt
from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser, get_session, require_role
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
            for row in page.entries
        ],
    )
