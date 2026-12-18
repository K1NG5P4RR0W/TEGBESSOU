"""Service de lecture et d'intégrité du journal d'audit (§13.4, §9.10).

L'écriture et le chaînage des entrées restent dans `app.security.audit` ; ce
module expose l'inspection de la chaîne et la lecture paginée réservées à
l'administration, sans aucune opération d'écriture.
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.tables import AuditLog
from app.security.audit import verify_chain

_TRUNCATE_GUARD_NAME = "audit_log_no_truncate_trg"
_TABLE_PRESENT_SQL = text("SELECT to_regclass('public.audit_log') IS NOT NULL")
_TRUNCATE_GUARD_SQL = text(
    "SELECT EXISTS ("
    "SELECT 1 FROM pg_trigger "
    "WHERE tgrelid = to_regclass('public.audit_log') "
    "AND tgname = :name "
    "AND tgenabled IN ('O', 'A')"
    ")"
)


@dataclass(frozen=True)
class AuditIntegrity:
    """État d'intégrité du journal d'audit."""

    table_present: bool
    chain_valid: bool
    truncate_guard_enabled: bool
    entries: int

    @property
    def ok(self) -> bool:
        return self.table_present and self.chain_valid and self.truncate_guard_enabled


@dataclass(frozen=True)
class AuditLogPage:
    """Page de lecture et état d'intégrité associé."""

    integrity: AuditIntegrity
    entries: list[AuditLog]


async def read_audit_log(
    session: AsyncSession, *, limit: int = 100, offset: int = 0
) -> AuditLogPage:
    """Lit le journal et vérifie la chaîne, la table et le garde-fou TRUNCATE."""
    table_present = bool(await session.scalar(_TABLE_PRESENT_SQL))
    if not table_present:
        return AuditLogPage(
            integrity=AuditIntegrity(
                table_present=False,
                chain_valid=False,
                truncate_guard_enabled=False,
                entries=0,
            ),
            entries=[],
        )

    truncate_guard_enabled = bool(
        await session.scalar(_TRUNCATE_GUARD_SQL, {"name": _TRUNCATE_GUARD_NAME})
    )
    chain_valid = await verify_chain(session)
    entry_count = await session.scalar(select(func.count(AuditLog.id)))
    rows = (
        await session.scalars(
            select(AuditLog).order_by(AuditLog.id.asc()).offset(offset).limit(limit)
        )
    ).all()
    return AuditLogPage(
        integrity=AuditIntegrity(
            table_present=True,
            chain_valid=chain_valid,
            truncate_guard_enabled=truncate_guard_enabled,
            entries=int(entry_count or 0),
        ),
        entries=list(rows),
    )
