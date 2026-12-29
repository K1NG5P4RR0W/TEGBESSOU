"""Porte d'autorisation au démarrage d'une AgentTask (P1b.12).

Charge l'AgentSpec actif, résout le scope de l'engagement depuis PostgreSQL,
valide les permissions effectives via le Gateway et audite la décision.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from typing import Any

from sqlalchemy import select

from app.agents.contracts import AgentTask
from app.execution.agent_registry import AgentRegistryService
from app.models.tables import ScopeEntry
from app.security.agent_permissions import (
    AgentPermissions,
    authorize_agent_task_with_audit,
    inject_permissions_into_args,
    read_global_kill_switch,
)
from app.security.scope import ScopeRule


class AgentTaskGate:
    """Autorité Gateway de validation des permissions d'une AgentTask."""

    def __init__(
        self,
        session: Any,
        registry: AgentRegistryService | None = None,
        *,
        approved_osint_sources: Sequence[str] = (),
        global_kill_switch: bool = False,
    ) -> None:
        self._session = session
        self._registry = registry or AgentRegistryService(session)
        self._approved_osint_sources = tuple(approved_osint_sources)
        self._global_kill_switch = global_kill_switch

    async def load_scope_rules(self, engagement_id: uuid.UUID) -> list[ScopeRule]:
        rows = (
            await self._session.scalars(
                select(ScopeEntry).where(ScopeEntry.engagement_id == engagement_id)
            )
        ).all()
        return [
            ScopeRule(
                kind=row.kind,
                value=row.value,
                disposition=row.disposition,
                chain=row.chain,
            )
            for row in rows
        ]

    async def authorize(
        self,
        task: AgentTask,
        *,
        approved_osint_sources: Sequence[str] | None = None,
        global_kill_switch: bool | None = None,
        redis: Any | None = None,
        expected_engagement_id: uuid.UUID | None = None,
    ) -> AgentPermissions:
        """Valide une tâche avant démarrage et retourne ses permissions effectives."""
        spec = await self._registry.get(task.agent_id, task.agent_version)
        scope_rules = await self.load_scope_rules(task.engagement_id)
        kill_switch = (
            self._global_kill_switch
            if global_kill_switch is None
            else global_kill_switch
        )
        if not kill_switch and redis is not None:
            kill_switch = await read_global_kill_switch(redis)
        sources = (
            self._approved_osint_sources
            if approved_osint_sources is None
            else tuple(approved_osint_sources)
        )
        return await authorize_agent_task_with_audit(
            self._session,
            task,
            spec,
            scope_rules=scope_rules,
            approved_osint_sources=sources,
            kill_switch=kill_switch,
            expected_engagement_id=expected_engagement_id,
        )

    async def prepare_worker_args(
        self,
        task: AgentTask,
        args_json: Mapping[str, Any],
        *,
        approved_osint_sources: Sequence[str] | None = None,
        global_kill_switch: bool | None = None,
        redis: Any | None = None,
        expected_engagement_id: uuid.UUID | None = None,
    ) -> dict[str, Any]:
        """Autorise la tâche et injecte les permissions effectives dans args_json."""
        permissions = await self.authorize(
            task,
            approved_osint_sources=approved_osint_sources,
            global_kill_switch=global_kill_switch,
            redis=redis,
            expected_engagement_id=expected_engagement_id,
        )
        return inject_permissions_into_args(args_json, permissions)
