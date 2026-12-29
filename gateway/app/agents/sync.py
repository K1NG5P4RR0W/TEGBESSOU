"""Synchronisation idempotente des AgentSpec YAML vers AgentRegistry (P1b.9).

Charge les définitions YAML, les valide, et les synchronise avec
l'AgentRegistryService (P1b.8) de façon idempotente.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.loader import AgentSpecLoader, AgentSpecLoadError
from app.agents.schemas import AgentSpecYAML
from app.execution.agent_registry import AgentRegistryService, AgentSeed


@dataclass(frozen=True)
class SyncResult:
    """Résultat de la synchronisation."""
    agent_id: str
    status: str  # "created" | "updated" | "unchanged" | "error"
    version: str
    message: str | None = None


@dataclass(frozen=True)
class SyncSummary:
    """Résumé de la synchronisation."""
    created: int
    updated: int
    unchanged: int
    errors: int
    results: list[SyncResult]


class AgentSpecSyncer:
    """Synchronise les AgentSpec YAML vers l'AgentRegistry."""

    def __init__(
        self,
        session: AsyncSession,
        loader: AgentSpecLoader | None = None,
    ):
        self._session = session
        self._registry = AgentRegistryService(session)
        self._loader = loader or AgentSpecLoader()

    def _yaml_to_seed(self, spec: AgentSpecYAML) -> AgentSeed:
        """Convertit AgentSpecYAML en AgentSeed pour AgentRegistryService."""
        return AgentSeed(
            id=spec.id,
            version=spec.version,
            agent_type=spec.agent_type,
            title=spec.title,
            description=spec.description or "",
            prompt_system=spec.prompt_system,
            modules=spec.modules,
            tools_mcp=spec.tools_mcp,
            permissions=spec.permissions.model_dump(exclude_none=True),
            depends_on=spec.depends_on,
            llm_config=spec.llm_config.model_dump(exclude_none=True),
            config_schema=spec.config_schema.model_dump(),
        )

    async def sync_agent(self, agent_id: str, created_by: uuid.UUID | None = None) -> SyncResult:
        """Synchronise un agent unique depuis son fichier YAML."""
        try:
            spec_file = self._loader.load(agent_id, force_reload=True)
            spec = spec_file.spec
        except AgentSpecLoadError as e:
            return SyncResult(
                agent_id=agent_id,
                status="error",
                version="",
                message=str(e),
            )

        seed = self._yaml_to_seed(spec)

        # Vérifier si l'agent existe déjà
        existing = await self._session.get(
            __import__("app.models.tables", fromlist=["AgentRegistry"]).AgentRegistry,
            (seed.id, seed.version),
        )

        if existing is None:
            # Nouvel agent
            await self._registry.create(
                agent_id=seed.id,
                version=seed.version,
                agent_type=seed.agent_type,
                title=seed.title,
                description=seed.description,
                prompt_system=seed.prompt_system,
                modules=seed.modules,
                tools_mcp=seed.tools_mcp,
                permissions=seed.permissions,
                depends_on=seed.depends_on,
                provenance="native",
                llm_config=seed.llm_config,
                config_schema=seed.config_schema,
                created_by=created_by,
                is_native=True,
            )
            return SyncResult(
                agent_id=agent_id,
                status="created",
                version=seed.version,
                message="Agent créé",
            )

        # Vérifier les changements
        changed = False
        values: dict[str, Any] = {
            "agent_type": seed.agent_type,
            "title": seed.title,
            "description": seed.description,
            "prompt_system": seed.prompt_system,
            "modules": seed.modules,
            "tools_mcp": seed.tools_mcp,
            "permissions": seed.permissions,
            "depends_on": seed.depends_on,
            "llm_config": seed.llm_config,
            "config_schema": seed.config_schema,
        }
        json_fields = (
            "modules",
            "tools_mcp",
            "depends_on",
            "permissions",
            "llm_config",
            "config_schema",
        )
        for field, value in values.items():
            current = getattr(existing, field)
            if field in json_fields:
                if isinstance(current, list):
                    different = list(current) != list(value)
                else:
                    different = dict(current) != dict(value)
                if different:
                    changed = True
                    break
            elif current != value:
                changed = True
                break

        if changed:
            from datetime import UTC, datetime
            existing.updated_at = datetime.now(UTC)
            # Créer entrée version immuable
            from app.execution.agent_registry import AgentSpec as RegistryAgentSpec
            registry_spec = RegistryAgentSpec(
                id=existing.id,
                version=existing.version,
                agent_type=existing.agent_type,
                title=existing.title,
                description=existing.description,
                prompt_system=existing.prompt_system,
                modules=list(existing.modules),
                tools_mcp=list(existing.tools_mcp),
                permissions=dict(existing.permissions),
                depends_on=list(existing.depends_on),
                provenance=existing.provenance,
                llm_config=dict(existing.llm_config),
                config_schema=dict(existing.config_schema),
                status=existing.status,
                is_native=existing.is_native,
            )
            from app.models.tables import AgentVersion
            version_row = AgentVersion(
                agent_id=seed.id,
                version=seed.version,
                prompt_system=existing.prompt_system,
                modules=list(existing.modules),
                tools_mcp=list(existing.tools_mcp),
                permissions=dict(existing.permissions),
                depends_on=list(existing.depends_on),
                provenance="native",
                llm_config=dict(existing.llm_config),
                config_schema=dict(existing.config_schema),
                content_hash=registry_spec.content_hash,
                created_by=created_by,
            )
            self._session.add(version_row)
            return SyncResult(
                agent_id=agent_id,
                status="updated",
                version=seed.version,
                message="Agent mis à jour",
            )

        return SyncResult(
            agent_id=agent_id,
            status="unchanged",
            version=seed.version,
            message="Aucun changement",
        )

    async def sync_all(self, created_by: uuid.UUID | None = None) -> SyncSummary:
        """Synchronise tous les agents depuis les fichiers YAML."""
        results = []
        created = updated = unchanged = errors = 0

        for agent_id in self._loader.list_agent_ids():
            result = await self.sync_agent(agent_id, created_by=created_by)
            results.append(result)
            if result.status == "created":
                created += 1
            elif result.status == "updated":
                updated += 1
            elif result.status == "unchanged":
                unchanged += 1
            elif result.status == "error":
                errors += 1

        return SyncSummary(
            created=created,
            updated=updated,
            unchanged=unchanged,
            errors=errors,
            results=results,
        )


async def _sync_cli() -> None:
    """Point d'entrée CLI pour la synchronisation."""
    from app.core.db import make_engine, make_sessionmaker

    engine = make_engine()
    try:
        maker = make_sessionmaker(engine)
        async with maker() as session:
            loader = AgentSpecLoader()
            syncer = AgentSpecSyncer(session, loader)
            summary = await syncer.sync_all()
            await session.commit()
    finally:
        await engine.dispose()

    print(
        "agent_spec_sync: "
        f"{summary.created} créés, {summary.updated} mis à jour, "
        f"{summary.unchanged} inchangés, {summary.errors} erreurs"
    )
    for r in summary.results:
        if r.status == "error":
            print(f"  ERREUR {r.agent_id}: {r.message}")
        else:
            print(f"  {r.status.upper()} {r.agent_id} v{r.version}")


if __name__ == "__main__":
    import asyncio
    asyncio.run(_sync_cli())
