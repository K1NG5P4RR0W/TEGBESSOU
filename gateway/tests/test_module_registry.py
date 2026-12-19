from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import delete, select, text
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.base import Base
from app.models.tables import (
    RECON_MODULE_SEEDS,
    ModuleRegistry,
    TrafficConfig,
    seed_module_registry,
)

SEED_IDS = {seed.id for seed in RECON_MODULE_SEEDS}
PUBLIC_TABLES = {
    "users",
    "module_registry",
    "engagements",
    "authorizations",
    "forbidden_techniques",
    "scope_entries",
    "traffic_configs",
    "custom_headers",
    "llm_configs",
    "engagement_modules",
    "audit_log",
    "llm_usage",
}


async def _clear_registry(session: AsyncSession) -> None:
    await session.execute(delete(ModuleRegistry))
    await session.commit()


async def _registry_rows(session: AsyncSession) -> list[ModuleRegistry]:
    rows = await session.scalars(select(ModuleRegistry).order_by(ModuleRegistry.ordering))
    return list(rows.all())


def _snapshot(rows: list[ModuleRegistry]) -> list[tuple[object, ...]]:
    return [
        (
            row.id,
            row.agent,
            row.title,
            row.ordering,
            row.version,
            row.status,
            row.enabled_by_default,
            row.config_json,
            row.updated_at,
        )
        for row in rows
    ]


async def test_seed_module_registry_is_idempotent(session: AsyncSession) -> None:
    await _clear_registry(session)

    first = await seed_module_registry(session)
    await session.commit()
    assert first.inserted == len(SEED_IDS)
    assert first.updated == 0
    assert first.unchanged == 0

    rows = await _registry_rows(session)
    assert {row.id for row in rows} == SEED_IDS
    assert [row.ordering for row in rows] == sorted(row.ordering for row in rows)
    m07 = await session.get(ModuleRegistry, "recon.m07_js_mining")
    assert m07 is not None
    assert m07.agent == "recon"
    assert m07.version == "2026.08"
    assert m07.status == "active"
    assert m07.config_json["llm_step"] is True
    assert "katana" in m07.config_json["tools"]
    assert m07.config_json["guards"] == ["scope", "rate_limit"]

    snapshot = _snapshot(rows)

    second = await seed_module_registry(session)
    await session.commit()
    assert second.inserted == 0
    assert second.updated == 0
    assert second.unchanged == len(SEED_IDS)
    assert _snapshot(await _registry_rows(session)) == snapshot


async def test_seed_never_deletes_or_reactivates_operator_rows(
    session: AsyncSession,
) -> None:
    await _clear_registry(session)
    custom = ModuleRegistry(
        id="recon.custom_operator",
        agent="recon",
        title="Module operateur",
        ordering=95,
        version="local",
        status="active",
        enabled_by_default=False,
        config_json={"tools": [], "llm_step": False, "produces": [], "guards": []},
    )
    disabled = ModuleRegistry(
        id="recon.m01_osint",
        agent="recon",
        title="Titre modifie",
        ordering=999,
        version="old",
        status="disabled",
        enabled_by_default=False,
        config_json={},
    )
    session.add_all([custom, disabled])
    await session.commit()

    summary = await seed_module_registry(session)
    await session.commit()
    assert summary.inserted == len(SEED_IDS) - 1
    assert summary.updated == 1

    rows = await _registry_rows(session)
    assert {row.id for row in rows} == SEED_IDS | {"recon.custom_operator"}
    preserved = await session.get(ModuleRegistry, "recon.custom_operator")
    assert preserved is not None
    assert preserved.title == "Module operateur"

    repaired = await session.get(ModuleRegistry, "recon.m01_osint")
    assert repaired is not None
    assert repaired.status == "disabled"
    assert repaired.title == "OSINT et intelligence organisationnelle (passif)"
    assert repaired.ordering == 10
    assert repaired.version == "2026.08"


async def test_public_schema_matches_models(session: AsyncSession) -> None:
    table_names = set(
        (
            await session.scalars(
                text(
                    "SELECT table_name FROM information_schema.tables "
                    "WHERE table_schema = 'public' AND table_type = 'BASE TABLE'"
                )
            )
        ).all()
    )
    assert table_names == PUBLIC_TABLES | {"alembic_version"}
    assert set(Base.metadata.tables) == PUBLIC_TABLES
    assert TrafficConfig.__table__.c.allowed_window.type.__class__.__name__ == "TSRANGE"
    udt = await session.scalar(
        text(
            "SELECT udt_name FROM information_schema.columns "
            "WHERE table_schema = 'public' AND table_name = 'traffic_configs' "
            "AND column_name = 'allowed_window'"
        )
    )
    assert udt == "tsrange"

    connection = await session.connection()

    def _diffs(sync_conn: Connection) -> list[object]:
        context = MigrationContext.configure(sync_conn)
        return compare_metadata(context, Base.metadata)

    assert await connection.run_sync(_diffs) == []
