import uuid
from decimal import Decimal

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import filevault
from app.core.config import settings
from app.models.tables import AuditLog, Authorization, Engagement, LLMUsage, ScopeEntry, User
from app.security import tokens
from app.security.audit import verify_chain
from app.security.passwords import hash_password
from app.services.engagement_schema import (
    ENGAGEMENT_TABLES,
    InvalidSchemaNameError,
    drop_engagement_schema,
    provision_engagement_schema,
)


async def _tables_in(session: AsyncSession, schema: str) -> set[str]:
    rows = await session.scalars(
        text("SELECT table_name FROM information_schema.tables WHERE table_schema = :s").bindparams(
            s=schema
        )
    )
    return set(rows.all())


async def _schema_exists(session: AsyncSession, schema: str) -> bool:
    val = await session.scalar(
        text("SELECT 1 FROM information_schema.schemata WHERE schema_name = :s").bindparams(
            s=schema
        )
    )
    return val is not None


# ---- tests directs (fonctions de provisionnement) ----


async def test_provision_creates_all_tables(session: AsyncSession) -> None:
    schema = f"eng_{uuid.uuid4().hex}"
    await provision_engagement_schema(session, schema)
    await session.commit()
    assert await _tables_in(session, schema) == set(ENGAGEMENT_TABLES)
    await drop_engagement_schema(session, schema)
    await session.commit()


async def test_two_engagements_are_isolated(session: AsyncSession) -> None:
    a = f"eng_{uuid.uuid4().hex}"
    b = f"eng_{uuid.uuid4().hex}"
    await provision_engagement_schema(session, a)
    await provision_engagement_schema(session, b)
    await session.commit()
    assert await _schema_exists(session, a)
    assert await _schema_exists(session, b)
    # dropper l'un ne touche pas l'autre
    await drop_engagement_schema(session, a)
    await session.commit()
    assert not await _schema_exists(session, a)
    assert await _schema_exists(session, b)
    await drop_engagement_schema(session, b)
    await session.commit()


async def test_invalid_schema_name_rejected(session: AsyncSession) -> None:
    for bad in ("public", "eng_notarealhex", "eng_x; DROP TABLE users", "engagement"):
        with pytest.raises(InvalidSchemaNameError):
            await provision_engagement_schema(session, bad)


# ---- test HTTP (cycle activate -> provision -> close -> purge) ----


async def _seed(session: AsyncSession, role: str) -> User:
    user = User(
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        password_hash=hash_password("pw"),
        totp_secret=b"\x00",
        role=role,
    )
    session.add(user)
    await session.flush()
    await session.commit()
    return user


async def test_activate_provisions_and_purge_drops(
    client: AsyncClient, session: AsyncSession
) -> None:
    lead = await _seed(session, "lead")
    admin = await _seed(session, "admin")
    lead_h = {"Authorization": f"Bearer {tokens.create_access(lead.id, 'lead')}"}
    admin_h = {"Authorization": f"Bearer {tokens.create_access(admin.id, 'admin')}"}

    eid = (
        await client.post("/engagements", headers=lead_h, json={"name": "X", "mode": "ctf"})
    ).json()["id"]
    await client.post(
        f"/engagements/{eid}/authorization",
        headers=lead_h,
        data={"source_kind": "program_url", "program_url": "https://p/rules"},
    )
    act = await client.post(f"/engagements/{eid}/activate", headers=lead_h)
    assert act.status_code == 200

    # le schéma existe et contient ses 6 tables
    schema = await session.scalar(
        select(Engagement.schema_name).where(Engagement.id == uuid.UUID(eid))
    )
    assert schema is not None
    assert await _tables_in(session, schema) == set(ENGAGEMENT_TABLES)

    # purge refusée tant que l'engagement n'est pas clos
    assert (await client.post(f"/engagements/{eid}/purge", headers=admin_h)).status_code == 409
    # purge refusée pour un non-admin même après clôture
    assert (await client.post(f"/engagements/{eid}/close", headers=lead_h)).status_code == 200
    assert (await client.post(f"/engagements/{eid}/purge", headers=lead_h)).status_code == 403
    # purge admin -> schéma supprimé
    assert (await client.post(f"/engagements/{eid}/purge", headers=admin_h)).status_code == 200
    assert not await _schema_exists(session, schema)


# ---- test HTTP purge cascade (P0.4) : DB + coffre purgés, audit conservé, isolation ----


async def test_purge_cascade_removes_business_data_and_keeps_audit(
    client: AsyncClient, session: AsyncSession, tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "file_vault_dir", str(tmp_path))
    lead = await _seed(session, "lead")
    admin = await _seed(session, "admin")
    lead_h = {"Authorization": f"Bearer {tokens.create_access(lead.id, 'lead')}"}
    admin_h = {"Authorization": f"Bearer {tokens.create_access(admin.id, 'admin')}"}

    async def _make_active(name: str, *, with_file: bool) -> tuple[uuid.UUID, str]:
        eid = (
            await client.post("/engagements", headers=lead_h, json={"name": name, "mode": "ctf"})
        ).json()["id"]
        if with_file:
            resp = await client.post(
                f"/engagements/{eid}/authorization",
                headers=lead_h,
                data={"source_kind": "sow"},
                files={"file": ("charte.pdf", b"%PDF-contenu-sensible", "application/pdf")},
            )
            assert resp.status_code == 201, resp.text
        else:
            await client.post(
                f"/engagements/{eid}/authorization",
                headers=lead_h,
                data={"source_kind": "program_url", "program_url": "https://p/rules"},
            )
        await client.post(
            f"/engagements/{eid}/scope",
            headers=lead_h,
            json={"kind": "domain", "value": "example.com", "disposition": "in_scope"},
        )
        act = await client.post(f"/engagements/{eid}/activate", headers=lead_h)
        assert act.status_code == 200
        session.expire_all()
        schema = await session.scalar(
            select(Engagement.schema_name).where(Engagement.id == uuid.UUID(eid))
        )
        assert schema is not None
        return uuid.UUID(eid), schema

    async def _insert_task_output(schema: str, content: bytes) -> str:
        ref = filevault.store(content)
        await session.execute(
            text(
                # schema issu de provision_engagement_schema (validé eng_<hex32>)
                f'INSERT INTO "{schema}".tasks '  # noqa: S608
                "(phase, tool, target, args_json, status, output_ref) "
                "VALUES (:p, :t, :tg, CAST(:a AS JSONB), 'done', :o)"
            ).bindparams(p="recon", t="subfinder", tg="example.com", a="{}", o=ref)
        )
        await session.commit()
        return ref

    # Engagement purgé : autorisation fichier (coffre), scope, tâche (coffre), usage LLM.
    eid1, schema1 = await _make_active("PURGE-ME", with_file=True)
    session.expire_all()
    auth1 = await session.scalar(select(Authorization).where(Authorization.engagement_id == eid1))
    assert auth1 is not None and auth1.storage_ref
    auth_ref1 = auth1.storage_ref
    out_ref1 = await _insert_task_output(schema1, b"task-output-secret-1")
    session.add(
        LLMUsage(
            engagement_id=eid1, agent="recon", provider="test", model="test-model",
            input_tokens=10, output_tokens=5, cost_usd=Decimal("0.01"),
        )
    )
    await session.commit()
    audit_before = await session.scalar(
        select(func.count()).select_from(AuditLog).where(AuditLog.engagement_id == eid1)
    )

    # Second engagement : doit rester intégralement intact.
    eid2, schema2 = await _make_active("KEEP-ME", with_file=False)
    out_ref2 = await _insert_task_output(schema2, b"task-output-secret-2")

    assert (await client.post(f"/engagements/{eid1}/close", headers=lead_h)).status_code == 200
    resp = await client.post(f"/engagements/{eid1}/purge", headers=admin_h)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "purged"
    assert body["vault_refs_remaining"] == []
    assert body["vault_files_deleted"] >= 2  # autorisation + sortie de tâche

    session.expire_all()
    # Schéma par engagement et lignes métier publiques : 0 résidu.
    assert not await _schema_exists(session, schema1)
    assert await session.get(Engagement, eid1) is None
    assert await session.scalar(
        select(Authorization).where(Authorization.engagement_id == eid1)
    ) is None
    scope_left = await session.scalars(
        select(ScopeEntry).where(ScopeEntry.engagement_id == eid1)
    )
    assert scope_left.all() == []
    usage_left = await session.scalars(select(LLMUsage).where(LLMUsage.engagement_id == eid1))
    assert usage_left.all() == []
    # Fichiers coffre de l'engagement purgé : supprimés.
    assert not (tmp_path / f"{auth_ref1}.enc").exists()
    assert not (tmp_path / f"{out_ref1}.enc").exists()
    # Audit conservé (R7) et chaîne intacte ; événement engagement.purge présent.
    audit_after = await session.scalar(
        select(func.count()).select_from(AuditLog).where(AuditLog.engagement_id == eid1)
    )
    assert audit_after >= audit_before + 1
    purge_entry = await session.scalar(
        select(AuditLog).where(
            AuditLog.engagement_id == eid1, AuditLog.action == "engagement.purge"
        )
    )
    assert purge_entry is not None
    assert await verify_chain(session) is True
    # Engagement purgé introuvable, re-purge en 404.
    assert (await client.get(f"/engagements/{eid1}", headers=lead_h)).status_code == 404
    assert (await client.post(f"/engagements/{eid1}/purge", headers=admin_h)).status_code == 404

    # Isolation : le second engagement est intact (schéma, lignes, coffre).
    session.expire_all()
    assert await _schema_exists(session, schema2)
    assert await session.get(Engagement, eid2) is not None
    assert await session.scalar(
        select(Authorization).where(Authorization.engagement_id == eid2)
    ) is not None
    assert (await session.scalars(select(ScopeEntry).where(ScopeEntry.engagement_id == eid2))).all()
    assert filevault.load(out_ref2) == b"task-output-secret-2"

    await drop_engagement_schema(session, schema2)
    await session.commit()
