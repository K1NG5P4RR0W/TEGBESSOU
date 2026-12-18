import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.tables import User
from app.security import tokens
from app.security.audit import append_audit
from app.security.passwords import hash_password
from app.services.audit import read_audit_log


async def _make_user(session: AsyncSession, role: str) -> User:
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


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def _seed_entries(session: AsyncSession) -> User:
    user = await _make_user(session, "admin")
    await append_audit(session, action="a1", actor_id=user.id)
    await append_audit(session, action="a2", actor_id=user.id, params={"k": "v"})
    await session.commit()
    return user


async def test_read_audit_log_verifies_and_paginates(session: AsyncSession) -> None:
    await _seed_entries(session)

    first = await read_audit_log(session, limit=1, offset=0)
    assert first.integrity.table_present is True
    assert first.integrity.chain_valid is True
    assert first.integrity.truncate_guard_enabled is True
    assert first.integrity.entries == 2
    assert first.integrity.ok is True
    assert [entry.action for entry in first.entries] == ["a1"]

    second = await read_audit_log(session, limit=1, offset=1)
    assert [entry.action for entry in second.entries] == ["a2"]
    assert second.entries[0].params_json == {"k": "v"}


async def test_read_audit_log_detects_altered_chain(session: AsyncSession) -> None:
    await _seed_entries(session)
    await session.execute(text("ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_mutate_trg"))
    await session.execute(
        text("UPDATE audit_log SET action='tampered' WHERE id=(SELECT min(id) FROM audit_log)")
    )
    await session.execute(text("ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_mutate_trg"))
    await session.commit()

    page = await read_audit_log(session)
    assert page.integrity.table_present is True
    assert page.integrity.chain_valid is False
    assert page.integrity.ok is False
    assert page.integrity.entries == 2


async def test_truncate_is_blocked_and_chain_preserved(session: AsyncSession) -> None:
    await _seed_entries(session)

    with pytest.raises(DBAPIError):
        await session.execute(text("TRUNCATE audit_log"))
        await session.commit()
    await session.rollback()

    page = await read_audit_log(session)
    assert page.integrity.chain_valid is True
    assert page.integrity.truncate_guard_enabled is True
    assert page.integrity.entries == 2


async def test_dropped_table_is_detected_and_recoverable_by_rollback(
    session: AsyncSession,
) -> None:
    await _seed_entries(session)

    try:
        await session.execute(text("DROP TABLE audit_log"))
        page = await read_audit_log(session)
        assert page.integrity.table_present is False
        assert page.integrity.chain_valid is False
        assert page.integrity.truncate_guard_enabled is False
        assert page.integrity.ok is False
        assert page.integrity.entries == 0
        assert page.entries == []
    finally:
        await session.rollback()

    restored = await read_audit_log(session)
    assert restored.integrity.table_present is True
    assert restored.integrity.chain_valid is True
    assert restored.integrity.entries == 2


async def test_disabled_truncate_guard_is_reported(session: AsyncSession) -> None:
    await _seed_entries(session)

    await session.execute(text("ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_truncate_trg"))
    try:
        page = await read_audit_log(session)
        assert page.integrity.truncate_guard_enabled is False
        assert page.integrity.chain_valid is True
        assert page.integrity.ok is False
    finally:
        await session.rollback()

    restored = await read_audit_log(session)
    assert restored.integrity.truncate_guard_enabled is True
    assert restored.integrity.ok is True


async def test_admin_audit_endpoint_is_read_only_and_admin_only(
    client: AsyncClient, session: AsyncSession
) -> None:
    admin = await _seed_entries(session)
    lead = await _make_user(session, "lead")
    admin_token = tokens.create_access(admin.id, "admin")
    lead_token = tokens.create_access(lead.id, "lead")

    unauthorized = await client.get("/admin/audit")
    assert unauthorized.status_code == 401
    forbidden = await client.get("/admin/audit", headers=_auth(lead_token))
    assert forbidden.status_code == 403

    resp = await client.get("/admin/audit?limit=1", headers=_auth(admin_token))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["integrity"] == {
        "ok": True,
        "table_present": True,
        "chain_valid": True,
        "truncate_guard_enabled": True,
        "entries": 2,
    }
    assert len(body["entries"]) == 1
    assert body["entries"][0]["action"] == "a1"
    assert body["entries"][0]["prev_hash"] == "0" * 64

    for method in ("post", "put", "patch", "delete"):
        write_resp = await getattr(client, method)(
            "/admin/audit", headers=_auth(admin_token)
        )
        assert write_resp.status_code == 405


async def test_admin_audit_endpoint_detects_alteration(
    client: AsyncClient, session: AsyncSession
) -> None:
    admin = await _seed_entries(session)
    await session.execute(text("ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_mutate_trg"))
    await session.execute(
        text("UPDATE audit_log SET action='tampered' WHERE id=(SELECT min(id) FROM audit_log)")
    )
    await session.execute(text("ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_mutate_trg"))
    await session.commit()

    token = tokens.create_access(admin.id, "admin")
    resp = await client.get("/admin/audit", headers=_auth(token))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["integrity"]["chain_valid"] is False
    assert body["integrity"]["ok"] is False
    assert body["integrity"]["entries"] == 2
    assert [entry["action"] for entry in body["entries"]] == ["tampered", "a2"]
