import asyncio
import uuid

from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import crypto
from app.models.tables import AuditLog, RefreshToken, User
from app.security import mfa, tokens
from app.security.audit import verify_chain
from app.security.passwords import hash_password


async def _make_user(session: AsyncSession, role: str = "analyst", password: str = "pw") -> User:
    user = User(
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        password_hash=hash_password(password),
        totp_secret=crypto.encrypt(mfa.new_secret().encode()),
        role=role,
    )
    session.add(user)
    await session.flush()
    await session.commit()
    return user


async def _login(client: AsyncClient, user: User, password: str = "pw") -> str:
    resp = await client.post("/auth/login", json={"email": user.email, "password": password})
    assert resp.status_code == 200
    return str(resp.json()["refresh_token"])


async def _audit_actions(session: AsyncSession) -> list[str]:
    await session.rollback()
    rows = (await session.scalars(select(AuditLog.action).order_by(AuditLog.id))).all()
    return list(rows)


async def _user_tokens(session: AsyncSession, user_id: uuid.UUID) -> list[RefreshToken]:
    await session.rollback()
    rows = (
        await session.scalars(
            select(RefreshToken)
            .where(RefreshToken.user_id == user_id)
            .order_by(RefreshToken.issued_at)
        )
    ).all()
    return list(rows)


async def test_rotation_then_reuse_detection_revokes_session(
    client: AsyncClient, session: AsyncSession
) -> None:
    user = await _make_user(session)
    first = await _login(client, user)

    rotated = await client.post("/auth/refresh", json={"refresh_token": first})
    assert rotated.status_code == 200
    second = str(rotated.json()["refresh_token"])
    assert second != first
    me = await client.get(
        "/auth/me", headers={"Authorization": f"Bearer {rotated.json()['access_token']}"}
    )
    assert me.status_code == 200

    reuse = await client.post("/auth/refresh", json={"refresh_token": first})
    assert reuse.status_code == 401

    after_reuse = await client.post("/auth/refresh", json={"refresh_token": second})
    assert after_reuse.status_code == 401

    actions = await _audit_actions(session)
    assert "user.refresh" in actions
    assert "user.refresh.reuse_detected" in actions
    assert await verify_chain(session) is True


async def test_logout_revokes_target_session_and_preserves_other_session(
    client: AsyncClient, session: AsyncSession
) -> None:
    user = await _make_user(session)
    first = await _login(client, user)
    second = await _login(client, user)

    logout = await client.post("/auth/logout", json={"refresh_token": first})
    assert logout.status_code == 200
    assert logout.json()["status"] == "logged_out"
    assert (await client.post("/auth/refresh", json={"refresh_token": first})).status_code == 401

    other = await client.post("/auth/refresh", json={"refresh_token": second})
    assert other.status_code == 200
    renewed = str(other.json()["refresh_token"])

    assert (await client.post("/auth/refresh", json={"refresh_token": renewed})).status_code == 200

    actions = await _audit_actions(session)
    assert "user.logout" in actions
    assert await verify_chain(session) is True


async def test_logout_is_idempotent_and_audited(client: AsyncClient, session: AsyncSession) -> None:
    user = await _make_user(session)
    refresh_token = await _login(client, user)

    logged_out = await client.post("/auth/logout", json={"refresh_token": refresh_token})
    assert logged_out.status_code == 200
    again = await client.post("/auth/logout", json={"refresh_token": refresh_token})
    assert again.status_code == 200
    assert again.json()["status"] == "logged_out"

    actions = await _audit_actions(session)
    assert actions.count("user.logout") == 2
    assert await verify_chain(session) is True


async def test_logout_with_previous_rotated_token_revokes_whole_session(
    client: AsyncClient, session: AsyncSession
) -> None:
    user = await _make_user(session)
    first = await _login(client, user)
    rotated = await client.post("/auth/refresh", json={"refresh_token": first})
    assert rotated.status_code == 200
    second = str(rotated.json()["refresh_token"])

    logout = await client.post("/auth/logout", json={"refresh_token": first})
    assert logout.status_code == 200
    assert (await client.post("/auth/refresh", json={"refresh_token": second})).status_code == 401


async def test_reuse_revocation_is_isolated_per_session(
    client: AsyncClient, session: AsyncSession
) -> None:
    user = await _make_user(session)
    first = await _login(client, user)
    second = await _login(client, user)

    rotated = await client.post("/auth/refresh", json={"refresh_token": first})
    assert rotated.status_code == 200
    first_rotated = str(rotated.json()["refresh_token"])

    assert (await client.post("/auth/refresh", json={"refresh_token": first})).status_code == 401
    assert (
        await client.post("/auth/refresh", json={"refresh_token": first_rotated})
    ).status_code == 401

    other = await client.post("/auth/refresh", json={"refresh_token": second})
    assert other.status_code == 200


async def test_concurrent_refresh_allows_one_and_revokes_session_on_reuse(
    client: AsyncClient, session: AsyncSession
) -> None:
    user = await _make_user(session)
    refresh_token = await _login(client, user)

    first, second = await asyncio.gather(
        client.post("/auth/refresh", json={"refresh_token": refresh_token}),
        client.post("/auth/refresh", json={"refresh_token": refresh_token}),
    )
    assert sorted([first.status_code, second.status_code]) == [200, 401]

    winner = first if first.status_code == 200 else second
    issued = str(winner.json()["refresh_token"])
    assert issued != refresh_token
    assert (await client.post("/auth/refresh", json={"refresh_token": issued})).status_code == 401

    rows = await _user_tokens(session, user.id)
    assert len(rows) == 2
    assert all(row.revoked_at is not None for row in rows)
    assert rows[0].used_at is not None

    actions = await _audit_actions(session)
    assert "user.refresh" in actions
    assert "user.refresh.reuse_detected" in actions
    assert await verify_chain(session) is True


async def test_unknown_and_malformed_refresh_tokens_rejected(
    client: AsyncClient, session: AsyncSession
) -> None:
    user = await _make_user(session)
    unknown = tokens.create_refresh(user.id, user.role)

    assert (await client.post("/auth/refresh", json={"refresh_token": unknown})).status_code == 401
    assert (
        await client.post("/auth/refresh", json={"refresh_token": "pas-un-jwt"})
    ).status_code == 401
    invalid_logout = await client.post("/auth/logout", json={"refresh_token": "pas-un-jwt"})
    assert invalid_logout.status_code == 401

    actions = await _audit_actions(session)
    assert "user.refresh.rejected" in actions
    assert await verify_chain(session) is True


async def test_unknown_signed_token_logout_is_accepted(
    client: AsyncClient, session: AsyncSession
) -> None:
    user = await _make_user(session)
    unknown = tokens.create_refresh(user.id, user.role)
    resp = await client.post("/auth/logout", json={"refresh_token": unknown})
    assert resp.status_code == 200


async def test_inactive_user_refresh_rejected_and_session_revoked(
    client: AsyncClient, session: AsyncSession
) -> None:
    user = await _make_user(session)
    user_id = user.id
    refresh_token = await _login(client, user)

    user.is_active = False
    session.add(user)
    await session.commit()

    resp = await client.post("/auth/refresh", json={"refresh_token": refresh_token})
    assert resp.status_code == 401

    rows = await _user_tokens(session, user_id)
    assert len(rows) == 1
    assert rows[0].revoked_at is not None
    actions = await _audit_actions(session)
    assert "user.refresh.rejected" in actions
    assert await verify_chain(session) is True
