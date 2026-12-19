import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.tables import AuditLog, User
from app.security import tokens
from app.security.audit import verify_chain
from app.security.passwords import hash_password
from app.security.rbac import ROLE_ORDER, role_at_least

ROLES = ("viewer", "analyst", "lead", "admin")


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("required", ROLES)
def test_role_hierarchy_matrix(role: str, required: str) -> None:
    assert role_at_least(role, required) is (ROLE_ORDER[role] >= ROLE_ORDER[required])


def test_unknown_role_never_satisfies_requirement() -> None:
    assert role_at_least("unknown", "viewer") is False


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def _make_users(session: AsyncSession) -> tuple[dict[str, User], dict[str, str]]:
    users: dict[str, User] = {}
    bearer: dict[str, str] = {}
    for role in ROLES:
        user = User(
            email=f"rbac-{role}-{uuid.uuid4().hex[:8]}@example.com",
            password_hash=hash_password("pw"),
            totp_secret=b"\x00",
            role=role,
        )
        session.add(user)
        users[role] = user
    await session.flush()
    await session.commit()
    for role, user in users.items():
        bearer[role] = tokens.create_access(user.id, role)
    return users, bearer


async def _create_active_engagement(client: AsyncClient, token: str) -> str:
    created = await client.post(
        "/engagements",
        headers=_auth(token),
        json={"name": "RBAC matrix", "mode": "ctf"},
    )
    assert created.status_code == 201, created.text
    eid = created.json()["id"]
    auth = await client.post(
        f"/engagements/{eid}/authorization",
        headers=_auth(token),
        data={"source_kind": "program_url", "program_url": "https://example.test/rules"},
    )
    assert auth.status_code == 201, auth.text
    activated = await client.post(f"/engagements/{eid}/activate", headers=_auth(token))
    assert activated.status_code == 200, activated.text
    return str(eid)


async def test_role_matrix_and_denial_audit_on_existing_endpoints(
    client: AsyncClient, session: AsyncSession
) -> None:
    users, bearer = await _make_users(session)
    eid = await _create_active_engagement(client, bearer["lead"])

    cases = [
        (
            "GET",
            "/admin/audit",
            {"viewer": 403, "analyst": 403, "lead": 403, "admin": 200},
            "admin",
        ),
        (
            "POST",
            "/users",
            {"viewer": 403, "analyst": 403, "lead": 403, "admin": 201},
            "admin",
        ),
        (
            "POST",
            "/engagements",
            {"viewer": 403, "analyst": 403, "lead": 201, "admin": 201},
            "lead",
        ),
        (
            "POST",
            f"/engagements/{eid}/tasks/noop",
            {"viewer": 403, "analyst": 201, "lead": 201, "admin": 201},
            "analyst",
        ),
        (
            "GET",
            "/engagements",
            {"viewer": 200, "analyst": 200, "lead": 200, "admin": 200},
            None,
        ),
    ]

    expected_denials: list[tuple[str, str, str]] = []
    for method, path, expected_statuses, required_role in cases:
        for role in ROLES:
            if method == "POST" and path == "/users":
                body = {
                    "email": f"created-{role}-{uuid.uuid4().hex[:8]}@example.com",
                    "password": "pw",
                    "role": "viewer",
                }
            elif method == "POST" and path == "/engagements":
                body = {"name": f"RBAC {role}", "mode": "ctf"}
            elif method == "POST" and path.endswith("/tasks/noop"):
                body = {"command": "echo", "message": "rbac"}
            else:
                body = None
            resp = await client.request(method, path, headers=_auth(bearer[role]), json=body)
            assert resp.status_code == expected_statuses[role], (
                method,
                path,
                role,
                resp.text,
            )
            if expected_statuses[role] == 403:
                assert required_role is not None
                expected_denials.append((role, path, required_role))

    await session.rollback()
    entries = (
        await session.scalars(
            select(AuditLog).where(AuditLog.action == "rbac.denied").order_by(AuditLog.id.asc())
        )
    ).all()
    assert len(entries) == len(expected_denials)
    for entry, (role, path, required_role) in zip(entries, expected_denials, strict=True):
        assert entry.actor_id == users[role].id
        assert entry.target == path
        assert entry.params_json == {
            "method": "POST" if path != "/admin/audit" else "GET",
            "actual_role": role,
            "required_role": required_role,
        }
    assert await verify_chain(session) is True


async def test_unauthenticated_request_is_401_without_rbac_audit(
    client: AsyncClient, session: AsyncSession
) -> None:
    resp = await client.get("/admin/audit")
    assert resp.status_code == 401

    await session.rollback()
    entries = (
        await session.scalars(select(AuditLog).where(AuditLog.action == "rbac.denied"))
    ).all()
    assert entries == []
