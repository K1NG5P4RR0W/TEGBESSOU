"""Tests P0.1 — rate limiter câblé sur les enqueue (§12.3, décision R4).

La vraie chaîne est testée : endpoint -> `app.security.ratelimit.allow`
(script Lua exécuté par fakeredis[lua]) -> 429 + audit, isolation par
engagement, et fail-open journalisé si Redis est indisponible.
"""

import uuid

import pytest
from httpx import AsyncClient, Response
from redis.exceptions import RedisError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import tasks as tasks_module
from app.models.tables import User
from app.security import ratelimit, tokens
from app.security.audit import verify_chain
from app.security.passwords import hash_password


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def _lead_token(session: AsyncSession) -> str:
    user = User(
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        password_hash=hash_password("pw"),
        totp_secret=b"\x00",
        role="lead",
    )
    session.add(user)
    await session.flush()
    await session.commit()
    return tokens.create_access(user.id, "lead")


async def _create_active_engagement(client: AsyncClient, token: str, name: str) -> str:
    resp = await client.post(
        "/engagements", headers=_auth(token), json={"name": name, "mode": "ctf"}
    )
    eid = resp.json()["id"]
    await client.post(
        f"/engagements/{eid}/authorization",
        headers=_auth(token),
        data={"source_kind": "program_url", "program_url": "https://p/rules"},
    )
    act = await client.post(f"/engagements/{eid}/activate", headers=_auth(token))
    assert act.status_code == 200, act.text
    return str(eid)


async def _noop(client: AsyncClient, token: str, eid: str) -> Response:
    return await client.post(
        f"/engagements/{eid}/tasks/noop", headers=_auth(token), json={"command": "echo"}
    )


@pytest.fixture
def tiny_bucket(monkeypatch: pytest.MonkeyPatch) -> None:
    """Seau déterministe : capacité 2, aucun remplissage pendant le test."""
    monkeypatch.setattr(tasks_module, "RATE_LIMIT_RATE", 0.0)
    monkeypatch.setattr(tasks_module, "RATE_LIMIT_CAPACITY", 2.0)


async def test_enqueue_rate_limited_returns_429_and_audits(
    client: AsyncClient, session: AsyncSession, tiny_bucket: None
) -> None:
    token = await _lead_token(session)
    eid = await _create_active_engagement(client, token, "rl-429")

    assert (await _noop(client, token, eid)).status_code == 201
    assert (await _noop(client, token, eid)).status_code == 201

    denied = await _noop(client, token, eid)
    assert denied.status_code == 429, denied.text

    rows = (
        await session.execute(text("SELECT action FROM audit_log WHERE action LIKE 'ratelimit%'"))
    ).scalars().all()
    assert "ratelimit.denied" in rows
    # la chaîne d'audit reste intègre après le refus
    assert await verify_chain(session) is True


async def test_buckets_are_isolated_between_engagements(
    client: AsyncClient, session: AsyncSession, tiny_bucket: None
) -> None:
    token = await _lead_token(session)
    eid_a = await _create_active_engagement(client, token, "rl-a")
    eid_b = await _create_active_engagement(client, token, "rl-b")

    assert (await _noop(client, token, eid_a)).status_code == 201
    assert (await _noop(client, token, eid_a)).status_code == 201
    # le seau de A est vide : refus
    assert (await _noop(client, token, eid_a)).status_code == 429
    # B possède son propre seau : passe
    assert (await _noop(client, token, eid_b)).status_code == 201


async def test_enqueue_fails_open_when_redis_unavailable(
    client: AsyncClient,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = await _lead_token(session)
    eid = await _create_active_engagement(client, token, "rl-failopen")

    async def _down(*args: object, **kwargs: object) -> bool:
        raise RedisError("redis indisponible")

    monkeypatch.setattr(ratelimit, "allow", _down)

    resp = await _noop(client, token, eid)
    # R4 : fail-open — l'enqueue passe malgré l'indisponibilité
    assert resp.status_code == 201, resp.text

    rows = (
        await session.execute(text("SELECT action FROM audit_log WHERE action LIKE 'ratelimit%'"))
    ).scalars().all()
    assert "ratelimit.unavailable" in rows
    assert "ratelimit.denied" not in rows
