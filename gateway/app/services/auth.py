"""Registre serveur des refresh tokens : sessions, rotation, révocation, logout."""

from __future__ import annotations

import datetime as dt
import uuid
from dataclasses import dataclass

import jwt as jwtlib
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.tables import RefreshToken, User
from app.security import tokens


@dataclass(frozen=True)
class TokenPair:
    access_token: str
    refresh_token: str


@dataclass(frozen=True)
class RefreshOutcome:
    status: str
    user_id: uuid.UUID | None = None
    session_id: uuid.UUID | None = None
    pair: TokenPair | None = None
    revoked_count: int = 0


@dataclass(frozen=True)
class LogoutOutcome:
    status: str
    user_id: uuid.UUID | None = None
    session_id: uuid.UUID | None = None
    revoked_count: int = 0


def _parse_refresh_claims(
    token: str, *, verify_exp: bool = True
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID | None] | None:
    try:
        payload = tokens.decode(token, expected_type="refresh", verify_exp=verify_exp)
        jti = uuid.UUID(str(payload["jti"]))
        sub = uuid.UUID(str(payload["sub"]))
        raw_sid = payload.get("sid")
        sid = uuid.UUID(str(raw_sid)) if raw_sid is not None else None
    except (jwtlib.PyJWTError, KeyError, TypeError, ValueError):
        return None
    return jti, sub, sid


async def revoke_session(
    session: AsyncSession, session_id: uuid.UUID, *, now: dt.datetime | None = None
) -> int:
    """Révoque tous les refresh tokens encore actifs d'une session."""
    revoked_at = now or dt.datetime.now(dt.UTC)
    rows = (
        await session.scalars(
            select(RefreshToken).where(RefreshToken.session_id == session_id).with_for_update()
        )
    ).all()
    count = 0
    for row in rows:
        if row.revoked_at is None:
            row.revoked_at = revoked_at
            count += 1
    return count


async def start_session(session: AsyncSession, user: User) -> TokenPair:
    """Crée une session serveur et émet la première paire access/refresh."""
    now = dt.datetime.now(dt.UTC)
    session_id = uuid.uuid4()
    jti = uuid.uuid4()
    row = RefreshToken(
        jti=jti,
        session_id=session_id,
        user_id=user.id,
        issued_at=now,
        expires_at=now + dt.timedelta(seconds=settings.refresh_ttl_seconds),
    )
    session.add(row)
    await session.flush()
    return TokenPair(
        access_token=tokens.create_access(user.id, user.role),
        refresh_token=tokens.create_refresh(user.id, user.role, jti=jti, session_id=session_id),
    )


async def rotate_refresh_token(session: AsyncSession, raw_token: str) -> RefreshOutcome:
    """Fait tourner un refresh token, ou révoque la session en cas de réutilisation."""
    claims = _parse_refresh_claims(raw_token)
    if claims is None:
        return RefreshOutcome(status="invalid")
    jti, sub, sid = claims
    row = await session.scalar(
        select(RefreshToken).where(RefreshToken.jti == jti).with_for_update()
    )
    if row is None:
        return RefreshOutcome(status="unknown", user_id=sub)
    if row.user_id != sub or (sid is not None and sid != row.session_id):
        return RefreshOutcome(status="mismatch", user_id=row.user_id, session_id=row.session_id)

    now = dt.datetime.now(dt.UTC)
    if row.used_at is not None:
        revoked = await revoke_session(session, row.session_id, now=now)
        return RefreshOutcome(
            status="reuse_detected",
            user_id=row.user_id,
            session_id=row.session_id,
            revoked_count=revoked,
        )
    if row.revoked_at is not None:
        return RefreshOutcome(status="revoked", user_id=row.user_id, session_id=row.session_id)
    if row.expires_at <= now:
        return RefreshOutcome(status="expired", user_id=row.user_id, session_id=row.session_id)

    user = await session.get(User, row.user_id)
    if user is None or not user.is_active:
        revoked = await revoke_session(session, row.session_id, now=now)
        return RefreshOutcome(
            status="inactive",
            user_id=row.user_id,
            session_id=row.session_id,
            revoked_count=revoked,
        )

    row.used_at = now
    new_jti = uuid.uuid4()
    session.add(
        RefreshToken(
            jti=new_jti,
            session_id=row.session_id,
            user_id=user.id,
            issued_at=now,
            expires_at=now + dt.timedelta(seconds=settings.refresh_ttl_seconds),
        )
    )
    await session.flush()
    row.replaced_by = new_jti
    return RefreshOutcome(
        status="ok",
        user_id=user.id,
        session_id=row.session_id,
        pair=TokenPair(
            access_token=tokens.create_access(user.id, user.role),
            refresh_token=tokens.create_refresh(
                user.id, user.role, jti=new_jti, session_id=row.session_id
            ),
        ),
    )


async def logout_session(session: AsyncSession, raw_token: str) -> LogoutOutcome:
    """Révoque la session identifiée par le refresh token (même expiré)."""
    claims = _parse_refresh_claims(raw_token, verify_exp=False)
    if claims is None:
        return LogoutOutcome(status="invalid")
    jti, sub, sid = claims
    row = await session.scalar(
        select(RefreshToken).where(RefreshToken.jti == jti).with_for_update()
    )
    if row is None:
        return LogoutOutcome(status="unknown", user_id=sub)
    if row.user_id != sub or (sid is not None and sid != row.session_id):
        return LogoutOutcome(status="mismatch", user_id=row.user_id, session_id=row.session_id)
    count = await revoke_session(session, row.session_id)
    return LogoutOutcome(
        status="ok",
        user_id=row.user_id,
        session_id=row.session_id,
        revoked_count=count,
    )
