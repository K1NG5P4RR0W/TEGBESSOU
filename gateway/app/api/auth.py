"""Endpoints d'authentification."""

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, EmailStr
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser, get_current_user, get_session
from app.core import crypto
from app.core.config import settings
from app.models.tables import User
from app.security import mfa
from app.security.audit import append_audit
from app.security.passwords import verify_password
from app.services import auth as auth_service

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginIn(BaseModel):
    email: EmailStr
    password: str
    totp: str | None = None


class TokenOut(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"  # noqa: S105


class RefreshIn(BaseModel):
    refresh_token: str


class LogoutIn(BaseModel):
    refresh_token: str


class LogoutOut(BaseModel):
    status: str


class MeOut(BaseModel):
    id: str
    role: str


@router.post("/login")
async def login(body: LoginIn, session: AsyncSession = Depends(get_session)) -> TokenOut:
    user = await session.scalar(select(User).where(User.email == body.email))
    if user is None or not user.is_active or not verify_password(user.password_hash, body.password):
        await append_audit(session, action="user.login.failed", target=body.email)
        await session.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="identifiants invalides"
        )
    if settings.require_mfa:
        secret = crypto.decrypt(user.totp_secret).decode()
        if body.totp is None or not mfa.verify(secret, body.totp):
            await append_audit(
                session, action="user.login.mfa_failed", actor_id=user.id, target=user.email
            )
            await session.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="MFA invalide")
    pair = await auth_service.start_session(session, user)
    await append_audit(session, action="user.login", actor_id=user.id, target=user.email)
    await session.commit()
    return TokenOut(
        access_token=pair.access_token,
        refresh_token=pair.refresh_token,
    )


@router.post("/refresh")
async def refresh(body: RefreshIn, session: AsyncSession = Depends(get_session)) -> TokenOut:
    outcome = await auth_service.rotate_refresh_token(session, body.refresh_token)
    if outcome.status == "ok" and outcome.pair is not None:
        await append_audit(
            session,
            action="user.refresh",
            actor_id=outcome.user_id,
            target=str(outcome.session_id) if outcome.session_id is not None else None,
            params={"session_id": str(outcome.session_id)},
        )
        await session.commit()
        return TokenOut(
            access_token=outcome.pair.access_token,
            refresh_token=outcome.pair.refresh_token,
        )
    if outcome.status == "reuse_detected":
        await append_audit(
            session,
            action="user.refresh.reuse_detected",
            actor_id=outcome.user_id,
            target=str(outcome.session_id) if outcome.session_id is not None else None,
            params={"session_id": str(outcome.session_id), "revoked_tokens": outcome.revoked_count},
        )
        await session.commit()
    elif outcome.status != "invalid":
        await append_audit(
            session,
            action="user.refresh.rejected",
            actor_id=outcome.user_id,
            target=str(outcome.session_id) if outcome.session_id is not None else None,
            params={"reason": outcome.status, "revoked_tokens": outcome.revoked_count},
        )
        await session.commit()
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="refresh invalide")


@router.post("/logout")
async def logout(body: LogoutIn, session: AsyncSession = Depends(get_session)) -> LogoutOut:
    outcome = await auth_service.logout_session(session, body.refresh_token)
    if outcome.status == "invalid":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="refresh invalide")
    if outcome.status == "mismatch":
        await append_audit(
            session,
            action="user.logout.rejected",
            actor_id=outcome.user_id,
            target=str(outcome.session_id) if outcome.session_id is not None else None,
        )
        await session.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="refresh invalide")
    await append_audit(
        session,
        action="user.logout",
        actor_id=outcome.user_id,
        target=str(outcome.session_id) if outcome.session_id is not None else None,
        params={
            "session_id": (str(outcome.session_id) if outcome.session_id is not None else None),
            "revoked_tokens": outcome.revoked_count,
        },
    )
    await session.commit()
    return LogoutOut(status="logged_out")


@router.get("/me")
async def me(user: CurrentUser = Depends(get_current_user)) -> MeOut:
    return MeOut(id=str(user.id), role=user.role)
