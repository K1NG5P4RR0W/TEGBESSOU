"""Dépendances FastAPI : session DB, utilisateur courant, contrôle de rôle."""

import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass

import jwt as jwtlib
from arq.connections import ArqRedis
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.security import tokens
from app.security.audit import append_audit
from app.security.rbac import role_at_least

_bearer = HTTPBearer(auto_error=False)


@dataclass
class CurrentUser:
    id: uuid.UUID
    role: str


async def get_session(request: Request) -> AsyncIterator[AsyncSession]:
    maker = request.app.state.sessionmaker
    async with maker() as session:
        yield session


async def get_arq_pool(request: Request) -> ArqRedis:
    pool: ArqRedis = request.app.state.arq_pool
    return pool


async def get_current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> CurrentUser:
    if creds is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="jeton manquant")
    try:
        payload = tokens.decode(creds.credentials, expected_type="access")
    except jwtlib.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="jeton invalide"
        ) from exc
    return CurrentUser(id=uuid.UUID(payload["sub"]), role=str(payload["role"]))


def require_role(min_role: str) -> Callable[..., Awaitable[CurrentUser]]:
    async def dependency(
        request: Request,
        user: CurrentUser = Depends(get_current_user),
        session: AsyncSession = Depends(get_session),
    ) -> CurrentUser:
        if not role_at_least(user.role, min_role):
            await append_audit(
                session,
                action="rbac.denied",
                actor_id=user.id,
                target=request.url.path,
                params={
                    "method": request.method,
                    "actual_role": user.role,
                    "required_role": min_role,
                },
            )
            await session.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail="privilèges insuffisants"
            )
        return user

    return dependency
