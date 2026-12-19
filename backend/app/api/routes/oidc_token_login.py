"""Log in with an access token already issued by a configured OIDC provider.

For single-page tools on another origin (a web slicer, a kiosk) that run their
own OIDC code+PKCE flow against the provider and need a Printbuddy session
without bouncing through the Printbuddy login page.

Disabled unless OIDC_TOKEN_LOGIN_ENABLED=true. Only users who already have a
UserOIDCLink for the provider can log in this way; nothing is created here.

OIDC_TOKEN_LOGIN_ALLOWED_CLIENTS (comma list, optional): accept only tokens
whose `azp` claim is one of these client ids.
"""

from __future__ import annotations

import logging
import os

import httpx
import jwt
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from backend.app.api.routes.mfa import _get_email_2fa_enabled, _user_to_response
from backend.app.core.auth import create_access_token, get_access_token_ttl
from backend.app.core.database import get_db
from backend.app.models.oidc_provider import OIDCProvider, UserOIDCLink
from backend.app.models.user import User
from backend.app.models.user_totp import UserTOTP
from backend.app.schemas.auth import LoginResponse

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/auth/oidc", tags=["authentication"])


class OIDCTokenLoginRequest(BaseModel):
    provider_id: int
    access_token: str = Field(..., min_length=20, max_length=8192)
    remember_me: bool = False


def _enabled() -> bool:
    return os.getenv("OIDC_TOKEN_LOGIN_ENABLED", "").strip().lower() in ("1", "true", "yes")


def _allowed_clients() -> set[str]:
    raw = os.getenv("OIDC_TOKEN_LOGIN_ALLOWED_CLIENTS", "")
    return {c.strip() for c in raw.split(",") if c.strip()}


def _deny(code: str, http_status: int = status.HTTP_401_UNAUTHORIZED) -> HTTPException:
    return HTTPException(status_code=http_status, detail={"code": code})


@router.post("/token-login", response_model=LoginResponse)
async def oidc_token_login(
    body: OIDCTokenLoginRequest,
    db: AsyncSession = Depends(get_db, scope="function"),
) -> LoginResponse:
    if not _enabled():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")

    provider = (
        await db.execute(
            select(OIDCProvider).where(OIDCProvider.id == body.provider_id).where(OIDCProvider.is_enabled.is_(True))
        )
    ).scalar_one_or_none()
    if not provider:
        raise _deny("oidc_provider_unavailable", status.HTTP_404_NOT_FOUND)

    allowed = _allowed_clients()
    if allowed:
        try:
            claims = jwt.decode(body.access_token, options={"verify_signature": False})
        except jwt.PyJWTError:
            raise _deny("oidc_token_invalid")
        if claims.get("azp") not in allowed:
            raise _deny("oidc_client_not_allowed", status.HTTP_403_FORBIDDEN)

    discovery_url = f"{provider.issuer_url.rstrip('/')}/.well-known/openid-configuration"
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            discovery = (await client.get(discovery_url)).raise_for_status().json()
            userinfo_url = discovery.get("userinfo_endpoint")
            if not userinfo_url or not userinfo_url.startswith(("https://", "http://")):
                raise ValueError("missing userinfo_endpoint")
            resp = await client.get(userinfo_url, headers={"Authorization": f"Bearer {body.access_token}"})
    except Exception as exc:
        logger.error("OIDC token-login discovery/userinfo failed for provider %d: %s", provider.id, exc)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail={"code": "oidc_provider_error"})

    if resp.status_code != 200:
        raise _deny("oidc_token_invalid")
    sub = resp.json().get("sub")
    if not sub:
        raise _deny("oidc_token_invalid")

    link = (
        await db.execute(
            select(UserOIDCLink)
            .where(UserOIDCLink.provider_id == provider.id)
            .where(UserOIDCLink.provider_user_id == str(sub))
        )
    ).scalar_one_or_none()
    if not link:
        raise _deny("oidc_not_linked", status.HTTP_403_FORBIDDEN)

    user = (
        await db.execute(select(User).where(User.id == link.user_id).options(selectinload(User.groups)))
    ).scalar_one_or_none()
    if not user or not user.is_active:
        raise _deny("user_inactive", status.HTTP_403_FORBIDDEN)

    totp = (await db.execute(select(UserTOTP).where(UserTOTP.user_id == user.id))).scalar_one_or_none()
    if (totp is not None and totp.is_enabled) or await _get_email_2fa_enabled(db, user.id):
        raise _deny("two_factor_required", status.HTTP_403_FORBIDDEN)

    access_token = create_access_token(
        data={"sub": user.username},
        expires_delta=await get_access_token_ttl(db, body.remember_me),
    )
    return LoginResponse(
        access_token=access_token,
        token_type="bearer",
        user=_user_to_response(user),
        requires_2fa=False,
    )
