"""Tests for POST /auth/oidc/token-login (access-token to session exchange)."""

import jwt
import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.api.routes import oidc_token_login as mod

URL = "/api/v1/auth/oidc/token-login"
ISSUER = "https://idp.example.com/realms/test"


def _token(azp="kiri-slicer"):
    return jwt.encode({"azp": azp, "sub": "sub-1"}, "k" * 32, algorithm="HS256")


class FakeResponse:
    def __init__(self, status_code=200, data=None):
        self.status_code = status_code
        self._data = data or {}

    def json(self):
        return self._data

    def raise_for_status(self):
        return self


def fake_client_factory(userinfo_status=200, sub="sub-1"):
    class FakeClient:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def get(self, url, headers=None):
            if url.endswith("/.well-known/openid-configuration"):
                return FakeResponse(200, {"userinfo_endpoint": f"{ISSUER}/userinfo"})
            assert headers and headers["Authorization"].startswith("Bearer ")
            return FakeResponse(userinfo_status, {"sub": sub} if userinfo_status == 200 else {})

    return FakeClient


@pytest.fixture
async def seeded(async_client: AsyncClient, db_session: AsyncSession):
    from backend.app.models.oidc_provider import OIDCProvider, UserOIDCLink

    await async_client.post(
        "/api/v1/auth/setup",
        json={"auth_enabled": True, "admin_username": "tladmin", "admin_password": "AdminPass1!"},
    )
    admin = (
        await async_client.post("/api/v1/auth/login", json={"username": "tladmin", "password": "AdminPass1!"})
    ).json()["access_token"]
    created = await async_client.post(
        "/api/v1/users/",
        headers={"Authorization": f"Bearer {admin}"},
        json={"username": "socio", "password": "Password123!", "role": "user"},
    )
    assert created.status_code in (200, 201), created.text
    provider = OIDCProvider(name="KC", issuer_url=ISSUER, client_id="printbuddy", scopes="openid", is_enabled=True)
    provider.client_secret = "s"
    db_session.add(provider)
    await db_session.flush()
    db_session.add(UserOIDCLink(user_id=created.json()["id"], provider_id=provider.id, provider_user_id="sub-1"))
    await db_session.commit()
    return {"provider_id": provider.id, "user_id": created.json()["id"], "admin": admin}


def _body(seeded, token=None):
    return {"provider_id": seeded["provider_id"], "access_token": token or _token()}


@pytest.mark.asyncio
@pytest.mark.integration
async def test_disabled_by_default(async_client, seeded, monkeypatch):
    monkeypatch.delenv("OIDC_TOKEN_LOGIN_ENABLED", raising=False)
    assert (await async_client.post(URL, json=_body(seeded))).status_code == 404


@pytest.mark.asyncio
@pytest.mark.integration
async def test_linked_user_gets_working_session(async_client, seeded, monkeypatch):
    monkeypatch.setenv("OIDC_TOKEN_LOGIN_ENABLED", "true")
    monkeypatch.setattr(mod.httpx, "AsyncClient", fake_client_factory())
    resp = await async_client.post(URL, json=_body(seeded))
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    me = await async_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200 and me.json()["username"] == "socio"


@pytest.mark.asyncio
@pytest.mark.integration
async def test_unlinked_sub_rejected(async_client, seeded, monkeypatch):
    monkeypatch.setenv("OIDC_TOKEN_LOGIN_ENABLED", "true")
    monkeypatch.setattr(mod.httpx, "AsyncClient", fake_client_factory(sub="someone-else"))
    resp = await async_client.post(URL, json=_body(seeded))
    assert resp.status_code == 403 and resp.json()["detail"]["code"] == "oidc_not_linked"


@pytest.mark.asyncio
@pytest.mark.integration
async def test_provider_rejects_token(async_client, seeded, monkeypatch):
    monkeypatch.setenv("OIDC_TOKEN_LOGIN_ENABLED", "true")
    monkeypatch.setattr(mod.httpx, "AsyncClient", fake_client_factory(userinfo_status=401))
    resp = await async_client.post(URL, json=_body(seeded))
    assert resp.status_code == 401 and resp.json()["detail"]["code"] == "oidc_token_invalid"


@pytest.mark.asyncio
@pytest.mark.integration
async def test_client_allowlist(async_client, seeded, monkeypatch):
    monkeypatch.setenv("OIDC_TOKEN_LOGIN_ENABLED", "true")
    monkeypatch.setenv("OIDC_TOKEN_LOGIN_ALLOWED_CLIENTS", "kiri-slicer")
    monkeypatch.setattr(mod.httpx, "AsyncClient", fake_client_factory())
    ok = await async_client.post(URL, json=_body(seeded, _token("kiri-slicer")))
    assert ok.status_code == 200
    bad = await async_client.post(URL, json=_body(seeded, _token("other-client")))
    assert bad.status_code == 403 and bad.json()["detail"]["code"] == "oidc_client_not_allowed"


@pytest.mark.asyncio
@pytest.mark.integration
async def test_inactive_user_rejected(async_client, seeded, db_session, monkeypatch):
    from backend.app.models.user import User

    user = await db_session.get(User, seeded["user_id"])
    user.is_active = False
    await db_session.commit()
    monkeypatch.setenv("OIDC_TOKEN_LOGIN_ENABLED", "true")
    monkeypatch.setattr(mod.httpx, "AsyncClient", fake_client_factory())
    resp = await async_client.post(URL, json=_body(seeded))
    assert resp.status_code == 403 and resp.json()["detail"]["code"] == "user_inactive"


@pytest.mark.asyncio
@pytest.mark.integration
async def test_route_is_public(async_client, seeded, monkeypatch):
    """No Authorization header must reach the handler (not a blanket 401)."""
    monkeypatch.setenv("OIDC_TOKEN_LOGIN_ENABLED", "true")
    monkeypatch.setattr(mod.httpx, "AsyncClient", fake_client_factory(userinfo_status=401))
    resp = await async_client.post(URL, json=_body(seeded))
    assert resp.json()["detail"] != "Authentication required"
