from collections.abc import AsyncGenerator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.rate_limit import rate_limiter
from app.db.session import Base, get_db
from app.main import app

TEST_DB_URL = "sqlite+aiosqlite:///:memory:"


@pytest.fixture
async def db_session() -> AsyncGenerator[AsyncSession, None]:
    engine = create_async_engine(TEST_DB_URL)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async def override_get_db() -> AsyncGenerator[AsyncSession, None]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    rate_limiter.reset()
    async with session_factory() as session:
        yield session

    app.dependency_overrides.clear()
    await engine.dispose()


def test_register_login_refresh_and_me(db_session: AsyncSession) -> None:
    client = TestClient(app)

    res = client.post(
        "/auth/register",
        json={"email": "alice@example.com", "password": "StrongPassword123!", "full_name": "Alice"},
    )
    assert res.status_code == 201
    assert res.json()["email"] == "alice@example.com"

    login_res = client.post(
        "/auth/login",
        json={"email": "alice@example.com", "password": "StrongPassword123!"},
    )
    assert login_res.status_code == 200
    tokens = login_res.json()

    me_res = client.get("/auth/me", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert me_res.status_code == 200
    assert me_res.json()["email"] == "alice@example.com"

    # Refresh token rotation
    ref_res = client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert ref_res.status_code == 200
    new_tokens = ref_res.json()
    assert new_tokens["refresh_token"] != tokens["refresh_token"]

    # Reusing old refresh token must fail
    reuse_res = client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert reuse_res.status_code == 401


def test_account_lockout_after_failed_logins(db_session: AsyncSession) -> None:
    client = TestClient(app)
    client.post(
        "/auth/register",
        json={"email": "bob@example.com", "password": "ValidPassword123!"},
    )

    for _ in range(5):
        r = client.post(
            "/auth/login",
            json={"email": "bob@example.com", "password": "WrongPassword"},
        )
        assert r.status_code == 401

    locked = client.post(
        "/auth/login",
        json={"email": "bob@example.com", "password": "ValidPassword123!"},
    )
    assert locked.status_code == 423


def test_login_rate_limiting(db_session: AsyncSession) -> None:
    client = TestClient(app)
    for _ in range(10):
        r = client.post(
            "/auth/login",
            json={"email": "nobody@example.com", "password": "password123"},
        )
        assert r.status_code == 401

    limited = client.post(
        "/auth/login",
        json={"email": "nobody@example.com", "password": "password123"},
    )
    assert limited.status_code == 429


def test_cross_user_project_access_denied(db_session: AsyncSession) -> None:
    client = TestClient(app)

    client.post("/auth/register", json={"email": "u1@example.com", "password": "Password123!"})
    client.post("/auth/register", json={"email": "u2@example.com", "password": "Password123!"})

    t1 = client.post(
        "/auth/login", json={"email": "u1@example.com", "password": "Password123!"}
    ).json()["access_token"]
    t2 = client.post(
        "/auth/login", json={"email": "u2@example.com", "password": "Password123!"}
    ).json()["access_token"]

    proj = client.post(
        "/projects",
        headers={"Authorization": f"Bearer {t1}"},
        json={"name": "Secret Repo", "default_language": "python"},
    )
    assert proj.status_code == 201
    proj_id = proj.json()["id"]

    # User 2 cannot read, update, or delete User 1's project
    r_get = client.get(f"/projects/{proj_id}", headers={"Authorization": f"Bearer {t2}"})
    assert r_get.status_code == 404
    assert (
        client.patch(
            f"/projects/{proj_id}",
            headers={"Authorization": f"Bearer {t2}"},
            json={"name": "Hacked"},
        ).status_code
        == 404
    )
    assert (
        client.delete(f"/projects/{proj_id}", headers={"Authorization": f"Bearer {t2}"}).status_code
        == 404
    )
