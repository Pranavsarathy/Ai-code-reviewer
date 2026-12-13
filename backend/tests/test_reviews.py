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


def test_real_python_analysis_with_ruff_and_bandit(db_session: AsyncSession) -> None:
    client = TestClient(app)
    client.post(
        "/auth/register",
        json={"email": "reviewer@example.com", "password": "Password123!"},
    )
    token = client.post(
        "/auth/login",
        json={"email": "reviewer@example.com", "password": "Password123!"},
    ).json()["access_token"]

    sample_code = (
        "import os\n"
        "import subprocess\n\n"
        "def run_cmd(user_input: str) -> None:\n"
        "    subprocess.run(user_input, shell=True)\n"
    )

    res = client.post(
        "/reviews",
        headers={"Authorization": f"Bearer {token}"},
        json={"filename": "sample.py", "language": "python", "code": sample_code},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["language"] == "python"
    assert body["total_findings"] >= 2

    sources = {f["source"] for f in body["findings"]}
    assert "ruff" in sources
    assert "bandit" in sources
    assert all(f["confidence"] == "tool_confirmed" for f in body["findings"])
    assert any(f["category"] == "security" and f["cwe"] for f in body["findings"])


def test_java_c_cpp_syntax_and_bug_detection(db_session: AsyncSession) -> None:
    client = TestClient(app)
    token = client.post("/auth/guest").json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    java_code = (
        "public class Main {\n"
        "    public static void main(String[] args) {\n"
        "        int x = 10 / 0\n"
        "    }\n"
        "}\n"
    )
    j_res = client.post(
        "/reviews",
        headers=headers,
        json={"filename": "Main.java", "language": "java", "code": java_code},
    )
    assert j_res.status_code == 200
    assert j_res.json()["total_findings"] >= 2

    c_code = '#include <stdio.h>\nint main() {\n    char buf[8];\n    gets(buf);\n    return 0;\n}\n'
    c_res = client.post(
        "/reviews",
        headers=headers,
        json={"filename": "main.c", "language": "c", "code": c_code},
    )
    assert c_res.status_code == 200
    assert any(f["cwe"] == "CWE-242" for f in c_res.json()["findings"])

    cpp_code = "#include <iostream>\nint main() {\n    int a = 5 / 0;\n    return 0;\n"
    cpp_res = client.post(
        "/reviews",
        headers=headers,
        json={"filename": "main.cpp", "language": "cpp", "code": cpp_code},
    )
    assert cpp_res.status_code == 200
    assert cpp_res.json()["total_findings"] >= 2
