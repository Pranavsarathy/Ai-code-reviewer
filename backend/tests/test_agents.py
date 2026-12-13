from fastapi.testclient import TestClient

from app.main import app


def _guest_token(client: TestClient) -> str:
    res = client.post("/auth/guest")
    assert res.status_code == 200
    return str(res.json()["access_token"])


def test_agent_routing_and_chat() -> None:
    client = TestClient(app)
    token = _guest_token(client)
    headers = {"Authorization": f"Bearer {token}"}

    status_res = client.get("/agents/status", headers=headers)
    assert status_res.status_code == 200
    assert len(status_res.json()["agents"]) == 8

    code = "def div(a: int) -> float:\n    return a / 0\n"
    review = client.post(
        "/reviews",
        headers=headers,
        json={"filename": "calc.py", "language": "python", "code": code},
    ).json()
    assert review["total_findings"] >= 1
    finding = review["findings"][0]

    chat_res = client.post(
        "/agents/chat",
        headers=headers,
        json={
            "question": "Why is this bug happening?",
            "language": "python",
            "filename": "calc.py",
            "code": code,
            "finding": finding,
        },
    )
    assert chat_res.status_code == 200
    body = chat_res.json()
    assert body["line_reference"] == f"calc.py:{finding['line_start']}"
    assert len(body["answer"].strip()) > 0


def test_validate_fix_endpoint() -> None:
    client = TestClient(app)
    token = _guest_token(client)
    headers = {"Authorization": f"Bearer {token}"}

    bad = "def div(a: int) -> float:\n    return a / 0\n"
    good = "def div(a: int, b: int) -> float:\n    return a / b\n"

    res = client.post(
        "/agents/validate-fix",
        headers=headers,
        json={
            "filename": "calc.py",
            "language": "python",
            "original_code": bad,
            "fixed_code": good,
        },
    )
    assert res.status_code == 200
    assert res.json()["valid"] is True
    assert res.json()["remaining_findings"] == 0
