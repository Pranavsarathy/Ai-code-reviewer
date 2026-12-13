from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app


def _guest_token(client: TestClient) -> str:
    res = client.post("/auth/guest")
    assert res.status_code == 200
    return str(res.json()["access_token"])


def test_sandbox_runs_passing_pytest() -> None:
    client = TestClient(app)
    token = _guest_token(client)

    res = client.post(
        "/sandbox/run-tests",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "code": "def add(a: int, b: int) -> int:\n    return a + b\n",
            "tests": "from solution import add\n\ndef test_add():\n    assert add(2, 3) == 5\n",
            "timeout_seconds": 10,
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body["passed"] is True
    assert body["exit_code"] == 0
    assert body["timed_out"] is False


def test_sandbox_enforces_timeout() -> None:
    client = TestClient(app)
    token = _guest_token(client)

    res = client.post(
        "/sandbox/run-tests",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "code": "import time\ndef hang():\n    time.sleep(5)\n",
            "tests": "from solution import hang\n\ndef test_hang():\n    hang()\n",
            "timeout_seconds": 1,
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body["passed"] is False
    assert body["timed_out"] is True


def test_sandbox_strips_secrets_from_env() -> None:
    client = TestClient(app)
    token = _guest_token(client)

    res = client.post(
        "/sandbox/run-tests",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "code": "import os\ndef get_secret():\n    return os.environ.get('SECRET_KEY')\n",
            "tests": (
                "from solution import get_secret\n\n"
                "def test_no_secret():\n    assert get_secret() is None\n"
            ),
            "timeout_seconds": 10,
        },
    )
    assert res.status_code == 200
    assert res.json()["passed"] is True


def test_sandbox_runs_code_with_stdin() -> None:
    client = TestClient(app)
    token = _guest_token(client)

    res = client.post(
        "/sandbox/run-code",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "language": "python",
            "code": "name = input()\nprint(f'Hello, {name}!')\n",
            "stdin": "Sentinel\n",
            "timeout_seconds": 10,
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body["passed"] is True
    assert "Hello, Sentinel!" in body["stdout"]


def test_api_server_never_uses_eval_or_exec() -> None:
    import ast

    app_dir = Path(__file__).resolve().parents[1] / "app"
    for py_file in app_dir.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in {"eval", "exec"}, (
                    f"Forbidden {node.func.id}() in {py_file}"
                )
