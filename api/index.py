import sys
from pathlib import Path

BACKEND_DIR = str(Path(__file__).resolve().parents[1] / "backend")
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.main import app as _fastapi_app  # noqa: E402


async def app(scope, receive, send):
    if scope["type"] in ("http", "websocket"):
        path = scope.get("path", "")
        if path == "/api":
            scope = {**scope, "path": "/"}
        elif path.startswith("/api/"):
            scope = {**scope, "path": path[4:]}
    await _fastapi_app(scope, receive, send)
