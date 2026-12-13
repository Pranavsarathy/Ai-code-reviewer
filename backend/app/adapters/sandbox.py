import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field


class SandboxRunRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=200_000)
    tests: str = Field(..., min_length=1, max_length=200_000)
    timeout_seconds: int = Field(default=15, ge=1, le=20)


class SandboxRunResult(BaseModel):
    passed: bool
    exit_code: int
    duration_ms: int
    stdout: str
    stderr: str
    timed_out: bool = False
    isolation_mode: Literal["docker", "subprocess_restricted"]


class SandboxCodeRunRequest(BaseModel):
    language: str = Field(default="python", max_length=32)
    code: str = Field(..., min_length=1, max_length=200_000)
    stdin: str = Field(default="", max_length=50_000)
    timeout_seconds: int = Field(default=10, ge=1, le=20)


def _docker_available() -> bool:
    docker = shutil.which("docker")
    if not docker:
        return False
    try:
        proc = subprocess.run(
            [docker, "info"],
            capture_output=True,
            timeout=3,
            check=False,
        )
        return proc.returncode == 0
    except Exception:
        return False


def run_pytest_in_sandbox(req: SandboxRunRequest) -> SandboxRunResult:
    """Execute pytest in an isolated environment (Docker or restricted subprocess)."""
    start = time.perf_counter()
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        (tmp / "solution.py").write_text(req.code, encoding="utf-8")
        (tmp / "test_solution.py").write_text(req.tests, encoding="utf-8")

        if _docker_available():
            cmd = [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--read-only",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,size=64m",
                "--memory",
                "512m",
                "--cpus",
                "1",
                "--pids-limit",
                "64",
                "-v",
                f"{tmpdir}:/workspace:ro",
                "-w",
                "/workspace",
                "python:3.12-slim",
                "python",
                "-m",
                "pytest",
                "-q",
                "--tb=short",
            ]
            mode: Literal["docker", "subprocess_restricted"] = "docker"
        else:
            cmd = [
                sys.executable,
                "-m",
                "pytest",
                "-q",
                "--tb=short",
                "-o",
                "cache_dir=/tmp/pytest_cache",
                "test_solution.py",
            ]
            mode = "subprocess_restricted"

        import os

        safe_env = {
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "TEMP": tmpdir,
            "TMP": tmpdir,
        }
        if "SYSTEMROOT" in os.environ:
            safe_env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        try:
            proc = subprocess.run(
                cmd,
                cwd=tmpdir,
                env=safe_env if mode == "subprocess_restricted" else None,
                capture_output=True,
                text=True,
                timeout=req.timeout_seconds,
                check=False,
            )
            duration_ms = int((time.perf_counter() - start) * 1000)
            return SandboxRunResult(
                passed=proc.returncode == 0,
                exit_code=proc.returncode,
                duration_ms=duration_ms,
                stdout=proc.stdout[:16_000],
                stderr=proc.stderr[:16_000],
                timed_out=False,
                isolation_mode=mode,
            )
        except subprocess.TimeoutExpired as exc:
            duration_ms = int((time.perf_counter() - start) * 1000)
            return SandboxRunResult(
                passed=False,
                exit_code=-1,
                duration_ms=duration_ms,
                stdout=(exc.stdout or "")[:8000] if isinstance(exc.stdout, str) else "",
                stderr=f"Execution timed out after {req.timeout_seconds}s",
                timed_out=True,
                isolation_mode=mode,
            )


def run_code_in_sandbox(req: SandboxCodeRunRequest) -> SandboxRunResult:
    """Execute user code with stdin in an isolated temporary directory."""
    import os

    start = time.perf_counter()
    lang = req.language.strip().lower()
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        safe_env = {
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "TEMP": tmpdir,
            "TMP": tmpdir,
        }
        if "SYSTEMROOT" in os.environ:
            safe_env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]

        cmd: list[str] | None = None
        if lang == "python":
            (tmp / "main.py").write_text(req.code, encoding="utf-8")
            cmd = [sys.executable, "main.py"]
        elif lang == "javascript":
            node = shutil.which("node")
            if node:
                (tmp / "main.js").write_text(req.code, encoding="utf-8")
                cmd = [node, "main.js"]
        elif lang == "java":
            javac = shutil.which("javac")
            java_bin = shutil.which("java")
            if javac and java_bin:
                (tmp / "Main.java").write_text(req.code, encoding="utf-8")
                comp = subprocess.run(
                    [javac, "Main.java"],
                    cwd=tmpdir,
                    env=safe_env,
                    capture_output=True,
                    text=True,
                    timeout=req.timeout_seconds,
                    check=False,
                )
                if comp.returncode != 0:
                    return SandboxRunResult(
                        passed=False,
                        exit_code=comp.returncode,
                        duration_ms=int((time.perf_counter() - start) * 1000),
                        stdout=comp.stdout[:16_000],
                        stderr=comp.stderr[:16_000],
                        timed_out=False,
                        isolation_mode="subprocess_restricted",
                    )
                cmd = [java_bin, "-cp", tmpdir, "Main"]

        if cmd is None:
            return SandboxRunResult(
                passed=False,
                exit_code=-1,
                duration_ms=int((time.perf_counter() - start) * 1000),
                stdout="",
                stderr=f"Execution runtime for '{lang}' is not installed on this host.",
                timed_out=False,
                isolation_mode="subprocess_restricted",
            )

        try:
            proc = subprocess.run(
                cmd,
                cwd=tmpdir,
                env=safe_env,
                input=req.stdin,
                capture_output=True,
                text=True,
                timeout=req.timeout_seconds,
                check=False,
            )
            return SandboxRunResult(
                passed=proc.returncode == 0,
                exit_code=proc.returncode,
                duration_ms=int((time.perf_counter() - start) * 1000),
                stdout=proc.stdout[:16_000],
                stderr=proc.stderr[:16_000],
                timed_out=False,
                isolation_mode="subprocess_restricted",
            )
        except subprocess.TimeoutExpired:
            return SandboxRunResult(
                passed=False,
                exit_code=-1,
                duration_ms=int((time.perf_counter() - start) * 1000),
                stdout="",
                stderr=f"Execution timed out after {req.timeout_seconds}s",
                timed_out=True,
                isolation_mode="subprocess_restricted",
            )
