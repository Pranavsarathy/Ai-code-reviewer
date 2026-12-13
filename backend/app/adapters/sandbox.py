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
        elif lang == "sql":
            runner = (
                "import sqlite3, sys\n"
                "conn = sqlite3.connect(':memory:')\n"
                "sql = open('query.sql', encoding='utf-8').read()\n"
                "for stmt in [s.strip() for s in sql.split(';') if s.strip()]:\n"
                "    cur = conn.execute(stmt)\n"
                "    if cur.description:\n"
                "        cols = [d[0] for d in cur.description]\n"
                "        print(' | '.join(cols))\n"
                "        for row in cur.fetchall():\n"
                "            print(' | '.join(str(x) for x in row))\n"
                "conn.commit()\n"
            )
            (tmp / "query.sql").write_text(req.code, encoding="utf-8")
            (tmp / "_sql_run.py").write_text(runner, encoding="utf-8")
            cmd = [sys.executable, "_sql_run.py"]
        elif lang in {"javascript", "typescript"}:
            node = shutil.which("node")
            if node:
                ext = "ts" if lang == "typescript" else "js"
                (tmp / f"main.{ext}").write_text(req.code, encoding="utf-8")
                cmd = (
                    [node, "--experimental-strip-types", f"main.{ext}"]
                    if lang == "typescript"
                    else [node, f"main.{ext}"]
                )
        elif lang in {"c", "cpp"}:
            compiler = shutil.which("g++" if lang == "cpp" else "gcc")
            if compiler:
                ext = "cpp" if lang == "cpp" else "c"
                out_bin = str(tmp / ("prog.exe" if sys.platform == "win32" else "prog"))
                (tmp / f"main.{ext}").write_text(req.code, encoding="utf-8")
                comp = subprocess.run(
                    [compiler, f"main.{ext}", "-o", out_bin],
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
                cmd = [out_bin]
        elif lang == "go":
            go_bin = shutil.which("go")
            if go_bin:
                (tmp / "main.go").write_text(req.code, encoding="utf-8")
                cmd = [go_bin, "run", "main.go"]
        elif lang == "php":
            php_bin = shutil.which("php")
            if php_bin:
                (tmp / "main.php").write_text(req.code, encoding="utf-8")
                cmd = [php_bin, "main.php"]
        elif lang == "ruby":
            rb_bin = shutil.which("ruby")
            if rb_bin:
                (tmp / "main.rb").write_text(req.code, encoding="utf-8")
                cmd = [rb_bin, "main.rb"]
        elif lang == "rust":
            rustc = shutil.which("rustc")
            if rustc:
                out_bin = str(tmp / ("prog.exe" if sys.platform == "win32" else "prog"))
                (tmp / "main.rs").write_text(req.code, encoding="utf-8")
                comp = subprocess.run(
                    [rustc, "main.rs", "-o", out_bin],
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
                cmd = [out_bin]
        elif lang == "shell":
            bash = shutil.which("bash") or shutil.which("sh")
            if bash:
                (tmp / "script.sh").write_text(req.code, encoding="utf-8")
                cmd = [bash, "script.sh"]
        elif lang == "java":
            import re

            javac = shutil.which("javac")
            java_bin = shutil.which("java")
            if javac and java_bin:
                m = re.search(r"\bpublic\s+class\s+(\w+)", req.code) or re.search(
                    r"\bclass\s+(\w+)", req.code
                )
                cls_name = m.group(1) if m else "Main"
                java_file = f"{cls_name}.java"
                (tmp / java_file).write_text(req.code, encoding="utf-8")
                comp = subprocess.run(
                    [javac, java_file],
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
                cmd = [java_bin, "-cp", tmpdir, cls_name]

        if cmd is None:
            return SandboxRunResult(
                passed=False,
                exit_code=-1,
                duration_ms=int((time.perf_counter() - start) * 1000),
                stdout="",
                stderr=(
                    f"Runtime/compiler for '{lang}' is not installed on this host. "
                    "Use 'Run Static Analysis' or 'Find Bugs & Fix Code' for full inspection."
                ),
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
