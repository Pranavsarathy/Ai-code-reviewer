import ast
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from app.schemas.finding import CategoryLevel, SeverityLevel, UnifiedFinding

_EXT_TO_LANG = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".go": "go",
    ".php": "php",
    ".cs": "csharp",
    ".kt": "kotlin",
    ".rs": "rust",
    ".rb": "ruby",
    ".swift": "swift",
    ".dart": "dart",
    ".sql": "sql",
    ".html": "html",
    ".css": "css",
    ".sh": "shell",
}


def detect_language(filename: str, explicit: str | None = None) -> str:
    if explicit and explicit.strip():
        return explicit.strip().lower()
    ext = Path(filename).suffix.lower()
    return _EXT_TO_LANG.get(ext, "python")


def compute_fingerprint(rule_id: str, file: str, snippet: str) -> str:
    normalized = " ".join(snippet.split())
    raw = f"{rule_id}:{file}:{normalized}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _extract_snippet(lines: list[str], start: int, end: int) -> str:
    s = max(0, start - 1)
    e = min(len(lines), end)
    return "\n".join(lines[s:e])


def _venv_tool(name: str) -> list[str] | None:
    candidate = Path(sys.executable).parent / (f"{name}.exe" if sys.platform == "win32" else name)
    if candidate.exists():
        return [str(candidate)]
    which = shutil.which(name)
    if which:
        return [which]
    return None


def run_ruff(code: str, filename: str) -> tuple[list[UnifiedFinding], str | None]:
    lines = code.splitlines()
    findings: list[UnifiedFinding] = []
    tool = _venv_tool("ruff")
    cmd = [*tool] if tool else [sys.executable, "-m", "ruff"]
    with tempfile.TemporaryDirectory() as tmpdir:
        target = Path(tmpdir) / Path(filename).name
        target.write_text(code, encoding="utf-8")
        try:
            proc = subprocess.run(
                [*cmd, "check", "--output-format", "json", str(target)],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except OSError as exc:
            return findings, f"ruff unavailable: {exc}"
        if proc.returncode not in (0, 1) and not proc.stdout.strip():
            return findings, f"ruff exited with code {proc.returncode}: {proc.stderr.strip()[:200]}"
        if not proc.stdout.strip():
            return findings, None
        try:
            items = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return findings, "ruff returned invalid JSON output"

        for item in items:
            loc = item.get("location", {})
            end_loc = item.get("end_location", loc)
            line_start = max(1, int(loc.get("row", 1)))
            line_end = max(line_start, int(end_loc.get("row", line_start)))
            rule_id = str(item.get("code") or "RUFF")
            category: CategoryLevel = (
                "unused" if rule_id.startswith(("F401", "F841")) else "quality"
            )
            snippet = _extract_snippet(lines, line_start, line_end)
            findings.append(
                UnifiedFinding(
                    source="ruff",
                    category=category,
                    severity="medium",
                    confidence="tool_confirmed",
                    cwe=None,
                    file=filename,
                    line_start=line_start,
                    line_end=line_end,
                    fingerprint=compute_fingerprint(rule_id, filename, snippet),
                    explanation=f"[{rule_id}] {item.get('message', '')}",
                )
            )
    return findings, None


def _bandit_severity(val: str) -> SeverityLevel:
    mapping: dict[str, SeverityLevel] = {
        "HIGH": "high",
        "MEDIUM": "medium",
        "LOW": "low",
    }
    return mapping.get(val.upper(), "info")


def run_bandit(code: str, filename: str) -> tuple[list[UnifiedFinding], str | None]:
    lines = code.splitlines()
    findings: list[UnifiedFinding] = []
    tool = _venv_tool("bandit")
    cmd = [*tool] if tool else [sys.executable, "-m", "bandit"]
    with tempfile.TemporaryDirectory() as tmpdir:
        target = Path(tmpdir) / Path(filename).name
        target.write_text(code, encoding="utf-8")
        try:
            proc = subprocess.run(
                [*cmd, "-f", "json", "-q", str(target)],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except OSError as exc:
            return findings, f"bandit unavailable: {exc}"
        if proc.returncode not in (0, 1) and not proc.stdout.strip():
            return findings, f"bandit exited with code {proc.returncode}: {proc.stderr.strip()[:200]}"
        if not proc.stdout.strip():
            return findings, None
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return findings, "bandit returned invalid JSON output"

        for item in data.get("results", []):
            line_start = max(1, int(item.get("line_number", 1)))
            line_end = max(line_start, int(item.get("end_col_offset", line_start) and line_start))
            rule_id = str(item.get("test_id") or "BANDIT")
            cwe_obj = item.get("issue_cwe") or {}
            cwe_id = (
                f"CWE-{cwe_obj['id']}"
                if isinstance(cwe_obj, dict) and cwe_obj.get("id")
                else None
            )
            snippet = _extract_snippet(lines, line_start, line_end)
            findings.append(
                UnifiedFinding(
                    source="bandit",
                    category="security",
                    severity=_bandit_severity(str(item.get("issue_severity", "MEDIUM"))),
                    confidence="tool_confirmed",
                    cwe=cwe_id,
                    file=filename,
                    line_start=line_start,
                    line_end=line_end,
                    fingerprint=compute_fingerprint(rule_id, filename, snippet),
                    explanation=f"[{rule_id}] {item.get('issue_text', '')}",
                )
            )
    return findings, None


_JAVA_SECURITY_RULES: list[tuple[str, re.Pattern[str], str, SeverityLevel, str]] = [
    (
        "JAVA-SEC-001",
        re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\("),
        "CWE-78",
        "high",
        "Potential OS command injection via Runtime.getRuntime().exec().",
    ),
    (
        "JAVA-SEC-002",
        re.compile(r"\bStatement\b.*\.execute(Query|Update)?\s*\("),
        "CWE-89",
        "high",
        "Potential SQL injection: prefer PreparedStatement with parameterized queries.",
    ),
    (
        "JAVA-SEC-003",
        re.compile(r'(password|secret|api_key)\s*=\s*"[^"]+"', re.IGNORECASE),
        "CWE-798",
        "high",
        "Hardcoded credential or secret literal detected.",
    ),
]

_C_CPP_SECURITY_RULES: list[tuple[str, re.Pattern[str], str, SeverityLevel, str]] = [
    (
        "C-SEC-001",
        re.compile(r"\b(strcpy|strcat|sprintf|vsprintf)\s*\("),
        "CWE-120",
        "high",
        "Unsafe unbounded buffer copy function; use strncpy/snprintf instead.",
    ),
    (
        "C-SEC-002",
        re.compile(r"\bgets\s*\("),
        "CWE-242",
        "critical",
        "Use of gets() is inherently unsafe and removed in C11; use fgets().",
    ),
    (
        "C-SEC-003",
        re.compile(r"\bsystem\s*\("),
        "CWE-78",
        "high",
        "Command execution via system() risks OS command injection.",
    ),
]


def _run_regex_rules(
    code: str,
    filename: str,
    source: str,
    rules: list[tuple[str, re.Pattern[str], str, SeverityLevel, str]],
) -> list[UnifiedFinding]:
    findings: list[UnifiedFinding] = []
    for idx, line in enumerate(code.splitlines(), start=1):
        for rule_id, pattern, cwe, severity, message in rules:
            if pattern.search(line):
                findings.append(
                    UnifiedFinding(
                        source=source,
                        category="security",
                        severity=severity,
                        confidence="tool_confirmed",
                        cwe=cwe,
                        file=filename,
                        line_start=idx,
                        line_end=idx,
                        fingerprint=compute_fingerprint(rule_id, filename, line),
                        explanation=f"[{rule_id}] {message}",
                    )
                )
    return findings


_JAVA_BUG_RULES: list[tuple[str, re.Pattern[str], str | None, SeverityLevel, CategoryLevel, str]] = [
    (
        "JAVA-BUG-001",
        re.compile(r'(".*?"\s*==|==\s*".*?")'),
        None,
        "high",
        "bug",
        "String comparison using '==' compares references; use .equals() instead.",
    ),
    (
        "JAVA-BUG-002",
        re.compile(r"catch\s*\([^)]+\)\s*\{\s*\}"),
        "CWE-390",
        "medium",
        "bug",
        "Empty catch block silently swallows exceptions.",
    ),
    (
        "JAVA-BUG-003",
        re.compile(r"[/|%]\s*0(?:\s|;|\))"),
        "CWE-369",
        "high",
        "bug",
        "Division or modulo by zero will throw ArithmeticException.",
    ),
]

_C_CPP_BUG_RULES: list[tuple[str, re.Pattern[str], str | None, SeverityLevel, CategoryLevel, str]] = [
    (
        "C-BUG-001",
        re.compile(r"[/|%]\s*0(?:\s|;|\))"),
        "CWE-369",
        "high",
        "bug",
        "Division or modulo by zero causes undefined behavior.",
    ),
    (
        "C-BUG-002",
        re.compile(r"\bif\s*\([^=!<>]*[^=!<>]=[^=][^)]*\)"),
        "CWE-480",
        "medium",
        "bug",
        "Assignment inside 'if' condition; did you mean '=='?",
    ),
    (
        "C-BUG-003",
        re.compile(r'\bscanf\s*\(\s*"%s"'),
        "CWE-120",
        "high",
        "bug",
        "Unbounded scanf(\"%s\") can overflow the destination buffer; specify width.",
    ),
]


def _run_typed_regex_rules(
    code: str,
    filename: str,
    source: str,
    rules: list[tuple[str, re.Pattern[str], str | None, SeverityLevel, CategoryLevel, str]],
) -> list[UnifiedFinding]:
    findings: list[UnifiedFinding] = []
    for idx, line in enumerate(code.splitlines(), start=1):
        for rule_id, pattern, cwe, severity, category, message in rules:
            if pattern.search(line):
                findings.append(
                    UnifiedFinding(
                        source=source,
                        category=category,
                        severity=severity,
                        confidence="tool_confirmed",
                        cwe=cwe,
                        file=filename,
                        line_start=idx,
                        line_end=idx,
                        fingerprint=compute_fingerprint(rule_id, filename, line),
                        explanation=f"[{rule_id}] {message}",
                    )
                )
    return findings


def run_brace_syntax_checks(code: str, filename: str, language: str) -> list[UnifiedFinding]:
    """Deterministic bracket/brace/semicolon syntax checks for C-family & JVM languages."""
    findings: list[UnifiedFinding] = []
    pairs = {"(": ")", "{": "}", "[": "]"}
    closing = {")": "(", "}": "{", "]": "["}
    stack: list[tuple[str, int]] = []
    in_block_comment = False

    for idx, raw_line in enumerate(code.splitlines(), start=1):
        line = raw_line
        i = 0
        in_str: str | None = None
        while i < len(line):
            ch = line[i]
            nxt = line[i + 1] if i + 1 < len(line) else ""
            if in_block_comment:
                if ch == "*" and nxt == "/":
                    in_block_comment = False
                    i += 2
                    continue
                i += 1
                continue
            if in_str:
                if ch == "\\" and i + 1 < len(line):
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
                i += 1
                continue
            if ch == "/" and nxt == "/":
                break
            if ch == "/" and nxt == "*":
                in_block_comment = True
                i += 2
                continue
            if ch in ('"', "'"):
                in_str = ch
            elif ch in pairs:
                stack.append((ch, idx))
            elif ch in closing:
                if not stack or stack[-1][0] != closing[ch]:
                    findings.append(
                        UnifiedFinding(
                            source=f"sentinel-{language}-syntax",
                            category="bug",
                            severity="critical",
                            confidence="tool_confirmed",
                            cwe=None,
                            file=filename,
                            line_start=idx,
                            line_end=idx,
                            fingerprint=compute_fingerprint("SYN-BRACE", filename, raw_line),
                            explanation=f"[SYNTAX] Unmatched closing '{ch}' at line {idx}.",
                        )
                    )
                else:
                    stack.pop()
            i += 1

        if in_str is not None:
            findings.append(
                UnifiedFinding(
                    source=f"sentinel-{language}-syntax",
                    category="bug",
                    severity="critical",
                    confidence="tool_confirmed",
                    cwe=None,
                    file=filename,
                    line_start=idx,
                    line_end=idx,
                    fingerprint=compute_fingerprint("SYN-STR", filename, raw_line),
                    explanation=f"[SYNTAX] Unterminated string literal at line {idx}.",
                )
            )

        if language in {"java", "c", "cpp"}:
            stripped = raw_line.split("//", 1)[0].strip()
            if (
                stripped
                and not stripped.startswith(("#", "@", "*", "/*", "//"))
                and not stripped.endswith((";", "{", "}", ":", ",", "(", "\\"))
                and not re.match(
                    r"^(if|else|for|while|switch|case|default|try|catch|finally|public|private|protected|class|struct|interface|package|import)\b",
                    stripped,
                )
                and not re.search(r"\)\s*$", stripped)
            ):
                findings.append(
                    UnifiedFinding(
                        source=f"sentinel-{language}-syntax",
                        category="bug",
                        severity="high",
                        confidence="tool_confirmed",
                        cwe=None,
                        file=filename,
                        line_start=idx,
                        line_end=idx,
                        fingerprint=compute_fingerprint("SYN-SEMI", filename, raw_line),
                        explanation=f"[SYNTAX] Possible missing semicolon ';' at line {idx}.",
                    )
                )

    for opener, ln in stack:
        findings.append(
            UnifiedFinding(
                source=f"sentinel-{language}-syntax",
                category="bug",
                severity="critical",
                confidence="tool_confirmed",
                cwe=None,
                file=filename,
                line_start=ln,
                line_end=ln,
                fingerprint=compute_fingerprint("SYN-UNCLOSED", filename, f"{opener}:{ln}"),
                explanation=f"[SYNTAX] Unclosed '{opener}' opened at line {ln}.",
            )
        )
    return findings


def run_java(code: str, filename: str) -> list[UnifiedFinding]:
    findings = run_brace_syntax_checks(code, filename, "java")
    findings.extend(_run_regex_rules(code, filename, "sentinel-java-rules", _JAVA_SECURITY_RULES))
    findings.extend(_run_typed_regex_rules(code, filename, "sentinel-java-bugs", _JAVA_BUG_RULES))
    javac = shutil.which("javac")
    if not javac:
        return findings

    with tempfile.TemporaryDirectory() as tmpdir:
        target = Path(tmpdir) / Path(filename).name
        target.write_text(code, encoding="utf-8")
        proc = subprocess.run(
            [javac, "-Xlint:all", "-d", tmpdir, str(target)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        for line in proc.stderr.splitlines():
            m = re.match(r"^.*?:(\d+):\s*(error|warning):\s*(.+)$", line)
            if m:
                ln = max(1, int(m.group(1)))
                kind = m.group(2)
                msg = m.group(3).strip()
                findings.append(
                    UnifiedFinding(
                        source="javac",
                        category="bug" if kind == "error" else "quality",
                        severity="high" if kind == "error" else "medium",
                        confidence="tool_confirmed",
                        cwe=None,
                        file=filename,
                        line_start=ln,
                        line_end=ln,
                        fingerprint=compute_fingerprint("JAVAC", filename, msg),
                        explanation=f"[javac {kind}] {msg}",
                    )
                )
    return findings


def run_c_cpp(code: str, filename: str, language: str) -> list[UnifiedFinding]:
    findings = run_brace_syntax_checks(code, filename, language)
    findings.extend(_run_regex_rules(code, filename, f"sentinel-{language}-rules", _C_CPP_SECURITY_RULES))
    findings.extend(
        _run_typed_regex_rules(code, filename, f"sentinel-{language}-bugs", _C_CPP_BUG_RULES)
    )
    compiler = shutil.which("g++" if language == "cpp" else "gcc")
    if not compiler:
        return findings

    with tempfile.TemporaryDirectory() as tmpdir:
        target = Path(tmpdir) / Path(filename).name
        target.write_text(code, encoding="utf-8")
        proc = subprocess.run(
            [compiler, "-Wall", "-Wextra", "-fsyntax-only", str(target)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        for line in proc.stderr.splitlines():
            m = re.match(r"^.*?:(\d+):\d+:\s*(error|warning):\s*(.+)$", line)
            if m:
                ln = max(1, int(m.group(1)))
                kind = m.group(2)
                msg = m.group(3).strip()
                findings.append(
                    UnifiedFinding(
                        source=Path(compiler).stem,
                        category="bug" if kind == "error" else "quality",
                        severity="high" if kind == "error" else "medium",
                        confidence="tool_confirmed",
                        cwe=None,
                        file=filename,
                        line_start=ln,
                        line_end=ln,
                        fingerprint=compute_fingerprint("CC", filename, msg),
                        explanation=f"[{Path(compiler).stem} {kind}] {msg}",
                    )
                )
    return findings


def run_python_bug_checks(code: str, filename: str) -> list[UnifiedFinding]:
    """Deterministic AST-based Python bug and logic checks."""
    findings: list[UnifiedFinding] = []
    lines = code.splitlines()
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        ln = max(1, exc.lineno or 1)
        findings.append(
            UnifiedFinding(
                source="python-ast",
                category="bug",
                severity="critical",
                confidence="tool_confirmed",
                cwe=None,
                file=filename,
                line_start=ln,
                line_end=ln,
                fingerprint=compute_fingerprint("SYNTAX", filename, exc.msg),
                explanation=f"[SYNTAX] {exc.msg}",
            )
        )
        return findings

    for node in ast.walk(tree):
        if (
            isinstance(node, ast.BinOp)
            and isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod))
            and isinstance(node.right, ast.Constant)
            and node.right.value == 0
        ):
            ln = node.lineno
            findings.append(
                UnifiedFinding(
                    source="python-ast",
                    category="bug",
                    severity="high",
                    confidence="tool_confirmed",
                    cwe="CWE-369",
                    file=filename,
                    line_start=ln,
                    line_end=ln,
                    fingerprint=compute_fingerprint(
                        "BUG-PY-001", filename, _extract_snippet(lines, ln, ln)
                    ),
                    explanation=(
                        "[BUG-PY-001] Division or modulo by zero will raise ZeroDivisionError."
                    ),
                )
            )

        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for default in node.args.defaults + node.args.kw_defaults:
                if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                    ln = default.lineno
                    findings.append(
                        UnifiedFinding(
                            source="python-ast",
                            category="bug",
                            severity="medium",
                            confidence="tool_confirmed",
                            cwe=None,
                            file=filename,
                            line_start=ln,
                            line_end=ln,
                            fingerprint=compute_fingerprint(
                                "BUG-PY-002", filename, _extract_snippet(lines, ln, ln)
                            ),
                            explanation=(
                                "[BUG-PY-002] Mutable default argument is shared across calls; "
                                "use None and initialize inside the function."
                            ),
                        )
                    )

        if isinstance(node, ast.ExceptHandler) and node.type is None:
            ln = node.lineno
            findings.append(
                UnifiedFinding(
                    source="python-ast",
                    category="bug",
                    severity="medium",
                    confidence="tool_confirmed",
                    cwe="CWE-396",
                    file=filename,
                    line_start=ln,
                    line_end=ln,
                    fingerprint=compute_fingerprint(
                        "BUG-PY-003", filename, _extract_snippet(lines, ln, ln)
                    ),
                    explanation=(
                        "[BUG-PY-003] Bare 'except:' catches SystemExit/KeyboardInterrupt; "
                        "catch specific exceptions."
                    ),
                )
            )
    return findings


_JS_TS_RULES: list[tuple[str, re.Pattern[str], str | None, SeverityLevel, CategoryLevel, str]] = [
    (
        "JS-SEC-001",
        re.compile(r"\beval\s*\("),
        "CWE-95",
        "critical",
        "security",
        "Use of eval() enables arbitrary code execution.",
    ),
    (
        "JS-SEC-002",
        re.compile(r"\.innerHTML\s*="),
        "CWE-79",
        "high",
        "security",
        "Direct assignment to innerHTML risks Cross-Site Scripting (XSS).",
    ),
    (
        "JS-BUG-001",
        re.compile(r"[^=!]==[^=]"),
        None,
        "medium",
        "bug",
        "Loose equality (==) can cause unexpected type coercion; use ===.",
    ),
]


def run_js_ts(code: str, filename: str) -> list[UnifiedFinding]:
    findings: list[UnifiedFinding] = []
    for idx, line in enumerate(code.splitlines(), start=1):
        for rule_id, pattern, cwe, severity, category, message in _JS_TS_RULES:
            if pattern.search(line):
                findings.append(
                    UnifiedFinding(
                        source="sentinel-js-rules",
                        category=category,
                        severity=severity,
                        confidence="tool_confirmed",
                        cwe=cwe,
                        file=filename,
                        line_start=idx,
                        line_end=idx,
                        fingerprint=compute_fingerprint(rule_id, filename, line),
                        explanation=f"[{rule_id}] {message}",
                    )
                )
    return findings


_UNIVERSAL_RULES: dict[
    str, list[tuple[str, re.Pattern[str], str | None, SeverityLevel, CategoryLevel, str]]
] = {
    "go": [
        (
            "GO-SEC-001",
            re.compile(r"\bexec\.Command\s*\("),
            "CWE-78",
            "high",
            "security",
            "Command execution via exec.Command; validate arguments carefully.",
        ),
        (
            "GO-BUG-001",
            re.compile(r"[/|%]\s*0(?:\s|;|\))"),
            "CWE-369",
            "high",
            "bug",
            "Division or modulo by zero will panic at runtime.",
        ),
    ],
    "php": [
        (
            "PHP-SEC-001",
            re.compile(r"\b(eval|shell_exec|system|passthru)\s*\("),
            "CWE-78",
            "critical",
            "security",
            "Dangerous code/command execution function in PHP.",
        ),
        (
            "PHP-SEC-002",
            re.compile(r"\$_(GET|POST|REQUEST)\["),
            "CWE-20",
            "medium",
            "security",
            "Direct use of superglobal input; sanitize and validate before use.",
        ),
    ],
    "csharp": [
        (
            "CS-SEC-001",
            re.compile(r"\bProcess\.Start\s*\("),
            "CWE-78",
            "high",
            "security",
            "Process.Start() risks command injection if arguments are untrusted.",
        ),
        (
            "CS-BUG-001",
            re.compile(r"[/|%]\s*0(?:\s|;|\))"),
            "CWE-369",
            "high",
            "bug",
            "Division or modulo by zero throws DivideByZeroException.",
        ),
    ],
    "kotlin": [
        (
            "KT-BUG-001",
            re.compile(r"!!"),
            "CWE-476",
            "medium",
            "bug",
            "Non-null assertion (!!) can throw NullPointerException; use safe calls (?.).",
        ),
    ],
    "rust": [
        (
            "RS-BUG-001",
            re.compile(r"\.unwrap\(\)"),
            None,
            "medium",
            "bug",
            "Calling .unwrap() can panic at runtime; handle Option/Result explicitly.",
        ),
        (
            "RS-SEC-001",
            re.compile(r"\bunsafe\s*\{"),
            None,
            "medium",
            "security",
            "Unsafe block bypasses Rust memory safety guarantees.",
        ),
    ],
    "ruby": [
        (
            "RB-SEC-001",
            re.compile(r"\b(eval|system|exec)\s*\("),
            "CWE-78",
            "high",
            "security",
            "Dynamic code or command execution in Ruby.",
        ),
    ],
    "swift": [
        (
            "SW-BUG-001",
            re.compile(r"\w+!\."),
            "CWE-476",
            "medium",
            "bug",
            "Force unwrapping (!) can crash at runtime; use optional binding.",
        ),
    ],
    "dart": [
        (
            "DT-BUG-001",
            re.compile(r"[/|%]\s*0(?:\s|;|\))"),
            "CWE-369",
            "high",
            "bug",
            "Integer division by zero throws UnsupportedError.",
        ),
    ],
    "sql": [
        (
            "SQL-SEC-001",
            re.compile(r"\bDROP\s+TABLE\b", re.IGNORECASE),
            None,
            "high",
            "security",
            "Destructive DROP TABLE statement detected.",
        ),
        (
            "SQL-BUG-001",
            re.compile(r"\bSELECT\s+\*\b", re.IGNORECASE),
            None,
            "low",
            "quality",
            "Avoid SELECT *; specify explicit column names.",
        ),
    ],
    "html": [
        (
            "HTML-SEC-001",
            re.compile(r"<script\b", re.IGNORECASE),
            "CWE-79",
            "medium",
            "security",
            "Inline <script> tag detected; ensure CSP and XSS protections.",
        ),
    ],
    "css": [
        (
            "CSS-BUG-001",
            re.compile(r"!important"),
            None,
            "low",
            "quality",
            "Avoid !important where possible to keep specificity maintainable.",
        ),
    ],
    "shell": [
        (
            "SH-SEC-001",
            re.compile(r"\brm\s+-rf\s+/"),
            "CWE-78",
            "critical",
            "security",
            "Destructive recursive delete on root path.",
        ),
        (
            "SH-BUG-001",
            re.compile(r"\beval\s+"),
            "CWE-95",
            "high",
            "security",
            "Use of eval in shell scripts risks command injection.",
        ),
    ],
}


def analyze_code(
    code: str, filename: str, language: str
) -> tuple[list[UnifiedFinding], list[str], list[str]]:
    """Run all configured analyzers for the language.

    Returns (findings, scanners_run, scanner_errors).
    """
    scanners_run: list[str] = []
    scanner_errors: list[str] = []
    findings: list[UnifiedFinding] = []

    ext_lang = _EXT_TO_LANG.get(Path(filename).suffix.lower())
    if ext_lang and ext_lang != language:
        scanner_errors.append(
            f"Filename '{filename}' ({ext_lang}) does not match selected language '{language}'."
        )

    if language == "python":
        scanners_run.extend(["python-ast", "ruff", "bandit"])
        findings.extend(run_python_bug_checks(code, filename))
        ruff_findings, ruff_err = run_ruff(code, filename)
        findings.extend(ruff_findings)
        if ruff_err:
            scanner_errors.append(ruff_err)
        bandit_findings, bandit_err = run_bandit(code, filename)
        findings.extend(bandit_findings)
        if bandit_err:
            scanner_errors.append(bandit_err)
    elif language in {"javascript", "typescript"}:
        scanners_run.append("sentinel-js-rules")
        findings.extend(run_js_ts(code, filename))
    elif language == "java":
        scanners_run.extend(["sentinel-java-syntax", "sentinel-java-rules", "sentinel-java-bugs"])
        if shutil.which("javac"):
            scanners_run.append("javac")
        findings.extend(run_java(code, filename))
    elif language in {"c", "cpp"}:
        scanners_run.extend(
            [f"sentinel-{language}-syntax", f"sentinel-{language}-rules", f"sentinel-{language}-bugs"]
        )
        compiler = "g++" if language == "cpp" else "gcc"
        if shutil.which(compiler):
            scanners_run.append(compiler)
        findings.extend(run_c_cpp(code, filename, language))
    elif language in _UNIVERSAL_RULES:
        source = f"sentinel-{language}-rules"
        scanners_run.append(source)
        findings.extend(_run_typed_regex_rules(code, filename, source, _UNIVERSAL_RULES[language]))
    else:
        scanner_errors.append(f"No analyzer configured for language '{language}'.")

    return findings, scanners_run, scanner_errors
