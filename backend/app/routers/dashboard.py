import importlib.util
import shutil
import sys
from pathlib import Path

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.deps import get_current_user
from app.db.models import FindingRecord, Project, ReviewRun, User
from app.db.session import get_db

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


def _tool_available(name: str, python_module: bool = False) -> bool:
    venv_candidate = Path(sys.executable).parent / (
        f"{name}.exe" if sys.platform == "win32" else name
    )
    if venv_candidate.exists() or shutil.which(name) is not None:
        return True
    if python_module:
        return importlib.util.find_spec(name) is not None
    return False


@router.get("/metrics")
async def get_metrics(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, object]:
    total_projects = (
        await db.scalar(
            select(func.count(Project.id)).where(Project.owner_id == current_user.id)
        )
        or 0
    )
    runs = (
        await db.execute(select(ReviewRun).where(ReviewRun.user_id == current_user.id))
    ).scalars().all()
    run_ids = [r.id for r in runs]

    findings: list[FindingRecord] = []
    if run_ids:
        findings = list(
            (
                await db.execute(
                    select(FindingRecord).where(FindingRecord.review_run_id.in_(run_ids))
                )
            )
            .scalars()
            .all()
        )

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    category_counts = {"bug": 0, "security": 0, "quality": 0, "unused": 0}
    for f in findings:
        if f.severity in severity_counts:
            severity_counts[f.severity] += 1
        if f.category in category_counts:
            category_counts[f.category] += 1

    lang_counts: dict[str, int] = {}
    for r in runs:
        lang_counts[r.language] = lang_counts.get(r.language, 0) + 1

    return {
        "total_projects": total_projects,
        "total_reviews": len(runs),
        "total_lines": sum(r.line_count for r in runs),
        "total_findings": len(findings),
        "failed_scans": sum(1 for r in runs if r.scanner_errors_count > 0),
        "severity_counts": severity_counts,
        "category_counts": category_counts,
        "languages": [{"language": k, "count": v} for k, v in lang_counts.items()],
    }


@router.get("/scanners")
async def get_scanner_health(
    current_user: User = Depends(get_current_user),
) -> list[dict[str, object]]:
    _ = current_user
    tools = [
        ("python-ast", "Python", True),
        ("ruff", "Python", _tool_available("ruff", python_module=True)),
        ("bandit", "Python", _tool_available("bandit", python_module=True)),
        ("sentinel-java-analyzer", "Java (Syntax, Bugs, Security)", True),
        ("sentinel-c-analyzer", "C (Syntax, Bugs, Security)", True),
        ("sentinel-cpp-analyzer", "C++ (Syntax, Bugs, Security)", True),
        ("javac", "Java Native Compiler", _tool_available("javac")),
        ("gcc", "C Native Compiler", _tool_available("gcc")),
        ("g++", "C++ Native Compiler", _tool_available("g++")),
        ("sentinel-universal-rules", "18 Languages", True),
        ("docker-sandbox", "Isolated Execution", _tool_available("docker")),
    ]
    return [
        {
            "name": name,
            "languages": langs,
            "available": avail,
            "status": "installed" if avail else "not_installed",
        }
        for name, langs, avail in tools
    ]
