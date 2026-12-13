import ast
import hashlib
import re
from uuid import uuid4

import structlog
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.analyzers import analyze_code, detect_language
from app.core.deps import get_current_user
from app.db.models import FindingRecord, ReviewRun, User
from app.db.session import get_db
from app.schemas.finding import ReviewRequest, ReviewResponse

logger = structlog.get_logger(__name__)
router = APIRouter(prefix="/reviews", tags=["reviews"])


@router.post("", response_model=ReviewResponse)
async def create_review(
    payload: ReviewRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> ReviewResponse:
    language = detect_language(payload.filename, payload.language)
    code_sha256 = hashlib.sha256(payload.code.encode("utf-8")).hexdigest()
    findings, scanners_run, scanner_errors = analyze_code(
        payload.code, payload.filename, language
    )

    review_id = str(uuid4())
    run = ReviewRun(
        id=review_id,
        user_id=current_user.id,
        project_id=payload.project_id,
        filename=payload.filename,
        language=language,
        code_sha256=code_sha256,
        line_count=len(payload.code.splitlines()),
        total_findings=len(findings),
        scanner_errors_count=len(scanner_errors),
    )
    db.add(run)
    for f in findings:
        db.add(
            FindingRecord(
                id=f.id,
                review_run_id=review_id,
                source=f.source,
                category=f.category,
                severity=f.severity,
                confidence=f.confidence,
                cwe=f.cwe,
                file=f.file,
                line_start=f.line_start,
                line_end=f.line_end,
                fingerprint=f.fingerprint,
                explanation=f.explanation,
            )
        )
    await db.commit()

    logger.info(
        "review_completed",
        filename=payload.filename,
        language=language,
        scanners_run=scanners_run,
        scanner_errors=scanner_errors,
        total_findings=len(findings),
    )

    return ReviewResponse(
        review_id=review_id,
        filename=payload.filename,
        language=language,
        code_sha256=code_sha256,
        findings=findings,
        total_findings=len(findings),
        scanners_run=scanners_run,
        scanner_errors=scanner_errors,
    )


@router.get("/history")
async def list_review_history(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, object]]:
    result = await db.execute(
        select(ReviewRun)
        .where(ReviewRun.user_id == current_user.id)
        .order_by(ReviewRun.created_at.desc())
        .limit(50)
    )
    runs = result.scalars().all()
    return [
        {
            "id": r.id,
            "filename": r.filename,
            "language": r.language,
            "line_count": r.line_count,
            "total_findings": r.total_findings,
            "scanner_errors_count": r.scanner_errors_count,
            "created_at": r.created_at.isoformat(),
        }
        for r in runs
    ]


@router.delete("/history/{review_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_review_history(
    review_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> None:
    result = await db.execute(select(ReviewRun).where(ReviewRun.id == review_id))
    run = result.scalar_one_or_none()
    if run is None or run.user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Review run not found",
        )
    await db.delete(run)
    await db.commit()


class StructureRequest(BaseModel):
    language: str = "python"
    code: str = Field(..., min_length=1, max_length=500_000)


@router.post("/structure")
async def analyze_structure(
    payload: StructureRequest,
    current_user: User = Depends(get_current_user),
) -> dict[str, object]:
    _ = current_user
    lang = payload.language.strip().lower()
    lines = payload.code.splitlines()
    imports: list[dict[str, object]] = []
    classes: list[dict[str, object]] = []
    functions: list[dict[str, object]] = []

    if lang == "python":
        try:
            tree = ast.parse(payload.code)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imports.append({"name": alias.name, "line": node.lineno})
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    imports.append({"name": mod, "line": node.lineno})
                elif isinstance(node, ast.ClassDef):
                    classes.append(
                        {
                            "name": node.name,
                            "line_start": node.lineno,
                            "line_end": getattr(node, "end_lineno", node.lineno),
                        }
                    )
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    branches = sum(
                        1
                        for n in ast.walk(node)
                        if isinstance(n, (ast.If, ast.For, ast.While, ast.Try, ast.With))
                    )
                    functions.append(
                        {
                            "name": node.name,
                            "line_start": node.lineno,
                            "line_end": getattr(node, "end_lineno", node.lineno),
                            "branches": branches + 1,
                        }
                    )
        except SyntaxError:
            pass
    else:
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith(("import ", "#include", "using ", "require(")):
                imports.append({"name": stripped[:80], "line": idx})
            cls_m = re.search(r"\b(class|struct|interface)\s+(\w+)", stripped)
            if cls_m:
                classes.append({"name": cls_m.group(2), "line_start": idx, "line_end": idx})
            fn_m = re.search(
                r"\b(?:def|func|function|fn|public|private|protected|static|void|int|double|float|String)\s+(\w+)\s*\(",
                stripped,
            )
            if fn_m and fn_m.group(1) not in {"if", "for", "while", "switch", "catch"}:
                functions.append(
                    {"name": fn_m.group(1), "line_start": idx, "line_end": idx, "branches": 1}
                )

    return {
        "language": lang,
        "total_lines": len(lines),
        "non_empty_lines": sum(1 for ln in lines if ln.strip()),
        "imports": imports,
        "classes": sorted(classes, key=lambda c: int(c["line_start"])),  # type: ignore[arg-type]
        "functions": sorted(functions, key=lambda f: int(f["line_start"])),  # type: ignore[arg-type]
    }
