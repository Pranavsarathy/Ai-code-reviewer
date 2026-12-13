from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, Field

ConfidenceLevel = Literal["tool_confirmed", "multi_source", "llm_only"]
SeverityLevel = Literal["critical", "high", "medium", "low", "info"]
CategoryLevel = Literal["bug", "security", "performance", "quality", "duplication", "unused"]
VerificationState = Literal["unverified", "lint_ok", "tests_passed", "failed"]


class SuggestedFix(BaseModel):
    diff: str = ""
    verification: VerificationState = "unverified"


class UnifiedFinding(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    source: str
    category: CategoryLevel
    severity: SeverityLevel
    confidence: ConfidenceLevel
    cwe: str | None = None
    file: str
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    fingerprint: str
    explanation: str
    suggested_fix: SuggestedFix = Field(default_factory=SuggestedFix)


class ReviewRequest(BaseModel):
    project_id: str | None = None
    filename: str = Field(..., min_length=1, max_length=255)
    language: str | None = None
    code: str = Field(..., min_length=1, max_length=500_000)


class ReviewResponse(BaseModel):
    review_id: str
    filename: str
    language: str
    code_sha256: str
    findings: list[UnifiedFinding]
    total_findings: int
    scanners_run: list[str] = Field(default_factory=list)
    scanner_errors: list[str] = Field(default_factory=list)
