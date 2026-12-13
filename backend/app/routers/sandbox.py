from fastapi import APIRouter, Depends

from app.adapters.sandbox import (
    SandboxCodeRunRequest,
    SandboxRunRequest,
    SandboxRunResult,
    run_code_in_sandbox,
    run_pytest_in_sandbox,
)
from app.core.deps import get_current_user
from app.db.models import User

router = APIRouter(prefix="/sandbox", tags=["sandbox"])


@router.post("/run-tests", response_model=SandboxRunResult)
async def run_tests(
    payload: SandboxRunRequest,
    current_user: User = Depends(get_current_user),
) -> SandboxRunResult:
    _ = current_user
    return run_pytest_in_sandbox(payload)


@router.post("/run-code", response_model=SandboxRunResult)
async def run_code(
    payload: SandboxCodeRunRequest,
    current_user: User = Depends(get_current_user),
) -> SandboxRunResult:
    _ = current_user
    return run_code_in_sandbox(payload)
