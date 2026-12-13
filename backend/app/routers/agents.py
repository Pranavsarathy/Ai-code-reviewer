from fastapi import APIRouter, Depends

from app.core.deps import get_current_user
from app.db.models import User
from app.services.agents import (
    AgentChatRequest,
    AgentChatResponse,
    ValidateFixRequest,
    ValidateFixResponse,
    answer_bug_question,
    route_question,
    validate_fix,
)

router = APIRouter(prefix="/agents", tags=["agents"])


@router.get("/status")
async def agents_status(current_user: User = Depends(get_current_user)) -> dict[str, object]:
    _ = current_user
    return {
        "agents": [
            "Bug Detection Agent",
            "Syntax Analysis Agent",
            "Security Agent",
            "Performance Agent",
            "Code Quality Agent",
            "AI Bug Explanation Agent",
            "Fix Validation Agent",
            "Final Review Coordinator",
        ],
        "status": "ready",
    }


@router.post("/route")
async def route_agent(
    payload: AgentChatRequest,
    current_user: User = Depends(get_current_user),
) -> dict[str, str]:
    _ = current_user
    return {"agent": route_question(payload.question, payload.finding)}


@router.post("/chat", response_model=AgentChatResponse)
async def chat_with_agent(
    payload: AgentChatRequest,
    current_user: User = Depends(get_current_user),
) -> AgentChatResponse:
    _ = current_user
    return answer_bug_question(payload)


@router.post("/validate-fix", response_model=ValidateFixResponse)
async def validate_proposed_fix(
    payload: ValidateFixRequest,
    current_user: User = Depends(get_current_user),
) -> ValidateFixResponse:
    _ = current_user
    return validate_fix(payload)
