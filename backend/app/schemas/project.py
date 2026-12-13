from datetime import datetime

from pydantic import BaseModel, Field


class ProjectCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)
    default_language: str = Field(default="python", max_length=32)
    retain_source: bool = False


class ProjectUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    default_language: str | None = Field(default=None, max_length=32)
    retain_source: bool | None = None


class ProjectResponse(BaseModel):
    id: str
    owner_id: str
    name: str
    description: str
    default_language: str
    retain_source: bool
    created_at: datetime

    model_config = {"from_attributes": True}
