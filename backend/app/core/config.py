import os
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


def _default_db_url() -> str:
    if os.environ.get("VERCEL"):
        return "sqlite+aiosqlite:////tmp/sentinel_dev.db"
    return "sqlite+aiosqlite:///./sentinel_dev.db"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: str = "development"
    app_name: str = "SENTINEL AI"
    secret_key: str = "change-me-in-production"
    log_level: str = "INFO"

    database_url: str = _default_db_url()
    database_url_sync: str = "sqlite:///./sentinel_dev.db"
    redis_url: str = "redis://localhost:6379/0"

    cors_origins: list[str] = ["http://localhost:5173", "http://localhost:3000"]

    llm_default_provider: str = "anthropic"
    groq_api_key: str = ""
    groq_model: str = "openai/gpt-oss-120b"
    otel_service_name: str = "sentinel-ai-backend"

    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    max_failed_logins: int = 5
    lockout_minutes: int = 15
    login_rate_limit_per_minute: int = 10


@lru_cache
def get_settings() -> Settings:
    return Settings()
