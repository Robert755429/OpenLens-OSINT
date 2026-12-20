from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "OpenLens OSINT"
    app_env: str = "development"
    demo_mode: bool = False

    http_timeout_seconds: float = 4.0
    dns_timeout_seconds: float = 3.0
    ct_timeout_seconds: float = 4.0
    max_ct_subdomains: int = 40

    rate_limit_requests: int = 20
    rate_limit_window_seconds: int = 60

    user_agent: str = "OpenLens-OSINT-Educational/1.0 (+https://github.com/openlens-osint)"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
