"""Central, typed application configuration (12-factor: everything comes from env)."""
from __future__ import annotations

import secrets
from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "NoDue Portal"
    app_env: str = "development"
    log_level: str = "INFO"
    port: int = 3000

    mongo_uri: str = "mongodb://localhost:27017"
    mongo_db: str = "nodue"

    session_secret: str = Field(default_factory=lambda: secrets.token_hex(32))
    session_max_age_hours: int = 12

    allowed_sso_domain: str = "mits.ac.in"
    ms_client_id: str = ""
    ms_client_secret: str = ""
    ms_tenant_id: str = ""
    ms_redirect_uri: str = ""

    # Rate limiting (matches the original Node behaviour: 10 logins / 10 min / IP)
    login_rate_limit: int = 10
    sso_rate_limit: int = 25
    rate_limit_window_seconds: int = 600

    @property
    def is_production(self) -> bool:
        return self.app_env.lower() == "production"

    @property
    def sso_configured(self) -> bool:
        return all([self.ms_client_id.strip(), self.ms_client_secret.strip(),
                    self.ms_tenant_id.strip(), self.ms_redirect_uri.strip()])


@lru_cache
def get_settings() -> Settings:
    return Settings()
