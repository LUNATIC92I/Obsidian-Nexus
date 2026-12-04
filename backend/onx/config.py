"""Central configuration, loaded from environment variables (prefix ONX_)."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from functools import lru_cache


def _env(name: str, default: str | None = None) -> str | None:
    return os.environ.get(f"ONX_{name}", default)


def _bool(name: str, default: bool = False) -> bool:
    v = _env(name)
    return default if v is None else v.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class Settings:
    env: str = field(default_factory=lambda: _env("ENV", "development"))
    database_url: str = field(default_factory=lambda: _env("DATABASE_URL", "sqlite:///./onx.db"))
    redis_url: str | None = field(default_factory=lambda: _env("REDIS_URL"))
    secret_key: str = field(default_factory=lambda: _env("SECRET_KEY") or "")
    access_token_minutes: int = field(default_factory=lambda: int(_env("ACCESS_TOKEN_MINUTES", "30")))
    refresh_token_hours: int = field(default_factory=lambda: int(_env("REFRESH_TOKEN_HOURS", "12")))
    cors_origins: list[str] = field(default_factory=lambda: [o for o in (_env("CORS_ORIGINS", "http://localhost:5173") or "").split(",") if o])
    queue_backend: str = field(default_factory=lambda: _env("QUEUE_BACKEND", "inline"))  # inline | dramatiq
    event_store: str = field(default_factory=lambda: _env("EVENT_STORE", "sql"))  # sql | opensearch
    opensearch_url: str | None = field(default_factory=lambda: _env("OPENSEARCH_URL"))
    storage_backend: str = field(default_factory=lambda: _env("STORAGE_BACKEND", "local"))  # local | s3
    storage_path: str = field(default_factory=lambda: _env("STORAGE_PATH", "./data/objects"))
    s3_endpoint: str | None = field(default_factory=lambda: _env("S3_ENDPOINT"))
    s3_bucket: str = field(default_factory=lambda: _env("S3_BUCKET", "onx"))
    s3_access_key: str | None = field(default_factory=lambda: _env("S3_ACCESS_KEY"))
    s3_secret_key: str | None = field(default_factory=lambda: _env("S3_SECRET_KEY"))
    sandbox: str = field(default_factory=lambda: _env("SANDBOX", "docker"))  # docker | local | disabled
    sandbox_network: str | None = field(default_factory=lambda: _env("SANDBOX_NETWORK"))  # docker network for tool containers
    # network for passive recon tools (subfinder, amass): needs Internet egress, never the scan segment's targets
    sandbox_recon_network: str | None = field(default_factory=lambda: _env("SANDBOX_RECON_NETWORK"))
    tool_timeout_seconds: int = field(default_factory=lambda: int(_env("TOOL_TIMEOUT", "600")))
    llm_provider: str = field(default_factory=lambda: _env("LLM_PROVIDER", "none"))
    llm_base_url: str | None = field(default_factory=lambda: _env("LLM_BASE_URL"))
    llm_api_key: str | None = field(default_factory=lambda: _env("LLM_API_KEY"))
    llm_model: str | None = field(default_factory=lambda: _env("LLM_MODEL"))
    llm_max_tokens_per_run: int = field(default_factory=lambda: int(_env("LLM_MAX_TOKENS_PER_RUN", "60000")))
    geoip_db: str | None = field(default_factory=lambda: _env("GEOIP_DB"))
    rate_limit_per_minute: int = field(default_factory=lambda: int(_env("RATE_LIMIT_PER_MINUTE", "240")))
    login_rate_limit_per_minute: int = field(default_factory=lambda: int(_env("LOGIN_RATE_LIMIT", "10")))
    bootstrap_admin_password: str | None = field(default_factory=lambda: _env("BOOTSTRAP_ADMIN_PASSWORD"))
    secrets_key: str | None = field(default_factory=lambda: _env("SECRETS_KEY"))  # Fernet key for connector secrets
    auto_migrate: bool = field(default_factory=lambda: _bool("AUTO_MIGRATE", True))  # apply schema migrations at API start
    load_demo_data: bool = field(default_factory=lambda: _bool("LOAD_DEMO_DATA", False))
    # OpenID Connect single sign-on (authorization code flow with PKCE). Enabled when issuer and client id are set.
    oidc_issuer: str | None = field(default_factory=lambda: _env("OIDC_ISSUER"))
    oidc_client_id: str | None = field(default_factory=lambda: _env("OIDC_CLIENT_ID"))
    oidc_client_secret: str | None = field(default_factory=lambda: _env("OIDC_CLIENT_SECRET"))
    oidc_redirect_uri: str | None = field(default_factory=lambda: _env("OIDC_REDIRECT_URI"))  # https://host/api/auth/oidc/callback
    oidc_scopes: str = field(default_factory=lambda: _env("OIDC_SCOPES", "openid email profile"))
    oidc_label: str = field(default_factory=lambda: _env("OIDC_LABEL", "single sign-on"))
    oidc_role_claim: str = field(default_factory=lambda: _env("OIDC_ROLE_CLAIM", "groups"))
    oidc_role_map: str = field(default_factory=lambda: _env("OIDC_ROLE_MAP", "{}"))  # JSON: claim value -> ONX role
    oidc_default_role: str | None = field(default_factory=lambda: _env("OIDC_DEFAULT_ROLE"))  # unset: unmapped users refused
    oidc_require_mfa: bool = field(default_factory=lambda: _bool("OIDC_REQUIRE_MFA", False))  # needs "mfa" in the amr claim

    def __post_init__(self) -> None:
        if not self.secret_key:
            if self.env == "production":
                raise RuntimeError("ONX_SECRET_KEY must be set in production")
            # Ephemeral key for development: sessions do not survive restarts.
            self.secret_key = secrets.token_urlsafe(48)
        if self.env == "production" and len(self.secret_key) < 32:
            raise RuntimeError("ONX_SECRET_KEY must be at least 32 characters")


@lru_cache
def get_settings() -> Settings:
    return Settings()
