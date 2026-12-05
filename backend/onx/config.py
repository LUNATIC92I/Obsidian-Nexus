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
    # connections per process: API and each worker process have their own pool (keep the total under max_connections)
    db_pool_size: int = field(default_factory=lambda: int(_env("DB_POOL_SIZE", "10")))
    db_max_overflow: int = field(default_factory=lambda: int(_env("DB_MAX_OVERFLOW", "10")))
    # API requests processed at once (one database connection each, two for event ingestion); the rest wait in line
    max_concurrent_requests: int = field(default_factory=lambda: int(_env("MAX_CONCURRENT_REQUESTS", _env("DB_POOL_SIZE", "10"))))
    request_queue_seconds: float = field(default_factory=lambda: float(_env("REQUEST_QUEUE_SECONDS", "15")))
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
    sandbox: str = field(default_factory=lambda: _env("SANDBOX", "docker"))  # docker | kubernetes | local | disabled
    # kubernetes sandbox: each run is a Job in this namespace (default: the worker's own namespace)
    k8s_sandbox_namespace: str | None = field(default_factory=lambda: _env("K8S_SANDBOX_NAMESPACE"))
    k8s_api_url: str = field(default_factory=lambda: _env("K8S_API_URL", "https://kubernetes.default.svc"))
    k8s_runtime_class: str | None = field(default_factory=lambda: _env("K8S_SANDBOX_RUNTIME_CLASS"))  # e.g. gvisor
    sandbox_network: str | None = field(default_factory=lambda: _env("SANDBOX_NETWORK"))  # docker network for tool containers
    # network for passive recon tools (subfinder, amass): needs Internet egress, never the scan segment's targets
    sandbox_recon_network: str | None = field(default_factory=lambda: _env("SANDBOX_RECON_NETWORK"))
    tool_timeout_seconds: int = field(default_factory=lambda: int(_env("TOOL_TIMEOUT", "600")))
    llm_provider: str = field(default_factory=lambda: _env("LLM_PROVIDER", "none"))
    llm_base_url: str | None = field(default_factory=lambda: _env("LLM_BASE_URL"))
    llm_api_key: str | None = field(default_factory=lambda: _env("LLM_API_KEY"))
    llm_model: str | None = field(default_factory=lambda: _env("LLM_MODEL"))
    llm_max_tokens_per_run: int = field(default_factory=lambda: int(_env("LLM_MAX_TOKENS_PER_RUN", "60000")))
    feed_private_hosts: str | None = field(default_factory=lambda: _env("FEED_PRIVATE_HOSTS"))  # internal feed servers allowed
    geoip_db: str | None = field(default_factory=lambda: _env("GEOIP_DB"))
    rate_limit_per_minute: int = field(default_factory=lambda: int(_env("RATE_LIMIT_PER_MINUTE", "240")))
    login_rate_limit_per_minute: int = field(default_factory=lambda: int(_env("LOGIN_RATE_LIMIT", "10")))
    bootstrap_admin_password: str | None = field(default_factory=lambda: _env("BOOTSTRAP_ADMIN_PASSWORD"))
    secrets_key: str | None = field(default_factory=lambda: _env("SECRETS_KEY"))  # Fernet key for connector secrets
    auto_migrate: bool = field(default_factory=lambda: _bool("AUTO_MIGRATE", True))  # apply schema migrations at API start
    load_demo_data: bool = field(default_factory=lambda: _bool("LOAD_DEMO_DATA", False))
    log_format: str = field(default_factory=lambda: _env("LOG_FORMAT", "json" if _env("ENV") == "production" else "text"))
    log_level: str = field(default_factory=lambda: _env("LOG_LEVEL", "INFO"))
    api_docs: bool = field(default_factory=lambda: _bool("API_DOCS", False))  # /api/docs in production
    metrics_token: str | None = field(default_factory=lambda: _env("METRICS_TOKEN"))  # bearer token for /api/metrics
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
    # SAML 2.0 single sign-on. Enabled when the ACS URL and the identity provider (metadata, or entity id + SSO URL +
    # certificate) are set.
    saml_acs_url: str | None = field(default_factory=lambda: _env("SAML_ACS_URL"))  # https://host/api/auth/saml/acs
    saml_sp_entity_id: str | None = field(default_factory=lambda: _env("SAML_SP_ENTITY_ID"))  # default: .../saml/metadata
    saml_idp_metadata_url: str | None = field(default_factory=lambda: _env("SAML_IDP_METADATA_URL"))
    saml_idp_metadata_file: str | None = field(default_factory=lambda: _env("SAML_IDP_METADATA_FILE"))
    saml_idp_entity_id: str | None = field(default_factory=lambda: _env("SAML_IDP_ENTITY_ID"))
    saml_idp_sso_url: str | None = field(default_factory=lambda: _env("SAML_IDP_SSO_URL"))
    saml_idp_cert: str | None = field(default_factory=lambda: _env("SAML_IDP_CERT"))  # PEM or base64 body
    saml_idp_cert_file: str | None = field(default_factory=lambda: _env("SAML_IDP_CERT_FILE"))
    saml_sp_key_file: str | None = field(default_factory=lambda: _env("SAML_SP_KEY_FILE"))  # decrypts encrypted assertions
    saml_sp_cert_file: str | None = field(default_factory=lambda: _env("SAML_SP_CERT_FILE"))  # published in SP metadata
    saml_label: str = field(default_factory=lambda: _env("SAML_LABEL", "SAML single sign-on"))
    saml_role_attribute: str = field(default_factory=lambda: _env("SAML_ROLE_ATTRIBUTE", "groups"))
    saml_role_map: str = field(default_factory=lambda: _env("SAML_ROLE_MAP", "{}"))  # JSON: attribute value -> ONX role
    saml_default_role: str | None = field(default_factory=lambda: _env("SAML_DEFAULT_ROLE"))  # unset: unmapped users refused
    saml_email_attribute: str = field(default_factory=lambda: _env("SAML_EMAIL_ATTRIBUTE", "email"))
    saml_subject_attribute: str | None = field(default_factory=lambda: _env("SAML_SUBJECT_ATTRIBUTE"))  # default: NameID
    saml_require_mfa: bool = field(default_factory=lambda: _bool("SAML_REQUIRE_MFA", False))
    saml_mfa_contexts: str = field(default_factory=lambda: _env("SAML_MFA_CONTEXTS", ",".join([
        "http://schemas.microsoft.com/claims/multipleauthn", "https://refeds.org/profile/mfa",
        "urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract", "urn:oasis:names:tc:SAML:2.0:ac:classes:TimeSyncToken"])))
    sso_tenant: str = field(default_factory=lambda: _env("SSO_TENANT", "platform"))  # organisation (slug) of SSO accounts
    oidc_require_mfa: bool = field(default_factory=lambda: _bool("OIDC_REQUIRE_MFA", False))  # needs "mfa" in the amr claim

    def __post_init__(self) -> None:
        if self.env == "production":
            problems = production_problems(self)
            if problems:
                raise RuntimeError("refusing to start in production:\n  - " + "\n  - ".join(problems))
        if not self.secret_key:
            # Ephemeral key for development: sessions do not survive restarts.
            self.secret_key = secrets.token_urlsafe(48)


_PLACEHOLDERS = ("change-me", "changeme", "secret", "password", "example")


def production_problems(s: Settings) -> list[str]:
    """Settings that are acceptable in a lab but not with ONX_ENV=production. All are reported at once."""
    out = []
    key = s.secret_key or ""
    if not key:
        out.append("ONX_SECRET_KEY is not set")
    elif len(key) < 32 or len(set(key)) < 10 or any(p in key.lower() for p in _PLACEHOLDERS):
        out.append("ONX_SECRET_KEY is too short or a placeholder (use: python3 -c 'import secrets; print(secrets.token_urlsafe(48))')")
    if not s.secrets_key:
        out.append("ONX_SECRETS_KEY is not set (connector credentials would be encrypted with a key derived from ONX_SECRET_KEY)")
    else:
        try:
            from cryptography.fernet import Fernet
            Fernet(s.secrets_key.encode())
        except Exception:
            out.append("ONX_SECRETS_KEY is not a Fernet key (generate one with Fernet.generate_key())")
    if s.database_url.startswith("sqlite"):
        out.append("ONX_DATABASE_URL points to SQLite; production needs PostgreSQL")
    if any(o.strip() == "*" for o in s.cors_origins):
        out.append("ONX_CORS_ORIGINS contains '*'; list the console origin instead")
    if s.load_demo_data:
        out.append("ONX_LOAD_DEMO_DATA is true; demonstration records must not mix with production data (use ONX_ENV=demo)")
    if s.sandbox == "local":
        out.append("ONX_SANDBOX=local runs tools on the host without isolation; use docker, kubernetes or disabled")
    if s.sandbox not in ("docker", "kubernetes", "local", "disabled"):
        out.append(f"ONX_SANDBOX={s.sandbox} is not a sandbox mode (docker, kubernetes, local or disabled)")
    if s.oidc_redirect_uri and not s.oidc_redirect_uri.startswith("https://"):
        out.append("ONX_OIDC_REDIRECT_URI must use https")
    if s.saml_acs_url and not s.saml_acs_url.startswith("https://"):
        out.append("ONX_SAML_ACS_URL must use https")
    if s.saml_idp_metadata_url and not s.saml_idp_metadata_url.startswith("https://"):
        out.append("ONX_SAML_IDP_METADATA_URL must use https (the metadata carries the signing certificate)")
    if s.metrics_token and len(s.metrics_token) < 24:
        out.append("ONX_METRICS_TOKEN is shorter than 24 characters")
    if s.storage_backend == "s3" and not (s.s3_access_key and s.s3_secret_key):
        out.append("ONX_STORAGE_BACKEND=s3 needs ONX_S3_ACCESS_KEY and ONX_S3_SECRET_KEY")
    return out


@lru_cache
def get_settings() -> Settings:
    return Settings()
