"""ONX_ENV=production refuses lab settings at start, listing every problem at once."""
import pytest
from cryptography.fernet import Fernet

from onx.config import Settings

GOOD = {
    "ONX_ENV": "production",
    "ONX_SECRET_KEY": "k7Qp2v9XzL0aB4mN8rT1wY6cE3hJ5sD-uF_gI",
    "ONX_SECRETS_KEY": Fernet.generate_key().decode(),
    "ONX_DATABASE_URL": "postgresql+psycopg2://onx:pw@db:5432/onx",
    "ONX_CORS_ORIGINS": "https://onx.example.org",
    "ONX_LOAD_DEMO_DATA": "false",
    "ONX_SANDBOX": "disabled",
    "ONX_STORAGE_BACKEND": "local",
}


@pytest.fixture
def env(monkeypatch):
    for k, v in GOOD.items():
        monkeypatch.setenv(k, v)
    for k in ("ONX_OIDC_REDIRECT_URI",):
        monkeypatch.delenv(k, raising=False)
    return monkeypatch


def test_sound_production_settings_start(env):
    assert Settings().env == "production"


@pytest.mark.parametrize("key,value,message", [
    ("ONX_SECRET_KEY", "", "ONX_SECRET_KEY is not set"),
    ("ONX_SECRET_KEY", "change-me-long-random-change-me-long-random", "placeholder"),
    ("ONX_SECRET_KEY", "short", "too short"),
    ("ONX_SECRETS_KEY", "", "ONX_SECRETS_KEY is not set"),
    ("ONX_SECRETS_KEY", "change-me-fernet-key", "not a Fernet key"),
    ("ONX_DATABASE_URL", "sqlite:///./onx.db", "SQLite"),
    ("ONX_CORS_ORIGINS", "*", "'*'"),
    ("ONX_LOAD_DEMO_DATA", "true", "demonstration"),
    ("ONX_SANDBOX", "local", "without isolation"),
    ("ONX_OIDC_REDIRECT_URI", "http://onx.example.org/api/auth/oidc/callback", "https"),
])
def test_lab_settings_are_refused(env, key, value, message):
    env.setenv(key, value)
    with pytest.raises(RuntimeError, match="refusing to start in production") as e:
        Settings()
    assert message in str(e.value)


def test_every_problem_is_reported(env):
    env.setenv("ONX_SECRET_KEY", "")
    env.setenv("ONX_LOAD_DEMO_DATA", "true")
    env.setenv("ONX_DATABASE_URL", "sqlite://")
    with pytest.raises(RuntimeError) as e:
        Settings()
    assert str(e.value).count("\n  - ") == 3


def test_other_environments_keep_lab_defaults(env):
    env.setenv("ONX_ENV", "demo")
    env.setenv("ONX_SECRET_KEY", "")
    env.setenv("ONX_LOAD_DEMO_DATA", "true")
    s = Settings()
    assert s.load_demo_data and len(s.secret_key) >= 32
