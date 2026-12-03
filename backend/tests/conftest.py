import os
import tempfile

_tmp = tempfile.mkdtemp(prefix="onx-test-")
# ONX_TEST_DATABASE_URL runs the suite against another database (e.g. an empty PostgreSQL database).
os.environ.update({
    "ONX_ENV": "test", "ONX_DATABASE_URL": os.environ.get("ONX_TEST_DATABASE_URL", f"sqlite:///{_tmp}/test.db"), "ONX_STORAGE_PATH": f"{_tmp}/objects",
    "ONX_SECRET_KEY": "test-secret-key-that-is-long-enough-0123456789", "ONX_BOOTSTRAP_ADMIN_PASSWORD": "Adm1n!Passw0rd-Lab",
    "ONX_SANDBOX": "disabled", "ONX_RATE_LIMIT_PER_MINUTE": "100000", "ONX_LOGIN_RATE_LIMIT": "1000", "ONX_LLM_PROVIDER": "none",
})

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from onx.core.jobs import set_sync_mode  # noqa: E402
from onx.main import app  # noqa: E402

set_sync_mode(True)
ADMIN_PW = "Adm1n!Passw0rd-Lab"
USER_PW = "Analyst!Passw0rd-42"


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c


def login(client, username, password):
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="session")
def admin(client):
    return login(client, "admin", ADMIN_PW)


@pytest.fixture(scope="session")
def make_user(client, admin):
    created = {}

    def _make(username, role):
        if username not in created:
            r = client.post("/api/users", headers=admin, json={"username": username, "email": f"{username}@lab.example", "role": role, "password": USER_PW})
            assert r.status_code == 201, r.text
            created[username] = True
        return login(client, username, USER_PW)
    return _make
