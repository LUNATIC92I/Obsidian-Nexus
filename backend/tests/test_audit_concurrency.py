"""Concurrent requests must not fork the audit hash chain (found under load: 178 forks in 5,480 entries)."""
from concurrent.futures import ThreadPoolExecutor

import pytest

from onx.config import get_settings


@pytest.mark.skipif(not get_settings().database_url.startswith("postgresql"), reason="concurrent writers need PostgreSQL")
def test_concurrent_appends_keep_one_chain(client):
    from onx.core import audit
    from onx.db import SessionLocal

    def write(n: int) -> None:
        for i in range(10):
            with SessionLocal() as db:
                audit.record(db, f"writer{n}", "test.concurrent", details={"i": i})

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(write, range(8)))
    with SessionLocal() as db:
        result = audit.verify_chain(db)
    assert result["valid"], result
