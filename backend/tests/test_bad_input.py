"""Inputs an authenticated ZAP scan sent: none may produce a 500 (on PostgreSQL they all did before)."""
import io


def test_reference_to_a_missing_record_is_a_conflict(client, admin):
    r = client.post("/api/forensics/evidence", headers=admin, files={"file": ("a.bin", io.BytesIO(b"abc"))},
                    data={"case_id": "999999"})
    assert r.status_code == 409, r.text


def test_overlong_values_are_refused(client, admin):
    r = client.post("/api/assets", headers=admin, json={"name": "a1", "environment": "x" * 500})
    assert r.status_code == 422
    r = client.post("/api/assets", headers=admin, json={"name": "a1", "cloud_provider": "%s" * 40})
    assert r.status_code == 422


def test_nul_characters(client, admin):
    assert client.get("/api/alerts?status=%00", headers=admin).status_code == 400
    assert client.get("/api/events?q=a%00b", headers=admin).status_code == 400
    r = client.post("/api/assets", headers=admin, json={"name": "nul\u0000name"})
    assert r.status_code in (201, 422)  # SQLite stores it; PostgreSQL text cannot hold NUL: 422, never 500
