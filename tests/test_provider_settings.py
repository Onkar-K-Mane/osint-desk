"""PUT /api/providers: key-only saves and settings saves."""

from __future__ import annotations

from fastapi.testclient import TestClient

from osint.config import write_secret
from osint.db import get_conn, init_db


def _client():
    from osint.app import create_app

    client = TestClient(create_app())
    return client, {"X-CSRF-Token": client.get("/api/session").json()["csrf"]}


def _row(pid):
    return get_conn().execute("SELECT * FROM provider_settings WHERE provider=?", (pid,)).fetchone()


def test_key_only_save_on_a_source_without_settings():
    init_db()
    get_conn().execute("DELETE FROM provider_settings WHERE provider='virustotal'")
    get_conn().commit()
    client, h = _client()
    try:
        r = client.put("/api/providers", json={"id": "virustotal", "key": "vt-test-key"}, headers=h)
        assert r.status_code == 200 and r.json() == {"ok": True, "has_key": True}
        assert "vt-test-key" not in r.text
        assert _row("virustotal") is None  # nothing to store but the key
    finally:
        write_secret("VT_API_KEY", "")


def test_settings_create_then_partial_update_keeps_enabled():
    init_db()
    get_conn().execute("DELETE FROM provider_settings WHERE provider='urlhaus'")
    get_conn().commit()
    client, h = _client()
    assert client.put("/api/providers", json={"id": "urlhaus", "malicious_at": 3}, headers=h).status_code == 200
    assert _row("urlhaus")["enabled"] == 1 and _row("urlhaus")["malicious_at"] == 3
    client.put("/api/providers", json={"id": "urlhaus", "enabled": False}, headers=h)
    client.put("/api/providers", json={"id": "urlhaus", "suspicious_at": 1}, headers=h)
    row = _row("urlhaus")
    assert row["enabled"] == 0 and row["malicious_at"] == 3 and row["suspicious_at"] == 1
    get_conn().execute("DELETE FROM provider_settings WHERE provider='urlhaus'")
    get_conn().commit()


def test_unknown_provider():
    client, h = _client()
    assert client.put("/api/providers", json={"id": "nope", "key": "x"}, headers=h).status_code == 404
