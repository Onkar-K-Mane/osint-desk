"""Fast triage: seen-before facts, bulk verdicts, bulk add to case, batch verdict columns."""

from __future__ import annotations

from fastapi.testclient import TestClient

from osint import cases, triage
from osint.db import add_analyst_verdict, create_lookup, get_conn, init_db, upsert_indicator
from osint.detect import classify_one


def _ind(value: str) -> int:
    init_db()
    return upsert_indicator(classify_one(value))


def _client():
    from osint.app import create_app

    client = TestClient(create_app())
    return client, {"X-CSRF-Token": client.get("/api/session").json()["csrf"]}


def _backdate(table: str, column: str, value: str, where: str, arg):
    get_conn().execute(f"UPDATE {table} SET {column}=? WHERE {where}", (value, arg))
    get_conn().commit()


def test_new_indicator_is_marked_new():
    iid = _ind("brand-new-triage.example.com")
    create_lookup("triagenew1", iid, "manual", None)
    seen = triage.triage_state(["triagenew1"])["triagenew1"]["seen"]
    assert seen["new"] is True and seen["prior_verdict"] is None and seen["earlier_lookups"] == 0


def test_prior_verdict_and_lookups_are_reported_but_not_todays_own_call():
    iid = _ind("seen-before-triage.example.com")
    create_lookup("triageold1", iid, "manual", None)
    _backdate("lookups", "started_at", "2026-01-01T00:00:00Z", "id=?", "triageold1")
    add_analyst_verdict(iid, "false_positive", "CDN")
    _backdate("analyst_verdicts", "created_at", "2026-01-01T00:05:00Z", "indicator_id=?", iid)
    create_lookup("triagenow1", iid, "manual", None)
    seen = triage.seen_before(iid, get_conn().execute("SELECT started_at FROM lookups WHERE id='triagenow1'").fetchone()[0])
    assert seen["new"] is False and seen["earlier_lookups"] == 1
    assert seen["prior_verdict"]["verdict"] == "false_positive" and seen["prior_verdict"]["note"] == "CDN"
    # a verdict made during the current lookup is "your call", not "seen before"
    other = _ind("fresh-call-triage.example.com")
    create_lookup("triagenow2", other, "manual", None)
    _backdate("lookups", "started_at", "2026-06-01T00:00:00Z", "id=?", "triagenow2")
    add_analyst_verdict(other, "escalated", "")
    state = triage.triage_state(["triagenow2"])["triagenow2"]
    assert state["verdict"]["verdict"] == "escalated" and state["seen"]["prior_verdict"] is None


def test_lookup_bundle_and_triage_api():
    client, h = _client()
    iid = _ind("bundle-triage.example.com")
    create_lookup("triagebundle1", iid, "manual", None)
    case = cases.create_case("Seen case")
    cases.add_indicator(case["id"], indicator_id=iid)
    b = client.get("/api/lookups/triagebundle1").json()
    assert b["seen"]["cases"][0]["title"] == "Seen case" and b["seen"]["new"] is False
    d = client.get("/api/triage", params={"lookups": "triagebundle1,missing"}).json()["lookups"]
    assert list(d) == ["triagebundle1"] and d["triagebundle1"]["indicator_id"] == iid


def test_bulk_verdict_api():
    from osint.app import create_app

    a, b = _ind("bulk-v-a.example.com"), _ind("bulk-v-b.example.com")
    assert TestClient(create_app()).post("/api/verdicts/bulk", json={"indicator_ids": [a], "verdict": "benign"}).status_code == 403
    client, h = _client()
    r = client.post("/api/verdicts/bulk", json={"indicator_ids": [a, b, a, 99999999], "verdict": "benign"}, headers=h)
    assert r.json() == {"ok": True, "updated": 2}
    rows = get_conn().execute("SELECT indicator_id FROM analyst_verdicts WHERE verdict='benign' AND indicator_id IN (?,?)", (a, b)).fetchall()
    assert len(rows) == 2  # duplicates collapsed, unknown ids ignored
    assert client.post("/api/verdicts/bulk", json={"indicator_ids": [a], "verdict": "evil"}, headers=h).status_code == 400
    assert client.post("/api/verdicts/bulk", json={"indicator_ids": "x", "verdict": "benign"}, headers=h).status_code == 400


def test_bulk_add_to_case():
    client, h = _client()
    a, b = _ind("bulk-c-a.example.com"), _ind("bulk-c-b.example.com")
    case = client.post("/api/cases", json={"title": "Bulk add"}, headers=h).json()
    r = client.post(f"/api/cases/{case['id']}/indicators", json={"indicator_ids": [a, b]}, headers=h)
    assert sorted(i["id"] for i in r.json()["indicators"]) == sorted([a, b])
    assert client.post("/api/cases/999999/indicators", json={"indicator_ids": [a]}, headers=h).status_code == 404


def test_batch_view_carries_verdicts(monkeypatch):
    import asyncio

    from osint import batch

    async def quiet(items, skip_keyed):
        return None

    monkeypatch.setattr(batch, "_run", quiet)

    async def make():
        return batch.create_batch("batch-v.example.org")

    created = asyncio.run(make())
    item = get_conn().execute("SELECT lookup_id FROM batch_items WHERE batch_id=?", (created["id"],)).fetchone()
    iid = _ind("batch-v.example.org")
    create_lookup(item["lookup_id"], iid, "bulk", None)
    add_analyst_verdict(iid, "monitoring", "")
    _backdate("analyst_verdicts", "created_at", "2025-01-01T00:00:00Z", "indicator_id=?", iid)
    _backdate("batches", "created_at", "2025-06-01T00:00:00Z", "id=?", created["id"])
    add_analyst_verdict(iid, "escalated", "")  # made during the batch: "your call", not "seen"
    view = batch.batch_view(created["id"])["items"][0]
    assert view["indicator_id"] == iid and view["verdict"]["verdict"] == "escalated"
    assert view["prior_verdict"]["verdict"] == "monitoring"
    assert "analyst_verdict" in batch.batch_csv(created["id"]).splitlines()[0]


def test_pages_include_triage_controls():
    client, _ = _client()
    assert 'id="seen-before"' in client.get("/").text
    from osint.db import get_conn as gc

    row = gc().execute("SELECT id FROM batches LIMIT 1").fetchone()
    if row:
        page = client.get(f"/batch/{row['id']}").text
        assert 'id="bt-verdict"' in page and 'id="bt-sort"' in page
