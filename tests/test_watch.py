"""Watch open cases: due list, per-source change detection, API, scheduler switch."""

from __future__ import annotations

import asyncio

import pytest
from fastapi.testclient import TestClient

from osint import cases, watch
from osint.db import create_lookup, finish_lookup, get_conn, init_db, persist_result, upsert_indicator
from osint.detect import classify_one
from osint.models import ProviderResult, ResultStatus, Verdict


@pytest.fixture(autouse=True)
def clean():
    watch.ensure_schema()
    c = get_conn()
    for t in ("watch_changes", "watch_state", "case_indicators", "tags", "cases"):
        c.execute(f"DELETE FROM {t}")
    c.execute("DELETE FROM db_meta WHERE key='watch_enabled'")
    c.commit()
    yield


def _lookup(lookup_id, iid, results, started):
    create_lookup(lookup_id, iid, "manual", None)
    get_conn().execute("UPDATE lookups SET started_at=? WHERE id=?", (started, lookup_id))
    get_conn().commit()
    for provider, status, verdict in results:
        persist_result(iid, lookup_id, ProviderResult(provider=provider, provider_name=provider, status=status, verdict=verdict, summary=f"{provider} said {verdict}"))
    finish_lookup(lookup_id)


def test_due_indicators_only_open_cases_and_respects_interval():
    a, b = upsert_indicator(classify_one("watch-a.example-w.net")), upsert_indicator(classify_one("watch-b.example-w.net"))
    open_case = cases.create_case("Open")
    closed = cases.create_case("Closed")
    cases.add_indicator(open_case["id"], indicator_id=a)
    cases.add_indicator(closed["id"], indicator_id=b)
    cases.update_case(closed["id"], {"status": "closed"})
    assert [r["id"] for r in watch.due_indicators()] == [a]
    get_conn().execute("INSERT INTO watch_state(indicator_id, last_checked) VALUES (?, '2999-01-01T00:00:00Z')", (a,))
    get_conn().commit()
    assert watch.due_indicators() == []
    assert [r["id"] for r in watch.due_indicators(force=True)] == [a]
    assert [r["id"] for r in watch.due_indicators(closed["id"], force=True)] == [b]  # re-check now works on any case


def test_changes_are_per_source_and_ignore_errors_and_new_sources():
    iid = upsert_indicator(classify_one("watch-c.example-w.net"))
    _lookup("watchold1", iid, [("virustotal", ResultStatus.OK, None), ("urlhaus", ResultStatus.NOT_FOUND, None), ("otx", ResultStatus.OK, Verdict.SUSPICIOUS)], "2026-01-01T00:00:00Z")
    _lookup(
        "watchnew1",
        iid,
        [("virustotal", ResultStatus.OK, Verdict.MALICIOUS), ("urlhaus", ResultStatus.NOT_FOUND, None), ("otx", ResultStatus.ERROR, None), ("threatfox", ResultStatus.OK, Verdict.MALICIOUS)],
        "2026-02-01T00:00:00Z",
    )
    changes = watch.record_changes(iid, "watchnew1")
    assert changes == [{"provider": "virustotal", "before": "clean", "after": "malicious"}]  # otx error and new threatfox ignored


def test_check_runs_a_watch_lookup_and_records(monkeypatch):
    iid = upsert_indicator(classify_one("watch-d.example-w.net"))
    _lookup("watchold2", iid, [("virustotal", ResultStatus.OK, None)], "2026-01-01T00:00:00Z")
    case = cases.create_case("W")
    cases.add_indicator(case["id"], indicator_id=iid)
    triggers = []

    async def fake_run_lookup(lookup_id, ind, *, trigger, **kw):
        triggers.append(trigger.value)
        create_lookup(lookup_id, iid, trigger.value, None)
        persist_result(iid, lookup_id, ProviderResult(provider="virustotal", provider_name="VirusTotal", status=ResultStatus.OK, verdict=Verdict.MALICIOUS, summary="5/90"))
        finish_lookup(lookup_id)

    import osint.orchestrator as orch

    monkeypatch.setattr(orch, "run_lookup", fake_run_lookup)
    result = asyncio.run(watch.run_watch())
    assert result == {"checked": 1, "changes": 1, "busy": 0} and triggers == ["watch"]
    assert watch.unseen_count() == 1 and watch.unseen_by_case() == {case["id"]: 1}
    ch = watch.changes_for_case(case["id"])[0]
    assert ch["provider_name"] == "VirusTotal" and ch["after"] == "malicious" and ch["summary"] == "5/90"
    assert watch.due_indicators() == []  # checked now
    assert watch.mark_seen(case["id"]) == 1 and watch.unseen_count() == 0
    from osint import triage

    assert triage.seen_before(iid)["earlier_lookups"] == 1  # watch re-checks are not "your" lookups


def test_switch_and_env(monkeypatch):
    assert watch.enabled()
    watch.set_enabled(False)
    assert not watch.enabled()
    watch.set_enabled(True)
    monkeypatch.setenv("OSINT_WATCH_HOURS", "0")
    assert not watch.enabled() and watch.interval_hours() == 0


def test_api(monkeypatch):
    from osint.app import create_app

    async def quiet(case_id=None, force=False):
        return {"checked": 0, "changes": 0, "busy": 0}

    monkeypatch.setattr(watch, "run_watch", quiet)
    client = TestClient(create_app())
    h = {"X-CSRF-Token": client.get("/api/session").json()["csrf"]}
    assert client.put("/api/watch", json={"enabled": False}, headers=h).json()["enabled"] is False
    assert client.get("/api/watch").json()["enabled"] is False
    client.put("/api/watch", json={"enabled": True}, headers=h)
    iid = upsert_indicator(classify_one("watch-e.example-w.net"))
    case = cases.create_case("API watch")
    cases.add_indicator(case["id"], indicator_id=iid)
    assert client.post(f"/api/cases/{case['id']}/recheck", headers=h).json() == {"started": 1}
    assert client.post("/api/cases/999999/recheck", headers=h).status_code == 404
    assert TestClient(create_app()).post(f"/api/cases/{case['id']}/recheck").status_code == 403
    get_conn().execute("INSERT INTO watch_changes(indicator_id, provider, before, after, lookup_id, created_at) VALUES (?, 'otx', 'clean', 'suspicious', 'x', '2026-12-01T00:00:00Z')", (iid,))
    get_conn().commit()
    assert len(client.get(f"/api/cases/{case['id']}/changes").json()["changes"]) == 1
    page = client.get(f"/cases/{case['id']}").text
    assert 'id="cd-recheck"' in page and 'id="changes-data"' in page
    assert 'class="nav-badge"' in client.get("/cases").text and "● 1 change" in client.get("/cases").text
    assert client.post(f"/api/cases/{case['id']}/changes/seen", headers=h).json() == {"marked": 1}
