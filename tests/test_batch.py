"""Bulk import (osint.batch): parsing, per-source outcomes, the run, API and export."""

from __future__ import annotations

import asyncio
import csv
import io

import pytest
from fastapi.testclient import TestClient

from osint import batch
from osint.models import Indicator, IndicatorType


def test_csv_cells_become_separate_values():
    text = batch.upload_text("iocs.csv", 'ioc,comment\n8.8.8.8,"seen in, mail"\nhxxp://evil[.]example/x,phish\n')
    assert "8.8.8.8" in text.splitlines() and "hxxp://evil[.]example/x" in text.splitlines()
    assert batch.upload_text("iocs.tsv", "a\tb\n").splitlines() == ["a", "b"]
    assert batch.upload_text("notes.txt", "x y") == "x y"
    with pytest.raises(batch.BatchError, match="5 MB"):
        batch.upload_text("big.txt", "a" * (batch.MAX_UPLOAD_BYTES + 1))


@pytest.mark.parametrize(
    "row, expected",
    [
        ({"status": "ok", "verdict": "malicious"}, "malicious"),
        ({"status": "ok", "verdict": "suspicious"}, "suspicious"),
        ({"status": "ok", "verdict": "clean"}, "clean"),
        ({"status": "not_found"}, "clean"),
        ({"status": "ok", "verdict": None, "style": "informational"}, "info"),
        ({"status": "error"}, "error"),
        ({"status": "rate_limited"}, "error"),
        ({"status": "skipped", "skip_reason": "quota_reserved"}, "error"),
        ({"status": "skipped", "skip_reason": "link_only"}, None),
        ({"status": "no_key"}, None),
        ({"status": "skipped", "skip_reason": "bulk_keyless"}, None),
    ],
)
def test_outcome_mapping_matches_the_cards(row, expected):
    assert batch.outcome(row) == expected


def test_summary_defang_keeps_sentences_readable():
    assert batch._defang_prose("Seen at http://evil.example/x by a@b.io (not clean).") == "Seen at hxxp://evil[.]example/x by a[@]b[.]io (not clean)."


def test_limits_and_empty_input():
    async def go(text):
        return batch.create_batch(text)

    with pytest.raises(batch.BatchError, match="No indicators"):
        asyncio.run(go("nothing here"))
    many = "\n".join(f"host{i}.example.com" for i in range(batch.MAX_INDICATORS + 1))
    with pytest.raises(batch.BatchError, match="limit per batch"):
        asyncio.run(go(many))


def test_batch_runs_every_indicator_and_attributes_each_source(monkeypatch):
    calls = []

    async def fake_run_lookup(lookup_id, ind, *, trigger, skip_keyed=False, **kw):
        from osint.db import create_lookup, finish_lookup, upsert_indicator
        from osint.models import ProviderResult, ResultStatus, Verdict
        from osint.orchestrator import persist_result

        calls.append((ind.value, trigger.value, skip_keyed))
        iid = upsert_indicator(ind)
        create_lookup(lookup_id, iid, trigger.value, None)
        verdict = Verdict.MALICIOUS if ind.value.startswith("1.") else None
        persist_result(iid, lookup_id, ProviderResult(provider="threatfox", provider_name="ThreatFox", status=ResultStatus.OK, verdict=verdict, summary="=cmd|' /C calc'!A0"))
        persist_result(iid, lookup_id, ProviderResult(provider="urlhaus", provider_name="URLhaus", status=ResultStatus.NOT_FOUND))
        persist_result(iid, lookup_id, ProviderResult(provider="shodan", provider_name="Shodan", status=ResultStatus.SKIPPED, skip_reason="link_only"))
        finish_lookup(lookup_id)

    import osint.orchestrator as orch

    monkeypatch.setattr(orch, "run_lookup", fake_run_lookup)

    async def go():
        created = batch.create_batch("1.2.3.4\n9.9.9.9\nexample.org", name="t", skip_keyed=True)
        for _ in range(100):
            await asyncio.sleep(0.01)
            if len(calls) == 3:
                break
        await asyncio.sleep(0.05)
        return created

    created = asyncio.run(go())
    assert created["total"] == 3
    assert sorted(c[0] for c in calls) == ["1.2.3.4", "9.9.9.9", "example.org"]
    assert all(c[1] == "bulk" and c[2] is True for c in calls)

    view = batch.batch_view(created["id"])
    assert view["done"] == 3 and view["skip_keyed"]
    first = view["items"][0]
    assert first["outcomes"]["malicious"] == ["ThreatFox"]  # attributed, never merged
    assert first["outcomes"]["clean"] == ["URLhaus"]
    assert view["items"][1]["outcomes"]["malicious"] == []
    assert view["items"][2]["value"] == "example[.]org"  # displayed defanged

    rows = list(csv.reader(io.StringIO(batch.batch_csv(created["id"]))))
    assert rows[0][:4] == ["indicator", "type", "source", "outcome"]
    sources = {r[2] for r in rows[1:]}
    assert sources == {"ThreatFox", "URLhaus"}  # link-only sources gave no answer
    assert all(not r[6].startswith("=") for r in rows[1:])  # no spreadsheet formulas
    assert any(r[0] == "1[.]2[.]3[.]4" and r[3] == "malicious" for r in rows)


def test_keyless_only_skips_sources_that_need_a_key(monkeypatch):
    from osint import orchestrator
    from osint.db import lookup_bundle

    called = []

    async def fake_provider(spec, ind, indicator_id, lookup_id, force=False):
        from osint.models import ProviderResult, ResultStatus
        from osint.orchestrator import persist_result

        called.append(spec.id)
        res = ProviderResult(provider=spec.id, provider_name=spec.name, status=ResultStatus.NOT_FOUND)
        persist_result(indicator_id, lookup_id, res)
        return res

    monkeypatch.setattr(orchestrator, "_run_provider", fake_provider)
    from osint.models import LookupTrigger

    ind = Indicator(type=IndicatorType.DOMAIN, value="keyless-test.example", original="keyless-test.example")
    asyncio.run(orchestrator.run_lookup("bulkkeyless1", ind, trigger=LookupTrigger.BULK, skip_keyed=True))
    from osint.registry import get_registry

    specs = {s.id: s for s in get_registry().sources.values()}
    assert called and not any(specs[c].key_required() for c in called)
    skipped = [r for r in lookup_bundle("bulkkeyless1")["results"] if r["skip_reason"] == "bulk_keyless"]
    assert skipped and all(specs[r["provider"]].key_required() for r in skipped)


def _client():
    from osint.app import create_app

    client = TestClient(create_app())
    return client, {"X-CSRF-Token": client.get("/api/session").json()["csrf"]}


def test_api_and_pages(monkeypatch):
    async def quiet_run(items, skip_keyed):
        return None

    monkeypatch.setattr(batch, "_run", quiet_run)
    from osint.app import create_app

    assert TestClient(create_app()).post("/api/batches", json={"text": "8.8.8.8"}).status_code == 403  # no CSRF token
    client, h = _client()
    bad = client.post("/api/batches", json={"filename": "x.txt", "text": "nothing"}, headers=h)
    assert bad.status_code == 400 and "No indicators" in bad.json()["error"]
    r = client.post("/api/batches", json={"filename": "iocs.csv", "text": "ioc\n8.8.8.8\nexample.net\n", "keyless_only": True}, headers=h)
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 2 and body["url"] == f"/batch/{body['id']}"
    view = client.get(f"/api/batches/{body['id']}").json()
    assert [i["value"] for i in view["items"]] == ["8[.]8[.]8[.]8", "example[.]net"] and view["skip_keyed"]
    page = client.get(body["url"]).text
    assert 'id="batch-data"' in page and "iocs.csv" in page
    listing = client.get("/batch").text
    assert body["url"] in listing and 'id="batch-start"' in listing and 'href="/batch"' in listing
    exp = client.get(f"/api/batches/{body['id']}/export.csv")
    assert exp.status_code == 200 and exp.headers["content-type"].startswith("text/csv")
    assert client.get("/api/batches/nope").status_code == 404
    assert client.get("/batch/nope", follow_redirects=False).status_code == 303
