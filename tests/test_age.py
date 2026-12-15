"""Domain and certificate age signals (RDAP, crt.sh) and the bulk column."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from osint import age
from osint.detect import classify_one
from osint.models import RawResponse

NOW = datetime.now(timezone.utc)


def _iso(days_ago: int) -> str:
    return (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.mark.parametrize("days, text", [(0, "less than a day"), (1, "1 day"), (12, "12 days"), (90, "3 months"), (800, "2 years")])
def test_age_text(days, text):
    assert age.age_text(days) == text


def test_age_days_and_tags():
    assert age.age_days(_iso(10)) == 10
    assert age.age_days("2020-01-01") > 1000
    assert age.age_days("garbage") is None
    assert age.age_tags(5, "domain") == ["newly-registered"]
    assert age.age_tags(100, "domain") == ["young-domain"]
    assert age.age_tags(400, "domain") == []
    assert age.age_tags(5, "cert") == ["new-certificate-history"]
    assert age.age_tags(None, "domain") == []


def _rdap(days_ago):
    from osint.providers.base import get_provider

    p = get_provider("rdap")
    body = json.dumps({"ldhName": "evil-new.com", "events": [{"eventAction": "registration", "eventDate": _iso(days_ago)}, {"eventAction": "last changed", "eventDate": _iso(1)}]}).encode()
    return p.parse(RawResponse(status_code=200, body=body, url="x"), classify_one("login.evil-new.com"))


def test_rdap_reports_age_first_and_tags_new_domains():
    parsed = _rdap(12)
    labels = [f.label for f in parsed.facts]
    assert labels[:3] == ["Registered", "Domain age", "Last changed"]
    assert parsed.facts[1].value == "12 days"
    assert "Registered domain" in labels  # the subdomain was looked up via its registered domain
    assert "newly-registered" in parsed.tags and "(12 days ago)" in parsed.summary
    assert "young-domain" in _rdap(100).tags and not _rdap(4000).tags


def test_rdap_queries_the_registered_domain():
    import asyncio

    from osint.providers import rdap

    seen = {}

    async def fake_get(ctx, url, **kw):
        seen["url"] = url
        return RawResponse(status_code=404, body=b"", url=url)

    orig = rdap.http_get
    rdap.http_get = fake_get
    try:
        asyncio.run(rdap.RDAP().fetch(classify_one("a.b.login.evil-new.co.uk"), None))
    finally:
        rdap.http_get = orig
    assert seen["url"] == "https://rdap.org/domain/evil-new.co.uk"


def test_crtsh_reports_first_certificate():
    from osint.providers.base import get_provider

    p = get_provider("crtsh")
    body = json.dumps([{"name_value": "x.evil-new.com", "not_before": _iso(3), "not_after": _iso(-80), "issuer_name": "R3"}]).encode()
    parsed = p.parse(RawResponse(status_code=200, body=body, url="x"), classify_one("evil-new.com"))
    facts = {f.label: f.value for f in parsed.facts}
    assert facts["Certificate history"] == "3 days" and "First certificate" in facts
    assert parsed.tags == ["new-certificate-history"]


def test_bulk_rows_carry_registration_from_the_domain_child(monkeypatch):
    import asyncio

    from osint import batch
    from osint.db import create_lookup, get_conn, persist_result, upsert_indicator
    from osint.models import Fact, ProviderResult, ResultStatus

    async def quiet(items, skip_keyed):
        return None

    monkeypatch.setattr(batch, "_run", quiet)

    async def make():
        return batch.create_batch("hxxp://login.age-test-new.com/x")

    created = asyncio.run(make())
    lid = get_conn().execute("SELECT lookup_id FROM batch_items WHERE batch_id=?", (created["id"],)).fetchone()[0]
    url_id = upsert_indicator(classify_one("http://login.age-test-new.com/x"))
    dom_id = upsert_indicator(classify_one("login.age-test-new.com"))
    create_lookup(lid, url_id, "bulk", None)
    create_lookup(lid + "c", dom_id, "auto_child", lid)
    persist_result(dom_id, lid + "c", ProviderResult(provider="rdap", provider_name="RDAP", status=ResultStatus.OK, facts=[Fact("Registered", _iso(5)[:10]), Fact("Domain age", "5 days")]))
    item = batch.batch_view(created["id"])["items"][0]
    assert item["registered"] == _iso(5)[:10] and item["domain_age_days"] == 5
    assert batch.batch_csv(created["id"]).splitlines()[0].endswith("domain_registered")
