"""The analyst's known-good list: parsing, matching, policy, its card, API."""

from __future__ import annotations

import asyncio

import pytest
from fastapi.testclient import TestClient

from osint import known_good
from osint.detect import classify_one
from osint.policy import evaluate


@pytest.fixture(autouse=True)
def empty_list():
    known_good.ensure_schema()
    from osint.db import get_conn

    get_conn().execute("DELETE FROM known_good")
    get_conn().commit()
    known_good._changed()
    yield
    get_conn().execute("DELETE FROM known_good")
    get_conn().commit()
    known_good._changed()


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("Acme.COM", ("domain", "acme.com")),
        ("hxxps://login.acme[.]com/sso", ("domain", "login.acme.com")),
        ("203.0.113.0/24", ("cidr", "203.0.113.0/24")),
        ("203.0.113.7/32", ("ip", "203.0.113.7")),
        ("198.51.100.4", ("ip", "198.51.100.4")),
        ("44D88612FEA8A8F36DE82E1278ABB02F", ("hash", "44d88612fea8a8f36de82e1278abb02f")),
        ("Alerts@Acme.com", ("email", "alerts@acme.com")),
    ],
)
def test_parse_entry(raw, expected):
    assert known_good.parse_entry(raw) == expected


@pytest.mark.parametrize("raw, msg", [("co.uk", "public suffix"), ("10.0.0.0/4", "too broad"), ("hello", "not a domain"), ("", "Enter")])
def test_parse_refuses(raw, msg):
    with pytest.raises(known_good.KnownGoodError, match=msg):
        known_good.parse_entry(raw)


def test_matching_rules():
    known_good.add_entry("acme.com", "corp")
    known_good.add_entry("203.0.113.0/24", "egress")
    known_good.add_entry("44d88612fea8a8f36de82e1278abb02f")
    m = lambda v: known_good.match(classify_one(v))  # noqa: E731
    assert m("acme.com")["note"] == "corp"
    assert m("vpn.eu.acme.com")["value"] == "acme.com"
    assert m("https://mail.acme.com/owa") and m("ceo@acme.com")
    assert m("notacme.com") is None and m("acme.com.evil.net") is None
    assert m("203.0.113.200")["value"] == "203.0.113.0/24" and m("203.0.114.1") is None
    assert m("http://203.0.113.9/x")
    assert m("44D88612FEA8A8F36DE82E1278ABB02F")


def test_policy_lightweight_but_reserved_still_blocks():
    known_good.add_entry("acme.com", "corp")
    known_good.add_entry("10.0.0.0/8", "internal")
    d = evaluate(classify_one("www.acme.com"))
    assert d.allow_external and d.lightweight and d.reason == "on your known-good list" and "known-good" in d.tags
    assert "corp" in d.local_summary
    blocked = evaluate(classify_one("10.1.2.3"))
    assert not blocked.allow_external and blocked.reason == "private address"  # hard rule 3 first
    assert "known-good" not in evaluate(classify_one("other-site.net")).tags


def test_card_is_attributed_and_misses_say_not_found():
    from osint.providers.base import get_provider

    p = get_provider("known_good")
    known_good.add_entry("acme.com", "corp")
    hit = p.parse(asyncio.run(p.fetch(classify_one("a.acme.com"), None)), classify_one("a.acme.com"))
    assert hit.allowlist_hit and "known-good list" in hit.summary and "corp" in hit.summary
    miss = p.parse(asyncio.run(p.fetch(classify_one("b.example-x.net"), None)), classify_one("b.example-x.net"))
    assert not miss.allowlist_hit and miss.status.value == "not_found"


def test_edit_expires_cached_cards():
    from osint.db import get_conn, upsert_indicator

    iid = upsert_indicator(classify_one("cache-kg.example-y.net"))
    get_conn().execute(
        "INSERT INTO provider_results(provider, indicator_id, status, queried_at, expires_at) VALUES ('known_good', ?, 'not_found', '2026-01-01T00:00:00Z', '2099-01-01T00:00:00Z')",
        (iid,),
    )
    get_conn().commit()
    known_good.add_entry("example-y.net")
    row = get_conn().execute("SELECT expires_at FROM provider_results WHERE provider='known_good' AND indicator_id=?", (iid,)).fetchone()
    assert row["expires_at"] < "2099"


def _client():
    from osint.app import create_app

    client = TestClient(create_app())
    return client, {"X-CSRF-Token": client.get("/api/session").json()["csrf"]}


def test_api_add_many_list_remove():
    from osint.app import create_app

    assert TestClient(create_app()).post("/api/known-good", json={"value": "acme.com"}).status_code == 403
    client, h = _client()
    r = client.post("/api/known-good", json={"entries": "acme.com # corp\nzoom.us # SaaS\nco.uk\n\n198.51.100.0/24"}, headers=h)
    body = r.json()
    assert r.status_code == 200 and len(body["added"]) == 3
    assert body["errors"][0]["value"] == "co.uk"
    assert {e["value"] for e in body["entries"]} == {"acme.com", "zoom.us", "198.51.100.0/24"}
    one = client.post("/api/known-good", json={"value": "hxxps://portal.acme[.]com/x", "note": "portal"}, headers=h).json()
    assert one["added"][0]["value"] == "portal.acme.com"
    assert client.post("/api/known-good", json={"value": "nope"}, headers=h).status_code == 400
    eid = body["added"][0]["id"]
    assert client.delete(f"/api/known-good/{eid}", headers=h).json()["ok"]
    assert client.delete(f"/api/known-good/{eid}", headers=h).status_code == 404
    page = client.get("/maintain").text
    assert 'id="kg-input"' in page and "zoom.us" in page
    assert 'id="mark-known-good"' in client.get("/").text


def test_seen_banner_mentions_the_list():
    from osint import triage
    from osint.db import upsert_indicator

    known_good.add_entry("acme.com", "corp")
    seen = triage.seen_before(upsert_indicator(classify_one("hr.acme.com")))
    assert seen["known_good"]["value"] == "acme.com" and seen["new"] is False


def test_categories_default_set_and_kept_on_readd():
    e = known_good.add_entry("cat-test.example-q.com", "corp")
    assert e["category"] == "trusted"
    assert known_good.add_entry("cat-test.example-q.com", "", "ours")["category"] == "ours"
    assert known_good.add_entry("cat-test.example-q.com", "new note")["category"] == "ours"  # kept
    assert known_good.add_entry("zoom-cat.example-q.com", "", "bogus")["category"] == "trusted"
    assert known_good.category_label({"category": "approved"}) == "Approved app or vendor"


def test_old_table_gains_category_column():
    from osint.db import get_conn

    c = get_conn()
    c.execute("DROP TABLE IF EXISTS known_good")
    c.execute("CREATE TABLE known_good (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, value TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, UNIQUE (kind, value))")
    c.execute("INSERT INTO known_good(kind, value, note, created_at) VALUES ('domain', 'legacy.example-q.com', '', '2026-01-01T00:00:00Z')")
    c.commit()
    known_good.ensure_schema()
    assert known_good.list_entries()[0]["category"] == "trusted"


def test_provider_names_the_list():
    import json as _json

    from osint.models import RawResponse
    from osint.providers.base import get_provider

    p = get_provider("known_good")
    entry = {"kind": "domain", "value": "acme-q.com", "note": "corp", "category": "ours"}
    parsed = p.parse(RawResponse(status_code=200, url="local://", body=_json.dumps({"hit": True, "entry": entry}).encode()), classify_one("vpn.acme-q.com"))
    assert parsed.summary == "Ours, on your list: acme-q.com (and its subdomains) — corp."
    assert parsed.facts[0].label == "List" and parsed.facts[0].value == "Ours" and "ours" in parsed.tags
    entry["category"] = "approved"
    parsed = p.parse(RawResponse(status_code=200, url="local://", body=_json.dumps({"hit": True, "entry": entry}).encode()), classify_one("acme-q.com"))
    assert parsed.summary.startswith("Approved app or vendor, on your list")


def test_api_takes_a_category():
    from fastapi.testclient import TestClient

    from osint.app import create_app

    client = TestClient(create_app())
    h = {"X-CSRF-Token": client.get("/api/session").json()["csrf"]}
    d = client.post("/api/known-good", json={"entries": "okta-q.example-q.com # SSO\nacme-r.example-q.com", "category": "approved"}, headers=h).json()
    assert [e["category"] for e in d["added"]] == ["approved", "approved"]
    assert 'id="kg-category"' in client.get("/maintain").text
