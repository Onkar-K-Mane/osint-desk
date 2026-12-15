"""Cases, tags and notes (osint.cases) and their API and pages."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from osint import cases
from osint.db import add_analyst_verdict, forget_indicator, get_conn, init_db, upsert_indicator
from osint.detect import classify_one


@pytest.fixture(autouse=True)
def clean():
    init_db()
    c = get_conn()
    for t in ("case_indicators", "tags", "cases"):
        c.execute(f"DELETE FROM {t}")
    c.commit()
    yield


def _ind(value: str) -> int:
    return upsert_indicator(classify_one(value))


def _client():
    from osint.app import create_app

    client = TestClient(create_app())
    return client, {"X-CSRF-Token": client.get("/api/session").json()["csrf"]}


def test_tag_normalization():
    assert cases.normalize_tag("  #APT 29 ") == "apt-29"
    assert cases.normalize_tag("<script>") == "script"
    assert cases.normalize_tag("x" * 99) == "x" * cases.MAX_TAG
    assert cases.normalize_tags("Phishing, phishing,  , finance\nT1566") == ["phishing", "finance", "t1566"]
    with pytest.raises(cases.CaseError):
        cases.normalize_tags([f"t{i}" for i in range(cases.MAX_TAGS + 1)])


def test_case_lifecycle():
    ind = _ind("evil-case.example.com")
    case = cases.create_case("  INC-1   phish ", notes="first", tags="Phishing")
    assert case["title"] == "INC-1 phish" and case["status"] == "open" and case["tags"] == ["phishing"]
    case = cases.add_indicator(case["id"], indicator_id=ind)
    case = cases.add_indicator(case["id"], indicator_id=ind)  # idempotent
    assert [i["value"] for i in case["indicators"]] == ["evil-case.example.com"]
    case = cases.add_indicator(case["id"], value="hxxp://bad[.]example/login")  # defanged input accepted
    assert {i["type"] for i in case["indicators"]} == {"domain", "url"}
    with pytest.raises(cases.CaseError, match="not an IP"):
        cases.add_indicator(case["id"], value="hello world")
    case = cases.update_case(case["id"], {"status": "closed", "notes": "done", "tags": ["a", "b"]})
    assert (case["status"], case["notes"], case["tags"]) == ("closed", "done", ["a", "b"])
    with pytest.raises(cases.CaseError):
        cases.update_case(case["id"], {"status": "weird"})
    with pytest.raises(cases.CaseError):
        cases.update_case(case["id"], {"title": "   "})
    with pytest.raises(cases.CaseError, match="limited"):
        cases.update_case(case["id"], {"notes": "x" * (cases.MAX_NOTES + 1)})
    assert cases.cases_for_indicator(ind)[0]["id"] == case["id"]
    case = cases.remove_indicator(case["id"], ind)
    assert len(case["indicators"]) == 1
    cases.delete_case(case["id"])
    assert cases.get_case(case["id"]) is None
    assert get_conn().execute("SELECT COUNT(*) FROM tags WHERE kind='case'").fetchone()[0] == 0


def test_list_filters():
    a = cases.create_case("Alpha", tags="phishing", notes="beacon to c2")
    cases.create_case("Beta", tags="malware")
    cases.update_case(a["id"], {"status": "closed"})
    assert [c["title"] for c in cases.list_cases(tag="#Phishing")] == ["Alpha"]
    assert [c["title"] for c in cases.list_cases(status="open")] == ["Beta"]
    assert [c["title"] for c in cases.list_cases(q="beacon")] == ["Alpha"]
    assert [c["title"] for c in cases.list_cases()] == ["Beta", "Alpha"]  # open first


def test_forgetting_an_indicator_removes_its_links_tags_and_verdicts():
    ind = _ind("forget-me.example.org")
    case = cases.create_case("F")
    cases.add_indicator(case["id"], indicator_id=ind)
    cases.set_tags("indicator", ind, "x")
    add_analyst_verdict(ind, "benign", "")
    forget_indicator(ind)
    assert cases.get_case(case["id"])["indicators"] == []
    assert cases.get_tags("indicator", ind) == []


def test_report_is_defanged():
    ind = _ind("http://report.example/x")
    cases.set_tags("indicator", ind, "phishing")
    add_analyst_verdict(ind, "false_positive", "")
    case = cases.create_case("Report", notes="Line one", tags="t")
    cases.add_indicator(case["id"], indicator_id=ind)
    md = cases.case_markdown(case["id"])
    assert "hxxp://report[.]example/x" in md and "http://report.example" not in md
    assert "analyst: false positive" in md and "tags: phishing" in md and "Line one" in md


def test_api_csrf_and_crud():
    from osint.app import create_app

    assert TestClient(create_app()).post("/api/cases", json={"title": "x"}).status_code == 403
    client, h = _client()
    ind = _ind("api-case.example.net")
    r = client.post("/api/cases", json={"title": "API case", "tags": "Phish", "indicator_id": ind}, headers=h)
    assert r.status_code == 200
    case = r.json()
    assert case["url"] == f"/cases/{case['id']}" and case["indicators"][0]["id"] == ind
    cid = case["id"]
    assert client.post("/api/cases", json={"title": ""}, headers=h).status_code == 400
    assert client.put(f"/api/cases/{cid}", json={"notes": "n1"}, headers=h).json()["notes"] == "n1"
    assert client.put("/api/cases/999999", json={"notes": "x"}, headers=h).status_code == 404
    added = client.post(f"/api/cases/{cid}/indicators", json={"value": "8.8.4.4"}, headers=h).json()
    assert len(added["indicators"]) == 2
    assert client.post(f"/api/cases/{cid}/indicators", json={"value": "nope"}, headers=h).status_code == 400
    assert client.post("/api/cases/999999/indicators", json={"value": "8.8.4.4"}, headers=h).status_code == 404
    assert len(client.delete(f"/api/cases/{cid}/indicators/{ind}", headers=h).json()["indicators"]) == 1
    rep = client.get(f"/api/cases/{cid}/report.md")
    assert rep.status_code == 200 and "8[.]8[.]4[.]4" in rep.text
    assert client.get("/api/cases?tag=phish").json()["cases"][0]["id"] == cid
    assert client.delete(f"/api/cases/{cid}", headers=h).json() == {"ok": True}
    assert client.get(f"/api/cases/{cid}").status_code == 404


def test_indicator_tags_and_history_filter():
    client, h = _client()
    a, b = _ind("tagged-a.example.com"), _ind("tagged-b.example.com")
    assert client.put(f"/api/indicators/{a}/tags", json={"tags": "Phishing, APT 29"}, headers=h).json() == {"tags": ["phishing", "apt-29"]}
    assert client.put("/api/indicators/999999/tags", json={"tags": "x"}, headers=h).status_code == 404
    assert client.get(f"/api/indicators/{a}/tags").json()["tags"] == ["apt-29", "phishing"]
    hits = client.get("/api/search", params={"tag": "phishing"}).json()["items"]
    assert [i["id"] for i in hits] == [a] and hits[0]["tags"] == ["apt-29", "phishing"]
    hash_q = client.get("/api/search", params={"q": "#apt-29 tagged"}).json()
    assert [i["id"] for i in hash_q["items"]] == [a] and hash_q["tag"] == "apt-29"
    assert b in [i["id"] for i in client.get("/api/search", params={"q": "tagged"}).json()["items"]]
    page = client.get("/history?tag=phishing").text
    assert "#phishing" in page and "tagged-a" in page and "tagged-b" not in page
    assert {t["tag"] for t in client.get("/api/tags").json()["tags"]} == {"phishing", "apt-29"}


def test_pages_escape_analyst_text():
    client, h = _client()
    case = client.post("/api/cases", json={"title": "<img src=x onerror=alert(1)>"}, headers=h).json()
    client.put(f"/api/cases/{case['id']}", json={"notes": "</textarea><script>alert(1)</script>"}, headers=h)
    listing = client.get("/cases").text
    assert "<img src=x" not in listing and "&lt;img src=x" in listing
    detail = client.get(f"/cases/{case['id']}").text
    assert "</textarea><script>alert(1)</script>" not in detail
    assert 'id="cd-notes"' in detail and 'id="case-data"' in detail and 'href="/cases"' in detail
    assert client.get("/cases/999999", follow_redirects=False).status_code == 303


def test_lookup_bundle_carries_tags_and_cases():
    from osint.db import create_lookup

    client, h = _client()
    ind = _ind("bundle-case.example.com")
    create_lookup("casebundle1", ind, "manual", None)
    cases.set_tags("indicator", ind, "phishing")
    case = cases.create_case("Bundle")
    cases.add_indicator(case["id"], indicator_id=ind)
    b = client.get("/api/lookups/casebundle1").json()
    assert b["tags"] == ["phishing"] and b["cases"][0]["title"] == "Bundle"
