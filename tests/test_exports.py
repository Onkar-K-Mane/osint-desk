"""Exports: ticket text (defanged, attributed), MISP event JSON and block lists (live values)."""

from __future__ import annotations

import json
import uuid

import pytest
from fastapi.testclient import TestClient

from osint import cases, exports, known_good
from osint.db import create_lookup, finish_lookup, get_conn, persist_result, add_analyst_verdict, upsert_indicator
from osint.detect import classify_one
from osint.models import AnalystVerdict, ProviderResult, ResultStatus, Verdict


@pytest.fixture()
def case():
    known_good.ensure_schema()
    c = get_conn()
    for t in ("case_indicators", "cases", "known_good"):
        c.execute(f"DELETE FROM {t}")
    c.commit()
    known_good._changed()
    case = cases.create_case("Phish wave 12")
    cases.update_case(case["id"], {"notes": "User clicked the link."})
    vals = {
        "bad": ("45.33.32.156", AnalystVerdict.ESCALATED, [("virustotal", Verdict.MALICIOUS, "7/90 engines"), ("abuseipdb", Verdict.SUSPICIOUS, "score 60")]),
        "dom": ("evil-export.example-x.com", AnalystVerdict.ESCALATED, [("urlhaus", Verdict.MALICIOUS, "payload at http://evil-export.example-x.com/a")]),
        "mon": ("1.0.0.1", AnalystVerdict.MONITORING, []),
        "fp": ("8.8.4.4", AnalystVerdict.FALSE_POSITIVE, [("otx", Verdict.SUSPICIOUS, "1 pulse")]),
        "hash": ("44d88612fea8a8f36de82e1278abb02f", AnalystVerdict.ESCALATED, []),
        "priv": ("10.1.2.3", AnalystVerdict.ESCALATED, []),
        "kg": ("cdn.example-ok.com", AnalystVerdict.ESCALATED, []),
        "none": ("x@phish-export.example-x.com", None, []),
    }
    for key, (value, verdict, results) in vals.items():
        iid = upsert_indicator(classify_one(value))
        lid = "exp" + key + uuid.uuid4().hex[:8]
        create_lookup(lid, iid, "manual", None)
        for provider, v, summary in results:
            persist_result(iid, lid, ProviderResult(provider=provider, provider_name=provider, status=ResultStatus.OK, verdict=v, summary=summary))
        finish_lookup(lid)
        if verdict:
            add_analyst_verdict(iid, verdict.value, "")
        cases.add_indicator(case["id"], indicator_id=iid)
    known_good.add_entry("example-ok.com", "our CDN")
    return case


def test_ticket_text_is_defanged_and_attributed(case):
    rows = exports.rows_for_case(case["id"])
    text = exports.ticket("Phish wave 12", rows, notes="User clicked the link.")
    assert "45[.]33[.]32[.]156" in text and "45.33.32.156" not in text
    assert "VirusTotal: malicious (7/90 engines)" in text and "AbuseIPDB: suspicious" in text
    assert "hxxp://evil-export[.]example-x[.]com/a" in text  # source prose defanged too
    assert "8 indicators: 5 escalated, 1 monitoring, 1 false positive, 1 undecided." in text
    assert "User clicked the link." in text and "own result" in text
    jira = exports.ticket("Phish wave 12", rows, flavor="jira")
    assert jira.startswith("h3. Phish wave 12") and "||Indicator||Type||Analyst call||What sources said||" in jira
    assert "|{{45[.]33[.]32[.]156}}|ip|Escalated|VirusTotal: malicious" in jira


def test_misp_event(case):
    ev = exports.misp_event("Phish wave 12", exports.rows_for_case(case["id"]), tlp="green")["Event"]
    assert ev["Tag"] == [{"name": "tlp:green"}] and ev["distribution"] == "0" and ev["published"] is False
    by = {a["value"]: a for a in ev["Attribute"]}
    assert "8.8.4.4" not in by  # false positive left out
    assert by["45.33.32.156"]["type"] == "ip-dst" and by["45.33.32.156"]["to_ids"] is True
    assert by["1.0.0.1"]["to_ids"] is False  # monitoring: context, not detection
    assert by["44d88612fea8a8f36de82e1278abb02f"]["type"] == "md5"
    assert by["x@phish-export.example-x.com"]["type"] == "email-src"
    assert "VirusTotal: malicious" in by["45.33.32.156"]["comment"]
    assert exports.misp_event("t", [], tlp="bogus")["Event"]["Tag"] == [{"name": "tlp:amber"}]


def test_block_list_filters(case):
    rows = exports.rows_for_case(case["id"])
    text, n = exports.block_list(rows)
    assert n == 3
    assert text == "# ip\n45.33.32.156\n\n# domain\nevil-export.example-x.com\n\n# hash\n44d88612fea8a8f36de82e1278abb02f\n"
    # private IP, known-good and false positive never appear, even when asked for more
    text, n = exports.block_list(rows, verdicts={"escalated", "monitoring", "undecided"})
    assert "10.1.2.3" not in text and "cdn.example-ok.com" not in text and "8.8.4.4" not in text and "1.0.0.1" in text
    assert exports.block_list(rows, only_type="ip") == ("45.33.32.156\n", 1)
    assert exports.parse_verdicts("monitoring,bogus") == {"monitoring"} and exports.parse_verdicts("") == {"escalated"}


def test_api(case):
    from osint.app import create_app

    client = TestClient(create_app())
    base = f"/api/cases/{case['id']}/export"
    assert "45[.]33[.]32[.]156" in client.get(base + "?format=text").text
    r = client.get(base + "?format=misp&tlp=red")
    assert "attachment" in r.headers["content-disposition"] and json.loads(r.text)["Event"]["Tag"][0]["name"] == "tlp:red"
    r = client.get(base + "?format=blocklist&type=domain")
    assert r.text == "evil-export.example-x.com\n" and r.headers["x-count"] == "1" and "blocklist-domain.txt" in r.headers["content-disposition"]
    assert client.get(base + "?format=nope").status_code == 400
    assert client.get("/api/cases/999999/export").status_code == 404
    assert client.get("/api/batches/nope/export").status_code == 404
    page = client.get(f"/cases/{case['id']}").text
    assert 'class="export-menu"' in page and 'data-fmt="misp"' in page
