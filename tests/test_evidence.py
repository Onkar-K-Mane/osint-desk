"""Evidence weight per source: kind, recency, strength (osint/evidence.py)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from osint import evidence
from osint.detect import classify_one
from osint.models import Fact, ProviderResult, RawResponse, ResultStatus, Verdict

NOW = datetime(2026, 12, 15, tzinfo=timezone.utc)


def F(**kw):
    return [{"label": k.replace("_", " "), "value": v} for k, v in kw.items()]


def test_kinds_come_from_sources_yaml_with_tier_fallback():
    assert evidence.kind_for("virustotal", "reputation") == "engines"
    assert evidence.kind_for("urlhaus", "reputation") == "blocklist"
    assert evidence.kind_for("abuseipdb", "reputation") == "community"
    assert evidence.kind_for("triage", "sandbox") == "sandbox"
    assert evidence.kind_for("rdap", "facts") == "context"
    assert evidence.kind_for("unknown-thing", "sandbox") == "sandbox"


def test_reported_prefers_last_seen_then_labels():
    r = evidence.reported("abuseipdb", [], datetime(2026, 12, 10, tzinfo=timezone.utc), True, NOW)
    assert r == {"date": "2026-12-10", "label": "last reported", "days": 5, "freshness": "fresh"}
    r = evidence.reported("threatfox", [{"label": "First seen", "value": "2024-06-01 10:00:00 UTC"}], None, True, NOW)
    assert r["label"] == "first seen" and r["freshness"] == "stale"
    r = evidence.reported("sans_isc", [{"label": "Seen", "value": "2026-01-01 to 2026-08-01"}], None, True, NOW)
    assert r["date"] == "2026-08-01" and r["freshness"] == "aging"
    # a "last" date beats a "first" date
    r = evidence.reported("x", [{"label": "First seen", "value": "2020-01-01"}, {"label": "Last online", "value": "2026-12-01"}], None, True, NOW)
    assert r["label"] == "last online"
    assert evidence.reported("cins_army", [], None, True, NOW)["label"] == "on the current list"
    assert evidence.reported("cins_army", [], None, False, NOW) is None
    assert evidence.reported("x", [{"label": "Last seen", "value": "garbage"}], None, True, NOW) is None


def test_strength_in_source_units():
    vt = evidence.strength("virustotal", F(Malicious_engines="2", Suspicious_engines="0", Harmless="60", Undetected="28"))
    assert vt == {"text": "2/90 engines", "weak": True}
    assert evidence.strength("virustotal", F(Malicious_engines="40", Suspicious_engines="2", Harmless="30", Undetected="18"))["weak"] is False
    assert evidence.strength("abuseipdb", F(Confidence="25")) == {"text": "confidence 25%", "weak": True}
    assert evidence.strength("otx", F(Pulses="7")) == {"text": "7 pulses", "weak": False}
    assert evidence.strength("rdap", F(Registrar="x")) is None


def test_public_dict_carries_evidence():
    r = ProviderResult(
        provider="virustotal", provider_name="VirusTotal", status=ResultStatus.OK, verdict=Verdict.MALICIOUS,
        facts=[Fact("Malicious engines", "3"), Fact("Suspicious engines", "0"), Fact("Harmless", "50"), Fact("Undetected", "37"), Fact("Last analysis", (datetime.now(timezone.utc) - timedelta(days=2)).strftime("%Y-%m-%d"))],
    )
    ev = r.to_public_dict()["evidence"]
    assert ev["kind_label"] == "multi-engine scan" and ev["strength"]["text"] == "3/90 engines" and ev["strength"]["weak"]
    assert ev["reported"]["label"] == "last analysed" and ev["reported"]["days"] == 2
    err = ProviderResult(provider="virustotal", provider_name="VirusTotal", status=ResultStatus.ERROR).to_public_dict()["evidence"]
    assert err["reported"] is None and err["strength"] is None


def test_providers_now_report_dates():
    from osint.providers.base import get_provider

    vt = get_provider("virustotal").parse(
        RawResponse(status_code=200, url="x", body=json.dumps({"data": {"attributes": {"last_analysis_stats": {"malicious": 1}, "last_analysis_date": 1765756800}}}).encode()),
        classify_one("45.33.32.156"),
    )
    assert any(f.label == "Last analysis" and f.value == "2025-12-15" for f in vt.facts)
    otx = get_provider("otx").parse(
        RawResponse(status_code=200, url="x", body=json.dumps({"pulse_info": {"count": 2, "pulses": [{"modified": "2026-03-01T00:00:00"}, {"modified": "2026-11-20T10:00:00"}]}}).encode()),
        classify_one("45.33.32.156"),
    )
    assert any(f.label == "Last pulse" and f.value == "2026-11-20" for f in otx.facts)
    us = get_provider("urlscan_search").parse(
        RawResponse(status_code=200, url="x", body=json.dumps({"total": 1, "results": [{"task": {"time": "2026-12-01T12:00:00Z"}, "page": {}}]}).encode()),
        classify_one("evil-ev.example-z.com"),
    )
    assert any(f.label == "Last scan" and f.value == "2026-12-01" for f in us.facts)


def test_cached_results_keep_their_dates():
    from osint.db import create_lookup, get_conn, init_db, persist_result, row_to_result, upsert_indicator

    init_db()
    iid = upsert_indicator(classify_one("45.33.32.157"))
    create_lookup("evcache1", iid, "manual", None)
    persist_result(iid, "evcache1", ProviderResult(provider="abuseipdb", provider_name="AbuseIPDB", status=ResultStatus.OK, last_seen=datetime(2026, 12, 1, tzinfo=timezone.utc)))
    row = get_conn().execute("SELECT * FROM provider_results WHERE indicator_id=? AND provider='abuseipdb' ORDER BY id DESC", (iid,)).fetchone()
    assert row_to_result(row, "AbuseIPDB").last_seen.strftime("%Y-%m-%d") == "2026-12-01"
