"""SANS ISC, Pulsedive, Feodo Tracker, ET compromised, CINS Army, Tor exit list."""

from __future__ import annotations

import asyncio
import json

import pytest
from fastapi.testclient import TestClient

from osint.models import Indicator, IndicatorType, RawResponse, ResultStatus, Verdict
from osint.providers.base import Ctx, get_provider
from osint.providers.feeds import FEEDS, parse_ip_lines
from osint.registry import get_registry
from osint.verdict import map_verdict

NEW = ["sans_isc", "pulsedive", "feodo", "et_compromised", "cins_army", "tor_exit"]
FEED_IDS = ["feodo", "et_compromised", "cins_army", "tor_exit"]


def ip(v="203.0.113.9"):
    return Indicator(type=IndicatorType.IP, value=v, original=v)


def verdict(pid, parsed, status=None):
    return map_verdict(get_registry().get(pid), parsed, status or parsed.status)


def raw(body, code=200):
    return RawResponse(status_code=code, body=json.dumps(body).encode())


@pytest.fixture(autouse=True)
def clean_feeds():
    FEEDS.clear()
    yield
    FEEDS.clear()


def test_every_new_source_is_registered_with_a_provider():
    reg = get_registry()
    for pid in NEW:
        spec = reg.get(pid)
        assert spec and spec.mode == "api", pid
        assert get_provider(pid) is not None, pid
        assert not spec.key_required(), f"{pid} must work without a key"


def test_link_only_sources_are_untouched():
    # Hard rule 2: Spamhaus etc. stay links, never API cards.
    reg = get_registry()
    for pid in ("spamhaus", "talos", "shodan", "censys"):
        spec = reg.get(pid)
        if spec:
            assert spec.mode == "link_only", pid


# ---- feeds -----------------------------------------------------------------


def test_parse_ip_lines_skips_comments_and_junk():
    text = "# header\n1.2.3.4\n5.6.7.8 # note\n; spamhaus style\nnot-an-ip\n2001:db8::1\n\n"
    assert set(parse_ip_lines(text)) == {"1.2.3.4", "5.6.7.8", "2001:db8::1"}


def test_feodo_feed_parsing():
    rows = [
        {"ip_address": "198.51.100.5", "port": 443, "status": "online", "malware": "QakBot", "as_name": "X", "first_seen": "2026-12-01"},
        {"ip_address": "", "port": 1},
    ]
    entries = get_provider("feodo").parse_feed(json.dumps(rows))
    assert list(entries) == ["198.51.100.5"]
    assert entries["198.51.100.5"]["malware"] == "QakBot"


class _NoHttp:
    async def get(self, *a, **k):
        raise AssertionError("seeded feed must not download")


def _lookup(pid, value):
    prov = get_provider(pid)
    FEEDS.put(prov.feed_url, {"198.51.100.5": {"malware": "QakBot", "port": 443, "status": "online"}})
    ctx = Ctx(_NoHttp(), get_registry().get(pid))
    r = asyncio.run(prov.fetch(ip(value), ctx))
    return prov.parse(r, ip(value)), r


@pytest.mark.parametrize("pid, expected", [("feodo", Verdict.MALICIOUS), ("et_compromised", Verdict.SUSPICIOUS), ("cins_army", Verdict.SUSPICIOUS), ("tor_exit", Verdict.INFO)])
def test_feed_hit_verdicts(pid, expected):
    parsed, r = _lookup(pid, "198.51.100.5")
    assert parsed.status == ResultStatus.OK
    assert verdict(pid, parsed) == expected
    body = json.loads(r.body)
    assert body["listed"] and body["feed_entries"] == 1  # only the hit is stored, not the list


@pytest.mark.parametrize("pid", FEED_IDS)
def test_feed_miss_is_not_found_never_benign(pid):
    parsed, _ = _lookup(pid, "203.0.113.200")
    assert parsed.status == ResultStatus.NOT_FOUND
    assert verdict(pid, parsed) is None


def test_feodo_offline_c2_is_only_suspicious():
    prov = get_provider("feodo")
    FEEDS.put(prov.feed_url, {"198.51.100.6": {"malware": "Emotet", "status": "offline"}})
    r = asyncio.run(prov.fetch(ip("198.51.100.6"), Ctx(_NoHttp(), get_registry().get("feodo"))))
    assert verdict("feodo", prov.parse(r, ip("198.51.100.6"))) == Verdict.SUSPICIOUS


def test_pulsedive_keyless_calls_are_spaced(monkeypatch):
    import time

    from osint.providers import pulsedive

    monkeypatch.delenv("PULSEDIVE_API_KEY", raising=False)
    monkeypatch.setattr(pulsedive, "KEYLESS_SPACING_S", 0.2)
    stamps = []

    async def fake_get(ctx, url, params=None, headers=None):
        stamps.append(time.monotonic())
        return raw({"error": "Indicator not found."}, 404)

    monkeypatch.setattr(pulsedive, "http_get", fake_get)
    prov = pulsedive.Pulsedive()
    ctx = Ctx(None, get_registry().get("pulsedive"))

    async def burst():
        await asyncio.gather(*(prov.fetch(ip(), ctx) for _ in range(3)))

    asyncio.run(burst())
    assert all(b - a >= 0.19 for a, b in zip(stamps, stamps[1:]))


def test_feodo_hit_wording_and_tags():
    parsed, _ = _lookup("feodo", "198.51.100.5")
    assert parsed.summary == "QakBot C2 on port 443 (online)"
    assert "botnet-c2" in parsed.tags and "qakbot" in parsed.tags


class _FakeResp:
    def __init__(self, code, text):
        self.status_code, self.text = code, text


class _CountingHttp:
    def __init__(self, responses):
        self.responses, self.calls = list(responses), 0

    async def get(self, url, **kw):
        self.calls += 1
        r = self.responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def test_feed_downloaded_once_then_cached():
    prov = get_provider("cins_army")
    http = _CountingHttp([_FakeResp(200, "198.51.100.7\n")])
    ctx = Ctx(http, get_registry().get("cins_army"))
    for _ in range(3):
        asyncio.run(prov.fetch(ip("198.51.100.7"), ctx))
    assert http.calls == 1


def test_feed_failure_serves_stale_copy_then_errors_without_one():
    prov = get_provider("et_compromised")
    spec = get_registry().get("et_compromised")
    http = _CountingHttp([_FakeResp(200, "198.51.100.8\n"), RuntimeError("down")])
    ctx = Ctx(http, spec)
    asyncio.run(prov.fetch(ip("198.51.100.8"), ctx))
    FEEDS._feeds[prov.feed_url].fetched = 0  # expire it
    r = asyncio.run(prov.fetch(ip("198.51.100.8"), ctx))
    parsed = prov.parse(r, ip("198.51.100.8"))
    assert parsed.status == ResultStatus.OK
    assert any("stale" in f.value for f in parsed.facts)
    FEEDS.clear()
    r = asyncio.run(prov.fetch(ip("198.51.100.8"), Ctx(_CountingHttp([_FakeResp(503, "")]), spec)))
    assert prov.parse(r, ip("198.51.100.8")).status == ResultStatus.ERROR


# ---- SANS ISC ----------------------------------------------------------------


def test_sans_isc_reports():
    body = {"ip": {"number": "203.0.113.9", "count": 12, "attacks": 340, "mindate": "2026-11-01", "maxdate": "2026-12-14", "asname": "EXAMPLE", "as": 64500, "ascountry": "XX", "threatfeeds": {"ciarmy": {}, "blocklistde22": {}}}}
    parsed = get_provider("sans_isc").parse(raw(body), ip())
    assert parsed.score == 340
    assert verdict("sans_isc", parsed) == Verdict.MALICIOUS
    assert "isc-feed:ciarmy" in parsed.tags
    assert parsed.summary == "12 sensor reports, 340 targets"


def test_sans_isc_empty_record_is_unknown():
    body = {"ip": {"number": "203.0.113.9", "count": None, "attacks": None, "asname": "EXAMPLE"}}
    parsed = get_provider("sans_isc").parse(raw(body), ip())
    assert parsed.score == 0
    assert verdict("sans_isc", parsed) == Verdict.UNKNOWN
    assert "not clean" in parsed.summary


# ---- Pulsedive ---------------------------------------------------------------


@pytest.mark.parametrize("risk, expected", [("critical", Verdict.MALICIOUS), ("high", Verdict.MALICIOUS), ("medium", Verdict.SUSPICIOUS), ("low", Verdict.UNKNOWN), ("none", Verdict.UNKNOWN)])
def test_pulsedive_risk_levels(risk, expected):
    body = {"indicator": "203.0.113.9", "risk": risk, "threats": [{"name": "Cobalt Strike"}], "feeds": [{"name": "Brute Force Hosts"}], "riskfactors": [{"description": "found in threat feeds"}]}
    parsed = get_provider("pulsedive").parse(raw(body), ip())
    assert verdict("pulsedive", parsed) == expected
    assert parsed.summary.startswith(f"Risk {risk}")


def test_pulsedive_not_found():
    parsed = get_provider("pulsedive").parse(raw({"error": "Indicator not found."}, 404), ip())
    assert parsed.status == ResultStatus.NOT_FOUND


def test_pulsedive_key_is_optional_and_never_in_the_stored_url(monkeypatch):
    spec = get_registry().get("pulsedive")
    assert spec.key_env == "PULSEDIVE_API_KEY" and spec.key_optional
    from osint.providers.base import _redact_url

    monkeypatch.setenv("PULSEDIVE_API_KEY", "pd-secret-123")
    assert "pd-secret-123" not in _redact_url("https://pulsedive.com/api/info.php?key=pd-secret-123", spec)


def test_optional_key_shown_on_providers_page_and_not_counted_as_missing(monkeypatch):
    monkeypatch.delenv("PULSEDIVE_API_KEY", raising=False)
    from osint.app import create_app

    page = TestClient(create_app()).get("/providers").text
    assert "Works without a key" in page
    api = {p["id"]: p for p in TestClient(create_app()).get("/api/providers").json()["providers"]}
    assert api["pulsedive"]["key_optional"] is True
