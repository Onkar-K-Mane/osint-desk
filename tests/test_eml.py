"""Phishing email (.eml) parsing and its API."""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from osint import eml

SAMPLE = (Path(__file__).parent / "fixtures" / "phish.eml").read_bytes()


def _by_value(parsed):
    return {i["value"]: i for i in parsed["indicators"]}


def test_sample_email_is_labelled():
    p = eml.parse_eml(SAMPLE)
    assert p["subject"] == "Action required: confirm your account"
    assert p["auth"] == {"spf": "fail", "dkim": "none", "dmarc": "fail"}
    got = _by_value(p)
    assert got["45.33.32.156"]["labels"] == ["sender IP (first external hop)"]
    assert "10.1.2.3" not in got and "10.1.2.4" not in got  # internal hops left out
    assert p["ipv6_in_headers"] == ["2001:db8::5"] and not any(":" in v and v.count(":") > 1 for v in got if "/" not in v)
    assert "X-Originating-IP header" in got["1.0.0.1"]["labels"]
    assert "From address" in got["security@paypa1-secure.com"]["labels"]
    assert {"From domain", "Message-ID domain"} <= set(got["paypa1-secure.com"]["labels"])
    assert "Reply-To domain" in got["collect-replies.org"]["labels"]
    assert "Return-Path domain" in got["mailer-x.example-bulk.net"]["labels"]
    assert got["https://login.paypa1-secure.com/verify?id=7"]["labels"] == ["link in body (unwrapped from Microsoft Safe Links)"]
    assert got["https://cdn.evil-files.example-host.org/invoice.zip"]["labels"] == ["link in body (unwrapped from Proofpoint URL Defense)"]
    assert not any("safelinks" in v or "urldefense" in v for v in got)
    sha = hashlib.sha256(b"<html>phish</html>").hexdigest()
    assert got[sha]["labels"] == ["attachment"] and got[sha]["detail"] == "invoice.html"
    assert [a["filename"] for a in p["attachments"]] == ["invoice.html"]  # inline logo is not an attachment


@pytest.mark.parametrize(
    "url, target, wrapper",
    [
        ("https://eur01.safelinks.protection.outlook.com/?url=http%3A%2F%2Fa.example-x.com%2F&data=1", "http://a.example-x.com/", "Microsoft Safe Links"),
        ("https://urldefense.proofpoint.com/v2/url?u=http-3A__b.example-2Dx.com_path&d=x", "http://b.example-x.com/path", "Proofpoint URL Defense"),
        ("https://www.google.com/url?q=https://c.example-x.com/&sa=D", "https://c.example-x.com/", "Google redirect"),
        ("https://plain.example-x.com/", "https://plain.example-x.com/", None),
    ],
)
def test_unwrap(url, target, wrapper):
    assert eml.unwrap(url) == (target, wrapper)


def test_rejects_non_email_and_limits():
    with pytest.raises(eml.EmlError, match="does not look like"):
        eml.parse_eml(b"just some text\n")
    with pytest.raises(eml.EmlError, match="empty"):
        eml.parse_eml(b"")
    with pytest.raises(eml.EmlError, match="10 MB"):
        eml.parse_eml(b"x" * (eml.MAX_BYTES + 1))


def _client():
    from osint.app import create_app

    client = TestClient(create_app())
    return client, {"X-CSRF-Token": client.get("/api/session").json()["csrf"]}


def test_api_and_case_from_values():
    from osint.app import create_app

    data = base64.b64encode(SAMPLE).decode()
    assert TestClient(create_app()).post("/api/eml", json={"data": data}).status_code == 403
    client, h = _client()
    r = client.post("/api/eml", json={"filename": "phish.eml", "data": data}, headers=h)
    assert r.status_code == 200 and r.json()["auth"]["dmarc"] == "fail"
    assert client.post("/api/eml", json={"data": base64.b64encode(b"nope").decode()}, headers=h).status_code == 400
    values = [i["value"] for i in r.json()["indicators"]]
    case = client.post("/api/cases", json={"title": "Phish", "values": values + ["not an ioc"]}, headers=h).json()
    assert len(case["indicators"]) == len(values)
    page = client.get("/").text
    assert 'id="eml-pick"' in page and 'id="eml-panel"' in page
