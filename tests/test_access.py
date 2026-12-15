"""Optional access passphrase (osint.access): off by default, then a hard gate when set."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from osint import access
from osint.app import create_app
from osint.config import read_secrets_map, write_secret

KEY = "correct horse battery staple"
HTML = {"Accept": "text/html,application/xhtml+xml"}
EXT = Path(__file__).resolve().parents[1] / "extension"


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    monkeypatch.delenv(access.ACCESS_ENV, raising=False)
    access.LIMITER._fails.clear()
    yield
    write_secret(access.ACCESS_ENV, "")  # also clears os.environ
    access.LIMITER._fails.clear()


@pytest.fixture
def locked(monkeypatch):
    monkeypatch.setenv(access.ACCESS_ENV, KEY)
    return TestClient(create_app(), follow_redirects=False)


def _csrf(client: TestClient, path: str = "/login") -> str:
    m = re.search(r'name="csrf" value="([^"]+)"', client.get(path, headers=HTML).text)
    assert m, "login form has no CSRF field"
    return m.group(1)


def _login(client: TestClient, passphrase: str = KEY, next_: str = "/"):
    return client.post("/login", data={"passphrase": passphrase, "csrf": _csrf(client), "next": next_})


def test_off_by_default_nothing_changes():
    client = TestClient(create_app(), follow_redirects=False)
    assert client.get("/", headers=HTML).status_code == 200
    assert client.get("/api/search?q=").status_code == 200
    assert client.get("/api/access").json()["enabled"] is False
    assert client.get("/login").status_code == 303  # nothing to sign in to


def test_pages_redirect_to_login_and_api_says_401(locked):
    r = locked.get("/history?q=x", headers=HTML)
    assert r.status_code == 303
    assert r.headers["location"] == "/login?next=%2Fhistory%3Fq%3Dx"
    assert locked.get("/api/search?q=").status_code == 401
    assert locked.get("/api/session").status_code == 401
    assert locked.post("/api/lookups", json={"text": "8.8.8.8"}).status_code == 401
    for path in ("/extension.zip", "/download.zip", "/api/export"):
        assert locked.get(path).status_code == 401, path


def test_refusals_still_carry_security_headers(locked):
    r = locked.get("/api/search?q=")
    assert r.headers["X-Frame-Options"] == "SAMEORIGIN"
    assert "script-src 'self'" in r.headers["Content-Security-Policy"]


def test_open_paths_stay_open(locked):
    assert locked.get("/healthz").json()["name"] == "OSINT Desk"
    assert locked.get("/login", headers=HTML).status_code == 200
    assert locked.get("/static/css/app.css").status_code == 200
    assert locked.get("/favicon.svg").status_code == 200


def test_wrong_passphrase_then_right_one(locked):
    bad = _login(locked, "nope nope nope")
    assert bad.status_code == 401
    assert "Wrong passphrase" in bad.text
    assert access.COOKIE_NAME not in locked.cookies
    good = _login(locked, next_="/history")
    assert good.status_code == 303 and good.headers["location"] == "/history"
    set_cookie = good.headers["set-cookie"]
    assert "httponly" in set_cookie.lower() and "samesite=lax" in set_cookie.lower()
    assert KEY not in set_cookie  # the cookie is an HMAC, not the passphrase
    assert locked.get("/", headers=HTML).status_code == 200
    assert locked.get("/api/search?q=").status_code == 200


def test_login_form_needs_its_csrf_token(locked):
    r = locked.post("/login", data={"passphrase": KEY, "csrf": "forged", "next": "/"})
    assert r.status_code == 403
    assert access.COOKIE_NAME not in locked.cookies


def test_cookie_is_https_only_over_https(monkeypatch):
    monkeypatch.setenv(access.ACCESS_ENV, KEY)
    client = TestClient(create_app(), base_url="https://testserver", follow_redirects=False)
    assert "secure" in _login(client).headers["set-cookie"].lower()


def test_header_for_the_extension(locked):
    assert locked.get("/api/session", headers={"X-Access-Key": KEY}).json()["csrf"]
    assert locked.get("/api/session", headers={"X-Access-Key": KEY + "x"}).status_code == 401
    assert locked.get("/api/session", headers={"X-Access-Key": ""}).status_code == 401


def test_changing_the_passphrase_signs_everyone_out(locked, monkeypatch):
    _login(locked)
    assert locked.get("/api/search?q=").status_code == 200
    monkeypatch.setenv(access.ACCESS_ENV, KEY + " v2")
    assert locked.get("/api/search?q=").status_code == 401


def test_too_many_wrong_guesses_are_refused_even_when_right(locked):
    for _ in range(access.FAIL_LIMIT):
        assert locked.get("/api/search?q=", headers={"X-Access-Key": "guess"}).status_code == 401
    assert locked.get("/api/search?q=", headers={"X-Access-Key": KEY}).status_code == 429
    assert _login(locked).status_code == 429
    access.LIMITER._fails.clear()
    assert locked.get("/api/search?q=", headers={"X-Access-Key": KEY}).status_code == 200


def test_signed_in_browser_is_not_locked_out_by_guessers(locked):
    _login(locked)
    for _ in range(access.FAIL_LIMIT):
        access.LIMITER.fail("testclient")  # TestClient's peer address
    assert locked.get("/api/search?q=").status_code == 200


@pytest.mark.parametrize(
    "target, expected",
    [
        ("/history?q=1", "/history?q=1"),
        ("//evil.example/x", "/"),
        ("https://evil.example", "/"),
        ("/\\evil.example", "/"),
        ("/login?next=/x", "/"),
        ("", "/"),
        (None, "/"),
    ],
)
def test_next_is_same_site_only(target, expected):
    assert access.safe_next(target) == expected


def test_set_change_and_clear_from_maintain():
    client = TestClient(create_app(), follow_redirects=False)
    token = client.get("/api/session").json()["csrf"]
    h = {"X-CSRF-Token": token}
    assert client.put("/api/access", json={"passphrase": "short"}, headers=h).status_code == 400
    r = client.put("/api/access", json={"passphrase": KEY}, headers=h)
    assert r.status_code == 200 and r.json() == {"enabled": True}
    assert KEY not in r.text
    assert read_secrets_map()[access.ACCESS_ENV] == KEY  # secrets.env, not SQLite
    # This browser stays signed in; a fresh one is locked out.
    assert client.get("/maintain", headers=HTML).status_code == 200
    assert TestClient(create_app(), follow_redirects=False).get("/api/search?q=").status_code == 401
    assert client.delete("/api/access", headers=h).json() == {"enabled": False}
    assert access.ACCESS_ENV not in read_secrets_map()
    assert TestClient(create_app()).get("/api/search?q=").status_code == 200


def test_setting_needs_csrf():
    client = TestClient(create_app(), follow_redirects=False)
    assert client.put("/api/access", json={"passphrase": KEY}).status_code == 403
    assert not access.enabled()


def test_logout_drops_the_cookie(locked):
    _login(locked)
    token = _csrf_from_page(locked)
    r = locked.post("/logout", data={"csrf": token})
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert locked.get("/api/search?q=").status_code == 401


def _csrf_from_page(client: TestClient) -> str:
    m = re.search(r'name="csrf-token" content="([^"]+)"', client.get("/maintain", headers=HTML).text)
    assert m
    return m.group(1)


def test_passphrase_never_rendered(locked):
    _login(locked)
    for path in ("/", "/maintain", "/providers", "/ai"):
        assert KEY not in locked.get(path, headers=HTML).text, path


def test_exposed_warning_only_without_passphrase():
    client = TestClient(create_app())
    assert "access-warn" not in client.get("/", headers={"Host": "127.0.0.1:8080"}).text
    assert "access-warn" in client.get("/", headers={"Host": "x.trycloudflare.com"}).text


def test_extension_sends_the_passphrase_header():
    client_js = (EXT / "lib" / "client.js").read_text(encoding="utf-8")
    assert 'h["X-Access-Key"] = this.accessKey' in client_js
    # every authenticated fetch goes through headers(); only the open /healthz probe does not
    fetches = re.findall(r"fetch\(([^;]*?)\);", client_js, flags=re.S)
    assert fetches
    for call in fetches:
        assert "/healthz" in call or "headers" in call or call.strip().endswith("opts"), call
    assert "headers: this.headers()" in client_js.split("async request(")[1].split("fetch(")[0]
    assert 'id="access-key"' in (EXT / "options.html").read_text(encoding="utf-8")
