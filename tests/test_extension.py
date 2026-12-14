"""Browser extension (extension/) and the server pieces it relies on."""

import io
import json
import re
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from osint.app import create_app

ROOT = Path(__file__).resolve().parents[1]
EXT = ROOT / "extension"
EXT_ORIGIN = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"


def _manifest() -> dict:
    return json.loads((EXT / "manifest.json").read_text())


def test_manifest_is_mv3_and_every_file_exists():
    m = _manifest()
    assert m["manifest_version"] == 3
    paths = [m["background"]["service_worker"], m["action"]["default_popup"], m["options_ui"]["page"]]
    paths += list(m["icons"].values()) + list(m["action"]["default_icon"].values())
    paths += m["background"]["scripts"]
    for rel in paths:
        assert (EXT / rel).is_file(), rel
    for page in ("popup.html", "options.html"):
        html = (EXT / page).read_text()
        for ref in re.findall(r'(?:src|href)="([^"#?]+)"', html):
            assert (EXT / ref).is_file(), f"{page} -> {ref}"
        for js in re.findall(r'from "\./([^"]+)"', (EXT / page.replace(".html", ".js")).read_text()):
            assert (EXT / js).is_file(), js


def test_permissions_stay_narrow():
    m = _manifest()
    # Only the local desk is granted at install; any other desk is asked for at runtime.
    assert set(m["host_permissions"]) == {"http://127.0.0.1/*", "http://localhost/*"}
    assert "<all_urls>" not in json.dumps(m)
    assert "tabs" not in m["permissions"] and "cookies" not in m["permissions"]
    assert "script-src 'self'" in m["content_security_policy"]["extension_pages"]


def test_extension_code_never_injects_html_or_evals():
    # AI output and source data are untrusted (hard rule 4): text only.
    for js in EXT.rglob("*.js"):
        src = js.read_text()
        for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function", "document.write"):
            assert bad not in src, f"{js.name} uses {bad}"
    for html in EXT.glob("*.html"):
        assert not re.search(r"<script(?![^>]*\bsrc=)", html.read_text()), f"inline script in {html.name}"
        assert not re.search(r"\son[a-z]+=", html.read_text()), f"inline handler in {html.name}"


def test_display_rules_match_the_desk():
    """lib/ioc.js mirrors app.js: same badges, same decision wording, same defang."""
    app = (ROOT / "osint/static/js/app.js").read_text()
    ext = (EXT / "lib/ioc.js").read_text()
    badge = re.compile(r'(\w+): \{ cls: "(\w+)", mark: "([^"]+)", text: "([^"]+)" \}')
    assert badge.findall(ext) == badge.findall(app)
    stance = re.compile(r'title: "([^"]+)", why: "([^"]+)"')
    assert stance.findall(ext) == stance.findall(app)
    def defang_calls(src: str) -> list:
        body = src[src.index("function defang(") :]
        body = body[: body.index("\n}") if "\n}\n" in body[:400] else body.index("\n  }")]
        return re.findall(r'\.replace\((/.+?/gi?), "(.+?)"\)', body)

    assert len(defang_calls(ext)) == 4
    assert defang_calls(ext) == defang_calls(app)


def _client(monkeypatch, allow=True):
    from osint import security

    monkeypatch.setattr(security, "ALLOW_EXTENSIONS", allow)
    monkeypatch.setattr(security, "STRICT_HOSTS", True)
    return TestClient(create_app(), base_url="http://127.0.0.1:8080", raise_server_exceptions=False)


def test_session_endpoint_gives_csrf_without_cors(monkeypatch):
    c = _client(monkeypatch)
    r = c.get("/api/session", headers={"Origin": EXT_ORIGIN})
    assert r.status_code == 200
    body = r.json()
    assert body["name"] == "OSINT Desk" and body["csrf"] == c.cookies.get("csrf_token")
    assert "access-control-allow-origin" not in {k.lower() for k in r.headers}
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-frame-options"] == "SAMEORIGIN"


def test_extension_origin_still_needs_csrf(monkeypatch):
    c = _client(monkeypatch)
    token = c.get("/api/session").json()["csrf"]
    h = {"Origin": EXT_ORIGIN}
    ok = c.post("/api/detect", json={"text": "10.0.0.1"}, headers={**h, "X-CSRF-Token": token})
    assert ok.status_code == 200 and ok.json()["indicators"][0]["value"] == "10.0.0.1"
    bad = c.post("/api/detect", json={"text": "10.0.0.1"}, headers={**h, "X-CSRF-Token": "nope"})
    assert bad.status_code == 403
    fresh = TestClient(create_app(), base_url="http://127.0.0.1:8080", raise_server_exceptions=False)
    assert fresh.post("/api/detect", json={"text": "x"}, headers=h).status_code == 403  # no session at all


def test_web_origins_and_disabled_extensions_are_refused(monkeypatch):
    c = _client(monkeypatch, allow=False)
    token = c.get("/api/session").json()["csrf"]
    for origin in (EXT_ORIGIN, "https://evil.example", "chrome-extension://", "null"):
        r = c.post("/api/detect", json={"text": "10.0.0.1"}, headers={"Origin": origin, "X-CSRF-Token": token})
        assert r.status_code == 403, origin
    c = _client(monkeypatch, allow=True)
    token = c.get("/api/session").json()["csrf"]
    for origin in ("https://evil.example", "http://chrome-extension.evil.example", "chrome-extension://"):
        r = c.post("/api/detect", json={"text": "10.0.0.1"}, headers={"Origin": origin, "X-CSRF-Token": token})
        assert r.status_code == 403, origin


def test_extension_zip_has_the_extension_and_nothing_else():
    r = TestClient(create_app()).get("/extension.zip")
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    names = zipfile.ZipFile(io.BytesIO(r.content)).namelist()
    assert "osint-desk-extension/manifest.json" in names
    assert all(n.startswith("osint-desk-extension/") for n in names)
    assert not any(n.endswith((".env", ".secret", ".sqlite3")) for n in names)
