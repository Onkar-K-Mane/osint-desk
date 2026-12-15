"""Loads extension/ into Chromium and drives its popup against a real desk.
Offline: only reserved IPs are looked up (policy card, no external request).
Skipped when Playwright or Chromium is not installed."""

import tempfile
from pathlib import Path

import pytest

sync_api = pytest.importorskip("playwright.sync_api")

from test_e2e_ui import Server  # noqa: E402

EXT = Path(__file__).resolve().parents[1] / "extension"


@pytest.fixture(scope="module")
def server():
    srv = Server()
    yield srv
    srv.stop()


@pytest.fixture(scope="module")
def ext(server):
    with sync_api.sync_playwright() as p:
        try:
            ctx = p.chromium.launch_persistent_context(
                tempfile.mkdtemp(prefix="osint-ext-"),
                channel="chromium",
                headless=True,
                args=["--no-sandbox", f"--disable-extensions-except={EXT}", f"--load-extension={EXT}"],
            )
        except Exception as exc:
            pytest.skip(f"chromium with extensions unavailable: {exc}")
        sw = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker", timeout=15000)
        ext_id = sw.url.split("/")[2]
        # The extension opens its options tab on install, possibly after this point: wait for it
        # and reuse it, so no second navigation races with it.
        options = f"chrome-extension://{ext_id}/options.html"
        pg = next((x for x in ctx.pages if x.url.startswith(options)), None)
        if pg is None:
            try:
                pg = ctx.wait_for_event("page", predicate=lambda x: x.url.startswith(options) or x.url == "about:blank", timeout=5000)
            except Exception:
                pg = ctx.new_page()
        pg.wait_for_load_state()
        if not pg.url.startswith(options):
            pg.goto(options)
        for other in ctx.pages:
            if other is not pg:
                other.close()
        pg.evaluate("s => chrome.storage.local.set({server: s})", server.base)
        pg.close()
        yield ctx, ext_id
        ctx.close()


def _open(ext, query):
    ctx, ext_id = ext
    pg = ctx.new_page()
    pg.errors = []
    pg.on("pageerror", lambda e: pg.errors.append(str(e)))
    pg.goto(f"chrome-extension://{ext_id}/popup.html?win=1&q={query}")
    pg.wait_for_selector("#conn.ok", timeout=15000)
    pg.wait_for_selector(".decision h2", timeout=20000)
    pg.wait_for_function("!document.querySelector('#result').innerText.includes('still answering')", timeout=20000)
    return pg


def test_popup_looks_up_through_the_desk(ext):
    pg = _open(ext, "10.0.0.8")
    try:
        assert pg.inner_text(".decision h2").strip() == "Local only"  # hard rule 3: policy block
        assert pg.inner_text(".ioc-value") == "10[.]0[.]0[.]8"  # hard rule 11: defanged
        assert pg.is_hidden("#tray")  # hard rule 7: one IOC, no tray
        assert "policy" in pg.inner_text(".sources")
        pg.click(".verdicts button:has-text('Monitor')")  # a CSRF-protected POST
        pg.wait_for_selector(".verdicts button.active:has-text('Monitor')")
        assert not pg.errors
    finally:
        pg.close()


def test_popup_tray_for_several_indicators(ext):
    pg = _open(ext, "10.0.0.9%0A192.168.1.20")
    try:
        chips = pg.locator("#tray-chips .chip")
        assert chips.count() == 2
        assert {c.inner_text().split("\n")[-1] for c in chips.all()} == {"10[.]0[.]0[.]9", "192[.]168[.]1[.]20"}
        other = chips.nth(1)
        other.click()
        pg.wait_for_function("document.querySelectorAll('#tray-chips .chip')[1].classList.contains('active')")
        assert pg.inner_text(".ioc-value") == other.inner_text().split("\n")[-1]
    finally:
        pg.close()


def test_options_page_connects(ext, server):
    ctx, ext_id = ext
    pg = ctx.new_page()
    try:
        pg.goto(f"chrome-extension://{ext_id}/options.html")
        pg.wait_for_selector("#status.ok", timeout=15000)
        assert server.base in pg.inner_text("#status")
    finally:
        pg.close()
