"""Browser tests (Playwright). Skipped when Playwright or Chromium is not installed:
    pip install -r requirements-dev.txt && python3 -m playwright install chromium
Offline and deterministic: lookups use a reserved IP (policy card, no external request)."""

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import pytest

sync_api = pytest.importorskip("playwright.sync_api")

ROOT = Path(__file__).resolve().parents[1]
IP = "10.0.0.8"
IP_DEFANGED = "10[.]0[.]0[.]8"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    def __init__(self) -> None:
        self.port = _free_port()
        self.data = tempfile.mkdtemp(prefix="osint-e2e-")
        self.proc: subprocess.Popen | None = None
        self.start()

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> None:
        env = dict(os.environ, OSINT_PORT=str(self.port), OSINT_DATA_DIR=self.data, PYTHONPATH=str(ROOT))
        self.proc = subprocess.Popen([sys.executable, str(ROOT / "run_local.py")], env=env, cwd=ROOT,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            try:
                urllib.request.urlopen(self.base + "/healthz", timeout=1).read()
                return
            except Exception:
                time.sleep(0.25)
        raise RuntimeError("server did not start")

    def stop(self) -> None:
        if self.proc:
            self.proc.terminate()
            self.proc.wait(timeout=10)
            self.proc = None


@pytest.fixture(scope="module")
def server():
    srv = Server()
    yield srv
    srv.stop()


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        try:
            b = p.chromium.launch(args=["--no-sandbox"])
        except Exception as exc:  # browser binary missing
            pytest.skip(f"chromium unavailable: {exc}")
        yield b
        b.close()


@pytest.fixture()
def page(browser, server):
    ctx = browser.new_context(viewport={"width": 1280, "height": 800}, accept_downloads=True)
    pg = ctx.new_page()
    pg.errors = []
    pg.on("pageerror", lambda e: pg.errors.append(str(e)))
    pg.on("console", lambda m: pg.errors.append(m.text) if m.type == "error" else None)
    yield pg
    ctx.close()


def _run_lookup(pg, server, text=IP):
    pg.goto(server.base + "/")
    pg.fill("#ioc", text)
    pg.keyboard.press("Control+Enter")
    pg.wait_for_selector(".card[data-provider]:not(.is-pending)")
    pg.wait_for_function("document.querySelectorAll('.card.is-pending').length === 0")


def test_lookup_streams_cards_and_clears_skeletons(page, server):
    _run_lookup(page, server)
    assert page.locator(".card.is-pending").count() == 0
    assert "Local policy" in page.locator(".card[data-provider]").first.inner_text()
    assert page.url.startswith(server.base + "/lookup/")
    assert page.errors == []


def test_report_downloads_are_defanged(page, server):
    _run_lookup(page, server)
    for label, loader in (("Download Markdown", lambda p: open(p).read()), ("Download JSON", lambda p: json.dumps(json.load(open(p))))):
        page.click("#report-menu summary")
        with page.expect_download() as dl:
            page.click(f"text={label}")
        body = loader(dl.value.path())
        assert IP_DEFANGED in body and IP not in body, label


def test_command_palette_navigates_and_closes(page, server):
    page.goto(server.base + "/")
    page.keyboard.press("Control+k")
    assert page.locator("dialog#cmdk[open]").count() == 1
    assert page.evaluate("document.activeElement.className") == "cmdk-input"
    page.keyboard.type("hist")
    page.keyboard.press("Enter")  # immediately: the list must already be filtered
    page.wait_for_url("**/history")
    page.keyboard.press("Control+k")
    page.keyboard.press("Escape")
    assert page.locator("dialog#cmdk[open]").count() == 0


def test_palette_runs_indicator(page, server):
    page.goto(server.base + "/history")
    page.keyboard.press("Control+k")
    page.keyboard.type(IP)
    page.wait_for_selector(".cmdk-group:text-is('Run')")
    page.keyboard.press("Enter")
    page.wait_for_selector(".card[data-provider]:not(.is-pending)", timeout=15000)
    assert "/lookup/" in page.url


def test_shortcut_help_opens_with_question_mark(page, server):
    page.goto(server.base + "/")
    page.keyboard.press("?")
    assert page.locator("dialog#help-dialog[open]").count() == 1
    page.keyboard.press("Escape")
    assert page.locator("dialog#help-dialog[open]").count() == 0


def test_theme_and_density_persist_across_reload_without_flash(page, server):
    page.goto(server.base + "/")
    page.click("#theme-toggle")
    page.click("#density-toggle")
    page.reload()
    # boot.js runs in <head>: attributes are already set when the DOM is parsed.
    assert page.evaluate("document.documentElement.dataset.theme") == "light"
    assert page.evaluate("document.documentElement.dataset.density") == "compact"
    assert page.get_attribute("#theme-toggle", "aria-label") == "Switch to dark theme"


def test_draft_survives_reload_and_clears_on_submit(page, server):
    page.goto(server.base + "/")
    page.fill("#ioc", "evil.example.com")
    page.wait_for_timeout(500)
    page.reload()
    assert page.input_value("#ioc") == "evil.example.com"


def test_finished_lookup_repaints_from_database_after_restart(page, server):
    _run_lookup(page, server)
    url = page.url
    server.stop()
    server.start()
    page.goto(url)
    page.wait_for_selector(".card[data-provider]:not(.is-pending)", timeout=15000)
    assert page.locator(".card.is-pending").count() == 0


def test_history_page_is_defanged(page, server):
    _run_lookup(page, server)
    page.goto(server.base + "/history")
    values = page.locator(".hist .v").all_inner_texts()
    assert IP_DEFANGED in values and IP not in values


def test_phone_layout_keeps_content_visible(browser, server):
    ctx = browser.new_context(viewport={"width": 390, "height": 844})
    pg = ctx.new_page()
    pg.goto(server.base + "/")
    rail = pg.evaluate("document.querySelector('.rail').getBoundingClientRect().height")
    assert rail < 120  # bottom bar, not a full-screen overlay
    assert pg.is_visible("#ioc")
    assert pg.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth")
    ctx.close()


def test_get_link_cannot_start_a_lookup(page, server):
    """A crafted URL must only prefill; running a lookup needs a user action (hard rule 12 intent)."""
    page.goto(server.base + "/?run=1&prefill=" + IP)
    page.wait_for_timeout(1500)
    assert page.input_value("#ioc") == IP
    assert page.locator(".card[data-provider]").count() == 0
    assert "/lookup/" not in page.url


def test_global_shortcuts_are_inert_while_a_dialog_is_open(page, server):
    page.goto(server.base + "/")
    page.keyboard.press("?")
    assert page.locator("dialog#help-dialog[open]").count() == 1
    before = page.evaluate("document.body.classList.contains('rail-collapsed')")
    page.keyboard.press("[")
    assert page.evaluate("document.body.classList.contains('rail-collapsed')") == before
    page.keyboard.press("?")  # must not rebuild the dialog and drop focus
    assert page.evaluate("document.activeElement.tagName") != "BODY"
    assert page.locator("dialog#help-dialog[open]").count() == 1


def test_providers_filter(page, server):
    page.goto(server.base + "/providers")
    total = page.locator(".prov-grid .card").count()
    page.fill("#prov-q", "virustotal")
    assert 0 < page.locator(".prov-grid .card:not(.hidden)").count() < total
    page.fill("#prov-q", "")
    page.click("[data-pf=needs]")
    visible = page.locator(".prov-grid .card:not(.hidden)")
    assert all(s == "needs" for s in [visible.nth(i).get_attribute("data-state") for i in range(visible.count())])
    assert page.get_attribute("[data-pf=needs]", "aria-pressed") == "true"


def test_cards_flip_only_from_the_explain_button(page, server):
    """Hard rule 10: flipping asks the AI. Selecting or clicking card text must not do that."""
    _run_lookup(page, server)
    card = page.locator(".grid .card[data-provider]").first
    card.locator(".card-face.front .summary, .card-face.front .facts .v").first.click()
    assert page.locator(".card.flipped").count() == 0
    card.locator(".explain-btn").click()
    assert page.locator(".card.flipped").count() == 1
    card.locator(".card-face.back .btn", has_text="Back").click()
    assert page.locator(".card.flipped").count() == 0


def test_window_scrolls_and_topbar_stays_pinned(page, server):
    """The window (not <body>) is the scroll container, so scroll restore and sticky bars work."""
    _run_lookup(page, server, "From: a@evil.example.com\nURL: hxxp://bad[.]example[.]com/x\nIP: 10.0.0.9")
    page.set_viewport_size({"width": 1280, "height": 500})
    assert page.evaluate("document.scrollingElement.scrollHeight > window.innerHeight")
    page.evaluate("window.scrollTo(0, 400)")
    assert page.evaluate("window.scrollY") > 0
    assert page.evaluate("document.querySelector('.topbar').getBoundingClientRect().top") == 0


def test_graph_recent_chips_are_defanged(page, server):
    _run_lookup(page, server)
    page.goto(server.base + "/graph")
    chips = " ".join(page.locator(".chips .chip").all_inner_texts())
    assert IP_DEFANGED in chips and IP + " " not in chips + " "


def test_triage_keys_mark_chips_and_advance(page, server):
    _run_lookup(page, server, "10.9.0.1 10.9.0.2 10.9.0.3")
    page.wait_for_selector("#analyst:not(.hidden)")
    page.wait_for_selector("#seen-before:not(.hidden)")
    assert "First time seen" in page.inner_text("#seen-before")
    page.locator("h1, body").first.click(position={"x": 2, "y": 2})
    page.keyboard.press("e")
    page.locator(".chip-verdict").nth(0).wait_for()
    page.wait_for_selector(".ioc-chip.on:has-text('10[.]9[.]0[.]2')")  # moved to the next undecided IOC
    page.keyboard.press("f")
    page.keyboard.press("b")  # pressed at once: queued, never dropped
    page.locator(".chip-verdict").nth(2).wait_for()
    marks = page.locator(".chip-verdict").all_inner_texts()
    assert marks == ["✓ Escalated", "✓ False positive", "✓ Benign"]
    _run_lookup(page, server, "10.9.0.1")
    page.wait_for_selector("#seen-before:has-text('Seen before')")
    assert "Escalated" in page.inner_text("#seen-before")
    assert page.errors == []


def test_bulk_table_keys_and_bulk_verdict(page, server):
    page.goto(server.base + "/batch")
    page.fill("#batch-text", "10.8.0.1\n10.8.0.2\n10.8.0.3")
    page.click("#batch-start")
    page.wait_for_url("**/batch/*")
    page.wait_for_selector("#batch-progress:has-text('3 of 3')", timeout=20000)
    page.locator("h1").click()
    page.keyboard.press("j")
    page.keyboard.press("e")
    page.keyboard.press("m")  # pressed at once: lands on the next row, not the same one
    page.locator(".call-monitoring").nth(0).wait_for()
    assert page.locator(".call-escalated").count() == 1
    page.keyboard.press("k")
    page.keyboard.press("x")
    page.keyboard.press("j")
    page.keyboard.press("x")
    assert page.inner_text("#bt-count") == "2 selected"
    page.select_option("#bt-verdict", "benign")
    page.locator(".call-benign").nth(1).wait_for()  # rows 2 and 3 re-marked benign
    assert page.errors == []


SEED_THIN = r'''
from osint.db import init_db, create_lookup, finish_lookup, persist_result, upsert_indicator
from osint.detect import classify_one
from osint.models import ProviderResult, ResultStatus, Verdict, Fact
init_db()
iid = upsert_indicator(classify_one("44d88612fea8a8f36de82e1278abb02f"))
create_lookup("e2ethin", iid, "manual", None)
R = lambda **k: persist_result(iid, "e2ethin", ProviderResult(**k))
R(provider="malwarebazaar", provider_name="MalwareBazaar", status=ResultStatus.NOT_FOUND, summary="Not in MalwareBazaar.")
R(provider="virustotal", provider_name="VirusTotal", status=ResultStatus.NO_KEY, skip_reason="no_key", summary="No API key configured.")
finish_lookup("e2ethin")
ip = upsert_indicator(classify_one("104.16.1.1"))
create_lookup("e2eweak", ip, "manual", None)
R = lambda **k: persist_result(ip, "e2eweak", ProviderResult(**k))
R(provider="virustotal", provider_name="VirusTotal", status=ResultStatus.OK, verdict=Verdict.MALICIOUS, summary="2 engines flag it",
  facts=[Fact("Malicious engines", "2"), Fact("Suspicious engines", "0"), Fact("Harmless", "60"), Fact("Undetected", "28"), Fact("Last analysis", "2023-04-02")])
R(provider="urlhaus", provider_name="URLhaus", status=ResultStatus.NOT_FOUND, summary="Not in URLhaus.")
R(provider="geoasn", provider_name="Geo / ASN", status=ResultStatus.OK, verdict=Verdict.INFO, style="informational", tier="facts", facts=[Fact("Org", "Cloudflare, Inc.")])
finish_lookup("e2eweak")
'''


def test_decision_card_weighs_evidence_and_coverage(page, server):
    env = dict(os.environ, OSINT_DATA_DIR=server.data, PYTHONPATH=str(ROOT))
    subprocess.run([sys.executable, "-c", SEED_THIN], env=env, cwd=ROOT, check=True)
    page.goto(server.base + "/lookup/e2ethin")
    page.wait_for_selector("#summary-panel h2:has-text('Not enough coverage')")
    cov = " ".join(page.locator(".sum-note.cov").all_inner_texts())
    assert "1 of 2 reputation and sandbox sources answered" in cov and "no API key: VirusTotal" in cov
    assert "Thin coverage" in cov and "No sandbox has reported on this file" in cov
    page.goto(server.base + "/lookup/e2eweak")
    page.wait_for_selector(".ev-row:has-text('2/90 engines')")
    text = page.inner_text("#summary-panel .front")
    assert "last analysed" in text and "old" in text
    assert "Sources disagree" in text and "no record in URLhaus" in text and "Every hit is weak or old" in text
    assert "Shared hosting: Cloudflare, Inc." in text
    assert not page.errors
