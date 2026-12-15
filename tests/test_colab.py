"""Colab quick start (osint.colab): passphrase first, tunnel only when the desk enforces it."""

from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path

import pytest

from osint import access, colab
from osint.config import write_secret

NOTEBOOK = Path(__file__).resolve().parents[1] / "notebooks" / "OSINT_Desk_Colab.ipynb"
KEY = "colab passphrase 42"


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    monkeypatch.delenv(access.ACCESS_ENV, raising=False)
    monkeypatch.setattr(colab, "colab_secret", lambda name: "")
    yield
    write_secret(access.ACCESS_ENV, "")


def test_parse_tunnel_url():
    log = "INF |  https://rotary-telecom-hear-don.trycloudflare.com  |\nINF Registered"
    assert colab.parse_tunnel_url(log) == "https://rotary-telecom-hear-don.trycloudflare.com"
    assert colab.parse_tunnel_url("https://api.trycloudflare.com.evil.example") == "https://api.trycloudflare.com"
    assert colab.parse_tunnel_url("no url yet") is None


def test_passphrase_prompted_until_long_enough():
    answers = iter(["short", KEY])
    assert colab.ensure_passphrase(lambda _msg: next(answers)) == "typed in"
    assert access.access_key() == KEY


def test_passphrase_from_colab_secrets(monkeypatch):
    monkeypatch.setattr(colab, "colab_secret", lambda name: KEY if name == access.ACCESS_ENV else "")
    assert colab.ensure_passphrase(lambda _m: pytest.fail("should not prompt")) == "Colab Secrets"
    assert access.access_key() == KEY


def test_existing_passphrase_kept(monkeypatch):
    monkeypatch.setenv(access.ACCESS_ENV, KEY)
    assert colab.ensure_passphrase(lambda _m: pytest.fail("should not prompt")) == "already set"


def test_colab_api_keys_copied_to_secrets(monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.setattr(colab, "colab_secret", lambda name: "vt-123" if name == "VT_API_KEY" else "")
    try:
        assert colab.load_colab_secrets(["VT_API_KEY", "OTX_API_KEY"]) == ["VT_API_KEY"]
    finally:
        write_secret("VT_API_KEY", "")


def test_no_tunnel_when_desk_does_not_enforce_the_passphrase(monkeypatch):
    monkeypatch.setattr(colab, "start_desk", lambda first_port=None: 8123)
    monkeypatch.setattr(colab, "access_state", lambda port: "off")
    monkeypatch.setattr(colab, "colab_proxy_url", lambda port: None)
    monkeypatch.setattr(colab, "start_tunnel", lambda port: pytest.fail("tunnel must not open"))
    with pytest.raises(SystemExit, match="No tunnel was opened"):
        colab.quick_start(tunnel=True, prompt=lambda _m: KEY)


def test_quick_start_without_tunnel_needs_no_passphrase(monkeypatch):
    monkeypatch.setattr(colab, "start_desk", lambda first_port=None: 8123)
    monkeypatch.setattr(colab, "colab_proxy_url", lambda port: "https://proxy.example")
    monkeypatch.setattr(colab, "start_tunnel", lambda port: pytest.fail("tunnel must not open"))
    info = colab.quick_start(tunnel=False, prompt=lambda _m: pytest.fail("should not prompt"))
    assert info["port"] == 8123 and info["tunnel_url"] is None
    assert not access.enabled()


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def live_desk():
    import uvicorn

    from osint.app import create_app

    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(create_app(), host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(80):
        if colab.desk_running(port):
            break
        time.sleep(0.05)
    yield port
    server.should_exit = True
    t.join(timeout=5)


def test_access_state_reads_the_real_desk(live_desk, monkeypatch):
    assert colab.desk_running(live_desk)
    assert colab.access_state(live_desk) == "off"
    monkeypatch.setenv(access.ACCESS_ENV, KEY)
    assert colab.access_state(live_desk) == "on"
    assert colab.desk_running(live_desk)  # /healthz stays open for the probe


def test_start_tunnel_starts_then_reuses(tmp_path, monkeypatch):
    fake = tmp_path / "cloudflared"
    fake.write_text("#!/bin/sh\necho 'INF |  https://fake-tunnel-abc.trycloudflare.com  |'\necho 'INF Registered tunnel connection connIndex=0'\nexec sleep 30\n")
    fake.chmod(0o755)
    monkeypatch.setattr(colab, "ensure_cloudflared", lambda: str(fake))
    monkeypatch.setattr(colab, "tunnel_answers", lambda url, attempts=1, wait=2.0: True)
    state, log = tmp_path / "state.json", tmp_path / "tunnel.log"
    try:
        url = colab.start_tunnel(8123, state_path=state, log_path=log)
        assert url == "https://fake-tunnel-abc.trycloudflare.com"
        saved = json.loads(state.read_text())
        assert saved["url"] == url and saved["port"] == 8123
        monkeypatch.setattr(colab, "ensure_cloudflared", lambda: pytest.fail("should reuse"))
        assert colab.start_tunnel(8123, state_path=state, log_path=log) == url
    finally:
        assert colab.stop_tunnel(state)
    assert not state.exists()


def test_tunnel_paths_are_read_at_call_time(tmp_path, monkeypatch):
    monkeypatch.setattr(colab, "TUNNEL_STATE", tmp_path / "s.json")
    (tmp_path / "s.json").write_text(json.dumps({"pid": 0, "url": "", "port": 1}))
    colab.stop_tunnel()
    assert not (tmp_path / "s.json").exists()


def test_notebook_quick_start_cell():
    nb = json.loads(NOTEBOOK.read_text(encoding="utf-8"))
    code = ["".join(c["source"]) for c in nb["cells"] if c["cell_type"] == "code"]
    for src in code:
        compile(src, "<cell>", "exec")
    quick = code[0]
    assert "from osint.colab import quick_start" in quick
    # OSINT_DATA_DIR must be set before the first osint import (config reads it at import).
    assert quick.index("OSINT_DATA_DIR") < quick.index("from osint")
