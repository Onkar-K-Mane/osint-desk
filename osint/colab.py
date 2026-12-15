"""One-call Colab start: the desk, its access passphrase, and a Cloudflare quick tunnel.

Used by the first cell of notebooks/OSINT_Desk_Colab.ipynb:

    from osint.colab import quick_start
    quick_start(tunnel=True)

Set OSINT_DATA_DIR before importing anything from ``osint`` (config reads it at import).
Safe to re-run: a desk or tunnel that still answers is reused, a dead one is replaced.
A public tunnel is never opened unless the desk answering on that port enforces an access
passphrase (hard rule 13; see osint.access).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import stat
import subprocess
import threading
import time
import urllib.error
import urllib.request
from getpass import getpass
from pathlib import Path
from typing import Callable

from osint import access
from osint.config import APP_NAME, DATA_DIR, ensure_data_dir, load_secrets, write_secret

FIRST_PORT = 8000  # Colab's own web server holds 8080
PORT_SPAN = 20
CLOUDFLARED_URL = "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64"
CLOUDFLARED_BIN = Path("/usr/local/bin/cloudflared")
TUNNEL_STATE = Path("/tmp/osint-desk-tunnel.json")
TUNNEL_LOG = Path("/tmp/osint-desk-tunnel.log")
TUNNEL_URL_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com")
# Probing the hostname before cloudflared registers it gets NXDOMAIN, which local resolvers
# may cache for a while; so wait for this line first.
TUNNEL_READY = "Registered tunnel connection"


# ---------------------------------------------------------------- the desk


def desk_running(port: int, base: str = "http://127.0.0.1") -> bool:
    """True only if OSINT Desk itself answers, not some other app on that port."""
    try:
        with urllib.request.urlopen(f"{base}:{port}/healthz", timeout=1) as r:
            return json.load(r).get("name") == APP_NAME
    except Exception:
        return False


def port_free(port: int) -> bool:
    """Checks the address the server binds (0.0.0.0), so free really means free."""
    with socket.socket() as s:
        try:
            s.bind(("0.0.0.0", port))
            return True
        except OSError:
            return False


def start_desk(first_port: int | None = None) -> int:
    """Reuse a running desk or start one in a background thread. Returns its port."""
    first = int(first_port or os.environ.get("OSINT_PORT") or FIRST_PORT)
    ports = range(first, first + PORT_SPAN)
    os.environ["OSINT_HOST"] = "0.0.0.0"
    os.environ["OSINT_STRICT_HOSTS"] = "0"  # Colab proxy and tunnel Host headers vary
    port = next((p for p in ports if desk_running(p)), None)
    if port is not None:
        print(f"Desk already running on port {port}; reusing it.")
    else:
        port = next((p for p in ports if port_free(p)), None)
        if port is None:
            raise SystemExit(f"No free port in {ports.start}-{ports.stop - 1}. Set OSINT_PORT and re-run.")
        errors: list[BaseException] = []

        def serve() -> None:
            import uvicorn

            try:
                uvicorn.run("osint.app:app", host="0.0.0.0", port=port, log_level="warning")
            except BaseException as e:  # uvicorn raises SystemExit when it cannot bind
                errors.append(e)

        threading.Thread(target=serve, daemon=True, name="osint-desk").start()
        for _ in range(80):
            if errors or desk_running(port):
                break
            time.sleep(0.25)
        if not desk_running(port):
            raise SystemExit(f"OSINT Desk did not start on port {port}: {errors or 'timed out'}")
        print(f"Desk started on port {port}.")
    os.environ["OSINT_PORT"] = str(port)
    return port


# ---------------------------------------------------------------- data folder

LOCAL_DATA = Path("/content/osint-desk-data")  # the default Colab data folder (wiped on restart)
ADOPT_FILES = ("secrets.env", "session.secret", "ai.json")


def adopt_local_data(src: Path = LOCAL_DATA, dest: Path | None = None) -> list[str]:
    """First run with a new data folder (e.g. Google Drive): copy keys, settings and history
    from the default folder so nothing has to be entered again. Never overwrites."""
    dest = dest or DATA_DIR
    if src.resolve() == dest.resolve() or not src.is_dir() or (dest / "secrets.env").exists():
        return []
    dest.mkdir(parents=True, exist_ok=True)
    copied = []
    for name in ADOPT_FILES:
        if (src / name).is_file() and not (dest / name).exists():
            shutil.copy2(src / name, dest / name)
            os.chmod(dest / name, 0o600)
            copied.append(name)
    db = src / "osint.sqlite3"
    if db.is_file() and not (dest / "osint.sqlite3").exists():
        import sqlite3

        with sqlite3.connect(db) as source, sqlite3.connect(dest / "osint.sqlite3") as target:
            source.backup(target)  # consistent copy even while the old desk has it open
        copied.append("osint.sqlite3")
    return copied


# ---------------------------------------------------------------- secrets


def colab_secret(name: str) -> str:
    """A value from Colab's Secrets panel (key icon), or '' outside Colab / when not shared."""
    try:
        from google.colab import userdata  # type: ignore

        return str(userdata.get(name) or "").strip()
    except Exception:
        return ""


def load_colab_secrets(names: list[str]) -> list[str]:
    """Copy API keys saved in Colab Secrets into secrets.env. Returns the names loaded."""
    loaded = []
    for name in names:
        if os.environ.get(name):
            continue
        value = colab_secret(name)
        if value:
            write_secret(name, value)
            loaded.append(name)
    return loaded


def api_key_names() -> list[str]:
    from osint.registry import get_registry

    from osint.ai_providers import KEY_ENVS

    names = {s.key_env for s in get_registry().sources.values() if s.key_env}
    return sorted(names | set(KEY_ENVS))


def ensure_passphrase(prompt: Callable[[str], str] = getpass) -> str:
    """Make sure an access passphrase is set. Returns where it came from."""
    if access.enabled():
        return "already set"
    value = colab_secret(access.ACCESS_ENV)
    source = "Colab Secrets"
    while len(value) < access.MIN_LENGTH:
        if value:
            print(f"The passphrase needs at least {access.MIN_LENGTH} characters.")
        value = prompt(
            f"Choose an access passphrase for the tunnel (at least {access.MIN_LENGTH} characters; "
            f"save it in Colab Secrets as {access.ACCESS_ENV} to skip this): "
        ).strip()
        source = "typed in"
    write_secret(access.ACCESS_ENV, value)
    return source


def access_state(port: int) -> str:
    """'on' if the desk on this port refuses a request without the passphrase, else 'off'."""
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/access", timeout=3) as r:
            return "on" if json.load(r).get("enabled") else "off"
    except urllib.error.HTTPError as e:
        return "on" if e.code == 401 else "off"
    except Exception:
        return "off"


# ---------------------------------------------------------------- the tunnel


def ensure_cloudflared() -> str:
    found = shutil.which("cloudflared")
    if found:
        return found
    print("Installing cloudflared…")
    tmp = CLOUDFLARED_BIN.with_suffix(".download")
    urllib.request.urlretrieve(CLOUDFLARED_URL, tmp)
    tmp.chmod(tmp.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    tmp.replace(CLOUDFLARED_BIN)
    return str(CLOUDFLARED_BIN)


def parse_tunnel_url(text: str) -> str | None:
    m = TUNNEL_URL_RE.search(text or "")
    return m.group(0) if m else None


def tunnel_answers(url: str, attempts: int = 1, wait: float = 2.0) -> bool:
    for i in range(attempts):
        try:
            req = urllib.request.Request(url + "/healthz", headers={"User-Agent": "osint-desk-colab"})
            with urllib.request.urlopen(req, timeout=8) as r:
                if json.load(r).get("name") == APP_NAME:
                    return True
        except Exception:
            pass
        if i + 1 < attempts:
            time.sleep(wait)
    return False


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except (OSError, ValueError):
        return False


def _read_state(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def stop_tunnel(state_path: Path | None = None) -> bool:
    """Stop the tunnel this module started. Returns True if one was running."""
    state_path = state_path or TUNNEL_STATE
    state = _read_state(state_path)
    pid = int(state.get("pid") or 0)
    state_path.unlink(missing_ok=True)
    if pid and _pid_alive(pid):
        try:
            os.kill(pid, 15)
        except OSError:
            return False
        return True
    return False


def start_tunnel(port: int, state_path: Path | None = None, log_path: Path | None = None) -> str:
    """Reuse this module's tunnel if it still reaches the desk on `port`, else start one."""
    state_path = state_path or TUNNEL_STATE
    log_path = log_path or TUNNEL_LOG
    state = _read_state(state_path)
    pid, url = int(state.get("pid") or 0), str(state.get("url") or "")
    if pid and url and state.get("port") == port and _pid_alive(pid) and tunnel_answers(url):
        print("Tunnel already running; reusing it.")
        return url
    stop_tunnel(state_path)
    exe = ensure_cloudflared()
    log = open(log_path, "w", encoding="utf-8")
    proc = subprocess.Popen(
        [exe, "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{port}"],
        stdout=log,
        stderr=subprocess.STDOUT,
        start_new_session=True,  # keeps running if the cell is interrupted
    )
    url, ready = None, False
    for _ in range(160):
        text = log_path.read_text(encoding="utf-8", errors="replace")
        url, ready = parse_tunnel_url(text), TUNNEL_READY in text
        if (url and ready) or proc.poll() is not None:
            break
        time.sleep(0.25)
    if not url or proc.poll() is not None:
        proc.terminate()
        raise SystemExit(f"cloudflared did not open a tunnel. Log: {log_path}")
    state_path.write_text(json.dumps({"pid": proc.pid, "url": url, "port": port}), encoding="utf-8")
    if not ready:
        print("cloudflared has a URL but has not reported a connection yet.")
    if not tunnel_answers(url, attempts=30):
        print("The tunnel URL is not answering yet; give it a few seconds, then open it.")
    return url


# ---------------------------------------------------------------- all together


def colab_proxy_url(port: int) -> str | None:
    try:
        from google.colab.output import eval_js  # type: ignore

        return str(eval_js(f"google.colab.kernel.proxyPort({port})"))
    except Exception:
        return None


def quick_start(tunnel: bool = True, first_port: int | None = None, prompt: Callable[[str], str] = getpass) -> dict:
    """Start (or reuse) the desk and, if asked, a passphrase-protected public tunnel."""
    adopted = adopt_local_data()
    if adopted:
        print(f"Copied {', '.join(adopted)} from {LOCAL_DATA} to {DATA_DIR}.")
    ensure_data_dir()
    load_secrets()
    loaded = load_colab_secrets(api_key_names())
    if loaded:
        print("API keys from Colab Secrets:", ", ".join(loaded))
    if tunnel:
        print("Access passphrase:", ensure_passphrase(prompt))
    port = start_desk(first_port)
    info: dict = {"port": port, "data_dir": str(DATA_DIR), "proxy_url": colab_proxy_url(port), "tunnel_url": None}
    if tunnel:
        if access_state(port) != "on":
            raise SystemExit(
                f"The desk on port {port} is not enforcing the access passphrase (it was probably started "
                "outside this notebook with another data folder). Stop it or set the passphrase on its "
                "Maintain page, then re-run. No tunnel was opened."
            )
        info["tunnel_url"] = start_tunnel(port)
    print()
    print(f"Data folder: {info['data_dir']}")
    if info["proxy_url"]:
        print(f"Colab-only link (works in this browser): {info['proxy_url']}")
    if info["tunnel_url"]:
        print(f"Public link (passphrase required):      {info['tunnel_url']}")
        print("Browser extension: paste the public link and your passphrase into its Settings.")
        print("The public link changes when the runtime restarts. Stop it with: from osint.colab import stop_tunnel; stop_tunnel()")
    return info
