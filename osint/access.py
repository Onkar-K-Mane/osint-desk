"""Optional access passphrase for a desk reached through a tunnel or proxy.

Design decision (hard rule 13): the desk has no accounts. When the analyst sets
OSINT_ACCESS_KEY (in secrets.env, from Maintain, or in the environment), every request
except a small open list needs either:

- the ``osint_access`` cookie, issued by ``POST /login`` after the passphrase is typed in;
  its value is an HMAC of the passphrase under ``session.secret``, so changing the
  passphrase or the session secret signs every browser out; or
- the ``X-Access-Key`` header with the passphrase itself (the browser extension).

When OSINT_ACCESS_KEY is unset, nothing changes: the desk behaves as before.
The passphrase is never logged, stored in SQLite, or sent back to the client.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import time
from collections import deque

from starlette.requests import Request

from osint.config import session_secret

ACCESS_ENV = "OSINT_ACCESS_KEY"
COOKIE_NAME = "osint_access"
HEADER_NAME = "x-access-key"
MIN_LENGTH = 12
COOKIE_MAX_AGE = 14 * 24 * 3600

# Reachable without the passphrase: the login page, the health probe the extension uses to
# recognise a desk (it reveals only the name and version), and static assets for the
# login page.
OPEN_PATHS = frozenset({"/login", "/healthz", "/favicon.svg", "/favicon.ico"})
OPEN_PREFIXES = ("/static/",)

# Failed attempts (wrong passphrase on /login or a wrong X-Access-Key) per client.
FAIL_LIMIT = 10
FAIL_WINDOW = 600.0


def access_key() -> str:
    return os.environ.get(ACCESS_ENV, "").strip()


def enabled() -> bool:
    return bool(access_key())


def is_open_path(path: str) -> bool:
    return path in OPEN_PATHS or path.startswith(OPEN_PREFIXES)


def _same(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def cookie_value(key: str | None = None) -> str:
    key = access_key() if key is None else key
    return hmac.new(session_secret().encode("utf-8"), b"access|v1|" + key.encode("utf-8"), hashlib.sha256).hexdigest()


def passphrase_ok(candidate: str) -> bool:
    key = access_key()
    return bool(key) and _same(str(candidate or "").strip(), key)


def request_status(request: Request) -> str:
    """'open' (no passphrase set), 'ok' (authorised), 'bad' (wrong header) or 'missing'."""
    key = access_key()
    if not key:
        return "open"
    header = request.headers.get(HEADER_NAME)
    if header is not None:
        return "ok" if _same(header.strip(), key) else "bad"
    cookie = request.cookies.get(COOKIE_NAME)
    if cookie and _same(cookie, cookie_value(key)):
        return "ok"
    return "missing"


def is_secure(request: Request) -> bool:
    return request.url.scheme == "https"


def safe_next(target: str | None) -> str:
    """Only same-site paths: no scheme, no host, no protocol-relative or backslash tricks."""
    target = str(target or "").strip()
    if not target.startswith("/") or target.startswith("//") or "\\" in target or target.startswith("/login"):
        return "/"
    return target


def client_id(request: Request) -> str:
    # Behind cloudflared every request comes from 127.0.0.1; Cloudflare adds the real address.
    # It can be spoofed when there is no tunnel, which only splits the counter, not bypasses
    # the passphrase.
    forwarded = request.headers.get("cf-connecting-ip") or ""
    peer = request.client.host if request.client else ""
    return forwarded.strip() or peer or "unknown"


class FailureLimiter:
    """At most FAIL_LIMIT wrong passphrases per client in FAIL_WINDOW seconds."""

    def __init__(self, limit: int = FAIL_LIMIT, window: float = FAIL_WINDOW) -> None:
        self.limit = limit
        self.window = window
        self._fails: dict[str, deque[float]] = {}

    def _recent(self, who: str, now: float) -> deque[float]:
        q = self._fails.setdefault(who, deque())
        while q and now - q[0] > self.window:
            q.popleft()
        return q

    def blocked(self, who: str) -> bool:
        return len(self._recent(who, time.monotonic())) >= self.limit

    def fail(self, who: str) -> None:
        now = time.monotonic()
        self._recent(who, now).append(now)
        if len(self._fails) > 10_000:  # bound memory under a spray of fake addresses
            self._fails.clear()

    def reset(self, who: str) -> None:
        self._fails.pop(who, None)


LIMITER = FailureLimiter()
