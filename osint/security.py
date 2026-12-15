"""Host/Origin checks, per-session CSRF and the optional access passphrase."""

from __future__ import annotations

import hmac
import secrets
from urllib.parse import urlencode, urlparse

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response

from osint import access
from osint.config import ALLOW_EXTENSIONS, STRICT_HOSTS, session_secret

SAFE_HOSTS = {
    "127.0.0.1",
    "localhost",
    "0.0.0.0",
    "[::1]",
    "::1",
}

RELAXED_SUFFIXES = (
    ".googleusercontent.com",
    ".colab.research.google.com",
    ".grok.x.ai",
    ".x.ai",
    ".trycloudflare.com",
    ".ngrok-free.app",
    ".ngrok.io",
    ".loca.lt",
)


def _hostname(host: str) -> str:
    """Lower-cased hostname without port; handles bracketed IPv6 like [::1]:8080."""
    host = (host or "").strip().lower()
    if host.startswith("["):
        end = host.find("]")
        return host[: end + 1] if end != -1 else host
    return host.split(":")[0]


def host_is_local(host: str) -> bool:
    name = _hostname(host)
    return name in SAFE_HOSTS or name.endswith(".localhost")


def host_allowed(host: str) -> bool:
    name = _hostname(host)
    if not name:
        return False
    if name in SAFE_HOSTS or name.endswith(".localhost"):
        return True
    if name.endswith(RELAXED_SUFFIXES):
        return True
    return not STRICT_HOSTS


EXTENSION_SCHEMES = ("chrome-extension", "moz-extension")


def origin_ok(request: Request) -> bool:
    origin = request.headers.get("origin")
    if not origin:
        return True
    parsed = urlparse(origin)
    if parsed.scheme in EXTENSION_SCHEMES:
        # Only installed extensions with host permission for this desk can send this origin.
        # CSRF is still checked after this for every /api/ write.
        return ALLOW_EXTENSIONS and bool(parsed.hostname)
    return host_allowed(parsed.hostname or "")


def ensure_session(request: Request) -> str:
    existing = request.cookies.get("session")
    if existing:
        return existing
    minted = getattr(request.state, "session", None)
    if minted:
        return minted
    minted = secrets.token_urlsafe(32)
    request.state.session = minted
    request.state.new_session = True
    return minted


def _csrf_from_session(session: str) -> str:
    return hmac.new(session_secret().encode("utf-8"), session.encode("utf-8"), "sha256").hexdigest()


def csrf_token(request: Request) -> str:
    session = ensure_session(request)
    return _csrf_from_session(session)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        early = self._gate(request)
        response: Response = early if early is not None else await call_next(request)
        _security_headers(response)
        session = request.cookies.get("session") or getattr(request.state, "session", None)
        if early is None and session and (getattr(request.state, "new_session", False) or "csrf_token" not in request.cookies):
            if getattr(request.state, "new_session", False):
                response.set_cookie("session", session, httponly=True, samesite="lax", path="/")
            response.set_cookie(
                "csrf_token",
                _csrf_from_session(session),
                httponly=False,
                samesite="lax",
                path="/",
            )
        return response

    @staticmethod
    def _gate(request: Request) -> Response | None:
        """Host, access passphrase, Origin and CSRF checks. Returns a refusal or None."""
        host = request.headers.get("host", "")
        if not host_allowed(host):
            return JSONResponse({"error": "invalid host"}, status_code=421)
        refused = _access_gate(request)
        if refused is not None:
            return refused
        ensure_session(request)
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            if not origin_ok(request):
                return JSONResponse({"error": "invalid origin"}, status_code=403)
            if request.url.path.startswith("/api/"):
                token = request.headers.get("x-csrf-token") or request.cookies.get("csrf_token")
                session = request.cookies.get("session") or getattr(request.state, "session", "")
                expected = _csrf_from_session(session) if session else ""
                if not session or not token or not hmac.compare_digest(str(token), expected):
                    return JSONResponse({"error": "csrf"}, status_code=403)
        return None


def _access_gate(request: Request) -> Response | None:
    """Optional passphrase (see osint.access). No-op unless OSINT_ACCESS_KEY is set."""
    path = request.url.path
    if access.is_open_path(path):
        return None
    status = access.request_status(request)
    if status == "open":
        return None
    who = access.client_id(request)
    # A passphrase sent in the header is a guess like any other: refuse it once the client
    # is over the limit, even if it is right. A valid sign-in cookie is not a guess.
    guessing = access.HEADER_NAME in request.headers
    if (guessing or status != "ok") and access.LIMITER.blocked(who):
        return JSONResponse({"error": "too many wrong passphrases, try again later"}, status_code=429)
    if status == "ok":
        return None
    if status == "bad":
        access.LIMITER.fail(who)
    wants_page = request.method == "GET" and "text/html" in request.headers.get("accept", "") and not path.startswith("/api/")
    if wants_page:
        target = path + (("?" + request.url.query) if request.url.query else "")
        return RedirectResponse("/login?" + urlencode({"next": target}), status_code=303)
    return JSONResponse({"error": "access passphrase required"}, status_code=401, headers={"Cache-Control": "no-store"})


def _security_headers(response: Response) -> None:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "frame-ancestors 'self'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
