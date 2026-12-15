"""Phishing triage: pull labelled indicators out of a .eml file.

Parsed locally with the standard library and never stored. Every indicator says where it
came from (sender IP, From domain, a link in the body, an attachment hash...), and links
wrapped by mail security gateways (Microsoft Safe Links, Proofpoint URL Defense, Google
redirects) are unwrapped to their real target. Authentication results (SPF, DKIM, DMARC)
are reported as the receiving server wrote them, not judged.

Indicators still pass through classify_one, private/reserved IPs (internal mail hops) are
left out, and IPv6 addresses are listed as header facts only (hard rule 5).
"""

from __future__ import annotations

import base64
import email
import hashlib
import ipaddress
import re
from email import policy
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from osint.detect import classify_one
from osint.models import IndicatorType

MAX_BYTES = 10 * 1024 * 1024
MAX_URLS = 200
_URL_RE = re.compile(r"""https?://[^\s<>"'()\[\]{}]+""", re.I)
_IP_IN_RECEIVED = re.compile(r"\[(?:IPv6:)?([0-9a-fA-F:.]+)\]|\(([0-9]{1,3}(?:\.[0-9]{1,3}){3})\)")
_AUTH_RE = re.compile(r"\b(spf|dkim|dmarc|arc)=([a-z]+)", re.I)


class EmlError(Exception):
    pass


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.urls: list[str] = []

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name in ("href", "src", "action") and value and value.lower().startswith(("http://", "https://")):
                self.urls.append(value.strip())


def unwrap(url: str) -> tuple[str, str | None]:
    """Real target of a gateway-wrapped link, and the wrapper's name (None if not wrapped)."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url, None
    host = (parts.hostname or "").lower()
    qs = parse_qs(parts.query)
    if host.endswith("safelinks.protection.outlook.com") and qs.get("url"):
        return qs["url"][0], "Microsoft Safe Links"
    if host == "urldefense.proofpoint.com" and qs.get("u"):  # v2: -2D for '-', _ for '/'
        target = qs["u"][0].replace("-", "%").replace("_", "/")
        return unquote(target), "Proofpoint URL Defense"
    if host == "urldefense.com" and parts.path.startswith("/v3/__"):  # v3: /v3/__URL__;...
        inner = parts.path[len("/v3/__") :]
        inner = inner.split("__;", 1)[0].rstrip("_")
        return inner, "Proofpoint URL Defense"
    if host in ("www.google.com", "google.com") and parts.path == "/url" and (qs.get("q") or qs.get("url")):
        return (qs.get("q") or qs.get("url"))[0], "Google redirect"
    return url, None


def _clean_url(url: str) -> str:
    return url.rstrip(".,;:!?)]}>'\"")


def _global_ipv4(text: str) -> str | None:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if ip.version != 4 or not ip.is_global:
        return None
    return str(ip)


def parse_eml(blob: bytes) -> dict[str, Any]:
    if not blob:
        raise EmlError("The file is empty.")
    if len(blob) > MAX_BYTES:
        raise EmlError("That email is larger than 10 MB.")
    msg = email.message_from_bytes(blob, policy=policy.default)
    if not isinstance(msg, EmailMessage) or not (msg.get("From") or msg.get("Received") or msg.get("Subject")):
        raise EmlError("This does not look like an .eml email (no From, Received or Subject header). Outlook .msg files are not supported: save the message as .eml first.")

    items: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add(value: str, label: str, detail: str = "") -> None:
        if not value:
            return
        try:
            ind = classify_one(value.strip())
        except ValueError:
            ind = None
        if ind is None:
            return
        if ind.type == IndicatorType.IP and not _global_ipv4(ind.value):
            return  # internal hop or IPv6: not looked up
        key = (ind.type.value, ind.value)
        if key in seen:
            for it in items:
                if (it["type"], it["value"]) == key and label not in it["labels"]:
                    it["labels"].append(label)
            return
        seen.add(key)
        items.append({"type": ind.type.value, "value": ind.value, "labels": [label], "detail": detail})

    def header(name: str) -> str:
        try:
            return str(msg.get(name) or "")
        except Exception:  # malformed header
            return ""

    # Addresses: the sender-controlled ones phishing uses.
    addresses = []
    for name in ("From", "Reply-To", "Return-Path", "Sender"):
        for display, addr in getaddresses([header(name)]):
            addr = addr.strip("<> ").lower()
            if "@" not in addr:
                continue
            addresses.append({"header": name, "display": display, "address": addr})
            add(addr, f"{name} address")
            add(addr.rsplit("@", 1)[1], f"{name} domain")
    msgid = parseaddr(header("Message-ID"))[1]
    if "@" in msgid:
        add(msgid.rsplit("@", 1)[1].strip("<> "), "Message-ID domain")

    # Received chain: the bottom (oldest) external hop is where the message entered the internet.
    hops = []
    ipv6_seen = []
    for raw in reversed(msg.get_all("Received") or []):
        text = " ".join(str(raw).split())
        for m in _IP_IN_RECEIVED.finditer(text):
            ip = m.group(1) or m.group(2)
            if ":" in ip:
                ipv6_seen.append(ip)
                continue
            g = _global_ipv4(ip)
            if g and g not in hops:
                hops.append(g)
    for i, ip in enumerate(hops):
        add(ip, "sender IP (first external hop)" if i == 0 else "relay IP (Received header)")
    for name in ("X-Originating-IP", "X-Sender-IP", "X-Forwarded-For"):
        for ip in re.findall(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}", header(name)):
            add(ip, f"{name} header")

    # Authentication results, as written by the receiving server.
    auth: dict[str, str] = {}
    for raw in msg.get_all("Authentication-Results") or []:
        for mech, result in _AUTH_RE.findall(str(raw)):
            auth.setdefault(mech.lower(), result.lower())

    # Body links (text and HTML), unwrapped.
    urls: list[tuple[str, str | None]] = []
    attachments = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        ctype = part.get_content_type()
        if filename or disposition == "attachment":
            payload = part.get_payload(decode=True) or b""
            if payload:
                sha256 = hashlib.sha256(payload).hexdigest()
                attachments.append({"filename": filename or "(unnamed)", "content_type": ctype, "size": len(payload), "sha256": sha256})
                add(sha256, "attachment", filename or ctype)
            continue
        if not ctype.startswith("text/"):
            continue  # inline images (logos, tracking pixels) are not attachments
        try:
            text = part.get_content()
        except Exception:
            text = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        found = []
        if ctype == "text/html":
            p = _Links()
            try:
                p.feed(text)
            except Exception:
                pass
            found += p.urls
        found += _URL_RE.findall(text)
        for u in found:
            u = _clean_url(u)
            target, wrapper = unwrap(u)
            urls.append((_clean_url(target), wrapper))
    count = 0
    for target, wrapper in urls:
        if count >= MAX_URLS:
            break
        before = len(items)
        add(target, "link in body" + (f" (unwrapped from {wrapper})" if wrapper else ""))
        count += len(items) > before

    return {
        "subject": header("Subject")[:300],
        "date": header("Date")[:100],
        "addresses": addresses,
        "auth": auth,
        "received_hops": len(msg.get_all("Received") or []),
        "ipv6_in_headers": sorted(set(ipv6_seen))[:20],
        "attachments": attachments,
        "indicators": items,
    }


def decode_upload(data: str) -> bytes:
    """The browser sends the file as base64 so attachment bytes survive intact."""
    try:
        return base64.b64decode(data, validate=False)
    except Exception as exc:
        raise EmlError("Could not read the uploaded file.") from exc
