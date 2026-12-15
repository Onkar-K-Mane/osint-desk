"""The analyst's own known-good list: their organisation's domains, IP ranges, vendors, hashes.

A match is reported by its own attributed card ("Your known-good list", style allowlist) and
switches the lookup to lightweight mode like the popularity allowlist: sources that need a key
or use a quota are skipped unless the analyst runs a full lookup. It never hides or changes
another source's answer (hard rule 1), and reserved-address blocking still comes first.
"""

from __future__ import annotations

import ipaddress
import threading
from typing import Any

from osint.db import get_conn, init_db
from osint.models import Indicator, IndicatorType, iso, utcnow

KINDS = ("domain", "ip", "cidr", "hash", "email")
# What the entry is to the organisation. "ours": our own domains, IP ranges and assets;
# "approved": an approved vendor, SaaS app or partner; "trusted": anything else known good.
CATEGORIES = {"ours": "Ours", "approved": "Approved app or vendor", "trusted": "Known good"}
MAX_ENTRIES = 5000
MIN_V4_PREFIX, MIN_V6_PREFIX = 8, 24

SCHEMA = """
CREATE TABLE IF NOT EXISTS known_good (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE (kind, value)
);
"""

_lock = threading.Lock()
_cache: dict[str, Any] | None = None


class KnownGoodError(Exception):
    pass


def ensure_schema() -> None:
    init_db()
    c = get_conn()
    c.executescript(SCHEMA)
    cols = {r[1] for r in c.execute("PRAGMA table_info(known_good)").fetchall()}
    if "category" not in cols:  # added after the first release of the list
        c.execute("ALTER TABLE known_good ADD COLUMN category TEXT NOT NULL DEFAULT 'trusted'")
    c.commit()


def normalize_category(raw: Any) -> str:
    value = str(raw or "").strip().lower()
    return value if value in CATEGORIES else "trusted"


def parse_entry(raw: str) -> tuple[str, str]:
    """'10.20.0.0/16' -> ('cidr', '10.20.0.0/16'); 'hxxps://login.acme[.]com/x' -> ('domain',
    'login.acme.com'). Refuses public suffixes and very wide ranges."""
    from osint.defang import refang
    from osint.detect import classify_one
    from osint.psl import default_psl

    text = refang(str(raw or "").strip()).strip().lower().rstrip(".")
    if not text:
        raise KnownGoodError("Enter a domain, IP, CIDR range, hash or email.")
    if "/" in text and not text.startswith(("http:", "https:")):
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise KnownGoodError("That is not a valid CIDR range.") from exc
        floor = MIN_V4_PREFIX if net.version == 4 else MIN_V6_PREFIX
        if net.prefixlen < floor:
            raise KnownGoodError(f"Ranges wider than /{floor} are too broad to mark as known good.")
        if net.num_addresses == 1:
            return "ip", str(net.network_address)
        return "cidr", str(net)
    try:
        ind = classify_one(text)
    except ValueError:
        ind = None
    if ind is None:
        if "." in text and default_psl().registrable_domain(text) is None and default_psl().public_suffix(text) == text:
            raise KnownGoodError(f"{text} is a public suffix; enter your own domain under it.")
        raise KnownGoodError("That is not a domain, IP, CIDR range, hash or email.")
    if ind.type == IndicatorType.URL:
        if ind.url_host_type == IndicatorType.IP:
            return "ip", str(ind.url_host)
        host = (ind.url_host or "").lower()
        ind = Indicator(type=IndicatorType.DOMAIN, value=host, original=host)
    if ind.type == IndicatorType.DOMAIN:
        if default_psl().registrable_domain(ind.value) is None:
            raise KnownGoodError(f"{ind.value} is a public suffix; enter your own domain under it.")
        return "domain", ind.value
    if ind.type == IndicatorType.IP:
        return "ip", ind.value
    if ind.type == IndicatorType.HASH:
        return "hash", ind.value.lower()
    if ind.type == IndicatorType.EMAIL:
        return "email", ind.value.lower()
    raise KnownGoodError("Unsupported indicator type.")


def list_entries() -> list[dict[str, Any]]:
    ensure_schema()
    rows = get_conn().execute("SELECT * FROM known_good ORDER BY kind, value").fetchall()
    return [dict(r) for r in rows]


def add_entry(raw: str, note: str = "", category: str | None = None) -> dict[str, Any]:
    kind, value = parse_entry(raw)
    ensure_schema()
    c = get_conn()
    if c.execute("SELECT COUNT(*) FROM known_good").fetchone()[0] >= MAX_ENTRIES:
        raise KnownGoodError(f"The list is limited to {MAX_ENTRIES} entries.")
    note = " ".join(str(note or "").split())[:200]
    # A re-add keeps the existing category unless one is given.
    c.execute(
        "INSERT INTO known_good(kind, value, note, created_at, category) VALUES (?,?,?,?,?) "
        "ON CONFLICT(kind, value) DO UPDATE SET note=CASE WHEN excluded.note != '' THEN excluded.note ELSE note END"
        + (", category=excluded.category" if category is not None else ""),
        (kind, value, note, iso(utcnow()), normalize_category(category)),
    )
    c.commit()
    _changed()
    row = c.execute("SELECT * FROM known_good WHERE kind=? AND value=?", (kind, value)).fetchone()
    return dict(row)


def remove_entry(entry_id: int) -> bool:
    ensure_schema()
    c = get_conn()
    cur = c.execute("DELETE FROM known_good WHERE id=?", (entry_id,))
    c.commit()
    _changed()
    return cur.rowcount > 0


def _changed() -> None:
    """Forget the in-memory index and expire cached known-good cards, so the next lookup
    reflects the edit at once."""
    global _cache
    with _lock:
        _cache = None
    c = get_conn()
    c.execute("UPDATE provider_results SET expires_at=? WHERE provider='known_good'", (iso(utcnow()),))
    c.commit()


def _index() -> dict[str, Any]:
    global _cache
    with _lock:
        if _cache is not None:
            return _cache
    entries = list_entries()
    index: dict[str, Any] = {k: {} for k in ("domain", "ip", "hash", "email")}
    nets = []
    for e in entries:
        if e["kind"] == "cidr":
            nets.append((ipaddress.ip_network(e["value"]), e))
        else:
            index[e["kind"]][e["value"]] = e
    index["cidr"] = nets
    with _lock:
        _cache = index
    return index


def _match_host(host: str, index: dict[str, Any]) -> dict[str, Any] | None:
    host = host.lower().rstrip(".")
    labels = host.split(".")
    for i in range(len(labels) - 1):  # the host itself, then each parent domain
        hit = index["domain"].get(".".join(labels[i:]))
        if hit:
            return hit
    return None


def _match_ip(value: str, index: dict[str, Any]) -> dict[str, Any] | None:
    hit = index["ip"].get(value)
    if hit:
        return hit
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    for net, entry in index["cidr"]:
        if ip.version == net.version and ip in net:
            return entry
    return None


def match(ind: Indicator) -> dict[str, Any] | None:
    """The list entry covering this indicator, if any."""
    index = _index()
    if not any(index[k] for k in ("domain", "ip", "hash", "email", "cidr")):
        return None
    if ind.type == IndicatorType.IP:
        return _match_ip(ind.value, index)
    if ind.type == IndicatorType.DOMAIN:
        return _match_host(ind.value, index)
    if ind.type == IndicatorType.URL:
        if ind.url_host_type == IndicatorType.IP:
            return _match_ip(str(ind.url_host), index)
        return _match_host(ind.url_host or "", index) if ind.url_host else None
    if ind.type == IndicatorType.HASH:
        return index["hash"].get(ind.value.lower())
    if ind.type == IndicatorType.EMAIL:
        return index["email"].get(ind.value.lower()) or (_match_host(ind.email_domain, index) if ind.email_domain else None)
    return None


def category_label(entry: dict[str, Any]) -> str:
    return CATEGORIES.get(entry.get("category") or "trusted", CATEGORIES["trusted"])


def describe(entry: dict[str, Any]) -> str:
    what = entry["value"] if entry["kind"] != "domain" else f"{entry['value']} (and its subdomains)"
    return what + (f" — {entry['note']}" if entry.get("note") else "")
