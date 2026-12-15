"""How much one source's answer is worth: what kind of evidence it is, how recent, how strong.

Per-result and attributed. Nothing here merges sources (hard rule 1); the decision card puts
these next to each source's own answer so the analyst can weigh them.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from osint.age import parse_date

KIND_LABEL = {
    "engines": "multi-engine scan",
    "blocklist": "curated blocklist",
    "community": "community reports",
    "sensors": "sensor network",
    "score": "reputation score",
    "sandbox": "sandbox run",
    "context": "context",
}
_BY_TIER = {"sandbox": "sandbox", "reputation": "community", "facts": "context", "identity": "context"}

# Lists that hold only what is listed today: a hit means "listed now".
CURRENT_LISTS = {"et_compromised", "cins_army", "tor_exit"}

# Fact labels that carry a date, most telling first. (label, how to show it)
_DATE_LABELS = (
    ("last seen", "last seen"),
    ("last reported", "last reported"),
    ("last online", "last online"),
    ("last analysis", "last analysed"),
    ("last pulse", "last pulse"),
    ("last scan", "last scanned"),
    ("seen", "last seen"),
    ("added", "added"),
    ("first seen", "first seen"),
)
AGING_DAYS = 90
STALE_DAYS = 365


def kind_for(provider: str, tier: str) -> str:
    from osint.registry import get_registry

    spec = get_registry().sources.get(provider)
    if spec and spec.evidence in KIND_LABEL:
        return spec.evidence
    # the registry's tier wins: skipped results (no key) are built without one
    return _BY_TIER.get(spec.tier if spec else tier, "context")


def _freshness(days: int) -> str:
    return "stale" if days > STALE_DAYS else ("aging" if days > AGING_DAYS else "fresh")


def reported(provider: str, facts: list[dict[str, str]], last_seen: datetime | None, listed: bool, now: datetime | None = None) -> dict[str, Any] | None:
    """When this source last reported the indicator, as {date, label, days, freshness}."""
    now = now or datetime.now(timezone.utc)
    best: tuple[datetime, str] | None = None
    if last_seen is not None:
        best = (last_seen if last_seen.tzinfo else last_seen.replace(tzinfo=timezone.utc), "last reported")
    else:
        by_label = {str(f.get("label", "")).strip().lower(): str(f.get("value", "")) for f in facts}
        for label, shown in _DATE_LABELS:
            value = by_label.get(label)
            if not value:
                continue
            if " to " in value:  # "2023-01-01 to 2024-02-02"
                value = value.split(" to ")[-1]
            dt = parse_date(value.replace(" UTC", "").strip())
            if dt:
                best = (dt, shown)
                break
    if best is None:
        if listed and provider in CURRENT_LISTS:
            return {"date": now.strftime("%Y-%m-%d"), "label": "on the current list", "days": 0, "freshness": "fresh"}
        return None
    days = max(0, (now - best[0]).days)
    return {"date": best[0].strftime("%Y-%m-%d"), "label": best[1], "days": days, "freshness": _freshness(days)}


def _num(by_label: dict[str, str], label: str) -> float | None:
    raw = by_label.get(label, "").strip().rstrip("%")
    try:
        return float(raw)
    except ValueError:
        return None


def strength(provider: str, facts: list[dict[str, str]]) -> dict[str, Any] | None:
    """A short strength note in the source's own units; 'weak' marks thin positives."""
    by = {str(f.get("label", "")).strip().lower(): str(f.get("value", "")) for f in facts}
    if provider == "virustotal":
        mal, sus = _num(by, "malicious engines"), _num(by, "suspicious engines")
        if mal is None:
            return None
        total = int(sum(x or 0 for x in (mal, sus, _num(by, "harmless"), _num(by, "undetected"))))
        flagged = int((mal or 0) + (sus or 0))
        return {"text": f"{int(mal)}/{total} engines" + (f" (+{int(sus)} suspicious)" if sus else ""), "weak": 0 < flagged <= 3}
    pairs = {
        "abuseipdb": ("confidence", "confidence {v:.0f}%", 50),
        "ipqualityscore": ("fraud score", "fraud score {v:.0f}", 75),
        "apivoid": ("blacklist hits", "{v:.0f} blocklists", 2),
        "otx": ("pulses", "{v:.0f} pulses", 2),
        "threatfox": ("confidence", "confidence {v:.0f}%", 50),
        "hybrid_analysis": ("threat score", "threat score {v:.0f}", 50),
        "triage": ("score", "score {v:.0f}/10", 6),
    }
    if provider in pairs:
        label, fmt, weak_below = pairs[provider]
        v = _num(by, label)
        if v is None:
            return None
        return {"text": fmt.format(v=v), "weak": 0 < v < weak_below}
    return None


def describe(provider: str, tier: str, status: str, verdict: str | None, facts: list[dict[str, str]], last_seen: datetime | None) -> dict[str, Any]:
    kind = kind_for(provider, tier)
    listed = status == "ok" and verdict in ("malicious", "suspicious")
    return {
        "kind": kind,
        "kind_label": KIND_LABEL[kind],
        "reported": reported(provider, facts, last_seen, listed) if status == "ok" else None,
        "strength": strength(provider, facts) if status == "ok" else None,
    }
