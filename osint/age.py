"""Age of a domain registration or certificate history: one of the strongest triage signals.

Ages are facts reported by a named source (RDAP, crt.sh), never folded into a score.
"""

from __future__ import annotations

from datetime import datetime, timezone

NEW_DAYS = 30  # "newly registered" / "new certificate history"
YOUNG_DAYS = 180


def parse_date(value: str | None) -> datetime | None:
    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    for candidate in (text, text[:19], text[:10]):
        try:
            dt = datetime.fromisoformat(candidate)
        except ValueError:
            continue
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return None


def age_days(value: str | None, now: datetime | None = None) -> int | None:
    dt = parse_date(value)
    if dt is None:
        return None
    days = ((now or datetime.now(timezone.utc)) - dt).days
    return max(days, 0)


def age_text(days: int | None) -> str:
    if days is None:
        return "unknown"
    if days < 1:
        return "less than a day"
    if days < 60:
        return f"{days} day{'s' if days != 1 else ''}"
    if days < 730:
        return f"{days // 30} months"
    return f"{days // 365} years"


def age_tags(days: int | None, kind: str) -> list[str]:
    """kind: 'domain' or 'cert'."""
    if days is None:
        return []
    if days < NEW_DAYS:
        return ["newly-registered"] if kind == "domain" else ["new-certificate-history"]
    if days < YOUNG_DAYS and kind == "domain":
        return ["young-domain"]
    return []
