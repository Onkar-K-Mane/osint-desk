"""Fast triage helpers: what the analyst already knows about an indicator, and verdicts in bulk.

"Seen before" is the analyst's own history (earlier verdicts, cases, tags, lookups), never a
source's opinion, so it adds no blended score (hard rule 1).
"""

from __future__ import annotations

from typing import Any

from osint.db import add_analyst_verdict, get_conn
from osint.models import AnalystVerdict

MAX_BULK = 500


def seen_before(indicator_id: int, before: str | None = None) -> dict[str, Any]:
    """The analyst's history for one indicator. `before` (ISO time, e.g. when the current
    lookup started) separates earlier knowledge from what was decided just now."""
    from osint.cases import cases_for_indicator, get_tags

    c = get_conn()
    ind = c.execute("SELECT type, value, first_seen, last_seen, lookup_count FROM indicators WHERE id=?", (indicator_id,)).fetchone()
    if not ind:
        return {}
    if before:
        prior = c.execute(
            "SELECT verdict, note, created_at FROM analyst_verdicts WHERE indicator_id=? AND created_at <= ? ORDER BY created_at DESC LIMIT 1",
            (indicator_id, before),
        ).fetchone()
        earlier_lookups = c.execute(
            "SELECT COUNT(*) FROM lookups WHERE indicator_id=? AND started_at < ? AND trigger NOT IN ('auto_child', 'watch')",
            (indicator_id, before),
        ).fetchone()[0]
    else:
        prior = c.execute(
            "SELECT verdict, note, created_at FROM analyst_verdicts WHERE indicator_id=? ORDER BY created_at DESC LIMIT 1",
            (indicator_id,),
        ).fetchone()
        earlier_lookups = c.execute(
            "SELECT COUNT(*) FROM lookups WHERE indicator_id=? AND trigger NOT IN ('auto_child', 'watch')", (indicator_id,)
        ).fetchone()[0]
    cases = cases_for_indicator(indicator_id)
    tags = get_tags("indicator", indicator_id)
    known = _known_good(ind["value"])
    return {
        "known_good": known,
        "first_seen": ind["first_seen"],
        "earlier_lookups": int(earlier_lookups),
        "prior_verdict": dict(prior) if prior else None,
        "cases": cases,
        "tags": tags,
        "new": not prior and not earlier_lookups and not cases and not tags and not known,
    }


def triage_state(lookup_ids: list[str]) -> dict[str, dict[str, Any]]:
    """For each lookup: its indicator id, the current verdict and the seen-before facts."""
    from osint.db import active_analyst_verdict

    out: dict[str, dict[str, Any]] = {}
    c = get_conn()
    for lookup_id in lookup_ids[:MAX_BULK]:
        row = c.execute("SELECT indicator_id, started_at FROM lookups WHERE id=?", (lookup_id,)).fetchone()
        if not row:
            continue
        iid = int(row["indicator_id"])
        out[lookup_id] = {
            "indicator_id": iid,
            "verdict": active_analyst_verdict(iid),
            "seen": seen_before(iid, row["started_at"]),
        }
    return out


def bulk_verdict(indicator_ids: list[int], verdict: str, note: str = "") -> int:
    AnalystVerdict(verdict)  # ValueError on anything else
    ids = list(dict.fromkeys(int(i) for i in indicator_ids))[:MAX_BULK]
    c = get_conn()
    known = {r["id"] for r in c.execute(f"SELECT id FROM indicators WHERE id IN ({','.join('?' * len(ids))})", ids).fetchall()} if ids else set()
    for iid in ids:
        if iid in known:
            add_analyst_verdict(iid, verdict, note[:2000])
    return len(known)


def _known_good(value: str) -> dict[str, Any] | None:
    from osint import known_good
    from osint.detect import classify_one

    try:
        ind = classify_one(value)
    except ValueError:
        return None
    return known_good.match(ind) if ind else None
