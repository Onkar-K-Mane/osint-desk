"""Watch open cases: re-check their indicators once a day and record per-source changes.

A change is one named source's outcome moving between lookups (for example VirusTotal:
"no detections" -> "malicious"). Outcomes use the same mapping as the cards and bulk table;
errors and sources that gave no answer are ignored, so a flaky API is not a "change". Nothing
is merged into a score (hard rule 1), reserved IPs stay blocked by the normal lookup path
(hard rule 3), and quota reserves still protect manual lookups.
"""

from __future__ import annotations

import asyncio
import logging
import os
import uuid
from datetime import timedelta
from typing import Any

from osint.db import get_conn, init_db
from osint.models import LookupTrigger, iso, utcnow

log = logging.getLogger("osint.watch")

MAX_PER_RUN = 200
CONCURRENCY = 2
TICK_SECONDS = 3600
FIRST_TICK_SECONDS = 300

SCHEMA = """
CREATE TABLE IF NOT EXISTS watch_state (
    indicator_id INTEGER PRIMARY KEY,
    last_checked TEXT NOT NULL,
    last_lookup_id TEXT
);
CREATE TABLE IF NOT EXISTS watch_changes (
    id INTEGER PRIMARY KEY,
    indicator_id INTEGER NOT NULL,
    provider TEXT NOT NULL,
    before TEXT NOT NULL,
    after TEXT NOT NULL,
    summary TEXT,
    lookup_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    seen INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_wc_ind ON watch_changes(indicator_id, seen);
"""

_running = asyncio.Lock()


def ensure_schema() -> None:
    init_db()
    get_conn().executescript(SCHEMA)
    get_conn().commit()


def interval_hours() -> float:
    """OSINT_WATCH_HOURS (default 24); 0 turns the schedule off. The Cases page toggle
    (db_meta watch_enabled) can also turn it off."""
    try:
        return max(0.0, float(os.environ.get("OSINT_WATCH_HOURS", "24")))
    except ValueError:
        return 24.0


def enabled() -> bool:
    ensure_schema()
    row = get_conn().execute("SELECT value FROM db_meta WHERE key='watch_enabled'").fetchone()
    return interval_hours() > 0 and (row is None or row["value"] != "0")


def set_enabled(on: bool) -> None:
    ensure_schema()
    get_conn().execute("INSERT INTO db_meta(key, value) VALUES ('watch_enabled', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", ("1" if on else "0",))
    get_conn().commit()


def due_indicators(case_id: int | None = None, force: bool = False) -> list[dict[str, Any]]:
    """Indicators in open cases (or one case) not checked within the interval."""
    ensure_schema()
    cutoff = iso(utcnow() - timedelta(hours=interval_hours() or 24))
    where = "c.id=?" if case_id is not None else "c.status='open'"
    args: list[Any] = [case_id] if case_id is not None else []
    rows = get_conn().execute(
        f"""SELECT DISTINCT i.id, i.type, i.value FROM case_indicators ci
            JOIN cases c ON c.id = ci.case_id JOIN indicators i ON i.id = ci.indicator_id
            LEFT JOIN watch_state w ON w.indicator_id = i.id
            WHERE {where} AND (? OR w.last_checked IS NULL OR w.last_checked < ?)
            ORDER BY COALESCE(w.last_checked, '') LIMIT ?""",
        (*args, int(force), cutoff, MAX_PER_RUN),
    ).fetchall()
    return [dict(r) for r in rows]


def _outcomes(lookup_id: str) -> dict[str, tuple[str, str]]:
    from osint.batch import outcome
    from osint.registry import get_registry

    styles = {s.id: s.verdict.style for s in get_registry().sources.values()}
    out: dict[str, tuple[str, str]] = {}
    for r in get_conn().execute(
        """SELECT pr.provider, pr.status, pr.verdict, pr.skip_reason, pr.summary FROM lookup_results lr
           JOIN provider_results pr ON pr.id = lr.result_id WHERE lr.lookup_id=?""",
        (lookup_id,),
    ).fetchall():
        row = dict(r)
        row["style"] = styles.get(row["provider"], "")
        kind = outcome(row)
        if kind and kind != "error":
            out[row["provider"]] = (kind, row["summary"] or "")
    return out


def previous_lookup(indicator_id: int, before_lookup: str) -> str | None:
    c = get_conn()
    started = c.execute("SELECT started_at FROM lookups WHERE id=?", (before_lookup,)).fetchone()
    if not started:
        return None
    row = c.execute(
        """SELECT id FROM lookups WHERE indicator_id=? AND id != ? AND started_at <= ? AND finished_at IS NOT NULL
           AND trigger != 'auto_child' ORDER BY started_at DESC LIMIT 1""",
        (indicator_id, before_lookup, started["started_at"]),
    ).fetchone()
    return row["id"] if row else None


def record_changes(indicator_id: int, new_lookup: str) -> list[dict[str, Any]]:
    prev = previous_lookup(indicator_id, new_lookup)
    if not prev:
        return []
    before, after = _outcomes(prev), _outcomes(new_lookup)
    changes = []
    now = iso(utcnow())
    c = get_conn()
    for provider, (kind, summary) in after.items():
        old = before.get(provider)
        if old is None or old[0] == kind:
            continue  # new source, or no change
        c.execute(
            "INSERT INTO watch_changes(indicator_id, provider, before, after, summary, lookup_id, created_at) VALUES (?,?,?,?,?,?,?)",
            (indicator_id, provider, old[0], kind, summary[:300], new_lookup, now),
        )
        changes.append({"provider": provider, "before": old[0], "after": kind})
    c.commit()
    return changes


async def check_indicator(ind_row: dict[str, Any]) -> list[dict[str, Any]]:
    from osint.detect import classify_one
    from osint.orchestrator import run_lookup

    ind = classify_one(ind_row["value"])
    if ind is None:
        return []
    lookup_id = uuid.uuid4().hex
    await run_lookup(lookup_id, ind, trigger=LookupTrigger.WATCH)
    changes = record_changes(int(ind_row["id"]), lookup_id)
    get_conn().execute(
        "INSERT INTO watch_state(indicator_id, last_checked, last_lookup_id) VALUES (?,?,?) "
        "ON CONFLICT(indicator_id) DO UPDATE SET last_checked=excluded.last_checked, last_lookup_id=excluded.last_lookup_id",
        (int(ind_row["id"]), iso(utcnow()), lookup_id),
    )
    get_conn().commit()
    return changes


async def run_watch(case_id: int | None = None, force: bool = False) -> dict[str, int]:
    """Re-check due indicators. One run at a time."""
    if _running.locked():
        return {"checked": 0, "changes": 0, "busy": 1}
    async with _running:
        due = due_indicators(case_id, force)
        gate = asyncio.Semaphore(CONCURRENCY)
        total = 0

        async def one(row):
            nonlocal total
            async with gate:
                try:
                    total += len(await check_indicator(row))
                except Exception:  # one bad indicator must not stop the run
                    log.exception("watch check failed")

        await asyncio.gather(*(one(r) for r in due))
        return {"checked": len(due), "changes": total, "busy": 0}


async def scheduler() -> None:
    """Background loop started with the app: hourly, re-check what is due."""
    await asyncio.sleep(FIRST_TICK_SECONDS)
    while True:
        try:
            if enabled():
                await run_watch()
        except Exception:
            log.exception("watch run failed")
        await asyncio.sleep(TICK_SECONDS)


def unseen_count() -> int:
    ensure_schema()
    return int(
        get_conn()
        .execute(
            """SELECT COUNT(*) FROM watch_changes w WHERE w.seen=0 AND w.indicator_id IN
               (SELECT ci.indicator_id FROM case_indicators ci JOIN cases c ON c.id=ci.case_id WHERE c.status='open')"""
        )
        .fetchone()[0]
    )


def changes_for_case(case_id: int, include_seen: bool = True) -> list[dict[str, Any]]:
    from osint.registry import get_registry

    ensure_schema()
    names = {s.id: s.name for s in get_registry().sources.values()}
    rows = get_conn().execute(
        f"""SELECT w.*, i.type, i.value FROM watch_changes w JOIN indicators i ON i.id = w.indicator_id
            WHERE w.indicator_id IN (SELECT indicator_id FROM case_indicators WHERE case_id=?)
            {'' if include_seen else 'AND w.seen=0'} ORDER BY w.created_at DESC, w.id DESC LIMIT 200""",
        (case_id,),
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["provider_name"] = names.get(d["provider"], d["provider"])
        out.append(d)
    return out


def unseen_by_case() -> dict[int, int]:
    ensure_schema()
    rows = get_conn().execute(
        """SELECT ci.case_id, COUNT(*) AS n FROM watch_changes w JOIN case_indicators ci ON ci.indicator_id = w.indicator_id
           WHERE w.seen=0 GROUP BY ci.case_id"""
    ).fetchall()
    return {int(r["case_id"]): int(r["n"]) for r in rows}


def mark_seen(case_id: int) -> int:
    c = get_conn()
    cur = c.execute("UPDATE watch_changes SET seen=1 WHERE seen=0 AND indicator_id IN (SELECT indicator_id FROM case_indicators WHERE case_id=?)", (case_id,))
    c.commit()
    return cur.rowcount


def last_checked_for_case(case_id: int) -> str | None:
    ensure_schema()
    row = get_conn().execute(
        "SELECT MAX(w.last_checked) FROM watch_state w JOIN case_indicators ci ON ci.indicator_id = w.indicator_id WHERE ci.case_id=?",
        (case_id,),
    ).fetchone()
    return row[0] if row else None
