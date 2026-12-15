"""Bulk import: many indicators from a CSV or text file, one table of per-source answers.

Every cell shows which source said what (hard rule 1: no blended verdict). An indicator
matches the "malicious" filter when at least one named source said malicious, and the table
lists those sources. Lookups run through the normal orchestrator with trigger=bulk, a few
indicators at a time, so the usual cache, quotas, reserved-IP block and policy all apply.
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import re
import uuid
from typing import Any

from osint.age import age_days
from osint.db import active_analyst_verdict, get_conn, init_db
from osint.defang import defang_url_scheme
from osint.detect import extract_indicators
from osint.models import Indicator, LookupTrigger, iso, utcnow

MAX_INDICATORS = 500
MAX_UPLOAD_BYTES = 5 * 1024 * 1024
CONCURRENCY = 4  # indicators in flight; each still fans out to its sources

SCHEMA = """
CREATE TABLE IF NOT EXISTS batches (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    total INTEGER NOT NULL,
    skip_keyed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS batch_items (
    batch_id TEXT NOT NULL,
    position INTEGER NOT NULL,
    lookup_id TEXT NOT NULL,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (batch_id, position),
    FOREIGN KEY (batch_id) REFERENCES batches(id)
);
"""

# Same mapping as badgeKind() in static/js/app.js, grouped into the outcome filters.
OUTCOMES = ("malicious", "suspicious", "benign", "info", "clean", "error")


class BatchError(Exception):
    pass


def ensure_schema() -> None:
    init_db()
    c = get_conn()
    c.executescript(SCHEMA)
    c.commit()


def upload_text(filename: str, content: str) -> str:
    """Text to extract indicators from. CSV cells become separate lines, so values in
    neighbouring columns are never glued together."""
    if len(content.encode("utf-8", errors="ignore")) > MAX_UPLOAD_BYTES:
        raise BatchError("That file is larger than 5 MB.")
    name = (filename or "").lower()
    if name.endswith((".csv", ".tsv")):
        dialect = "excel-tab" if name.endswith(".tsv") else "excel"
        cells = [cell.strip() for row in csv.reader(io.StringIO(content), dialect=dialect) for cell in row]
        return "\n".join(c for c in cells if c)
    return content


def outcome(row: dict[str, Any]) -> str | None:
    """A provider result's outcome filter, or None when it gives no answer (link-only,
    skipped, no key, queued)."""
    status, verdict, skip = row.get("status"), row.get("verdict"), row.get("skip_reason")
    if status in ("error", "rate_limited") or skip == "quota_reserved":
        return "error"
    if skip == "link_only" or status in ("queued", "no_key", "skipped"):
        return None
    if row.get("provider") == "known_good" and status == "not_found":
        return None  # not being on your own list says nothing
    if status == "not_found":
        return "clean"

    if verdict in ("malicious", "suspicious", "benign", "info"):
        return verdict
    if row.get("style") == "informational":
        return "info"
    return "clean" if status == "ok" else "info"


def create_batch(text: str, *, name: str = "", skip_keyed: bool = False) -> dict[str, Any]:
    """Extract indicators, store the batch, and start its lookups in the background."""
    ensure_schema()
    indicators = extract_indicators(text or "")
    if not indicators:
        raise BatchError("No indicators found in that file.")
    if len(indicators) > MAX_INDICATORS:
        raise BatchError(f"Found {len(indicators)} indicators; the limit per batch is {MAX_INDICATORS}. Split the file.")
    batch_id = uuid.uuid4().hex[:16]
    items = [(uuid.uuid4().hex, ind) for ind in indicators]
    c = get_conn()
    c.execute(
        "INSERT INTO batches(id, name, created_at, total, skip_keyed) VALUES (?,?,?,?,?)",
        (batch_id, (name or "Bulk import").strip()[:120], iso(utcnow()), len(items), int(skip_keyed)),
    )
    c.executemany(
        "INSERT INTO batch_items(batch_id, position, lookup_id, type, value) VALUES (?,?,?,?,?)",
        [(batch_id, i, lid, ind.type.value, ind.value) for i, (lid, ind) in enumerate(items)],
    )
    c.commit()
    asyncio.get_running_loop().create_task(_run(items, skip_keyed))
    return {"id": batch_id, "total": len(items)}


async def _run(items: list[tuple[str, Indicator]], skip_keyed: bool) -> None:
    from osint.orchestrator import run_lookup

    gate = asyncio.Semaphore(CONCURRENCY)

    async def one(lookup_id: str, ind: Indicator) -> None:
        async with gate:
            try:
                await run_lookup(lookup_id, ind, trigger=LookupTrigger.BULK, skip_keyed=skip_keyed)
            except Exception:  # one bad indicator must not stop the batch
                pass

    await asyncio.gather(*(one(lid, ind) for lid, ind in items))


def list_batches(limit: int = 20) -> list[dict[str, Any]]:
    ensure_schema()
    rows = get_conn().execute("SELECT * FROM batches ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def batch_view(batch_id: str) -> dict[str, Any] | None:
    ensure_schema()
    c = get_conn()
    batch = c.execute("SELECT * FROM batches WHERE id=?", (batch_id,)).fetchone()
    if not batch:
        return None
    items = [dict(r) for r in c.execute("SELECT * FROM batch_items WHERE batch_id=? ORDER BY position", (batch_id,)).fetchall()]
    ids = [i["lookup_id"] for i in items]
    finished: dict[str, bool] = {}
    indicator_of: dict[str, int] = {}
    results: dict[str, list[dict[str, Any]]] = {lid: [] for lid in ids}
    names = _source_names()
    for chunk in _chunks(ids, 400):
        marks = ",".join("?" * len(chunk))
        for r in c.execute(f"SELECT id, finished_at, indicator_id FROM lookups WHERE id IN ({marks})", chunk).fetchall():
            finished[r["id"]] = bool(r["finished_at"])
            indicator_of[r["id"]] = int(r["indicator_id"])
        for r in c.execute(
            f"""SELECT lr.lookup_id, pr.provider, pr.status, pr.verdict, pr.summary, pr.skip_reason
                FROM lookup_results lr JOIN provider_results pr ON pr.id = lr.result_id
                WHERE lr.lookup_id IN ({marks}) ORDER BY pr.id""",
            chunk,
        ).fetchall():
            row = dict(r)
            row["style"] = names.get(row["provider"], ("", ""))[1]
            results[row["lookup_id"]].append(row)
    registered = _registered_dates(c, ids)
    out_items = []
    done = 0
    for item in items:
        lid = item["lookup_id"]
        state = "done" if finished.get(lid) else ("missing" if lid not in finished else "running")
        done += state != "running"
        by_outcome: dict[str, list[str]] = {k: [] for k in OUTCOMES}
        sources = []
        for row in results[lid]:
            kind = outcome(row)
            label = names.get(row["provider"], (row["provider"], ""))[0]
            if kind:
                by_outcome[kind].append(label)
            sources.append({"provider": row["provider"], "name": label, "outcome": kind, "status": row["status"], "verdict": row["verdict"], "summary": row["summary"] or ""})
        iid = indicator_of.get(lid)
        verdict = active_analyst_verdict(iid) if iid else None
        prior = None
        if iid:
            row = c.execute(
                "SELECT verdict, created_at FROM analyst_verdicts WHERE indicator_id=? AND created_at <= ? ORDER BY created_at DESC LIMIT 1",
                (iid, batch["created_at"]),
            ).fetchone()
            prior = dict(row) if row else None
        out_items.append(
            {
                "lookup_id": lid,
                "indicator_id": iid,
                "verdict": verdict,
                "prior_verdict": prior,
                "malicious_count": len(by_outcome["malicious"]),
                "registered": registered.get(lid),
                "domain_age_days": age_days(registered.get(lid)) if registered.get(lid) else None,
                "type": item["type"],
                "value": defang_url_scheme(item["value"]),
                "state": state,
                "outcomes": by_outcome,
                "sources": sources,
            }
        )
    return {
        "id": batch["id"],
        "name": batch["name"],
        "created_at": batch["created_at"],
        "total": batch["total"],
        "skip_keyed": bool(batch["skip_keyed"]),
        "done": done,
        "items": out_items,
    }


def batch_csv(batch_id: str) -> str | None:
    """Long format, one row per indicator and source, values defanged (hard rule 11)."""
    view = batch_view(batch_id)
    if view is None:
        return None
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["indicator", "type", "source", "outcome", "status", "verdict", "summary", "lookup_id", "analyst_verdict", "domain_registered"])
    for item in view["items"]:
        if not item["sources"]:
            w.writerow([item["value"], item["type"], "", "", item["state"], "", "", item["lookup_id"], _analyst(item), item.get("registered") or ""])
        for s in item["sources"]:
            if s["outcome"] is None:
                continue  # link-only / skipped sources gave no answer
            w.writerow([item["value"], item["type"], s["name"], s["outcome"], s["status"], s["verdict"] or "", _csv_safe(_defang_prose(s["summary"])), item["lookup_id"], _analyst(item), item.get("registered") or ""])
    return buf.getvalue()


def _analyst(item: dict[str, Any]) -> str:
    return (item.get("verdict") or {}).get("verdict", "")


def _defang_prose(text: str) -> str:
    """Defang hosts, URLs and emails inside a sentence, leaving its punctuation readable."""
    text = re.sub(r"\bhttp(s?)://", r"hxxp\1://", text, flags=re.I)
    return re.sub(r"(?<=\w)([.@])(?=\w)", r"[\1]", text)


def _csv_safe(text: str) -> str:
    """Provider text must not run as a formula when the CSV is opened in a spreadsheet."""
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def _registered_dates(c, ids: list[str]) -> dict[str, str]:
    """RDAP registration date per batch lookup, from the lookup itself or its domain child
    (a URL's host is looked up as a child)."""
    owner: dict[str, str] = {lid: lid for lid in ids}
    for chunk in _chunks(ids, 400):
        marks = ",".join("?" * len(chunk))
        for r in c.execute(f"SELECT id, parent_lookup_id FROM lookups WHERE parent_lookup_id IN ({marks})", chunk).fetchall():
            owner[r["id"]] = r["parent_lookup_id"]
    out: dict[str, str] = {}
    all_ids = list(owner)
    for chunk in _chunks(all_ids, 400):
        marks = ",".join("?" * len(chunk))
        for r in c.execute(
            f"""SELECT lr.lookup_id, pr.facts_json FROM lookup_results lr JOIN provider_results pr ON pr.id = lr.result_id
                WHERE pr.provider='rdap' AND pr.status='ok' AND lr.lookup_id IN ({marks})""",
            chunk,
        ).fetchall():
            try:
                facts = json.loads(r["facts_json"] or "[]")
            except ValueError:
                continue
            labels = {str(f.get("label")): str(f.get("value")) for f in facts if isinstance(f, dict)}
            if "Domain age" in labels and labels.get("Registered"):
                out.setdefault(owner[r["lookup_id"]], labels["Registered"])
    return out


def _source_names() -> dict[str, tuple[str, str]]:
    from osint.registry import get_registry

    return {s.id: (s.name, s.verdict.style) for s in get_registry().sources.values()} | {"policy": ("Local policy", "informational")}


def _chunks(seq: list[str], n: int):
    for i in range(0, len(seq), n):
        yield seq[i : i + n]


def batch_summary_json(view: dict[str, Any]) -> str:
    return json.dumps({k: view[k] for k in ("id", "name", "total", "done")})
