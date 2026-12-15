"""Exports for the next tool in the chain: ticket text (Jira / plain), MISP event JSON, block list.

Each row reports the analyst's call and, separately, what each named source said; nothing is
merged into a score (hard rule 1). Ticket text is for people, so values are defanged
(hard rule 11). MISP JSON and block lists are machine input for MISP, firewalls and EDR, and a
defanged value would not match anything there, so they carry live values. They are offered only
as file downloads, never shown on the page or copied to the clipboard.

Block lists default to what the analyst escalated and always leave out anything on the
known-good list, any non-global IP, and anything the analyst marked benign or false positive.
"""

from __future__ import annotations

import ipaddress
import json
import uuid
from typing import Any

from osint.batch import _defang_prose, outcome
from osint.db import active_analyst_verdict, get_conn
from osint.defang import defang
from osint.models import iso, utcnow

VERDICT_TEXT = {"escalated": "Escalated", "false_positive": "False positive", "benign": "Benign", "monitoring": "Monitoring"}
HIT_ORDER = ("malicious", "suspicious")
BLOCKABLE = {"ip", "domain", "url", "hash"}
NEVER_BLOCK = {"benign", "false_positive"}
BLOCK_TYPES = ("ip", "domain", "url", "hash")

# MISP attribute (category, type) per indicator type; hashes go by length.
_MISP = {"ip": ("Network activity", "ip-dst"), "ipv6": ("Network activity", "ip-dst"), "domain": ("Network activity", "domain"), "url": ("Network activity", "url"), "email": ("Payload delivery", "email-src")}
_HASH = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}


def _source_names() -> dict[str, tuple[str, str]]:
    from osint.registry import get_registry

    return {s.id: (s.name, s.verdict.style) for s in get_registry().sources.values()}


def _latest_lookup(indicator_id: int) -> str | None:
    row = get_conn().execute(
        "SELECT id FROM lookups WHERE indicator_id=? AND trigger != 'auto_child' ORDER BY started_at DESC LIMIT 1",
        (indicator_id,),
    ).fetchone()
    return row["id"] if row else None


def build_rows(pairs: list[tuple[int, str | None]]) -> list[dict[str, Any]]:
    """pairs: (indicator_id, lookup_id or None for the latest). Returns one row per indicator."""
    from osint.cases import tags_for_indicators

    names = _source_names()
    c = get_conn()
    ids = [iid for iid, _ in pairs]
    tags = tags_for_indicators(ids) if ids else {}
    rows = []
    seen: set[int] = set()
    for iid, lid in pairs:
        if iid in seen:
            continue
        seen.add(iid)
        ind = c.execute("SELECT id, type, value FROM indicators WHERE id=?", (iid,)).fetchone()
        if not ind:
            continue
        lid = lid or _latest_lookup(iid)
        hits: list[dict[str, str]] = []
        if lid:
            for r in c.execute(
                """SELECT pr.provider, pr.status, pr.verdict, pr.summary, pr.skip_reason FROM lookup_results lr
                   JOIN provider_results pr ON pr.id = lr.result_id WHERE lr.lookup_id=? ORDER BY pr.id""",
                (lid,),
            ).fetchall():
                row = dict(r)
                name, style = names.get(row["provider"], (row["provider"], ""))
                row["style"] = style
                kind = outcome(row)
                if kind in HIT_ORDER:
                    hits.append({"source": name, "provider": row["provider"], "outcome": kind, "summary": (row["summary"] or "")[:200]})
        hits.sort(key=lambda h: HIT_ORDER.index(h["outcome"]))
        verdict = active_analyst_verdict(iid)
        rows.append(
            {
                "indicator_id": iid,
                "type": ind["type"],
                "value": ind["value"],
                "lookup_id": lid,
                "analyst": verdict["verdict"] if verdict else None,
                "analyst_note": (verdict or {}).get("note") or "",
                "tags": tags.get(iid, []),
                "hits": hits,
            }
        )
    return rows


def rows_for_case(case_id: int) -> list[dict[str, Any]] | None:
    from osint.cases import get_case_row

    if get_case_row(case_id) is None:
        return None
    ids = [r[0] for r in get_conn().execute("SELECT indicator_id FROM case_indicators WHERE case_id=? ORDER BY added_at", (case_id,)).fetchall()]
    return build_rows([(int(i), None) for i in ids])


def rows_for_batch(batch_id: str) -> list[dict[str, Any]] | None:
    from osint.batch import batch_view

    view = batch_view(batch_id)
    if view is None:
        return None
    return build_rows([(it["indicator_id"], it["lookup_id"]) for it in view["items"] if it.get("indicator_id")])


# ---- ticket text ----


def _hit_line(h: dict[str, str]) -> str:
    text = f"{h['source']}: {h['outcome']}"
    if h["summary"]:
        text += f" ({_defang_prose(h['summary'])})"
    return text


def ticket(title: str, rows: list[dict[str, Any]], *, flavor: str = "text", notes: str = "") -> str:
    """flavor 'jira' (wiki markup table) or 'text' (ServiceNow and plain)."""
    counts: dict[str, int] = {}
    for r in rows:
        key = r["analyst"] or "undecided"
        counts[key] = counts.get(key, 0) + 1
    order = ["escalated", "monitoring", "false_positive", "benign", "undecided"]
    tally = ", ".join(f"{counts[k]} {VERDICT_TEXT.get(k, k).lower()}" for k in order if counts.get(k))
    flagged = sum(1 for r in rows if r["hits"])
    head = f"{len(rows)} indicator{'s' if len(rows) != 1 else ''}: {tally or 'none'}. {flagged} flagged by at least one source."
    stamp = iso(utcnow()).replace("T", " ").replace("Z", " UTC")
    clean_notes = notes.strip()
    if flavor == "jira":
        out = [f"h3. {title}", "", head, "", "||Indicator||Type||Analyst call||What sources said||"]
        for r in rows:
            said = "\\\\ ".join(_hit_line(h).replace("|", "/") for h in r["hits"]) or "no source flagged it"
            out.append(f"|{{{{{defang(r['value'])}}}}}|{r['type']}|{VERDICT_TEXT.get(r['analyst'] or '', 'Undecided')}|{said}|")
        if clean_notes:
            out += ["", "h4. Notes", "{noformat}", clean_notes.replace("{noformat}", ""), "{noformat}"]
        out += ["", f"_Each source finding is that source's own result. OSINT Desk, {stamp}._"]
        return "\n".join(out)
    out = [title, "=" * min(len(title), 72), "", head, ""]
    for r in rows:
        out.append(f"- {defang(r['value'])} ({r['type']}) | analyst: {VERDICT_TEXT.get(r['analyst'] or '', 'undecided')}")
        for h in r["hits"]:
            out.append(f"    {_hit_line(h)}")
        if not r["hits"]:
            out.append("    no source flagged it")
    if clean_notes:
        out += ["", "Notes:", clean_notes]
    out += ["", f"Each source finding is that source's own result. OSINT Desk, {stamp}."]
    return "\n".join(out)


# ---- MISP ----


def _misp_type(row: dict[str, Any]) -> tuple[str, str] | None:
    if row["type"] == "hash":
        t = _HASH.get(len(row["value"]))
        return ("Payload delivery", t) if t else None
    return _MISP.get(row["type"])


def misp_event(title: str, rows: list[dict[str, Any]], *, tlp: str = "amber") -> dict[str, Any]:
    """A MISP event (Event JSON, importable with "Add event from JSON"). Distribution: your
    organisation only. to_ids is set only for indicators the analyst escalated."""
    tlp = tlp if tlp in {"clear", "green", "amber", "amber+strict", "red"} else "amber"
    attrs = []
    for r in rows:
        mt = _misp_type(r)
        if not mt or r["analyst"] in NEVER_BLOCK:
            continue
        said = "; ".join(f"{h['source']}: {h['outcome']}" for h in r["hits"]) or "no source flagged it"
        attrs.append(
            {
                "uuid": str(uuid.uuid4()),
                "category": mt[0],
                "type": mt[1],
                "value": r["value"],
                "to_ids": r["analyst"] == "escalated",
                "distribution": "5",
                "comment": f"Analyst: {VERDICT_TEXT.get(r['analyst'] or '', 'undecided')}. Sources: {said}"[:1000],
                "Tag": [{"name": t} for t in r["tags"][:10]],
            }
        )
    return {
        "Event": {
            "uuid": str(uuid.uuid4()),
            "info": title[:240] or "OSINT Desk export",
            "date": iso(utcnow())[:10],
            "threat_level_id": "4",
            "analysis": "1",
            "distribution": "0",
            "published": False,
            "Tag": [{"name": f"tlp:{tlp}"}],
            "Attribute": attrs,
        }
    }


def misp_json(title: str, rows: list[dict[str, Any]], *, tlp: str = "amber") -> str:
    return json.dumps(misp_event(title, rows, tlp=tlp), indent=2)


# ---- block list ----


def _blockable(row: dict[str, Any]) -> bool:
    from osint import known_good
    from osint.detect import classify_one

    if row["type"] not in BLOCKABLE or row["analyst"] in NEVER_BLOCK:
        return False
    if row["type"] == "ip":
        try:
            if not ipaddress.ip_address(row["value"]).is_global:
                return False
        except ValueError:
            return False
    ind = classify_one(row["value"])
    return ind is not None and known_good.match(ind) is None


def block_list(rows: list[dict[str, Any]], *, verdicts: set[str] | None = None, only_type: str = "") -> tuple[str, int]:
    """One value per line. With only_type, a bare list; otherwise '# ip' style section headers.
    Returns (text, count)."""
    want = verdicts or {"escalated"}
    picked: dict[str, list[str]] = {t: [] for t in BLOCK_TYPES}
    for r in rows:
        if (r["analyst"] or "undecided") not in want or not _blockable(r):
            continue
        if only_type and r["type"] != only_type:
            continue
        if r["value"] not in picked[r["type"]]:
            picked[r["type"]].append(r["value"])
    count = sum(len(v) for v in picked.values())
    if only_type:
        return "\n".join(picked.get(only_type, [])) + ("\n" if count else ""), count
    out = []
    for t in BLOCK_TYPES:
        if picked[t]:
            out += [f"# {t}"] + picked[t] + [""]
    return "\n".join(out), count


def parse_verdicts(raw: str) -> set[str]:
    allowed = {"escalated", "monitoring", "undecided"}
    got = {v.strip() for v in (raw or "").split(",") if v.strip()}
    return (got & allowed) or {"escalated"}
