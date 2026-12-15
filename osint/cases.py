"""Cases, tags and notes: the analyst's own organisation of indicators.

A case has a title, an open/closed status, one free-text notes field and tags, and holds
indicators. Indicators carry their own tags too, so history can be filtered by tag. All of it
is analyst-written text stored in SQLite (no secrets) and shown escaped; none of it changes
any source's result.
"""

from __future__ import annotations

import re
import sqlite3
from typing import Any

from osint.db import active_analyst_verdict, get_conn, init_db, upsert_indicator
from osint.models import utcnow

STATUSES = ("open", "closed")
MAX_TITLE = 120
MAX_NOTES = 20_000
MAX_TAGS = 20
MAX_TAG = 40
_TAG_OK = re.compile(r"[^a-z0-9._:/+-]")


class CaseError(Exception):
    pass


# ---------------------------------------------------------------- tags


def normalize_tag(raw: str) -> str:
    """'  APT 29 ' -> 'apt-29'. Lowercase, spaces become dashes, a short safe alphabet."""
    tag = str(raw or "").strip().lstrip("#").lower()
    tag = re.sub(r"\s+", "-", tag)
    tag = _TAG_OK.sub("", tag).strip("-")
    return tag[:MAX_TAG]


def normalize_tags(raw: Any) -> list[str]:
    items = raw if isinstance(raw, list) else re.split(r"[,\n]", str(raw or ""))
    out: list[str] = []
    for item in items:
        tag = normalize_tag(item)
        if tag and tag not in out:
            out.append(tag)
    if len(out) > MAX_TAGS:
        raise CaseError(f"At most {MAX_TAGS} tags.")
    return out


def get_tags(kind: str, ref: int, conn: sqlite3.Connection | None = None) -> list[str]:
    c = conn or get_conn()
    return [r["tag"] for r in c.execute("SELECT tag FROM tags WHERE kind=? AND ref=? ORDER BY tag", (kind, ref)).fetchall()]


def set_tags(kind: str, ref: int, raw: Any) -> list[str]:
    tags = normalize_tags(raw)
    c = get_conn()
    c.execute("DELETE FROM tags WHERE kind=? AND ref=?", (kind, ref))
    c.executemany("INSERT INTO tags(kind, ref, tag) VALUES (?,?,?)", [(kind, ref, t) for t in tags])
    c.commit()
    return tags


def tags_for_indicators(ids: list[int]) -> dict[int, list[str]]:
    out: dict[int, list[str]] = {i: [] for i in ids}
    if not ids:
        return out
    c = get_conn()
    for i in range(0, len(ids), 400):
        chunk = ids[i : i + 400]
        marks = ",".join("?" * len(chunk))
        for r in c.execute(f"SELECT ref, tag FROM tags WHERE kind='indicator' AND ref IN ({marks}) ORDER BY tag", chunk).fetchall():
            out[r["ref"]].append(r["tag"])
    return out


def all_tags() -> list[dict[str, Any]]:
    """Every tag in use with how many indicators and cases carry it."""
    rows = get_conn().execute(
        """SELECT tag,
                  SUM(kind='indicator') AS indicators,
                  SUM(kind='case') AS cases
           FROM tags GROUP BY tag ORDER BY tag"""
    ).fetchall()
    return [dict(r) for r in rows]


def indicator_ids_with_tag(tag: str) -> set[int]:
    tag = normalize_tag(tag)
    return {r["ref"] for r in get_conn().execute("SELECT ref FROM tags WHERE kind='indicator' AND tag=?", (tag,)).fetchall()}


def indicator_exists(indicator_id: int) -> bool:
    return get_conn().execute("SELECT 1 FROM indicators WHERE id=?", (indicator_id,)).fetchone() is not None


# ---------------------------------------------------------------- cases


def _clean_title(title: Any) -> str:
    text = re.sub(r"\s+", " ", str(title or "")).strip()[:MAX_TITLE]
    if not text:
        raise CaseError("Give the case a title.")
    return text


def create_case(title: Any, notes: Any = "", tags: Any = None) -> dict[str, Any]:
    init_db()
    clean = _clean_title(title)
    normalized = normalize_tags(tags or [])
    now = utcnow().isoformat()
    c = get_conn()
    cur = c.execute(
        "INSERT INTO cases(title, status, notes, created_at, updated_at) VALUES (?, 'open', ?, ?, ?)",
        (clean, str(notes or "")[:MAX_NOTES], now, now),
    )
    c.commit()
    case_id = int(cur.lastrowid)
    set_tags("case", case_id, normalized)
    return get_case(case_id)  # type: ignore[return-value]


def update_case(case_id: int, body: dict[str, Any]) -> dict[str, Any]:
    if not get_case_row(case_id):
        raise CaseError("No such case.")
    fields: dict[str, Any] = {}
    if "title" in body:
        fields["title"] = _clean_title(body["title"])
    if "status" in body:
        if body["status"] not in STATUSES:
            raise CaseError("Status must be open or closed.")
        fields["status"] = body["status"]
    if "notes" in body:
        notes = str(body["notes"] or "")
        if len(notes) > MAX_NOTES:
            raise CaseError(f"Notes are limited to {MAX_NOTES} characters.")
        fields["notes"] = notes
    if "tags" in body:
        set_tags("case", case_id, body["tags"])
    c = get_conn()
    fields["updated_at"] = utcnow().isoformat()
    sets = ", ".join(f"{k}=?" for k in fields)  # keys come from the fixed names above
    c.execute(f"UPDATE cases SET {sets} WHERE id=?", (*fields.values(), case_id))
    c.commit()
    return get_case(case_id)  # type: ignore[return-value]


def delete_case(case_id: int) -> None:
    c = get_conn()
    c.execute("DELETE FROM case_indicators WHERE case_id=?", (case_id,))
    c.execute("DELETE FROM tags WHERE kind='case' AND ref=?", (case_id,))
    c.execute("DELETE FROM cases WHERE id=?", (case_id,))
    c.commit()


def get_case_row(case_id: int) -> dict[str, Any] | None:
    init_db()
    row = get_conn().execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
    return dict(row) if row else None


def get_case(case_id: int) -> dict[str, Any] | None:
    case = get_case_row(case_id)
    if not case:
        return None
    c = get_conn()
    rows = c.execute(
        """SELECT i.*, ci.added_at,
                  (SELECT l.id FROM lookups l WHERE l.indicator_id = i.id ORDER BY l.started_at DESC LIMIT 1) AS last_lookup_id
           FROM case_indicators ci JOIN indicators i ON i.id = ci.indicator_id
           WHERE ci.case_id=? ORDER BY ci.added_at""",
        (case_id,),
    ).fetchall()
    items = [dict(r) for r in rows]
    tagmap = tags_for_indicators([int(it["id"]) for it in items])
    for it in items:
        it["tags"] = tagmap[int(it["id"])]
        it["analyst"] = active_analyst_verdict(int(it["id"]))
    case["tags"] = get_tags("case", case_id)
    case["indicators"] = items
    return case


def list_cases(*, status: str = "", tag: str = "", q: str = "", limit: int = 200) -> list[dict[str, Any]]:
    init_db()
    where, args = [], []
    if status in STATUSES:
        where.append("c.status=?")
        args.append(status)
    if tag:
        where.append("c.id IN (SELECT ref FROM tags WHERE kind='case' AND tag=?)")
        args.append(normalize_tag(tag))
    if q.strip():
        where.append("(c.title LIKE ? OR c.notes LIKE ?)")
        like = f"%{q.strip()}%"
        args += [like, like]
    sql = (
        "SELECT c.id, c.title, c.status, c.created_at, c.updated_at, "
        "(SELECT COUNT(*) FROM case_indicators ci WHERE ci.case_id=c.id) AS indicator_count FROM cases c"
        + (" WHERE " + " AND ".join(where) if where else "")
        + " ORDER BY c.status='closed', c.updated_at DESC LIMIT ?"
    )
    rows = [dict(r) for r in get_conn().execute(sql, (*args, limit)).fetchall()]
    for r in rows:
        r["tags"] = get_tags("case", int(r["id"]))
    return rows


def cases_for_indicator(indicator_id: int) -> list[dict[str, Any]]:
    rows = get_conn().execute(
        """SELECT c.id, c.title, c.status FROM case_indicators ci JOIN cases c ON c.id = ci.case_id
           WHERE ci.indicator_id=? ORDER BY c.updated_at DESC""",
        (indicator_id,),
    ).fetchall()
    return [dict(r) for r in rows]


def add_indicator(case_id: int, *, indicator_id: int | None = None, value: str = "") -> dict[str, Any]:
    """Adds by id (from a lookup page) or by value (typed on the case page, validated by
    classify_one; the indicator is recorded but not looked up)."""
    from osint.defang import refang
    from osint.detect import classify_one

    if not get_case_row(case_id):
        raise CaseError("No such case.")
    if indicator_id is None:
        try:
            ind = classify_one(refang((value or "").strip()))
        except ValueError:
            ind = None
        if ind is None:
            raise CaseError("That is not an IP, domain, URL, hash or email.")
        indicator_id = upsert_indicator(ind)
    elif not indicator_exists(indicator_id):
        raise CaseError("No such indicator.")
    c = get_conn()
    now = utcnow().isoformat()
    c.execute("INSERT OR IGNORE INTO case_indicators(case_id, indicator_id, added_at) VALUES (?,?,?)", (case_id, indicator_id, now))
    c.execute("UPDATE cases SET updated_at=? WHERE id=?", (now, case_id))
    c.commit()
    return get_case(case_id)  # type: ignore[return-value]


def remove_indicator(case_id: int, indicator_id: int) -> dict[str, Any] | None:
    c = get_conn()
    c.execute("DELETE FROM case_indicators WHERE case_id=? AND indicator_id=?", (case_id, indicator_id))
    c.execute("UPDATE cases SET updated_at=? WHERE id=?", (utcnow().isoformat(), case_id))
    c.commit()
    return get_case(case_id)


def case_markdown(case_id: int) -> str | None:
    """A copyable case report; indicator values defanged (hard rule 11)."""
    from osint.defang import defang_url_scheme

    case = get_case(case_id)
    if not case:
        return None
    lines = [f"# {case['title']}", "", f"Status: {case['status']}  ", f"Updated: {case['updated_at'][:16].replace('T', ' ')} UTC  "]
    if case["tags"]:
        lines.append("Tags: " + ", ".join(case["tags"]) + "  ")
    lines += ["", "## Indicators", ""]
    if not case["indicators"]:
        lines.append("_None yet._")
    for it in case["indicators"]:
        extra = []
        if it["analyst"]:
            extra.append("analyst: " + it["analyst"]["verdict"].replace("_", " "))
        if it["tags"]:
            extra.append("tags: " + ", ".join(it["tags"]))
        lines.append(f"- {it['type']} `{defang_url_scheme(it['value'])}`" + (f" ({'; '.join(extra)})" if extra else ""))
    lines += ["", "## Notes", "", case["notes"].strip() or "_No notes._", ""]
    return "\n".join(lines)
