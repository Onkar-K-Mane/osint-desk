"""FastAPI application — HTMX pages + JSON/SSE API."""

from __future__ import annotations

import asyncio
import hmac
import json
from pathlib import Path
from typing import Any
import os

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse, PlainTextResponse, FileResponse, Response, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markupsafe import escape

from osint import cases as cases_mod
from osint import triage
from osint.config import DATA_DIR, APP_NAME, APP_VERSION, load_secrets, write_secret, has_key, ai_settings, public_ai_settings, save_ai_prefs
from osint.db import (
    lookup_is_over,
    forget_indicator,
    get_conn,
    graph_around,
    init_db,
    lookup_bundle,
    search_history,
    decompress_raw,
    active_analyst_verdict,
    analyst_history,
    add_analyst_verdict,
    verdicts_for_values,
    rebuild_fts,
    integrity_check,
    snapshot_db,
    prune,
    export_history,
    result_raw,
    row_to_result,
)
from osint.defang import defang_url_scheme
from osint.detect import extract_indicators
from osint.hunt import hunt_pack
from osint.models import AnalystVerdict, LookupTrigger
from osint.orchestrator import start_lookups, deeplink_for, compute_rollup, http_client
from osint.bus import BUS
from osint.rate_limit import RateLimiter
from osint.registry import get_registry
from osint.security import SecurityHeadersMiddleware, csrf_token, host_is_local
from osint import access
from osint.summary import render_summary
from osint import ai as ai_mod

TEMPLATES_DIR = Path(__file__).parent / "templates"
STATIC_DIR = Path(__file__).parent / "static"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
templates.env.autoescape = True


def _short_dt(value: str | None) -> str:
    if not value:
        return ""
    try:
        from datetime import datetime, timezone

        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except Exception:
        return str(value)[:19]


templates.env.filters["short_dt"] = _short_dt


def defang_text(value: object) -> str:
    """Display defang for templates; same output as defang() in app.js (hard rule 11)."""
    return defang_url_scheme(str(value or ""))


templates.env.filters["defang"] = defang_text


def _truthy(value: Any) -> bool:
    return str(value).strip().lower() in {"1", "true", "on", "yes"}


def watch_mod():
    from osint import watch

    return watch


def _watch_unseen() -> int:
    try:
        from osint import watch

        return watch.unseen_count()
    except Exception:
        return 0


def create_app() -> FastAPI:
    load_secrets()
    init_db()
    app = FastAPI(title=APP_NAME, version=APP_VERSION, docs_url=None, redoc_url=None)
    app.add_middleware(SecurityHeadersMiddleware)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.on_event("startup")
    async def _startup() -> None:
        load_secrets()
        init_db()
        http_client()
        from osint import watch

        if watch.interval_hours() > 0:
            app.state.watch_task = asyncio.create_task(watch.scheduler())

    def ctx(request: Request, **extra: Any) -> dict[str, Any]:
        registry = get_registry()
        keyed = sum(1 for s in registry.sources.values() if s.mode == "api" and s.key_required())
        have = sum(1 for s in registry.sources.values() if s.mode == "api" and s.key_required() and s.key_present())
        label = ai_settings()["label"]
        return {
            "request": request,
            "app_name": APP_NAME,
            "csrf": csrf_token(request),
            "nav": extra.pop("nav", "investigate"),
            "keys_have": have,
            "keys_need": keyed,
            "ai_label": label,
            "ai_suggest": ai_settings().get("triage_suggest") == "1",
            "rail_collapsed": request.cookies.get("osint_rail") == "collapsed",
            "access_on": access.enabled(),
            "watch_unseen": _watch_unseen(),
            "data_dir": str(DATA_DIR),
            "data_ephemeral": bool(os.environ.get("COLAB_RELEASE_TAG")) and not str(DATA_DIR).startswith("/content/drive"),
            "exposed": not access.enabled() and not host_is_local(request.headers.get("host", "")),
            **extra,
        }

    def page(request: Request, name: str, **extra: Any) -> HTMLResponse:
        return templates.TemplateResponse(request, name, ctx(request, **extra))

    @app.get("/", response_class=HTMLResponse)
    async def investigate(request: Request) -> HTMLResponse:
        recent = [dict(r) for r in search_history("", limit=8)]
        return page(request, "investigate.html", nav="investigate", recent=recent)

    @app.get("/bulk")
    async def bulk_page() -> RedirectResponse:
        return RedirectResponse(url="/", status_code=301)

    @app.get("/batch", response_class=HTMLResponse)
    async def batch_page(request: Request) -> HTMLResponse:
        from osint import batch

        return page(request, "batch.html", nav="batch", batches=batch.list_batches(), view=None, limit=batch.MAX_INDICATORS)

    @app.get("/batch/{batch_id}", response_class=HTMLResponse)
    async def batch_detail_page(request: Request, batch_id: str) -> Response:
        from osint import batch

        view = batch.batch_view(batch_id)
        if view is None:
            return RedirectResponse(url="/batch", status_code=303)
        return page(request, "batch.html", nav="batch", batches=[], view=view, limit=batch.MAX_INDICATORS)

    @app.get("/maintain", response_class=HTMLResponse)
    async def maintain_page(request: Request) -> HTMLResponse:
        from osint import known_good

        info = integrity_check()
        return page(request, "maintain.html", nav="maintain", info=info, known_good=known_good.list_entries())

    def history_items(q: str, type: str, tag: str) -> tuple[list[dict[str, Any]], str, str]:
        """History rows; a '#tag' word in the search box filters by tag like the tag picker."""
        words = q.split()
        tag_words = [w for w in words if w.startswith("#") and len(w) > 1]
        if tag_words and not tag:
            tag = tag_words[0]
        q = " ".join(w for w in words if w not in tag_words)
        tag = cases_mod.normalize_tag(tag) if tag else ""
        if tag:
            wanted = cases_mod.indicator_ids_with_tag(tag)
            items = [dict(r) for r in search_history(q, limit=2000) if int(r["id"]) in wanted][:80]
        else:
            items = [dict(r) for r in search_history(q, limit=80)]
        if type:
            items = [it for it in items if it.get("type") == type]
        tagmap = cases_mod.tags_for_indicators([int(it["id"]) for it in items])
        for it in items:
            it["analyst"] = active_analyst_verdict(int(it["id"]))
            it["tags"] = tagmap[int(it["id"])]
        return items, q, tag

    @app.get("/history", response_class=HTMLResponse)
    async def history_page(request: Request, q: str = "", type: str = "", tag: str = "") -> HTMLResponse:
        items, q_clean, tag = history_items(q, type, tag)
        return page(request, "history.html", nav="history", items=items, q=q, ftype=type, ftag=tag, all_tags=cases_mod.all_tags())

    @app.get("/cases", response_class=HTMLResponse)
    async def cases_page(request: Request, status: str = "", tag: str = "", q: str = "") -> HTMLResponse:
        return page(
            request, "cases.html", nav="cases", case=None,
            cases=cases_mod.list_cases(status=status, tag=tag, q=q), fstatus=status, ftag=cases_mod.normalize_tag(tag) if tag else "", q=q,
            all_tags=cases_mod.all_tags(), unseen=watch_mod().unseen_by_case(), watch_on=watch_mod().enabled(),
            watch_hours=watch_mod().interval_hours(),
        )

    @app.get("/cases/{case_id}", response_class=HTMLResponse)
    async def case_page(request: Request, case_id: int) -> Response:
        case = cases_mod.get_case(case_id)
        if case is None:
            return RedirectResponse(url="/cases", status_code=303)
        w = watch_mod()
        return page(
            request, "cases.html", nav="cases", case=case, cases=[], all_tags=cases_mod.all_tags(),
            changes=w.changes_for_case(case_id), last_checked=w.last_checked_for_case(case_id), watch_on=w.enabled(),
            watch_hours=w.interval_hours(),
        )

    @app.get("/graph", response_class=HTMLResponse)
    async def graph_page(request: Request, type: str = "", value: str = "") -> HTMLResponse:
        data = graph_around(type, value) if type and value else {"nodes": [], "edges": []}
        recent = [dict(r) for r in search_history("", limit=12)]
        return page(
            request,
            "graph.html",
            nav="graph",
            graph=data,
            gtype=type,
            gvalue=value,
            recent=recent,
        )

    @app.get("/providers", response_class=HTMLResponse)
    async def providers_page(request: Request) -> HTMLResponse:
        registry = get_registry()
        limiter = RateLimiter()
        cards = []
        for spec in registry.sources.values():
            snap = limiter.snapshot(spec)
            cards.append(
                {
                    "id": spec.id,
                    "name": spec.name,
                    "mode": spec.mode,
                    "types": sorted(t.value for t in spec.types),
                    "auto_query": spec.auto_query,
                    "has_key": spec.key_present() if spec.key_env else True,
                    "needs_key": bool(spec.key_env),
                    "key_optional": spec.key_optional,
                    "key_env": spec.key_env or "",
                    "tos": spec.tos_note,
                    "quota": snap.windows,
                    "malicious_at": spec.verdict.malicious_at,
                    "suspicious_at": spec.verdict.suspicious_at,
                    "enabled": spec.enabled,
                }
            )
        return page(request, "providers.html", nav="providers", cards=cards)

    @app.get("/lookup/{lookup_id}", response_class=HTMLResponse)
    async def lookup_page(request: Request, lookup_id: str) -> HTMLResponse:
        bundle = lookup_bundle(lookup_id)
        if not bundle:
            return page(request, "investigate.html", nav="investigate", error="Lookup not found")
        registry = get_registry()
        results = []
        specs = {}
        for row in bundle["results"]:
            spec = registry.get(row["provider"])
            name = spec.name if spec else row["provider"]
            if spec:
                specs[spec.id] = spec
            results.append(row_to_result(row, name).to_public_dict())
        return page(
            request,
            "investigate.html",
            nav="investigate",
            resume_lookup=lookup_id,
            resume_indicator=dict(bundle["indicator"]),
            resume_results=results,
        )

    # --- API ---

    @app.post("/api/detect")
    async def api_detect(request: Request) -> JSONResponse:
        body = await _json_or_form(request)
        text = str(body.get("text") or "")
        inds = extract_indicators(text)
        ai_tagged = []
        if body.get("use_ai"):
            try:
                extra = await ai_mod.extract_with_ai(text)
            except ai_mod.AIError as exc:
                return JSONResponse(
                    {"error": str(exc), "indicators": [_ind_pub(i) for i in inds], "ai": ai_mod.backend_label()},
                    status_code=exc.status,
                )
            have = {i.key for i in inds}
            for e in extra:
                if e.key not in have:
                    inds.append(e)
                    ai_tagged.append(e.key)
                    have.add(e.key)
        return JSONResponse(
            {
                "indicators": [_ind_pub(i) for i in inds],
                "ai": ai_mod.backend_label() if body.get("use_ai") else None,
            }
        )

    @app.post("/api/lookups")
    async def api_lookups(request: Request) -> JSONResponse:
        body = await _json_or_form(request)
        text = str(body.get("text") or body.get("value") or "")
        selected = body.get("selected")  # optional list of values from bulk checklist
        trigger_s = str(body.get("trigger") or "manual")
        try:
            trigger = LookupTrigger(trigger_s)
        except ValueError:
            trigger = LookupTrigger.MANUAL
        force_full = bool(body.get("force_full"))
        parent = body.get("parent_lookup_id")
        extra = None
        if body.get("use_ai"):
            try:
                extra = await ai_mod.extract_with_ai(text)
            except ai_mod.AIError as exc:
                return JSONResponse({"error": str(exc), "lookups": [], "ai": ai_mod.backend_label()}, status_code=exc.status)
        if isinstance(selected, list) and selected:
            from osint.detect import classify_one

            extra = extra or []
            have = {i.key for i in extra}
            for v in selected:
                ind = classify_one(str(v))
                if ind and ind.key not in have:
                    extra.append(ind)
                    have.add(ind.key)
            text = "\n".join(str(v) for v in selected)
        created = await start_lookups(
            text,
            trigger=trigger,
            parent_lookup_id=parent,
            force_full=force_full,
            extra=extra,
        )
        if not created:
            return JSONResponse({"error": "no indicators found", "lookups": []}, status_code=400)
        pack = hunt_pack(extract_indicators("\n".join(c["value"] for c in created)))
        return JSONResponse({"lookups": created, "hunt": pack, "ai": ai_mod.backend_label() if body.get("use_ai") else None})

    @app.get("/api/lookups/{lookup_id}/stream")
    async def api_stream(lookup_id: str) -> StreamingResponse:
        async def gen():
            # A lookup the bus does not know is either about to publish (row just created),
            # finished, or orphaned (server restarted mid-lookup, or unknown id). Never wait
            # on it forever: end with 'done' so the client repaints from SQLite.
            waited = 0.0
            while not BUS.has(lookup_id):
                if waited >= 30 or lookup_is_over(lookup_id, stale_after_s=15):
                    yield "event: done\ndata: " + json.dumps({"lookup_id": lookup_id}) + "\n\n"
                    return
                await asyncio.sleep(0.25)
                waited += 0.25
            async for event, payload in BUS.subscribe(lookup_id):
                yield f"event: {event}\ndata: {payload}\n\n"

        return StreamingResponse(
            gen(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.get("/api/lookups/{lookup_id}")
    async def api_lookup(lookup_id: str) -> JSONResponse:
        bundle = lookup_bundle(lookup_id)
        if not bundle:
            return JSONResponse({"error": "not found"}, status_code=404)
        registry = get_registry()
        results = []
        specs = {}
        for row in bundle["results"]:
            spec = registry.get(row["provider"])
            name = spec.name if spec else row["provider"]
            if spec:
                specs[spec.id] = spec
            results.append(row_to_result(row, name).to_public_dict())
        return JSONResponse(
            {
                "lookup": dict(bundle["lookup"]),
                "indicator": dict(bundle["indicator"]),
                "results": results,
                "children": [dict(c) for c in bundle["children"]],
                "analyst": active_analyst_verdict(int(bundle["indicator"]["id"])),
                "analyst_history": analyst_history(int(bundle["indicator"]["id"])),
                "seen": triage.seen_before(int(bundle["indicator"]["id"]), bundle["lookup"]["started_at"]),
                "tags": cases_mod.get_tags("indicator", int(bundle["indicator"]["id"])),
                "cases": cases_mod.cases_for_indicator(int(bundle["indicator"]["id"])),
            }
        )

    @app.get("/api/lookups/{lookup_id}/summary")
    async def api_summary(
        lookup_id: str, format: str = "md", raw: int = 0, tlp: str = "CLEAR", extra: str = ""
    ):
        extra_ids = [x.strip() for x in extra.split(",") if x.strip()]
        text = render_summary(
            lookup_id,
            fmt=format,
            raw_indicators=bool(raw),
            extra_ids=extra_ids,
            tlp=tlp,
        )
        if format == "text":
            return PlainTextResponse(text)
        return PlainTextResponse(text, media_type="text/markdown; charset=utf-8")

    @app.get("/api/summary")
    async def api_summary_batch(
        ids: str = "", format: str = "md", raw: int = 0, tlp: str = "CLEAR"
    ):
        lookup_ids = [x.strip() for x in ids.split(",") if x.strip()]
        if not lookup_ids:
            return PlainTextResponse("no lookups", status_code=400)
        text = render_summary(
            lookup_ids[0],
            fmt=format,
            raw_indicators=bool(raw),
            extra_ids=lookup_ids[1:],
            tlp=tlp,
        )
        if format == "text":
            return PlainTextResponse(text)
        return PlainTextResponse(text, media_type="text/markdown; charset=utf-8")

    @app.get("/api/quota")
    async def api_quota() -> JSONResponse:
        registry = get_registry()
        limiter = RateLimiter()
        out = []
        for spec in registry.sources.values():
            if not spec.limits:
                continue
            snap = limiter.snapshot(spec)
            tight = False
            for w, q in snap.windows.items():
                lim = q.get("limit") or 0
                used = q.get("used") or 0
                if lim and used / lim >= 0.5:
                    tight = True
            out.append(
                {
                    "id": spec.id,
                    "name": spec.name,
                    "windows": snap.windows,
                    "reason": snap.reason,
                    "blocked": snap.blocked,
                    "reserved": snap.reserved,
                    "tight": tight or snap.blocked or snap.reserved,
                }
            )
        return JSONResponse({"providers": out})

    @app.post("/api/hunt")
    async def api_hunt(request: Request) -> JSONResponse:
        body = await _json_or_form(request)
        text = str(body.get("text") or "")
        values = body.get("values")
        from osint.detect import classify_one

        inds = extract_indicators(text) if text else []
        if isinstance(values, list):
            have = {i.key for i in inds}
            for v in values:
                ind = classify_one(str(v))
                if ind and ind.key not in have:
                    inds.append(ind)
                    have.add(ind.key)
        return JSONResponse(hunt_pack(inds))

    @app.post("/api/lookups/{lookup_id}/refresh")
    async def api_refresh(lookup_id: str, request: Request) -> JSONResponse:
        bundle = lookup_bundle(lookup_id)
        if not bundle:
            return JSONResponse({"error": "not found"}, status_code=404)
        body = await _json_or_form(request)
        provider = body.get("provider") or None
        ind = bundle["indicator"]
        text = ind["value"]
        # Re-detect so we get a proper Indicator
        created = await start_lookups(
            text,
            trigger=LookupTrigger.REFRESH,
            parent_lookup_id=lookup_id,
            force=True,
            only_provider=provider,
        )
        return JSONResponse({"lookups": created})

    @app.get("/api/search")
    async def api_search(q: str = "", type: str = "", tag: str = "") -> JSONResponse:
        items, _, tag = history_items(q, type, tag)
        for it in items:
            if not it["analyst"]:
                it.pop("analyst")
        return JSONResponse({"items": items, "tag": tag})

    # ---- Cases, tags and notes (osint.cases) ----

    def case_error(exc: Exception) -> JSONResponse:
        status = 404 if str(exc).startswith("No such") else 400
        return JSONResponse({"error": str(exc)}, status_code=status)

    @app.get("/api/triage")
    async def api_triage(lookups: str = "") -> JSONResponse:
        ids = [x for x in lookups.split(",") if x.strip()][: triage.MAX_BULK]
        return JSONResponse({"lookups": triage.triage_state(ids)})

    @app.post("/api/verdicts/bulk")
    async def api_bulk_verdict(request: Request) -> JSONResponse:
        body = await _json_or_form(request)
        try:
            ids = [int(x) for x in (body.get("indicator_ids") or [])]
            n = triage.bulk_verdict(ids, str(body.get("verdict") or ""), str(body.get("note") or ""))
        except (ValueError, TypeError):
            return JSONResponse({"error": "verdict must be escalated, false_positive, benign, or monitoring, with a list of indicator_ids"}, status_code=400)
        return JSONResponse({"ok": True, "updated": n})

    # ---- Known-good list (osint.known_good) ----

    @app.get("/api/known-good")
    async def api_known_good() -> JSONResponse:
        from osint import known_good

        return JSONResponse({"entries": known_good.list_entries()})

    @app.post("/api/known-good")
    async def api_known_good_add(request: Request) -> JSONResponse:
        """One entry ({value, note}) or many ({entries: "one per line, # note"})."""
        from osint import known_good

        body = await _json_or_form(request)
        lines = str(body.get("entries") or "").splitlines() if body.get("entries") else [f"{body.get('value') or ''} # {body.get('note') or ''}"]
        added, errors = [], []
        for line in lines[:1000]:
            value, _, note = line.partition("#")
            if not value.strip():
                continue
            try:
                added.append(known_good.add_entry(value, note, body.get("category")))
            except known_good.KnownGoodError as exc:
                errors.append({"value": value.strip()[:200], "error": str(exc)})
        status = 400 if errors and not added else 200
        return JSONResponse({"added": added, "errors": errors, "entries": known_good.list_entries()}, status_code=status)

    @app.delete("/api/known-good/{entry_id}")
    async def api_known_good_remove(entry_id: int) -> JSONResponse:
        from osint import known_good

        if not known_good.remove_entry(entry_id):
            return JSONResponse({"error": "No such entry."}, status_code=404)
        return JSONResponse({"ok": True, "entries": known_good.list_entries()})

    @app.post("/api/eml")
    async def api_eml(request: Request) -> JSONResponse:
        """Parse an uploaded .eml (base64) into labelled indicators. Nothing is stored."""
        from osint import eml

        body = await _json_or_form(request)
        data = str(body.get("data") or "")
        if len(data) > eml.MAX_BYTES * 4 // 3 + 1024:
            return JSONResponse({"error": "That email is larger than 10 MB."}, status_code=400)
        try:
            return JSONResponse(eml.parse_eml(eml.decode_upload(data)))
        except eml.EmlError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    # ---- Watch open cases (osint.watch) ----

    @app.get("/api/watch")
    async def api_watch_state() -> JSONResponse:
        w = watch_mod()
        return JSONResponse({"enabled": w.enabled(), "interval_hours": w.interval_hours(), "unseen": w.unseen_count()})

    @app.put("/api/watch")
    async def api_watch_set(request: Request) -> JSONResponse:
        w = watch_mod()
        body = await _json_or_form(request)
        w.set_enabled(bool(body.get("enabled")))
        return JSONResponse({"enabled": w.enabled(), "interval_hours": w.interval_hours()})

    @app.post("/api/cases/{case_id}/recheck")
    async def api_case_recheck(case_id: int) -> JSONResponse:
        w = watch_mod()
        if cases_mod.get_case_row(case_id) is None:
            return JSONResponse({"error": "No such case."}, status_code=404)
        due = w.due_indicators(case_id, force=True)
        asyncio.create_task(w.run_watch(case_id, force=True))
        return JSONResponse({"started": len(due)})

    @app.get("/api/cases/{case_id}/changes")
    async def api_case_changes(case_id: int) -> JSONResponse:
        w = watch_mod()
        return JSONResponse({"changes": w.changes_for_case(case_id), "last_checked": w.last_checked_for_case(case_id)})

    @app.post("/api/cases/{case_id}/changes/seen")
    async def api_case_changes_seen(case_id: int) -> JSONResponse:
        return JSONResponse({"marked": watch_mod().mark_seen(case_id)})

    @app.get("/api/tags")
    async def api_tags() -> JSONResponse:
        return JSONResponse({"tags": cases_mod.all_tags()})

    @app.get("/api/indicators/{indicator_id}/tags")
    async def api_indicator_tags(indicator_id: int) -> JSONResponse:
        return JSONResponse({"tags": cases_mod.get_tags("indicator", indicator_id), "cases": cases_mod.cases_for_indicator(indicator_id)})

    @app.put("/api/indicators/{indicator_id}/tags")
    async def api_set_indicator_tags(indicator_id: int, request: Request) -> JSONResponse:
        body = await _json_or_form(request)
        if not cases_mod.indicator_exists(indicator_id):
            return JSONResponse({"error": "No such indicator."}, status_code=404)
        try:
            tags = cases_mod.set_tags("indicator", indicator_id, body.get("tags") or [])
        except cases_mod.CaseError as exc:
            return case_error(exc)
        return JSONResponse({"tags": tags})

    @app.get("/api/cases")
    async def api_cases(status: str = "", tag: str = "", q: str = "") -> JSONResponse:
        return JSONResponse({"cases": cases_mod.list_cases(status=status, tag=tag, q=q)})

    @app.post("/api/cases")
    async def api_case_create(request: Request) -> JSONResponse:
        body = await _json_or_form(request)
        try:
            case = cases_mod.create_case(body.get("title"), body.get("notes") or "", body.get("tags") or [])
            ind_id = body.get("indicator_id")
            if ind_id is not None:
                case = cases_mod.add_indicator(case["id"], indicator_id=int(ind_id))
            for value in (body.get("values") or [])[: triage.MAX_BULK]:
                try:
                    case = cases_mod.add_indicator(case["id"], value=str(value))
                except cases_mod.CaseError:
                    pass  # skip anything classify_one rejects
        except (cases_mod.CaseError, ValueError) as exc:
            return case_error(exc)
        return JSONResponse(case | {"url": f"/cases/{case['id']}"})

    @app.get("/api/cases/{case_id}")
    async def api_case(case_id: int) -> JSONResponse:
        case = cases_mod.get_case(case_id)
        if case is None:
            return JSONResponse({"error": "No such case."}, status_code=404)
        return JSONResponse(case)

    @app.put("/api/cases/{case_id}")
    async def api_case_update(case_id: int, request: Request) -> JSONResponse:
        body = await _json_or_form(request)
        try:
            return JSONResponse(cases_mod.update_case(case_id, dict(body)))
        except cases_mod.CaseError as exc:
            return case_error(exc)

    @app.delete("/api/cases/{case_id}")
    async def api_case_delete(case_id: int) -> JSONResponse:
        if cases_mod.get_case_row(case_id) is None:
            return JSONResponse({"error": "No such case."}, status_code=404)
        cases_mod.delete_case(case_id)
        return JSONResponse({"ok": True})

    @app.post("/api/cases/{case_id}/indicators")
    async def api_case_add(case_id: int, request: Request) -> JSONResponse:
        body = await _json_or_form(request)
        try:
            many = body.get("indicator_ids")
            if isinstance(many, list):
                case = cases_mod.get_case(case_id)
                if case is None:
                    raise cases_mod.CaseError("No such case.")
                for iid in many[: triage.MAX_BULK]:
                    case = cases_mod.add_indicator(case_id, indicator_id=int(iid))
                return JSONResponse(case)
            ind_id = body.get("indicator_id")
            case = cases_mod.add_indicator(case_id, indicator_id=int(ind_id) if ind_id is not None else None, value=str(body.get("value") or ""))
        except (cases_mod.CaseError, ValueError) as exc:
            return case_error(exc)
        return JSONResponse(case)

    @app.delete("/api/cases/{case_id}/indicators/{indicator_id}")
    async def api_case_remove(case_id: int, indicator_id: int) -> JSONResponse:
        case = cases_mod.remove_indicator(case_id, indicator_id)
        if case is None:
            return JSONResponse({"error": "No such case."}, status_code=404)
        return JSONResponse(case)

    @app.get("/api/cases/{case_id}/report.md")
    async def api_case_report(case_id: int) -> Response:
        text = cases_mod.case_markdown(case_id)
        if text is None:
            return JSONResponse({"error": "No such case."}, status_code=404)
        return PlainTextResponse(text, media_type="text/markdown; charset=utf-8", headers={"Content-Disposition": f"attachment; filename=osint-case-{case_id}.md"})

    # ---- Exports (osint/exports.py) ----

    def _export(kind: str, ref: Any, fmt: str, tlp: str, verdicts: str, type_: str) -> Response:
        from osint import exports

        if kind == "case":
            rows = exports.rows_for_case(int(ref))
            row = cases_mod.get_case_row(int(ref)) if rows is not None else None
            title, notes, stem = (row or {}).get("title", ""), (row or {}).get("notes", ""), f"osint-case-{ref}"
        else:
            rows = exports.rows_for_batch(str(ref))
            name_row = get_conn().execute("SELECT name FROM batches WHERE id=?", (str(ref),)).fetchone() if rows is not None else None
            title, notes, stem = ((name_row["name"] if name_row else "") or "Bulk import"), "", f"osint-bulk-{str(ref)[:8]}"
        if rows is None:
            return JSONResponse({"error": f"No such {kind}."}, status_code=404)
        if fmt in {"jira", "text"}:
            return PlainTextResponse(exports.ticket(title or "OSINT Desk", rows, flavor=fmt, notes=notes))
        if fmt == "misp":
            return Response(
                exports.misp_json(title or "OSINT Desk export", rows, tlp=tlp),
                media_type="application/json",
                headers={"Content-Disposition": f"attachment; filename={stem}-misp.json"},
            )
        if fmt == "blocklist":
            only = type_ if type_ in exports.BLOCK_TYPES else ""
            text, count = exports.block_list(rows, verdicts=exports.parse_verdicts(verdicts), only_type=only)
            return PlainTextResponse(
                text,
                headers={"Content-Disposition": f"attachment; filename={stem}-blocklist{('-' + only) if only else ''}.txt", "X-Count": str(count)},
            )
        return JSONResponse({"error": "format must be jira, text, misp or blocklist"}, status_code=400)

    @app.get("/api/cases/{case_id}/export")
    async def api_case_export(case_id: int, format: str = "text", tlp: str = "amber", verdicts: str = "escalated", type: str = "") -> Response:
        return _export("case", case_id, format, tlp, verdicts, type)

    @app.get("/api/batches/{batch_id}/export")
    async def api_batch_export(batch_id: str, format: str = "text", tlp: str = "amber", verdicts: str = "escalated", type: str = "") -> Response:
        return _export("batch", batch_id, format, tlp, verdicts, type)

    @app.get("/api/graph")
    async def api_graph(type: str = "", value: str = "") -> JSONResponse:
        return JSONResponse(graph_around(type, value))

    @app.get("/api/indicators/{indicator_id}/history")
    async def api_ind_history(indicator_id: int) -> JSONResponse:
        c = get_conn()
        lookups = c.execute(
            "SELECT * FROM lookups WHERE indicator_id=? ORDER BY started_at DESC",
            (indicator_id,),
        ).fetchall()
        return JSONResponse({"lookups": [dict(r) for r in lookups]})

    @app.delete("/api/indicators/{indicator_id}")
    async def api_forget(indicator_id: int) -> JSONResponse:
        forget_indicator(indicator_id)
        return JSONResponse({"ok": True})

    @app.get("/api/providers")
    async def api_providers() -> JSONResponse:
        registry = get_registry()
        limiter = RateLimiter()
        out = []
        for spec in registry.sources.values():
            snap = limiter.snapshot(spec)
            out.append(
                {
                    "id": spec.id,
                    "name": spec.name,
                    "mode": spec.mode,
                    "types": [t.value for t in spec.types],
                    "has_key": spec.key_present() if spec.key_env else True,
                    "needs_key": bool(spec.key_env),
                    "key_optional": spec.key_optional,
                    "auto_query": spec.auto_query,
                    "quota": snap.windows,
                    "tos_note": spec.tos_note,
                    "verdict": {
                        "style": spec.verdict.style,
                        "malicious_at": spec.verdict.malicious_at,
                        "suspicious_at": spec.verdict.suspicious_at,
                    },
                }
            )
        return JSONResponse({"providers": out})

    @app.put("/api/providers")
    async def api_providers_put(request: Request) -> JSONResponse:
        body = await _json_or_form(request)
        # thresholds stored in provider_settings; keys go to secrets.env
        pid = str(body.get("id") or "")
        spec = get_registry().get(pid)
        if not spec:
            return JSONResponse({"error": "unknown provider"}, status_code=404)
        if "key" in body and spec.key_env:
            write_secret(spec.key_env, str(body.get("key") or ""))
        enabled = body.get("enabled")
        auto = body.get("auto_query")
        mal = body.get("malicious_at")
        sus = body.get("suspicious_at")
        if any(v is not None for v in (enabled, auto, mal, sus)):
            # A key-only save sends no settings: write nothing then. A new row needs a
            # value for `enabled` (NOT NULL); an existing row keeps its own unless one is sent.
            en = None if enabled is None else int(bool(enabled))
            c = get_conn()
            c.execute(
                """
                INSERT INTO provider_settings(provider, enabled, auto_query, malicious_at, suspicious_at)
                VALUES (?, COALESCE(?, 1), ?, ?, ?)
                ON CONFLICT(provider) DO UPDATE SET
                  enabled=COALESCE(?, enabled),
                  auto_query=COALESCE(excluded.auto_query, auto_query),
                  malicious_at=COALESCE(excluded.malicious_at, malicious_at),
                  suspicious_at=COALESCE(excluded.suspicious_at, suspicious_at)
                """,
                (
                    pid,
                    en,
                    None if auto is None else int(bool(auto)),
                    None if mal is None else float(mal),
                    None if sus is None else float(sus),
                    en,
                ),
            )
            c.commit()
        if mal is not None:
            spec.verdict.malicious_at = float(mal)
        if sus is not None:
            spec.verdict.suspicious_at = float(sus)
        return JSONResponse({"ok": True, "has_key": spec.key_present() if spec.key_env else True})

    @app.get("/ai", response_class=HTMLResponse)
    async def ai_page(request: Request) -> HTMLResponse:
        return page(request, "ai.html", nav="ai", ai=public_ai_settings())

    @app.get("/api/ai/settings")
    async def api_ai_settings() -> JSONResponse:
        return JSONResponse(public_ai_settings())

    @app.post("/api/ai/settings")
    async def api_ai_settings_save(request: Request) -> JSONResponse:
        from osint.ai_providers import PRESETS

        body = await _json_or_form(request)
        current = public_ai_settings()
        provider = str(body.get("provider") or current["provider"]).strip().lower()
        if provider not in PRESETS:
            return JSONResponse({"error": "unknown AI provider"}, status_code=400)
        preset = PRESETS[provider]
        switching = provider != current["provider"]
        base = str(body.get("base_url") or (preset.base_url if switching else current["base_url"])).strip().rstrip("/")
        if not preset.base_editable:
            base = preset.base_url  # hosted providers: fixed endpoint, so a key only goes to its own service
        model = str(body.get("model") or (preset.default_model if switching else current["model"])).strip()
        prompt = str(body.get("system_prompt") if body.get("system_prompt") is not None else current["system_prompt"])
        try:
            temperature = float(body.get("temperature") if body.get("temperature") not in (None, "") else current["temperature"])
        except (TypeError, ValueError):
            return JSONResponse({"error": "temperature must be a number"}, status_code=400)
        try:
            max_tokens = int(float(body.get("max_tokens") if body.get("max_tokens") not in (None, "") else current["max_tokens"]))
        except (TypeError, ValueError):
            return JSONResponse({"error": "max tokens must be a number"}, status_code=400)
        if not base.startswith("http://") and not base.startswith("https://"):
            return JSONResponse({"error": "base URL must start with http:// or https://"}, status_code=400)
        if not model:
            return JSONResponse({"error": "model is required"}, status_code=400)
        save_ai_prefs(
            {
                "provider": provider,
                "base_url": base,
                "model": model,
                "system_prompt": prompt.strip(),
                "temperature": max(0.0, min(temperature, 2.0)),
                "max_tokens": max(64, min(max_tokens, 16000)),
                # Opt-in only: an AI suggested call is shown after each lookup, never applied.
                "triage_suggest": _truthy(body.get("triage_suggest")) if "triage_suggest" in body else bool(current.get("triage_suggest")),
            }
        )
        if "api_key" in body and str(body.get("api_key") or "").strip():
            write_secret(preset.key_env, str(body.get("api_key")).strip())
        elif body.get("clear_key"):
            write_secret(preset.key_env, "")
        return JSONResponse(public_ai_settings())

    @app.get("/api/ai/models")
    async def api_ai_models(provider: str = "") -> JSONResponse:
        try:
            models = await ai_mod.list_models(provider or None)
        except ai_mod.AIError as exc:
            return JSONResponse({"error": str(exc)}, status_code=exc.status)
        return JSONResponse({"models": models})

    @app.post("/api/ai/test")
    async def api_ai_test() -> JSONResponse:
        try:
            text = await ai_mod.ping()
        except ai_mod.AIError as exc:
            return JSONResponse({"error": str(exc), "ai": ai_mod.backend_label()}, status_code=exc.status)
        return JSONResponse({"text": text, "ai": ai_mod.backend_label()})

    @app.get("/api/ai/status")
    async def api_ai_status() -> JSONResponse:
        return JSONResponse(ai_mod.backend_label())

    @app.post("/api/ai/assess")
    async def api_ai_assess(request: Request) -> JSONResponse:
        body = await _json_or_form(request)
        lookup_id = str(body.get("lookup_id") or "")
        pasted = str(body.get("pasted") or "")
        try:
            text = await ai_mod.assess(lookup_id, pasted)
        except ai_mod.AIError as exc:
            return JSONResponse({"error": str(exc), "ai": ai_mod.backend_label()}, status_code=exc.status)
        return JSONResponse({"text": text, "ai": ai_mod.backend_label()})

    @app.post("/api/ai/suggest")
    async def api_ai_suggest(request: Request) -> JSONResponse:
        body = await _json_or_form(request)
        try:
            out = await ai_mod.suggest_triage(str(body.get("lookup_id") or ""), force=bool(body.get("force")))
        except ai_mod.AIError as exc:
            return JSONResponse({"error": str(exc), "ai": ai_mod.backend_label()}, status_code=exc.status)
        return JSONResponse({"suggestion": out, "ai": ai_mod.backend_label()})

    @app.post("/api/ai/ticket")
    async def api_ai_ticket(request: Request) -> JSONResponse:
        body = await _json_or_form(request)
        lookup_id = str(body.get("lookup_id") or "")
        bundle = lookup_bundle(lookup_id)
        analyst = None
        if bundle:
            analyst = active_analyst_verdict(int(bundle["indicator"]["id"]))
        try:
            text = await ai_mod.draft_ticket(lookup_id, analyst)
        except ai_mod.AIError as exc:
            return JSONResponse({"error": str(exc), "ai": ai_mod.backend_label()}, status_code=exc.status)
        return JSONResponse({"text": text, "ai": ai_mod.backend_label()})

    @app.post("/api/ai/explain")
    async def api_ai_explain(request: Request) -> JSONResponse:
        body = await _json_or_form(request)
        rid = body.get("result_id")
        provider = str(body.get("provider") or "")
        raw = ""
        if rid not in (None, "", 0, "0", "null"):
            try:
                raw = result_raw(int(rid)) or ""
            except (TypeError, ValueError):
                raw = ""
        if not raw:
            raw = str(body.get("raw") or "")
        if not raw:
            return JSONResponse({"error": "no raw response"}, status_code=404)
        try:
            text = await ai_mod.explain_raw(provider, raw)
        except ai_mod.AIError as exc:
            return JSONResponse({"error": str(exc), "ai": ai_mod.backend_label()}, status_code=exc.status)
        return JSONResponse({"text": text, "ai": ai_mod.backend_label()})

    @app.post("/api/ai/explain-summary")
    async def api_ai_explain_summary(request: Request) -> JSONResponse:
        body = await _json_or_form(request)
        ids = body.get("lookup_ids") or []
        if isinstance(ids, str):
            ids = [x for x in ids.split(",") if x]
        ids = [str(x) for x in ids if str(x).strip()]
        if not ids and body.get("lookup_id"):
            ids = [str(body.get("lookup_id"))]
        try:
            text = await ai_mod.explain_summary(ids)
        except ai_mod.AIError as exc:
            return JSONResponse({"error": str(exc), "ai": ai_mod.backend_label()}, status_code=exc.status)
        return JSONResponse({"text": text, "ai": ai_mod.backend_label()})

    @app.get("/api/results/{result_id}/raw")
    async def api_result_raw(result_id: int) -> JSONResponse:
        raw = result_raw(result_id)
        if raw is None:
            return JSONResponse({"error": "not found"}, status_code=404)
        return JSONResponse({"raw": raw})

    @app.get("/api/indicators/{indicator_id}/verdict")
    async def api_get_verdict(indicator_id: int) -> JSONResponse:
        return JSONResponse(
            {
                "active": active_analyst_verdict(indicator_id),
                "history": analyst_history(indicator_id),
            }
        )

    @app.post("/api/indicators/{indicator_id}/verdict")
    async def api_set_verdict(indicator_id: int, request: Request) -> JSONResponse:
        body = await _json_or_form(request)
        v = str(body.get("verdict") or "")
        try:
            AnalystVerdict(v)
        except ValueError:
            return JSONResponse({"error": "verdict must be escalated, false_positive, benign, or monitoring"}, status_code=400)
        note = str(body.get("note") or "")[:2000]
        row = add_analyst_verdict(indicator_id, v, note)
        return JSONResponse({"ok": True, "active": row, "history": analyst_history(indicator_id)})

    @app.get("/api/pivots/verdicts")
    async def api_pivot_verdicts(q: str = "") -> JSONResponse:
        # q = "ip:1.2.3.4,domain:evil.com"
        pairs = []
        for part in q.split(","):
            if ":" not in part:
                continue
            t, _, v = part.partition(":")
            pairs.append((t.strip(), v.strip()))
        return JSONResponse({"verdicts": verdicts_for_values(pairs)})

    @app.post("/api/maintain/integrity")
    async def api_integrity() -> JSONResponse:
        return JSONResponse(integrity_check())

    @app.post("/api/maintain/reindex")
    async def api_reindex() -> JSONResponse:
        return JSONResponse(rebuild_fts())

    @app.post("/api/maintain/snapshot")
    async def api_snapshot() -> JSONResponse:
        return JSONResponse(snapshot_db("manual"))

    @app.post("/api/maintain/prune")
    async def api_prune(request: Request) -> JSONResponse:
        body = await _json_or_form(request)
        return JSONResponse(
            prune(
                older_than_days=int(body.get("days") or 30),
                strip_raw=bool(body.get("strip_raw")),
                delete_lookups=bool(body.get("delete_lookups")),
                dry_run=body.get("dry_run", True) not in {False, "0", "false", 0},
            )
        )

    @app.get("/api/export")
    async def api_export(fmt: str = "json"):
        body = export_history("csv" if fmt == "csv" else "json")
        if fmt == "csv":
            return PlainTextResponse(body, media_type="text/csv; charset=utf-8")
        return PlainTextResponse(body, media_type="application/json; charset=utf-8")

    # ---- Optional access passphrase (osint.access; design decision for hard rule 13) ----

    def _grant(response: Response, request: Request) -> None:
        response.set_cookie(
            access.COOKIE_NAME,
            access.cookie_value(),
            max_age=access.COOKIE_MAX_AGE,
            httponly=True,
            samesite="lax",
            secure=access.is_secure(request),
            path="/",
        )

    @app.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request, next: str = "/") -> Response:
        target = access.safe_next(next)
        if access.request_status(request) in ("open", "ok"):
            return RedirectResponse(target, status_code=303)
        return templates.TemplateResponse(
            request, "login.html", {"request": request, "app_name": APP_NAME, "csrf": csrf_token(request), "next": target, "error": ""}
        )

    @app.post("/login")
    async def login_submit(request: Request) -> Response:
        data = await _json_or_form(request)
        target = access.safe_next(data.get("next"))
        if not access.enabled():
            return RedirectResponse(target, status_code=303)
        who = access.client_id(request)

        def again(msg: str, code: int) -> Response:
            return templates.TemplateResponse(
                request,
                "login.html",
                {"request": request, "app_name": APP_NAME, "csrf": csrf_token(request), "next": target, "error": msg},
                status_code=code,
            )

        if access.LIMITER.blocked(who):
            return again("Too many wrong passphrases. Wait a few minutes and try again.", 429)
        if not hmac.compare_digest(str(data.get("csrf") or ""), csrf_token(request)):
            return again("This form expired. Enter the passphrase again.", 403)
        if not access.passphrase_ok(str(data.get("passphrase") or "")):
            access.LIMITER.fail(who)
            await asyncio.sleep(0.5)
            return again("Wrong passphrase.", 401)
        access.LIMITER.reset(who)
        response = RedirectResponse(target, status_code=303)
        _grant(response, request)
        return response

    @app.post("/logout")
    async def logout(request: Request) -> Response:
        data = await _json_or_form(request)
        if not hmac.compare_digest(str(data.get("csrf") or ""), csrf_token(request)):
            return JSONResponse({"error": "csrf"}, status_code=403)
        response = RedirectResponse("/login" if access.enabled() else "/", status_code=303)
        response.delete_cookie(access.COOKIE_NAME, path="/")
        return response

    @app.get("/api/access")
    async def api_access_status(request: Request) -> JSONResponse:
        return JSONResponse({"enabled": access.enabled(), "min_length": access.MIN_LENGTH})

    @app.put("/api/access")
    async def api_access_set(request: Request) -> JSONResponse:
        data = await _json_or_form(request)
        value = str(data.get("passphrase") or "").strip()
        if len(value) < access.MIN_LENGTH:
            return JSONResponse({"error": f"use at least {access.MIN_LENGTH} characters"}, status_code=400)
        if any(c in value for c in "\r\n\x00"):
            return JSONResponse({"error": "the passphrase cannot contain line breaks"}, status_code=400)
        write_secret(access.ACCESS_ENV, value)
        response = JSONResponse({"enabled": True})
        _grant(response, request)  # keep this browser signed in
        return response

    @app.delete("/api/access")
    async def api_access_clear(request: Request) -> JSONResponse:
        write_secret(access.ACCESS_ENV, "")
        response = JSONResponse({"enabled": False})
        response.delete_cookie(access.COOKIE_NAME, path="/")
        return response

    # ---- Bulk import (osint.batch) ----

    @app.post("/api/batches")
    async def api_batch_create(request: Request) -> JSONResponse:
        from osint import batch

        body = await _json_or_form(request)
        try:
            text = batch.upload_text(str(body.get("filename") or ""), str(body.get("text") or ""))
            created = batch.create_batch(text, name=str(body.get("name") or body.get("filename") or ""), skip_keyed=bool(body.get("keyless_only")))
        except batch.BatchError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        return JSONResponse(created | {"url": f"/batch/{created['id']}"})

    @app.get("/api/batches/{batch_id}")
    async def api_batch_view(batch_id: str) -> JSONResponse:
        from osint import batch

        view = batch.batch_view(batch_id)
        if view is None:
            return JSONResponse({"error": "No such batch"}, status_code=404)
        return JSONResponse(view)

    @app.get("/api/batches/{batch_id}/export.csv")
    async def api_batch_csv(batch_id: str) -> Response:
        from osint import batch

        data = batch.batch_csv(batch_id)
        if data is None:
            return JSONResponse({"error": "No such batch"}, status_code=404)
        return Response(data, media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f"attachment; filename=osint-batch-{batch_id}.csv"})

    # ---- Encrypted key backup (osint.keyvault) ----

    @app.post("/api/keys/backup")
    async def api_keys_backup(request: Request) -> Response:
        from datetime import datetime, timezone

        from osint import keyvault

        body = await _json_or_form(request)
        try:
            blob, names = keyvault.export_backup(str(body.get("password") or ""))
        except keyvault.VaultError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
        return Response(
            blob,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f"attachment; filename=osint-desk-keys-{stamp}.json",
                "Cache-Control": "no-store",
                "X-Key-Count": str(len(names)),
            },
        )

    @app.post("/api/keys/restore")
    async def api_keys_restore(request: Request) -> JSONResponse:
        from osint import keyvault

        body = await _json_or_form(request)
        backup = str(body.get("backup") or "")
        before = access.access_key()
        try:
            names = keyvault.restore_backup(backup.encode("utf-8"), str(body.get("password") or ""))
        except keyvault.VaultError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        response = JSONResponse({"restored": names})
        if access.enabled() and access.access_key() != before:
            _grant(response, request)  # the backup changed the passphrase: keep this browser in
        return response

    @app.get("/healthz")
    async def healthz() -> JSONResponse:
        return JSONResponse({"ok": True, "name": APP_NAME, "version": APP_VERSION})

    @app.get("/api/session")
    async def api_session(request: Request) -> JSONResponse:
        """CSRF token for the browser extension. No CORS headers are sent, so a web page on
        another origin cannot read this; only same-origin pages and extensions with host
        permission for this desk can."""
        return JSONResponse(
            {"csrf": csrf_token(request), "name": APP_NAME, "version": APP_VERSION, "ai": ai_settings()["label"]},
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/extension.zip")
    async def extension_zip() -> Response:
        """The browser extension (extension/), ready to unzip and load unpacked."""
        import io
        import zipfile

        ext = Path(__file__).resolve().parent.parent / "extension"
        if not (ext / "manifest.json").is_file():
            return JSONResponse({"error": "extension not bundled"}, status_code=404)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for full in sorted(ext.rglob("*")):
                if full.is_file() and "__pycache__" not in full.parts:
                    zf.write(full, ("osint-desk-extension" / full.relative_to(ext)).as_posix())
        return Response(
            buf.getvalue(),
            media_type="application/zip",
            headers={"Content-Disposition": "attachment; filename=osint-desk-extension.zip"},
        )

    @app.get("/download.zip")
    async def download_zip() -> Response:
        """Project snapshot for Colab / local — never includes secrets or history."""
        import io
        import zipfile

        root = Path(__file__).resolve().parent.parent
        buf = io.BytesIO()
        skip_dirs = {"data/app", "__pycache__", ".git", "node_modules", "screenshots", "artifacts"}
        skip_names = {".env", "secrets.env", "session.secret", "osint.sqlite3"}
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for rel in [
                "requirements.txt",
                "run.py",
                "run_local.py",
                "sources.yaml",
                "notebooks/OSINT_Desk_Colab.ipynb",
            ]:
                p = root / rel
                if p.is_file():
                    zf.write(p, rel)
            for dirpath, dirnames, filenames in os.walk(root / "osint"):
                dirnames[:] = [d for d in dirnames if d != "__pycache__"]
                for name in filenames:
                    if name in skip_names or name.endswith(".pyc"):
                        continue
                    full = Path(dirpath) / name
                    arc = full.relative_to(root).as_posix()
                    if any(part in arc for part in skip_dirs):
                        continue
                    zf.write(full, arc)
            for dirpath, dirnames, filenames in os.walk(root / "extension"):
                dirnames[:] = [d for d in dirnames if d != "__pycache__"]
                for name in filenames:
                    full = Path(dirpath) / name
                    zf.write(full, full.relative_to(root).as_posix())
            for dirpath, dirnames, filenames in os.walk(root / "tests"):
                dirnames[:] = [d for d in dirnames if d != "__pycache__"]
                for name in filenames:
                    full = Path(dirpath) / name
                    zf.write(full, full.relative_to(root).as_posix())
        return Response(
            buf.getvalue(),
            media_type="application/zip",
            headers={"Content-Disposition": "attachment; filename=osint-desk.zip"},
        )

    @app.get("/favicon.svg")
    async def favicon_svg():
        return FileResponse(STATIC_DIR / "favicon.svg", media_type="image/svg+xml")

    @app.get("/favicon.ico")
    async def favicon_ico():
        return FileResponse(STATIC_DIR / "favicon.svg", media_type="image/svg+xml")

    return app


def _ind_pub(i) -> dict[str, Any]:
    return {
        "type": i.type.value,
        "value": i.value,
        "original": i.original,
        "hash_algo": i.hash_algo,
        "origin": getattr(i, "origin", "regex"),
        "email_domain": i.email_domain,
        "url_host": i.url_host,
    }


async def _json_or_form(request: Request) -> dict:
    ctype = request.headers.get("content-type", "")
    if "application/json" in ctype:
        try:
            data = await request.json()
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}
    try:
        form = await request.form()
        return {k: form.get(k) for k in form.keys()}
    except Exception:
        return {}


app = create_app()
