import { Desk, DeskError, loadSettings, saveSettings, discover, requestHostPermission } from "./lib/client.js";
import {
  defang, TYPE_LABEL, BADGE, OUTCOMES, badgeKind, outcomeOf, hiddenCard, decisionStance,
  attributedHits, consensusTags, safeHttpUrl, sortResults,
} from "./lib/ioc.js";

const $ = (s) => document.querySelector(s);
const params = new URLSearchParams(location.search);
if (params.get("win") || params.get("tab")) document.body.classList.add("windowed");

const state = {
  settings: null,
  desk: null,
  lookups: [],      // [{lookup_id, type, value, origin}]
  current: null,    // lookup_id shown
  data: {},         // lookup_id -> {results: Map(provider -> result), indicator, analyst, done, children: []}
  filter: "all",
  aborts: [],
};

/* ---------- tiny DOM helper: desk data only ever goes in as text nodes ---------- */
function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === "text") n.textContent = v;
    else if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? "" : v);
  }
  kids.flat().forEach((c) => c != null && n.append(c.nodeType ? c : document.createTextNode(String(c))));
  return n;
}

function openTab(url) {
  const safe = safeHttpUrl(url);
  if (safe) chrome.tabs.create({ url: safe });
}

async function copy(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    if (btn) {
      const old = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(() => (btn.textContent = old), 1200);
    }
  } catch (_) {
    notice("Copy failed. Select the text and copy it manually.", "warn");
  }
}

function notice(msg, kind, actions) {
  const n = $("#notice");
  n.replaceChildren();
  if (!msg) {
    n.classList.add("hidden");
    return;
  }
  n.className = "notice " + (kind || "");
  n.append(el("span", { text: msg }));
  (actions || []).forEach((a) => n.append(el("button", { class: "btn sm", type: "button", text: a.label, onclick: a.run })));
}

function setConn(ok, text) {
  const c = $("#conn");
  c.classList.toggle("ok", ok === true);
  c.classList.toggle("bad", ok === false);
  c.querySelector(".conn-text").textContent = text;
}

/* ---------- connection ---------- */
async function connect() {
  state.settings = await loadSettings();
  $("#use-ai").checked = !!state.settings.useAi;
  state.desk = new Desk(state.settings.server, state.settings.accessKey);
  try {
    const info = await state.desk.connect();
    setConn(true, "v" + info.version);
    $("#conn").title = state.desk.server + (info.ai ? " · AI: " + info.ai : "");
    notice("");
    return true;
  } catch (e) {
    setConn(false, "Offline");
    handleError(e);
    return false;
  }
}

function handleError(e) {
  if (!(e instanceof DeskError)) {
    notice(String(e && e.message ? e.message : e), "bad");
    return;
  }
  if (e.kind === "permission") {
    notice(e.message, "warn", [{
      label: "Allow access",
      run: async () => {
        if (await requestHostPermission(state.settings.server)) init();
      },
    }]);
  } else if (e.kind === "offline") {
    notice(e.message, "bad", [
      { label: "Find my desk", run: findDesk },
      { label: "Settings", run: () => chrome.runtime.openOptionsPage() },
    ]);
  } else if (e.kind === "access") {
    notice(e.message, "warn", [{ label: "Settings", run: () => chrome.runtime.openOptionsPage() }]);
  } else {
    notice(e.message, "bad");
  }
}

async function findDesk() {
  notice("Looking for a desk on this machine…");
  const hit = await discover(state.settings.server);
  if (!hit) {
    notice("No desk found on 127.0.0.1 ports 8080, 8000, 8081, 8001, 8082. Start it, or set the address in Settings.", "bad", [
      { label: "Settings", run: () => chrome.runtime.openOptionsPage() },
    ]);
    return;
  }
  await saveSettings({ server: hit.server });
  init();
}

/* ---------- lookup flow ---------- */
async function runLookup(text) {
  text = String(text || "").trim();
  if (!text) return;
  state.aborts.forEach((a) => a.abort());
  state.aborts = [];
  state.lookups = [];
  state.data = {};
  state.current = null;
  state.filter = "all";
  $("#recent").classList.add("hidden");
  $("#tray").classList.add("hidden");
  $("#result").classList.remove("hidden");
  $("#result").replaceChildren(el("p", { class: "muted pad", text: "Starting lookup…" }));
  $("#run").disabled = true;
  notice("");
  try {
    if (!state.desk.csrf && !(await connect())) return;
    const useAi = $("#use-ai").checked;
    const res = await state.desk.startLookups(text, useAi);
    state.lookups = res.lookups || [];
    if (!state.lookups.length) throw new DeskError("No indicators found in that text.");
    state.lookups.forEach((l) => watch(l.lookup_id));
    renderTray();
    show(state.lookups[0].lookup_id);
  } catch (e) {
    $("#result").classList.add("hidden");
    if (e instanceof DeskError && e.status === 400) notice("No indicators found. Try an IP, domain, URL, hash or email.", "warn");
    else handleError(e);
  } finally {
    $("#run").disabled = false;
  }
}

function entry(id) {
  if (!state.data[id]) state.data[id] = { results: new Map(), indicator: null, analyst: null, done: false, children: [] };
  return state.data[id];
}

function watch(id) {
  const ctl = new AbortController();
  state.aborts.push(ctl);
  const d = entry(id);
  state.desk
    .stream(id, (name, payload) => {
      if (name === "provider_result" && payload && payload.provider) {
        d.results.set(payload.provider, payload);
        if (state.current === id) scheduleRender();
      } else if (name === "child_started" && payload) {
        d.children.push(payload);
        if (state.current === id) scheduleRender();
      }
    }, ctl.signal)
    .then(() => refresh(id));
}

async function refresh(id) {
  try {
    const full = await state.desk.lookup(id);
    const d = entry(id);
    d.indicator = full.indicator;
    d.analyst = full.analyst;
    (full.results || []).forEach((r) => d.results.set(r.provider, r));
    // Children rows are bare lookups; resolve the ones the stream did not announce.
    // Refreshes also point at their parent, so skip any child for the same indicator.
    for (const c of full.children || []) {
      if (d.children.some((x) => x.lookup_id === c.id)) continue;
      try {
        const sub = await state.desk.lookup(c.id);
        if (sub.indicator && sub.indicator.id !== (full.indicator && full.indicator.id)) {
          d.children.push({ lookup_id: c.id, value: sub.indicator.value, type: sub.indicator.type });
        }
      } catch (_) {
        /* child gone */
      }
    }
    d.done = true;
    if (state.current === id) render();
    renderTray();
  } catch (e) {
    handleError(e);
  }
}

let raf = 0;
function scheduleRender() {
  if (raf) return;
  raf = requestAnimationFrame(() => {
    raf = 0;
    render();
  });
}

function show(id) {
  state.current = id;
  state.filter = "all";
  renderTray();
  render();
}

/* ---------- rendering ---------- */
function renderTray() {
  // Hard rule 7: the tray appears only when more than one indicator was found.
  const tray = $("#tray");
  if (state.lookups.length <= 1) {
    tray.classList.add("hidden");
    return;
  }
  tray.classList.remove("hidden");
  $("#tray-count").textContent = "· " + state.lookups.length;
  const chips = $("#tray-chips");
  chips.replaceChildren(
    ...state.lookups.map((l) => {
      const d = state.data[l.lookup_id];
      const stance = d && d.done ? decisionStance(Array.from(d.results.values())) : null;
      return el("button", {
        type: "button",
        role: "tab",
        class: "chip" + (l.lookup_id === state.current ? " active" : "") + (stance ? " s-" + stance.cls : ""),
        "aria-selected": l.lookup_id === state.current ? "true" : "false",
        "data-type": l.type,
        title: (stance ? stance.title + " · " : "") + (l.origin === "ai" ? "found by AI, checked by the desk" : ""),
        onclick: () => show(l.lookup_id),
      },
      el("span", { class: "type-tag", text: TYPE_LABEL[l.type] || l.type }),
      el("span", { class: "mono", text: defang(l.value) }),
      l.origin === "ai" ? el("span", { class: "ai-tag", text: "AI" }) : null);
    })
  );
}

function render() {
  const id = state.current;
  if (!id) return;
  const meta = state.lookups.find((l) => l.lookup_id === id) || {};
  const d = entry(id);
  const all = Array.from(d.results.values());
  const vis = all.filter((r) => !hiddenCard(r));
  const host = $("#result");
  const frag = document.createDocumentFragment();

  // IOC line
  const value = (d.indicator && d.indicator.value) || meta.value || "";
  const type = (d.indicator && d.indicator.type) || meta.type || "";
  const ioc = el("div", { class: "ioc", "data-type": type },
    el("span", { class: "type-tag", text: TYPE_LABEL[type] || type }),
    el("span", { class: "mono ioc-value", text: defang(value) }));
  const copyBtn = el("button", { class: "btn sm ghost", type: "button", text: "Copy", title: "Copy the defanged value" });
  copyBtn.addEventListener("click", () => copy(defang(value), copyBtn));
  ioc.append(copyBtn, el("button", {
    class: "btn sm ghost", type: "button", text: "Open in desk ↗",
    onclick: () => openTab(state.desk.server + "/lookup/" + encodeURIComponent(id)),
  }));
  frag.append(ioc);

  // Decision card (hard rule 9: short; hard rule 1: attributed)
  if (vis.length) frag.append(decisionCard(id, vis, d.done));
  else frag.append(el("p", { class: "muted pad", text: d.done ? "No source returned data for this indicator." : "Waiting for sources…" }));

  // Outcome filters (hard rule 8: clean is its own outcome)
  const counts = {};
  vis.forEach((r) => (counts[outcomeOf(r)] = (counts[outcomeOf(r)] || 0) + 1));
  const pills = el("div", { class: "pills", role: "group", "aria-label": "Filter sources by outcome" });
  pills.append(pill("all", "All", "", vis.length));
  OUTCOMES.forEach((o) => counts[o.key] && pills.append(pill(o.key, o.label, o.mark, counts[o.key])));
  frag.append(pills);

  // Source rows
  const rows = sortResults(vis).filter((r) => state.filter === "all" || outcomeOf(r) === state.filter);
  const list = el("ul", { class: "sources" });
  rows.forEach((r) => list.append(sourceRow(r)));
  frag.append(list);
  if (!d.done) frag.append(el("p", { class: "muted small pad", text: "Sources still answering… " + vis.length + " so far" }));

  const hidden = all.filter((r) => hiddenCard(r) && r.skip_reason !== "link_only").length;
  if (d.done && hidden) frag.append(el("p", { class: "muted small pad", text: hidden + " source" + (hidden === 1 ? "" : "s") + " skipped or failed (no key, error). See the desk for details." }));

  // Children (auto host / domain lookups)
  d.children.forEach((c) => {
    frag.append(el("button", {
      class: "child", type: "button",
      onclick: () => {
        if (!state.lookups.some((l) => l.lookup_id === c.lookup_id)) {
          state.lookups.push({ lookup_id: c.lookup_id, type: c.type, value: c.value, origin: "child" });
          watch(c.lookup_id);
        }
        show(c.lookup_id);
      },
    }, "↳ ", el("span", { class: "type-tag", text: TYPE_LABEL[c.type] || c.type || "Domain" }), " ", el("span", { class: "mono", text: defang(c.value) }), el("span", { class: "muted", text: " · auto lookup, open" })));
  });

  // Link-only sources (hard rule 2: links, never cards or API calls)
  const links = [];
  const seen = new Set();
  all.forEach((r) => {
    if (r.skip_reason === "link_only" && r.open_source_url && !seen.has(r.provider) && safeHttpUrl(r.open_source_url)) {
      seen.add(r.provider);
      links.push(r);
    }
  });
  if (links.length) {
    const wrap = el("section", { class: "links" }, el("p", { class: "label", text: "Query in source · " + links.length }));
    const box = el("div", { class: "chips" });
    links.forEach((r) => box.append(el("button", {
      class: "chip link", type: "button", title: "Open " + (r.provider_name || r.provider) + " with this IOC",
      onclick: () => openTab(r.open_source_url),
    }, (r.provider_name || r.provider) + " ↗")));
    wrap.append(box);
    frag.append(wrap);
  }

  // Analyst verdict
  if (d.indicator && d.indicator.id) frag.append(analystBlock(d));

  host.replaceChildren(frag);
}

function pill(key, label, mark, n) {
  return el("button", {
    type: "button",
    class: "pill o-" + key + (state.filter === key ? " active" : ""),
    "aria-pressed": state.filter === key ? "true" : "false",
    onclick: () => {
      state.filter = state.filter === key ? "all" : key;
      render();
    },
  }, mark ? el("span", { class: "mk", "aria-hidden": "true", text: mark }) : null, label + " " + n);
}

function decisionCard(id, vis, done) {
  const stance = decisionStance(vis);
  const card = el("section", { class: "decision s-" + stance.cls, "aria-label": "Decision" });
  const head = el("div", { class: "decision-head" }, el("span", { class: "label", text: done ? "Decision" : "Decision so far" }));
  const acts = el("div", { class: "acts" });
  const explain = el("button", { class: "btn sm explain", type: "button", text: "✦ Explain", title: "Explain this decision with the configured AI" });
  const copyB = el("button", { class: "btn sm ghost", type: "button", text: "Copy report", title: "Copy the desk's text summary" });
  acts.append(explain, copyB);
  head.append(acts);
  card.append(head, el("h2", { text: stance.title }), el("p", { class: "why", text: stance.why }));

  const hits = attributedHits(vis);
  if (hits.length) {
    card.append(el("p", { class: "label", text: "Why" }));
    hits.slice(0, 5).forEach((h) => card.append(el("p", { class: "hit" }, el("strong", { text: h.names.join(", ") }), h.summary ? " — " + h.summary : "")));
  }
  const agreed = consensusTags(vis);
  if (agreed.length) {
    card.append(el("p", { class: "label", text: "Agreement (2+ sources share)" }));
    card.append(el("div", { class: "tags" }, agreed.slice(0, 8).map((t) => el("span", { class: "tag", text: t }))));
  }
  const ai = el("div", { class: "ai-out hidden" });
  card.append(ai);
  explain.addEventListener("click", () => explainInto(ai, explain, () => state.desk.explainSummary(id)));
  copyB.addEventListener("click", async () => {
    try {
      copy(await state.desk.reportText(id), copyB);
    } catch (e) {
      handleError(e);
    }
  });
  return card;
}

/* Hard rule 10: "explain" always means: ask the configured AI about the raw data.
   Hard rule 4: the answer is untrusted text, shown as plain text and labelled. */
async function explainInto(box, btn, call) {
  box.classList.remove("hidden");
  box.replaceChildren(el("p", { class: "muted small", text: "Asking the AI…" }));
  btn.disabled = true;
  try {
    const r = await call();
    box.replaceChildren(
      el("p", { class: "ai-badge", text: "✦ " + (r.ai || "AI") + " · untrusted, check against the raw data" }),
      el("p", { class: "ai-text", text: r.text || "(empty answer)" })
    );
  } catch (e) {
    box.replaceChildren(el("p", { class: "ai-badge bad", text: "AI unavailable: " + (e.message || e) }));
  } finally {
    btn.disabled = false;
  }
}

function sourceRow(r) {
  const k = badgeKind(r);
  const b = BADGE[k] || BADGE.info;
  const li = el("li", { class: "src k-" + b.cls });
  const head = el("button", { class: "src-head", type: "button", "aria-expanded": "false" },
    el("span", { class: "verdict " + b.cls, text: b.mark + " " + b.text }),
    el("span", { class: "src-name", text: r.provider_name || r.provider }),
    el("span", { class: "src-sum", text: r.summary || "" }),
    r.cached ? el("span", { class: "muted small", text: "cached" }) : null);
  const body = el("div", { class: "src-body hidden" });
  head.addEventListener("click", () => {
    const open = body.classList.toggle("hidden") === false;
    head.setAttribute("aria-expanded", open ? "true" : "false");
  });
  if ((r.facts || []).length) {
    body.append(el("dl", { class: "facts" }, r.facts.slice(0, 12).flatMap((f) => [el("dt", { text: f.label }), el("dd", { text: String(f.value) })])));
  }
  if ((r.tags || []).length) body.append(el("div", { class: "tags" }, r.tags.slice(0, 12).map((t) => el("span", { class: "tag", text: t }))));
  const acts = el("div", { class: "acts" });
  const ai = el("div", { class: "ai-out hidden" });
  if (r.id && r.has_raw) {
    const ex = el("button", { class: "btn sm explain", type: "button", text: "✦ Explain", title: "Explain this source's raw answer with the configured AI" });
    ex.addEventListener("click", () => explainInto(ai, ex, () => state.desk.explainResult(r.id, r.provider)));
    acts.append(ex);
  }
  if (safeHttpUrl(r.open_source_url)) {
    acts.append(el("button", { class: "btn sm ghost", type: "button", text: "Open at " + (r.provider_name || r.provider) + " ↗", onclick: () => openTab(r.open_source_url) }));
  }
  body.append(acts, ai);
  li.append(head, body);
  return li;
}

const VERDICTS = [
  { v: "escalated", label: "Escalate" },
  { v: "monitoring", label: "Monitor" },
  { v: "benign", label: "Benign" },
  { v: "false_positive", label: "False positive" },
];

function analystBlock(d) {
  const box = el("section", { class: "analyst", "aria-label": "Your call" });
  const cur = d.analyst && d.analyst.verdict;
  box.append(el("p", { class: "label", text: "Your call" + (cur ? " · now: " + (VERDICTS.find((x) => x.v === cur) || { label: cur }).label : "") }));
  const note = el("input", { type: "text", class: "note", placeholder: "Note (optional)", maxlength: "2000", "aria-label": "Note for your verdict" });
  const row = el("div", { class: "verdicts" });
  VERDICTS.forEach((x) => {
    row.append(el("button", {
      type: "button",
      class: "btn sm v-" + x.v + (cur === x.v ? " active" : ""),
      "aria-pressed": cur === x.v ? "true" : "false",
      text: x.label,
      onclick: async () => {
        try {
          const res = await state.desk.setVerdict(d.indicator.id, x.v, note.value);
          d.analyst = res.active;
          render();
        } catch (e) {
          handleError(e);
        }
      },
    }));
  });
  box.append(row, note);
  return box;
}

async function renderRecent() {
  try {
    const res = await state.desk.recent();
    const items = (res.items || []).slice(0, 8);
    if (!items.length) return;
    const list = $("#recent-list");
    list.replaceChildren(...items.map((it) => el("button", {
      type: "button", class: "recent-row", "data-type": it.type,
      onclick: () => {
        $("#q").value = it.value;
        runLookup(it.value);
      },
    }, el("span", { class: "type-tag", text: TYPE_LABEL[it.type] || it.type }), el("span", { class: "mono", text: defang(it.value) }),
    it.analyst ? el("span", { class: "muted small", text: (VERDICTS.find((x) => x.v === it.analyst.verdict) || { label: "" }).label }) : null)));
    $("#recent").classList.remove("hidden");
  } catch (_) {
    /* recent is optional */
  }
}

async function selectionFromTab() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab || !tab.id || !/^https?:/.test(tab.url || "")) return "";
    const [res] = await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: () => String(getSelection() || "").slice(0, 20000) });
    return (res && res.result) || "";
  } catch (_) {
    return "";
  }
}

/* ---------- wiring ---------- */
$("#lookup-form").addEventListener("submit", (e) => {
  e.preventDefault();
  runLookup($("#q").value);
});
$("#q").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
    e.preventDefault();
    runLookup($("#q").value);
  }
});
$("#use-ai").addEventListener("change", (e) => saveSettings({ useAi: e.target.checked }));
$("#open-settings").addEventListener("click", () => chrome.runtime.openOptionsPage());
$("#open-desk").addEventListener("click", () => openTab(state.desk ? state.desk.server + "/" : "http://127.0.0.1:8080/"));

async function init() {
  const ok = await connect();
  const fromUrl = params.get("q");
  const q = fromUrl || (params.get("win") || params.get("tab") ? "" : await selectionFromTab());
  if (q) $("#q").value = q.trim();
  $("#q").focus();
  if (!ok) return;
  if (fromUrl) runLookup(fromUrl);
  else renderRecent();
}

init();
