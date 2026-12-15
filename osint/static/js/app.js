/* OSINT Desk client. Provider strings are always textContent — never innerHTML. */
(function () {
  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));

  function csrf() {
    const m = document.querySelector('meta[name="csrf-token"]');
    return (m && m.content) || cookie("csrf_token") || "";
  }
  function cookie(name) {
    const m = document.cookie.match(new RegExp("(?:^|; )" + name + "=([^;]*)"));
    return m ? decodeURIComponent(m[1]) : "";
  }
  function aiLabel() {
    const m = document.querySelector('meta[name="ai-label"]');
    return (m && m.content) || "AI";
  }
  async function api(url, opts) {
    const headers = Object.assign({ "X-CSRF-Token": csrf() }, (opts && opts.headers) || {});
    if (opts && opts.json) {
      headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.json);
      delete opts.json;
    }
    const res = await fetch(url, Object.assign({ credentials: "same-origin" }, opts, { headers }));
    const ct = res.headers.get("content-type") || "";
    const body = ct.includes("application/json") ? await res.json() : await res.text();
    if (!res.ok) {
      const err = typeof body === "object" && body && body.error ? body.error : res.statusText;
      throw new Error(err);
    }
    return body;
  }
  function el(tag, attrs) {
    const n = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach((k) => {
        const v = attrs[k];
        if (v == null || v === false) return;
        if (k === "class") n.className = v;
        else if (k === "text") n.textContent = v;
        else if (k === "html") n.innerHTML = v;
        else if (k.startsWith("on") && typeof v === "function") n.addEventListener(k.slice(2), v);
        else n.setAttribute(k, v === true ? "" : String(v));
      });
    }
    for (let i = 2; i < arguments.length; i++) {
      const c = arguments[i];
      if (c == null) continue;
      n.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    }
    return n;
  }
  function toast(msg) {
    let t = $(".toast");
    if (!t) {
      t = el("div", { class: "toast", role: "status" });
      document.body.appendChild(t);
    }
    t.textContent = msg;
    t.classList.add("show");
    setTimeout(() => t.classList.remove("show"), 2400);
  }

  function defang(v) {
    if (!v) return v;
    return v.replace(/https:\/\//gi, "hxxps://").replace(/http:\/\//gi, "hxxp://").replace(/\./g, "[.]").replace(/@/g, "[@]");
  }

  function relTime(iso) {
    if (!iso) return "";
    const dt = new Date(iso.endsWith("Z") || iso.includes("+") ? iso : iso + "Z");
    if (isNaN(dt)) return iso;
    const s = (Date.now() - dt.getTime()) / 1000;
    let label = "just now";
    if (s >= 86400) label = Math.floor(s / 86400) + "d ago";
    else if (s >= 3600) label = Math.floor(s / 3600) + "h ago";
    else if (s >= 60) label = Math.floor(s / 60) + "m ago";
    return { label, title: dt.toISOString().replace("T", " ").slice(0, 16) + " UTC" };
  }

  function badgeKind(data) {
    if (data.skip_reason === "link_only") return "link";
    if (data.status === "not_found") return "notfound";
    if (data.status === "queued") return "queued";
    if (data.skip_reason === "quota_reserved") return "throttled";
    if (data.status === "error") return "error";
    if (data.status === "rate_limited") return "throttled";
    if (data.status === "no_key" || data.status === "skipped") return "skipped";
    const v = data.verdict;
    if (v === "malicious") return "malicious";
    if (v === "suspicious") return "suspicious";
    if (v === "benign") return "benign";
    if (v === "info" || data.style === "informational") return "info";
    if (data.status === "ok") return "clean";
    return "info";
  }

  const BADGE = {
    malicious: { cls: "malicious", mark: "▲", text: "Malicious" },
    suspicious: { cls: "suspicious", mark: "●", text: "Suspicious" },
    benign: { cls: "benign", mark: "✓", text: "Benign" },
    clean: { cls: "clean", mark: "○", text: "No detections" },
    info: { cls: "info", mark: "ℹ", text: "Info" },
    notfound: { cls: "notfound", mark: "—", text: "Not found" },
    link: { cls: "link", mark: "↗", text: "Link only" },
    throttled: { cls: "error", mark: "⏱", text: "Throttled" },
    queued: { cls: "info", mark: "…", text: "Queued" },
    error: { cls: "error", mark: "✕", text: "Error" },
    skipped: { cls: "skipped", mark: "✕", text: "Skipped" },
  };

  function verdictBadge(data) {
    const k = badgeKind(data);
    const meta = BADGE[k] || BADGE.info;
    const b = el("span", { class: "verdict " + meta.cls });
    b.appendChild(document.createTextNode(meta.mark + " " + meta.text));
    return b;
  }

  function hiddenCard(data) {
    if (data.skip_reason === "link_only") return true;
    if (data.provider === "known_good" && data.status === "not_found") return true; // a miss is noise
    if (data.status === "rate_limited" || data.status === "queued") return false;
    if (data.skip_reason === "quota_reserved") return false;
    const k = badgeKind(data);
    return k === "error" || k === "skipped";
  }

  const state = {
    lookups: [],
    results: {},
    current: null,
    indicatorId: null,
    filter: "all",
    typeFilter: "all",
    focusLookup: null,
    infoExpanded: false,
    pivotVerdicts: {},
    pasted: "",
    bulkLookups: [],
    consensus: new Set(),
    aiCache: {},
    aiPending: {},
    flippedProviders: {},
  };

  function factInSummary(summary, value) {
    if (!summary || value == null) return false;
    const s = String(summary).toLowerCase();
    const v = String(value).toLowerCase().trim();
    if (v.length < 2) return false;
    return s.indexOf(v) >= 0;
  }

  function svgIcon(d) {
    const ns = "http://www.w3.org/2000/svg";
    const s = document.createElementNS(ns, "svg");
    s.setAttribute("viewBox", "0 0 24 24");
    s.setAttribute("aria-hidden", "true");
    s.setAttribute("class", "ico");
    const p = document.createElementNS(ns, "path");
    p.setAttribute("d", d);
    p.setAttribute("fill", "none");
    p.setAttribute("stroke", "currentColor");
    p.setAttribute("stroke-width", "1.8");
    p.setAttribute("stroke-linecap", "round");
    p.setAttribute("stroke-linejoin", "round");
    s.appendChild(p);
    return s;
  }
  const ICO = {
    refresh: "M21 12a9 9 0 1 1-2.6-6.4M21 3v6h-6",
    copy: "M8 8h12v12H8zM4 16V4h12",
    ext: "M14 4h6v6M20 4 10 14",
    flip: "M4 7h11M15 7l-3-3M15 7l-3 3M20 17H9M9 17l3-3M9 17l3 3",
    raw: "M8 6h13M8 12h13M8 18h13M4 6v.01M4 12v.01M4 18v.01",
    spark: "M12 3l1.6 4.4L18 9l-4.4 1.6L12 15l-1.6-4.4L6 9l4.4-1.6L12 3zM18 14l.8 2.2L21 17l-2.2.8L18 20l-.8-2.2L15 17l2.2-.8L18 14z",
  };

  // Labelled "Explain" button: the only way to flip a card or the summary to its AI face.
  function explainBtn(label, onClick) {
    const b = el("button", { type: "button", class: "explain-btn", title: label, "aria-label": label });
    b.appendChild(svgIcon(ICO.spark));
    b.appendChild(document.createTextNode("Explain"));
    b.addEventListener("click", (ev) => {
      ev.stopPropagation();
      onClick(ev);
    });
    return b;
  }

  function uniqueFacts(data) {
    const out = [];
    const seen = new Set();
    (data.facts || []).forEach((f) => {
      if (!f || f.value == null) return;
      const val = String(f.value).trim();
      if (!val || /^(n\/a|none|-|unknown|null)$/i.test(val)) return;
      const key = (f.label || "").toLowerCase() + ":" + val.toLowerCase();
      if (seen.has(key)) return;
      seen.add(key);
      out.push({ label: f.label, value: val });
    });
    return out.slice(0, 8);
  }

  function uniqueTags(data, facts) {
    const blob = (facts || []).map((f) => String(f.value).toLowerCase()).join(" ");
    const out = [];
    const seen = new Set();
    (data.tags || []).forEach((t) => {
      const s = String(t).trim();
      const k = s.toLowerCase();
      if (!s || seen.has(k) || k === "ok") return;
      if (blob.indexOf(k) >= 0) return;
      seen.add(k);
      out.push(s);
    });
    return out.slice(0, 6);
  }

  const GENERIC_SUMMARY = /^(no detections|not found|skipped|link-only|open this source|no api key|queued|throttled|cached|link only)/i;

  const PLAYBOOK = {
    virustotal: "Multi-engine file/URL/IP scan. Several independent engines agreeing is a strong malicious signal; a single generic hit is often a packer heuristic. Check the last-analysis date — stale hits on rotating C2 are common.",
    abuseipdb: "Community IP abuse reports. High confidence plus recent reports usually means scanner, brute-force, or C2. Usage type (hosting vs ISP) and whitelist status change how hard you block.",
    greynoise_community: "Internet-wide scanner noise. Classification 'malicious' vs 'benign-scanner' tells you if this is background internet chatter or targeted. Do not page on GreyNoise-only benign scanners.",
    otx: "AlienVault pulses. A pulse is a human-curated grouping, not an engine verdict. Read the pulse name/tags — they tell you the campaign, not just 'listed'.",
    threatfox: "abuse.ch C2/IOC feed. A hit here is usually malware C2 or payload hosting. Note the malware family — that is the ticket title.",
    urlhaus: "abuse.ch malware URL feed. Treat as hostile download infrastructure. Pair with the hash of the payload if you have one.",
    malwarebazaar: "abuse.ch sample corpus. Family + file type are the decision fields. First-seen tells you if this is fresh.",
    urlscan_search: "Public URL scan index. Use the screenshot/DOM as evidence; the verdict is community plus engines, not authoritative alone.",
    internetdb: "Shodan InternetDB — ports, hostnames, CVEs. Open ports and CVEs are exposure, not malice. Unexpected services on a workstation IP are the tell.",
    geoasn: "Network ownership. ASN/org/country identify the provider. Cloud/hosting ranges are easier to rotate; residential ISP is a different story.",
    rdap: "Registration/WHOIS. Creation date and registrar matter for newly stood-up domains. Privacy-protected names are normal, not a verdict.",
    dns: "Live DNS. Compare A/AAAA/MX/NS to what the alert claimed. Fast-flux or brand-new records support suspicion.",
    crtsh: "Certificate Transparency. Many certs on a young domain, or names that do not match the site, are useful for impersonation cases.",
    apivoid: "Risk scoring across blacklists. Use the score with other sources; it is a blend, not an independent engine.",
    ipqualityscore: "Fraud/proxy/VPN scoring. High fraud score on a login source is phishing-infra adjacent. Hosting + proxy together is a common C2 pattern.",
    hybrid_analysis: "Sandbox detonation. Family, signatures, and network IOCs from the run are high-value. No detonation ≠ clean.",
    triage: "Hatching Triage sandbox. Signatures and extracted config (C2, mutex) are the fields to copy into the ticket.",
    hunter: "Email-to-domain intelligence. Use to confirm whether an address is a real mailbox vs a lookalike.",
    dmarc: "SPF/DMARC/DKIM for the domain. Fail/none on a brand domain in a phishing mail is the tell; fail on a random domain is expected.",
    hashlookup: "CIRCL known-file hash. A hit means the sample was seen before — not automatically malware. Pair with VT/Bazaar.",
    disposable: "Disposable mailbox list. A hit supports phishing/throwaway infra, not malware on the host.",
    popularity: "Local top-sites list. Popular domains are rarely the threat themselves; they are often redirect or open-redirect abuse.",
  };

  function findingLines(data) {
    const kind = badgeKind(data);
    const meta = BADGE[kind] || BADGE.info;
    const name = data.provider_name || data.provider || "Source";
    const lines = [name + " · " + meta.text];
    const sum = data.summary ? String(data.summary).trim() : "";
    if (sum && !GENERIC_SUMMARY.test(sum)) lines.push(sum);
    uniqueFacts(data).forEach((f) => lines.push(f.label + ": " + f.value));
    const tags = uniqueTags(data, uniqueFacts(data));
    if (tags.length) lines.push("Tags: " + tags.join(", "));
    if (kind === "malicious") lines.push("So what: this source treats the indicator as hostile.");
    else if (kind === "suspicious") lines.push("So what: weak/unconfirmed hit — correlate before blocking.");
    else if (kind === "benign" || kind === "clean") lines.push("So what: this source is clean. Confirm it is not dual-use.");
    else if (kind === "notfound") lines.push("So what: not listed. New infra often looks like this.");
    else if (kind === "link") lines.push("So what: no API — open the vendor page to confirm.");
    else if (kind === "info") lines.push("So what: enrichment, not a detection.");
    else if (kind === "throttled" || kind === "queued") lines.push("So what: not queried yet — do not read as clean.");
    return lines;
  }

  function findingText(data) {
    return findingLines(data).join("\n");
  }

  function iconBtn(label, d, onClick) {
    const b = el("button", { type: "button", class: "icon-btn", title: label, "aria-label": label });
    b.appendChild(svgIcon(d));
    b.addEventListener("click", (ev) => {
      ev.stopPropagation();
      onClick(ev);
    });
    return b;
  }

  function renderCard(data, lookupId) {
    const kind = badgeKind(data);
    const card = el("article", {
      class: "card accent-" + kind + (kind === "link" ? " card-link" : ""),
      "data-provider": data.provider,
      "data-kind": kind,
      "aria-label": (data.provider_name || data.provider) + ": " + ((BADGE[kind] || BADGE.info).text),
    });
    const inner = el("div", { class: "card-inner" });
    const front = el("div", { class: "card-face front" });
    const head = el("div", { class: "card-head" });
    const title = el("h3", { text: data.provider_name || data.provider });
    if (kind === "malicious" || kind === "suspicious" || kind === "benign") {
      title.classList.add("tone-" + kind);
    }
    head.appendChild(title);
    head.appendChild(verdictBadge(data));
    front.appendChild(head);
    const when = relTime(data.queried_at);
    if (when) {
      const label = data.cached ? when.label + " · cache" : when.label;
      front.appendChild(el("time", { class: "cache-age", datetime: data.queried_at, title: when.title, text: label }));
    }
    if ((kind === "malicious" || kind === "suspicious") && data.queried_at) {
      const ageH = (Date.now() - new Date(data.queried_at).getTime()) / 3600000;
      if (ageH >= 24) {
        const days = Math.max(1, Math.floor(ageH / 24));
        front.appendChild(el("p", { class: "stale", text: "Flagged " + days + "d ago — consider refresh." }));
      }
    }
    const facts = uniqueFacts(data);
    const showSummary = data.summary && !GENERIC_SUMMARY.test(String(data.summary).trim()) && kind !== "link";
    if (showSummary) {
      const s = String(data.summary).trim();
      const covered = facts.some((f) => s.toLowerCase() === String(f.value).toLowerCase());
      if (!covered) front.appendChild(el("p", { class: "summary", text: s }));
    }
    if (facts.length && kind !== "link") {
      const ul = el("ul", { class: "facts" });
      facts.forEach((f) => {
        const li = el("li");
        li.appendChild(el("span", { class: "k", text: f.label }));
        li.appendChild(el("span", { class: "v", text: f.value }));
        ul.appendChild(li);
      });
      front.appendChild(ul);
    }
    const tags = uniqueTags(data, facts);
    if (tags.length && kind !== "link") {
      const wrap = el("div", { class: "tags" });
      tags.forEach((t) => {
        const agreed = state.consensus.has(String(t).toLowerCase());
        wrap.appendChild(el("span", { class: "tag" + (agreed ? " consensus" : ""), text: t, title: agreed ? "Independent sources agree" : "" }));
      });
      front.appendChild(wrap);
    }
    function flipCard(ev) {
      if (ev) ev.stopPropagation();
      card.classList.toggle("flipped");
      if (card.classList.contains("flipped")) {
        state.flippedProviders[data.provider] = true;
        loadCardExplain(card, data);
      } else {
        delete state.flippedProviders[data.provider];
      }
    }
    const foot = el("div", { class: "card-foot" });
    if (data.open_source_url) {
      const a = el("a", { href: data.open_source_url, target: "_blank", rel: "noopener noreferrer", class: "icon-btn", title: "Open source", "aria-label": "Open source" });
      a.appendChild(svgIcon(ICO.ext));
      a.addEventListener("click", (ev) => ev.stopPropagation());
      foot.appendChild(a);
    }
    if (kind !== "link") {
      foot.appendChild(iconBtn(data.status === "queued" || data.skip_reason === "quota_reserved" ? "Run" : "Refresh", ICO.refresh, () => refreshProvider(lookupId, data.provider)));
    }
    if (data.id) {
      const raw = el("button", { type: "button", class: "btn raw-btn", text: "Raw" });
      raw.addEventListener("click", (ev) => {
        ev.stopPropagation();
        showRaw(data.id, data.provider_name);
      });
      foot.appendChild(raw);
      foot.appendChild(iconBtn("Copy raw", ICO.copy, () => copyRaw(data.id)));
    }
    // Flipping asks the configured AI, so it happens only from this button, never from a
    // stray click on the card (analysts select and copy card text all the time).
    foot.appendChild(explainBtn("Explain " + (data.provider_name || data.provider) + " with AI", flipCard));
    front.appendChild(foot);

    const back = el("div", { class: "card-face back" });
    const bhead = el("div", { class: "card-head" });
    const btitle = el("div", { class: "card-title" });
    btitle.appendChild(el("span", { class: "ai-badge", text: "✦ " + aiLabel() }));
    btitle.appendChild(el("p", { class: "back-src", text: data.provider_name || data.provider }));
    bhead.appendChild(btitle);
    const slot = el("div", { class: "ai-explain", text: "Flip to explain this source." });
    bhead.appendChild(iconBtn("Copy explanation", ICO.copy, () => writeClip(slot.textContent || "")));
    back.appendChild(bhead);
    back.appendChild(slot);
    const bact = el("div", { class: "back-actions" });
    const backBtn = el("button", { type: "button", class: "btn btn-sm", text: "← Back to source" });
    backBtn.addEventListener("click", flipCard);
    const again = el("button", { type: "button", class: "btn btn-sm btn-ghost", text: "Ask again" });
    again.addEventListener("click", (ev) => {
      ev.stopPropagation();
      delete state.aiCache[explainKey(data)];
      delete state.aiPending[explainKey(data)];
      loadCardExplain(card, data, true);
    });
    bact.appendChild(backBtn);
    bact.appendChild(again);
    back.appendChild(bact);
    back.appendChild(el("p", { class: "back-hint", text: "AI output is untrusted. Check it against the raw data." }));

    inner.appendChild(front);
    inner.appendChild(back);
    card.appendChild(inner);
    if (state.flippedProviders[data.provider]) {
      card.classList.add("flipped");
      const cached = state.aiCache[explainKey(data)];
      if (cached) slot.textContent = cached;
      else if (state.aiPending[explainKey(data)]) slot.textContent = "Asking " + aiLabel() + "…";
    }
    return card;
  }

  function applyFilters() {
    const type = state.typeFilter || "all";
    $$(".case-section").forEach((sec) => {
      const showType = type === "all" || sec.getAttribute("data-type") === type;
      sec.classList.toggle("filtered-out", !showType);
    });
    $$(".ioc-chip").forEach((c) => {
      const showType = type === "all" || c.getAttribute("data-type") === type;
      c.classList.toggle("filtered-out", !showType);
    });
    $$(".case-section .card, #cards .card").forEach((c) => {
      const k = c.getAttribute("data-kind");
      const show = state.filter === "all" || k === state.filter;
      c.classList.toggle("filtered-out", !show);
    });
    const line = $("#ioc-line");
    if (line && (state.lookups || []).length) {
      const vis = (state.lookups || []).filter((l) => type === "all" || l.type === type);
      line.textContent = vis.length + " of " + state.lookups.length + " indicators" + (type === "all" ? "" : " · " + type);
      line.classList.remove("hidden");
    }
  }

  function applyFilter() {
    applyFilters();
  }

  function consensusTags(results) {
    const m = {};
    (results || []).forEach((r) => {
      (r.tags || []).forEach((t) => {
        const k = String(t).toLowerCase();
        if (!m[k]) m[k] = new Set();
        m[k].add(r.provider);
      });
    });
    const agreed = new Set();
    Object.keys(m).forEach((k) => {
      if (m[k].size >= 2) agreed.add(k);
    });
    return agreed;
  }

  function applyConsensus(results) {
    state.consensus = consensusTags(results);
    $$(".tag").forEach((tag) => {
      const agreed = state.consensus.has((tag.textContent || "").toLowerCase());
      tag.classList.toggle("consensus", agreed);
      if (agreed) tag.setAttribute("title", "Independent sources agree");
    });
  }

  function renderPivots(results, lookupId) {
    const host = $("#pivots");
    if (!host) return;
    host.innerHTML = "";
    const seen = new Set();
    const items = [];
    results.forEach((r) => {
      (r.related || []).forEach((rel) => {
        const k = rel.type + ":" + rel.value;
        if (seen.has(k)) return;
        seen.add(k);
        items.push(rel);
      });
    });
    if (!items.length) {
      host.classList.add("hidden");
      return;
    }
    host.classList.remove("hidden");
    host.appendChild(el("div", { class: "section-label", text: "Pivots" }));
    const row = el("div", { class: "pivot-row" });
    items.slice(0, 24).forEach((item) => {
      const key = item.type + ":" + item.value;
      const av = state.pivotVerdicts[key];
      const b = el("button", { class: "pivot" + (av ? " tagged av-" + av.verdict : ""), type: "button" });
      b.appendChild(el("small", { text: item.relation.replace(/_/g, " ") }));
      b.appendChild(el("span", { class: "v", text: defang(item.value) }));
      if (av) b.appendChild(el("span", { class: "av-tag", text: "🏷 " + av.verdict.replace(/_/g, " ") }));
      b.addEventListener("click", () => {
        const input = $("#ioc");
        if (input) input.value = item.value;
        submitLookup({ trigger: "pivot", text: item.value });
      });
      row.appendChild(b);
    });
    host.appendChild(row);
    const q = items.map((i) => i.type + ":" + i.value).join(",");
    if (host.dataset.q !== q) {
      host.dataset.q = q;
      api("/api/pivots/verdicts?q=" + encodeURIComponent(q))
        .then((d) => {
          state.pivotVerdicts = d.verdicts || {};
          if (Object.keys(state.pivotVerdicts).length) renderPivots(results, lookupId);
        })
        .catch(() => {});
    }
  }

  function renderLinks(results) {
    const host = $("#link-only");
    if (!host) return;
    const seen = new Set();
    const all = [];
    (results || []).forEach((r) => {
      if (r.skip_reason !== "link_only" || !r.open_source_url) return;
      if (seen.has(r.provider)) return;
      seen.add(r.provider);
      all.push(r);
    });
    host.innerHTML = "";
    if (!all.length) {
      host.classList.add("hidden");
      return;
    }
    host.classList.remove("hidden");
    host.appendChild(el("p", { class: "section-label", text: "Query in source · " + all.length }));
    all.forEach((r) => {
      const a = el("a", {
        class: "link-row",
        href: r.open_source_url,
        target: "_blank",
        rel: "noopener noreferrer",
        title: "Open " + (r.provider_name || r.provider) + " with this IOC",
      });
      a.appendChild(el("span", { class: "link-name", text: r.provider_name || r.provider }));
      a.appendChild(el("span", { class: "link-go", "aria-hidden": "true", text: "↗" }));
      host.appendChild(a);
    });
  }

  function decisionStance(results) {
    const vis = (results || []).filter((r) => !hiddenCard(r));
    const mal = vis.filter((r) => badgeKind(r) === "malicious");
    const sus = vis.filter((r) => badgeKind(r) === "suspicious");
    const policy = vis.find((r) => r.skip_reason === "private" || /blocked/i.test(r.summary || "") || (r.tags || []).indexOf("policy-block") >= 0);
    if (policy && vis.every((r) => r.skip_reason === "private" || hiddenCard(r) || r.provider === policy.provider)) {
      return { cls: "info", title: "Local only", why: "Private or reserved indicator — nothing left this machine. Do not treat silence as clean; just do not query it." };
    }
    if (mal.length) {
      return { cls: "malicious", title: "Escalate", why: mal.length + " source" + (mal.length === 1 ? "" : "s") + " independently marked this malicious. Pivot related infra and check logs before blocking shared services." };
    }
    if (sus.length) {
      return { cls: "suspicious", title: "Investigate", why: "Suspicious hits only — not enough to block alone. Correlate with process, user, or mail telemetry." };
    }
    const answered = vis.filter((r) => r.skip_reason !== "link_only" && badgeKind(r) !== "link");
    const judged = vis.filter((r) => r.evidence && r.evidence.kind !== "context" && ["clean", "notfound", "benign"].includes(badgeKind(r)));
    const stillRunning = (results || []).some((r) => r.status === "queued");
    // an allowlist (popularity, your lists) vouching for it explains a lightweight lookup
    const vouched = vis.some((r) => badgeKind(r) === "benign");
    if (answered.length && judged.length < 3 && !stillRunning && !vouched) {
      return {
        cls: "info",
        title: "Not enough coverage",
        why: "No hits, but only " + judged.length + " reputation or sandbox source" + (judged.length === 1 ? "" : "s") + " answered. Silence here is not evidence of clean; see Coverage.",
      };
    }
    if (answered.length) {
      return { cls: "benign", title: "Likely benign", why: "No malicious or suspicious reputation hits. Confirm it is not dual-use (DNS, CDN, mail) before closing." };
    }
    return { cls: "info", title: "Context only", why: "No reputation answers yet. New infrastructure often looks like this." };
  }

  function dedupeHits(hits) {
    const by = {};
    hits.forEach((r) => {
      const s = String(r.summary || r.verdict || "").replace(/\s+/g, " ").trim();
      const key = s.toLowerCase();
      if (!by[key]) by[key] = { summary: s, names: [] };
      const n = r.provider_name || r.provider;
      if (by[key].names.indexOf(n) < 0) by[key].names.push(n);
    });
    return Object.keys(by).map((k) => by[k]);
  }

  const KEY_FACT_LABELS = ["asn", "as", "org", "isp", "country", "fraud score", "detections", "family", "open ports", "first seen", "registrar", "netblock", "hostnames"];

  function keyFacts(results) {
    const picked = [];
    const seenL = new Set();
    const seenV = new Set();
    (results || []).forEach((r) => {
      if (hiddenCard(r) || r.skip_reason === "link_only") return;
      (r.facts || []).forEach((f) => {
        const lab = String(f.label || "").toLowerCase();
        const val = String(f.value || "").trim();
        if (!val || seenV.has(val.toLowerCase()) || seenL.has(lab)) return;
        const want = KEY_FACT_LABELS.some((k) => new RegExp("(^|\\W)" + k + "($|\\W)").test(lab)); // whole words: "as" must not match "last analysis"
        if (!want && picked.length >= 6) return;
        if (!want) return;
        seenL.add(lab);
        seenV.add(val.toLowerCase());
        picked.push({ label: f.label, value: val });
      });
    });
    return picked.slice(0, 8);
  }

  function explainKey(data) {
    return "card:" + (data.provider || data.id || "");
  }

  function paintExplain(provider, text) {
    const live = document.querySelector('.card[data-provider="' + provider + '"] .ai-explain');
    if (live) live.textContent = text;
  }

  async function loadCardExplain(card, data, force) {
    const slot = card.querySelector(".ai-explain");
    if (!slot) return;
    const key = explainKey(data);
    if (!force && state.aiCache[key]) {
      slot.textContent = state.aiCache[key];
      return;
    }
    if (state.aiPending[key]) {
      slot.textContent = "Asking " + aiLabel() + "…";
      return;
    }
    state.aiPending[key] = true;
    slot.textContent = "Asking " + aiLabel() + "…";
    const payload = {
      provider: data.provider_name || data.provider || "",
      result_id: data.id || null,
      raw: JSON.stringify({
        provider: data.provider,
        verdict: data.verdict,
        status: data.status,
        summary: data.summary,
        facts: data.facts || [],
        tags: data.tags || [],
      }),
    };
    try {
      const d = await api("/api/ai/explain", { method: "POST", json: payload });
      state.aiCache[key] = d.text;
      paintExplain(data.provider, d.text);
    } catch (e) {
      const msg = e.message + " — open the AI tab to set the model and key.";
      state.aiCache[key] = msg;
      paintExplain(data.provider, msg);
    } finally {
      delete state.aiPending[key];
    }
  }

  // ---- Evidence weight: kind, recency and strength per source (server: osint/evidence.py) ----
  const HOSTING_RE = /\b(cloudflare|amazon|aws|cloudfront|google|microsoft|azure|akamai|fastly|digitalocean|digital ocean|ovh|hetzner|linode|oracle|alibaba|tencent|vultr|choopa|leaseweb|github|incapsula|imperva|sucuri|stackpath|edgecast|limelight|contabo|scaleway|ionos|godaddy|namecheap|hostinger)\b/i;
  const HOSTING_USAGE_RE = /content delivery|data center|web hosting|hosting/i;
  function focusResults() {
    const id = state.focusLookup || state.current;
    return id ? state.results[id] || [] : [];
  }
  function focusIndicator() {
    const id = state.focusLookup || state.current;
    return (state.lookups || []).find((l) => l.lookup_id === id) || null;
  }
  function multiFocusLabel() {
    const ind = focusIndicator();
    return (state.lookups || []).length > 1 && ind ? " for " + defang(ind.value) : "";
  }
  function evidenceBits(r) {
    const ev = r.evidence || {};
    const bits = [];
    if (ev.strength && ev.strength.text) bits.push({ text: ev.strength.text + (ev.strength.weak ? " · weak" : ""), cls: ev.strength.weak ? "weak" : "" });
    if (ev.kind_label && ev.kind !== "context") bits.push({ text: ev.kind_label, cls: "" });
    const rep = ev.reported;
    if (rep) {
      const when = rep.label === "on the current list" ? rep.label : rep.label + " " + ageWords(rep.days);
      bits.push({ text: when + (rep.freshness === "stale" ? " · old" : ""), cls: rep.freshness === "stale" ? "stale" : rep.freshness === "aging" ? "aging" : "" });
    }
    return bits;
  }
  function evidenceRow(r) {
    const kind = badgeKind(r);
    const row = el("div", { class: "ev-row ev-" + kind });
    row.appendChild(el("span", { class: "ev-mark", "aria-hidden": "true", text: kind === "malicious" ? "▲" : "●" }));
    const main = el("div", { class: "ev-main" });
    main.appendChild(el("p", { class: "ev-head" }, el("strong", { text: r.provider_name || r.provider }), el("span", { class: "sr-only", text: " " + kind + "." }), r.summary ? " — " + r.summary : ""));
    const bits = evidenceBits(r);
    if (bits.length) {
      const line = el("p", { class: "ev-bits" });
      bits.forEach((b, i) => {
        if (i) line.appendChild(document.createTextNode(" · "));
        line.appendChild(el("span", { class: b.cls ? "ev-" + b.cls : "", text: b.text }));
      });
      main.appendChild(line);
    }
    row.appendChild(main);
    return row;
  }
  function isWeakOrOld(r) {
    const ev = r.evidence || {};
    return (ev.strength && ev.strength.weak) || (ev.reported && ev.reported.freshness === "stale");
  }
  // Sources that disagree about the focused indicator, each still named with its own answer.
  function disagreement(results) {
    const judged = results.filter((r) => !hiddenCard(r) && r.evidence && r.evidence.kind !== "context");
    const flagged = judged.filter((r) => ["malicious", "suspicious"].includes(badgeKind(r)));
    const quiet = judged.filter((r) => ["clean", "notfound"].includes(badgeKind(r)));
    const vouch = results.filter((r) => !hiddenCard(r) && badgeKind(r) === "benign");
    if (!flagged.length || (!quiet.length && !vouch.length)) return null;
    const name = (r) => r.provider_name || r.provider;
    const flagText = flagged
      .map((r) => {
        const st = r.evidence.strength;
        return name(r) + " (" + badgeKind(r) + (st && st.text ? ", " + st.text : "") + (isWeakOrOld(r) ? ", weak or old" : "") + ")";
      })
      .join(", ");
    const parts = ["Flagged by " + flagText];
    if (quiet.length) parts.push("no record in " + quiet.map(name).join(", "));
    if (vouch.length) parts.push("known legitimate per " + vouch.map(name).join(", "));
    return { text: parts.join("; ") + ".", allWeak: flagged.every(isWeakOrOld) };
  }
  // ---- Insight: VirusTotal Code Insight (attributed) and an AI insight (opt-in, untrusted) ----
  function paintInsight() {
    const slot = $("#sum-ai-insight");
    if (!slot) return;
    const id = state.focusLookup || state.current;
    const got = (state.aiInsight || {})[id];
    slot.textContent = "";
    if (!got) {
      const b = el("button", { type: "button", class: "btn btn-sm btn-ghost", text: "✦ Generate insight (" + aiLabel() + ")" });
      b.addEventListener("click", (ev) => {
        ev.stopPropagation();
        loadSuggestion(id, false);
      });
      slot.appendChild(b);
      return;
    }
    if (got.pending) return slot.appendChild(el("p", { class: "hint", text: "Asking " + aiLabel() + "…" }));
    if (got.error) return slot.appendChild(el("p", { class: "hint", text: got.error }));
    slot.appendChild(el("p", { class: "insight-head" }, el("span", { class: "insight-by", text: "✦ " + got.label + " insight" }), el("span", { class: "hint", text: " · AI, untrusted" })));
    slot.appendChild(el("p", { class: "insight-text", text: got.text || "No insight returned." }));
  }
  function codeInsight(results) {
    for (const r of results) {
      const f = (r.facts || []).find((x) => x.label === "Code Insight");
      if (f && f.value) {
        const src = ((r.facts || []).find((x) => x.label === "Code Insight source") || {}).value;
        return { text: f.value, by: (r.provider_name || r.provider) + " Code Insight" + (src ? " (" + src + ")" : "") };
      }
    }
    return null;
  }
  function insightSection(front, results) {
    front.appendChild(el("div", { class: "section-label", text: "Insight" + multiFocusLabel() }));
    const ci = codeInsight(results);
    if (ci) {
      const box = el("div", { class: "insight vt" });
      box.appendChild(el("p", { class: "insight-head" }, el("span", { class: "insight-by", text: ci.by }), el("span", { class: "hint", text: " · third-party AI, untrusted" })));
      const txt = el("p", { class: "insight-text clamp", text: defangText(ci.text) });
      box.appendChild(txt);
      if (ci.text.length > 320) {
        const more = el("button", { type: "button", class: "btn btn-sm btn-ghost", text: "Show more" });
        more.addEventListener("click", (ev) => {
          ev.stopPropagation();
          const open = txt.classList.toggle("clamp");
          more.textContent = open ? "Show more" : "Show less";
        });
        box.appendChild(more);
      }
      front.appendChild(box);
    }
    front.appendChild(el("div", { class: "insight ai", id: "sum-ai-insight" }));
    paintInsight();
  }
  // Same rule as the server's _defang_prose: hosts, IPs, URLs and emails inside prose.
  function defangText(t) {
    return String(t || "")
      .replace(/\bhttp(s?):\/\//gi, "hxxp$1://")
      .replace(/(\w)([.@])(?=\w)/g, "$1[$2]");
  }

  // "Is it ours?": the analyst's own lists (known_good card), then popularity as context.
  function isItOurs(results) {
    const kg = results.find((r) => r.provider === "known_good");
    const fact = (r, label) => (((r && r.facts) || []).find((f) => f.label === label) || {}).value || "";
    if (kg && kg.status === "ok") {
      const list = fact(kg, "List") || "Known good";
      const answer = list === "Ours" ? "Yes, ours" : list === "Approved app or vendor" ? "Expected: approved app or vendor" : "Known good for you";
      const note = fact(kg, "Note");
      return { cls: "yes", answer, detail: defang(fact(kg, "Entry")) + (fact(kg, "Kind") === "domain" ? " and its subdomains" : "") + (note ? " (" + note + ")" : ""), src: "your list" };
    }
    if (!kg) return null;
    const pop = results.find((r) => r.provider === "popularity" && r.status === "ok" && badgeKind(r) === "benign");
    return { cls: "no", answer: "Not on your lists", detail: pop ? "widely used site per " + (pop.provider_name || "Popularity") + ": " + (pop.summary || "") : "", src: "", add: true };
  }

  // Coverage: who actually answered for the focused indicator, and what is missing.
  function coverage(results, type) {
    const judging = results.filter((r) => r.evidence && r.evidence.kind !== "context" && r.skip_reason !== "link_only");
    if (!judging.length) return null;
    const name = (r) => r.provider_name || r.provider;
    const out = { flagged: [], noRecord: [], vouched: [], errored: [], noKey: [], notRun: [], pending: [] };
    judging.forEach((r) => {
      const k = badgeKind(r);
      if (r.status === "queued") out.pending.push(r);
      else if (r.skip_reason === "no_key" || r.status === "no_key") out.noKey.push(r);
      else if (k === "error" || k === "throttled") out.errored.push(r);
      else if (r.status === "skipped") out.notRun.push(r);
      else if (k === "malicious" || k === "suspicious") out.flagged.push(r);
      else if (k === "benign") out.vouched.push(r);
      else out.noRecord.push(r);
    });
    const answered = out.flagged.length + out.noRecord.length + out.vouched.length;
    const lines = [];
    let head = answered + " of " + judging.length + " reputation and sandbox sources answered";
    const said = [];
    if (out.flagged.length) said.push(out.flagged.length + " flagged");
    if (out.noRecord.length) said.push(out.noRecord.length + " no record");
    if (out.vouched.length) said.push(out.vouched.length + " known legitimate");
    if (said.length) head += ": " + said.join(", ");
    lines.push({ text: head + "." });
    if (out.errored.length) lines.push({ text: "Errored or rate limited: " + out.errored.map(name).join(", ") + ".", cls: "muted" });
    if (out.noKey.length) lines.push({ text: "Not run, no API key: " + out.noKey.map(name).join(", ") + ".", cls: "muted", link: { href: "/providers", text: "Add keys" } });
    if (out.notRun.length) lines.push({ text: "Not run this time: " + out.notRun.map(name).join(", ") + " (run a full lookup to include them).", cls: "muted" });
    const vouched = results.some((r) => !hiddenCard(r) && badgeKind(r) === "benign");
    if (!out.flagged.length && !out.pending.length && answered < 3 && !vouched) {
      lines.push({ text: "⚠ Thin coverage: \"no detections\" from " + answered + " source" + (answered === 1 ? "" : "s") + " is weak evidence.", cls: "warn" });
    }
    // Sandbox gap: files and URLs are best judged by something that ran them.
    if (type === "hash" || type === "url") {
      const sandboxSeen = results.some((r) => r.evidence && r.evidence.kind === "sandbox" && r.status === "ok");
      const scanned = type === "url" && results.some((r) => r.provider === "urlscan_search" && r.status === "ok" && !/^No prior/i.test(r.summary || ""));
      if (!sandboxSeen && !scanned) {
        const links = results.filter((r) => r.skip_reason === "link_only" && r.open_source_url && /any\.?run|urlscan|hybrid|joe|triage/i.test(r.provider + " " + r.provider_name));
        lines.push({ text: type === "hash" ? "No sandbox has reported on this file." : "No sandbox or scan has seen this URL.", cls: "warn", links: links.slice(0, 3) });
      }
    }
    return { lines, out };
  }

  // Shared hosting: from ASN / owner facts that sources reported for an IP.
  function sharedHosting(results) {
    // A named provider (owner / org facts) is clearer than a usage type, so look for it first.
    const passes = [
      (lab, val) => ["org", "isp", "owner", "as", "as name", "asn org", "organization"].includes(lab) && HOSTING_RE.test(val),
      (lab, val) => lab === "usage" && HOSTING_USAGE_RE.test(val),
    ];
    for (const test of passes) {
      for (const r of results) {
        if (hiddenCard(r)) continue;
        for (const f of r.facts || []) {
          const val = String(f.value || "");
          if (test(String(f.label || "").toLowerCase(), val)) return { what: val, label: f.label, src: r.provider_name || r.provider };
        }
      }
    }
    return null;
  }

  // Domain registration and certificate history age, each attributed to its source.
  function daysSince(dateText) {
    const t = Date.parse(String(dateText || "").slice(0, 10) + "T00:00:00Z");
    return isNaN(t) ? null : Math.max(0, Math.floor((Date.now() - t) / 86400000));
  }
  function ageWords(d) {
    if (d === null) return "";
    if (d < 1) return "today";
    if (d < 60) return d + " day" + (d === 1 ? "" : "s") + " ago";
    if (d < 730) return Math.floor(d / 30) + " months ago";
    return Math.floor(d / 365) + " years ago";
  }
  function ageHint(date) {
    const d = daysSince(date);
    const warn = d !== null && d < 30;
    return el("span", { class: "age-hint" + (warn ? " warn" : ""), title: "Domain registration date from RDAP" }, (warn ? "⚠ newly registered " : "registered ") + ageWords(d) + " · RDAP");
  }
  function ageSignals(results) {
    const out = [];
    const fact = (r, label) => ((r && r.facts) || []).find((f) => String(f.label) === label);
    const rd = (results || []).find((r) => r.provider === "rdap" && fact(r, "Domain age"));
    const reg = rd && fact(rd, "Registered");
    if (reg) {
      const d = daysSince(reg.value);
      out.push({ days: d, warn: d !== null && d < 30, young: d !== null && d < 180, text: (d !== null && d < 30 ? "Newly registered: " : "Domain registered ") + ageWords(d) + " (" + reg.value + ")", src: rd.provider_name || "RDAP" });
    }
    const ct = (results || []).find((r) => r.provider === "crtsh" && fact(r, "First certificate"));
    const first = ct && fact(ct, "First certificate");
    if (first) {
      const d = daysSince(first.value);
      out.push({ days: d, warn: d !== null && d < 30, young: false, text: "First certificate " + ageWords(d) + " (" + first.value + ")", src: ct.provider_name || "crt.sh" });
    }
    return out;
  }

  function renderSummaryPanel(results) {
    const host = $("#summary-panel");
    if (!host) return;
    const vis = (results || []).filter((r) => !hiddenCard(r));
    if (!vis.length) {
      host.classList.add("hidden");
      return;
    }
    const wasFlipped = host.classList.contains("flipped");
    host.classList.remove("hidden");
    host.innerHTML = "";
    host.classList.add("is-flip");
    host.removeAttribute("tabindex");
    host.removeAttribute("title");
    host.onclick = null;
    host.onkeydown = null;
    const stance = decisionStance(vis);
    host.classList.remove("malicious", "suspicious", "benign", "info");
    host.classList.add(stance.cls);
    const inner = el("div", { class: "card-inner" });
    const front = el("div", { class: "card-face front" });
    const head = el("div", { class: "sum-head" });
    head.appendChild(el("p", { class: "sum-kicker", text: "Decision" }));
    const acts = el("div", { class: "sum-actions" });
    acts.appendChild(explainBtn("Explain this decision with AI", flipSum));
    acts.appendChild(iconBtn("Copy summary", ICO.copy, () => copyLocalSummary(vis)));
    head.appendChild(acts);
    front.appendChild(head);
    front.appendChild(el("h2", { text: stance.title }));
    front.appendChild(el("p", { class: "sum-why", text: stance.why }));
    insightSection(front, focusResults());
    const ours = isItOurs(focusResults());
    if (ours) {
      const line = el("p", { class: "sum-ours ours-" + ours.cls }, el("span", { class: "k", text: "Is it ours" + multiFocusLabel() + "? " }), el("strong", { text: ours.answer }));
      if (ours.detail) line.appendChild(document.createTextNode(" — " + ours.detail));
      if (ours.src) line.appendChild(el("span", { class: "sum-src", text: " · " + ours.src }));
      if (ours.add) line.appendChild(el("a", { href: "/maintain#known-good", class: "cov-link", text: " · Manage lists →" }));
      front.appendChild(line);
    }
    const ages = ageSignals(vis);
    if (ages.length) {
      const box = el("div", { class: "sum-age" });
      ages.forEach((g) =>
        box.appendChild(
          el("p", { class: "sum-age-row" + (g.warn ? " warn" : g.young ? " young" : "") }, g.warn ? el("span", { "aria-hidden": "true", text: "⚠ " }) : null, el("strong", { text: g.text }), el("span", { class: "sum-src", text: " — " + g.src }))
        )
      );
      front.appendChild(box);
    }
    const hits = vis.filter((r) => badgeKind(r) === "malicious" || badgeKind(r) === "suspicious");
    hits.sort((a, b) => (badgeKind(a) === "malicious" ? 0 : 1) - (badgeKind(b) === "malicious" ? 0 : 1) || (isWeakOrOld(a) ? 1 : 0) - (isWeakOrOld(b) ? 1 : 0));
    if (hits.length) {
      front.appendChild(el("div", { class: "section-label", text: "Why" }));
      const box = el("div", { class: "ev-list" });
      hits.slice(0, 6).forEach((r) => box.appendChild(evidenceRow(r)));
      if (hits.length > 6) box.appendChild(el("p", { class: "hint", text: "+" + (hits.length - 6) + " more on the source cards" }));
      front.appendChild(box);
    }
    const focus = focusResults();
    const dis = disagreement(focus);
    const hosting = sharedHosting(focus);
    if (dis || hosting) {
      front.appendChild(el("div", { class: "section-label", text: "Weigh" + multiFocusLabel() }));
      if (dis) {
        front.appendChild(el("p", { class: "sum-note" }, el("strong", { text: "Sources disagree. " }), dis.text));
        if (dis.allWeak) front.appendChild(el("p", { class: "sum-note warn", text: "⚠ Every hit is weak or old. Check before blocking." }));
      }
      if (hosting) {
        front.appendChild(
          el("p", { class: "sum-note" }, el("strong", { text: "Shared hosting: " }), hosting.what + " (" + hosting.label + ", " + hosting.src + "). A hit on this IP may be about another site behind it.")
        );
      }
    }
    const agreed = Array.from(consensusTags(vis));
    if (agreed.length) {
      front.appendChild(el("div", { class: "section-label", text: "Agreement" }));
      const wrap = el("div", { class: "tags" });
      agreed.slice(0, 8).forEach((t) => wrap.appendChild(el("span", { class: "tag consensus", text: t })));
      front.appendChild(wrap);
    }
    const fi = focusIndicator();
    const cov = coverage(focus, fi ? fi.type : "");
    if (cov) {
      front.appendChild(el("div", { class: "section-label", text: "Coverage" + multiFocusLabel() }));
      cov.lines.forEach((l) => {
        const p = el("p", { class: "sum-note cov" + (l.cls ? " " + l.cls : "") }, l.text);
        if (l.link) p.appendChild(el("a", { href: l.link.href, class: "cov-link", text: " " + l.link.text + " →" }));
        (l.links || []).forEach((r, i) => {
          p.appendChild(document.createTextNode(i ? ", " : " Try "));
          p.appendChild(el("a", { href: r.open_source_url, target: "_blank", rel: "noopener noreferrer", text: r.provider_name || r.provider }));
        });
        front.appendChild(p);
      });
    }
    const kf = keyFacts(vis);
    if (kf.length) {
      front.appendChild(el("div", { class: "section-label", text: "Context" }));
      const ul = el("ul", { class: "facts" });
      kf.forEach((f) => {
        const li = el("li");
        li.appendChild(el("span", { class: "k", text: f.label }));
        li.appendChild(el("span", { class: "v", text: f.value }));
        ul.appendChild(li);
      });
      front.appendChild(ul);
    }
    const back = el("div", { class: "card-face back" });
    const bhead = el("div", { class: "sum-head" });
    bhead.appendChild(el("p", { class: "sum-kicker", text: "✦ " + aiLabel() + " on this decision" }));
    const slot = el("div", { class: "ai-explain", text: "Flip to explain this summary." });
    bhead.appendChild(iconBtn("Copy explanation", ICO.copy, () => writeClip(slot.textContent || "")));
    back.appendChild(bhead);
    back.appendChild(slot);
    const bact = el("div", { class: "back-actions" });
    const backBtn = el("button", { type: "button", class: "btn btn-sm", text: "← Back to decision" });
    backBtn.addEventListener("click", flipSum);
    const again = el("button", { type: "button", class: "btn btn-sm btn-ghost", text: "Ask again" });
    again.addEventListener("click", (ev) => {
      ev.stopPropagation();
      delete state.aiCache.summary;
      delete state.aiPending.summary;
      loadSummaryExplain(slot, true);
    });
    bact.appendChild(backBtn);
    bact.appendChild(again);
    back.appendChild(bact);
    back.appendChild(el("p", { class: "back-hint", text: "AI output is untrusted. Each claim should trace back to a source card." }));
    inner.appendChild(front);
    inner.appendChild(back);
    host.appendChild(inner);
    if (wasFlipped) {
      host.classList.add("flipped");
      if (state.aiCache.summary) slot.textContent = state.aiCache.summary;
      else if (state.aiPending.summary) slot.textContent = "Asking " + aiLabel() + "…";
      else loadSummaryExplain(slot, false);
    }
    function flipSum(ev) {
      if (ev) ev.stopPropagation();
      host.classList.toggle("flipped");
      if (host.classList.contains("flipped")) loadSummaryExplain(slot, false);
    }
  }

  async function loadSummaryExplain(slot, force) {
    if (!slot) return;
    if (!force && state.aiCache.summary) {
      slot.textContent = state.aiCache.summary;
      return;
    }
    if (state.aiPending.summary) {
      slot.textContent = "Asking " + aiLabel() + "…";
      return;
    }
    state.aiPending.summary = true;
    slot.textContent = "Asking " + aiLabel() + "…";
    const ids = (state.lookups || []).map((l) => l.lookup_id);
    if (!ids.length && state.current) ids.push(state.current);
    try {
      const d = await api("/api/ai/explain-summary", { method: "POST", json: { lookup_ids: ids } });
      state.aiCache.summary = d.text;
    } catch (e) {
      state.aiCache.summary = e.message + " — open the AI tab to set the model and key.";
    } finally {
      delete state.aiPending.summary;
      const live = document.querySelector("#summary-panel .ai-explain");
      if (live && state.aiCache.summary) live.textContent = state.aiCache.summary;
    }
  }

  function allResults() {
    const ids = (state.lookups || []).map((l) => l.lookup_id);
    if (!ids.length && state.current) ids.push(state.current);
    const all = [];
    ids.forEach((id) => (state.results[id] || []).forEach((r) => all.push(r)));
    return all;
  }

  function setRollup(s, results) {
    const box = $("#rollup");
    if (!box) return;
    box.classList.remove("hidden");
    const vis = (results && results.length ? results : allResults()) || [];
    const counts = {
      malicious: s.malicious || 0,
      suspicious: s.suspicious || 0,
      benign: s.benign || 0,
      clean: 0,
      info: s.info || 0,
      notfound: s.not_found || 0,
      error: s.errors || 0,
      link: s.link_only || 0,
    };
    if (vis.length) {
      counts.malicious = vis.filter((r) => badgeKind(r) === "malicious").length;
      counts.suspicious = vis.filter((r) => badgeKind(r) === "suspicious").length;
      counts.benign = vis.filter((r) => badgeKind(r) === "benign").length;
      counts.clean = vis.filter((r) => badgeKind(r) === "clean").length;
      counts.info = vis.filter((r) => badgeKind(r) === "info").length;
      counts.notfound = vis.filter((r) => badgeKind(r) === "notfound").length;
      counts.error = vis.filter((r) => badgeKind(r) === "error" || r.status === "rate_limited" || badgeKind(r) === "throttled" || badgeKind(r) === "queued").length;
      counts.link = vis.filter((r) => badgeKind(r) === "link" || r.skip_reason === "link_only").length;
    }
    box.innerHTML = "";
    const queried = vis.filter((r) => r.skip_reason !== "link_only" && !hiddenCard(r)).length;
    const total = vis.length || queried || 1;
    const allBtn = el("button", {
      type: "button",
      class: "stat filter-pill" + (state.filter === "all" ? " on" : ""),
      "data-filter": "all",
    });
    allBtn.appendChild(el("div", { class: "n", text: queried + "/" + total }));
    allBtn.appendChild(el("div", { class: "l", text: "Sources" }));
    allBtn.addEventListener("click", () => {
      state.filter = "all";
      paintPills();
      applyFilters();
    });
    box.appendChild(allBtn);
    [
      ["malicious", "Malicious", counts.malicious],
      ["suspicious", "Suspicious", counts.suspicious],
      ["benign", "Benign", counts.benign],
      ["clean", "No detections", counts.clean],
      ["info", "Info", counts.info],
      ["link", "Link-only", counts.link],
      ["notfound", "Not found", counts.notfound],
      ["error", "Throttled / error", counts.error],
    ].forEach(([k, label, n]) => {
      if (!n) return;
      const b = el("button", {
        type: "button",
        class: "stat " + k + " filter-pill" + (state.filter === k ? " on" : ""),
        "data-filter": k,
      });
      const mark = (BADGE[k === "error" ? "error" : k] || {}).mark;
      if (mark) b.appendChild(el("span", { class: "mk", "aria-hidden": "true", text: mark }));
      b.appendChild(el("div", { class: "n", text: String(n) }));
      b.appendChild(el("div", { class: "l", text: label }));
      b.addEventListener("click", () => {
        state.filter = state.filter === k ? "all" : k;
        paintPills();
        applyFilters();
      });
      box.appendChild(b);
    });
    function paintPills() {
      $$(".filter-pill", box).forEach((p) => {
        p.classList.toggle("on", p.getAttribute("data-filter") === state.filter);
      });
    }
    const cov = $("#coverage");
    if (cov) {
      const parts = [];
      parts.push(queried + " of " + total + " sources on screen");
      if (counts.link) parts.push(counts.link + " link-only always listed");
      const disagree = !!(s.disagreement && ((s.malicious || counts.malicious) && (s.benign || counts.benign)));
      if (disagree) parts.push("Sources disagree");
      if (s.consensus && s.consensus.length) parts.push("Agreement: " + s.consensus.join("; "));
      if (s.context_flags && s.context_flags.length) {
        const flags = s.context_flags.filter((f) => !/disagree/i.test(f));
        if (flags.length) parts.push(flags.join("; "));
      }
      cov.textContent = parts.join(" · ");
    }
    const qline = $("#quota-line");
    if (qline && vis.length) {
      const bits = [];
      vis.forEach((r) => {
        if (!r.quota) return;
        Object.keys(r.quota).forEach((w) => {
          const q = r.quota[w];
          if (q && q.limit) bits.push(r.provider_name + " " + w + " " + q.used + "/" + q.limit);
        });
      });
      if (bits.length) {
        qline.textContent = "Quota: " + bits.slice(0, 4).join(" · ");
        qline.classList.remove("hidden");
      }
    }
    $("#toolbar") && $("#toolbar").classList.remove("hidden");
    $("#analyst") && $("#analyst").classList.remove("hidden");
  }

  // Placeholder that reserves a card's space until its source answers (no layout shift).
  function pendingCard(p) {
    const card = el("article", { class: "card is-pending", "data-provider": p.id, "data-kind": "pending", "aria-busy": "true" });
    const face = el("div", { class: "card-face front" });
    face.appendChild(
      el("div", { class: "card-head" }, el("h3", { text: p.name || p.id }), el("span", { class: "verdict pending", text: "… Querying" }))
    );
    ["w80", "w60", "w40"].forEach((w) => face.appendChild(el("span", { class: "pending-line " + w })));
    card.appendChild(el("div", { class: "card-inner" }, face));
    return card;
  }

  function clearPending(grid, provider) {
    if (!grid) return;
    const sel = ".is-pending" + (provider ? '[data-provider="' + provider + '"]' : "");
    $$(sel, grid).forEach((n) => n.remove());
  }

  function notifyStream(stateName, lookupId) {
    document.dispatchEvent(new CustomEvent("osint:stream", { detail: { state: stateName, lookupId: lookupId } }));
  }

  function attachStream(lookupId, mount) {
    const es = new EventSource("/api/lookups/" + lookupId + "/stream");
    const grid = mount || $("#cards");
    state.results[lookupId] = state.results[lookupId] || [];
    let finished = false;
    es.addEventListener("lookup_started", (ev) => {
      const d = JSON.parse(ev.data);
      const line = $("#ioc-line");
      if (line) {
        const n = (state.lookups || []).length;
        if (n > 1) {
          line.textContent = n + " indicators running";
        } else {
          line.textContent = (d.indicator.type || "") + "  " + defang(d.indicator.value);
        }
        line.classList.remove("hidden");
      }
      $("#empty-state") && $("#empty-state").classList.add("hidden");
      $("#recent-chips") && $("#recent-chips").classList.add("hidden");
      $("#live") && $("#live").classList.remove("hidden");
      if (grid && !grid.dataset.ready) {
        grid.innerHTML = "";
        grid.dataset.ready = "1";
      }
      if (grid && Array.isArray(d.providers)) {
        d.providers
          .filter((p) => p.mode !== "link_only" && p.auto_query !== false)
          .forEach((p) => {
            if (!grid.querySelector('[data-provider="' + p.id + '"]')) grid.appendChild(pendingCard(p));
          });
      }
    });
    function onResult(d) {
      const list = state.results[lookupId] || (state.results[lookupId] = []);
      const idx = list.findIndex((x) => x.provider === d.provider);
      if (idx >= 0) list[idx] = d;
      else list.push(d);
      if (grid && hiddenCard(d)) clearPending(grid, d.provider);
      if (grid && !hiddenCard(d)) {
        const existing = grid.querySelector('[data-provider="' + d.provider + '"]');
        const node = renderCard(d, lookupId);
        if (state.filter !== "all" && node.getAttribute("data-kind") !== state.filter) node.classList.add("filtered-out");
        if (existing) existing.replaceWith(node);
        else {
          // reputation/sandbox before facts
          const tier = d.tier || "reputation";
          if (tier === "facts" || tier === "identity") grid.appendChild(node);
          else {
            const factsFirst = grid.querySelector('[data-kind="info"],[data-kind="clean"]');
            if (factsFirst) grid.insertBefore(node, factsFirst);
            else grid.appendChild(node);
          }
        }
      }
      renderPivots(list, lookupId);
      if (!state.focusLookup || lookupId === state.focusLookup) renderLinks(list);
      renderSummaryPanel(allResults());
      applyConsensus(allResults());
      setRollup({}, allResults());
      applyFilters();
      paintBulkRollup();
      refreshQuota();
    }
    es.addEventListener("provider_result", (ev) => onResult(JSON.parse(ev.data)));
    // Results live in SQLite, so a stream that is gone (restart, buffer freed) can still be painted.
    async function hydrate() {
      try {
        const b = await api("/api/lookups/" + lookupId);
        (b.results || []).forEach(onResult);
      } catch (e) {
        toast("Could not load results: " + e.message);
      }
    }
    es.addEventListener("open", () => notifyStream("open", lookupId));
    es.onerror = () => {
      if (finished) return;
      if (es.readyState === EventSource.CLOSED) {
        notifyStream("failed", lookupId);
        clearPending(grid);
        hydrate();
      } else {
        notifyStream("reconnecting", lookupId);
      }
    };
    es.addEventListener("summary", (ev) => {
      const s = JSON.parse(ev.data);
      setRollup(s, allResults());
    });
    es.addEventListener("child_started", (ev) => {
      const d = JSON.parse(ev.data);
      const parentSec = grid && grid.closest ? grid.closest(".case-section") : null;
      const holder = parentSec || $("#child");
      if (!holder) return;
      holder.classList.remove("hidden");
      let childHost = holder.querySelector(".child-block");
      if (!childHost) {
        childHost = el("div", { class: "child-block" });
        holder.appendChild(childHost);
      }
      childHost.classList.remove("hidden");
      childHost.innerHTML = "";
      const chead = el("div", { class: "child-head" });
      chead.appendChild(el("span", { class: "child-arrow", "aria-hidden": "true", text: "↳" }));
      chead.appendChild(el("span", { class: "case-type", "data-type": d.type || "domain", text: d.type || "domain" }));
      chead.appendChild(el("span", { class: "ioc-line", text: defang(d.value) }));
      chead.appendChild(el("span", { class: "child-note", text: "Host / domain lookup (auto)" }));
      childHost.appendChild(chead);
      const childGrid = el("div", { class: "grid" });
      childHost.appendChild(childGrid);
      attachStream(d.lookup_id, childGrid);
    });
    es.addEventListener("done", () => {
      finished = true;
      es.close();
      clearPending(grid);
      state.finishedLookups = state.finishedLookups || new Set();
      state.finishedLookups.add(lookupId);
      if (lookupId === state.focusLookup) suggestionFocusChanged(lookupId, true);
      notifyStream("open", lookupId);
      if (!(state.results[lookupId] || []).length) hydrate();
    });
    return es;
  }

  function renderExtracted(lookups) {
    const host = $("#extracted");
    const tray = $("#ioc-tray");
    const bar = $("#type-bar");
    if (!host || !tray || !bar) return;
    if (!lookups || lookups.length < 2) {
      host.classList.add("hidden");
      return;
    }
    host.classList.remove("hidden");
    const counts = {};
    lookups.forEach((l) => {
      counts[l.type] = (counts[l.type] || 0) + 1;
    });
    bar.innerHTML = "";
    const types = ["all", "ip", "domain", "url", "hash", "email"];
    types.forEach((t) => {
      const n = t === "all" ? lookups.length : counts[t] || 0;
      if (t !== "all" && !n) return;
      const b = el("button", {
        type: "button",
        class: "type-pill" + (state.typeFilter === t ? " on" : ""),
        "data-type": t,
        role: "tab",
        "aria-selected": state.typeFilter === t ? "true" : "false",
      });
      b.appendChild(document.createTextNode(t === "all" ? "All" : t));
      b.appendChild(el("span", { class: "n", text: String(n) }));
      b.addEventListener("click", () => {
        state.typeFilter = t;
        $$(".type-pill", bar).forEach((p) => {
          const on = p.getAttribute("data-type") === t;
          p.classList.toggle("on", on);
          p.setAttribute("aria-selected", on ? "true" : "false");
        });
        applyFilters();
        const first = $(".case-section" + (t === "all" ? "" : '[data-type="' + t + '"]') + ":not(.filtered-out)");
        if (first) first.scrollIntoView({ behavior: "smooth", block: "start" });
      });
      bar.appendChild(b);
    });
    tray.innerHTML = "";
    lookups.forEach((lu) => {
      const b = el("div", {
        class: "ioc-chip" + (state.focusLookup === lu.lookup_id ? " on" : ""),
        "data-type": lu.type,
        "data-lookup": lu.lookup_id,
        role: "button",
        tabindex: "0",
      });
      b.appendChild(el("span", { class: "t", text: lu.type + (lu.origin === "ai" ? " · AI" : "") }));
      b.appendChild(el("span", { class: "v", text: defang(lu.value) }));
      b.appendChild(iconBtn("Copy " + lu.type, ICO.copy, () => writeClip(defang(lu.value))));
      b.addEventListener("click", () => focusLookup(lu));
      b.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          focusLookup(lu);
        }
      });
      tray.appendChild(b);
    });
  }

  function focusLookup(lu) {
    state.current = lu.lookup_id;
    state.focusLookup = lu.lookup_id;
    suggestionFocusChanged(lu.lookup_id, !!(state.finishedLookups && state.finishedLookups.has(lu.lookup_id)));
    $$(".ioc-chip").forEach((c) => c.classList.toggle("on", c.getAttribute("data-lookup") === lu.lookup_id));
    const focus = $("#analyst-focus");
    if (focus) focus.textContent = lu.type + "  " + defang(lu.value);
    const sec = document.getElementById("sec-" + lu.lookup_id);
    if (sec) sec.scrollIntoView({ behavior: "smooth", block: "start" });
    renderLinks(state.results[lu.lookup_id] || []);
    state.indicatorId = null;
    renderSeen(null);
    let ready;
    state.focusReady = new Promise((res) => (ready = res));
    const load = (tries) =>
      fetch("/api/lookups/" + lu.lookup_id, { credentials: "same-origin" })
        .then((r) => r.json())
        .then((b) => {
          if (state.focusLookup !== lu.lookup_id) return; // the analyst moved on
          if (!b.indicator) {
            if (tries > 0) setTimeout(() => load(tries - 1), 600); // lookup row not written yet
            return;
          }
          state.indicatorId = b.indicator.id;
          ready();
          renderAnalyst(b.analyst, b.analyst_history);
          renderOrg(b.tags, b.cases);
          renderSeen(b.seen);
          rememberTriage(lu.lookup_id, b.indicator.id, b.analyst);
          if (b.results && b.results.length) {
            state.results[lu.lookup_id] = b.results;
            renderLinks(b.results);
          }
        })
        .catch(() => {});
    load(8);
  }

  // ---- Fast triage: seen-before banner, verdict keys, auto-advance ----
  const VERDICT_KEYS = { e: "escalated", f: "false_positive", b: "benign", m: "monitoring" };
  const VERDICT_TEXT = { escalated: "Escalated", false_positive: "False positive", benign: "Benign", monitoring: "Monitoring" };

  function renderSeen(seen) {
    const box = $("#seen-before");
    if (!box) return;
    box.textContent = "";
    box.className = "seen-before hidden";
    if (!seen || !Object.keys(seen).length) return;
    box.classList.remove("hidden");
    if (seen.new) {
      box.classList.add("is-new");
      box.appendChild(el("strong", { text: "First time seen." }));
      box.appendChild(document.createTextNode(" This desk has no earlier lookups, verdicts, cases or tags for it."));
      return;
    }
    const kg = seen.known_good;
    if (kg) {
      box.classList.add("v-benign");
      box.appendChild(el("strong", { text: "Known good for us." }));
      box.appendChild(document.createTextNode(" On your list as " + defang(kg.value) + (kg.kind === "domain" ? " (and subdomains)" : "") + (kg.note ? " — " + kg.note : "") + "."));
      if (!seen.prior_verdict && !seen.earlier_lookups && !(seen.cases || []).length) return;
      box.appendChild(document.createTextNode(" "));
    }
    box.appendChild(el("strong", { text: "Seen before." }));
    const p = seen.prior_verdict;
    if (p) {
      box.classList.add("v-" + p.verdict);
      const t = relTime(p.created_at);
      box.appendChild(document.createTextNode(" You marked it "));
      box.appendChild(el("span", { class: "seen-verdict", text: VERDICT_TEXT[p.verdict] || p.verdict }));
      box.appendChild(document.createTextNode((t.label ? " " + t.label : "") + (p.note ? " — “" + p.note + "”" : "") + "."));
    }
    if (seen.earlier_lookups) {
      const first = relTime(seen.first_seen);
      box.appendChild(document.createTextNode(" Looked up " + seen.earlier_lookups + " time" + (seen.earlier_lookups === 1 ? "" : "s") + " before" + (first.label ? ", first " + first.label : "") + "."));
    }
    if (seen.cases && seen.cases.length) {
      box.appendChild(document.createTextNode(" In case "));
      seen.cases.forEach((c, i) => {
        if (i) box.appendChild(document.createTextNode(", "));
        box.appendChild(el("a", { href: "/cases/" + c.id, text: c.title + (c.status === "closed" ? " (closed)" : "") }));
      });
      box.appendChild(document.createTextNode("."));
    }
    (seen.tags || []).forEach((t) => box.append(" ", el("span", { class: "tag-chip", text: "#" + t })));
  }

  function rememberTriage(lookupId, indicatorId, verdict) {
    state.triage = state.triage || {};
    state.triage[lookupId] = { indicator_id: indicatorId, verdict: verdict || null };
    paintChipVerdict(lookupId);
  }

  function paintChipVerdict(lookupId) {
    const chip = document.querySelector('.ioc-chip[data-lookup="' + lookupId + '"]');
    const t = state.triage && state.triage[lookupId];
    if (!chip || !t) return;
    let mark = chip.querySelector(".chip-verdict");
    const v = t.verdict && t.verdict.verdict;
    if (!v) {
      if (mark) mark.remove();
      chip.removeAttribute("data-verdict");
      return;
    }
    if (!mark) {
      mark = el("span", { class: "chip-verdict" });
      chip.insertBefore(mark, chip.querySelector(".icon-btn"));
    }
    chip.setAttribute("data-verdict", v);
    mark.textContent = "✓ " + (VERDICT_TEXT[v] || v);
  }

  async function loadTriage(lookups, tries) {
    const ids = (lookups || []).map((l) => l.lookup_id);
    if (!ids.length) return;
    try {
      const d = await api("/api/triage?lookups=" + encodeURIComponent(ids.join(",")));
      const got = d.lookups || {};
      Object.keys(got).forEach((id) => rememberTriage(id, got[id].indicator_id, got[id].verdict));
      const missing = (lookups || []).filter((l) => !got[l.lookup_id]);
      if (missing.length && tries > 0) setTimeout(() => loadTriage(missing, tries - 1), 800);
    } catch (e) {
      /* chips simply show no marks */
    }
  }

  function visibleChips() {
    return $$(".ioc-chip").filter((c) => !c.classList.contains("filtered-out") && c.offsetParent !== null);
  }

  function moveFocus(step) {
    const chips = visibleChips();
    if (!chips.length) return;
    const i = chips.findIndex((c) => c.getAttribute("data-lookup") === state.focusLookup);
    const next = chips[(i + step + chips.length) % chips.length];
    const lu = (state.lookups || []).find((l) => l.lookup_id === next.getAttribute("data-lookup"));
    if (lu) {
      focusLookup(lu);
      next.focus({ preventScroll: true });
    }
  }

  // Keys pressed in quick succession are queued, and each waits for the focused IOC to load,
  // so a fast analyst never loses a keypress.
  function queueTriage(verdict) {
    state.triageChain = (state.triageChain || Promise.resolve()).then(() => triageKey(verdict)).catch((e) => toast(e.message));
  }

  async function triageKey(verdict) {
    if (!state.indicatorId && state.focusReady) {
      await Promise.race([state.focusReady, new Promise((res) => setTimeout(res, 8000))]);
    }
    if (!state.indicatorId) {
      toast("Wait for the lookup to start");
      return;
    }
    const lookupId = state.focusLookup;
    await saveVerdict(verdict, true);
    const t = (state.triage = state.triage || {});
    t[lookupId] = Object.assign({}, t[lookupId], { verdict: { verdict: verdict } });
    paintChipVerdict(lookupId);
    const chips = visibleChips();
    if (chips.length < 2) {
      toast(VERDICT_TEXT[verdict] + " saved");
      return;
    }
    const i = chips.findIndex((c) => c.getAttribute("data-lookup") === lookupId);
    const order = chips.slice(i + 1).concat(chips.slice(0, i));
    const next = order.find((c) => !(t[c.getAttribute("data-lookup")] || {}).verdict);
    if (!next) {
      toast(VERDICT_TEXT[verdict] + " saved · all " + chips.length + " indicators triaged");
      return;
    }
    const lu = (state.lookups || []).find((l) => l.lookup_id === next.getAttribute("data-lookup"));
    toast(VERDICT_TEXT[verdict] + " saved · next: " + defang(lu.value));
    focusLookup(lu);
    next.focus({ preventScroll: true });
  }

  function renderHunt(pack) {
    state.hunt = pack || null;
    const host = $("#hunt-panel");
    if (host) host.classList.add("hidden");
  }

  function renderCaseBoard(lookups) {
    const board = $("#case-board");
    if (!board) return;
    board.innerHTML = "";
    lookups.forEach((lu) => {
      const sec = el("section", {
        class: "case-section",
        id: "sec-" + lu.lookup_id,
        "data-lookup": lu.lookup_id,
        "data-type": lu.type,
      });
      const head = el("div", { class: "case-head" });
      const line = el("button", { type: "button", class: "ioc-line case-jump", "aria-label": lu.type + " " + defang(lu.value) });
      line.appendChild(el("span", { class: "case-type", "data-type": lu.type, text: lu.type }));
      line.appendChild(el("span", { class: "v", text: defang(lu.value) }));
      line.addEventListener("click", () => focusLookup(lu));
      head.appendChild(line);
      head.appendChild(iconBtn("Copy", ICO.copy, () => writeClip(defang(lu.value))));
      if (lookups.length === 1) head.classList.add("hidden");
      sec.appendChild(head);
      const grid = el("div", { class: "grid" });
      sec.appendChild(grid);
      board.appendChild(sec);
      attachStream(lu.lookup_id, grid);
    });
  }

  // ---- Phishing email (.eml) ----
  function bufferToBase64(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(bin);
  }

  async function analyseEmail(file) {
    if (!file) return;
    if (file.size > 10 * 1024 * 1024) return toast("That email is larger than 10 MB.");
    toast("Reading " + file.name + "…");
    let parsed;
    try {
      parsed = await api("/api/eml", { method: "POST", json: { filename: file.name, data: bufferToBase64(await file.arrayBuffer()) } });
    } catch (e) {
      return toast(e.message);
    }
    if (!parsed.indicators.length) {
      state.email = parsed;
      renderEmail(parsed);
      return toast("No indicators found in that email.");
    }
    const text = parsed.indicators.map((i) => i.value).join("\n");
    const input = $("#ioc");
    if (input) input.value = text;
    await submitLookup({ text: text, email: parsed });
  }

  function renderEmail(parsed) {
    const box = $("#eml-panel");
    if (!box) return;
    box.textContent = "";
    if (!parsed) {
      box.classList.add("hidden");
      return;
    }
    box.classList.remove("hidden");
    $("#live") && $("#live").classList.remove("hidden");
    $("#empty-state") && $("#empty-state").classList.add("hidden");
    const head = el("div", { class: "eml-head" }, el("span", { class: "section-label", text: "Email" }), el("h2", { text: parsed.subject || "(no subject)" }));
    const mk = el("button", { type: "button", class: "btn btn-sm", text: "Create case from this email" });
    mk.addEventListener("click", () => emailCase(parsed));
    head.appendChild(mk);
    box.appendChild(head);
    const facts = el("dl", { class: "eml-facts" });
    const fact = (k, v) => {
      if (!v) return;
      facts.appendChild(el("dt", { text: k }));
      facts.appendChild(typeof v === "string" ? el("dd", { text: v }) : el("dd", {}, v));
    };
    fact("Date", parsed.date);
    const fromDom = ((parsed.addresses.find((a) => a.header === "From") || {}).address || "").split("@")[1] || "";
    parsed.addresses.forEach((a) => {
      const dom = a.address.split("@")[1] || "";
      const dd = el("span", {}, (a.display ? a.display + " " : "") + "<" + defang(a.address) + ">");
      if (a.header !== "From" && fromDom && dom !== fromDom) dd.appendChild(el("span", { class: "eml-note", text: " differs from the From domain" }));
      fact(a.header, dd);
    });
    const auth = parsed.auth || {};
    if (Object.keys(auth).length) {
      const row = el("span", { class: "eml-auth" });
      ["spf", "dkim", "dmarc", "arc"].forEach((m) => {
        if (!auth[m]) return;
        const r = auth[m];
        const kind = r === "pass" ? "pass" : ["fail", "softfail", "permerror", "temperror"].includes(r) ? "fail" : "neutral";
        const mark = kind === "pass" ? "✓ " : kind === "fail" ? "✗ " : "– ";
        row.appendChild(el("span", { class: "eml-chip " + kind }, mark + m.toUpperCase() + " " + r));
      });
      fact("Authentication", row);
    } else fact("Authentication", "No Authentication-Results header");
    if (parsed.attachments.length) {
      const list = el("span", { class: "eml-att" });
      parsed.attachments.forEach((a) =>
        list.appendChild(el("span", { class: "eml-att-row" }, el("strong", { text: a.filename }), " " + a.content_type + " · " + Math.max(1, Math.round(a.size / 1024)) + " KB · sha256 " + a.sha256.slice(0, 16) + "…"))
      );
      fact("Attachments", list);
    }
    if ((parsed.ipv6_in_headers || []).length) fact("IPv6 in headers", parsed.ipv6_in_headers.join(", ") + " (listed, not looked up)");
    box.appendChild(facts);
    const iocs = el("ul", { class: "eml-iocs" });
    parsed.indicators.forEach((i) => {
      const lu = (state.lookups || []).find((l) => l.value === i.value);
      const v = lu ? el("button", { type: "button", class: "linklike", text: defang(i.value) }) : el("span", { text: defang(i.value) });
      if (lu) v.addEventListener("click", () => focusLookup(lu));
      iocs.appendChild(el("li", {}, el("span", { class: "type-label t-" + i.type, "data-type": i.type, text: i.type }), " ", v, el("span", { class: "eml-label", text: " — " + i.labels.join(", ") + (i.detail ? " (" + i.detail + ")" : "") })));
    });
    box.appendChild(el("details", { class: "eml-details", open: parsed.indicators.length <= 12 }, el("summary", { text: parsed.indicators.length + " indicators and where each came from" }), iocs));
  }

  async function emailCase(parsed) {
    const title = (window.prompt("Title for the new case", "Phish: " + (parsed.subject || "(no subject)").slice(0, 100)) || "").trim();
    if (!title) return;
    const auth = parsed.auth || {};
    const notes = [
      "Email: " + (parsed.subject || "(no subject)"),
      "Date: " + (parsed.date || "?"),
    ]
      .concat(parsed.addresses.map((a) => a.header + ": " + defang(a.address)))
      .concat(Object.keys(auth).length ? ["Authentication: " + Object.keys(auth).map((k) => k.toUpperCase() + " " + auth[k]).join(", ")] : [])
      .concat(parsed.attachments.map((a) => "Attachment: " + a.filename + " (" + a.content_type + ") sha256 " + a.sha256))
      .join("\n");
    try {
      const c = await api("/api/cases", { method: "POST", json: { title: title, notes: notes, tags: "phishing", values: parsed.indicators.map((i) => i.value) } });
      toast("Case created with " + c.indicators.length + " indicators");
      setTimeout(() => (location.href = c.url), 600);
    } catch (e) {
      toast(e.message);
    }
  }

  function initEmail() {
    const pick = $("#eml-pick");
    if (!pick) return;
    const file = $("#eml-file");
    pick.addEventListener("click", () => file.click());
    file.addEventListener("change", () => {
      const f = file.files && file.files[0];
      file.value = "";
      analyseEmail(f);
    });
    const form = $("#investigate-form");
    if (form) {
      form.addEventListener("dragover", (e) => {
        if ([...(e.dataTransfer.items || [])].some((i) => i.kind === "file")) e.preventDefault();
      });
      form.addEventListener("drop", (e) => {
        const f = e.dataTransfer.files && e.dataTransfer.files[0];
        if (!f) return;
        e.preventDefault();
        if (/\.eml$/i.test(f.name) || f.type === "message/rfc822") analyseEmail(f);
        else toast("Drop an .eml file, or use Bulk import for CSV and text lists.");
      });
    }
  }

  async function submitLookup(opts) {
    opts = opts || {};
    const input = $("#ioc");
    const text = opts.text != null ? opts.text : input ? input.value : "";
    if (!text || !text.trim()) return;
    state.pasted = text;
    state.typeFilter = "all";
    state.filter = "all";
    if (state.submitting) return;
    state.submitting = true;
    const runBtn = $("#run-btn");
    if (runBtn) runBtn.classList.add("is-busy");
    const payload = { text: text, trigger: opts.trigger || "manual" };
    if (opts.force_full) payload.force_full = true;
    if ($("#use-ai") && $("#use-ai").checked) payload.use_ai = true;
    let data;
    try {
      data = await api("/api/lookups", { method: "POST", json: payload });
    } catch (e) {
      toast("Lookup failed: " + e.message);
      return;
    } finally {
      state.submitting = false;
      if (runBtn) runBtn.classList.remove("is-busy");
    }
    if (!data.lookups || !data.lookups.length) {
      toast("No indicators found");
      return;
    }
    state.lookups = data.lookups;
    state.bulkLookups = data.lookups;
    state.current = data.lookups[0].lookup_id;
    state.focusLookup = state.current;
    state.results = {};
    state.aiCache = {};
    state.aiPending = {};
    state.flippedProviders = {};
    const grid = $("#cards");
    if (grid) {
      grid.innerHTML = "";
      grid.classList.add("hidden");
    }
    ["pivots", "link-only", "child", "ai-out", "hunt-panel"].forEach((id) => {
      const n = document.getElementById(id);
      if (n) n.classList.add("hidden");
    });
    $("#empty-state") && $("#empty-state").classList.add("hidden");
    $("#recent-chips") && $("#recent-chips").classList.add("hidden");
    $("#live") && $("#live").classList.remove("hidden");
    state.triage = {};
    renderExtracted(data.lookups);
    renderCaseBoard(data.lookups);
    renderHunt(data.hunt);
    state.email = opts.email || null;
    renderEmail(state.email);
    focusLookup(data.lookups[0]);
    if (data.lookups.length > 1) loadTriage(data.lookups, 5);
    history.replaceState({}, "", "/lookup/" + state.current);
  }

  async function refreshProvider(lookupId, provider) {
    const data = await api("/api/lookups/" + lookupId + "/refresh", { method: "POST", json: { provider: provider } });
    if (data.lookups && data.lookups[0]) attachStream(data.lookups[0].lookup_id, $("#cards"));
  }

  async function showRaw(id, name) {
    try {
      const d = await api("/api/results/" + id + "/raw");
      const raw = d.raw;
      const text = typeof raw === "string" ? raw : JSON.stringify(raw, null, 2);
      showModal((name || "Source") + " — raw", text || "(empty)");
    } catch (e) {
      toast(e.message);
    }
  }

  async function copyRaw(id) {
    try {
      const d = await api("/api/results/" + id + "/raw");
      const raw = d.raw;
      const text = typeof raw === "string" ? raw : JSON.stringify(raw, null, 2);
      writeClip(text || "");
    } catch (e) {
      toast(e.message);
    }
  }

  async function explainCard(id, provider) {
    const out = $("#ai-out");
    if (out) {
      out.classList.remove("hidden");
      out.textContent = "Asking " + aiLabel() + "…";
    }
    try {
      const d = await api("/api/ai/explain", { method: "POST", json: { result_id: id, provider: provider } });
      if (out) out.textContent = (d.ai && d.ai.label ? d.ai.label + "\n\n" : "") + d.text;
    } catch (e) {
      if (out) out.textContent = e.message;
    }
  }

  function showModal(title, text) {
    let m = document.getElementById("summary-modal");
    if (m) m.remove();
    m = el("div", { id: "summary-modal", class: "modal" });
    const panel = el("div", { class: "modal-panel" });
    panel.appendChild(el("h2", { text: title }));
    const pre = el("pre", { class: "summary-pre" });
    pre.textContent = text;
    panel.appendChild(pre);
    const row = el("div", { class: "composer-actions" });
    const copy = el("button", { class: "btn btn-primary", type: "button", text: "Copy" });
    copy.addEventListener("click", () => writeClip(text));
    const close = el("button", { class: "btn", type: "button", text: "Close" });
    close.addEventListener("click", () => m.remove());
    row.appendChild(copy);
    row.appendChild(close);
    panel.appendChild(row);
    m.appendChild(panel);
    m.addEventListener("click", (ev) => {
      if (ev.target === m) m.remove();
    });
    document.body.appendChild(m);
  }

  async function writeClip(str) {
    try {
      await navigator.clipboard.writeText(str);
      toast("Copied");
    } catch (e) {
      const ta = el("textarea", { class: "sr-only" });
      ta.value = str;
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
        toast("Copied");
      } catch (e2) {
        showModal("Copy", str);
      }
      ta.remove();
    }
  }

  function copyLocalSummary(results) {
    const vis = results && results.length ? results : allResults();
    const tlp = ($("#tlp") && $("#tlp").value) || "CLEAR";
    const stance = decisionStance(vis);
    const lines = ["TLP:" + tlp, "", stance.title, stance.why];
    const hits = vis.filter((r) => badgeKind(r) === "malicious" || badgeKind(r) === "suspicious");
    const deduped = dedupeHits(hits);
    if (deduped.length) {
      lines.push("", "Why");
      deduped.forEach((h) => lines.push("- " + h.names.join(", ") + (h.summary ? " — " + h.summary : "")));
    }
    const kf = keyFacts(vis);
    if (kf.length) {
      lines.push("", "Context");
      kf.forEach((f) => lines.push("- " + f.label + ": " + f.value));
    }
    writeClip(lines.join("\n"));
  }

  function openGraph() {
    const lu = (state.lookups || []).find((l) => l.lookup_id === state.focusLookup) || (state.lookups || [])[0];
    if (!lu) {
      toast("Run a lookup first");
      return;
    }
    window.location.href = "/graph?type=" + encodeURIComponent(lu.type) + "&value=" + encodeURIComponent(lu.value);
  }

  function paintHistory(items) {
    const list = $("#hist-list");
    if (!list) return;
    list.innerHTML = "";
    if (!items || !items.length) {
      list.appendChild(el("div", { class: "empty compact" }, el("p", { text: "No matches." })));
      return;
    }
    items.forEach((it) => {
      const a = el("a", { class: "hist", href: "/?prefill=" + encodeURIComponent(it.value) });
      a.appendChild(el("span", { class: "t t-" + (it.type || ""), text: it.type || "" }));
      const v = el("span", { class: "v", text: defang(it.value || "") });
      (it.tags || []).forEach((t) => v.append(" ", el("span", { class: "tag-chip", text: "#" + t })));
      a.appendChild(v);
      const when = relTime(it.last_seen);
      let meta = (it.lookup_count || 0) + " lookup" + (it.lookup_count === 1 ? "" : "s");
      if (when && when.label) meta += " · " + when.label;
      if (it.analyst && it.analyst.verdict) meta += " · " + String(it.analyst.verdict).replace(/_/g, " ");
      a.appendChild(el("span", { class: "meta", text: meta }));
      list.appendChild(a);
    });
  }

  function initHistory() {
    const q = $("#hist-q");
    const type = $("#hist-type");
    const tagSel = $("#hist-tag");
    if (!q && !type) return;
    const form = $("#hist-form");
    if (form) {
      form.addEventListener("submit", (e) => e.preventDefault());
    }
    let t = 0;
    function go() {
      const qs = new URLSearchParams();
      if (q && q.value.trim()) qs.set("q", q.value.trim());
      if (type && type.value) qs.set("type", type.value);
      if (tagSel && tagSel.value) qs.set("tag", tagSel.value);
      const url = "/api/search" + (qs.toString() ? "?" + qs.toString() : "");
      api(url)
        .then((d) => paintHistory(d.items || []))
        .catch((e) => toast(e.message));
      const next = "/history" + (qs.toString() ? "?" + qs.toString() : "");
      history.replaceState({}, "", next);
    }
    if (q) {
      q.addEventListener("input", () => {
        clearTimeout(t);
        t = setTimeout(go, 180);
      });
    }
    if (type) type.addEventListener("change", go);
    if (tagSel) tagSel.addEventListener("change", go);
  }

  async function copyIocs() {
    const lookups = state.lookups || [];
    if (!lookups.length) {
      toast("Run an investigation first");
      return;
    }
    const type = state.typeFilter || "all";
    const rows = lookups
      .filter((l) => type === "all" || l.type === type)
      .map((l) => l.type + "\t" + defang(l.value));
    writeClip(rows.join("\n"));
  }

  async function copyHunt() {
    const pack = state.hunt;
    if (!pack) {
      toast("Run an investigation first");
      return;
    }
    const bits = [];
    if (pack.splunk) bits.push("Splunk:\n" + pack.splunk);
    if (pack.kql) bits.push("KQL:\n" + pack.kql);
    if (pack.elastic) bits.push("Elastic:\n" + pack.elastic);
    if (pack.grep) bits.push("grep:\n" + pack.grep);
    writeClip(bits.join("\n\n") || pack.defanged || "");
  }

  async function copySummary() {
    const vis = allResults();
    if (!state.current && !vis.length) {
      toast("Run an investigation first");
      return;
    }
    const tlp = ($("#tlp") && $("#tlp").value) || "CLEAR";
    const extra = (state.lookups || []).slice(1).map((l) => l.lookup_id).join(",");
    if (!state.current) {
      copyLocalSummary(vis);
      return;
    }
    try {
      const qs = "format=md&tlp=" + encodeURIComponent(tlp) + (extra ? "&extra=" + encodeURIComponent(extra) : "");
      const text = await api("/api/lookups/" + state.current + "/summary?" + qs);
      writeClip(typeof text === "string" ? text : String(text));
    } catch (e) {
      copyLocalSummary(vis);
    }
  }

  function renderAnalyst(active, history) {
    const sel = $("#av-verdict");
    const note = $("#av-note");
    if (sel) {
      sel.disabled = !state.indicatorId;
      sel.value = (active && active.verdict) || "";
    }
    if (note) {
      note.disabled = !state.indicatorId;
      note.value = active ? active.note || "" : "";
    }
    const hist = $("#av-history");
    if (!hist) return;
    hist.innerHTML = "";
    if (active) {
      hist.appendChild(el("p", { text: active.verdict.replace(/_/g, " ") + (active.note ? " — " + active.note : "") }));
    }
    (history || []).slice(0, 4).forEach((h) => {
      const t = relTime(h.created_at);
      hist.appendChild(el("p", { class: "tos", text: (t.label || "") + " · " + h.verdict.replace(/_/g, " ") + (h.note ? " — " + h.note : "") }));
    });
  }

  // ---- Tags and cases on the lookup page ----
  function renderOrg(tags, cases) {
    const box = $("#ind-org");
    if (!box || !state.indicatorId) return;
    box.classList.remove("hidden");
    const input = $("#ind-tags");
    input.value = (tags || []).join(", ");
    input.dataset.saved = input.value;
    const list = $("#ind-cases");
    list.textContent = "";
    (cases || []).forEach((c) =>
      list.appendChild(el("a", { class: "case-link", href: "/cases/" + c.id }, el("span", { class: "tag-chip", text: c.status }), " " + c.title))
    );
    loadCasePicker(cases || []);
  }

  async function loadCasePicker(member) {
    const pick = $("#case-pick");
    if (!pick) return;
    const inCase = new Set(member.map((c) => c.id));
    let open = [];
    try {
      open = (await api("/api/cases?status=open")).cases || [];
    } catch (e) {
      /* the picker still offers a new case */
    }
    pick.textContent = "";
    pick.appendChild(el("option", { value: "", text: "Add to case…" }));
    open.filter((c) => !inCase.has(c.id)).forEach((c) => pick.appendChild(el("option", { value: String(c.id), text: c.title })));
    pick.appendChild(el("option", { value: "__new", text: "New case…" }));
  }

  async function saveIndicatorTags() {
    const input = $("#ind-tags");
    if (!input || !state.indicatorId || input.value === input.dataset.saved) return;
    try {
      const d = await api("/api/indicators/" + state.indicatorId + "/tags", { method: "PUT", json: { tags: input.value } });
      input.value = d.tags.join(", ");
      input.dataset.saved = input.value;
      toast(d.tags.length ? "Tags saved" : "Tags cleared");
    } catch (e) {
      toast(e.message);
    }
  }

  async function addToCase() {
    const pick = $("#case-pick");
    const choice = pick.value;
    pick.value = "";
    if (!choice || !state.indicatorId) return;
    try {
      if (choice === "__new") {
        const title = (window.prompt("Title for the new case") || "").trim();
        if (!title) return;
        await api("/api/cases", { method: "POST", json: { title: title, indicator_id: Number(state.indicatorId) } });
      } else {
        await api("/api/cases/" + choice + "/indicators", { method: "POST", json: { indicator_id: Number(state.indicatorId) } });
      }
      const d = await api("/api/indicators/" + state.indicatorId + "/tags");
      renderOrg(d.tags, d.cases);
      toast("Added to case");
    } catch (e) {
      toast(e.message);
    }
  }

  const LIST_LABEL = { ours: "Ours", approved: "Approved app or vendor", trusted: "Known good" };
  async function markKnownGood() {
    const pick = $("#mark-known-good");
    const category = pick ? pick.value : "trusted";
    if (pick) pick.value = "";
    if (!category) return;
    const lu = (state.lookups || []).find((l) => l.lookup_id === state.focusLookup);
    if (!lu) return toast("Wait for the lookup to start");
    const note = window.prompt("List " + defang(lu.value) + " as " + LIST_LABEL[category] + "?" + (lu.type === "url" ? " (its host is added)" : "") + "\nOptional note:", "");
    if (note === null) return;
    try {
      const d = await api("/api/known-good", { method: "POST", json: { value: lu.value, note: note, category: category } });
      if (d.errors && d.errors.length) return toast(d.errors[0].error);
      const e = d.added[0];
      toast(LIST_LABEL[category] + ": " + defang(e.value) + (e.kind === "domain" ? " and its subdomains" : "") + ". Applies to new lookups.");
    } catch (err) {
      toast(err.message);
    }
  }

  function initKnownGood() {
    const node = $("#kg-data");
    if (!node) return;
    let entries = JSON.parse(node.textContent);
    const out = $("#kg-out");
    const paint = () => {
      const body = $("#kg-rows");
      const q = ($("#kg-filter").value || "").toLowerCase();
      body.textContent = "";
      const shown = entries.filter((e) => !q || (e.value + " " + e.note + " " + LIST_LABEL[e.category || "trusted"]).toLowerCase().includes(q));
      if (!shown.length) {
        body.appendChild(el("tr", {}, el("td", { colspan: "5", class: "bc-empty", text: entries.length ? "No match." : "Nothing yet." })));
        return;
      }
      shown.forEach((e) => {
        const rm = el("button", { type: "button", class: "btn btn-sm", "aria-label": "Remove " + defang(e.value), text: "Remove" });
        rm.addEventListener("click", async () => {
          try {
            entries = (await api("/api/known-good/" + e.id, { method: "DELETE" })).entries;
            paint();
          } catch (err) {
            toast(err.message);
          }
        });
        body.appendChild(
          el(
            "tr",
            {},
            el("td", { class: "bv", text: defang(e.value) }),
            el("td", {}, el("span", { class: "list-chip list-" + (e.category || "trusted"), text: LIST_LABEL[e.category || "trusted"] })),
            el("td", { text: e.kind === "domain" ? "domain + subdomains" : e.kind }),
            el("td", { text: e.note || "" }),
            el("td", {}, rm)
          )
        );
      });
    };
    $("#kg-filter").addEventListener("input", paint);
    $("#kg-add").addEventListener("click", async () => {
      const text = $("#kg-input").value;
      if (!text.trim()) return;
      try {
        const res = await fetch("/api/known-good", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
          body: JSON.stringify({ entries: text, category: $("#kg-category") ? $("#kg-category").value : "trusted" }),
        });
        const d = await res.json();
        if (d.entries) entries = d.entries;
        const errs = d.errors || [];
        out.textContent = (d.added || []).length + " added" + (errs.length ? ". Not added: " + errs.map((x) => x.value + " (" + x.error + ")").join("; ") : ".");
        if (!errs.length) $("#kg-input").value = "";
        else $("#kg-input").value = errs.map((x) => x.value).join("\n");
        paint();
      } catch (err) {
        out.textContent = err.message;
      }
    });
    paint();
  }

  function initOrg() {
    initKnownGood();
    $("#mark-known-good") && $("#mark-known-good").addEventListener("change", markKnownGood);
    const input = $("#ind-tags");
    if (!input) return;
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        saveIndicatorTags();
      }
    });
    input.addEventListener("blur", saveIndicatorTags);
    $("#case-pick").addEventListener("change", addToCase);
  }

  // ---- AI triage suggestion: opt-in, labelled, never applied ----
  const SUGGEST_TEXT = { escalated: ["Escalate", "E"], monitoring: ["Monitor", "M"], benign: ["Benign", "B"], false_positive: ["False positive", "F"], undecided: ["No suggestion: sources are thin or disagree", ""] };
  function suggestAuto() {
    const host = $("#ai-suggest-box");
    return !!(host && host.getAttribute("data-auto") === "1");
  }
  function renderSuggestion(sug, err) {
    const host = $("#ai-suggest-box");
    if (!host) return;
    const body = $("#ai-suggest-body");
    body.textContent = "";
    host.classList.remove("hidden");
    if (err) {
      body.appendChild(el("p", { class: "hint", text: err }));
      return;
    }
    if (!sug) {
      body.appendChild(el("p", { class: "hint", text: "Asking " + aiLabel() + "…" }));
      return;
    }
    const [label, key] = SUGGEST_TEXT[sug.call] || SUGGEST_TEXT.undecided;
    const line = el("p", { class: "sug-call" }, el("strong", { text: label }), sug.call !== "undecided" ? el("span", { class: "hint", text: " · " + sug.confidence + " confidence" }) : null);
    body.appendChild(line);
    if (key) body.appendChild(el("p", { class: "hint" }, "Agree? Press ", el("kbd", { text: key }), ". Nothing is applied for you."));
    if (sug.reasons && sug.reasons.length) {
      const ul = el("ul", { class: "sug-reasons" });
      sug.reasons.forEach((r) => ul.appendChild(el("li", {}, el("span", { class: "k", text: r.source + ": " }), r.says)));
      body.appendChild(ul);
    }
    if (sug.conflicts && sug.conflicts.length) body.appendChild(el("p", { class: "sug-conflict", text: "⚠ Conflicts with: " + sug.conflicts.join(", ") }));
    if (sug.dropped) body.appendChild(el("p", { class: "hint", text: sug.dropped + " reason(s) dropped: they didn't name a source in this lookup." }));
    if (sug.next_step) body.appendChild(el("p", { class: "hint", text: "Next step: " + sug.next_step }));
  }
  async function loadSuggestion(lookupId, force) {
    if (!lookupId) return;
    state.suggestFor = lookupId;
    state.aiInsight = state.aiInsight || {};
    state.aiInsight[lookupId] = { pending: true };
    paintInsight();
    renderSuggestion(null);
    try {
      const d = await api("/api/ai/suggest", { method: "POST", json: { lookup_id: lookupId, force: !!force } });
      state.aiInsight = state.aiInsight || {};
      state.aiInsight[lookupId] = { text: d.suggestion.insight || "", label: (d.ai && d.ai.label) || aiLabel() };
      paintInsight();
      if (state.suggestFor === lookupId) renderSuggestion(d.suggestion);
    } catch (e) {
      state.aiInsight = state.aiInsight || {};
      state.aiInsight[lookupId] = { error: e.message };
      paintInsight();
      if (state.suggestFor === lookupId) renderSuggestion(null, e.message);
    }
  }
  function initSuggest() {
    const btn = $("#ai-suggest-btn");
    btn && btn.addEventListener("click", () => loadSuggestion(state.focusLookup, true));
  }
  function suggestionFocusChanged(lookupId, finished) {
    const host = $("#ai-suggest-box");
    if (!host) return;
    host.classList.remove("hidden");
    if (state.suggestFor !== lookupId) {
      state.suggestFor = null;
      $("#ai-suggest-body").textContent = "";
    }
    if (suggestAuto() && finished) loadSuggestion(lookupId, false);
  }

  // ---- Exports: ticket text is copied (defanged); MISP / block lists are file downloads only ----
  function initExports() {
    $$(".export-menu").forEach((menu) => {
      const base = menu.getAttribute("data-export");
      const opt = (k) => {
        const n = menu.querySelector('[data-opt="' + k + '"]');
        return n ? n.value : "";
      };
      const sync = () => {
        const misp = menu.querySelector('[data-fmt="misp"]');
        const bl = menu.querySelector('[data-fmt="blocklist"]');
        if (misp) misp.href = base + "?format=misp&tlp=" + encodeURIComponent(opt("tlp"));
        if (bl) bl.href = base + "?format=blocklist&verdicts=" + encodeURIComponent(opt("verdicts")) + "&type=" + encodeURIComponent(opt("type"));
      };
      menu.querySelectorAll("select").forEach((s) => s.addEventListener("change", sync));
      menu.addEventListener("keydown", (e) => {
        if (e.key === "Escape" && menu.open) {
          e.stopPropagation();
          menu.open = false;
          menu.querySelector("summary").focus();
        }
      });
      document.addEventListener("click", (e) => {
        if (menu.open && !menu.contains(e.target)) menu.open = false;
      });
      sync();
      menu.querySelectorAll("button[data-fmt]").forEach((b) =>
        b.addEventListener("click", async () => {
          try {
            const r = await fetch(base + "?format=" + b.getAttribute("data-fmt"), { credentials: "same-origin" });
            if (!r.ok) throw new Error("Export failed (" + r.status + ")");
            await writeClip(await r.text());
            toast(b.getAttribute("data-fmt") === "jira" ? "Jira ticket text copied" : "Ticket text copied");
          } catch (e) {
            toast(e.message);
          }
        })
      );
    });
  }

  // ---- Watch: per-source changes on a case ----
  const OUTCOME_TEXT = { malicious: "▲ malicious", suspicious: "● suspicious", info: "ℹ info", clean: "○ no detections", benign: "✓ benign" };
  function initCaseChanges(caseId) {
    const list = $("#cd-changes");
    if (!list) return;
    let changes = JSON.parse($("#changes-data").textContent);
    const paint = () => {
      list.textContent = "";
      if (!changes.length) {
        list.appendChild(el("li", { class: "bc-empty", text: "No source has changed its answer since these indicators were added." }));
        return;
      }
      changes.forEach((c) => {
        const worse = ["malicious", "suspicious"].includes(c.after) && !["malicious", "suspicious"].includes(c.before);
        const t = relTime(c.created_at);
        list.appendChild(
          el(
            "li",
            { class: "change" + (c.seen ? " seen" : "") + (worse ? " worse" : "") },
            el("span", { class: "type-label t-" + c.type, "data-type": c.type, text: c.type }),
            " ",
            el("a", { href: "/lookup/" + c.lookup_id, text: defang(c.value) }),
            el("span", { class: "change-what" }, " " + c.provider_name + ": " + (OUTCOME_TEXT[c.before] || c.before) + " → ", el("strong", { text: OUTCOME_TEXT[c.after] || c.after })),
            el("span", { class: "hint", text: " · " + (t.label || "") + (c.seen ? "" : " · new") })
          )
        );
      });
    };
    paint();
    const seenBtn = $("#cd-seen");
    seenBtn &&
      seenBtn.addEventListener("click", async () => {
        try {
          await api("/api/cases/" + caseId + "/changes/seen", { method: "POST" });
          changes.forEach((c) => (c.seen = 1));
          seenBtn.hidden = true;
          paint();
        } catch (e) {
          toast(e.message);
        }
      });
    const re = $("#cd-recheck");
    re &&
      re.addEventListener("click", async () => {
        try {
          const d = await api("/api/cases/" + caseId + "/recheck", { method: "POST" });
          if (!d.started) return toast("No indicators to re-check");
          re.disabled = true;
          re.textContent = "Re-checking " + d.started + "…";
          const before = changes.length;
          let polls = 0;
          const poll = async () => {
            polls++;
            const r = await api("/api/cases/" + caseId + "/changes");
            changes = r.changes;
            paint();
            if (r.last_checked) $("#cd-checked").textContent = "last checked " + (relTime(r.last_checked).label || "just now");
            if (polls < 36) setTimeout(poll, 5000);
            else {
              re.disabled = false;
              re.textContent = "Re-check now";
            }
            if (polls === 6 || polls === 36) toast(changes.length > before ? changes.length - before + " new change(s)" : "No source changed its answer");
            if (changes.some((c) => !c.seen) && seenBtn) seenBtn.hidden = false;
          };
          setTimeout(poll, 5000);
        } catch (e) {
          toast(e.message);
        }
      });
  }

  // ---- Cases page ----
  function initCases() {
    const create = $("#case-create");
    if (create) {
      const go = async () => {
        const out = $("#case-out");
        try {
          const d = await api("/api/cases", { method: "POST", json: { title: $("#case-title").value, tags: $("#case-tags").value } });
          location.href = d.url;
        } catch (e) {
          out.textContent = e.message;
        }
      };
      create.addEventListener("click", go);
      $("#case-title").addEventListener("keydown", (e) => {
        if (e.key === "Enter") go();
      });
    }
    const toggle = $("#watch-toggle");
    toggle &&
      toggle.addEventListener("change", async () => {
        try {
          const d = await api("/api/watch", { method: "PUT", json: { enabled: toggle.checked } });
          toast(d.enabled ? "Watching open cases" : "Watching is off");
        } catch (e) {
          toast(e.message);
          toggle.checked = !toggle.checked;
        }
      });
    const root = $("#case-page");
    if (!root) return;
    initCaseChanges(Number(root.getAttribute("data-case-id")));
    let caseData = JSON.parse($("#case-data").textContent);
    const id = caseData.id;
    const saved = $("#cd-saved");
    const put = async (body, what) => {
      try {
        caseData = await api("/api/cases/" + id, { method: "PUT", json: body });
        if (saved) saved.textContent = what + " saved " + new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
        return caseData;
      } catch (e) {
        if (saved) saved.textContent = e.message;
        toast(e.message);
        return null;
      }
    };
    const verdictLabel = (a) => (a && a.verdict ? a.verdict.replace(/_/g, " ") : "—");
    function rows() {
      const body = $("#cd-rows");
      body.textContent = "";
      $("#cd-count").textContent = caseData.indicators.length;
      if (!caseData.indicators.length) {
        body.appendChild(el("tr", {}, el("td", { colspan: "5", class: "bc-empty", text: "No indicators yet. Add one above or from a lookup." })));
        return;
      }
      caseData.indicators.forEach((it) => {
        const link = it.last_lookup_id ? "/lookup/" + it.last_lookup_id : "/?prefill=" + encodeURIComponent(it.value);
        const remove = el("button", { type: "button", class: "btn btn-sm", "aria-label": "Remove " + defang(it.value) + " from this case", text: "Remove" });
        remove.addEventListener("click", async () => {
          try {
            caseData = await api("/api/cases/" + id + "/indicators/" + it.id, { method: "DELETE" });
            rows();
          } catch (e) {
            toast(e.message);
          }
        });
        body.appendChild(
          el(
            "tr",
            {},
            el("td", { class: "bv" }, el("a", { href: link, text: defang(it.value) }), it.last_lookup_id ? null : el("span", { class: "hint", text: " not looked up yet" })),
            el("td", {}, el("span", { class: "type-label t-" + it.type, "data-type": it.type, text: it.type })),
            el("td", { text: verdictLabel(it.analyst) }),
            el("td", {}, ...(it.tags || []).map((t) => el("span", { class: "tag-chip", text: "#" + t }))),
            el("td", {}, remove)
          )
        );
      });
    }
    rows();
    const add = async () => {
      const input = $("#cd-add");
      const value = input.value.trim();
      if (!value) return;
      try {
        caseData = await api("/api/cases/" + id + "/indicators", { method: "POST", json: { value: value } });
        input.value = "";
        rows();
      } catch (e) {
        toast(e.message);
      }
    };
    $("#cd-add-btn").addEventListener("click", add);
    $("#cd-add").addEventListener("keydown", (e) => {
      if (e.key === "Enter") add();
    });
    const title = $("#cd-title");
    title.addEventListener("change", async () => {
      const d = await put({ title: title.value }, "Title");
      if (d) document.title = d.title + " — Cases";
    });
    const tags = $("#cd-tags");
    const saveTags = async () => {
      const d = await put({ tags: tags.value }, "Tags");
      if (d) tags.value = d.tags.join(", ");
    };
    tags.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        saveTags();
      }
    });
    tags.addEventListener("change", saveTags);
    const notes = $("#cd-notes");
    let timer = 0;
    let last = notes.value;
    const saveNotes = async () => {
      clearTimeout(timer);
      if (notes.value === last) return;
      const value = notes.value;
      if (await put({ notes: value }, "Notes")) last = value;
    };
    notes.addEventListener("input", () => {
      clearTimeout(timer);
      if (saved) saved.textContent = "Editing…";
      timer = setTimeout(saveNotes, 1200);
    });
    notes.addEventListener("blur", saveNotes);
    window.addEventListener("beforeunload", (e) => {
      if (notes.value !== last) {
        saveNotes();
        e.preventDefault();
      }
    });
    const statusBtn = $("#cd-status");
    statusBtn.addEventListener("click", async () => {
      const next = caseData.status === "open" ? "closed" : "open";
      const d = await put({ status: next }, "Status");
      if (!d) return;
      statusBtn.textContent = d.status === "closed" ? "Reopen" : "Close case";
      const lbl = $("#cd-status-label");
      lbl.textContent = d.status;
      lbl.className = "tag-chip case-status-" + d.status;
    });
    $("#cd-copy").addEventListener("click", async () => {
      await saveNotes();
      try {
        const res = await fetch("/api/cases/" + id + "/report.md", { credentials: "same-origin" });
        if (!res.ok) throw new Error(res.statusText);
        writeClip(await res.text());
      } catch (e) {
        toast(e.message);
      }
    });
    $("#cd-delete").addEventListener("click", async () => {
      if (!window.confirm("Delete this case and its notes? The indicators and their lookups stay in history.")) return;
      try {
        await api("/api/cases/" + id, { method: "DELETE" });
        location.href = "/cases";
      } catch (e) {
        toast(e.message);
      }
    });
  }

  async function saveVerdict(v, quiet) {
    if (!state.indicatorId) {
      toast("Wait for the lookup to start");
      return;
    }
    const note = ($("#av-note") && $("#av-note").value) || "";
    const d = await api("/api/indicators/" + state.indicatorId + "/verdict", {
      method: "POST",
      json: { verdict: v, note: note },
    });
    renderAnalyst(d.active, d.history);
    if (state.focusLookup) rememberTriage(state.focusLookup, state.indicatorId, d.active);
    if (!quiet) toast("Verdict saved");
  }

  function autosizeIoc() {
    const ta = $("#ioc");
    if (!ta) return;
    ta.style.height = "auto";
    ta.style.height = Math.min(Math.max(ta.scrollHeight, 40), 220) + "px";
  }

  let detectTimer;
  let detectSeq = 0;
  function paintDetect(indicators) {
    const box = $("#detect-chips");
    const hint = $("#extract-hint");
    if (!box) return;
    box.innerHTML = "";
    const counts = {};
    (indicators || []).forEach((i) => (counts[i.type] = (counts[i.type] || 0) + 1));
    Object.keys(counts).forEach((t) => {
      const chip = el("span", { class: "detect-chip" }, document.createTextNode(t));
      if (counts[t] > 1) chip.appendChild(el("span", { class: "n", text: "×" + counts[t] }));
      box.appendChild(chip);
    });
    if (hint) hint.textContent = (indicators || []).length > 1 ? indicators.length + " indicators will run" : "";
  }
  function liveDetect() {
    const input = $("#ioc");
    if (!input) return;
    autosizeIoc();
    const clear = $("#clear-ioc");
    if (clear) clear.hidden = !input.value;
    clearTimeout(detectTimer);
    detectTimer = setTimeout(async () => {
      const text = input.value;
      if (!text.trim()) return paintDetect([]);
      const seq = ++detectSeq;
      try {
        const data = await api("/api/detect", { method: "POST", json: { text: text } });
        if (seq === detectSeq) paintDetect(data.indicators || []);
      } catch (e) {
        if (seq === detectSeq) paintDetect([]);
      }
    }, 220);
  }

  async function saveKey(id) {
    const input = document.querySelector('[data-key-for="' + id + '"]');
    if (!input || !input.value) return;
    await api("/api/providers", { method: "PUT", json: { id: id, key: input.value } });
    input.value = "";
    toast("Key saved locally");
    setTimeout(() => location.reload(), 400);
  }

  function initGraph() {
    const canvas = $("#graph-svg");
    if (!canvas) return;
    const blob = document.getElementById("graph-data");
    const raw = blob ? blob.textContent : canvas.getAttribute("data-graph");
    if (!raw) return;
    let data;
    try {
      data = JSON.parse(raw);
    } catch (e) {
      return;
    }
    const nodes = data.nodes || [];
    const edges = data.edges || [];
    if (!nodes.length) return;
    const w = canvas.clientWidth || 800;
    const h = canvas.clientHeight || 520;
    canvas.setAttribute("viewBox", "0 0 " + w + " " + h);
    const pts = nodes.map((n, i) => {
      const a = (i / nodes.length) * Math.PI * 2 - Math.PI / 2;
      const r = Math.min(w, h) * 0.32;
      return { id: n.id, x: w / 2 + Math.cos(a) * r, y: h / 2 + Math.sin(a) * r, n: n };
    });
    const byId = {};
    pts.forEach((p) => (byId[p.id] = p));
    const ns = "http://www.w3.org/2000/svg";
    function svg(name, attrs) {
      const e = document.createElementNS(ns, name);
      Object.keys(attrs || {}).forEach((k) => e.setAttribute(k, attrs[k]));
      return e;
    }
    while (canvas.firstChild) canvas.removeChild(canvas.firstChild);
    const stroke = getComputedStyle(document.documentElement).getPropertyValue("--fg").trim() || "#eceae4";
    edges.forEach((e) => {
      const a = byId[e.from],
        b = byId[e.to];
      if (!a || !b) return;
      canvas.appendChild(svg("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, stroke: stroke, "stroke-opacity": "0.2", "stroke-width": "1" }));
    });
    pts.forEach((p, i) => {
      const g = svg("g", { class: "node t-" + (p.n.type || "") });
      g.appendChild(svg("circle", { cx: p.x, cy: p.y, r: 7 }));
      const t = svg("text", {
        x: String(p.x + 10),
        y: String(p.y + 4 + (i % 3 - 1) * 12),
        class: "node-label",
        fill: stroke,
      });
      t.textContent = defang(p.n.value || "").slice(0, 28);
      g.appendChild(t);
      g.addEventListener("click", () => {
        window.location.href = "/?prefill=" + encodeURIComponent(p.n.value);
      });
      canvas.appendChild(g);
    });
  }

  function initRail() {
    const btn = $("#rail-toggle");
    function apply(collapsed) {
      document.body.classList.toggle("rail-collapsed", collapsed);
      if (btn) {
        btn.setAttribute("aria-expanded", collapsed ? "false" : "true");
        btn.setAttribute("aria-label", collapsed ? "Expand navigation" : "Collapse navigation");
        btn.setAttribute("title", collapsed ? "Expand navigation" : "Collapse navigation");
      }
      try {
        localStorage.setItem("osint-rail", collapsed ? "collapsed" : "open");
      } catch (e) {}
      document.cookie = "osint_rail=" + (collapsed ? "collapsed" : "open") + "; path=/; max-age=31536000; samesite=lax";
    }
    if (btn) {
      btn.addEventListener("click", () => apply(!document.body.classList.contains("rail-collapsed")));
    }
    // Tablet widths: start collapsed unless the analyst has chosen otherwise.
    const chosen = /(?:^|; )osint_rail=/.test(document.cookie);
    if (!chosen && window.innerWidth > 800 && window.innerWidth <= 1024 && !document.body.classList.contains("rail-collapsed")) {
      document.body.classList.add("rail-collapsed");
      if (btn) {
        btn.setAttribute("aria-expanded", "false");
        btn.setAttribute("aria-label", "Expand navigation");
      }
    }
  }

  function initAi() {
    const form = $("#ai-form");
    if (!form) return;
    const out = $("#ai-out");
    let presets = [];
    try {
      presets = JSON.parse(($("#ai-providers") || {}).textContent || "[]");
    } catch (_) {
      presets = [];
    }
    const sel = $("#ai-provider");
    const preset = () => presets.find((p) => p.id === (sel && sel.value)) || null;
    function fillModels(list) {
      const dl = $("#ai-models");
      if (!dl) return;
      dl.textContent = "";
      (list || []).forEach((m) => dl.appendChild(el("option", { value: m })));
    }
    function showPreset(switched) {
      const p = preset();
      if (!p) return;
      const base = $("#ai-base");
      if (switched || !p.base_editable) base.value = p.base_url;
      base.readOnly = !p.base_editable;
      base.setAttribute("aria-readonly", p.base_editable ? "false" : "true");
      if (switched) $("#ai-model").value = p.default_model;
      fillModels(p.models);
      const label = $("#ai-key-label");
      label.textContent = "API key ";
      label.appendChild(el("code", { text: p.key_env }));
      label.appendChild(document.createTextNode(" · " + (p.has_key ? "configured" : p.key_required ? "not set (required)" : "optional")));
      const link = $("#ai-key-link");
      if (link) {
        link.hidden = !p.console_url;
        if (p.console_url) link.href = p.console_url;
      }
      const note = $("#ai-temp-note");
      if (note) note.textContent = p.kind === "anthropic" ? "(not sent to Claude: current models choose it themselves)" : "";
    }
    if (sel) {
      sel.addEventListener("change", () => showPreset(true));
      showPreset(false);
    }
    $("#ai-load-models") &&
      $("#ai-load-models").addEventListener("click", async () => {
        const p = preset();
        if (out) {
          out.classList.remove("hidden");
          out.textContent = "Asking " + (p ? p.name : "the provider") + " for its models…";
        }
        try {
          const d = await api("/api/ai/models?provider=" + encodeURIComponent(p ? p.id : ""));
          fillModels(d.models);
          if (out) out.textContent = d.models.length + " models available. Pick one in the Model field.\n\n" + d.models.join("\n");
        } catch (err) {
          if (out) out.textContent = err.message + (p && !p.has_key && p.key_required ? "\nSave the API key first." : "");
        }
      });
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        provider: sel ? sel.value : undefined,
        base_url: $("#ai-base").value.trim(),
        model: $("#ai-model").value.trim(),
        system_prompt: $("#ai-prompt").value,
        temperature: $("#ai-temp").value,
        max_tokens: $("#ai-tokens").value,
        triage_suggest: $("#ai-suggest") ? $("#ai-suggest").checked : false,
        clear_key: !!($("#ai-clear-key") && $("#ai-clear-key").checked),
      };
      const key = $("#ai-key").value.trim();
      if (key) payload.api_key = key;
      try {
        const d = await api("/api/ai/settings", { method: "POST", json: payload });
        $("#ai-key").value = "";
        if ($("#ai-clear-key")) $("#ai-clear-key").checked = false;
        toast(d.has_key ? "AI saved · key set" : "AI saved");
        presets = d.providers || presets;
        showPreset(false);
        if (out) {
          out.classList.remove("hidden");
          out.textContent = "Saved. " + (d.label || d.model);
        }
      } catch (err) {
        toast(err.message);
      }
    });
    $("#ai-test") &&
      $("#ai-test").addEventListener("click", async () => {
        if (out) {
          out.classList.remove("hidden");
          out.textContent = "Testing…";
        }
        try {
          const d = await api("/api/ai/test", { method: "POST", json: {} });
          if (out) out.textContent = (d.ai && d.ai.label ? d.ai.label + "\n\n" : "") + d.text;
        } catch (err) {
          if (out) out.textContent = err.message;
        }
      });
    $("#ai-reset-prompt") &&
      $("#ai-reset-prompt").addEventListener("click", () => {
        const raw = $("#ai-default-prompt");
        if (!raw || !$("#ai-prompt")) return;
        try {
          $("#ai-prompt").value = JSON.parse(raw.textContent);
        } catch (e) {
          $("#ai-prompt").value = raw.textContent;
        }
      });
  }

  function initTheme() {
    const root = document.documentElement;
    const btn = $("#theme-toggle");
    function paint() {
      const light = root.getAttribute("data-theme") === "light";
      if (btn) {
        btn.setAttribute("aria-label", light ? "Switch to dark theme" : "Switch to light theme");
        btn.setAttribute("title", light ? "Dark theme" : "Light theme");
      }
    }
    paint();
    if (!btn) return;
    btn.addEventListener("click", () => {
      const next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
      root.setAttribute("data-theme", next);
      try {
        localStorage.setItem("osint-theme", next);
      } catch (e) {}
      paint();
    });
  }

  function paintBulkRollup() {
    const box = $("#bulk-rollup");
    if (!box) return;
    const ids = (state.bulkLookups || []).map((l) => l.lookup_id);
    const all = [];
    ids.forEach((id) => (state.results[id] || []).forEach((r) => all.push(r)));
    const mal = all.filter((r) => badgeKind(r) === "malicious").length;
    const sus = all.filter((r) => badgeKind(r) === "suspicious").length;
    const thr = all.filter((r) => badgeKind(r) === "throttled" || badgeKind(r) === "queued").length;
    box.innerHTML = "";
    box.appendChild(el("div", { class: "stat", text: ids.length + " indicators" }));
    if (mal) {
      const s = el("div", { class: "stat malicious" });
      s.appendChild(el("div", { class: "n", text: String(mal) }));
      s.appendChild(el("div", { class: "l", text: "Malicious" }));
      box.appendChild(s);
    }
    if (sus) {
      const s = el("div", { class: "stat suspicious" });
      s.appendChild(el("div", { class: "n", text: String(sus) }));
      s.appendChild(el("div", { class: "l", text: "Suspicious" }));
      box.appendChild(s);
    }
    if (thr) {
      const s = el("div", { class: "stat error" });
      s.appendChild(el("div", { class: "n", text: String(thr) }));
      s.appendChild(el("div", { class: "l", text: "Throttled" }));
      box.appendChild(s);
    }
  }

  async function copyBulk() {
    const ids = (state.bulkLookups || []).map((l) => l.lookup_id);
    if (!ids.length) {
      toast("Run a bulk investigation first");
      return;
    }
    const tlp = ($("#bulk-tlp") && $("#bulk-tlp").value) || "CLEAR";
    try {
      const text = await api("/api/summary?ids=" + encodeURIComponent(ids.join(",")) + "&format=md&tlp=" + encodeURIComponent(tlp));
      writeClip(typeof text === "string" ? text : String(text));
    } catch (e) {
      toast(e.message);
    }
  }

  let quotaTimer = 0;
  async function refreshQuota() {
    const now = Date.now();
    if (now - quotaTimer < 4000) return;
    quotaTimer = now;
    const hosts = [$("#quota-line"), $("#bulk-quota")].filter(Boolean);
    if (!hosts.length) return;
    try {
      const d = await api("/api/quota");
      const tight = (d.providers || []).filter((p) => p.tight || p.blocked || p.reserved);
      const bits = tight.map((p) => {
        const w = p.windows || {};
        const parts = Object.keys(w).map((k) => k + " " + w[k].used + "/" + w[k].limit);
        return p.name + (parts.length ? " " + parts.join(" ") : "");
      });
      hosts.forEach((el) => {
        if (!bits.length) {
          el.classList.add("hidden");
          return;
        }
        el.textContent = "Quota: " + bits.slice(0, 6).join(" · ");
        el.classList.remove("hidden");
      });
    } catch (e) {}
  }

  function hydrateTimes() {
    $$("time[datetime]").forEach((t) => {
      const r = relTime(t.getAttribute("datetime"));
      if (r && r.label) {
        t.textContent = r.label;
        t.setAttribute("title", r.title);
      }
    });
  }

  function bindKeys() {
    document.addEventListener("keydown", (e) => {
      // A native <dialog> (palette, help) owns the keyboard: no global shortcuts behind it.
      if (document.querySelector("dialog[open]")) return;
      const tag = (document.activeElement && document.activeElement.tagName) || "";
      const typing = tag === "TEXTAREA" || tag === "INPUT" || tag === "SELECT";
      if (e.key === "/" && !e.metaKey && !e.ctrlKey && !e.altKey && !typing) {
        e.preventDefault();
        const target = $("#ioc") || $("#hist-q") || document.querySelector("input[type=search], input[name=q]");
        if (target) target.focus();
      }
      if (!typing && !e.metaKey && !e.ctrlKey && !e.altKey) {
        const map = { 1: "all", 2: "ip", 3: "domain", 4: "url", 5: "hash", 6: "email" };
        if (map[e.key]) {
          const btn = document.querySelector('#type-bar [data-type="' + map[e.key] + '"]');
          if (btn) {
            e.preventDefault();
            btn.click();
          }
        }
      }
      if (e.key === "Escape") {
        const m = document.getElementById("summary-modal");
        if (m) {
          e.preventDefault();
          m.remove();
          return;
        }
      }
      if (!typing && !e.metaKey && !e.ctrlKey && !e.altKey && !e.shiftKey && $("#av-verdict") && !$("#av-verdict").closest(".hidden")) {
        const k = e.key.toLowerCase();
        if (VERDICT_KEYS[k]) {
          e.preventDefault();
          queueTriage(VERDICT_KEYS[k]);
          return;
        }
        if (k === "j" || k === "k") {
          e.preventDefault();
          moveFocus(k === "j" ? 1 : -1);
          return;
        }
      }
      if (e.key === "[" && !e.metaKey && !e.ctrlKey && !e.altKey && !typing) {
        const t = $("#rail-toggle");
        if (t) {
          e.preventDefault();
          t.click();
        }
      }
      if (e.key === "Enter" && (e.metaKey || e.ctrlKey) && tag === "TEXTAREA") {
        e.preventDefault();
        if ($("#investigate-form") && $("#ioc")) submitLookup();
        else if ($("#bulk-form")) $("#bulk-form").requestSubmit();
      }
    });
  }

  function initBulk() {
    const form = $("#bulk-form");
    if (!form) return;
    const list = $("#bulk-list");
    const run = $("#bulk-run");
    async function extract(useAi) {
      const text = $("#bulk-text").value;
      if (!text.trim()) return;
      list.textContent = "Extracting…";
      try {
        const data = await api("/api/detect", { method: "POST", json: { text: text, use_ai: !!useAi } });
        list.innerHTML = "";
        (data.indicators || []).forEach((ind) => {
          const row = el("label", { class: "bulk-row" });
          const cb = el("input", { type: "checkbox", checked: true, "data-value": ind.value });
          row.appendChild(cb);
          row.appendChild(el("span", { class: "t", text: ind.type }));
          row.appendChild(el("span", { class: "v", text: defang(ind.value) }));
          if (ind.origin === "ai") row.appendChild(el("span", { class: "tag ai-tag", text: "AI · re-validated" }));
          list.appendChild(row);
        });
        if (!(data.indicators || []).length) list.appendChild(el("p", { text: "Nothing extracted." }));
        run.classList.toggle("hidden", !(data.indicators || []).length);
        if (useAi && data.ai) toast(data.ai.label);
      } catch (e) {
        list.textContent = e.message;
      }
    }
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      extract(false);
    });
    $("#bulk-ai") && $("#bulk-ai").addEventListener("click", () => extract(true));
    run &&
      run.addEventListener("click", async () => {
        const selected = $$("#bulk-list input[type=checkbox]:checked").map((c) => c.getAttribute("data-value"));
        if (!selected.length) return;
        const data = await api("/api/lookups", { method: "POST", json: { text: selected.join("\n"), trigger: "bulk", selected: selected } });
        if (!data.lookups || !data.lookups.length) {
          toast("No indicators found");
          return;
        }
        state.bulkLookups = data.lookups;
        const live = $("#bulk-live");
        const host = $("#bulk-sections");
        if (live) live.classList.remove("hidden");
        if (host) host.innerHTML = "";
        data.lookups.forEach((lu) => {
          const sec = el("section", { class: "bulk-section", "data-lookup": lu.lookup_id });
          sec.appendChild(el("p", { class: "ioc-line", text: lu.type + "  " + defang(lu.value) }));
          const grid = el("div", { class: "grid" });
          sec.appendChild(grid);
          if (host) host.appendChild(sec);
          attachStream(lu.lookup_id, grid);
        });
        paintBulkRollup();
        refreshQuota();
      });
  }

  // ---- Bulk import ----
  function initBatchNew() {
    const start = $("#batch-start");
    if (!start) return;
    const out = $("#batch-out");
    const file = $("#batch-file");
    const drop = $("#batch-drop");
    let picked = null;
    const say = (m) => {
      if (out) out.textContent = m;
    };
    const take = (f) => {
      if (!f) return;
      if (f.size > 5 * 1024 * 1024) {
        say("That file is larger than 5 MB.");
        return;
      }
      picked = f;
      if ($("#batch-name") && !$("#batch-name").value) $("#batch-name").value = f.name;
      say("Selected " + f.name + ".");
    };
    $("#batch-pick").addEventListener("click", () => file.click());
    file.addEventListener("change", () => take(file.files && file.files[0]));
    ["dragenter", "dragover"].forEach((ev) =>
      drop.addEventListener(ev, (e) => {
        e.preventDefault();
        drop.classList.add("over");
      })
    );
    ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, () => drop.classList.remove("over")));
    drop.addEventListener("drop", (e) => {
      e.preventDefault();
      take(e.dataTransfer.files && e.dataTransfer.files[0]);
    });
    start.addEventListener("click", async () => {
      const pasted = $("#batch-text").value.trim();
      if (!picked && !pasted) {
        say("Choose a file or paste indicators first.");
        return;
      }
      start.disabled = true;
      say("Starting…");
      try {
        const d = await api("/api/batches", {
          method: "POST",
          json: {
            filename: picked ? picked.name : "pasted.txt",
            text: picked ? await picked.text() : pasted,
            name: $("#batch-name").value,
            keyless_only: $("#batch-keyless").checked,
          },
        });
        location.href = d.url;
      } catch (err) {
        say(err.message);
        start.disabled = false;
      }
    });
  }

  function initBatchView() {
    const node = $("#batch-data");
    if (!node) return;
    let view = JSON.parse(node.textContent);
    let filter = "all";
    let sort = "input";
    let cursor = null; // lookup_id of the keyboard-focused row
    const selected = new Set(); // lookup_ids
    const COLS = ["malicious", "suspicious", "info", "clean", "error"];
    const isClean = (it) => it.state !== "running" && it.outcomes.clean.length && !it.outcomes.malicious.length && !it.outcomes.suspicious.length;
    const matches = (it) => (filter === "all" ? true : filter === "clean" ? isClean(it) : it.outcomes[filter].length > 0);
    const decided = (it) => !!(it.verdict && it.verdict.verdict);
    function shown() {
      const items = view.items.filter(matches);
      if (sort === "malicious") items.sort((a, b) => b.malicious_count - a.malicious_count || b.outcomes.suspicious.length - a.outcomes.suspicious.length);
      if (sort === "undecided") items.sort((a, b) => decided(a) - decided(b));
      if (sort === "youngest") {
        const age = (it) => (it.registered ? daysSince(it.registered) : Infinity);
        items.sort((a, b) => age(a) - age(b));
      }
      return items;
    }
    function cell(kind, names) {
      if (!names.length) return el("td", { class: "bc-empty" }, "—");
      return el("td", { class: "bc bc-" + kind, title: names.join(", ") }, el("strong", { text: String(names.length) }), " ", el("span", { class: "bc-names", text: names.join(", ") }));
    }
    function callCell(it) {
      const td = el("td", { class: "bt-call" });
      if (decided(it)) td.appendChild(el("span", { class: "call call-" + it.verdict.verdict, text: "✓ " + VERDICT_TEXT[it.verdict.verdict] }));
      else td.appendChild(el("span", { class: "bc-empty", text: "—" }));
      const p = it.prior_verdict;
      if (p) td.appendChild(el("span", { class: "hint seen-hint", text: " seen: " + (VERDICT_TEXT[p.verdict] || p.verdict) + " " + (relTime(p.created_at).label || "") }));
      return td;
    }
    function render() {
      const rows = $("#batch-rows");
      rows.textContent = "";
      const counts = { all: view.items.length };
      COLS.forEach((k) => (counts[k] = 0));
      view.items.forEach((it) => {
        COLS.forEach((k) => {
          if (k === "clean" ? isClean(it) : it.outcomes[k].length) counts[k]++;
        });
      });
      const items = shown();
      items.forEach((it) => {
        const box = el("input", { type: "checkbox", "aria-label": "Select " + it.value, disabled: !it.indicator_id });
        box.checked = selected.has(it.lookup_id);
        box.addEventListener("change", () => {
          box.checked ? selected.add(it.lookup_id) : selected.delete(it.lookup_id);
          paintSelection();
        });
        const tr = el(
          "tr",
          { class: (it.state === "running" ? "running" : "") + (cursor === it.lookup_id ? " is-cursor" : ""), "data-lookup": it.lookup_id },
          el("td", {}, box),
          el(
            "td",
            { class: "bv" },
            el("a", { href: "/lookup/" + it.lookup_id, text: it.value }),
            it.state === "running" ? el("span", { class: "hint", text: " running…" }) : null,
            it.registered ? ageHint(it.registered) : null
          ),
          el("td", {}, el("span", { class: "type-label t-" + it.type, "data-type": it.type, text: it.type })),
          callCell(it)
        );
        tr.addEventListener("click", (e) => {
          if (e.target.closest("a, input")) return;
          cursor = it.lookup_id;
          paintCursor();
        });
        COLS.forEach((k) => tr.appendChild(cell(k, it.outcomes[k])));
        rows.appendChild(tr);
      });
      $$("[data-bn]").forEach((n) => (n.textContent = counts[n.getAttribute("data-bn")]));
      const left = view.items.filter((it) => !decided(it)).length;
      $("#batch-progress").textContent = view.done + " of " + view.total + " looked up · " + (view.total - left) + " triaged";
      paintSelection();
    }
    function paintSelection() {
      const ids = shown().filter((it) => it.indicator_id).map((it) => it.lookup_id);
      const n = selected.size;
      $("#bt-count").textContent = n + " selected";
      const all = $("#bt-all");
      all.checked = ids.length > 0 && ids.every((id) => selected.has(id));
      all.indeterminate = !all.checked && ids.some((id) => selected.has(id));
    }
    function paintCursor() {
      $$("#batch-rows tr").forEach((tr) => tr.classList.toggle("is-cursor", tr.getAttribute("data-lookup") === cursor));
      const row = cursor && document.querySelector('#batch-rows tr[data-lookup="' + cursor + '"]');
      if (row) row.scrollIntoView({ block: "nearest" });
    }
    function itemsById(ids) {
      return view.items.filter((it) => ids.has(it.lookup_id) && it.indicator_id);
    }
    async function setVerdict(items, verdict) {
      if (!items.length) return toast("Select indicators first (X, or the checkboxes)");
      const d = await api("/api/verdicts/bulk", { method: "POST", json: { indicator_ids: items.map((it) => it.indicator_id), verdict: verdict } });
      items.forEach((it) => (it.verdict = { verdict: verdict }));
      render();
      return d;
    }
    $$("[data-bf]").forEach((b) =>
      b.addEventListener("click", () => {
        filter = b.getAttribute("data-bf");
        $$("[data-bf]").forEach((x) => {
          x.classList.toggle("on", x === b);
          x.setAttribute("aria-pressed", x === b ? "true" : "false");
        });
        render();
      })
    );
    $("#bt-sort").addEventListener("change", () => {
      sort = $("#bt-sort").value;
      render();
    });
    $("#bt-all").addEventListener("change", () => {
      const on = $("#bt-all").checked;
      shown().forEach((it) => {
        if (!it.indicator_id) return;
        on ? selected.add(it.lookup_id) : selected.delete(it.lookup_id);
      });
      render();
    });
    $("#bt-verdict").addEventListener("change", async () => {
      const v = $("#bt-verdict").value;
      $("#bt-verdict").value = "";
      if (!v) return;
      try {
        const d = await setVerdict(itemsById(selected), v);
        if (d) toast(VERDICT_TEXT[v] + " set on " + d.updated + " indicators");
      } catch (e) {
        toast(e.message);
      }
    });
    (async () => {
      const pick = $("#bt-case");
      try {
        ((await api("/api/cases?status=open")).cases || []).forEach((c) => pick.appendChild(el("option", { value: String(c.id), text: c.title })));
      } catch (e) {
        /* new case still works */
      }
      pick.appendChild(el("option", { value: "__new", text: "New case…" }));
    })();
    $("#bt-case").addEventListener("change", async () => {
      const pick = $("#bt-case");
      let choice = pick.value;
      pick.value = "";
      const items = itemsById(selected);
      if (!choice) return;
      if (!items.length) return toast("Select indicators first (X, or the checkboxes)");
      try {
        if (choice === "__new") {
          const title = (window.prompt("Title for the new case", view.name) || "").trim();
          if (!title) return;
          const c = await api("/api/cases", { method: "POST", json: { title: title } });
          choice = String(c.id);
          pick.insertBefore(el("option", { value: choice, text: c.title }), pick.lastChild);
        }
        await api("/api/cases/" + choice + "/indicators", { method: "POST", json: { indicator_ids: items.map((it) => it.indicator_id) } });
        toast("Added " + items.length + " indicators to the case");
      } catch (e) {
        toast(e.message);
      }
    });
    document.addEventListener("keydown", async (e) => {
      if (document.querySelector("dialog[open]") || e.metaKey || e.ctrlKey || e.altKey || e.shiftKey) return;
      const tag = (document.activeElement && document.activeElement.tagName) || "";
      if (tag === "INPUT" && document.activeElement.type !== "checkbox") return;
      if (tag === "TEXTAREA" || tag === "SELECT") return;
      const items = shown();
      if (!items.length) return;
      const k = e.key.toLowerCase();
      let i = items.findIndex((it) => it.lookup_id === cursor);
      if (k === "j" || k === "k") {
        e.preventDefault();
        i = i < 0 ? 0 : (i + (k === "j" ? 1 : -1) + items.length) % items.length;
        cursor = items[i].lookup_id;
        paintCursor();
      } else if (k === "x" && i >= 0 && items[i].indicator_id) {
        e.preventDefault();
        selected.has(cursor) ? selected.delete(cursor) : selected.add(cursor);
        render();
      } else if (k === "enter" && i >= 0 && tag !== "A") {
        e.preventDefault();
        location.href = "/lookup/" + cursor;
      } else if (VERDICT_KEYS[k] && i >= 0) {
        e.preventDefault();
        chain = chain.then(() => bulkKey(k));
      }
    });
    let chain = Promise.resolve();
    async function bulkKey(k) {
      // queued: each key acts on the row the previous one moved to
      const items = shown();
      const i = items.findIndex((it) => it.lookup_id === cursor);
      if (i < 0) return;
      {
        const it = items[i];
        if (!it.indicator_id) return toast("Still looking this one up");
        try {
          await setVerdict([it], VERDICT_KEYS[k]);
          const after = shown();
          const at = after.findIndex((x) => x.lookup_id === it.lookup_id);
          const order = after.slice(at + 1).concat(after.slice(0, at));
          const next = order.find((x) => !decided(x));
          if (next) {
            cursor = next.lookup_id;
            paintCursor();
          } else toast("Every indicator shown has your call");
        } catch (err) {
          toast(err.message);
        }
      }
    }
    render();
    const poll = async () => {
      if (view.done >= view.total) return;
      try {
        const fresh = await api("/api/batches/" + view.id);
        // keep verdicts set in this tab that the poll may not have seen yet
        const mine = {};
        view.items.forEach((it) => decided(it) && (mine[it.lookup_id] = it.verdict));
        fresh.items.forEach((it) => !decided(it) && mine[it.lookup_id] && (it.verdict = mine[it.lookup_id]));
        view = fresh;
        render();
      } catch (err) {
        /* keep the last view; try again */
      }
      setTimeout(poll, 2500);
    };
    setTimeout(poll, 1500);
  }

  function initKeyVault() {
    const dl = $("#kv-download");
    if (!dl) return;
    const out = $("#kv-out");
    const pass = () => ($("#kv-pass") ? $("#kv-pass").value : "");
    const say = (msg) => {
      if (out) out.textContent = msg;
    };
    dl.addEventListener("click", async () => {
      say("Encrypting…");
      try {
        const res = await fetch("/api/keys/backup", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
          body: JSON.stringify({ password: pass() }),
        });
        if (!res.ok) {
          const err = await res.json().catch(() => ({}));
          throw new Error(err.error || res.statusText);
        }
        const blob = await res.blob();
        const name = ((res.headers.get("content-disposition") || "").match(/filename=([^;]+)/) || [])[1] || "osint-desk-keys.json";
        const a = el("a", { href: URL.createObjectURL(blob), download: name });
        document.body.appendChild(a);
        a.click();
        setTimeout(() => {
          URL.revokeObjectURL(a.href);
          a.remove();
        }, 1000);
        say("Saved " + (res.headers.get("x-key-count") || "") + " keys to " + name + ". Keep the password: it cannot be recovered.");
      } catch (err) {
        say(err.message);
      }
    });
    const file = $("#kv-file");
    $("#kv-restore") && file && $("#kv-restore").addEventListener("click", () => file.click());
    file &&
      file.addEventListener("change", async () => {
        const f = file.files && file.files[0];
        file.value = "";
        if (!f) return;
        if (!pass()) {
          say("Type the backup password first, then choose the file.");
          return;
        }
        say("Restoring…");
        try {
          const d = await api("/api/keys/restore", { method: "POST", json: { password: pass(), backup: await f.text() } });
          say("Restored " + d.restored.length + " keys: " + d.restored.join(", ") + ". Reloading…");
          setTimeout(() => location.reload(), 1200);
        } catch (err) {
          say(err.message);
        }
      });
  }

  function initMaintain() {
    const out = $("#m-out");
    if (!out) return;
    async function run(url, body) {
      out.textContent = "Working…";
      try {
        const d = await api(url, { method: "POST", json: body || {} });
        out.textContent = JSON.stringify(d, null, 2);
      } catch (e) {
        out.textContent = e.message;
      }
    }
    const accessForm = $("#access-form");
    accessForm &&
      accessForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          await api("/api/access", { method: "PUT", json: { passphrase: $("#access-pass").value } });
          toast("Access passphrase saved. This browser stays signed in.");
          location.reload();
        } catch (err) {
          out.textContent = "Passphrase not saved: " + err.message;
        }
      });
    $("#access-off") &&
      $("#access-off").addEventListener("click", async () => {
        if (!confirm("Turn off the access passphrase? Anyone who can reach this desk will be able to use it.")) return;
        try {
          await api("/api/access", { method: "DELETE" });
          location.reload();
        } catch (err) {
          out.textContent = "Could not turn it off: " + err.message;
        }
      });
    $("#m-integrity") && $("#m-integrity").addEventListener("click", () => run("/api/maintain/integrity"));
    $("#m-reindex") && $("#m-reindex").addEventListener("click", () => run("/api/maintain/reindex"));
    $("#m-snap") && $("#m-snap").addEventListener("click", () => run("/api/maintain/snapshot"));
    $("#m-prune-dry") &&
      $("#m-prune-dry").addEventListener("click", () =>
        run("/api/maintain/prune", { days: Number($("#prune-days").value) || 30, dry_run: true, strip_raw: true })
      );
    $("#m-prune-raw") &&
      $("#m-prune-raw").addEventListener("click", () =>
        run("/api/maintain/prune", { days: Number($("#prune-days").value) || 30, dry_run: false, strip_raw: true })
      );
    $("#m-prune-del") &&
      $("#m-prune-del").addEventListener("click", () =>
        run("/api/maintain/prune", { days: Number($("#prune-days").value) || 30, dry_run: false, delete_lookups: true })
      );
  }

  // Small, read-mostly surface for ux.js (palette, export, banners).
  window.OSINT = { state: state, api: api, el: el, toast: toast, defang: defang, badgeKind: badgeKind, BADGE: BADGE, relTime: relTime, writeClip: writeClip, liveDetect: liveDetect };

  document.addEventListener("DOMContentLoaded", () => {
    initTheme();
    initRail();
    initAi();
    $$("[data-ai-label]").forEach((n) => {
      if (n.tagName === "SMALL" || n.classList.contains("ai-pill")) {
        if (!n.textContent.trim() || n.hasAttribute("data-ai-label")) n.textContent = n.textContent.trim() || aiLabel();
      }
    });
    const form = $("#investigate-form");
    if (form) {
      form.addEventListener("submit", (e) => {
        e.preventDefault();
        submitLookup();
      });
      $("#ioc") && $("#ioc").addEventListener("input", liveDetect);
      $("#clear-ioc") &&
        $("#clear-ioc").addEventListener("click", () => {
          const input = $("#ioc");
          input.value = "";
          liveDetect();
          input.focus();
        });
      $$(".js-example").forEach((b) =>
        b.addEventListener("click", () => {
          const input = $("#ioc");
          if (input) input.value = b.getAttribute("data-value") || "";
          liveDetect();
          submitLookup();
        })
      );
      $("#copy-iocs") && $("#copy-iocs").addEventListener("click", copyIocs);
      $("#open-graph") && $("#open-graph").addEventListener("click", openGraph);
      $("#refresh-all") && $("#refresh-all").addEventListener("click", () => submitLookup({ force_full: true, trigger: "refresh" }));
      $("#av-verdict") &&
        $("#av-verdict").addEventListener("change", () => {
          const v = $("#av-verdict").value;
          if (v) saveVerdict(v);
        });
      $("#av-note") &&
        $("#av-note").addEventListener("change", () => {
          const v = $("#av-verdict").value;
          if (v) saveVerdict(v);
        });
      $("#ai-assess") &&
        $("#ai-assess").addEventListener("click", async () => {
          const out = $("#ai-out");
          if (!state.current) return toast("Run an investigation first");
          out.classList.remove("hidden");
          out.textContent = "Asking " + aiLabel() + "…";
          try {
            const d = await api("/api/ai/assess", { method: "POST", json: { lookup_id: state.current, pasted: state.pasted } });
            out.textContent = (d.ai && d.ai.label ? d.ai.label + "\n\n" : "") + d.text;
          } catch (e) {
            out.textContent = e.message;
          }
        });
      $("#ai-ticket") &&
        $("#ai-ticket").addEventListener("click", async () => {
          const out = $("#ai-out");
          if (!state.current) return toast("Run an investigation first");
          out.classList.remove("hidden");
          out.textContent = "Asking " + aiLabel() + "…";
          try {
            const d = await api("/api/ai/ticket", { method: "POST", json: { lookup_id: state.current } });
            out.textContent = (d.ai && d.ai.label ? d.ai.label + "\n\n" : "") + d.text;
          } catch (e) {
            out.textContent = e.message;
          }
        });
      autosizeIoc();
    }
    bindKeys();
    hydrateTimes();
    $("#bulk-copy") && $("#bulk-copy").addEventListener("click", copyBulk);
    $$(".js-save-key").forEach((b) => b.addEventListener("click", () => saveKey(b.getAttribute("data-id"))));
    initKeyVault();
    initBatchNew();
    initBatchView();
    const prefill = new URLSearchParams(location.search).get("prefill");
    if (prefill && $("#ioc")) {
      $("#ioc").value = prefill;
      liveDetect();
    }
    const seedEl = $("#ioc");
    if (seedEl && seedEl.dataset.seed && !seedEl.value) seedEl.value = seedEl.dataset.seed;
    const resume = document.body.getAttribute("data-resume");
    if (resume) {
      state.current = resume;
      state.indicatorId = document.body.getAttribute("data-indicator-id");
      $("#live") && $("#live").classList.remove("hidden");
      $("#empty-state") && $("#empty-state").classList.add("hidden");
      fetch("/api/lookups/" + resume)
        .then((r) => r.json())
        .then((b) => {
          const ind = b.indicator || {};
          const lu = { lookup_id: resume, type: ind.type || "ip", value: ind.value || "", origin: "regex" };
          state.lookups = [lu];
          renderExtracted([lu]);
          renderCaseBoard([lu]);
          if (b.analyst) renderAnalyst(b.analyst, b.analyst_history);
          if (ind.id) {
            state.indicatorId = ind.id;
            state.focusLookup = resume;
            renderOrg(b.tags, b.cases);
            renderSeen(b.seen);
          }
        })
        .catch(() => attachStream(resume, $("#cards")));
    }
    initGraph();
    initBulk();
    initMaintain();
    initHistory();
    initOrg();
    initEmail();
    initCases();
    initExports();
    initSuggest();
    refreshQuota();
  });
})();
