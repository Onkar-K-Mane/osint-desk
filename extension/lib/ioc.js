/* Display rules shared with the desk (osint/static/js/app.js). Keep them in step:
   - every claim names its source; there is no blended score (hard rule 1)
   - link-only sources are links, never cards (2)
   - clean / no detections is its own outcome (8)
   - values are shown and copied defanged (11) */

export function defang(v) {
  if (!v) return v;
  return String(v)
    .replace(/https:\/\//gi, "hxxps://")
    .replace(/http:\/\//gi, "hxxp://")
    .replace(/\./g, "[.]")
    .replace(/@/g, "[@]");
}

export const TYPE_LABEL = { ip: "IP", domain: "Domain", url: "URL", hash: "Hash", email: "Email" };

export function badgeKind(r) {
  if (r.skip_reason === "link_only") return "link";
  if (r.status === "not_found") return "notfound";
  if (r.status === "queued") return "queued";
  if (r.skip_reason === "quota_reserved") return "throttled";
  if (r.status === "error") return "error";
  if (r.status === "rate_limited") return "throttled";
  if (r.status === "no_key" || r.status === "skipped") return "skipped";
  const v = r.verdict;
  if (v === "malicious") return "malicious";
  if (v === "suspicious") return "suspicious";
  if (v === "benign") return "benign";
  if (v === "info" || r.style === "informational") return "info";
  if (r.status === "ok") return "clean";
  return "info";
}

export const BADGE = {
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

/* Outcome filters, same buckets as the desk's rollup pills. */
export const OUTCOMES = [
  { key: "malicious", label: "Malicious", mark: "▲", kinds: ["malicious"] },
  { key: "suspicious", label: "Suspicious", mark: "●", kinds: ["suspicious"] },
  { key: "info", label: "Info", mark: "ℹ", kinds: ["info", "benign", "notfound", "queued"] },
  { key: "clean", label: "No detections", mark: "○", kinds: ["clean"] },
  { key: "error", label: "Error", mark: "✕", kinds: ["error", "throttled", "skipped"] },
];

export function outcomeOf(r) {
  const k = badgeKind(r);
  const o = OUTCOMES.find((x) => x.kinds.indexOf(k) >= 0);
  return o ? o.key : "info";
}

export function hiddenCard(r) {
  if (r.skip_reason === "link_only") return true;
  if (r.status === "rate_limited" || r.status === "queued") return false;
  if (r.skip_reason === "quota_reserved") return false;
  const k = badgeKind(r);
  return k === "error" || k === "skipped";
}

export function decisionStance(results) {
  const vis = (results || []).filter((r) => !hiddenCard(r));
  const mal = vis.filter((r) => badgeKind(r) === "malicious");
  const sus = vis.filter((r) => badgeKind(r) === "suspicious");
  const policy = vis.find(
    (r) => r.skip_reason === "private" || /blocked/i.test(r.summary || "") || (r.tags || []).indexOf("policy-block") >= 0
  );
  if (policy && vis.every((r) => r.skip_reason === "private" || hiddenCard(r) || r.provider === policy.provider)) {
    return { cls: "info", title: "Local only", why: "Private or reserved indicator — nothing left this machine. Do not treat silence as clean; just do not query it." };
  }
  if (mal.length) {
    return {
      cls: "malicious",
      title: "Escalate",
      why: mal.length + " source" + (mal.length === 1 ? "" : "s") + " independently marked this malicious. Pivot related infra and check logs before blocking shared services.",
    };
  }
  if (sus.length) {
    return { cls: "suspicious", title: "Investigate", why: "Suspicious hits only — not enough to block alone. Correlate with process, user, or mail telemetry." };
  }
  const answered = vis.filter((r) => r.skip_reason !== "link_only" && badgeKind(r) !== "link");
  // Same rule as the desk: no hits from fewer than 3 reputation/sandbox sources is not "benign".
  const judged = vis.filter((r) => r.evidence && r.evidence.kind !== "context" && ["clean", "notfound", "benign"].includes(badgeKind(r)));
  const stillRunning = (results || []).some((r) => r.status === "queued");
  // an allowlist (popularity, your lists) vouching for it explains a lightweight lookup
  const vouched = vis.some((r) => badgeKind(r) === "benign");
  if (answered.length && judged.length < 3 && !stillRunning && !vouched) {
    return {
      cls: "info",
      title: "Not enough coverage",
      why: "No hits, but only " + judged.length + " reputation or sandbox source" + (judged.length === 1 ? "" : "s") + " answered. Silence here is not evidence of clean.",
    };
  }
  if (answered.length) {
    return { cls: "benign", title: "Likely benign", why: "No malicious or suspicious reputation hits. Confirm it is not dual-use (DNS, CDN, mail) before closing." };
  }
  return { cls: "info", title: "Context only", why: "No reputation answers yet. New infrastructure often looks like this." };
}

/* Each hit keeps the names of the sources that said it. */
export function attributedHits(results) {
  const by = new Map();
  (results || []).forEach((r) => {
    const k = badgeKind(r);
    if (k !== "malicious" && k !== "suspicious") return;
    const s = String(r.summary || r.verdict || "").replace(/\s+/g, " ").trim();
    const key = s.toLowerCase();
    if (!by.has(key)) by.set(key, { summary: s, names: [] });
    const n = r.provider_name || r.provider;
    if (by.get(key).names.indexOf(n) < 0) by.get(key).names.push(n);
  });
  return Array.from(by.values());
}

/* "Agreement" = two or more sources share a tag. Not a merged score. */
export function consensusTags(results) {
  const m = new Map();
  (results || []).forEach((r) =>
    (r.tags || []).forEach((t) => {
      const k = String(t).toLowerCase();
      if (!m.has(k)) m.set(k, new Set());
      m.get(k).add(r.provider);
    })
  );
  return Array.from(m.entries())
    .filter(([, s]) => s.size >= 2)
    .map(([k]) => k);
}

export function safeHttpUrl(u) {
  try {
    const p = new URL(u);
    return p.protocol === "http:" || p.protocol === "https:" ? p.href : null;
  } catch (_) {
    return null;
  }
}

const RANK = { malicious: 0, suspicious: 1, throttled: 2, queued: 3, benign: 4, info: 5, notfound: 6, clean: 7, error: 8, skipped: 9 };
export function sortResults(results) {
  return results.slice().sort((a, b) => (RANK[badgeKind(a)] ?? 5) - (RANK[badgeKind(b)] ?? 5) || String(a.provider_name).localeCompare(String(b.provider_name)));
}
