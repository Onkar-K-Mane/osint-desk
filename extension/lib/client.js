/* Talks to the user's OSINT Desk over its HTTP API.
   The desk owns every decision (detection, policy, sources, AI); this file only moves data.
   Writes carry the session cookie and X-CSRF-Token, exactly like the desk's own pages. */

export const DEFAULTS = { server: "http://127.0.0.1:8080", useAi: false, accessKey: "" };
export const COMMON_PORTS = [8080, 8000, 8081, 8001, 8082];

export class DeskError extends Error {
  constructor(message, { status = 0, kind = "http" } = {}) {
    super(message);
    this.status = status;
    this.kind = kind; // "offline" | "permission" | "not-desk" | "access" | "http"
  }
}

export async function loadSettings() {
  const got = await chrome.storage.local.get(DEFAULTS);
  return { ...DEFAULTS, ...got, server: normalizeServer(got.server || DEFAULTS.server) };
}

export async function saveSettings(patch) {
  if (patch.server) patch = { ...patch, server: normalizeServer(patch.server) };
  await chrome.storage.local.set(patch);
  return loadSettings();
}

export function normalizeServer(raw) {
  let s = String(raw || "").trim();
  if (!s) return DEFAULTS.server;
  if (!/^https?:\/\//i.test(s)) s = "http://" + s;
  const u = new URL(s);
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error("Server must be http or https");
  return u.origin + u.pathname.replace(/\/+$/, "");
}

export function originPattern(server) {
  const u = new URL(server);
  return u.protocol + "//" + u.hostname + "/*";
}

export async function hasHostPermission(server) {
  try {
    return await chrome.permissions.contains({ origins: [originPattern(server)] });
  } catch (_) {
    return false;
  }
}

/* Must be called from a click handler (user gesture). */
export function requestHostPermission(server) {
  return chrome.permissions.request({ origins: [originPattern(server)] });
}

async function probe(server, timeoutMs = 2500) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const r = await fetch(server + "/healthz", { credentials: "include", signal: ctl.signal, cache: "no-store" });
    if (!r.ok) return null;
    const j = await r.json();
    return j && j.name === "OSINT Desk" ? j : null;
  } catch (_) {
    return null;
  } finally {
    clearTimeout(t);
  }
}

/* Try the saved server, then the usual local ports. Returns the first desk that answers. */
export async function discover(saved) {
  const tried = new Set();
  const list = [saved, ...COMMON_PORTS.map((p) => "http://127.0.0.1:" + p)].filter(Boolean);
  for (const s of list) {
    if (tried.has(s)) continue;
    tried.add(s);
    const h = await probe(s, 1200);
    if (h) return { server: s, health: h };
  }
  return null;
}

export class Desk {
  constructor(server, accessKey) {
    this.server = normalizeServer(server);
    this.accessKey = String(accessKey || "").trim();
    this.csrf = null;
    this.info = null;
  }

  /* The desk's optional access passphrase goes in a header on every request. */
  headers(extra) {
    const h = Object.assign({}, extra || {});
    if (this.accessKey) h["X-Access-Key"] = this.accessKey;
    return h;
  }

  url(path) {
    return this.server + path;
  }

  async connect() {
    if (!(await hasHostPermission(this.server))) {
      throw new DeskError("The extension is not allowed to reach " + this.server + " yet.", { kind: "permission" });
    }
    let r;
    try {
      r = await fetch(this.url("/api/session"), { credentials: "include", cache: "no-store", headers: this.headers() });
    } catch (_) {
      throw new DeskError("No desk answered at " + this.server + ". Is it running?", { kind: "offline" });
    }
    if (r.status === 401 || r.status === 429) {
      const msg = this.accessKey
        ? "The desk refused the access passphrase. Check it in the extension's settings."
        : "This desk needs its access passphrase. Enter it in the extension's settings.";
      throw new DeskError(r.status === 429 ? "Too many wrong passphrases. Wait a few minutes." : msg, { kind: "access", status: r.status });
    }
    if (r.status === 404) {
      const h = await probe(this.server);
      if (h) throw new DeskError("This desk (v" + h.version + ") is too old for the extension. Update it.", { kind: "not-desk" });
    }
    const j = await r.json().catch(() => null);
    if (!r.ok || !j || j.name !== "OSINT Desk" || !j.csrf) {
      throw new DeskError("The server at " + this.server + " is not an OSINT Desk.", { kind: "not-desk", status: r.status });
    }
    this.csrf = j.csrf;
    this.info = j;
    return j;
  }

  async request(method, path, body) {
    if (!this.csrf && method !== "GET") await this.connect();
    const opts = { method, credentials: "include", cache: "no-store", headers: this.headers() };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    if (method !== "GET") opts.headers["X-CSRF-Token"] = this.csrf;
    let r;
    try {
      r = await fetch(this.url(path), opts);
    } catch (_) {
      throw new DeskError("Lost the connection to " + this.server + ".", { kind: "offline" });
    }
    const type = r.headers.get("content-type") || "";
    const data = type.includes("json") ? await r.json().catch(() => ({})) : await r.text();
    if (!r.ok) {
      const msg = (data && data.error) || (typeof data === "string" && data) || "HTTP " + r.status;
      throw new DeskError(msg, { status: r.status, kind: r.status === 401 ? "access" : "http" });
    }
    return data;
  }

  get(path) {
    return this.request("GET", path);
  }

  post(path, body) {
    return this.request("POST", path, body || {});
  }

  startLookups(text, useAi) {
    return this.post("/api/lookups", { text, use_ai: !!useAi });
  }

  lookup(id) {
    return this.get("/api/lookups/" + encodeURIComponent(id));
  }

  recent() {
    return this.get("/api/search?q=");
  }

  explainResult(resultId, provider) {
    return this.post("/api/ai/explain", { result_id: resultId, provider });
  }

  explainSummary(lookupId) {
    return this.post("/api/ai/explain-summary", { lookup_ids: [lookupId] });
  }

  setVerdict(indicatorId, verdict, note) {
    return this.post("/api/indicators/" + indicatorId + "/verdict", { verdict, note: note || "" });
  }

  reportText(lookupId) {
    return this.get("/api/lookups/" + encodeURIComponent(lookupId) + "/summary?format=text");
  }

  /* Server-Sent Events over fetch so the session cookie goes along.
     onEvent(name, data) is called per event; resolves when the stream ends. */
  async stream(lookupId, onEvent, signal) {
    let r;
    try {
      r = await fetch(this.url("/api/lookups/" + encodeURIComponent(lookupId) + "/stream"), {
        credentials: "include",
        cache: "no-store",
        headers: this.headers(),
        signal,
      });
    } catch (_) {
      return;
    }
    if (!r.ok || !r.body) return;
    const reader = r.body.getReader();
    const dec = new TextDecoder();
    let buf = "";
    for (;;) {
      let chunk;
      try {
        chunk = await reader.read();
      } catch (_) {
        return;
      }
      if (chunk.done) return;
      buf += dec.decode(chunk.value, { stream: true }).replace(/\r\n/g, "\n");
      let at;
      while ((at = buf.indexOf("\n\n")) >= 0) {
        const block = buf.slice(0, at);
        buf = buf.slice(at + 2);
        let name = "message";
        const data = [];
        block.split("\n").forEach((line) => {
          if (line.startsWith("event:")) name = line.slice(6).trim();
          else if (line.startsWith("data:")) data.push(line.slice(5).replace(/^ /, ""));
        });
        let parsed = null;
        try {
          parsed = JSON.parse(data.join("\n"));
        } catch (_) {
          parsed = data.join("\n");
        }
        onEvent(name, parsed);
        if (name === "done") {
          try {
            await reader.cancel();
          } catch (_) {
            /* already closed */
          }
          return;
        }
      }
    }
  }
}
