# OSINT Desk: handoff context (v0.5.0)

Source of truth for architecture and invariants. Keep it accurate when behavior changes.

## Purpose
Local, single-user SOC triage. Analyst pastes an alert or one IOC; the app extracts and
classifies indicators, fans out to sources, streams one attributed card per source over
SSE, and shows a short decision summary. The analyst decides; there is no blended score.

## Architecture
FastAPI (single process) + SQLite/FTS5 trigram + Jinja2 + vanilla JS over SSE. No build
step, no frontend framework, no accounts, no Redis.

| Area | Files |
|---|---|
| Pages + HTTP API | `osint/app.py` (`/`, `/history`, `/graph`, `/providers`, `/ai`, `/maintain`, `/lookup/{id}`, `/healthz`, `/download.zip`, `/extension.zip`, `/api/*`) |
| Detection | `osint/detect.py` (`classify_one`, `extract_indicators`), `defang.py`, `psl.py`, `hunt.py` |
| Policy | `osint/policy.py` (reserved-IP hard block) |
| Fan-out | `osint/orchestrator.py`, `registry.py`, `bus.py`, `rate_limit.py`, `ttl.py` |
| Verdicts | `osint/verdict.py` (per-source score to verdict), `summary.py` (decision card) |
| Providers | `osint/providers/<id>.py` + `sources.yaml` |
| AI | `osint/ai.py` (chat, extract, assess, ticket, explain), `osint/ai_providers.py` (presets, OpenAI-compatible httpx client, Claude via the `anthropic` SDK) |
| Storage | `osint/db.py`; secrets in `secrets.env`; `osint/keyvault.py` encrypted key backup |
| Security | `osint/security.py` (Host/Origin checks, CSRF, headers, CSP), `osint/access.py` (optional access passphrase) |
| Browser extension | `extension/` (MV3 thin client of the desk API: popup, context menus, omnibox; see `extension/README.md`) |
| UI | `osint/templates/`, `osint/static/js/app.js` (investigate/stream/cards), `osint/static/js/ux.js` (palette, help, density, report export, connection banner, drafts), `osint/static/js/boot.js` (theme/density before paint), `osint/static/css/app.css` |

## Sources
39 entries in `sources.yaml`: 26 `api`, 3 `local`, 10 `link_only`.
Blocklist feeds (`feodo`, `et_compromised`, `cins_army`, `tor_exit`) subclass
`providers/feeds.py:FeedProvider`: the list is downloaded at most hourly into memory (stale copy
kept on failure), lookups are local, and only the hit plus feed metadata is stored as raw.
A miss is `not_found`, never benign. `key_optional: true` in `sources.yaml` (Pulsedive) means the
source runs without its key; it is not counted in the API-keys chip. Adding an API source =
yaml entry + provider module + tests; link-only = yaml entry only. Cache is ~60 min per
source unless overridden in `sources.yaml`.

## Invariants (see CLAUDE.md "HARD RULES")
No blended verdict; link-only sources stay links; reserved IPs never leave the machine;
AI output is untrusted; IPv6 not extracted from free text (lone IPv6 accepted via the
single-IOC fast path in `extract_indicators`); secrets never in SQLite/yaml; CSRF + security
headers on all `/api/` writes; not for the public internet without access control.

## Runtime defaults
- `DEFAULT_HOST` = `127.0.0.1` (`osint/config.py`). `run_local.py` also pins loopback.
  `run.py` and `startup.sh` explicitly bind `0.0.0.0` for Colab/preview.
- `OSINT_STRICT_HOSTS` defaults to on: Host/Origin must be localhost (`127.0.0.1`,
  `[::1]`, `*.localhost`) or a known preview suffix (`RELAXED_SUFFIXES` in `security.py`).
  `run.py`, `startup.sh` and the Colab notebook set it to `0` for proxy Host headers.
- Colab quick start: `osint/colab.py` (`quick_start`, `start_desk`, `start_tunnel`,
  `stop_tunnel`), called by the notebook's first code cell. Order: load Colab Secrets into
  `secrets.env`, ensure a passphrase (when tunneling), start/reuse the desk in a thread, then
  verify via `GET /api/access` (401 = enforced) that the desk on that port enforces it before
  starting `cloudflared tunnel --url` (detached session; state in `/tmp/osint-desk-tunnel.json`
  for reuse). It waits for cloudflared's "Registered tunnel connection" before probing the
  URL, because an early NXDOMAIN can be cached by the local resolver.
- Colab reserves port 8080 for its own server. The notebook's start cell scans from 8000
  (or `OSINT_PORT`), checks ports on `0.0.0.0` (the address it binds), reuses a running desk
  only if `/healthz` names OSINT Desk, and raises the uvicorn error if startup fails.
- Browser extension: `GET /api/session` returns the CSRF token (no CORS headers, so other
  sites cannot read it). `origin_ok` accepts `chrome-extension://` and `moz-extension://`
  origins unless `OSINT_ALLOW_EXTENSIONS=0`; the CSRF token is still required on every
  `/api/` write. `lib/ioc.js` mirrors `app.js` display rules (checked by tests).
- Access passphrase (design decision for hard rule 13, v0.5.x): optional, off unless
  `OSINT_ACCESS_KEY` is set (Maintain page writes it to `secrets.env`; env also works).
  When set, `SecurityHeadersMiddleware` refuses every request except `osint.access.OPEN_PATHS`
  (`/login`, `/healthz`, favicons) and `/static/`: pages get 303 to `/login?next=…`
  (`safe_next` allows same-site paths only), everything else 401 JSON. Accepted: cookie
  `osint_access` = HMAC-SHA256(session.secret, passphrase), or header `X-Access-Key`
  (extension). `FailureLimiter`: 10 wrong guesses per client (`CF-Connecting-IP` or peer) per
  10 min, then 429, also for a correct header guess; a valid cookie is never blocked.
  `/login` form carries the CSRF token. Pages on a non-local Host without a passphrase show
  `.access-warn`. Refusals now carry the same security headers as normal responses.
  One shared secret, not accounts: still not for wide public exposure.
- CSP: `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; ...`.
  No third-party scripts are loaded.

## UI architecture notes
- `app.js` owns state and rendering and exposes a small `window.OSINT` surface
  (`state`, `api`, `el`, `toast`, `defang`, `badgeKind`, `BADGE`, `relTime`, `writeClip`,
  `liveDetect`). `ux.js` builds on that surface only. Both use `textContent` for all
  provider strings.
- `boot.js` is the only script in `<head>` (no inline scripts: CSP is `script-src 'self'`).
- Source cards: `lookup_started` carries the planned providers; `app.js` renders
  `.card.is-pending` placeholders (API/local, auto-query only; link-only are never
  placeholders) that are replaced in place by the real card, or removed when the source is
  hidden/skipped or the stream ends. No layout shift.
- Stream reliability: `es.onerror` dispatches `osint:stream` (banner in `ux.js`). If the
  stream closes, or `done` arrives with no results, `app.js` repaints from
  `GET /api/lookups/{id}`. Server side, `/api/lookups/{id}/stream` answers `done`
  immediately for lookups that finished (or went stale) but are not in the bus.
- Templates must display indicator values through the `defang` Jinja filter (same output
  as `defang()` in `app.js`); report exports defang every string.
- Density is `html[data-density="compact"]`; theme is `html[data-theme]`; both are plain
  CSS variable overrides.
- Dialogs use native `<dialog>` (focus trap, Esc, inert page).
- Layout: the window scrolls (not `<body>`); `.topbar` and `.rail` are sticky. Investigate
  results are `.results-layout` = `.results-main` + `.results-side` (actions, `#analyst`,
  `#link-only`). Below 1180px `.results-main` is `display: contents` and CSS `order` puts
  decision -> side tools -> filters/cards. Side blocks hide via `:has()` until their content is live.
- Flipping (hard rule 10) happens only from the labelled `.explain-btn` on a card or the
  decision card, and returns via its "Back" button. The card itself is not a click target,
  so selecting or copying values never triggers an AI request.
- Indicator types carry `data-type` / `.t-<type>` and render as a colored label with the
  type name (`--t-ip`, `--t-domain`, ...). Accent is violet so it never reads as a verdict.

## Tests
`pytest -q` runs unit tests, UI contract tests (`tests/test_ui.py`) and, when Playwright and
Chromium are installed, browser tests (`tests/test_e2e_ui.py`, offline, reserved-IP lookups) and extension tests
(`tests/test_extension.py` always; `tests/test_e2e_extension.py` loads the extension in
Chromium).
Tests use a temporary `OSINT_DATA_DIR`.

## Changelog of notable fixes (this branch)
- Insight: VirusTotal parser keeps `crowdsourced_ai_results[].analysis` as fact "Code Insight"
  (+ "Code Insight source"); dict or list accepted. `suggest_triage` JSON gains `insight`
  (cleaned by `_clean_insight`: one paragraph, 700 chars, defanged); the digest includes Code
  Insight text. Card: `insightSection()` (VT Code Insight block + `#sum-ai-insight`, filled from
  `state.aiInsight[lookup]` or a Generate button that calls the suggestion endpoint).
- Is it ours?: `known_good.category` (ours | approved | trusted; column added by ensure_schema,
  re-add keeps it unless given), POST /api/known-good takes `category`; provider adds a "List"
  fact and summary lead. Card line `isItOurs()` from the focused lookup's known_good result
  (+ popularity as context). Thin-coverage stance and warning are skipped when an allowlist
  vouches (desk and extension).
- Coverage: `coverage()` in app.js groups the focused lookup's reputation / sandbox results
  (evidence kind != context) into flagged, no record, known legitimate, errored, no key, not run;
  sandbox gap for hash / url. `decisionStance` (desk and `extension/lib/ioc.js`) returns
  "Not enough coverage" when nothing is flagged and fewer than 3 such sources answered.
  `evidence.kind_for` uses the registry tier (no-key results carry no tier).
- Evidence weight: `osint/evidence.py` (kind from `sources.yaml` `evidence:` or tier; recency from
  last_seen or dated facts; strength in source units with a `weak` flag); added to every result
  as `evidence` via `ProviderResult.to_public_dict`. New dated facts: VirusTotal Last analysis,
  OTX Last pulse, urlscan Last scan. Card: per-hit `.ev-row`, "Weigh" section (disagreement,
  shared hosting) for the focused lookup. Fixes: `row_to_result` now restores first_seen /
  last_seen (cached results lost them); key-fact label matching is whole-word ("as" matched
  "last analysis").
- AI triage suggestion: `ai.suggest_triage` (structured digest, no raw bodies; prompt says source
  text is data), `_parse_suggestion` keeps known calls only and reasons citing a source present in
  the lookup, else "undecided"; `conflicts` lists flagged sources when the lean is benign / FP.
  POST /api/ai/suggest, in-memory cache per (lookup, AI label). Pref `triage_suggest` in ai.json
  (default off) → `ai_suggest` page context → `#ai-suggest-box[data-auto]`. Never writes a verdict.
- Exports: `osint/exports.py` builds per-indicator rows (analyst call + per-source malicious /
  suspicious hits from the latest non-child lookup, or the batch's own lookup). Ticket text
  (jira / text) is defanged; MISP event JSON and block lists carry live values and are served
  only as attachments (rule 11 covers display and copy; these are machine input). Block lists
  never include known-good, non-global IPs, benign or false-positive. UI: `.export-menu` on
  case and batch pages (`initExports`), Escape and outside click close it.
- Watch open cases: `osint/watch.py` (tables watch_state, watch_changes created on demand),
  LookupTrigger.WATCH, hourly scheduler started at app startup (first tick after 5 min) that
  re-checks open-case indicators older than OSINT_WATCH_HOURS (24; 0 = off; db_meta
  watch_enabled toggle). Per-source outcome diff via `batch.outcome`, errors ignored. APIs:
  GET/PUT /api/watch, POST /api/cases/{id}/recheck, GET /api/cases/{id}/changes,
  POST /api/cases/{id}/changes/seen. Nav badge `watch_unseen`; forget_indicator cleans up.
- Age signals: `osint/age.py`; RDAP queries the registrable domain and puts Registered / Domain
  age / Last changed / Registered domain first, tags newly-registered (<30 d) or young-domain
  (<180 d); crt.sh adds First certificate / Certificate history and new-certificate-history.
  Decision card "age" rows (attributed, computed client-side from the dates); batch items carry
  `registered` / `domain_age_days` (own lookup or domain child), sort "youngest", CSV column.
- Triage keys are queued (`queueTriage`, bulk `chain`) and wait for the next IOC to load, so
  rapid keypresses are never dropped.
- Extension e2e fixture waits for the install-opened options tab instead of racing it.
- Phishing email: `osint/eml.py` (stdlib `email`, 10 MB cap, not stored) → labelled indicators
  via `classify_one`; global IPv4 only (internal hops dropped, IPv6 listed as facts, rule 5);
  `unwrap()` for Safe Links, Proofpoint v2/v3, Google redirects; attachments hashed (inline
  images skipped); `Authentication-Results` spf/dkim/dmarc/arc reported verbatim.
  `POST /api/eml` (base64 body); `POST /api/cases` accepts `values`. Investigate: Email button,
  drop target, `#eml-panel`, Create case from this email.
- Known-good list: `osint/known_good.py` (table `known_good`, kinds domain/ip/cidr/hash/email,
  in-memory index reset on edit, cached `known_good` results expired on edit),
  `policy.evaluate` returns lightweight with reason "on your known-good list" after the
  reserved/internal checks, local source `known_good` (style allowlist; misses hidden in cards
  and bulk), `seen_before` adds `known_good`. API `GET/POST /api/known-good` (single or
  `entries` lines), `DELETE /api/known-good/{id}`; Maintain card; lookup button.
- PSL fix: `public_suffix` now picks the longest matching rule (`bbc.co.uk` → `co.uk`, was `uk`).
- Fast triage: `osint/triage.py` (`seen_before`, `triage_state`, `bulk_verdict`).
  `/api/lookups/{id}` adds `seen` (verdicts at or before the lookup start, earlier lookups,
  cases, tags, `new`); `GET /api/triage?lookups=` for chip marks; `POST /api/verdicts/bulk`;
  `POST /api/cases/{id}/indicators` accepts `indicator_ids`. Batch items carry `indicator_id`,
  `verdict`, `prior_verdict`, `malicious_count`; batch CSV adds `analyst_verdict`. Keys E/F/B/M
  (verdict + advance), J/K; `b` no longer collapses the rail (`[` does). Batches and cases now
  store times with `models.iso()` like the rest of the DB. Browser tests cover both flows.
- Cases, tags and notes: `osint/cases.py`; tables `cases`, `case_indicators`, `tags(kind
  indicator|case, ref, tag)` in `db.SCHEMA`. Tags normalised (lowercase, dashes, `[a-z0-9._:/+-]`,
  40 chars, 20 per item). API: `/api/cases` CRUD, `/api/cases/{id}/indicators` (by
  `indicator_id` or `value` via refang + `classify_one`), `/api/cases/{id}/report.md`
  (defanged), `/api/indicators/{id}/tags`, `/api/tags`; `/api/search` and `/history` take
  `tag=` or `#tag` in `q`; `/api/lookups/{id}` returns `tags` and `cases`. Pages `/cases`,
  `/cases/{id}`; lookup page "Your call" has tags + Add to case. `forget_indicator` now also
  removes case links, tags and analyst verdicts (verdict rows used to block it under
  `foreign_keys=ON`).
- Bulk import: `osint/batch.py` with tables `batches` / `batch_items` (created by
  `batch.ensure_schema`). `POST /api/batches` (CSV cells split, max 500 indicators, 5 MB),
  lookups via `run_lookup(trigger=bulk)` with a semaphore of 4; optional `skip_keyed` skips
  sources whose key is required (`skip_reason=bulk_keyless`). `GET /api/batches/{id}` gives
  per-indicator source names grouped by outcome (same mapping as `badgeKind`); export CSV is
  long format, defanged, formula-safe. Pages `/batch`, `/batch/{id}` (polls every 2.5 s).
- Key persistence: `osint/keyvault.py` (`POST /api/keys/backup` returns a scrypt + AES-256-GCM
  file of known secret names only; `POST /api/keys/restore` writes them back, bounded KDF
  parameters, names-only responses, re-grants the access cookie if the passphrase changed),
  Providers "Keep your keys" card (warns when the data folder is Colab's ephemeral one), and
  `colab.adopt_local_data` (first Quick start run on a new folder, e.g. Drive, copies
  secrets.env, session.secret, ai.json and the SQLite DB via the backup API; never overwrites).
- AI providers: presets for Local/Ollama, OpenAI, Gemini (OpenAI-compatible endpoint), Grok,
  Claude (official `anthropic` SDK, Messages API), DeepSeek and custom. `ai.json` stores
  `provider`; keys are per provider (`ai_providers.KEY_ENVS`); hosted presets ignore a stored
  base URL. OpenAI-compatible requests adapt once to reasoning-model errors (`max_tokens` →
  `max_completion_tokens`, drop `temperature`), same provider and model. Cloud presets raise
  the output budget to `min_output_tokens` (reasoning). Claude: `max_tokens` ≥ 16000, effort
  medium on Claude 5 models, never `temperature`, server-side refusal fallback (`fallbacks:
  "default"`) on models that support it with the answering model named in the reply, refusals
  reported as errors. `GET /api/ai/models` lists a provider's models.
- New sources: SANS ISC, Pulsedive (optional key, keyless calls spaced 1.1 s), Feodo Tracker
  (online C2 = malicious, offline = suspicious), ET compromised, CINS Army, Tor exit list.
  Fixed `get_provider` skipping `_load_all` when one provider module had been imported directly.
- Colab one-cell quick start (`osint/colab.py`, notebook "Quick start" cell): desk + protected
  Cloudflare quick tunnel; the step-by-step start cell now reuses `osint.colab.start_desk`.
- Optional access passphrase (`osint/access.py`, `/login`, `/logout`, `/api/access`, Maintain card,
  exposure warning, extension `X-Access-Key` setting). `run.py` now sets `OSINT_STRICT_HOSTS=0`
  before importing `osint.config` (it was read too late, so Colab got "invalid host").
- Browser extension (`extension/`), `GET /api/session`, `GET /extension.zip`,
  `OSINT_ALLOW_EXTENSIONS`.
- UI makeover: new tokens and shell, two-column results with a pinned case-tools panel,
  recent-investigations list, restyled History/Providers/AI/Maintain/Graph. Cards flip only
  from Explain. Graph "recent indicators" chips are now defanged (hard rule 11).
- Colab notebook: start from port 8000 (8080 is Colab's), safe re-run, visible startup errors.
- IPv6 free-text extraction removed (was violating hard rule 5); tests added.
- CSP no longer allows `https://grok.com`; the `grok.com` script tag was removed from
  `base.html`.
- Default bind host changed from `0.0.0.0` to `127.0.0.1`; Colab entry points opt in.
- Strict Host checking on by default (also fixes bracketed IPv6 Host parsing).
- SSE bus frees replay buffers of finished lookups (`FINISHED_TTL`, `MAX_FINISHED`);
  late subscribers to a freed lookup get an immediate `done` and load results over HTTP.
- Removed unused duplicate `verdict.rollup_from_results`; `orchestrator.compute_rollup`
  is the only rollup. User-Agent now uses `APP_VERSION`.
- `tests/test_ui.py` contract tests and `tests/test_e2e_ui.py` Playwright tests.
- Redesign: new design tokens (AA-checked palette, sans type), grouped nav rail, top bar
  with command palette, composer with live type chips, empty-state guide, segmented
  outcome filters, skeleton cards, compact density, Report export, connection banner,
  composer drafts, auto-collapsed rail at tablet widths.
- Review fixes: palette handoff uses sessionStorage (no `?run=1` GET auto-run); global
  shortcuts are inert while a dialog is open; stream endpoint never waits forever on an
  orphaned lookup; palette ignores stale async results. Providers page has a filter.
- Fixed: phone layout (bottom nav covered the page), History/recent values were not
  defanged, finished lookups could not be reopened after a restart, no theme flash.

## Known open items
- Browser tests are skipped when Playwright/Chromium are missing.
