# OSINT Desk

Local, single-user SOC desk. Paste an alert or one IOC (IP, domain, URL, hash, email).
The app extracts indicators, queries up to 39 sources in parallel and shows **one card
per source** plus a short decision summary. It never blends sources into one score.

## Run

```bash
pip install -r requirements.txt
python3 run_local.py          # http://127.0.0.1:8080
pytest -q

# optional browser tests (palette, streaming, export, restart repaint, phone layout, extension)
pip install -r requirements-dev.txt && python3 -m playwright install chromium
```

**Colab, one cell:** open `notebooks/OSINT_Desk_Colab.ipynb` and run **Quick start**. It
clones or updates the repo, installs requirements, optionally keeps data in Google Drive,
starts the desk, and (with `OPEN_TUNNEL = True`) opens a Cloudflare quick tunnel for the
browser extension. It never opens a tunnel unless the desk enforces an access passphrase:
it takes `OSINT_ACCESS_KEY` from Colab Secrets or asks for one. API keys saved in Colab
Secrets are copied into `secrets.env`. Re-running reuses the desk and tunnel; the public
link changes after a runtime restart. Stop the tunnel with
`from osint.colab import stop_tunnel; stop_tunnel()`.

Colab / preview: `python3 run.py` or `bash startup.sh` bind `0.0.0.0:8080`.
In Colab, port 8080 is taken by Colab's own server: the notebook picks the first free
port from 8000; with `run.py` set it yourself, e.g. `OSINT_PORT=8000 python3 run.py`.
`osint.config.DEFAULT_HOST` is loopback (`127.0.0.1`); only those two entry points opt in
to all interfaces. **Not safe for the public internet without access control.**

## Using the desk

| Key | Action |
|---|---|
| `/` | focus the input (or history search) |
| `Ctrl/Cmd` + `Enter` | run the lookup |
| `Ctrl/Cmd` + `K` | command palette: run an IOC, search history, jump to a page, export |
| `?` | shortcut help |
| `[` | collapse / expand navigation |
| `1`..`6` | filter extracted IOCs by type |
| `Esc` | close a dialog or modal |

Also: live type chips while you paste, skeleton cards that hold each source's place as it
streams in, a compact/comfortable density toggle, **Report** download (Markdown or JSON,
always defanged, one section per source, no blended score), and a composer draft that
survives a reload. Theme and density persist and apply before first paint.

Results use two columns on wide screens: the decision card and source cards on the left,
and a pinned side panel with actions, **Your call** (your verdict and note) and the
link-only sources. Below 1180px they stack: decision, case tools, then the cards.
**Explain** on a card or on the decision flips it to the configured AI's explanation;
clicking card text never does that, so values can be selected and copied safely.

## Browser extension

`extension/` is a Manifest V3 extension (Chrome, Edge, Firefox 121+) that puts the desk in
the toolbar: a lookup popup (`Alt+Shift+O`, pre-filled with the page selection),
**right-click → Look up in OSINT Desk** on selected text, links or the page, and an `osint`
address-bar keyword. It shows the extracted tray, the decision card, per-source rows with
AI Explain, link-only sources, and your verdict. It talks only to your desk; the desk does
every lookup. Load `extension/` unpacked, or download it from the running desk at
`/extension.zip`. See [`extension/README.md`](extension/README.md).

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `OSINT_HOST` | `127.0.0.1` (`0.0.0.0` via `run.py`/`startup.sh`) | bind address |
| `OSINT_PORT` | `8080` | port |
| `OSINT_DATA_DIR` | `data/app` | SQLite, `secrets.env`, `session.secret`, `ai.json` |
| `OSINT_STRICT_HOSTS` | `1` (`0` via `run.py`/`startup.sh`/Colab) | `1` accepts only localhost and known preview suffixes; `0` accepts any Host |
| `OSINT_WATCH_HOURS` | `24` | how often open cases are re-checked; `0` turns watching off |
| `OSINT_ACCESS_KEY` | unset | optional access passphrase (see below); usually set from **Maintain**, stored in `secrets.env` |
| `OSINT_ALLOW_EXTENSIONS` | `1` | `1` lets the browser extension's origin (`chrome-extension://`, `moz-extension://`) write to `/api/`, still with the CSRF token; `0` refuses it |

API keys live in `<data dir>/secrets.env` (never in SQLite or `sources.yaml`).

### Fast triage

- **Your call from the keyboard:** on a lookup, `E` escalated, `F` false positive, `B` benign,
  `M` monitoring. With several extracted IOCs the desk saves the call, marks the chip and jumps
  to the next IOC without one; `J`/`K` move between IOCs. (`[` collapses the navigation.)
- **Seen before:** a banner on every lookup shows your own earlier verdict (with its note and
  when), earlier lookups, cases and tags, or says it is the first time. It is your history,
  never a source score.
- **Bulk import table:** a *Your call* column (with any earlier verdict), sort by most sources
  malicious or undecided first, select rows (`X` or checkboxes) to set a verdict or add them to
  a case in one go, and the same `J`/`K`/`E`/`F`/`B`/`M` keys with auto-advance.

### Evidence weight on the decision card

Each hit under **Why** shows how much it is worth, in that source's own terms:
- **strength**, e.g. "2/90 engines · weak" or "confidence 25% · weak"
- **evidence kind**: multi-engine scan, curated blocklist, community reports, sensor network,
  reputation score or sandbox run (`evidence:` in `sources.yaml`)
- **recency**, e.g. "last analysed 3 years ago · old" (old means over a year) or "on the current list"

Below that, **Weigh** spells out a disagreement for the focused indicator, for example "Flagged by
VirusTotal (malicious, 2/90 engines, weak or old); no record in URLhaus, ThreatFox". It adds
"⚠ Every hit is weak or old" when that's true. It also flags **shared hosting** (Cloudflare, AWS,
Azure, other CDNs and hosters, or an AbuseIPDB usage type), where a hit on the IP may concern
another site. Every line names its source; nothing is merged into a score.

### Is it ours?

Near the top of the decision card: **Is it ours? Yes, ours**, **Expected: approved app or vendor**,
**Known good for you**, or **Not on your lists**. A popular site adds "widely used site per
Popularity allowlist". The answer comes from your lists on **Maintain → Ours and known good**: pick
*List as* (Ours / Approved app or vendor / Known good) when adding, or use **Add to your lists…**
on a lookup. Entries added before this change count as *Known good*. When one of your lists or the
popularity allowlist vouches for an indicator and nothing flagged it, the quick lookup stays
"Likely benign" and isn't marked as thin coverage.

### Coverage on the decision card

**Coverage** says who actually answered for the focused indicator: "1 of 4 reputation and sandbox
sources answered: 1 no record", then which errored, which didn't run for lack of an API key (with
a link to Providers) and which a quick lookup skipped. With no hits from fewer than 3 answering
reputation or sandbox sources, the card says **Not enough coverage** instead of "Likely benign",
and so does the extension. For a file or URL that no sandbox or scan has seen, it says so and
links to the sandboxes in *Query in source* (ANY.RUN).

### Domain and certificate age

The decision card shows how old the domain registration is (RDAP) and when its first
certificate appeared (crt.sh), each named by source; under 30 days is marked
**⚠ Newly registered**. RDAP now queries the registered domain, so `login.evil.com` gets
`evil.com`'s record. RDAP adds the tags `newly-registered` (< 30 days) or `young-domain`
(< 180 days); crt.sh adds `new-certificate-history`. Bulk import shows the registration age under
each indicator (also for URLs, via their host), can sort **Youngest domain first**, and the CSV
gains `domain_registered`.

### Phishing email (.eml)

On Investigate, press **Email (.eml)** or drop an `.eml` file on the input box. The desk parses
it locally (the email is not stored) and looks up every indicator, each labelled with where it
came from: sender IP (first external `Received` hop), relay IPs, `X-Originating-IP`, From /
Reply-To / Return-Path / Message-ID addresses and domains, links in the text and HTML (Microsoft
Safe Links, Proofpoint URL Defense and Google redirects unwrapped to the real target) and
attachment SHA-256 hashes. The panel also shows SPF / DKIM / DMARC as the receiving server
recorded them and flags a Reply-To or Return-Path domain that differs from From. Internal hops
and IPv6 addresses are listed but not looked up. **Create case from this email** makes a case
tagged `phishing` with the header summary as notes. Outlook `.msg` files: save as `.eml` first.

### Known good for us

Maintain → **Known good for us** holds your organisation's domains (subdomains included), IP
addresses and CIDR ranges (no wider than /8), vendor domains, file hashes and email addresses,
one per line with an optional `# note`; or press **Known good for us** on a lookup. A match gets
its own **Your known-good list** card (benign, attributed to your list), a "Known good for us"
line in the seen-before banner, and a lightweight lookup that skips keyed and quota APIs until
you run a full lookup. Reserved addresses are still blocked first; public suffixes such as
`co.uk` are refused.

### Insight on the decision card

The **Insight** section at the top of the decision card holds up to two short explanations, each
labelled with who wrote it:
- **VirusTotal Code Insight**: VirusTotal's own AI summary of what a file's code does
  (`crowdsourced_ai_results`), when VirusTotal has one for a hash. It is shown as third-party AI,
  clamped to four lines with **Show more**, and defanged.
- **✦ <your AI> insight**: two or three plain sentences on what the indicator is and what the
  named sources show. It comes from the same single request as the triage suggestion below
  (VirusTotal's Code Insight is part of what the AI reads). It runs automatically when
  *AI → Insight and triage suggestion* is on; otherwise press **✦ Generate insight**. The text is
  untrusted AI output, defanged, and never changes a verdict.

### AI triage suggestion (opt-in)

Off by default. Switch it on under **AI → Triage suggestion**, or press **Suggest a call (AI)**
under *Your call* for a single lookup. The AI gets each source's outcome, summary and a few facts
(no raw bodies) and replies with a call, a confidence and reasons. The desk keeps a reason only if it
names a source from this lookup, and shows a call only if at least one reason survives; otherwise
it shows "No suggestion". If the AI leans benign or false positive while a source flagged the
indicator, that source is shown as **⚠ Conflicts with**. The suggestion is labelled with the AI
provider's name and is **never applied**: you still press E/F/B/M. One request per lookup, cached
per lookup and provider; **Ask again** forces a new one.

### Exports

Every case and every bulk import has an **Export** menu:

- **Copy for Jira** (wiki-markup table) and **Copy for ServiceNow / plain** put ticket text on the
  clipboard: counts by your call, then each indicator (defanged), your call, and what each named
  source flagged. Notes are included for cases.
- **Download MISP event JSON** (import with "Add event from JSON"): TLP tag of your choice,
  distribution "your organisation only", unpublished. `to_ids` is set only for indicators you
  escalated, and each attribute's comment says which sources flagged it.
- **Download block list**: from what you escalated (optionally plus monitoring), all types with
  `# ip` headers or a bare list for one type. Known-good entries, non-global IPs and anything you
  marked benign or false positive are always left out.

MISP files and block lists contain **live values**, because a firewall, EDR or MISP can't match
`evil[.]com`. That's why they are file downloads only and never shown on the page or copied.
API: `GET /api/cases/{id}/export` and `GET /api/batches/{id}/export` with
`format=jira|text|misp|blocklist`, `tlp=`, `verdicts=escalated,monitoring`, `type=ip|domain|url|hash`.

### Watch open cases

Indicators in **open** cases are re-checked every 24 h (`OSINT_WATCH_HOURS`; switch it off on the
Cases page or with `0`). A change is one named source moving between outcomes, e.g.
"ThreatFox: ○ no detections → ▲ malicious"; errors and newly added sources are not changes, and
nothing is merged into a score. Changes appear on the case (**Changes**, with **Re-check now** and
**Mark all seen**), as a count on the case list and as a badge on the **Cases** nav link. Re-checks
use normal lookups, so caching, quota reserves and the reserved-IP block all apply, and they
don't count as "looked up before" in the seen-before banner. At most 200 indicators per run.

### Cases, tags and notes

**Cases** (`/cases`) group indicators under a title with an open/closed status, tags and one
notes field (saved automatically as you type). Add indicators on the case page (defanged input
is fine; they are recorded, not looked up, until you open them) or from any lookup under
*Your call* → **Add to case**, where you can also **tag** the indicator. History filters by tag
(the tag picker, or `#phishing` in the search box), and the case list filters by status, tag
and text. **Copy report** / **Download .md** gives a defanged Markdown case summary. Deleting a
case keeps its indicators and lookups in history. Your analyst text never changes any
source's result.

### Bulk import

**Bulk import** (`/batch`) takes a CSV, TSV or text file (or pasted text) of up to 500
indicators. Every cell is scanned, defanged values are accepted, and each indicator is looked
up like a normal search (cache, quotas and the reserved-IP block all apply), four at a time.
The table shows, per indicator, which sources said malicious, suspicious, info, no detections
or failed, by name; it never merges them into one score. Filter by outcome, open any row's full
lookup, or download a CSV (one row per indicator and source, defanged, safe to open in a
spreadsheet). **Keyless sources only** saves your API quotas for manual lookups.

### Keeping keys across restarts

Colab wipes `/content/osint-desk-data` when the runtime restarts. Three ways to enter keys once:

- **Google Drive:** run the notebook's Quick start with `USE_DRIVE = True`. Keys, history and the
  passphrase live in Drive; the first run copies what the default folder already holds.
- **Colab Secrets:** save each key under its name (e.g. `VT_API_KEY`, `ANTHROPIC_API_KEY`) in
  the key panel; Quick start loads them on every run.
- **Encrypted backup file:** Providers → *Keep your keys* → **Download backup** writes every key
  (sources, AI providers, access passphrase) to one file encrypted with your password
  (scrypt + AES-256-GCM). **Restore from file** puts them back on any desk. Only known key names
  are restored; the password cannot be recovered.

### Access passphrase (for tunnels and proxies)

The desk has no accounts and is meant for your own machine. If you reach it through a
tunnel (e.g. a Cloudflare quick tunnel from Colab), set an **access passphrase** on the
**Maintain** page (at least 12 characters). Then every page and API call needs it:
browsers sign in once at `/login` (a signed, `HttpOnly`, `SameSite=Lax` cookie for 14 days,
`Secure` over HTTPS), and the browser extension sends it from its settings as
`X-Access-Key`. Only `/login`, `/healthz` (name and version) and static files stay open.
Ten wrong passphrases from one client in 10 minutes are refused with 429. Changing the
passphrase signs every browser out. With no passphrase set, nothing changes; a desk
opened on a non-local address shows a warning until you set one. This is one shared
secret, not user accounts; it does not make the desk safe to publish widely.

## Sources

`sources.yaml` lists 39 entries: 26 API, 3 local, 10 link-only.
No key needed for SANS ISC, Pulsedive (a free `PULSEDIVE_API_KEY` raises its 1 request/second
limit), and four blocklist feeds (Feodo Tracker C2s, ET compromised IPs, CINS Army, Tor exit
list) that are downloaded hourly and checked locally, so the looked-up IP is never sent. Link-only sources
(ANY.RUN, HIBP, Talos, Censys, Shodan, X-Force, Spamhaus, MxToolbox, URLVoid, HE BGP) are
links, never API calls. Reserved IPs (private, loopback, link-local, multicast, reserved)
are blocked with a policy card and no external request.

## Behavior notes

- Defanged input is accepted; display and copy are defanged.
- IPv6 is **not** extracted from free text; a lone pasted IPv6 can still be looked up.
- Optional AI explains data. On the **AI** page pick one provider: Local (Ollama), OpenAI
  (ChatGPT), Google Gemini, xAI Grok, Anthropic Claude, DeepSeek, or any OpenAI-compatible
  server. Each has its own key (`OPENAI_API_KEY`, `GEMINI_API_KEY`, `XAI_API_KEY`,
  `ANTHROPIC_API_KEY`, `DEEPSEEK_API_KEY`; `AI_API_KEY` for local/custom) in `secrets.env`, and
  hosted providers use their fixed endpoint, so a key only goes to its own service.
  **Load models** asks the provider which models your key can use. Claude goes through the
  official `anthropic` SDK (default `claude-opus-5-5`, adaptive thinking at medium effort, no
  temperature; Anthropic's server-side refusal fallback is on for models that support it, and
  the reply then names the model that answered). Only the chosen provider is ever called; an
  error is shown, never silently retried elsewhere. Explain sends that source's raw data to the
  chosen provider. AI output is untrusted and AI-extracted IOCs count only after
  `classify_one` accepts them.
- Security: CSRF on every `/api/` POST/PUT/DELETE, nosniff, `X-Frame-Options: SAMEORIGIN`,
  `no-referrer`, and a self-only CSP (`script-src 'self'`, no third-party scripts).

See `OSINT_DESK_CONTEXT.md` for the architecture handoff and `CLAUDE.md` for contributor
rules.
