# OSINT Desk browser extension

Look up indicators in **your own** OSINT Desk from any web page, without opening the desk.
Manifest V3. Works in Chrome, Edge, Brave and other Chromium browsers, and in Firefox 121+.

The extension is a thin client. Your desk still does everything: extraction, the
reserved-IP block, the sources, caching, AI, history and verdicts. The extension never
calls a threat-intel API itself and stores no API keys. It stores only the desk address
and the "AI extract" default.

## Install (unpacked)

1. Get the folder: use `extension/` from this repo, or download `/extension.zip` from your
   running desk (e.g. `http://127.0.0.1:8080/extension.zip`) and unzip it.
2. Chrome / Edge: open `chrome://extensions`, turn on **Developer mode**, click
   **Load unpacked**, and pick the folder that holds `manifest.json`.
   Firefox: open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on**,
   and pick `manifest.json`. In Firefox, allow the extension to access `127.0.0.1` when asked
   (or from the add-on's *Permissions* tab).
3. The settings page opens. Click **Find automatically** (tries 127.0.0.1 ports 8080, 8000,
   8081, 8001, 8082), or type your desk's address and click **Save & test**.

## Use

| Where | How |
|---|---|
| Toolbar popup | Click the icon or press `Alt+Shift+O`. Selected text on the page is filled in. `Enter` runs the lookup. |
| Right-click | Select an IP, domain, URL, hash, email or a whole alert → **Look up “…” in OSINT Desk**. Also on links, and on the page itself (looks up its domain). Opens a small lookup window. |
| Address bar | Type `osint`, a space, then the indicator. |

What the popup shows (the same rules as the desk):

- **Extracted** tray only when the text held more than one indicator; click a chip to switch.
- A short **Decision** card (Escalate / Investigate / Likely benign / Not enough coverage / Local only / Context only).
  Every reason names the source that said it. There is no blended score.
- Outcome filters: Malicious, Suspicious, Info, **No detections** (its own filter), Error.
- One row per source. Click a row for its facts, tags, **✦ Explain** (asks your desk's
  configured AI about that source's raw answer) and a link to the source.
- **Query in source**: link-only sources, opened as links in a new tab.
- **Your call**: Escalate / Monitor / Benign / False positive, with an optional note. Saved in the desk.
- **Copy report** (the desk's text summary) and **Open in desk** for the full view.
- Values are shown and copied defanged. AI answers are labelled untrusted and shown as plain text.

## Desks that are not on this machine

Any address other than `127.0.0.1` / `localhost` needs the browser's permission for that
one site; **Save & test** asks for it. A desk behind a tunnel or the Colab proxy can work if
your browser can already open it, but the supported setup is a desk on your own machine.
If the desk has an **access passphrase** (set on its Maintain page), enter it under
**Access passphrase** in the extension's settings; it is sent as `X-Access-Key` on every
request and kept in the extension's local storage. Give any desk reachable through a
tunnel a passphrase.

## Security model

- Reads use plain GETs. Writes (`/api/lookups`, verdicts, AI explain) send the desk's session
  cookie and the `X-CSRF-Token` from `GET /api/session`, the same check the desk's pages pass.
- The desk accepts the `chrome-extension://` / `moz-extension://` Origin on writes; web pages
  cannot send those origins, and the CSRF token is still required. Set
  `OSINT_ALLOW_EXTENSIONS=0` on the desk to refuse extensions entirely.
- `/api/session` sends no CORS headers, so other websites cannot read the token.
- With an access passphrase, every request also carries `X-Access-Key`; a 401 shows
  "needs its access passphrase" with a link to Settings.
- Install-time host access covers only `127.0.0.1` and `localhost`. Pages: `script-src 'self'`,
  no inline scripts, no `innerHTML`; all desk and AI text goes in as text nodes.

## Files

| File | What it does |
|---|---|
| `manifest.json` | MV3 manifest (popup, options, context menus, omnibox, shortcut) |
| `background.js` | Context menus and the `osint` keyword; opens the lookup window |
| `popup.html`, `popup.js` | Lookup UI (also used as the right-click window and omnibox tab) |
| `options.html`, `options.js` | Desk address, permission, auto-discovery, defaults |
| `lib/client.js` | Desk API client: session/CSRF, lookups, SSE stream, verdicts, AI |
| `lib/ioc.js` | Display rules mirrored from `osint/static/js/app.js` (badges, decision, defang) |
| `ext.css` | Styles (dark by default, light follows the OS) |

`lib/ioc.js` must stay in step with `app.js`; `tests/test_extension.py` checks the badges,
decision wording and defang rules match. `tests/test_e2e_extension.py` loads the extension
in Chromium and runs lookups against a real desk.
