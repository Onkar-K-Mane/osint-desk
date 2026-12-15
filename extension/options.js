import { Desk, loadSettings, saveSettings, discover, normalizeServer, requestHostPermission } from "./lib/client.js";

const $ = (s) => document.querySelector(s);

function status(msg, kind) {
  const n = $("#status");
  n.textContent = msg;
  n.className = "notice " + (kind || "");
}

async function test(server, accessKey) {
  status("Testing " + server + "…");
  try {
    const info = await new Desk(server, accessKey).connect();
    status("Connected to OSINT Desk v" + info.version + " at " + server + (info.ai ? " · AI: " + info.ai : ""), "ok");
  } catch (e) {
    status(e.message, "bad");
  }
}

$("#opt-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  let server;
  try {
    server = normalizeServer($("#server").value);
  } catch (err) {
    status(err.message, "bad");
    return;
  }
  // permissions.request must be the first await so it still runs inside the click's user
  // gesture. It resolves true at once if access was already granted.
  const granted = await requestHostPermission(server);
  if (!granted) {
    status("The browser did not grant access to " + server + ". The extension cannot reach it.", "bad");
    return;
  }
  const s = await saveSettings({ server, accessKey: $("#access-key").value.trim() });
  $("#server").value = s.server;
  test(s.server, s.accessKey);
});

$("#find").addEventListener("click", async () => {
  status("Looking on 127.0.0.1…");
  const s = await loadSettings();
  const hit = await discover(s.server);
  if (!hit) {
    status("No desk answered on 127.0.0.1 ports 8080, 8000, 8081, 8001, 8082. Start it with python3 run_local.py.", "bad");
    return;
  }
  const saved = await saveSettings({ server: hit.server });
  $("#server").value = hit.server;
  test(hit.server, saved.accessKey);
});

$("#use-ai").addEventListener("change", (e) => saveSettings({ useAi: e.target.checked }));

(async () => {
  const s = await loadSettings();
  $("#server").value = s.server;
  $("#use-ai").checked = !!s.useAi;
  $("#access-key").value = s.accessKey || "";
  test(s.server, s.accessKey);
})();
