"""The single-page control panel served at '/'.

Pure HTML, CSS and vanilla JavaScript, no external assets or dependencies, so it
loads from loopback with no network. The left rail shows the preflight and the
scanned targets; the main panel shows the workflow steps, each with its
authorization control, and the live result of each action.
"""

from __future__ import annotations

from . import __version__


def render_page() -> str:
    return _PAGE.replace("{{VERSION}}", __version__)


_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>airkit control panel</title>
<style>
  :root {
    --bg: #0c0e16; --panel: #141826; --panel2: #1b2133; --edge: #2a3350;
    --ink: #e8ecf8; --muted: #8b95b4; --cyan: #37e0d8; --violet: #9a7cff;
    --pink: #ff6fae; --ok: #3ad29f; --warn: #ffcf5c; --bad: #ff6b6b;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; font: 14px/1.5 ui-monospace, "JetBrains Mono", Menlo, monospace;
    background: var(--bg); color: var(--ink);
  }
  header {
    display: flex; align-items: baseline; gap: 14px; padding: 14px 20px;
    border-bottom: 1px solid var(--edge);
    background: linear-gradient(90deg, #141826, #171c2e);
  }
  header h1 { margin: 0; font-size: 18px; letter-spacing: 1px; }
  header h1 b { color: var(--cyan); }
  header .tag { color: var(--muted); font-size: 12px; }
  header .ver { margin-left: auto; color: var(--violet); font-size: 12px; }
  .scope {
    margin: 0; padding: 9px 20px; font-size: 12px; color: #0c0e16;
    background: var(--warn); font-weight: 600;
  }
  .layout { display: grid; grid-template-columns: 340px 1fr; min-height: 70vh; }
  .rail { border-right: 1px solid var(--edge); padding: 16px; background: var(--panel); }
  .main { padding: 16px 20px; }
  h2 { font-size: 13px; text-transform: uppercase; letter-spacing: 1px;
       color: var(--violet); margin: 18px 0 10px; }
  h2:first-child { margin-top: 0; }
  .check { display: flex; gap: 8px; padding: 6px 0; border-bottom: 1px dashed var(--edge); }
  .check .dot { flex: 0 0 auto; width: 10px; height: 10px; border-radius: 50%;
                margin-top: 5px; }
  .dot.pass { background: var(--ok); } .dot.fail { background: var(--bad); }
  .dot.info { background: var(--warn); }
  .check .body { flex: 1; }
  .check .name { font-weight: 600; }
  .check .detail { color: var(--muted); font-size: 12px; }
  .check .fix { color: var(--warn); font-size: 12px; margin-top: 2px; }
  .mode {
    margin: 10px 0; padding: 8px 10px; border-radius: 8px; font-size: 12px;
    border: 1px solid var(--edge);
  }
  .mode.dry { background: #2a1d16; border-color: #6b4a2e; color: var(--warn); }
  .mode.live { background: #16281f; border-color: #2e6b4a; color: var(--ok); }
  button {
    font: inherit; cursor: pointer; border: 1px solid var(--edge);
    background: var(--panel2); color: var(--ink); padding: 7px 12px;
    border-radius: 7px;
  }
  button:hover { border-color: var(--cyan); }
  button:disabled { opacity: .4; cursor: not-allowed; }
  button.primary { background: linear-gradient(90deg, var(--cyan), var(--violet));
                   color: #0c0e16; border: none; font-weight: 700; }
  table { width: 100%; border-collapse: collapse; margin-top: 8px; }
  th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid var(--edge);
           font-size: 13px; }
  th { color: var(--muted); font-weight: 600; font-size: 11px; text-transform: uppercase; }
  tr.ap { cursor: pointer; }
  tr.ap:hover { background: var(--panel2); }
  tr.ap.sel { background: #1c2740; outline: 1px solid var(--cyan); }
  .pill { display: inline-block; padding: 1px 7px; border-radius: 20px; font-size: 11px;
          border: 1px solid var(--edge); }
  .sec-Open { color: var(--bad); border-color: var(--bad); }
  .sec-WEP { color: var(--bad); border-color: var(--bad); }
  .sec-WPA { color: var(--warn); border-color: var(--warn); }
  .sec-WPA2 { color: var(--cyan); border-color: var(--cyan); }
  .sec-WPA3 { color: var(--ok); border-color: var(--ok); }
  .wps { color: var(--pink); }
  .step {
    border: 1px solid var(--edge); border-radius: 10px; padding: 14px; margin-bottom: 12px;
    background: var(--panel);
  }
  .step h3 { margin: 0 0 4px; font-size: 14px; }
  .step .status { font-size: 12px; text-transform: uppercase; letter-spacing: 1px; }
  .status.locked { color: var(--muted); } .status.ready { color: var(--cyan); }
  .status.done { color: var(--ok); } .status.dry_run { color: var(--warn); }
  .status.failed { color: var(--bad); }
  .auth { margin: 10px 0; padding: 10px; border: 1px dashed var(--edge); border-radius: 8px;
          background: var(--panel2); }
  .auth label { display: flex; gap: 8px; align-items: flex-start; font-size: 12px;
                color: var(--muted); }
  .auth input[type=text] { font: inherit; background: var(--bg); color: var(--ink);
    border: 1px solid var(--edge); border-radius: 6px; padding: 6px 8px; margin-top: 8px;
    width: 220px; }
  .cmd { font-size: 12px; color: var(--cyan); background: var(--bg); padding: 8px 10px;
         border-radius: 6px; border: 1px solid var(--edge); overflow-x: auto;
         white-space: pre; margin-top: 8px; }
  .detail { font-size: 12px; color: var(--muted); margin-top: 8px; }
  .row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .muted { color: var(--muted); }
  .err { color: var(--bad); font-size: 12px; margin-top: 6px; min-height: 16px; }
  footer { padding: 14px 20px; color: var(--muted); font-size: 11px;
           border-top: 1px solid var(--edge); }
</style>
</head>
<body>
<header>
  <h1><b>air</b>kit</h1>
  <span class="tag">Wi-Fi security auditor &amp; pentest workflow</span>
  <span class="ver">v{{VERSION}}</span>
</header>
<p class="scope">Authorized use only. Audit your own networks, or networks you have explicit written
  permission to test. Permission to USE a network is not permission to attack it.</p>

<div class="layout">
  <aside class="rail">
    <h2>Preflight</h2>
    <div id="preflight"><span class="muted">running checks...</span></div>
    <div id="mode" class="mode"></div>

    <h2>Targets</h2>
    <div class="row">
      <button id="scanBtn" class="primary">Scan</button>
      <span id="scanNote" class="muted"></span>
    </div>
    <table id="apTable" style="display:none">
      <thead><tr><th>SSID</th><th>Sec</th><th>Ch</th><th>Sig</th></tr></thead>
      <tbody id="apBody"></tbody>
    </table>
  </aside>

  <main class="main">
    <h2>Selected target</h2>
    <div id="target"><span class="muted">no target selected. Scan, then click an access point.</span></div>

    <h2>Workflow</h2>
    <div id="steps"></div>
  </main>
</div>

<footer>
  airkit runs on loopback only and never binds a public address. The active steps
  (monitor mode, capture, deauth, crack) are built and shown here, but live-firing them
  is pending verification on real wireless hardware.
</footer>

<script>
const $ = (id) => document.getElementById(id);
let STATE = null;

async function api(path, body) {
  const opt = body ? {method: "POST", headers: {"Content-Type": "application/json"},
                      body: JSON.stringify(body)} : {};
  const r = await fetch(path, opt);
  const data = await r.json();
  if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
  return data;
}

function renderPreflight(pf) {
  const el = $("preflight");
  el.innerHTML = "";
  pf.checks.forEach(c => {
    const cls = c.passed ? "pass" : (c.blocking ? "fail" : "info");
    const div = document.createElement("div");
    div.className = "check";
    div.innerHTML = `<span class="dot ${cls}"></span><div class="body">
      <div class="name">${c.name}</div>
      <div class="detail">${c.detail}</div>
      ${(!c.passed && c.fix) ? `<div class="fix">fix: ${c.fix}</div>` : ""}
    </div>`;
    el.appendChild(div);
  });
  const mode = $("mode");
  if (pf.active_ready) {
    mode.className = "mode live";
    mode.textContent = "Active steps: LIVE-capable (adapter + monitor + root present).";
  } else {
    mode.className = "mode dry";
    mode.textContent = "Active steps: DRY-RUN. Preflight is not fully active-ready, so "
      + "monitor/capture/deauth/crack will print the exact command instead of running it.";
  }
}

function secPill(sec) {
  const base = sec.split(/[\/-]/)[0];
  return `<span class="pill sec-${base}">${sec}</span>`;
}

function renderAPs(result) {
  $("scanNote").textContent = result.note || ("via " + result.method);
  const body = $("apBody");
  body.innerHTML = "";
  if (!result.access_points.length) { $("apTable").style.display = "none"; return; }
  $("apTable").style.display = "table";
  result.access_points.forEach((ap, i) => {
    const tr = document.createElement("tr");
    tr.className = "ap";
    tr.innerHTML = `<td>${ap.ssid || "<hidden>"} ${ap.wps ? '<span class="wps">WPS</span>' : ""}</td>
      <td>${secPill(ap.security)}</td><td>${ap.channel ?? "?"}</td><td>${ap.signal ?? "?"}</td>`;
    tr.onclick = async () => {
      document.querySelectorAll("tr.ap").forEach(r => r.classList.remove("sel"));
      tr.classList.add("sel");
      STATE = await api("/api/select", {index: i});
      renderTarget(); renderSteps();
    };
    body.appendChild(tr);
  });
}

function renderTarget() {
  const el = $("target");
  const t = STATE && STATE.target;
  if (!t) { el.innerHTML = '<span class="muted">no target selected.</span>'; return; }
  el.innerHTML = `<div class="row"><b>${t.ssid || "&lt;hidden&gt;"}</b>
    ${secPill(t.security)} <span class="muted">${t.bssid}</span>
    <span class="muted">ch ${t.channel ?? "?"}</span>
    ${t.wps ? '<span class="wps">WPS on</span>' : ""}</div>`;
}

function renderSteps() {
  const wrap = $("steps");
  wrap.innerHTML = "";
  if (!STATE) { wrap.innerHTML = '<span class="muted">select a target to begin.</span>'; return; }
  STATE.steps.forEach(s => {
    const div = document.createElement("div");
    div.className = "step";
    const canAuth = STATE.target && (s.status === "ready") && !s.authorized;
    const canRun = s.authorized && (s.status === "ready");
    div.innerHTML = `<h3>${s.title}</h3>
      <div class="status ${s.status}">${s.status.replace("_", " ")}
        ${s.authorized ? "· authorized" : ""}</div>
      ${s.command ? `<div class="cmd">${s.command}</div>` : ""}
      ${s.detail ? `<div class="detail">${s.detail}</div>` : ""}
      <div class="auth" ${canAuth ? "" : 'style="display:none"'}>
        <label><input type="checkbox" class="ack">
          I am authorized to run "${s.title}" against
          ${(STATE.target && (STATE.target.ssid || STATE.target.bssid)) || "this target"}.</label>
        <div><input type="text" class="phrase" placeholder='type ${STATE.confirm_phrase}'></div>
        <div class="row" style="margin-top:8px">
          <button class="authBtn">Authorize</button>
        </div>
      </div>
      <div class="row" style="margin-top:8px">
        <button class="runBtn primary" ${canRun ? "" : "disabled"}>
          ${STATE.active_dry ? "Dry-run" : "Run"} this step</button>
        ${s.name === "deauth" ? '<span class="muted">optional</span>' : ""}
      </div>
      <div class="err"></div>`;
    const errEl = div.querySelector(".err");
    const authBtn = div.querySelector(".authBtn");
    if (authBtn) authBtn.onclick = async () => {
      errEl.textContent = "";
      try {
        STATE = await api("/api/authorize", {
          step: s.name,
          acknowledge: div.querySelector(".ack").checked,
          confirm: div.querySelector(".phrase").value,
        });
        renderSteps();
      } catch (e) { errEl.textContent = e.message; }
    };
    div.querySelector(".runBtn").onclick = async () => {
      errEl.textContent = "";
      try {
        const body = {step: s.name};
        if (s.name === "crack") body.wordlist = "/usr/share/wordlists/rockyou.txt";
        STATE = await api("/api/action", body);
        renderSteps();
      } catch (e) { errEl.textContent = e.message; }
    };
    wrap.appendChild(div);
  });
}

async function init() {
  const pf = await api("/api/preflight");
  renderPreflight(pf);
  STATE = await api("/api/state");
  renderTarget(); renderSteps();
}
$("scanBtn").onclick = async () => {
  $("scanBtn").disabled = true; $("scanNote").textContent = "scanning...";
  try { renderAPs(await api("/api/scan", {})); }
  catch (e) { $("scanNote").textContent = e.message; }
  finally { $("scanBtn").disabled = false; }
};
init().catch(e => $("preflight").textContent = e.message);
</script>
</body>
</html>
"""
