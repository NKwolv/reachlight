"use strict";
/* Release check, CI setup, alerts, secrets and upgrade pull requests. Loaded before app.js; runs only when called. */

const post = (url, body) => api(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

// ---------------------------------------------------------------- secrets
function renderSecrets() {
  const list = state.report.secrets, box = $("#secretList");
  const live = (list || []).filter((s) => !s.test_file);
  $("#cntSecrets").textContent = list ? live.length : "";
  const banner = $("#secretBanner");
  banner.hidden = !live.length;
  if (live.length) {
    banner.innerHTML = `${icon("key")}<div><b>${plural(live.length, "possible secret")} committed to this project.</b>
      Change each one where it was issued; deleting the line isn't enough, because it stays in Git history.
      <button type="button" class="linkish" id="seeSecrets">See where</button></div>`;
    $("#seeSecrets").addEventListener("click", () => { showView("investigate"); showTab("secrets"); });
  }
  if (!list) { box.innerHTML = '<p class="muted">Run a new check to look for secrets.</p>'; return; }
  if (!list.length) { box.innerHTML = '<p class="muted">No credentials found in the current files. Git history is not searched.</p>'; return; }
  box.innerHTML = `<div class="card aicard"><div class="aiwrap"><table class="grid" aria-label="Possible secrets">
    <thead><tr><th>What</th><th>File and line</th><th>Confidence</th><th>Starts with</th></tr></thead><tbody>${list.map((s) => `<tr>
      <td class="pkg">${esc(s.kind)}${s.test_file ? '<span class="tag">test or example file</span>' : ""}</td><td class="mono small">${esc(s.file)}:${esc(s.line)}</td>
      <td><span class="ailevel ${s.confidence === "high" ? "high" : "medium"}">${esc(s.confidence)}</span></td><td class="mono small">${esc(s.preview || "not shown")}</td></tr>`).join("")}</tbody></table></div></div>`;
}

// ---------------------------------------------------------------- release check
function gateRules() {
  const form = $("#gateForm");
  return { priorities: $$('input[name="prio"]:checked', form).map((i) => i.value), kev: form.kev.value, malicious: form.malicious.checked,
    secrets: form.secrets.checked, ai_risk: form.ai_risk.value, non_oss_licence: form.licence.checked, typosquat: form.typosquat.checked };
}

async function runGate(e) {
  e?.preventDefault();
  const id = state.current, out = $("#gateResult");
  out.textContent = "Checking…";
  try {
    const res = await post(`/api/scans/${id}/gate`, { fail_on: gateRules() });
    if (id !== state.current) return;
    state.policy = res.policy;
    out.innerHTML = res.passed
      ? `<p class="gate ok">${icon("check")} <b>Would pass.</b> Nothing breaks these rules.${res.ignored.length ? ` ${plural(res.ignored.length, "item")} excused by a recorded decision.` : ""}</p>`
      : `<p class="gate bad">${icon("alert")} <b>Would block the release:</b> ${plural(res.violations.length, "item")}.${res.ignored.length ? ` ${res.ignored.length} excused.` : ""}</p>
         <div class="aiwrap"><table class="grid" aria-label="Blocking items"><thead><tr><th>Item</th><th>Where</th><th>Why</th></tr></thead><tbody>${res.violations.slice(0, 25).map((v) =>
           `<tr><td class="mono small">${esc(v.id)}</td><td>${esc(v.package)} <span class="ver">${esc(v.version || "")}</span></td><td>${esc(v.reasons.join(", ").replace(/\bP[1-4]\b/g, prioWord))}</td></tr>`).join("")}</tbody></table></div>
         ${res.violations.length > 25 ? `<p class="small muted">${res.violations.length - 25} more not shown.</p>` : ""}`;
  } catch (err) { if (id === state.current) out.textContent = err.message; }
}

function downloadText(name, text, type = "application/json") {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

// ---------------------------------------------------------------- alerts and CI
function renderAutomate() {
  const c = state.info.alerts || {};
  const row = (name, on, env) => `<li><span class="ailevel ${on ? "ok" : "low"}">${on ? "on" : "off"}</span> <b>${name}</b> <span class="small muted">${on ? "" : `set ${env}`}</span></li>`;
  $("#channelList").innerHTML = row("Slack", c.slack, "REACHLIGHT_SLACK_WEBHOOK") + row("Microsoft Teams", c.teams, "REACHLIGHT_TEAMS_WEBHOOK")
    + row("Email", c.email, "REACHLIGHT_SMTP_HOST, _ALERT_FROM and _ALERT_TO");
  $("#alertTest").disabled = !(c.slack || c.teams || c.email);
  if (state.gateFor !== state.current) { state.gateFor = state.current; $("#gateResult").textContent = ""; }
}

function initAutomate() {
  $("#gateForm").addEventListener("submit", runGate);
  $("#gateDownload").addEventListener("click", () => {
    const r = gateRules();
    downloadText("reachlight-policy.json", JSON.stringify({ fail_on: r, ignore: [] }, null, 2));
  });
  $("#alertTest").addEventListener("click", async () => {
    $("#alertOut").textContent = "Sending…";
    try {
      const res = await post("/api/alerts/test", {});
      $("#alertOut").textContent = Object.entries(res).map(([k, v]) => `${k}: ${v}`).join(" · ") || "Nothing was sent";
    } catch (e) { $("#alertOut").textContent = e.message; }
  });
  $("#ciShow").addEventListener("click", async () => {
    const box = $("#ciYaml");
    if (!box.hidden) { box.hidden = true; return; }
    box.textContent = await fetch("/api/ci/workflow").then((r) => r.text()).catch(() => "Could not load the workflow");
    box.hidden = false;
  });
  $("#ciDownload").addEventListener("click", async () => downloadText("reachlight-pr.yml", await (await fetch("/api/ci/workflow")).text(), "text/yaml"));
  $("#prClose").addEventListener("click", () => $("#prDialog").close());
  $("#prForm").addEventListener("submit", openPullRequest);
}

// ---------------------------------------------------------------- upgrade pull request
function prButtons(plans) {
  const git = /^https:\/\/github\.com\//.test(state.report.repo);
  $$("#fixTable tbody tr").forEach((tr, i) => {
    const p = plans[i];
    if (!git || !p?.target || p.direct === false || !["PyPI", "npm", "Maven"].includes(p.eco)) return;
    const b = document.createElement("button");
    b.type = "button";
    b.className = "linkish prbtn";
    b.textContent = "Open pull request…";
    b.addEventListener("click", () => previewPullRequest(p));
    tr.children[3].appendChild(b);
  });
}

async function previewPullRequest(plan) {
  const dlg = $("#prDialog");
  state.pr = { component: plan.key, version: plan.target, scan: state.current };
  $("#prTitle").textContent = `Upgrade ${plan.name} to ${plan.target}`;
  $("#prPreview").textContent = "Reading the files from GitHub…";
  $("#prError").textContent = "";
  $("#prCreate").disabled = true;
  $("#prForm").hidden = false;
  $("#prToken").value = "";
  $("#prTokenHint").textContent = state.info.pr_token ? "optional: REACHLIGHT_GITHUB_TOKEN is set" : "needed to create it";
  dlg.showModal();
  await loadPreview();
}

async function loadPreview() {
  const want = state.pr;
  try {
    const res = await post(`/api/scans/${want.scan}/pr`, { component: want.component, version: want.version, token: $("#prToken").value });
    if (want !== state.pr) return;
    state.pr.base_sha = res.base_sha;
    $("#prPreview").innerHTML = `<p class="small">Into <b>${esc(res.slug)}</b> · branch <b class="mono">${esc(res.branch)}</b> from <b class="mono">${esc(res.base)}</b></p>
      <p class="small">Files: ${res.files.map((f) => `<span class="tag">${esc(f)}</span>`).join(" ")}</p>
      <pre class="diff" tabindex="0" aria-label="Changes">${res.diff.split("\n").map((l) => `<span class="${l.startsWith("+") ? "add" : l.startsWith("-") ? "del" : ""}">${esc(l)}</span>`).join("\n")}</pre>
      ${res.notes.map((n) => `<p class="small error">${esc(n)}</p>`).join("")}
      <p class="small muted">Nothing is run from the repository. Your CI runs the tests on the pull request.</p>`;
    $("#prCreate").disabled = false;
  } catch (e) { if (want === state.pr) { $("#prPreview").textContent = ""; $("#prError").textContent = e.message; } }
}

async function openPullRequest(ev) {
  ev.preventDefault();
  const want = state.pr, btn = $("#prCreate");
  btn.disabled = true;
  $("#prError").textContent = "";
  try {
    const res = await post(`/api/scans/${want.scan}/pr`, { component: want.component, version: want.version, base_sha: want.base_sha, token: $("#prToken").value, confirm: true });
    $("#prToken").value = "";
    $("#prPreview").innerHTML = `<p class="gate ok">${icon("check")} <b>Pull request opened.</b> <a href="${esc(safeUrl(res.url))}" target="_blank" rel="noopener noreferrer">${esc(res.url)}</a></p>`;
    $("#prForm").hidden = true;
  } catch (e) { $("#prError").textContent = e.message; btn.disabled = false; }
}
