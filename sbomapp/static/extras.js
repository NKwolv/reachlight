"use strict";
/* Portfolio home, "why is this urgent", dependency paths, bulk actions, saved filters, guided run and questions.
   Loaded before app.js; everything here runs only when called, so app.js helpers ($, esc, api…) exist by then. */

// ---------------------------------------------------------------- 1. portfolio home
async function renderHome() {
  if (state.current) return;
  const items = await api("/api/portfolio").catch(() => null);
  if (!items || state.current) return;
  const box = $("#portfolio");
  box.hidden = !items.length;
  $("#welcome").hidden = !!items.length;
  document.body.classList.toggle("home", !!items.length);  // the table replaces the sidebar list
  renderGuide(items.length);
  if (!items.length) return;
  const need = items.filter((p) => p.p1 || p.malicious).length;
  const late = items.reduce((n, p) => n + p.overdue, 0);
  const status = (p) => p.malicious ? '<span class="pstat bad">Malicious package</span>' : p.p1 ? '<span class="pstat bad">Act now</span>'
    : p.p2 ? '<span class="pstat warn">Plan next</span>' : p.vulns ? '<span class="pstat ok">Backlog only</span>' : '<span class="pstat good">No known issues</span>';
  const html = `<h1 class="home-h">Your projects</h1>
    <p class="home-sum">${plural(items.length, "project")} · <b>${need}</b> ${need === 1 ? "needs" : "need"} action now · <b>${late}</b> overdue ${late === 1 ? "fix" : "fixes"}. Worst first.</p>
    <div class="card pcard"><div class="pwrap"><table class="grid" aria-label="Projects, worst first">
      <thead><tr><th>Project</th><th>Status</th><th>Act now</th><th>Plan next</th><th>Overdue</th><th>Known issues</th><th>Trend</th><th>Last checked</th></tr></thead>
      <tbody>${items.map((p) => `<tr>
        <td><a class="plink" href="#/scan/${esc(p.id)}">${esc(shortRepo(p.repo))}</a><div class="small muted">${esc(p.kind === "image" ? "container image" : p.ref || "default branch")}${p.accepted ? ` · ${p.accepted} accepted` : ""}</div></td>
        <td>${status(p)}</td><td class="num">${p.p1}</td><td class="num">${p.p2}</td>
        <td class="num">${p.overdue ? `<b class="error">${p.overdue}</b><div class="small muted">up to ${plural(p.days_late, "day")} late</div>` : "0"}</td>
        <td class="num">${p.vulns}</td>
        <td>${p.trend.length > 1 ? sparkline(p.trend) + `<span class="sr-only">from ${p.trend[0]} to ${p.trend.at(-1)} known issues</span>` : '<span class="muted small">first check</span>'}</td>
        <td class="small">${esc(ago(p.checked))}</td></tr>`).join("")}</tbody></table></div>
      <p class="small muted pfoot">Overdue means still open longer than the target since Reachlight first saw it: Act now 7 days, Plan next 30, Backlog 90. Accepted risks don't count.</p></div>`;
  if (state.homeHtml !== html) { state.homeHtml = html; box.innerHTML = html; }
}

// ---------------------------------------------------------------- 6. guided first run
function renderGuide(projectCount) {
  const box = $("#guide");
  const mode = localStorage.getItem("reachlight-guided");
  box.hidden = mode === "done" || (projectCount > 0 && mode !== "active");
  if (box.hidden) return;
  box.innerHTML = `<h2>New here? Get your first answer in three steps</h2>
    <ol class="guide-steps"><li class="now"><b>Pick a project.</b> Use our practice app, or paste your own GitHub link in the form.</li>
      <li><b>Watch the check.</b> Each step is described as it runs.</li><li><b>Do one thing.</b> You get a single next step, not a wall of findings.</li></ol>
    <p><button type="button" class="btn btn-primary" id="guideRun">Check the practice app</button>
      <button type="button" class="linkish" id="guideSkip">No thanks</button></p>`;
  $("#guideRun").addEventListener("click", () => {
    localStorage.setItem("reachlight-guided", "active");
    $('.seg button[data-kind="git"]').click();
    $("#repo").value = "we45/Vulnerable-Flask-App";
    $("#ref").value = "";
    $("#scanForm").requestSubmit();
  });
  $("#guideSkip").addEventListener("click", () => { localStorage.setItem("reachlight-guided", "done"); box.hidden = true; });
}

function renderNextStep() {
  const box = $("#nextStep"), plans = fixPlans();
  box.hidden = !plans.length;
  if (!plans.length) return;
  const mal = plans.find((p) => p.malicious), p = mal || plans[0];
  const f = p.fs.find((x) => x.priority === p.best) || p.fs[0];
  const cmd = p.target ? upgradeCommand({ component_name: p.name, recommended_version: p.target, ecosystem: p.eco }) : null;
  const what = mal ? `Remove ${p.name} ${p.ver || ""}: it contains malicious code.`
    : p.target ? `Upgrade ${p.name} from ${p.ver} to ${p.target}. It clears ${plural(p.cleared.length, "finding")}.`
      : `Review ${p.name} ${p.ver || ""}: no fixed version is published.`;
  const guided = localStorage.getItem("reachlight-guided") === "active";
  box.innerHTML = `<h3 class="card-sub">${guided ? "Step 3 of 3 · " : ""}Your next step</h3><p class="next-what">${esc(what)}</p>
    ${cmd ? `<div class="cmd"><code>${esc(cmd)}</code><button type="button" class="btn btn-ghost copy" data-cmd="${esc(cmd)}">Copy</button></div>` : ""}
    <p class="next-actions"><button type="button" class="btn btn-ghost" id="nextWhy">Why this one?</button>
    ${guided ? '<button type="button" class="linkish" id="guideDone">Finish the guide</button>' : ""}</p>`;
  bindCopy(box);
  $("#nextWhy").addEventListener("click", () => {
    showView("investigate"); showTab("findings");
    applyFilters({});
    state.collapsed.delete(f.priority);
    renderFindings();
    openPanel(rowKey(f));
  });
  $("#guideDone")?.addEventListener("click", () => { localStorage.setItem("reachlight-guided", "done"); renderNextStep(); });
}

// ---------------------------------------------------------------- 2. why is this urgent
const SEV_POINTS = { critical: 9.5, high: 8, medium: 5.5, low: 2.5, none: 0, unknown: 5 };
const REACH_FACTOR = { reachable: 1, imported: 0.8, unknown: 0.7, transitive: 0.6, not_imported: 0.3, not_reachable: 0.15 };
const LIVE = ["reachable", "imported", "transitive", "unknown"];
const bandOf = (risk) => (risk >= 70 ? "P1" : risk >= 45 ? "P2" : risk >= 20 ? "P3" : "P4");

function scoreParts(f, reachState) {
  const cvss = f.override ? SEV_POINTS[f.severity] : f.cvss_score ?? SEV_POINTS[f.severity] ?? 5;
  const pctl = f.epss_percentile;
  const sevPts = pctl != null ? 45 * cvss / 10 : 75 * cvss / 10, epssPts = pctl != null ? 55 * pctl : 0;
  const factor = REACH_FACTOR[reachState] ?? 0.7, test = f.reachability?.test_only ? 0.5 : 1;
  let risk = (sevPts + epssPts) * factor * test;
  const floor = f.kev ? (LIVE.includes(reachState) && !f.reachability?.test_only ? 90 : 55) : 0;
  return { cvss, sevPts, epssPts, factor, test, floor, risk: Math.min(100, Math.round(Math.max(risk, floor))) };
}

function whyCard(f) {
  const state_ = f.reachability?.state || "unknown";
  const meta = REACH[state_] || REACH.unknown;
  const head = `<div class="dcard why"><h4>${icon("target")}Why is this ${f.priority === "P1" ? "urgent" : esc(prioWord(f.priority).toLowerCase())}?</h4>`;
  const stated = f.not_affected ? `<p class="small"><b>Marked not affected</b> by ${esc(f.not_affected.author)} until ${esc(f.not_affected.expires)}: ${esc(f.not_affected.reason)}</p>` : "";
  const accepted = stated + (f.accepted ? `<p class="small"><b>Risk accepted</b> by ${esc(f.accepted.author)} until ${esc(f.accepted.expires)}: ${esc(f.accepted.reason)}</p>` : "");
  if (f.malicious) return head + accepted + '<p>This package is on the malicious-package list, so it is always scored 100. Only removing it changes that.</p></div>';
  const s = scoreParts(f, state_);
  const bar = (label, note, pts) => `<li><div><b>${esc(label)}</b><div class="small muted">${esc(note)}</div></div>
      <span class="why-bar" aria-hidden="true"><span style="width:${Math.min(100, pts)}%"></span></span><span class="why-pts">${Math.round(pts)}</span></li>`;
  const lower = [];
  if (f.recommended_version) lower.push(`Upgrade to <b>${esc(f.recommended_version)}</b>: the finding goes away.`);
  if (!["not_reachable", "not_imported"].includes(state_)) {
    const alt = scoreParts(f, "not_reachable");
    lower.push(`If analysis showed your code never calls the vulnerable part, the score would be <b>${alt.risk}</b> (${esc(prioWord(bandOf(alt.risk)))}). Check the evidence below before assuming that.`);
  }
  if (f.kev) lower.push("While it is on CISA's known-exploited list it stays at 55 or higher, whatever your code does.");
  if (!f.recommended_version) lower.push("No fix is published: reduce exposure, or accept the risk for a limited time from the list.");
  return head + accepted + `<ul class="why-list">
      ${bar("How bad it is", `${f.override ? "your severity: " + f.severity : "CVSS " + (f.cvss_score ?? f.severity)}`, s.sevPts)}
      ${bar("How likely an attack is", f.epss_percentile != null ? `higher than ${pct(f.epss_percentile)} of known flaws (EPSS)` : "no EPSS score, so severity counts for more", s.epssPts)}
    </ul>
    <p class="small">Then multiplied by <b>${s.factor}</b> because of reachability: ${esc(meta.label)}${s.test < 1 ? ", and halved because only tests use it" : ""}${s.floor ? `. Raised to at least <b>${s.floor}</b> because it is being exploited` : ""}.
      Score <b>${f.risk}</b> of 100 (${esc(prioWord(f.priority))}).</p>
    <h5>What would lower it</h5><ul class="why-lower">${lower.map((t) => `<li>${t}</li>`).join("")}</ul></div>`;
}

// ---------------------------------------------------------------- 3. dependency path
const pathCard = () => `<div class="dcard"><h4>${icon("layers")}How it gets into your project</h4><div id="depPaths" class="small muted">Looking…</div></div>`;

async function loadPath(f) {
  const key = rowKey(f);
  const res = await api(`/api/scans/${state.current}/paths?purl=${encodeURIComponent(f.purl)}`).catch(() => null);
  const box = $("#depPaths");
  if (!box || state.sel !== key) return;
  if (!res || !res.known || !res.paths.length) { box.textContent = "No path was recorded for this package."; return; }
  const single = res.paths.every((p) => p.length === 1);
  if (single && f.direct !== true && !res.tree) {
    box.textContent = "The project's files list packages without saying which needs which (a flat requirements.txt, for example), so the path isn't known.";
    return;
  }
  box.className = "";
  box.innerHTML = res.paths.map((p, i) => `<ol class="dpath" aria-label="Path ${i + 1}"><li class="you">Your project</li>${p.map((n, j) => `<li class="${j === p.length - 1 ? "hit" : ""}">${esc(n)}</li>`).join("")}</ol>`).join("")
    + `<p class="small muted">${single ? "You depend on it directly: change its version in your own manifest." : "Upgrading the first package in a chain is usually the cleanest fix."}</p>`;
}

// ---------------------------------------------------------------- 4. bulk actions
const picked_ = () => (state.picks ??= new Set());
const pickBox = (f) => `<input type="checkbox" class="pick" aria-label="Select ${esc(f.id)} in ${esc(f.component_name)}" ${picked_().has(rowKey(f)) ? "checked" : ""}>`;
const pickedFindings = () => state.report.findings.filter((f) => picked_().has(rowKey(f)));

function updateBulkBar() {
  const n = pickedFindings().length;
  $("#bulkCount").textContent = n ? `${plural(n, "finding")} selected` : "Select findings to change or export them";
  $("#bulkBar").classList.toggle("idle", !n);
  if (!n) $("#bulkForm").hidden = true;
}

function csvCell(v) {
  let s = String(v ?? "");
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;  // spreadsheets must not read package data as a formula
  return `"${s.replace(/"/g, '""')}"`;
}
function exportCsv() {
  const head = ["id", "package", "version", "ecosystem", "priority", "severity", "risk", "epss", "known_exploited", "reachability", "upgrade_to", "accepted_until"];
  const rows = pickedFindings().map((f) => [f.id, f.component_name, f.component_version, f.ecosystem, prioWord(f.priority), f.severity, f.risk, f.epss,
    f.kev ? "yes" : "no", f.reachability?.state, f.recommended_version, f.accepted?.expires]);
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([[head, ...rows].map((r) => r.map(csvCell).join(",")).join("\r\n")], { type: "text/csv" }));
  a.download = "reachlight-findings.csv";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

function openBulkForm(action) {
  const form = $("#bulkForm");
  form.hidden = false;
  form.dataset.action = action;
  $("#bulkSeverityRow").hidden = action !== "severity";
  $("#bulkReasonRow").hidden = $("#bulkExpiresRow").hidden = action === "unaccept";
  $("#bulkJustRow").hidden = action !== "not_affected";
  form.justification.required = action === "not_affected";
  form.severity.required = action === "severity";
  form.reason.required = form.expires.required = action !== "unaccept";
  form.author.value = localStorage.getItem("reachlight-author") || "";
  form.expires.value = new Date(Date.now() + 90 * 864e5).toISOString().slice(0, 10);
  $("#bulkTitle").textContent = { severity: "Change severity", accept: "Accept the risk", not_affected: "Mark not affected", unaccept: "Remove decision" }[action];
  $("#bulkHint").textContent = action === "accept" ? "Accepted findings keep their priority and stay in the counts, but stop counting as overdue."
    : action === "not_affected" ? "This is your statement, exported in VEX under your name. Check the evidence first." : "";
  $("#bulkError").textContent = "";
  form.author.focus();
}

function initBulk() {
  const tb = $("#findingsTable tbody");
  tb.addEventListener("change", (e) => {
    if (!e.target.classList.contains("pick")) return;
    const k = e.target.closest("tr").dataset.k;
    e.target.checked ? picked_().add(k) : picked_().delete(k);
    updateBulkBar();
  });
  $("#bulkAll").addEventListener("click", () => { $$("#findingsTable tr.row").forEach((tr) => picked_().add(tr.dataset.k)); renderFindings(); });
  $("#bulkNone").addEventListener("click", () => { picked_().clear(); renderFindings(); });
  $("#bulkCsv").addEventListener("click", exportCsv);
  $$("#bulkBar [data-action]").forEach((b) => b.addEventListener("click", () => openBulkForm(b.dataset.action)));
  $("#bulkCancel").addEventListener("click", () => { $("#bulkForm").hidden = true; });
  $("#bulkForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const form = ev.target, data = Object.fromEntries(new FormData(form));
    const body = { ...data, action: form.dataset.action, items: pickedFindings().map((f) => ({ component: f.component, advisory: f.id })) };
    try {
      const res = await api(`/api/scans/${state.current}/bulk`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      localStorage.setItem("reachlight-author", data.author);
      picked_().clear();
      form.hidden = true;
      state.report = await api(`/api/scans/${state.current}/report`);
      renderReport();
      loadHistory();
      $("#bulkCount").textContent = `${plural(res.changed, "finding")} updated`;
    } catch (e) { $("#bulkError").textContent = e.message; }
  });
}

// ---------------------------------------------------------------- 5. saved filters
const BUILTIN_FILTERS = {
  "Act now and reachable": { pr: ["P1"], rc: ["reachable"] },
  "New since last check": { fresh: true },
  "Known exploited": { kev: true },
};
const savedFilters = () => { try { return JSON.parse(localStorage.getItem("reachlight-filters")) || {}; } catch { return {}; } };

function currentFilters() {
  return { q: $("#fSearch").value, pr: [...picked("#fPriority")], sv: [...picked("#fSeverity")], rc: [...picked("#fReach")],
    kev: $("#fKev").checked, prod: $("#fProd").checked, fresh: $("#fNew").checked, hide: $("#fAccepted").checked };
}
function applyFilters(f) {
  $("#fSearch").value = f.q || "";
  for (const [sel, values] of [["#fPriority", f.pr], ["#fSeverity", f.sv], ["#fReach", f.rc]]) {
    $$(`${sel} input`).forEach((i) => { i.checked = (values || []).includes(i.value); });
    labelMultiSelect($(sel));
  }
  $("#fKev").checked = !!f.kev; $("#fProd").checked = !!f.prod; $("#fNew").checked = !!f.fresh; $("#fAccepted").checked = !!f.hide;
  renderFindings();
}
function listFilters(selected = "") {
  const mine = Object.keys(savedFilters()).sort();
  const opt = (n, kind) => `<option value="${kind}:${esc(n)}" ${selected === `${kind}:${n}` ? "selected" : ""}>${esc(n)}</option>`;
  $("#fSaved").innerHTML = `<option value="">Saved filters…</option><optgroup label="Ready made">${Object.keys(BUILTIN_FILTERS).map((n) => opt(n, "b")).join("")}</optgroup>`
    + (mine.length ? `<optgroup label="Yours">${mine.map((n) => opt(n, "m")).join("")}</optgroup>` : "");
  $("#fDelete").hidden = !selected.startsWith("m:");
}
function initFilters() {
  listFilters();
  $("#fSaved").addEventListener("change", (e) => {
    const [kind, ...rest] = e.target.value.split(":"), name = rest.join(":");
    if (!name) return applyFilters({});
    applyFilters(kind === "b" ? BUILTIN_FILTERS[name] : savedFilters()[name] || {});
    $("#fDelete").hidden = kind !== "m";
  });
  $("#fSaveForm").addEventListener("submit", (e) => {
    e.preventDefault();
    const name = $("#fSaveName").value.trim();
    if (!name) return;
    localStorage.setItem("reachlight-filters", JSON.stringify({ ...savedFilters(), [name]: currentFilters() }));
    $("#fSaveName").value = "";
    listFilters(`m:${name}`);
  });
  $("#fDelete").addEventListener("click", () => {
    const all = savedFilters();
    delete all[$("#fSaved").value.slice(2)];
    localStorage.setItem("reachlight-filters", JSON.stringify(all));
    listFilters();
  });
  $("#fAccepted").addEventListener("input", renderFindings);
}

// ---------------------------------------------------------------- 7. ask a question
function renderAsk() {
  const ok = state.info.ai_available;
  $("#askBtn").disabled = !ok;
  $$("#askCard .try").forEach((b) => { b.disabled = !ok; });
  if (!ok) $("#askNote").textContent = `Unavailable: ${state.info.ai_detail || "no AI agent"}`;
  if (state.askFor !== state.current) { state.askFor = state.current; $("#askAnswer").textContent = ""; $("#askMeta").textContent = ""; }
}
function initAsk() {
  $$("#askCard .try").forEach((b) => b.addEventListener("click", () => { $("#askInput").value = b.textContent; $("#askInput").focus(); }));
  $("#askForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const id = state.current, btn = $("#askBtn");
    btn.disabled = true;
    $("#askAnswer").textContent = "Thinking…";
    $("#askMeta").textContent = "";
    try {
      const res = await api(`/api/scans/${id}/ask`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ question: $("#askInput").value }) });
      if (id !== state.current) return;
      $("#askAnswer").textContent = res.answer;
      $("#askMeta").textContent = `${res.model} · ${res.input_tokens.toLocaleString()} tokens in, ${res.output_tokens.toLocaleString()} out. AI answers can be wrong; check them against the findings.`;
    } catch (err) { if (id === state.current) $("#askAnswer").textContent = err.message; }
    finally { btn.disabled = false; }
  });
}

function initExtras() { initBulk(); initFilters(); initAsk(); initAutomate(); }
function extrasOnReport() {
  if (state.picksFor !== state.current) { state.picksFor = state.current; picked_().clear(); }
  renderNextStep(); renderAsk(); updateBulkBar(); renderSecrets(); renderAutomate(); prButtons(fixPlans());
}
