"use strict";
/* Reachlight UI */
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const safeUrl = (u) => (/^https?:\/\//i.test(u || "") ? u : "#");
const pct = (x, d = 1) => (x == null ? "–" : (x * 100).toFixed(d) + "%");
const icon = (id, extra = "") => `<svg class="i" ${extra}><use href="#i-${id}"/></svg>`;
const cap = (s) => (s ? s[0].toUpperCase() + s.slice(1) : s);

const SEV = ["critical", "high", "medium", "low", "none", "unknown"];
const SEVCOLOR = { critical: "var(--crit)", high: "var(--high)", medium: "var(--med)", low: "var(--low)", none: "var(--none)", unknown: "var(--none)" };
// Ordered exposure scale (one hue, darker = more exposed); unknown sits outside the ramp in grey.
const REACH = {
  reachable: { label: "Reachable", color: "var(--r5)" },
  imported: { label: "Imported", color: "var(--r4)" },
  transitive: { label: "Transitive", color: "var(--r3)" },
  not_imported: { label: "Not imported", color: "var(--r2)" },
  not_reachable: { label: "Not reachable", color: "var(--r1)" },
  unknown: { label: "Unknown", color: "var(--r0)" },
};
const STEPS = [
  ["clone", "Get code", "git"], ["discover", "List parts", "box"], ["licenses", "Licences", "shield"], ["vulns", "Known issues", "bug"],
  ["exploit", "Attack data", "flame"], ["reachability", "Your code", "target"], ["ai-agent", "AI review", "spark"], ["sbom", "Report", "file"],
];
// What is happening, in plain words, while a check runs.
const DOING = {
  queued: "Waiting for another check to finish.",
  clone: "Downloading a copy of your project.",
  discover: "Listing the open-source parts it uses.",
  licenses: "Looking up each part's licence.",
  vulns: "Looking for published security problems in those parts.",
  exploit: "Checking which problems attackers are using or likely to use.",
  reachability: "Checking whether your code uses the affected parts.",
  "ai-agent": "The AI agent is reading your code to double-check the riskiest problems. This is the slowest step.",
  sbom: "Putting the report together.",
  done: "Finishing up.",
};

const state = { current: null, report: null, poll: null, sort: { key: "risk", dir: -1 }, sel: null, scans: [], histOpen: new Set(), kind: "git", job: null, info: {},
  collapsed: new Set(["P3", "P4"]) };
const PRIO = {
  P1: { label: "Act now", desc: "Fix in the current sprint. Exploited, malicious, or high risk on a live path." },
  P2: { label: "Plan next", desc: "Schedule soon. Serious and plausibly exposed." },
  P3: { label: "Backlog", desc: "Fix during routine upgrades. Lower likelihood or exposure." },
  P4: { label: "Low", desc: "Track. Unlikely to matter unless your context changes." },
};

const prioWord = (p) => PRIO[p]?.label || p;
const prioTag = (p) => `<span class="prio prio-${p}">${esc(prioWord(p))}</span>`;
const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
const isNew = (f) => f.change === "new" || !!f.first_seen;
const changeTag = (f) => (f.not_affected ? '<span class="tag acc-tag">not affected</span>' : "") + (f.accepted ? '<span class="tag acc-tag">accepted</span>' : "") + (isNew(f) ? '<span class="tag new-tag">new</span>' : f.change === "open" ? '<span class="tag">still open</span>' : "");
function duration(sec) {
  const s = Math.max(1, Math.round(sec));
  return s < 90 ? plural(s, "second") : plural(Math.round(s / 60), "minute");
}

// Loose version ordering, used to pick the highest fixed version per package.
function vparts(v) { return String(v || "").replace(/^v/, "").split(/[.\-+_~:]/).map((x) => (/^\d+$/.test(x) ? [1, +x, ""] : [0, 0, x])); }
function vcmp(a, b) {
  const A = vparts(a), B = vparts(b);
  for (let i = 0; i < Math.max(A.length, B.length); i++) {
    const x = A[i] || [0.5, 0, ""], y = B[i] || [0.5, 0, ""];
    if (x[0] !== y[0]) return x[0] - y[0];
    if (x[1] !== y[1]) return x[1] - y[1];
    if (x[2] !== y[2]) return x[2] < y[2] ? -1 : 1;
  }
  return 0;
}
const major = (v) => (String(v || "").replace(/^v/, "").match(/^(\d+)/) || [])[1];

async function api(path, opts = {}) {
  const r = await fetch(path, opts);
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.error || `HTTP ${r.status}`);
  return body;
}

// ---------------------------------------------------------------- tooltip (hover layer for charts)
const tip = () => $("#tooltip");
function bindTooltips(root) {
  $$("[data-tip]", root).forEach((el) => {
    el.addEventListener("mousemove", (e) => {
      const t = tip(); t.textContent = el.dataset.tip; t.style.opacity = 1;
      const x = Math.min(e.clientX + 14, window.innerWidth - t.offsetWidth - 8);
      t.style.left = x + "px"; t.style.top = (e.clientY - 38) + "px";
    });
    el.addEventListener("mouseleave", () => { tip().style.opacity = 0; });
  });
}

// ---------------------------------------------------------------- init
async function init() {
  try {
    const info = await api("/api/info");
    $("#ver").textContent = "v" + info.version;
    $("#aiStatusText").textContent = info.ai_available ? `AI agent · ${info.ai_model}` : "AI agent unavailable";
    $("#aiStatus").title = info.ai_detail;
    $("#aiStatus").classList.toggle("on", info.ai_available);
    $("#aiNote").textContent = info.ai_available
      ? "uses your Anthropic credentials; each finding costs API tokens"
      : info.ai_detail;
    if (!info.ai_available) $("#aiAgent").disabled = true;
    state.info = info;
  } catch (e) { /* optional */ }
  $$(".seg button").forEach((b) => b.addEventListener("click", () => {
    state.kind = b.dataset.kind;
    $$(".seg button").forEach((x) => { x.classList.toggle("active", x === b); x.setAttribute("aria-pressed", x === b); });
    $("#gitFields").hidden = state.kind !== "git";
    $("#imageFields").hidden = state.kind !== "image";
  }));
  $("#recheckBtn").addEventListener("click", recheck);
  $("#fGroup").addEventListener("input", renderFindings);
  $("#copyLink").addEventListener("click", () => {
    const done = (t) => { $("#copyNote").textContent = t; };
    navigator.clipboard.writeText(location.href).then(() => done("Link copied.")).catch(() => done("Copy the address from your browser's address bar."));
  });
  $("#panelClose").addEventListener("click", () => closePanel(true));
  $("#panelPrev").addEventListener("click", () => stepPanel(-1));
  $("#panelNext").addEventListener("click", () => stepPanel(1));
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && state.sel && !$(".multi[open]")) closePanel(true); });
  $("#scanForm").addEventListener("submit", startScan);
  $$("#viewNav [data-view]").forEach((b) => b.addEventListener("click", () => showView(b.dataset.view)));
  $("#skip").addEventListener("click", () => $("#main").focus());
  $("#newCheck").addEventListener("click", () => { location.hash = ""; });
  $("#printBtn").addEventListener("click", () => window.print());
  document.addEventListener("click", (e) => { const m = $("#dlMenu"); if (m.open && (!m.contains(e.target) || e.target.closest("a"))) m.open = false; });
  $$(".try").forEach((b) => b.addEventListener("click", () => {
    $(`.seg button[data-kind="${b.dataset.kind}"]`).click();
    $(b.dataset.kind === "image" ? "#image" : "#repo").value = b.dataset.value;
    const go = $("#scanBtn");
    go.classList.remove("nudge"); void go.offsetWidth; go.classList.add("nudge");
    go.scrollIntoView({ behavior: "smooth", block: "nearest" });
    go.focus();
  }));
  $$(".tabs button").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab)));
  ["#fSearch", "#fKev", "#fProd", "#fNew"].forEach((s) => $(s).addEventListener("input", renderFindings));
  initMultiSelects();
  ["#cSearch", "#cEco", "#cVuln", "#cDirect"].forEach((s) => $(s).addEventListener("input", renderComponents));
  $$("#findingsTable th[data-sort]").forEach((th) => th.addEventListener("click", () => {
    const k = th.dataset.sort;
    state.sort = { key: k, dir: state.sort.key === k ? -state.sort.dir : (k === "id" || k === "component_name" ? 1 : -1) };
    renderFindings();
  }));
  $("#delScan").addEventListener("click", deleteScan);
  window.addEventListener("hashchange", route);
  initExtras();
  await loadHistory();
  route();
}

function showView(name) {
  if (name !== "investigate") closePanel();
  $$("#viewNav [data-view]").forEach((b) => {
    const on = b.dataset.view === name;
    b.classList.toggle("active", on);
    on ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current");
  });
  $$(".view").forEach((v) => { v.hidden = v.id !== `view-${name}`; });
  document.body.dataset.view = name;
  window.scrollTo({ top: 0 });
}

function route() {
  const m = location.hash.match(/^#\/scan\/([0-9a-f]{32})$/);
  if (m) openScan(m[1]);
  else { closePanel(); document.body.classList.remove("viewing", "home"); if (state.poll) clearTimeout(state.poll); $("#empty").hidden = false; $("#scanView").hidden = true; state.current = null; markActive(); renderHome(); }
}

// ---------------------------------------------------------------- history
function shortRepo(r) { return r.replace(/^https:\/\/(github\.com\/)?/, ""); }
function ago(ts) {
  const s = Date.now() / 1000 - ts;
  if (s < 60) return "just now"; if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`; return new Date(ts * 1000).toLocaleDateString();
}
// One entry per project: its latest check, a small trend, and the earlier checks folded away.
function projects(items) {
  const by = new Map();
  for (const j of items) {  // newest first
    const k = `${j.kind || "git"}|${j.repo}`;
    if (!by.has(k)) by.set(k, []);
    by.get(k).push(j);
  }
  return [...by.entries()];
}
function sparkline(values) {
  const max = Math.max(...values, 1), w = 54, h = 18;
  const pts = values.map((v, i) => `${(2 + (i * (w - 4)) / (values.length - 1)).toFixed(1)},${(h - 2 - (v / max) * (h - 4)).toFixed(1)}`).join(" ");
  return `<svg class="spark" viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" aria-hidden="true"><polyline points="${pts}"/></svg>`;
}
function checkStats(j) {
  const s = j.summary;
  if (j.status === "failed") return '<span class="mini p1">failed</span>';
  if (j.status !== "done" || !s) return `<span class="mini">checking · ${j.progress}%</span>`;
  return (s.by_priority.P1 ? `<span class="mini p1">${s.by_priority.P1} act now</span>` : "") + `<span class="mini">${plural(s.unique_vulns, "known issue")}</span>`;
}
function projectTrend(jobs) {
  const done = jobs.filter((j) => j.status === "done" && j.summary);
  const series = done.filter((j) => (j.ref || "") === (done[0].ref || "")).slice(0, 8).map((j) => j.summary.unique_vulns).reverse();
  if (series.length < 2) return "";
  const d = series.at(-1) - series.at(-2);
  return `<div class="trendline">${sparkline(series)}<span class="${d > 0 ? "up" : d < 0 ? "down" : ""}">${d === 0 ? "no change" : d > 0 ? `${plural(d, "more issue")}` : `${plural(-d, "fewer issue")}`}</span></div>`;
}
async function loadHistory() {
  const items = await api("/api/scans").catch(() => null);
  if (!items) return;
  state.scans = items;
  const ul = $("#history");
  const html = !items.length ? '<li class="empty-hist">No checks yet. Start one above.</li>' : projects(items).map(([key, jobs]) => {
    const j = jobs[0], older = jobs.slice(1);
    const done = jobs.some((x) => x.status === "done" && x.summary);
    return `<li class="proj-li"><button type="button" class="proj" data-id="${j.id}">
        <span class="repo"><span class="dot ${esc(j.status)}"></span>${j.kind === "image" ? icon("box", 'class="i kind-ic"') : ""}${esc(shortRepo(j.repo))}</span>
        <span class="meta">${esc(j.ref || "default branch")} · ${esc(ago(j.created))}</span><span class="stats">${checkStats(j)}</span></button>
      ${done ? projectTrend(jobs) : ""}
      ${older.length ? `<details class="older" data-key="${esc(key)}" ${state.histOpen.has(key) ? "open" : ""}><summary>${plural(older.length, "earlier check")}</summary>
        <ul>${older.map((x) => `<li><button type="button" class="old" data-id="${x.id}"><span class="meta">${esc(x.ref || "default branch")} · ${esc(ago(x.created))}</span><span class="stats">${checkStats(x)}</span></button></li>`).join("")}</ul></details>` : ""}</li>`;
  }).join("");
  if (state.histHtml !== html) {  // redraw only on change, so keyboard focus is not lost while polling
    const focused = ul.contains(document.activeElement) ? document.activeElement.dataset.id : null;
    state.histHtml = html;
    ul.innerHTML = html;
    $$("button[data-id]", ul).forEach((b) => b.addEventListener("click", () => { location.hash = `#/scan/${b.dataset.id}`; }));
    $$("details.older", ul).forEach((d) => d.addEventListener("toggle", () => { d.open ? state.histOpen.add(d.dataset.key) : state.histOpen.delete(d.dataset.key); }));
    if (focused) $(`button[data-id="${focused}"]`, ul)?.focus();
  }
  markActive();
  if (!state.current) renderHome();
}
function markActive() {
  $$("#history button[data-id]").forEach((b) => {
    const on = b.dataset.id === state.current;
    b.classList.toggle("active", on);
    on ? b.setAttribute("aria-current", "true") : b.removeAttribute("aria-current");
  });
}

// ---------------------------------------------------------------- start / delete
async function startScan(ev) {
  ev.preventDefault();
  const btn = $("#scanBtn"), err = $("#formErr");
  err.hidden = true; btn.disabled = true;
  const label = btn.innerHTML;
  btn.innerHTML = '<span class="spinner"></span><span>Starting…</span>';
  try {
    const target = state.kind === "image" ? { image: $("#image").value.trim() } : { repo: $("#repo").value.trim(), ref: $("#ref").value };
    if (!(target.image || target.repo)) throw new Error(state.kind === "image" ? "Enter an image reference" : "Enter a repository");
    const body = {
      ...target, token: $("#token").value,
      include_dev: $("#includeDev").checked, license_lookup: $("#licenseLookup").checked,
      exclude_unknown_license: $("#strictOss").checked, build_tools: $("#buildTools").checked,
      network_identify: $("#netIdentify").checked, nvd_lookup: $("#nvdLookup").checked, ai_agent: $("#aiAgent").checked,
      ai_max_findings: +$("#aiMax").value || 10, ai_effort: $("#aiEffort").value,
    };
    const { id } = await api("/api/scans", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    $("#token").value = "";
    location.hash = `#/scan/${id}`;
    loadHistory();
  } catch (e) { err.textContent = e.message; err.hidden = false; }
  finally { btn.disabled = false; btn.innerHTML = label; }
}

async function deleteScan() {
  if (!state.current || !confirm("Delete this check and its report?")) return;
  try { await api(`/api/scans/${state.current}`, { method: "DELETE" }); location.hash = ""; loadHistory(); }
  catch (e) { alert(e.message); }
}

// ---------------------------------------------------------------- scan view
function chip(ic, text, title = "") { return `<span class="meta-chip" title="${esc(title)}">${icon(ic)}${esc(text)}</span>`; }

function renderStepper(job) {
  STEPS[0][1] = job.kind === "image" ? "Pull image" : "Clone";
  const order = STEPS.map((s) => s[0]);
  let idx = job.status === "done" ? order.length : order.indexOf(job.stage);
  if (idx < 0) idx = job.stage === "queued" ? 0 : (job.stage === "done" ? order.length : 0);
  $("#stepper").innerHTML = STEPS.map(([key, label, ic], i) => {
    let cls = i < idx ? "done" : (i === idx && job.status !== "done" ? (job.status === "failed" ? "failed" : "active") : "");
    if (key === "ai-agent" && job.status === "done" && !(state.report?.summary?.ai?.enabled)) cls = "done";
    return `<div class="step ${cls}"><div class="bubble">${icon(cls === "done" ? "check" : ic)}</div><div class="label">${esc(label)}</div></div>`;
  }).join("");
}

async function openScan(id) {
  if (state.poll) clearTimeout(state.poll);
  if (state.current !== id) { state.report = null; closePanel(); }
  if (state.current !== id) showView("summary");
  state.current = id; markActive();
  document.body.classList.add("viewing");
  document.body.classList.remove("home");
  $("#empty").hidden = true; $("#scanView").hidden = false;
  let job;
  try { job = await api(`/api/scans/${id}`); } catch (e) { $("#scanErr").innerHTML = icon("alert") + esc(e.message); $("#scanErr").hidden = false; return; }
  if (state.current !== id) return;
  $("#scanTitle").textContent = shortRepo(job.repo);
  $("#scanMeta").innerHTML = chip("branch", job.ref || "default branch") + (job.commit ? chip("git", job.commit.slice(0, 12), job.commit) : "") +
    chip("clock", new Date(job.created * 1000).toLocaleString());
  $("#dlSbom").href = `/api/scans/${id}/sbom`;
  $("#dlReport").href = `/api/scans/${id}/report`;
  $("#dlSummary").href = $("#sumDownload").href = `/api/scans/${id}/summary`;
  $("#dlSpdx").href = `/api/scans/${id}/spdx`;
  $("#dlVex").href = `/api/scans/${id}/vex`;
  $("#dlOpenVex").href = `/api/scans/${id}/vex?format=openvex`;
  state.job = job;
  $("#dlReport").setAttribute("download", `reachlight-report-${id.slice(0, 8)}.json`);
  const running = job.status === "queued" || job.status === "running";
  $("#dlMenu").hidden = job.status !== "done";
  renderStepper(job);
  const doneOrFailed = job.status === "done";
  $("#stepper").hidden = doneOrFailed;
  $(".progress").hidden = doneOrFailed;
  $("#progressBox").classList.toggle("compact", doneOrFailed);
  $("#progressBar").style.width = (job.status === "done" ? 100 : job.progress) + "%";
  const stage = job.status === "done" ? `${icon("check", 'style="width:15px;height:15px;color:var(--good)"')} Check complete`
    : job.status === "failed" ? "Check failed" : esc(DOING[job.status === "queued" ? "queued" : job.stage] || "Working…");
  if (state.stageHtml !== stage) { state.stageHtml = stage; $("#progressStage").innerHTML = stage; }  // announce each step once
  renderWait(job, running);
  $("#progressPct").textContent = running ? job.progress + "%" : (job.status === "done" && state.report ? `${state.report.duration_s}s` : "");
  const logEl = $("#log");
  const atBottom = logEl.scrollTop + logEl.clientHeight >= logEl.scrollHeight - 20;
  logEl.textContent = (job.log || []).map((l) => `${String(l.t).padStart(6)}s  ${l.msg}`).join("\n");
  if (atBottom) logEl.scrollTop = logEl.scrollHeight;
  $("#scanErr").hidden = !job.error;
  $("#scanErr").innerHTML = job.error ? icon("alert") + `<span>${esc(job.error)}</span>` : "";
  if (running) {
    closePanel();
    $("#results").hidden = true;
    state.poll = setTimeout(() => { openScan(id); loadHistory(); }, 1500);
    return;
  }
  if (job.status === "done") {
    $("#logBox").open = false;
    if (!state.report || state.report.id !== id) state.report = await api(`/api/scans/${id}/report`);
    renderStepper(job);
    $("#progressPct").textContent = `${state.report.duration_s}s`;
    renderReport();
    renderMonitor(job);
    if (job.checking) state.poll = setTimeout(() => { state.report = null; openScan(id); }, 2000);
  } else { $("#results").hidden = true; }
}

// How long it has been, and how long the last check of this project took.
function renderWait(job, running) {
  $("#progressHint").hidden = !running;
  if (!running) return;
  const prev = state.scans.find((j) => j.id !== job.id && j.repo === job.repo && j.status === "done" && j.finished);
  $("#progressHint").textContent = `${duration(Date.now() / 1000 - job.created)} so far. `
    + (prev ? `The last check of this project took about ${duration(prev.finished - prev.created)}.`
      : "A first check can take a few minutes, longer for large projects. You can leave this page; the check keeps running.");
}

function renderMonitor(job) {
  const hrs = state.info.monitor_hours;
  const last = job.last_checked ? `last updated ${new Date(job.last_checked).toLocaleString()}` : "not checked again yet";
  $("#monText").textContent = job.checking ? "Checking again against current vulnerability and attack data…"
    : `${last}${hrs > 0 ? ` · automatic every ${hrs} h while the server runs` : " · automatic checks off"}${state.info.dtrack ? " · syncing to Dependency-Track" : ""}`;
  $("#recheckBtn").disabled = !!job.checking;
  api(`/api/scans/${job.id}/alerts`).then((alerts) => {
    $("#alertsBox").hidden = !alerts.length;
    const label = { new_vulnerability: "new CVE", now_known_exploited: "now KEV", epss_increase: "EPSS ↑",
      severity_changed: "severity changed", fix_changed: "fix changed", withdrawn: "withdrawn" };
    $("#alertsList").innerHTML = alerts.slice(-20).reverse().map((a) => `<li><span class="atype ${esc(a.type)}">${esc(label[a.type] || a.type)}</span>
      <span><b class="mono">${esc(a.id)}</b> in ${esc(a.package)} · ${esc(a.detail.replace(/\bP[1-4]\b/g, prioWord))}</span><span class="small muted">${esc(new Date(a.at).toLocaleDateString())}</span></li>`).join("");
  }).catch(() => {});
}

async function recheck() {
  if (!state.current) return;
  try {
    await api(`/api/scans/${state.current}/recheck`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    state.report = null;
    openScan(state.current);
  } catch (e) { alert(e.message); }
}

// One-sentence, plain-language answer at the top of the results.
function renderVerdict() {
  const s = state.report.summary, p = s.by_priority, total = state.report.findings.length;
  let tone = "good", ic = "shield", title = "No known problems found";
  let text = "We found no published vulnerabilities. That is not a guarantee of safety.";
  if (s.malicious || p.P1) {
    tone = "bad"; ic = "alert"; title = "Needs your attention now";
    text = `${plural(p.P1, "issue")} to act on now${s.malicious ? ", including a malicious package" : ""}. Fix before you ship.`;
  } else if (p.P2) {
    tone = "warn"; ic = "flame"; title = "Some fixes to plan";
    text = `Nothing to act on now, but plan the next fixes: ${plural(p.P2, "issue")}.`;
  } else if (total) {
    tone = "ok"; ic = "check"; title = "Mostly fine";
    text = `Only lower-priority issues (${total}). Tidy them up during routine upgrades.`;
  }
  const v = $("#verdict");
  v.className = `verdict ${tone}`;
  v.innerHTML = `<div class="v-ic">${icon(ic)}</div><div class="v-body"><h2>${esc(title)}</h2><p>${esc(text)}</p>
      <p class="v-sub">${plural(s.components, "open-source part")} checked · ${plural(s.unique_vulns, "known issue")}</p></div>
      ${total ? '<button type="button" class="btn v-btn">Show me what to fix</button>' : ""}`;
  const btn = $(".v-btn", v);
  if (btn) btn.addEventListener("click", () => showView("fix"));
}

function renderReport() {
  const r = state.report, s = r.summary;
  $("#results").hidden = false;
  $("#scanMeta").innerHTML = (r.ref && r.ref !== "HEAD" ? chip("branch", r.ref) : chip("branch", "default branch")) +
    chip("git", r.commit.slice(0, 12), r.commit) + chip("clock", new Date(r.scanned_at).toLocaleString()) +
    Object.entries(s.ecosystems).map(([e, n]) => chip("layers", `${e} · ${n}`)).join("");
  const tiles = [
    ["OSS components", s.components, `${s.direct} direct · ${Object.keys(s.ecosystems).length} ecosystem(s)`, "box"],
    ["Vulnerabilities", s.unique_vulns, `${s.findings} findings in ${s.vulnerable_components} packages`, "bug"],
    ["Act now", s.by_priority.P1, `${s.by_priority.P2} more to plan next`, "alert", s.by_priority.P1 > 0],
    ["Reachable", s.by_reachability.reachable || 0, `${s.by_reachability.imported || 0} more imported`, "target"],
    ["CISA KEV", s.kev, "known exploited in the wild", "flame", s.kev > 0],
    ["Exploit probability", pct(s.epss_repo_reachable), `30 days, live paths · all ${pct(s.epss_repo_any)}`, "gauge"],
  ];
  if (s.malicious || s.suspicious) tiles.splice(5, 0, ["Supply chain", s.malicious || s.suspicious,
    s.malicious ? `${s.malicious} MALICIOUS · ${s.suspicious} flagged` : "flagged packages (typosquat / install scripts)", "shield", !!s.malicious]);
  if (s.ai && s.ai.enabled) tiles.push(["AI-verified", s.ai.analysed, `${(s.ai.usage?.output_tokens || 0).toLocaleString()} output tokens`, "spark"]);
  const TIPS = {
    "OSS components": "Third-party open-source packages in the SBOM (first-party, non-OSS and excluded items not counted)",
    "Vulnerabilities": "Unique advisories; one advisory can affect several packages (findings)",
    "Act now": "Highest priority: malicious, known-exploited on a live path, or high risk score",
    "Reachable": "Findings where first-party code references the vulnerable function (resolved call, symbol match or AI-confirmed)",
    "CISA KEV": "CVEs that CISA lists as exploited in the wild",
    "Exploit probability": "Chance that at least one of these CVEs sees exploitation activity in 30 days (EPSS, assumes independence; not specific to your app)",
    "Supply chain": "Malicious packages (OpenSSF feed), install scripts and possible typosquats",
    "AI-verified": "Findings the Claude agent investigated; verdicts can be wrong",
  };
  $("#tiles").innerHTML = tiles.map(([l, v, sub, ic, hot]) => `<div class="tile ${hot ? "alert-tile" : ""}">
      <div class="t-top"><span class="label">${esc(l)} <span class="info" tabindex="0" role="img" aria-label="${esc(TIPS[l] || "")}" data-tip="${esc(TIPS[l] || "")}">i</span></span><span class="t-ic">${icon(ic)}</span></div>
      <div class="value">${esc(v)}</div><div class="sub">${esc(sub)}</div></div>`).join("");
  bindTooltips($("#tiles"));
  stack("#sevBar", "#sevLegend", SEV.map((k) => [cap(k), s.by_severity[k] || 0, SEVCOLOR[k]]));
  stack("#reachBar", "#reachLegend", Object.entries(REACH).map(([k, v]) => [v.label, s.by_reachability[k] || 0, v.color]));
  renderVerdict();
  renderFixPlan();
  renderSummary();
  renderMalBanner();
  $("#noteScanned").textContent = new Date(r.scanned_at).toLocaleString();
  $("#cntFindings").textContent = r.findings.length;
  $("#cntComponents").textContent = r.components.length;
  $("#cntExcluded").textContent = r.excluded.length;
  const ecos = [...new Set(r.components.map((c) => c.ecosystem))].sort();
  $("#cEco").innerHTML = '<option value="">All ecosystems</option>' + ecos.map((e) => `<option>${esc(e)}</option>`).join("");
  $("#manifestList").innerHTML = r.manifests.map((m) => `<li>${esc(m)}</li>`).join("") || "<li>none</li>";
  $("#warnList").innerHTML = r.warnings.map((m) => `<li>${esc(m)}</li>`).join("") || '<li class="muted">none</li>';
  renderFindings(); renderComponents(); renderExcluded(); renderFixed(); renderAiBom();
  extrasOnReport();
  if (state.sel) renderPanel();
}

function stack(barSel, legSel, parts) {
  const total = parts.reduce((a, p) => a + p[1], 0);
  const shown = parts.filter((p) => p[1]);
  $(barSel).innerHTML = total
    ? shown.map(([l, n, c]) => `<span data-tip="${esc(l)}: ${n} (${Math.round((n / total) * 100)}%)" style="width:${(n / total) * 100}%;background:${c}"></span>`).join("")
    : '<span class="empty" data-tip="No findings"></span>';
  $(legSel).innerHTML = shown.map(([l, n, c]) => `<span><i style="background:${c}"></i>${esc(l)}<b>${n}</b></span>`).join("") || '<span class="muted">No findings</span>';
  bindTooltips($(barSel));
}

function fixPlans() {
  const byComp = new Map();
  for (const f of state.report.findings) {
    const e = byComp.get(f.component) || { key: f.component, name: f.component_name, ver: f.component_version, eco: f.ecosystem, direct: f.direct, fs: [] };
    e.fs.push(f);
    byComp.set(f.component, e);
  }
  return [...byComp.values()].map((e) => {
    const target = e.fs.map((f) => f.recommended_version).filter(Boolean).sort(vcmp).at(-1) || null;
    const cleared = target ? e.fs.filter((f) => f.recommended_version) : [];
    const open = e.fs.filter((f) => !cleared.includes(f));
    const best = e.fs.map((f) => f.priority).sort()[0];
    const isMajor = !!(target && major(target) && major(e.ver) && major(target) !== major(e.ver));
    return { ...e, target, cleared, open, best, isMajor, malicious: e.fs.some((f) => f.malicious) };
  }).sort((a, b) => a.best.localeCompare(b.best) || b.cleared.length - a.cleared.length || a.name.localeCompare(b.name));
}
const doneKey = (p) => `reachlight-done|${state.report.repo}|${p.key}|${p.target}`;

function renderFixPlan() {
  const plans = fixPlans();
  const count = (list) => ["P1", "P2", "P3", "P4"].map((p) => [p, list.filter((f) => f.priority === p).length]).filter(([, n]) => n)
    .map(([p, n]) => `<span class="prio-pill prio-${p}">${n} ${esc(prioWord(p).toLowerCase())}</span>`).join(" ");
  $("#fixTable tbody").innerHTML = plans.map((pl, i) => {
    const done = localStorage.getItem(doneKey(pl)) === "1";
    const cmd = pl.target ? upgradeCommand({ component_name: pl.name, recommended_version: pl.target, ecosystem: pl.eco }) : null;
    const change = pl.malicious ? '<b class="error">Remove it, or move to a clean version</b> ' : "";
    return `<tr class="${done ? "done" : ""}">
      <td><input type="checkbox" class="done-box" data-i="${i}" aria-label="Done: ${esc(pl.name)}" ${done ? "checked" : ""}></td>
      <td>${prioTag(pl.best)}</td>
      <td><span class="pkg">${esc(pl.name)}</span> <span class="ver">${esc(pl.ver || "")}</span><div class="sub2">${esc(pl.eco)}${pl.direct === false ? " · indirect" : ""}</div></td>
      <td>${change}${pl.target ? `<span class="fix">→ ${esc(pl.target)}</span>${pl.isMajor ? '<span class="tag warn-tag">major upgrade</span>' : ""}` : '<span class="muted small">no fixed version published</span>'}
        ${cmd ? `<div class="cmd small-cmd"><code>${esc(cmd)}</code><button type="button" class="linkish copy" data-cmd="${esc(cmd)}">Copy</button></div>` : ""}</td>
      <td>${pl.cleared.length ? count(pl.cleared) : '<span class="muted">–</span>'}</td>
      <td>${pl.open.length ? count(pl.open) + ' <span class="small muted">needs mitigation</span>' : '<span class="ok-text">none</span>'}</td></tr>`;
  }).join("") || '<tr><td colspan="6" class="muted">No vulnerable packages. Nothing to upgrade.</td></tr>';
  const progress = () => {
    const n = plans.filter((p) => localStorage.getItem(doneKey(p)) === "1").length;
    $("#fixMore").textContent = plans.length ? `${n} of ${plans.length} packages ticked. A tick is a note for you; run a new check to confirm the fix.` : "";
  };
  progress();
  $$("#fixTable .done-box").forEach((box) => box.addEventListener("change", () => {
    const pl = plans[+box.dataset.i];
    box.checked ? localStorage.setItem(doneKey(pl), "1") : localStorage.removeItem(doneKey(pl));
    box.closest("tr").classList.toggle("done", box.checked);
    progress();
  }));
  bindCopy($("#fixTable"));
}

function bindCopy(root) {
  $$(".copy", root).forEach((b) => b.addEventListener("click", () => {
    navigator.clipboard.writeText(b.dataset.cmd).then(() => { b.textContent = "Copied"; }).catch(() => { b.textContent = "Select and copy"; });
  }));
}

// ---------------------------------------------------------------- summary view (plain language)
const EXPOSURE = {
  reachable: "Your code uses the vulnerable part.",
  imported: "Your code loads this package.",
  transitive: "It is pulled in by another package you use.",
  unknown: "We could not check whether your code uses it.",
  not_imported: "We found no use of it in your code.",
  not_reachable: "Your code does not seem to call the vulnerable part.",
};
function likelihood(f) {
  if (f.malicious) return "This package contains malicious code.";
  if (f.kev) return "Attackers are exploiting this now.";
  if (f.epss >= 0.3) return "Attackers are likely to target it.";
  if (f.epss_percentile >= 0.9) return "More likely to be targeted than most flaws.";
  return "";
}

function renderSummary() {
  const plans = fixPlans();
  const seen = new Set();
  const top = state.report.findings.filter((f) => !seen.has(f.component) && seen.add(f.component)).slice(0, 3);
  $("#topThree").innerHTML = top.map((f) => {
    const pl = plans.find((p) => p.key === f.component);
    const action = f.malicious ? "Remove it now." : pl?.target ? `Upgrade to ${pl.target}${pl.isMajor ? " (a major upgrade)" : ""}.` : "No fix is published yet.";
    return `<li><span class="urg urg-${f.priority}">${esc(PRIO[f.priority].label)}</span>
      <div><b>${esc(f.component_name)} ${esc(f.component_version || "")}</b>: ${esc(f.summary || f.id)}
      <div class="say">${esc([likelihood(f), EXPOSURE[f.reachability?.state] || ""].filter(Boolean).join(" "))} <b>${esc(action)}</b></div>
      <div class="small muted">${esc(f.id)} · ${esc(f.severity)} severity${f.epss != null ? ` · exploit probability ${pct(f.epss)}` : ""}</div></div></li>`;
  }).join("") || '<li class="muted">No known vulnerabilities found. That is not a guarantee of safety.</li>';
  const withFix = plans.filter((p) => p.target);
  const majors = withFix.filter((p) => p.isMajor).length;
  const urgent = plans.filter((p) => p.best === "P1").length;
  const noFix = plans.length - withFix.length;
  $("#effort").innerHTML = plans.length
    ? `<div class="bignum">${withFix.length}</div><div>package upgrade${withFix.length === 1 ? "" : "s"}</div>
       <ul class="facts"><li>${urgent} to act on now</li><li>${majors} major upgrade${majors === 1 ? "" : "s"} (more testing)</li><li>${noFix} with no fix available</li></ul>`
    : "<p>Nothing to do.</p>";
  renderTrend();
}

function renderTrend() {
  const c = state.report.changes;
  if (!c) { $("#trend").innerHTML = '<p class="muted">This is the first check of this project, so there is nothing to compare yet.</p>'; return; }
  const num = (n, word, cls = "") => `<div><div class="bignum ${n ? cls : ""}">${n}</div><div>${word}</div></div>`;
  $("#trend").innerHTML = `<div class="delta">${num(c.new, "new", "up")}${num(c.fixed.length, "fixed", "down")}${num(c.open, "still open")}</div>
    <p class="small muted">Compared with the check of ${esc(new Date(c.since).toLocaleString())}.${c.settings_differ ? " The two checks used different settings, so some differences may come from that." : ""}</p>
    ${c.new || c.fixed.length ? '<button type="button" class="linkish" id="showChanges">See what changed</button>' : ""}`;
  $("#showChanges")?.addEventListener("click", () => {
    showView("investigate"); showTab("findings");
    $("#fSearch").value = ""; clearMultiSelects();
    $("#fKev").checked = $("#fProd").checked = false;
    $("#fNew").checked = c.new > 0;
    $("#fixedBox").open = c.fixed.length > 0;
    renderFindings();
  });
}

function renderFixed() {
  const fixed = state.report.changes?.fixed || [];
  $("#fixedBox").hidden = !fixed.length;
  $("#fixedCount").textContent = fixed.length;
  $("#fixedList").innerHTML = fixed.slice(0, 200).map((f) => `<li><span class="tag fixed-tag">fixed</span><span><b class="mono">${esc(f.id)}</b> in ${esc(f.component_name)} ${esc(f.component_version || "")}
    <span class="muted">· ${esc(f.severity)} · was ${esc(prioWord(f.priority).toLowerCase())}</span></span></li>`).join("");
}

function renderMalBanner() {
  const mal = state.report.findings.filter((f) => f.malicious);
  const b = $("#malBanner");
  b.hidden = !mal.length;
  if (!mal.length) return;
  const names = [...new Set(mal.map((f) => `${f.component_name} ${f.component_version || ""}`.trim()))];
  b.innerHTML = `${icon("alert")}<div><b>Malicious package detected: ${esc(names.join(", "))}.</b>
    Remove or upgrade it. Treat machines and CI runners where it was installed as potentially compromised, since it may have run code at
    install time, and rotate secrets they held. Confirm against the advisory (${esc(mal[0].id)}) before acting.</div>`;
}

function showTab(name) {
  if (name !== "findings") closePanel();
  $$(".tabs button").forEach((b) => { b.classList.toggle("active", b.dataset.tab === name); b.setAttribute("aria-pressed", b.dataset.tab === name); });
  $$(".tab").forEach((t) => { t.hidden = t.id !== `tab-${name}`; });
}

// ---------------------------------------------------------------- findings
function sortVal(f, k) {
  if (k === "cvss") return f.cvss_score ?? { critical: 9.5, high: 8, medium: 5.5, low: 2.5 }[f.severity] ?? 0;
  if (k === "epss") return f.epss ?? -1;
  if (k === "reach") return -Object.keys(REACH).indexOf(f.reachability?.state);
  return f[k] ?? "";
}

// ---------------------------------------------------------------- checkbox dropdowns
const picked = (sel) => new Set($$(`${sel} input:checked`).map((i) => i.value));
function labelMultiSelect(box) {
  const on = $$("input:checked", box).map((i) => i.parentElement.textContent.trim());
  $("summary span", box).textContent = !on.length ? box.dataset.label : on.length <= 2 ? on.join(", ") : `${on.length} selected`;
  box.classList.toggle("active", on.length > 0);
}
function clearMultiSelects() {
  $$(".multi").forEach((box) => { $$("input", box).forEach((i) => { i.checked = false; }); labelMultiSelect(box); });
}
function initMultiSelects() {
  $$(".multi").forEach((box) => {
    box.addEventListener("change", () => { labelMultiSelect(box); renderFindings(); });
    $(".multi-clear", box).addEventListener("click", () => {
      $$("input", box).forEach((i) => { i.checked = false; });
      labelMultiSelect(box); renderFindings();
    });
    box.addEventListener("toggle", () => { if (box.open) $$(".multi").forEach((o) => { if (o !== box) o.open = false; }); });
  });
  // close on outside click or Escape
  document.addEventListener("click", (e) => { $$(".multi[open]").forEach((b) => { if (!b.contains(e.target)) b.open = false; }); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") $$(".multi[open]").forEach((b) => { b.open = false; }); });
}

function renderFindings() {
  if (!state.report) return;
  const q = $("#fSearch").value.trim().toLowerCase();
  const pr = picked("#fPriority"), sv = picked("#fSeverity"), rc = picked("#fReach");
  const kev = $("#fKev").checked, prod = $("#fProd").checked, onlyNew = $("#fNew").checked, hideAcc = $("#fAccepted").checked;
  const rows = state.report.findings.filter((f) =>
    (!pr.size || pr.has(f.priority)) && (!sv.size || sv.has(f.severity)) && (!rc.size || rc.has(f.reachability?.state)) &&
    (!kev || f.kev) && (!prod || !f.reachability?.test_only) && (!onlyNew || isNew(f)) && (!hideAcc || !(f.accepted || f.not_affected)) &&
    (!q || [f.id, ...f.aliases, f.component_name, f.summary, ...(f.cwes || [])].join(" ").toLowerCase().includes(q)));
  const { key, dir } = state.sort;
  rows.sort((a, b) => { const x = sortVal(a, key), y = sortVal(b, key); return (x > y ? 1 : x < y ? -1 : 0) * dir || b.risk - a.risk; });
  $$("#findingsTable th[data-sort]").forEach((th) => {
    th.classList.toggle("sorted", th.dataset.sort === key);
    th.classList.toggle("asc", th.dataset.sort === key && dir === 1);
    th.dataset.sort === key ? th.setAttribute("aria-sort", dir === 1 ? "ascending" : "descending") : th.removeAttribute("aria-sort");
  });
  const tb = $("#findingsTable tbody");
  if ($("#fGroup").checked) {
    const narrowed = q || pr.size || sv.size || rc.size || kev || onlyNew || hideAcc;  // when filtering, show every matching group expanded
    tb.innerHTML = ["P1", "P2", "P3", "P4"].map((p) => {
      const g = rows.filter((f) => f.priority === p);
      if (!g.length) return "";
      const closed = !narrowed && state.collapsed.has(p);
      const kevN = g.filter((f) => f.kev).length, reachN = g.filter((f) => f.reachability?.state === "reachable").length, newN = g.filter(isNew).length;
      return `<tr class="grp grp-${p} ${closed ? "closed" : ""}" data-p="${p}"><td colspan="7">
          <button type="button" class="grp-btn" aria-expanded="${!closed}"><span class="grp-chev">${icon("chev")}</span>${prioTag(p)}</button>
          <span class="grp-n">${g.length} finding${g.length === 1 ? "" : "s"}</span>
          ${newN ? `<span class="tag new-tag">${newN} new</span>` : ""}${kevN ? `<span class="kev">${kevN} KEV</span>` : ""}${reachN ? `<span class="tag">${reachN} reachable</span>` : ""}
          <span class="grp-desc">${esc(PRIO[p].desc)}</span></td></tr>` + (closed ? "" : g.slice(0, 600).map(findingRow).join(""));
    }).join("");
  } else {
    tb.innerHTML = rows.slice(0, 1000).map(findingRow).join("");
  }
  $("#findingsEmpty").hidden = rows.length > 0;
  $$("tr.grp", tb).forEach((tr) => tr.addEventListener("click", () => {
    const p = tr.dataset.p;
    state.collapsed.has(p) ? state.collapsed.delete(p) : state.collapsed.add(p);
    renderFindings();
    $(`tr.grp[data-p="${p}"] button`, tb)?.focus();
  }));
  $$("tr.row", tb).forEach((tr) => tr.addEventListener("click", (e) => { if (!e.target.closest(".pick")) openPanel(tr.dataset.k); }));
  markSelected();
  updateBulkBar();
}

function rowKey(f) { return f.component + "|" + f.id; }

function reachChip(r) {
  const meta = REACH[r.state] || REACH.unknown;
  return `<span class="chip r-${esc(r.state)}">${esc(meta.label)}</span>${r.method === "ai-agent" ? '<span class="ai">AI</span>' : ""}`;
}

function findingRow(f) {
  const r = f.reachability || {};
  const k = rowKey(f);
  const fix = f.recommended_version ? `<span class="fix">→ ${esc(f.recommended_version)}</span>`
    : (f.fixed_versions?.length || f.fixed_commits?.length) ? '<span class="muted small">see details</span>' : '<span class="muted small">no fix yet</span>';
  const epss = f.epss == null ? '<span class="muted">–</span>'
    : `<div class="epss">${pct(f.epss, 2)}<span class="epssbar"><span style="width:${Math.max(3, f.epss_percentile * 100)}%"></span></span></div><div class="risk">top ${(100 - f.epss_percentile * 100).toFixed(1)}%</div>`;
  return `<tr class="row" data-k="${esc(k)}">
    <td class="pickcell">${pickBox(f)}${prioTag(f.priority)}<div class="risk">risk ${f.risk}</div></td>
    <td><button type="button" class="vid" aria-haspopup="dialog">${esc(f.id)}</button>${f.kev ? '<span class="kev">KEV</span>' : ""}${f.malicious ? '<span class="mal">MALICIOUS</span>' : ""}${changeTag(f)}<div class="summary">${esc(f.summary)}</div></td>
    <td><span class="pkg">${esc(f.component_name)}</span> <span class="ver">${esc(f.component_version || "")}</span>
      <div class="sub2">${esc(f.ecosystem)} · ${f.direct ? "direct" : f.direct === false ? "transitive" : "–"}${f.dev ? " · dev" : ""}</div></td>
    <td><span class="badge sev-${esc(f.severity)}">${esc(f.severity)}</span><div class="risk">${f.override ? `was ${esc(f.original_severity)} · edited${f.override_stale ? " · review" : ""}` : f.cvss_score != null ? "CVSS " + f.cvss_score : ""}</div></td>
    <td class="wide">${epss}</td>
    <td class="wide">${reachChip(r)}${r.test_only ? '<span class="tag">tests only</span>' : ""}<div class="risk">${esc(r.confidence || "")} confidence</div></td>
    <td class="wide">${fix}</td></tr>`;
}

// ---------------------------------------------------------------- side panel
const panelRows = () => $$("#findingsTable tr.row");
function markSelected() {
  panelRows().forEach((tr) => {
    const on = tr.dataset.k === state.sel;
    tr.classList.toggle("open", on);
    on ? tr.setAttribute("aria-current", "true") : tr.removeAttribute("aria-current");
  });
}
function renderPanel() {
  const f = state.report?.findings.find((x) => rowKey(x) === state.sel);
  if (!f) return closePanel();
  $("#panelTitle").textContent = f.id;
  $("#panelSub").innerHTML = `${prioTag(f.priority)} <span class="pkg">${esc(f.component_name)}</span> <span class="ver">${esc(f.component_version || "")}</span> ${changeTag(f)}`;
  $("#panelBody").innerHTML = (f.summary ? `<p class="panel-summary">${esc(f.summary)}</p>` : "") + '<h3 class="sr-only">Details</h3>' + findingDetail(f);
  bindFindingActions($("#panelBody"));
  loadPath(f);
  const keys = panelRows().map((tr) => tr.dataset.k), i = keys.indexOf(state.sel);
  $("#panelPos").textContent = i < 0 ? "" : `${i + 1} of ${keys.length}`;
  $("#panelPrev").disabled = i <= 0;
  $("#panelNext").disabled = i < 0 || i >= keys.length - 1;
}
function openPanel(k) {
  state.sel = k;
  $("#panel").style.top = $(".topbar").offsetHeight + "px";
  $("#panel").hidden = false;
  document.body.classList.add("panel-open");
  renderPanel();
  markSelected();
  $("#panelBody").scrollTop = 0;
  $("#panelTitle").focus({ preventScroll: true });
}
function stepPanel(by) {
  const rows = panelRows(), i = rows.findIndex((tr) => tr.dataset.k === state.sel), next = rows[i + by];
  if (!next) return;
  state.sel = next.dataset.k;
  renderPanel(); markSelected();
  $("#panelBody").scrollTop = 0;
  next.scrollIntoView({ block: "nearest" });
}
function closePanel(restoreFocus) {
  if (!state.sel) return;
  const k = state.sel;
  state.sel = null;
  $("#panel").hidden = true;
  document.body.classList.remove("panel-open");
  markSelected();
  if (restoreFocus) panelRows().find((tr) => tr.dataset.k === k)?.querySelector("button.vid")?.focus();
}

function findingDetail(f) {
  const r = f.reachability || {};
  const ev = (r.evidence || []).map((e) => `<div class="evidence"><span class="loc">${esc(e.file)}:${esc(e.line)}</span>  ${esc(e.code || "")}${e.symbol ? `   <span class="sym">← ${esc(e.symbol)}</span>` : ""}</div>`).join("");
  const ai = f.ai_analysis;
  let aiHtml = "";
  if (ai) {
    const steps = (ai.call_path || []).map((s) => `<div class="evidence"><span class="loc">${esc(s.file)}:${esc(s.line)}</span>  ${esc(s.note)}</div>`).join("");
    aiHtml = `<div class="dcard ai-card"><h4>${icon("spark")}AI agent analysis <span class="ai">${esc(ai.model || "Claude")}</span></h4>
      <dl class="kv"><dt>Verdict</dt><dd><b>${esc(ai.verdict)}</b> · ${esc(ai.confidence)} confidence${ai.status === "error" ? ` – <span class="error">${esc(ai.error)}</span>` : ""}</dd>
      <dt>Summary</dt><dd>${esc(ai.summary)}</dd>
      ${ai.vulnerable_apis_used?.length ? `<dt>APIs used</dt><dd class="mono">${esc(ai.vulnerable_apis_used.join(", "))}</dd>` : ""}
      ${ai.mitigations ? `<dt>Mitigation</dt><dd>${esc(ai.mitigations)}</dd>` : ""}
      <dt>Investigation</dt><dd class="small muted">${(ai.steps || []).length} tool calls · ${(ai.usage?.input_tokens || 0).toLocaleString()} in / ${(ai.usage?.output_tokens || 0).toLocaleString()} out tokens</dd></dl>
      ${steps ? `<h4 style="margin-top:12px">${icon("code")}Call path</h4>` + steps : ""}</div>`;
  }
  const syms = (f.symbols || []).map((s) => `${s.symbol}${s.source === "advisory-text" ? "*" : ""}`);
  const epssBlock = f.epss == null ? '<span class="muted">no CVE score</span>'
    : `<div class="gauge"><div class="bar"><span style="width:${Math.max(2, f.epss_percentile * 100)}%"></span></div><b>${pct(f.epss, 2)}</b></div>
       <div class="small muted">${pct(f.epss_percentile)} percentile · ${esc(f.epss_date)}</div>`;
  const fixedIn = (f.fixed_versions || []).join(", ") || (f.fixed_commits?.length ? "upstream commit " + f.fixed_commits[0].slice(0, 12) : "no fix published");
  return `<div class="grid2"><div>
      ${whyCard(f)}
      ${pathCard()}
      <div class="dcard"><h4>${icon("bug")}Description</h4><div class="desc">${esc(f.details || f.summary || "No description.")}</div></div>
      ${upgradeCard(f)}
      <div class="dcard"><h4>${icon("file")}Advisories &amp; fix sources</h4><ul class="refs">${sortedRefs(f).map((x) => `<li><span class="reftype ${x.kind[1]}">${x.kind[0]}</span><a href="${esc(safeUrl(x.url))}" target="_blank" rel="noopener noreferrer">${esc(x.url)}</a></li>`).join("")}
        ${f.osv_ids && f.osv_ids.length ? `<li><a href="https://osv.dev/vulnerability/${encodeURIComponent(f.osv_ids[0])}" target="_blank" rel="noopener noreferrer">osv.dev/${esc(f.osv_ids[0])}</a></li>` : ""}</ul>
        ${f.match ? `<p class="small muted" style="margin:8px 0 0">Source: NVD · ${esc(f.match)}</p>` : ""}</div>
    </div><div>
      <div class="dcard"><h4>${icon("target")}Reachability</h4>
        <dl class="kv"><dt>Verdict</dt><dd>${reachChip(r)} <span class="small muted">${esc(r.confidence)} confidence${r.method === "ai-agent" ? ` · static: ${esc(r.static_state)}` : ""}</span></dd>
        <dt>Why</dt><dd>${esc(r.reason)}</dd>
        ${r.via ? `<dt>Path</dt><dd class="mono small">${esc(r.via.join(" → "))}</dd>` : ""}
        ${syms.length ? `<dt>Vuln symbols</dt><dd class="mono small">${esc(syms.join(", "))}${syms.some((s) => s.endsWith("*")) ? '<div class="muted">* parsed from advisory text</div>' : ""}</dd>` : ""}</dl>
        ${ev ? `<h4 style="margin-top:12px">${icon("code")}Evidence</h4>` + ev : ""}</div>
      ${aiHtml}
      ${overrideCard(f)}
      <div class="dcard"><h4>${icon("gauge")}Scoring</h4>
        <dl class="kv"><dt>Priority</dt><dd>${prioTag(f.priority)} <span class="small muted">risk ${f.risk} / 100</span></dd>
        <dt>EPSS</dt><dd>${epssBlock}</dd>
        <dt>CVSS</dt><dd>${f.cvss_score ?? "–"} ${f.cvss_vector ? `<div class="mono small muted">${esc(f.cvss_vector)}</div>` : ""}</dd>
        ${f.kev ? `<dt>CISA KEV</dt><dd><span class="kev" style="margin:0">KEV</span> added ${esc(f.kev.dateAdded)} · due ${esc(f.kev.dueDate)} · ransomware: ${esc(f.kev.ransomware)}</dd>` : ""}
        <dt>Fixed in</dt><dd class="mono small">${esc(fixedIn)}</dd>
        <dt>CWE</dt><dd>${esc((f.cwes || []).join(", ") || "–")}</dd>
        <dt>Aliases</dt><dd class="mono small">${esc(f.aliases.join(", "))}</dd>
        <dt>Published</dt><dd>${esc((f.published || "").slice(0, 10))}</dd>
        <dt>Package</dt><dd class="mono small">${esc(f.purl)}</dd></dl></div>
    </div></div>`;
}

// ---------------------------------------------------------------- components / excluded
function renderComponents() {
  if (!state.report) return;
  const q = $("#cSearch").value.trim().toLowerCase(), eco = $("#cEco").value;
  const vuln = $("#cVuln").checked, direct = $("#cDirect").checked;
  const rows = state.report.components.filter((c) => (!eco || c.ecosystem === eco) && (!vuln || c.vuln_count) && (!direct || c.direct) &&
    (!q || `${c.name} ${c.license || ""}`.toLowerCase().includes(q)))
    .sort((a, b) => (b.max_risk ?? -1) - (a.max_risk ?? -1) || a.name.localeCompare(b.name));
  $("#componentsTable tbody").innerHTML = rows.slice(0, 3000).map((c) => {
    const r = c.reachability || {};
    const det = c.detection
      ? `<span class="detect" title="${esc(c.location || "")}${c.commit ? " @ " + esc(c.commit.slice(0, 12)) : ""}">${esc(c.detection)}</span>${c.confidence != null && c.confidence < 1 ? ` <span class="tag">${Math.round(c.confidence * 100)}%</span>` : ""}`
      : '<span class="muted small">manifest</span>';
    const flags = (c.flags || []).map((fl) => `<span class="flag ${esc(fl.type)}" title="${esc(fl.detail)}">${esc(fl.type.replace("-", " "))}</span>`).join("");
    return `<tr><td><span class="pkg">${esc(c.name)}</span>${c.dev ? '<span class="tag">dev</span>' : ""}${flags}</td>
      <td class="ver">${esc(c.version || c.version_spec || "?")}${c.version ? "" : ' <span class="tag">unpinned</span>'}</td>
      <td>${esc(c.ecosystem)}</td><td class="small">${c.direct ? "direct" : c.direct === false ? "transitive" : "–"}</td>
      <td>${det}</td>
      <td class="small">${esc(c.license || "unknown")}${c.license_class !== "oss" ? ' <span class="tag">unverified</span>' : ""}</td>
      <td><span title="${esc(r.reason)}">${reachChip(r)}</span></td>
      <td>${c.vuln_count ? `<span class="badge sev-${esc(c.max_severity)}">${c.vuln_count}</span>` : '<span class="muted">0</span>'}</td>
      <td class="small">${c.epss_aggregate == null ? '<span class="muted">–</span>' : pct(c.epss_aggregate, 2)}</td></tr>`;
  }).join("");
}

function renderAiBom() {
  const ai = state.report.aibom;
  const box = $("#aiInventory");
  if (!ai) { $("#cntAi").textContent = ""; box.innerHTML = '<p class="muted">Run a new check to build the AI-BOM.</p>'; return; }
  $("#cntAi").textContent = ai.models.length + ai.references.length + ai.libraries.length;
  const table = (title, head, rows) => rows.length ? `<div class="card aicard"><h3 class="card-sub">${title}</h3><div class="aiwrap"><table class="grid">
      <thead><tr>${head.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody>${rows.join("")}</tbody></table></div></div>` : "";
  const level = (l) => `<span class="ailevel ${esc(l)}">${esc(l)}</span>`;
  const safety = { "data-only": ["low", "data only"], "can-run-code": ["medium", "can run code"], dangerous: ["high", "dangerous"] };
  const size = (n) => n == null ? "–" : n > 1048576 ? (n / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB";
  const where = (uses) => uses.slice(0, 3).map((u) => `<div class="small muted">${esc(u.file)}:${esc(u.line)}</div>`).join("");
  box.innerHTML = [
    table("Risks", ["Level", "What", "Where"], ai.risks.map((r) =>
      `<tr><td>${level(r.level)}</td><td>${esc(r.title)}${r.code ? `<div class="small muted mono">${esc(r.code)}</div>` : ""}</td><td class="small">${esc(r.file)}:${esc(r.line)}</td></tr>`)),
    table("Model files", ["File", "Format", "Safety", "Size", "SHA-256"], ai.models.map((m) =>
      `<tr><td>${esc(m.path)}${m.lfs ? ' <span class="tag">Git LFS, not downloaded</span>' : ""}</td><td>${esc(m.format)}</td>
        <td><span class="ailevel ${safety[m.safety][0]}">${safety[m.safety][1]}</span></td><td>${size(m.size)}</td><td class="small mono">${esc((m.sha256 || "–").slice(0, 16))}</td></tr>`)),
    table("Models and datasets used by the code", ["Name", "Type", "Source", "Pinned", "Licence", "Used in"], ai.references.map((r) =>
      `<tr><td class="pkg">${esc(r.id)}</td><td>${esc(r.kind === "hosted" ? "hosted model" : r.kind)}</td><td>${esc(r.source)}</td>
        <td>${r.kind === "hosted" ? "–" : r.revision ? "yes" : '<span class="ailevel medium">no</span>'}</td>
        <td>${esc(r.license || "unknown")}</td><td>${where(r.uses)}</td></tr>`)),
    table("AI libraries", ["Library", "Version", "Ecosystem", "Licence"], ai.libraries.map((l) =>
      `<tr><td class="pkg">${esc(l.name)}</td><td class="ver">${esc(l.version || "unpinned")}</td><td>${esc(l.ecosystem)}</td><td>${esc(l.license || "unknown")}</td></tr>`)),
  ].join("") || '<p class="muted">No AI models, datasets or libraries found.</p>';
}

function renderExcluded() {
  $("#excludedTable tbody").innerHTML = state.report.excluded.slice(0, 3000).map((e) =>
    `<tr><td class="pkg">${esc(e.name)}</td><td class="ver">${esc(e.version)}</td><td>${esc(e.ecosystem)}</td><td class="small">${esc(e.reason)}</td><td class="mono small muted">${esc(e.file)}</td></tr>`).join("")
    || '<tr><td colspan="5" class="muted">Nothing excluded.</td></tr>';
}

init();

// ---------------------------------------------------------------- fix sources and upgrade command
const REF_KINDS = { fix: ["Fix", "k-fix"], notes: ["Release notes", "k-notes"], advisory: ["Advisory", "k-adv"], other: ["Info", "k-info"] };
function refKind(x) {
  const u = x.url || "";
  if (x.type === "FIX" || /\/(commit|commits|pull|merge_requests)\//.test(u)) return "fix";
  if (/\/releases(\/|$)|changelog|release[-_]?notes|\/CHANGES/i.test(u)) return "notes";
  if (x.type === "ADVISORY" || /advisor|nvd\.nist\.gov|\/GHSA-|security/i.test(u)) return "advisory";
  return "other";
}
function sortedRefs(f) {
  const order = ["fix", "notes", "advisory", "other"];
  return (f.references || []).map((x) => ({ url: x.url, k: refKind(x) }))
    .sort((a, b) => order.indexOf(a.k) - order.indexOf(b.k)).slice(0, 12).map((x) => ({ url: x.url, kind: REF_KINDS[x.k] }));
}
// Package names and versions come from the scanned repository, so only plain ones go into a command.
function upgradeCommand(f) {
  const name = f.component_name || "", v = f.recommended_version || "";
  if (!v || !/^[A-Za-z0-9@][A-Za-z0-9@._\/:-]*$/.test(name) || !/^[A-Za-z0-9][A-Za-z0-9._+:~-]*$/.test(v)) return null;
  const eco = (f.ecosystem || "").split(":")[0];
  const [group, artifact] = name.split(":");
  return {
    PyPI: `pip install "${name}==${v}"`, npm: `npm install ${name}@${v}`, Go: `go get ${name}@${v}`,
    "crates.io": `cargo update -p ${name} --precise ${v}`, RubyGems: `bundle update ${name}`,
    Packagist: `composer require "${name}:^${v}"`, NuGet: `dotnet add package ${name} --version ${v}`,
    Pub: `dart pub add "${name}:^${v}"`, Hex: `{:${name}, "~> ${v}"}`,
    Maven: `<dependency><groupId>${group}</groupId><artifactId>${artifact || ""}</artifactId><version>${v}</version></dependency>`,
    Alpine: `apk add "${name}>=${v}"`, Debian: `apt-get install ${name}=${v}`, Ubuntu: `apt-get install ${name}=${v}`,
  }[eco] || null;
}
function upgradeCard(f) {
  // target the version that clears every fixable finding on this package, not just this one
  const target = state.report.findings.filter((x) => x.component === f.component && x.recommended_version)
    .map((x) => x.recommended_version).sort(vcmp).at(-1) || f.recommended_version;
  const cmd = upgradeCommand({ ...f, recommended_version: target });
  if (!cmd) return "";
  const note = f.direct === false ? "This is an indirect dependency. Prefer upgrading the package that brings it in, or pin it (npm overrides, constraints file)."
    : f.ecosystem === "RubyGems" ? "Check the Gemfile allows the fixed version." : "Run your tests afterwards.";
  const more = target !== f.recommended_version ? ` This finding needs only ${f.recommended_version}; ${target} also clears the other findings on this package.` : "";
  return `<div class="dcard"><h4>${icon("download")}Upgrade to ${esc(target)}</h4>
    <div class="cmd"><code>${esc(cmd)}</code><button type="button" class="btn btn-ghost copy" data-cmd="${esc(cmd)}">Copy</button></div>
    <p class="small muted" style="margin:8px 0 0">${esc(note + more)}</p></div>`;
}

// ---------------------------------------------------------------- severity override
function overrideCard(f) {
  const head = `<div class="dcard override"><h4>${icon("sliders")}Change severity</h4>`;
  if (f.malicious) return head + '<p class="small muted" style="margin:0">Malicious packages cannot be downgraded. Remove the package.</p></div>';
  const key = `data-k="${esc(rowKey(f))}"`;
  const author = esc(localStorage.getItem("reachlight-author") || "");
  if (f.override) {
    const o = f.override;
    const stale = f.override_stale ? `<p class="small error" style="margin:0 0 8px"><b>Please review:</b> the published severity changed from ${esc(o.published)} to ${esc(f.original_severity)} after this override was made.</p>` : "";
    return head + stale + `<p style="margin:0 0 8px"><b>${esc(o.severity)}</b> instead of ${esc(f.original_severity)} (priority ${esc(prioWord(f.original_priority))} → ${esc(prioWord(f.priority))})<br>
      <span class="small muted">by ${esc(o.author)} on ${esc(o.created.slice(0, 10))}, expires ${esc(o.expires)}</span><br>${esc(o.reason)}</p>
      <form class="ovr" ${key}><input name="author" placeholder="Your name" value="${author}" required maxlength="80">
      <button type="submit" class="btn btn-danger" name="remove">Remove override</button><span class="error small"></span></form></div>`;
  }
  const max = new Date(Date.now() + 90 * 864e5).toISOString().slice(0, 10);
  return head + `${f.override_expired ? `<p class="small error">An earlier override expired on ${esc(f.override_expired.expires)}.</p>` : ""}
    <form class="ovr" ${key}>
      <select name="severity" aria-label="New severity" required><option value="">New severity…</option>${["critical", "high", "medium", "low"].filter((s) => s !== f.severity).map((s) => `<option value="${s}">${cap(s)}</option>`).join("")}</select>
      <textarea name="reason" rows="2" minlength="10" maxlength="1000" required placeholder="Why? e.g. the vulnerable endpoint is blocked at the gateway"></textarea>
      <input name="author" placeholder="Your name" value="${author}" required maxlength="80">
      <label class="small muted">Expires <input type="date" name="expires" value="${max}" required></label>
      <button type="submit" class="btn btn-primary">Save override</button><span class="error small"></span>
    </form><p class="small muted" style="margin:8px 0 0">The original severity stays on record. Known-exploited (KEV) findings can stay high priority.</p></div>`;
}
function bindFindingActions(tb) {
  $$(".copy", tb).forEach((b) => b.addEventListener("click", () => {
    navigator.clipboard.writeText(b.dataset.cmd).then(() => { b.textContent = "Copied"; }).catch(() => { b.textContent = "Select and copy"; });
  }));
  $$("form.ovr", tb).forEach((form) => form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = state.report.findings.find((x) => rowKey(x) === form.dataset.k);
    const data = Object.fromEntries(new FormData(form));
    const body = { ...data, component: f.component, advisory: f.id, remove: !!f.override };
    try {
      await api(`/api/scans/${state.current}/override`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      localStorage.setItem("reachlight-author", data.author);
      state.report = await api(`/api/scans/${state.current}/report`);
      renderReport();
      loadHistory();
    } catch (e) { $(".error.small", form).textContent = e.message; }
  }));
}
