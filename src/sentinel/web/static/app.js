"use strict";
// All server text is inserted with textContent, because log lines and reports can
// contain attacker-controlled text.

const $ = (id) => document.getElementById(id);
const el = (tag, attrs = {}, ...children) => {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key === "class") node.className = value;
    else if (key === "on") Object.entries(value).forEach(([e, f]) => node.addEventListener(e, f));
    else if (value !== null && value !== undefined && value !== false) node.setAttribute(key, value);
  }
  for (const child of children.flat()) {
    if (child !== null && child !== undefined && child !== false) node.append(child);
  }
  return node;
};

async function api(path, options = {}) {
  const headers = { "X-Requested-With": "sentinel", ...(options.headers || {}) };
  const response = await fetch(path, { credentials: "same-origin", ...options, headers });
  if (response.status === 401 && path !== "/api/login") {
    showLogin();
    throw new Error("Sign in to continue");
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = typeof data.detail === "string" ? data.detail : "The request could not be completed";
    throw new Error(detail);
  }
  return data;
}

const postJson = (path, body) => api(path, {
  method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}),
});

const pad = (n) => String(n).padStart(2, "0");
function stamp(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}
function clock(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}
function timeLeft(seconds) {
  const late = seconds < 0;
  const s = Math.abs(Math.round(seconds));
  const text = `${Math.floor(s / 3600)}h ${pad(Math.floor(s % 3600 / 60))}m`;
  return late ? `${text} overdue` : `${text} left`;
}
function bytes(n) {
  if (n === null || n === undefined) return "";
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1048576).toFixed(1)} MB`;
}
function shortPath(p) {
  if (!p) return "";
  const parts = p.split("/");
  return parts.length > 3 ? `…/${parts.slice(-2).join("/")}` : p;
}

const ACTION_NAMES = {
  preserve_evidence: "Preserve evidence",
  backup_snapshot: "Take a backup",
  verify_backups: "Verify backups",
  clear_cache: "Clear caches",
  restart_service: "Restart service",
  isolate_ip: "Block address",
  isolate_host: "Isolate this host from the network",
  restore_files: "Restore files from backup",
  restore_database: "Restore database from backup",
  quarantine_files: "Quarantine encrypted files",
  switch_server: "Switch to the standby server",
  stop_process: "Stop process",
  accept_baseline: "Accept current files as correct",
};
const STATUS_NAMES = {
  pending: "waiting for the node", claimed: "running", done: "done", failed: "failed",
  expired: "expired, the node did not collect it", awaiting_approval: "waiting for your approval",
  rejected: "rejected", cancelled: "cancelled when the incident was closed",
};
const RESOURCE_STATUS = {
  ok: "OK", missing: "Missing", corrupted: "Corrupted", down: "Down", degraded: "Degraded",
  suspicious: "Suspicious", alert: "Alert", unknown: "Unknown",
};
const KIND_NAMES = {
  file: "Protected files", database: "Databases", service: "Services", url: "Websites",
  network: "Network", storage: "Storage", process: "Processes", security: "Ransomware signs",
  backup: "Backups", check: "Checks",
};
const FAMILY_NAMES = { natural: "Natural", man_made: "Man-made", infrastructure: "Infrastructure" };

let selectedNode = localStoreGet("node") || "";
let lastFeedKey = "";
let nodeList = [];

function localStoreGet(key) { try { return localStorage.getItem(key); } catch { return null; } }
function localStoreSet(key, value) { try { localStorage.setItem(key, value); } catch { /* optional */ } }
function nodeQuery(prefix = "?") { return selectedNode ? `${prefix}node=${encodeURIComponent(selectedNode)}` : ""; }

function chip(text, cls) { return el("span", { class: `chip ${cls || ""}` }, text); }
const SEVERITY_LABELS = { CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium", LOW: "Low" };
function severityChip(sev) { return chip(SEVERITY_LABELS[sev] || sev, `sev ${sev}`); }
function statusChip(status) { return chip(RESOURCE_STATUS[status] || status, `st ${status}`); }

function riskMeter(score) {
  const value = Math.max(0, Math.min(100, score || 0));
  const bar = el("span", { class: "risk-fill" });
  bar.style.width = `${value}%`;
  const level = value >= 75 ? "CRITICAL" : value >= 50 ? "HIGH" : value >= 25 ? "MEDIUM" : "LOW";
  return el("span", { class: `risk ${level}`, title: "Risk score from 0 to 100" },
    el("span", { class: "risk-track" }, bar), el("span", { class: "risk-num" }, `Risk ${value}/100`));
}

let flashTimer = null;
function flash(message, bad = false) {
  const box = $("flash");
  box.className = `flash ${bad ? "bad" : "ok"}`;
  box.textContent = message;
  box.hidden = false;
  clearTimeout(flashTimer);
  flashTimer = setTimeout(() => { box.hidden = true; }, 8000);
}

// Incidents ---------------------------------------------------------------------

function decideButtons(action, after) {
  const decide = (decision) => async (event) => {
    event.currentTarget.disabled = true;
    try {
      await api(`/api/actions/${action.id}/${decision}`, { method: "POST" });
    } catch (e) { flash(e.message, true); }
    after(true);
  };
  return el("span", { class: "decide" },
    el("button", { class: "approve", on: { click: decide("approve") } }, "Approve"),
    el("button", { class: "reject", on: { click: decide("reject") } }, "Reject"));
}

function stepName(action) {
  return `${ACTION_NAMES[action.action] || action.action}${action.target ? ` ${shortPath(action.target)}` : ""}`;
}

function renderAction(action, after) {
  const name = ACTION_NAMES[action.action] || action.action;
  const target = action.target ? ` ${action.target}` : "";
  const status = STATUS_NAMES[action.status] || action.status;
  const how = action.status === "done"
    ? (action.simulated ? ", simulated" : action.verified ? ", verified" : "")
    : "";
  const li = el("li", { class: action.status }, `${name}${target}: ${status}${how}`);
  if (action.verification && action.status !== "awaiting_approval") li.append(el("div", { class: "muted small" }, action.verification));
  if (action.status === "failed" && action.output) li.append(el("div", { class: "muted small pre" }, action.output.slice(-300)));
  if (action.status === "awaiting_approval") {
    if (action.approval_reason) li.append(el("div", { class: "muted small" }, action.approval_reason));
    li.append(decideButtons(action, after));
  }
  return li;
}

// The full record of one incident. withHead is false where the title is already on screen.
function renderIncident(inc, after, withHead = true) {
  const certin = inc.certin;
  const head = withHead ? el("div", { class: "incident-head" },
    el("h3", {}, `#${inc.id} ${inc.title}`),
    severityChip(inc.severity), chip(inc.family_label || "Unclassified", "family"),
    inc.risk_score !== null && inc.risk_score !== undefined ? riskMeter(inc.risk_score) : null) : null;
  const box = el("article", { class: "incident" }, head,
    el("p", { class: "muted small" }, `${inc.category_label} on ${inc.node}, noticed ${stamp(inc.noticed_at)}${inc.status === "resolved" ? `, closed ${stamp(inc.resolved_at)}` : ""}`),
    el("p", {}, inc.summary));
  if (certin && !certin.reported_at && inc.status === "open") {
    box.append(el("div", { class: `deadline ${certin.seconds_left < 0 ? "late" : ""}` },
      `CERT-In report: ${timeLeft(certin.seconds_left)}`));
  }
  box.append(el("ul", { class: "reasons" }, inc.reasons.map((r) => el("li", {}, r))));
  if (inc.resources && inc.resources.length) {
    box.append(el("div", { class: "affected" }, el("span", { class: "muted small" }, "Affected: "),
      inc.resources.slice(0, 12).map((r) => el("span", { class: `res ${r.status}`, title: r.key },
        `${shortPath(r.name)} `, statusChip(r.status))),
      inc.resources.length > 12 ? el("span", { class: "muted small" }, ` and ${inc.resources.length - 12} more`) : null));
  }
  if (inc.actions.length) {
    const p = inc.progress;
    const bar = el("progress", { max: String(p.total), value: String(p.done), "aria-label": "Recovery progress" });
    box.append(el("div", { class: "progress" }, el("span", { class: "small" }, `Recovery: ${p.done} of ${p.total} steps finished`), bar));
    box.append(el("ol", { class: "steps" }, inc.actions.map((a) => renderAction(a, after))));
  }
  if (inc.recovery_outcome) box.append(el("p", { class: inc.recovered_at ? "ok small" : "k-alert small" }, inc.recovery_outcome));
  if (inc.escalated) box.append(el("div", { class: "k-alert small" }, "The response team has been asked to review this."));
  if (inc.risk_factors && inc.risk_factors.length) {
    box.append(el("details", { class: "factors" }, el("summary", { class: "muted small" }, "How the risk score was worked out"),
      el("ul", {}, inc.risk_factors.map((f) => el("li", { class: "small" }, f)))));
  }
  box.append(incidentButtons(inc, after));
  return box;
}

function incidentButtons(inc, after) {
  const send = (path) => async () => {
    try { await api(`/api/incidents/${inc.id}/${path}`, { method: "POST" }); } catch (e) { flash(e.message, true); }
    after(true);
  };
  const open = inc.status === "open";
  return el("div", { class: "actions" },
    open && !inc.acknowledged_at ? el("button", { on: { click: send("acknowledge") } }, "Acknowledge") : null,
    open ? el("button", { on: { click: send("resolve") } }, "Close incident") : null,
    el("button", { class: "link", on: { click: () => openRecoveryReport(inc.id) } }, "Recovery report"),
    el("a", { href: `/api/incidents/${inc.id}/recovery-report?format=txt` }, "Download report"),
    inc.certin ? el("a", { href: `/api/incidents/${inc.id}/report?format=txt` }, "Download CERT-In draft") : null,
    inc.acknowledged_at ? el("span", { class: "small ack" }, `Acknowledged by ${inc.acknowledged_by} at ${clock(inc.acknowledged_at)}`) : null);
}

async function openRecoveryReport(id) {
  const body = $("report-body");
  body.replaceChildren(el("p", { class: "muted" }, "Loading"));
  $("report-dialog").showModal();
  try {
    const r = await api(`/api/incidents/${id}/recovery-report`);
    const inc = r.incident;
    body.replaceChildren(
      el("h3", {}, `#${inc.id} ${inc.title}`),
      el("p", {}, severityChip(inc.severity), " ", chip(FAMILY_NAMES[inc.family] || "Unclassified", "family"), " ", riskMeter(inc.risk_score)),
      el("dl", { class: "facts" },
        el("dt", {}, "Node"), el("dd", {}, inc.node),
        el("dt", {}, "Type"), el("dd", {}, inc.category),
        el("dt", {}, "Noticed"), el("dd", {}, stamp(inc.noticed_at)),
        el("dt", {}, "Acknowledged"), el("dd", {}, inc.acknowledged_at ? `${stamp(inc.acknowledged_at)} by ${inc.acknowledged_by}` : "Not yet"),
        el("dt", {}, "Recovered"), el("dd", {}, inc.recovered_at ? stamp(inc.recovered_at) : "Not yet"),
        el("dt", {}, "Closed"), el("dd", {}, inc.resolved_at ? stamp(inc.resolved_at) : "Still open")),
      el("h4", {}, "What happened"), el("p", {}, inc.summary),
      el("ul", {}, inc.reasons.map((x) => el("li", { class: "small" }, x))),
      el("h4", {}, "Affected resources"),
      r.affected_resources.length
        ? el("ul", {}, r.affected_resources.map((x) => el("li", { class: "small" }, `${shortPath(x.resource)} `, statusChip(x.status_now))))
        : el("p", { class: "muted small" }, "None recorded"),
      el("h4", {}, "Recovery steps"),
      r.steps.length ? el("ol", { class: "report-steps" }, r.steps.map((s) => el("li", {},
        el("strong", {}, `${s.step}${s.target ? ` ${s.target}` : ""}: `),
        `${STATUS_NAMES[s.status] || s.status}${s.simulated ? ", simulated" : ""}`,
        s.verified === true ? el("span", { class: "ok small" }, " · verified") : s.verified === false ? el("span", { class: "bad small" }, " · not verified") : null,
        s.verification ? el("div", { class: "muted small" }, s.verification) : null,
        s.decided_by ? el("div", { class: "muted small" }, `Approved or requested by ${s.decided_by}`) : null,
        s.output ? el("pre", { class: "out" }, s.output.trim().split("\n").slice(0, 10).join("\n")) : null)))
        : el("p", { class: "muted small" }, "No automatic recovery applies to this incident."),
      el("h4", {}, "Outcome"), el("p", { class: r.not_recovered.length ? "bad" : "ok" }, r.outcome),
      r.not_recovered.length ? el("div", {}, el("p", { class: "bad small" }, r.honesty_note),
        el("ul", {}, r.not_recovered.map((f) => el("li", { class: "small" }, f)))) : null,
      el("p", {}, el("a", { href: `/api/incidents/${id}/recovery-report?format=txt` }, "Download this report")));
  } catch (error) {
    body.replaceChildren(el("p", { class: "bad" }, error.message));
  }
}

// Now -----------------------------------------------------------------------

const SERIES = [
  { key: "cpu", label: "CPU", color: "#0b5a55" },
  { key: "mem", label: "Memory", color: "#b0711a" },
  { key: "disk", label: "Disk", color: "#6b7a77" },
];
let loadChart = null;
const INK = "#4a5a57";
const GRID = "#e3ebe9";

function chartsAvailable() { return typeof window.Chart === "function"; }

function drawLoad(points) {
  if (!chartsAvailable()) return;
  const labels = points.map((p) => clock(p.ts).slice(0, 5));
  const datasets = SERIES.map((s) => ({
    label: s.label, data: points.map((p) => p[s.key]), borderColor: s.color, backgroundColor: s.color,
    borderWidth: 2, pointRadius: 0, pointHoverRadius: 4, tension: 0.25, spanGaps: true,
  }));
  if (!loadChart) {
    loadChart = new Chart($("load-chart"), {
      type: "line", data: { labels, datasets },
      options: {
        responsive: true, maintainAspectRatio: false, animation: false,
        interaction: { mode: "index", intersect: false },
        plugins: {
          legend: { display: false },
          tooltip: { callbacks: { label: (c) => ` ${c.dataset.label}: ${c.parsed.y === null ? "no data" : `${c.parsed.y.toFixed(1)}%`}` } },
        },
        scales: {
          y: { min: 0, max: 100, ticks: { color: INK, callback: (v) => `${v}%`, stepSize: 25 }, grid: { color: GRID } },
          x: { ticks: { color: INK, maxTicksLimit: 6, maxRotation: 0 }, grid: { display: false } },
        },
      },
    });
  } else {
    loadChart.data.labels = labels;
    loadChart.data.datasets.forEach((d, i) => { d.data = datasets[i].data; });
    loadChart.update("none");
  }
  const last = points[points.length - 1] || {};
  $("load-legend").replaceChildren(...SERIES.map((s) => el("span", { class: "key" },
    el("span", { class: `swatch ${s.key}` }), `${s.label} ${last[s.key] === null || last[s.key] === undefined ? "" : `${last[s.key].toFixed(0)}%`}`)));
}

// The plain sentence at the top of the page: what is happening, and what it needs from you.
const NUMBER_WORDS = ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine"];
function waitingSteps(inc) { return inc.actions.filter((a) => a.status === "awaiting_approval"); }

function briefing(data, major) {
  if (!data.nodes.length) return ["No nodes yet.", "Add one by following the setup guide, then start its agent."];
  if (!data.monitoring_active && !major.length) return ["No nodes are reporting.", "The figures below are the last ones received. Check that the agent is running."];
  if (!major.length) {
    const problems = healthProblems(data.health);
    if (problems.length) return [`${problems[0]}.`, "No incident is open for this yet."];
    return ["Nothing needs attention.", "Every node is being watched, and no incident above low severity is open."];
  }
  const top = major[0];
  const steps = (n, where) => ` ${NUMBER_WORDS[n] || n} ${n === 1 ? "step" : "steps"}${where} ${n === 1 ? "needs" : "need"} your approval.`;
  const here = waitingSteps(top).length;
  const elsewhere = major.slice(1).reduce((sum, i) => sum + waitingSteps(i).length, 0);
  const ask = here ? steps(here, "") : elsewhere ? steps(elsewhere, " in other incidents") : top.recovered_at ? " Recovery is complete." : "";
  return [`${top.category_label} on ${top.node}.${ask}`, top.summary];
}

// The most serious open incident, with its decisions first and everything else one click away.
function renderFeature(inc, after) {
  const waiting = waitingSteps(inc);
  const others = inc.actions.filter((a) => a.status !== "awaiting_approval");
  const allDone = others.length > 0 && others.every((a) => a.status === "done");
  const certin = inc.certin && !inc.certin.reported_at && inc.certin.seconds_left !== null ? inc.certin : null;

  const main = el("div", { class: "feature-main" },
    el("div", { class: "feature-head" },
      el("h2", {}, inc.title),
      el("span", { class: "feature-level" }, `${SEVERITY_LABELS[inc.severity]}${inc.risk_score === null ? "" : `, risk ${inc.risk_score} of 100`}`)),
    waiting.map((a) => el("div", { class: "decision" },
      el("div", { class: "decision-text" }, el("h3", {}, stepName(a)), a.approval_reason ? el("p", {}, a.approval_reason) : null),
      decideButtons(a, after))),
    waiting.length ? null : el("p", {}, inc.recovery_outcome || "Nothing is waiting for your approval."),
    inc.escalated ? el("p", { class: "strong" }, "The response team has been asked to review this.") : null,
    incidentButtons(inc, after));

  const side = el("div", { class: "feature-side" },
    el("div", {},
      el("h3", {}, allDone ? "Already done for you" : "Recovery so far"),
      others.length ? el("ul", {}, others.map((a) => el("li", {},
        el("span", {}, stepName(a)),
        el("span", { class: "step-state" }, a.status === "done" ? `${clock(a.finished_at).slice(0, 5)}${a.simulated ? ", simulated" : ""}`
          : a.status === "pending" ? "Waiting" : (STATUS_NAMES[a.status] || a.status).split(",")[0]))))
        : el("p", {}, inc.actions.length ? "Nothing has run yet." : "No automatic recovery applies to this incident.")),
    certin ? el("div", {}, el("div", { class: "figure" }, timeLeft(certin.seconds_left).replace(/ (left|overdue)$/, "")),
      el("p", {}, certin.seconds_left < 0 ? "overdue for the CERT-In report" : "left to send the CERT-In report"))
      : inc.actions.length ? el("div", {}, el("div", { class: "figure" }, `${inc.progress.done} of ${inc.progress.total}`), el("p", {}, "recovery steps finished"))
        : null);

  return el("div", { class: "feature-wrap" },
    el("article", { class: `feature ${inc.severity}` }, main, side),
    keepOpen(`detail-${inc.id}`, el("details", { class: "more" }, el("summary", {}, "Why it was flagged, and every step"), renderDetail(inc, after))));
}

function renderDetail(inc, after) {
  const detail = renderIncident(inc, after, false);
  detail.querySelector(":scope > .actions").remove(); // the panel above already has these buttons
  return detail;
}

function renderOther(inc, after) {
  const waiting = waitingSteps(inc).length;
  return keepOpen(`other-${inc.id}`, el("details", { class: "other" },
    el("summary", {},
      el("strong", {}, `${inc.title}`),
      severityChip(inc.severity),
      el("span", { class: "muted" }, `${inc.node}${inc.risk_score === null ? "" : `, risk ${inc.risk_score}`}`),
      waiting ? el("span", { class: "strong" }, `${waiting} ${waiting === 1 ? "step needs" : "steps need"} approval`) : null),
    renderIncident(inc, after, false)));
}

// The page refreshes itself, so remember which details the reader has opened.
const openDetails = new Set();
function keepOpen(key, node) {
  node.open = openDetails.has(key);
  node.addEventListener("toggle", () => {
    if (!node.isConnected) return;
    if (node.open) openDetails.add(key); else openDetails.delete(key);
  });
  return node;
}

const HEALTH_PARTS = [
  ["service", "Services", "running", "service"], ["url", "Websites", "answering", "website"],
  ["file", "Protected files", "intact", "protected file"], ["database", "Databases", "healthy", "database"],
  ["network", "Network links", "up", "network link"], ["storage", "Storage", "within limits", "storage area"],
];

function healthProblems(h) {
  const list = HEALTH_PARTS.filter(([k]) => h[k] && h[k].bad)
    .map(([k, , , word]) => `${h[k].bad} of ${h[k].total} ${word}${h[k].total === 1 ? "" : "s"} ${h[k].bad === 1 ? "needs" : "need"} attention`);
  if (h.process && h.process.bad) list.push(`${h.process.bad} suspicious ${h.process.bad === 1 ? "process" : "processes"} found`);
  return list;
}

function renderHealth(h, views, net) {
  const problems = healthProblems(h);
  $("health-problem").hidden = !problems.length;
  $("health-problem").textContent = problems.join(". ");
  const rows = HEALTH_PARTS.filter(([k]) => h[k] && h[k].total)
    .map(([k, label, word]) => [label, `${h[k].ok} of ${h[k].total} ${word}`, h[k].bad > 0]);
  rows.push(["Server connection", net, net === "Offline"]);
  rows.push(["Suspicious processes", h.process && h.process.bad ? String(h.process.bad) : "None", !!(h.process && h.process.bad)]);
  const ok = h.backup && h.backup.clean && h.backup.verify_ok !== false;
  rows.push(["Latest backup", h.backup ? `${clock(h.backup.created_at).slice(0, 5)}, ${ok ? "clean and verified" : "check needed"}` : "None yet", !ok]);
  const next = views.map((v) => v.next_backup).filter(Boolean).sort()[0];
  if (next) rows.push(["Next backup", clock(next).slice(0, 5), false]);
  $("health").replaceChildren(...rows.map(([label, value, bad]) => el("div", {}, el("dt", {}, label), el("dd", { class: bad ? "bad" : "" }, value))));
}

function renderHazards(data) {
  const box = $("hazards");
  box.replaceChildren(...data.hazards_near.slice(0, 8).map((h) => el("div", { class: "hazard" },
    el("div", {}, `${h.title}${h.verified ? "" : " (unverified)"}`),
    el("div", { class: "muted small" }, `${h.distance_km} km from ${h.node}, ${h.severity}`))));
  if (!data.hazards_near.length) box.append(el("p", {}, "No active hazards near your nodes."));
  const down = ["usgs", "sachet"].filter((f) => data.feeds && data.feeds[f] && !data.feeds[f].ok);
  if (down.length) {
    box.append(el("p", { class: "k-log small" }, `Official alerts may be out of date: ${down.map((d) => d.toUpperCase()).join(" and ")} could not be reached.`));
  }
}

const ROUTINE = /^(Telemetry Check|Log Ingestion|Recovery Script Ready)/;
function renderFeed(lines) {
  const feedKey = JSON.stringify(lines);
  if (feedKey === lastFeedKey) return;
  lastFeedKey = feedKey;
  const recent = lines.filter((line) => !ROUTINE.test(line.text)).slice(-5).reverse();
  $("activity").replaceChildren(...(recent.length ? recent.map((line) => el("li", {},
    el("time", { datetime: line.ts, title: stamp(line.ts) }, clock(line.ts).slice(0, 5)), el("span", {}, line.text)))
    : [el("li", { class: "muted" }, "Nothing beyond routine checks.")]));
  const feed = $("feed");
  const atEnd = feed.scrollHeight - feed.scrollTop - feed.clientHeight < 40;
  feed.replaceChildren(...lines.map((line) => el("div", { class: `k-${line.kind}` },
    el("time", { datetime: line.ts }, stamp(line.ts)), ` ${line.text}`)));
  if (!lines.length) feed.append(el("div", { class: "k-system" }, "Waiting for the first telemetry from a node."));
  if (atEnd) feed.scrollTop = feed.scrollHeight;
}

let lastIncidentKey = "";
function renderOpenIncidents(data, major, force) {
  // Redraw only when something changed, so a button is never replaced while someone is using it.
  const key = JSON.stringify([selectedNode, data.incidents], (k, v) => (k === "seconds_left" && v !== null ? Math.floor(v / 60) : v));
  if (!force && key === lastIncidentKey) return;
  lastIncidentKey = key;
  const minor = data.incidents.filter((i) => i.severity === "LOW");
  $("feature").replaceChildren(...major.slice(0, 1).map((i) => renderFeature(i, refresh)));
  const box = $("other-incidents");
  box.replaceChildren();
  if (major.length > 1) box.append(el("h2", {}, "Also open"), ...major.slice(1).map((i) => renderOther(i, refresh)));
  if (minor.length) {
    box.append(keepOpen("minor", el("details", { class: "more" },
      el("summary", {}, `${minor.length} minor ${minor.length === 1 ? "observation" : "observations"}, no action taken`),
      minor.map((i) => renderOther(i, refresh)))));
  }
}

async function refresh(force = false) {
  if ($("view-monitor").hidden) return;
  let data;
  try {
    data = await api(`/api/overview${nodeQuery()}`);
  } catch (error) {
    $("monitoring").textContent = "Connection lost";
    $("monitoring").className = "pill off";
    return;
  }
  updateNodes(data.nodes.map((n) => n.id));
  setAlertCount(data.unread_notifications);

  $("monitoring").textContent = data.monitoring_active ? "Monitoring active" : "No nodes reporting";
  $("monitoring").className = `pill ${data.monitoring_active ? "on" : "off"}`;

  const major = data.incidents.filter((i) => i.severity !== "LOW");
  const [headline, subline] = briefing(data, major);
  if ($("headline").textContent !== headline) $("headline").textContent = headline;
  $("subline").textContent = subline;
  const counts = Object.keys(SEVERITY_LABELS).map((l) => [l, data.incidents.filter((i) => i.severity === l).length]).filter(([, n]) => n);
  const level = data.threat.level === "unknown" ? "No data yet" : `Threat level ${data.threat.level}`;
  $("threat").textContent = counts.length
    ? `${level}. Open incidents: ${counts.map(([l, n]) => `${n} ${SEVERITY_LABELS[l].toLowerCase()}`).join(", ")}.` : `${level}.`;
  renderOpenIncidents(data, major, force === true);

  const views = data.nodes.filter((n) => !selectedNode || n.id === selectedNode).filter((n) => n.cpu !== null);
  const pings = views.map((n) => n.net_ms).filter((v) => v !== null && v !== undefined);
  const online = views.filter((n) => n.online).length;
  const net = !views.length ? "No data yet" : online < views.length ? "Offline"
    : pings.length ? `${(pings.reduce((a, b) => a + b, 0) / pings.length).toFixed(0)} ms` : "Online";
  renderHealth(data.health, views, net);

  $("sim-note").hidden = !views.some((n) => n.mode !== "enforce");
  $("sim-note").textContent = "Service restarts and network isolation are simulated on these nodes. "
    + "Backups, restores and sandbox recovery run for real inside the protected folders.";

  const top = (views[0] && views[0].top_processes) || [];
  $("top-processes").tBodies[0].replaceChildren(...(top.length ? top.slice(0, 5).map((p) => el("tr", {},
    el("td", {}, p.name), el("td", {}, String(p.pid)), el("td", { class: "num" }, p.cpu.toFixed(1)), el("td", { class: "num" }, p.mem.toFixed(1))))
    : [el("tr", {}, el("td", { colspan: "4", class: "muted" }, "No process data yet"))]));

  renderHazards(data);
  renderFeed(data.feed);
  api(`/api/metrics?minutes=30${nodeQuery("&")}`).then((m) => drawLoad(m.points)).catch(() => { });
}

function updateNodes(ids) {
  nodeList = ids;
  const filter = $("node-filter");
  const wanted = ["", ...ids].join("|");
  if (filter.dataset.options !== wanted) {
    filter.replaceChildren(el("option", { value: "" }, "All nodes"), ...ids.map((n) => el("option", { value: n }, n)));
    filter.dataset.options = wanted;
  }
  filter.value = selectedNode;
}

function setAlertCount(n) {
  const badge = $("alert-count");
  badge.hidden = !n;
  badge.textContent = n > 99 ? "99+" : String(n || "");
}

// Incident history ----------------------------------------------------------------

async function loadIncidents() {
  const form = new FormData($("incident-filters"));
  const params = new URLSearchParams();
  for (const [k, v] of form.entries()) if (v) params.set(k, v);
  if (selectedNode) params.set("node", selectedNode);
  const data = await api(`/api/incidents?${params}`);
  const s = data.by_severity, f = data.by_family;
  $("incident-totals").textContent = `All time: ${s.CRITICAL} critical, ${s.HIGH} high, ${s.MEDIUM} medium, ${s.LOW} low. `
    + `${f.natural} natural, ${f.man_made} man-made, ${f.infrastructure} infrastructure. Showing ${data.incidents.length}.`;
  const list = $("incident-list");
  list.replaceChildren();
  if (!data.incidents.length) list.append(el("p", { class: "muted" }, "No incidents match these filters."));
  for (const inc of data.incidents) {
    list.append(el("details", { class: "history-row" },
      el("summary", {},
        el("span", { class: "when" }, stamp(inc.noticed_at)),
        severityChip(inc.severity),
        el("span", { class: "title" }, `#${inc.id} ${inc.title}`),
        el("span", { class: "muted small" }, `${inc.node} · ${FAMILY_NAMES[inc.family] || "Unclassified"} · risk ${inc.risk_score ?? "-"}`),
        el("span", { class: `small ${inc.status === "open" ? "k-log" : "ok"}` }, inc.status === "open" ? "Open" : "Closed")),
      renderIncident(inc, loadIncidents)));
  }
}

$("incident-filters").addEventListener("submit", (event) => {
  event.preventDefault();
  loadIncidents().catch((e) => flash(e.message, true));
});

// Resources and backups ---------------------------------------------------------------

async function loadResources() {
  const data = await api(`/api/resources${nodeQuery()}`);
  const agents = Object.entries(data.agents).filter(([id]) => !selectedNode || id === selectedNode);
  const schedule = agents.map(([id, a]) => a.backup_every_s
    ? `${id}: every ${Math.round(a.backup_every_s / 60)} minutes, next at ${clock(a.next_backup)}. Copies go to the backup folder and to separate storage${a.offsite ? ` (${shortPath(a.offsite)})` : ""}.`
    : `${id}: no protected folders configured.`);
  $("backup-schedule").textContent = schedule.join(" ") || "No nodes yet.";

  const rows = data.backups;
  $("backup-table").tBodies[0].replaceChildren(...(rows.length ? rows.map((b) => el("tr", {},
    el("td", {}, stamp(b.created_at)),
    el("td", { class: "small" }, b.reason || ""),
    el("td", {}, b.location === "offsite" ? "Separate storage" : "Backup folder"),
    el("td", { class: "num" }, String(b.files)),
    el("td", { class: "num" }, bytes(b.size_bytes)),
    el("td", {}, b.clean ? chip("Clean", "st ok") : chip("Not clean", "st alert"), b.clean ? null : el("div", { class: "muted small" }, b.clean_note || "")),
    el("td", { class: "mono small", title: b.sha256 }, `${b.sha256.slice(0, 12)}… `,
      b.verify_ok === false ? chip("Mismatch", "st corrupted") : chip("Verified", "st ok"))))
    : [el("tr", {}, el("td", { colspan: "7", class: "muted" }, "No backups reported yet."))]));

  const groups = {};
  for (const r of data.resources) (groups[r.kind] = groups[r.kind] || []).push(r);
  const order = ["security", "file", "database", "service", "url", "network", "storage", "process", "backup", "check"];
  const box = $("resource-groups");
  box.replaceChildren();
  for (const kind of order.filter((k) => groups[k])) {
    const items = groups[kind];
    const bad = items.filter((r) => !["ok", "unknown"].includes(r.status)).length;
    box.append(el("details", { class: "group", open: bad ? "" : null },
      el("summary", {}, el("strong", {}, KIND_NAMES[kind] || kind), " ",
        el("span", { class: `small ${bad ? "bad" : "ok"}` }, bad ? `${bad} need attention` : `${items.length} OK`)),
      el("div", { class: "scroll" }, el("table", { class: "data" },
        el("thead", {}, el("tr", {}, el("th", {}, "Name"), el("th", {}, "Status"), el("th", {}, "Detail"), el("th", {}, "Last change"))),
        el("tbody", {}, items.map((r) => el("tr", {},
          el("td", { title: r.target || r.name }, kind === "file" ? shortPath(r.name) : r.name, r.critical ? el("span", { class: "muted small" }, " · critical") : null),
          el("td", {}, statusChip(r.status)),
          el("td", { class: "small" }, describe(r)),
          el("td", { class: "small muted" }, stamp(r.changed_at)))))))));
  }
  if (!data.resources.length) box.append(el("p", { class: "muted" }, "No checks reported yet."));

  $("event-table").tBodies[0].replaceChildren(...(data.events.length ? data.events.map((e) => el("tr", {},
    el("td", { class: "small" }, stamp(e.ts)),
    el("td", {}, `${KIND_NAMES[e.kind] ? KIND_NAMES[e.kind].replace(/s$/, "") : e.kind}: ${e.kind === "file" ? shortPath(e.name) : e.name}`),
    el("td", {}, e.previous ? statusChip(e.previous) : chip("New", "st unknown"), " → ", statusChip(e.status)),
    el("td", { class: "small muted" }, e.reason || "")))
    : [el("tr", {}, el("td", { colspan: "4", class: "muted" }, "No changes recorded yet."))]));
}

function describe(r) {
  const d = r.detail || {};
  if (r.kind === "url") return `${r.target}${d.latency_ms ? `, ${d.latency_ms} ms` : ""}${d.reason ? `, ${d.reason}` : ""}${d.standby && d.standby.length ? `. Standby: ${d.standby.join(", ")}` : ""}`;
  if (r.kind === "storage") return `${d.used_mb} MB of ${d.quota_mb} MB`;
  if (r.kind === "network") return `${r.target}${d.latency_ms ? `, ${d.latency_ms} ms` : ""}${d.reason ? `, ${d.reason}` : ""}`;
  if (r.kind === "security") return d.indicators && d.indicators.length ? d.indicators.join("; ") : "No signs of ransomware";
  if (r.kind === "backup") return d.reason || `${d.count} backups, newest ${clock(d.latest)}`;
  if (r.kind === "database") return d.reason || `${d.tables} tables, integrity check passed`;
  if (r.kind === "service") return d.reason || `Running${d.pid ? ` (pid ${d.pid})` : ""}${r.target ? ` on ${r.target}` : ""}`;
  return d.reason || "";
}

document.querySelectorAll("[data-task]").forEach((button) => button.addEventListener("click", async () => {
  const out = $("task-result");
  const node = selectedNode || nodeList[0];
  if (!node) { out.className = "small bad"; out.textContent = "No node to send this to."; return; }
  try {
    await postJson(`/api/nodes/${encodeURIComponent(node)}/tasks`, { action: button.dataset.task });
    out.className = "small ok";
    out.textContent = `Sent "${ACTION_NAMES[button.dataset.task]}" to ${node}. It runs on the node's next check-in, usually within 10 seconds.`;
    setTimeout(() => loadResources().catch(() => { }), 12000);
  } catch (e) {
    out.className = "small bad";
    out.textContent = e.message;
  }
}));

// Recovery history ---------------------------------------------------------------------

async function loadRecovery() {
  const status = $("recovery-status").value;
  const data = await api(`/api/recovery?${new URLSearchParams({ ...(selectedNode ? { node: selectedNode } : {}), ...(status ? { status } : {}) })}`);
  const s = data.stats;
  const tile = (label, value, cls) => el("div", { class: `tile ${cls || ""}` }, el("span", { class: "tile-label" }, label), el("strong", { class: "value" }, String(value || 0)));
  $("recovery-stats").replaceChildren(
    tile("Steps done", s.done, "good"), tile("Verified", s.verified, "good"), tile("Failed", s.failed, s.failed ? "bad" : ""),
    tile("Waiting for approval", s.awaiting_approval, s.awaiting_approval ? "warn" : ""), tile("Rejected or expired", (s.rejected || 0) + (s.expired || 0)));
  const rows = data.actions;
  $("recovery-table").tBodies[0].replaceChildren(...(rows.length ? rows.map((a) => {
    return el("tr", {},
      el("td", { class: "small" }, stamp(a.finished_at || a.created_at)),
      el("td", { class: "small" }, a.incident ? `#${a.incident} ${a.incident_title || ""}` : "Requested by an administrator"),
      el("td", {}, `${ACTION_NAMES[a.action] || a.action}${a.target ? ` ${a.target}` : ""}`),
      el("td", {}, chip(`${STATUS_NAMES[a.status] || a.status}${a.simulated ? ", simulated" : ""}`, `st ${a.status === "done" ? "ok" : a.status === "failed" ? "corrupted" : a.status === "awaiting_approval" ? "degraded" : "unknown"}`)),
      el("td", { class: "small" }, a.verified === true ? el("span", { class: "ok" }, "Verified. ") : a.verified === false ? el("span", { class: "bad" }, "Not verified. ") : null,
        a.verification || (a.status === "awaiting_approval" ? a.approval_reason : "")),
      el("td", {}, a.status === "awaiting_approval" ? decideButtons(a, () => loadRecovery().catch(() => { }))
        : a.incident ? el("button", { class: "link", on: { click: () => openRecoveryReport(a.incident) } }, "Report") : null));
  }) : [el("tr", {}, el("td", { colspan: "6", class: "muted" }, "No recovery steps yet."))]));
}

$("recovery-status").addEventListener("change", () => loadRecovery().catch(() => { }));

// Simulations ----------------------------------------------------------------------------

async function loadSimulations() {
  const data = await api("/api/simulations");
  const select = $("sim-node");
  const current = select.value || selectedNode;
  select.replaceChildren(...data.nodes.map((n) => el("option", { value: n.id }, `${n.id}${n.allowed ? "" : " (simulations off)"}`)));
  if (current && data.nodes.some((n) => n.id === current)) select.value = current;
  const cards = $("scenario-cards");
  cards.replaceChildren(...data.scenarios.map((s) => el("div", { class: `card ${s.id === "reset" ? "reset" : ""}` },
    el("h3", {}, s.title), el("p", { class: "muted small" }, s.description),
    el("button", {
      on: {
        click: async (event) => {
          const button = event.currentTarget;
          const node = $("sim-node").value;
          const msg = $("sim-message");
          if (!node) { msg.className = "small bad"; msg.textContent = "Choose a node first."; return; }
          button.disabled = true;
          try {
            await postJson("/api/simulations", { node, scenario: s.id });
            msg.className = "small ok";
            msg.textContent = s.id === "reset" ? `Reset requested on ${node}.`
              : `${s.title} requested on ${node}. Open Now to watch the detection and recovery.`;
            setTimeout(() => loadSimulations().catch(() => { }), 4000);
          } catch (e) {
            msg.className = "small bad";
            msg.textContent = e.message;
          } finally {
            button.disabled = false;
          }
        }
      }
    }, s.id === "reset" ? "Reset" : "Run simulation"))));
  const titles = Object.fromEntries(data.scenarios.map((s) => [s.id, s.title]));
  $("sim-runs").replaceChildren(...(data.runs.length ? data.runs.map((r) => el("div", { class: "report-row" },
    el("div", { class: "row" }, el("strong", {}, `${titles[r.scenario] || r.scenario} on ${r.node}`),
      el("span", { class: `small ${r.status === "done" ? "ok" : r.status === "failed" ? "bad" : "k-log"}` },
        `${r.status === "pending" ? "Waiting for the node" : r.status === "claimed" ? "Running" : r.status === "done" ? "Ran" : "Failed"}, ${stamp(r.created_at)}`)),
    r.output ? el("div", { class: "muted small" }, r.output) : null))
    : [el("p", { class: "muted" }, "No simulations yet.")]));
}

// Alerts --------------------------------------------------------------------------------

async function loadAlerts() {
  const data = await api("/api/notifications");
  setAlertCount(data.unread);
  const list = $("alert-list");
  list.replaceChildren(...(data.notifications.length ? data.notifications.map((n) => el("div", { class: `alert-row ${n.acknowledged_at ? "read" : ""}` },
    el("div", { class: "row" },
      el("div", {}, n.severity ? severityChip(n.severity) : null, " ", el("strong", {}, n.subject)),
      el("span", { class: "muted small" }, stamp(n.created_at))),
    el("div", { class: "pre small" }, n.body),
    el("div", { class: "row small" },
      el("span", { class: "muted" }, n.delivery.length
        ? `Also sent by ${n.delivery.map((d) => `${d.channel} (${d.status}${d.error ? `: ${d.error.slice(0, 60)}` : ""})`).join(", ")}`
        : "Shown on the dashboard only"),
      n.acknowledged_at ? el("span", { class: "muted" }, `Acknowledged by ${n.acknowledged_by}`)
        : el("button", {
          class: "small-btn", on: {
            click: async () => {
              try { await api(`/api/notifications/${n.id}/acknowledge`, { method: "POST" }); } catch (e) { flash(e.message, true); }
              loadAlerts().catch(() => { });
            }
          }
        }, "Acknowledge"))))
    : [el("p", { class: "muted" }, "No alerts yet.")]));
}

$("ack-all").addEventListener("click", async () => {
  try { await api("/api/notifications/acknowledge-all", { method: "POST" }); } catch (e) { flash(e.message, true); }
  loadAlerts().catch(() => { });
});

// Crisis reports --------------------------------------------------------------------

const SEVERITY_ORDER = ["severe_damage", "mild_damage", "little_or_no_damage"];
const SEVERITY_NAMES = { severe_damage: "Severe", mild_damage: "Mild", little_or_no_damage: "Little or none" };
const VERIFY_NAMES = {
  corroborated: "Matches an official alert",
  duplicate: "Repeats an earlier report",
  unverified: "Not confirmed by an official alert",
};

function bars(probabilities) {
  return SEVERITY_ORDER.map((key) => el("div", { class: "bar" },
    el("span", {}, SEVERITY_NAMES[key]),
    el("progress", { max: "1", value: String(probabilities[key]), "aria-label": SEVERITY_NAMES[key] }),
    el("span", {}, `${Math.round(probabilities[key] * 100)}%`)));
}

function renderResult(r) {
  const box = $("report-result");
  box.replaceChildren(
    el("p", { class: `verdict ${r.severity}` }, `${r.severity_label} damage`),
    el("p", { class: "muted" }, `Reliability ${Math.round(r.reliability * 100)}%. ${VERIFY_NAMES[r.verification]}.${r.location ? ` Location: ${r.location}.` : " No place name found."}`),
    ...bars(r.probabilities));
  if (r.official_match) box.append(el("p", { class: "ok small" }, `${r.official_match.source.toUpperCase()}: ${r.official_match.title}, ${r.official_match.distance_km} km away.`));
  if (r.modalities_disagree) box.append(el("p", { class: "k-log small" }, "The message and the photo point to different severities, so reliability was lowered."));

  const ex = r.explanation || {};
  if (r.text_probabilities && r.image_probabilities) {
    const top = (p) => SEVERITY_NAMES[SEVERITY_ORDER.reduce((a, b) => p[a] > p[b] ? a : b)];
    box.append(el("p", { class: "small muted" }, `Message alone: ${top(r.text_probabilities)}. Photo alone: ${top(r.image_probabilities)}.`));
  }
  if (ex.text_terms && ex.text_terms.length) {
    box.append(el("h3", {}, "Words that influenced this"),
      el("div", { class: "terms" }, ex.text_terms.map((t) => el("span", {
        class: `term ${t.weight >= 0 ? "up" : "down"}`,
        title: t.weight >= 0 ? "Supports this result" : "Argues against this result",
      }, t.term))));
  }
  if (ex.image_heatmap_jpeg) {
    box.append(el("h3", {}, "Parts of the photo that mattered"),
      el("img", { class: "heatmap", alt: "The photo, with the regions that most influenced the result tinted orange", src: `data:image/jpeg;base64,${ex.image_heatmap_jpeg}` }));
  }
  const advice = r.advice;
  box.append(el("h3", {}, "Recommended actions"), el("p", { class: "muted small" }, advice.why));
  if (advice.caution) box.append(el("p", { class: "k-log small" }, advice.caution));
  box.append(el("ul", {}, advice.actions.map((a) => el("li", {}, a))));
}

async function loadReports() {
  const [{ reports }, model] = await Promise.all([api("/api/reports"), api("/api/model")]);
  $("model-note").textContent = model.ok
    ? `Model trained on ${model.trained_on}. Test macro-F1 ${model.test_macro_f1}. Treat results as decision support and have a person confirm them.`
    : `Assessment is unavailable: ${model.error}`;
  const list = $("report-list");
  list.replaceChildren();
  if (!reports.length) list.append(el("p", { class: "muted" }, "No reports yet. Assess one above."));
  for (const r of reports) {
    list.append(el("div", { class: "report-row" },
      el("div", { class: "row" },
        el("strong", { class: `k-${r.severity === "severe_damage" ? "alert" : r.severity === "mild_damage" ? "log" : "ok"}` }, `${r.severity_label} damage`),
        el("span", { class: "muted small" }, `${stamp(r.created_at)}, ${VERIFY_NAMES[r.verification]}`)),
      r.text ? el("div", {}, r.text) : el("div", { class: "muted" }, "Photo only")));
  }
}

$("report-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = new FormData();
  const text = $("report-text").value.trim();
  const file = $("report-image").files[0];
  if (text) form.append("text", text);
  if (file) form.append("image", file);
  $("report-error").textContent = "";
  if (!text && !file) {
    $("report-error").textContent = "Add a message, a photo, or both.";
    return;
  }
  const button = $("report-submit");
  button.disabled = true;
  button.textContent = "Assessing";
  try {
    renderResult(await api("/api/reports", { method: "POST", body: form }));
    loadReports();
  } catch (error) {
    $("report-error").textContent = error.message;
  } finally {
    button.disabled = false;
    button.textContent = "Assess report";
  }
});

// Compliance ------------------------------------------------------------------------

async function loadCompliance() {
  const data = await api("/api/compliance");
  $("retention").textContent = `Records are kept for ${data.retention_days} days. Oldest record: ${data.records_since ? stamp(data.records_since) : "none yet"}. Policy profile ${data.profile_version}.`;
  const list = $("certin-list");
  list.replaceChildren();
  if (!data.incidents.length) list.append(el("p", { class: "muted" }, "No reportable incidents so far."));
  for (const inc of data.incidents) {
    const c = inc.certin;
    const reference = el("input", { "aria-label": `CERT-In reference for incident ${inc.id}`, placeholder: "CERT-In reference, if you have one", maxlength: "120" });
    const row = el("div", { class: "report-row" },
      el("div", { class: "row" }, el("strong", {}, `${inc.title}, ${inc.node}`),
        c.reported_at
          ? el("span", { class: "ok small" }, `Filed ${stamp(c.reported_at)}${c.reference ? `, ${c.reference}` : ""}`)
          : el("span", { class: `deadline ${c.seconds_left < 0 ? "late" : ""}` }, timeLeft(c.seconds_left))),
      el("div", { class: "muted small" }, c.type),
      el("div", { class: "actions" }, el("a", { href: `/api/incidents/${inc.id}/report?format=txt` }, "Download report draft")));
    if (!c.reported_at) {
      row.append(el("div", { class: "actions" }, reference, el("button", {
        on: {
          click: async () => {
            await postJson(`/api/incidents/${inc.id}/filed`, { reference: reference.value });
            loadCompliance();
          }
        }
      }, "Mark as filed")));
    }
    list.append(row);
  }
  $("clock-list").replaceChildren(...(data.clocks.length ? data.clocks.map((c) => el("div", { class: "report-row row" },
    el("span", {}, c.node),
    el("span", { class: c.ok ? "ok" : "bad" }, c.skew_s === null ? "No report yet" : `${c.ok ? "In sync" : "Out of sync"}: ${c.skew_s.toFixed(2)} s from the server${c.ntp_synced === null || c.ntp_synced === undefined ? "" : c.ntp_synced ? ", NTP on" : ", NTP off"}`)))
    : [el("p", { class: "muted" }, "No nodes yet.")]));
}

$("verify").addEventListener("click", async () => {
  const out = $("verify-result");
  out.className = "muted";
  out.textContent = "Checking every record";
  try {
    const r = await api("/api/compliance/verify", { method: "POST" });
    out.className = r.ok ? "ok" : "bad";
    out.textContent = r.ok
      ? `All records intact: ${r.entries} entries and ${r.batches} log batches checked.`
      : `Tampering found: ${r.problems.join(" ")}`;
  } catch (error) {
    out.className = "bad";
    out.textContent = error.message;
  }
});

// Shell -----------------------------------------------------------------------------

const VIEWS = {
  monitor: refresh,
  incidents: loadIncidents,
  resources: loadResources,
  recovery: loadRecovery,
  simulations: loadSimulations,
  alerts: loadAlerts,
  reports: loadReports,
  compliance: loadCompliance,
};
// Pages that sit under another menu item.
const GROUPS = { recovery: "incidents", compliance: "reports" };
let currentView = "monitor";

function show(view) {
  currentView = view;
  for (const name of Object.keys(VIEWS)) $(`view-${name}`).hidden = name !== view;
  const group = GROUPS[view] || view;
  document.querySelectorAll(".subnav").forEach((nav) => { nav.hidden = nav.dataset.group !== group; });
  document.querySelectorAll("[data-view]").forEach((tab) => {
    if (tab.dataset.view === (tab.classList.contains("subtab") ? view : group)) tab.setAttribute("aria-current", "page");
    else tab.removeAttribute("aria-current");
  });
  Promise.resolve(VIEWS[view]()).catch(() => { });
}

function showLogin() { $("app").hidden = true; $("login").hidden = false; $("password").focus(); }
function showApp() { $("login").hidden = true; $("app").hidden = false; show(currentView); }

document.querySelectorAll("[data-view]").forEach((tab) => tab.addEventListener("click", () => show(tab.dataset.view)));
$("node-filter").addEventListener("change", (event) => {
  selectedNode = event.target.value;
  localStoreSet("node", selectedNode);
  if (loadChart) { loadChart.destroy(); loadChart = null; }
  show(currentView);
});
$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("login-error").textContent = "";
  try {
    await postJson("/api/login", { password: $("password").value });
    $("password").value = "";
    showApp();
  } catch (error) {
    $("login-error").textContent = error.message;
  }
});
$("logout").addEventListener("click", async () => {
  await api("/api/logout", { method: "POST" }).catch(() => { });
  showLogin();
});

api("/api/overview").then(showApp).catch(showLogin);
// Live views refresh themselves. Forms and filters are left alone while someone uses them.
setInterval(() => {
  if ($("app").hidden || $("report-dialog").open) return;
  if (currentView === "monitor") refresh();
  else if (["recovery", "simulations", "alerts"].includes(currentView)) VIEWS[currentView]().catch(() => { });
}, 5000);
