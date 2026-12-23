"use strict";
// The guided demo on the Now page. It runs the real "file_deletion" drill, then follows
// the real incident it causes. Uses the helpers in app.js, so load it after that file.

const GUIDE_STEPS = [
    ["Damage", "Two practice files are deleted."],
    ["Notice", "The system finds the files missing and opens an incident."],
    ["Restore", "It copies them back from a clean backup."],
    ["Check", "It compares each file with the original."],
];
const GUIDE_TIMEOUT_MS = 150000;
let guideRun = null; // The demo in progress: { node, simId, lastIncident, startedAt }

function guideDraw(...parts) { $("guide").replaceChildren(...parts.flat().filter(Boolean)); }

function guideButton(text, action, primary = false) {
    return el("button", { class: primary ? "primary" : null, on: { click: action } }, text);
}

function guideList(done, notes = {}, working = true) {
    return el("ol", { class: "guide-steps" }, GUIDE_STEPS.map(([name, text], i) => {
        const state = i < done ? "done" : i === done && working ? "active" : "waiting";
        const label = { done: "Done", active: "Working", waiting: `Step ${i + 1}` }[state];
        return el("li", { class: state, "aria-current": state === "active" ? "step" : null },
            el("span", { class: "guide-state" }, label),
            el("h3", {}, name), el("p", {}, notes[i] || text));
    }));
}

function guideHide() {
    guideRun = null;
    localStoreSet("guide", "hidden");
    $("guide").hidden = true;
}

function guideIntro(problem = "") {
    $("guide").hidden = false;
    guideDraw(
        el("h2", {}, "New here? Watch it fix a problem"),
        el("p", {}, "This demo deletes two practice files, then shows you how the system notices and repairs the damage. "
            + "It takes about a minute and never touches your own files."),
        guideList(0, {}, false),
        problem ? el("p", { class: "bad", role: "alert" }, problem) : null,
        el("div", { class: "actions" }, guideButton("Start the demo", guideStart, true), guideButton("Hide this", guideHide)));
}

async function guideStart(event) {
    event.currentTarget.disabled = true;
    try {
        const overview = await api("/api/overview");
        const node = overview.nodes.find((n) => n.online && n.simulations && (!selectedNode || n.id === selectedNode));
        if (!node) return guideIntro("No connected computer can run the demo. Check that the terminal running ./run.sh is still open.");
        const { backups } = await api(`/api/resources?node=${encodeURIComponent(node.id)}`);
        if (!backups.some((b) => b.clean)) return guideIntro("The first backup isn't ready yet. Wait about 30 seconds, then try again.");
        const { incidents } = await api(`/api/incidents?node=${encodeURIComponent(node.id)}`);
        if (incidents.some((i) => i.status === "open" && i.category === "data_loss")) {
            return guideIntro("A missing-file incident is already open. Close it first, then start the demo.");
        }
        const lastIncident = Math.max(0, ...incidents.map((i) => i.id));
        const { id } = await postJson("/api/simulations", { node: node.id, scenario: "file_deletion" });
        guideRun = { node: node.id, simId: id, lastIncident, startedAt: Date.now() };
        guideFollow(guideRun);
    } catch (error) {
        guideIntro(error.message);
    }
}

async function guideFollow(run) {
    if (guideRun !== run) return;
    let finished = false;
    try { finished = await guideCheck(run); } catch { /* A missed check is tried again below. */ }
    if (guideRun !== run || finished) return;
    if (Date.now() - run.startedAt > GUIDE_TIMEOUT_MS) {
        guideRun = null;
        return guideIntro("The demo is taking longer than expected. Check that the terminal running ./run.sh is still open.");
    }
    setTimeout(() => guideFollow(run), 2000);
}

// Reads what has really happened so far. Returns true once the demo is over.
async function guideCheck(run) {
    const [sims, history] = await Promise.all([
        api("/api/simulations"), api(`/api/incidents?node=${encodeURIComponent(run.node)}`)]);
    if (guideRun !== run) return true;
    const sim = sims.runs.find((r) => r.id === run.simId);
    if (sim && sim.status === "failed") {
        guideRun = null;
        guideIntro(`The demo could not start. ${sim.output || ""}`);
        return true;
    }
    const incident = history.incidents.find((i) => i.id > run.lastIncident && i.category === "data_loss");
    const restore = incident && incident.actions.find((a) => a.action === "restore_files");
    const notes = {};
    let done = sim && sim.status === "done" ? 1 : 0;
    if (incident) {
        done = 2;
        notes[1] = `Incident ${incident.id} opened with a risk score of ${incident.risk_score} out of 100.`;
    }
    if (restore && ["failed", "expired", "rejected"].includes(restore.status)) {
        guideRun = null;
        guideDraw(el("h2", {}, "The files were not restored"), guideList(done, notes, false),
            el("p", { class: "bad" }, restore.verification || "The restore step did not finish."),
            el("div", { class: "actions" }, guideButton("See the report", () => openRecoveryReport(incident.id), true), guideButton("Close", guideHide)));
        return true;
    }
    if (restore && restore.status === "done") {
        done = restore.verified ? 4 : 3;
        if (restore.verification) notes[3] = restore.verification;
    }
    if (done < 4) {
        guideDraw(el("h2", { role: "status" }, "Demo running"), guideList(done, notes));
        return false;
    }
    const seconds = Math.round((Date.now() - run.startedAt) / 1000);
    guideRun = null;
    localStoreSet("guide", "hidden");
    guideDraw(
        el("h2", { role: "status" }, `Fixed in ${seconds} seconds, with no help from you`),
        guideList(4, notes),
        el("p", {}, "Every incident gets a report like this one. In serious cases, the system asks for your approval first."),
        el("div", { class: "actions" },
            guideButton("See the report", () => openRecoveryReport(incident.id), true),
            guideButton("Try another drill", () => { guideHide(); show("simulations"); }),
            guideButton("Close", guideHide)));
    refresh(true);
    return true;
}

$("guide-open").addEventListener("click", () => { show("monitor"); if (!guideRun) guideIntro(); window.scrollTo(0, 0); });
if (localStoreGet("guide") !== "hidden") guideIntro();
