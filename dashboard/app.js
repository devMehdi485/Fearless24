"use strict";
// Everything shown here may have been written by an attacker. Text only ever enters the
// page through textContent, and the server's content policy forbids inline scripts.

const $ = (id) => document.getElementById(id);
const el = (tag, props = {}, ...children) => {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === "class") node.className = value;
    else if (key === "on") node.addEventListener("click", value);
    else if (key in node && key !== "list") node[key] = value;
    else node.setAttribute(key, value);
  }
  node.append(...children.filter((child) => child !== null && child !== undefined && child !== "").map((child) => (child instanceof Node ? child : String(child))));
  return node;
};
const svg = (tag, attributes, ...children) => {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, value);
  node.append(...children);
  return node;
};
const clock = (at) => new Date(at * 1000).toLocaleTimeString([], { hour12: false });
const number = (value) => (value >= 10000 ? (value / 1000).toFixed(1) + "K" : value.toLocaleString("en-US"));
const plural = (count, word) => `${number(count)} ${word}${count === 1 ? "" : "s"}`;

const STATUS = {
  investigating: ["Investigating", "warning"], watching: ["Watching", "warning"], patching: ["Writing patch", "serious"],
  patch_ready: ["Patch ready", "serious"], patched: ["Patched", "good"], contained: ["Contained", "good"],
  needs_attention: ["Needs attention", "critical"], dismissed: ["False alarm", ""], shielded: ["Rule in force", "good"],
};
const RULE_STATUS = { patching: "Writing rule", patch_ready: "Rule ready" };
const SCENARIOS = [
  ["everything", "Full demo"], ["sqli", "SQL injection"], ["sqli_variant", "Same attack, new address"], ["xss", "XSS"], ["idor", "IDOR"],
  ["exfiltration", "Data theft"], ["brute_force", "Password guessing"], ["credential_stuffing", "Stolen passwords"],
  ["path_traversal", "File theft"], ["command_injection", "Shell commands"], ["auth_bypass", "False administrator"], ["prompt_injection", "Assistant tricked"],
  ["recon", "Probing and bait"], ["agent_manipulation", "Fool our AI"],
  ["shoppers", "Honest shoppers"],
];
const VIEWS = ["live", "code", "protection", "sites", "records"];
const incidents = new Map();
let selected = null, traffic = [], latest = null, shownDetail = "", rules = [], me = { needed: false, name: "", role: "" };
let decoyLog = [], decoyVisitor = "", code = null, sites = [];
// Which site and which part of the page are shown stands in the address, so that a reload or a link leads back there.
const place = () => { const [, site, view] = location.hash.match(/^#\/([\w-]+)\/(\w+)$/) ?? []; return { site: site ?? "main", view: VIEWS.includes(view) ? view : "live" }; };
const go = (site, view) => { location.hash = `#/${site}/${view}`; };
// Everything about one site is asked from that site's own process. Accounts, the list of sites and GitHub belong to all of them.
const SHARED = /^\/api\/(session|sites|second-factor|code\/(token|repositories|sign-in))(\/|$|\?)/;
const of = (path) => place().site === "main" || SHARED.test(path) ? path : path.replace("/api/", `/api/sites/${place().site}/`);
const safeLink = (url) => /^https?:\/\//.test(url ?? "") ? url : "";
const remote = () => Boolean(latest?.site.remote);
const mayDecide = () => me.role === "admin";
const guard = (button) => {
  if (!mayDecide()) { button.disabled = true; button.title = "Your account may look, not decide"; }
  return button;
};

async function call(path, method = "POST", body) {
  const headers = { "x-fearless24": "console", ...(body ? { "content-type": "application/json" } : {}) };
  const reply = await fetch(of(path), { method, headers, body: body && JSON.stringify(body) });
  const data = await reply.json().catch(() => ({}));
  if (reply.status === 401 && path !== "/api/session") askToSignIn();
  if (reply.status === 403 && data.second_factor === "missing") go("main", "records");
  if (!reply.ok) throw Object.assign(new Error(typeof data.detail === "string" ? data.detail : `Request failed (${reply.status})`), { data });
  return data;
}
let toastTimer;
function toast(text) {
  $("toast").textContent = text;
  $("toast").hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => ($("toast").hidden = true), 7000);
}
const attempt = (button, work) => async () => {
  button().disabled = true;
  try { await work(); } catch (error) { toast(error.message); } finally { if (button()) button().disabled = false; }
};
const pill = (status) => el("span", { class: "pill " + (STATUS[status]?.[1] ?? "") }, (remote() && RULE_STATUS[status]) || (STATUS[status]?.[0] ?? status));

// --- overview ---------------------------------------------------------------------
function notices(status) {
  const list = [], { site, problems, alerts, totals } = status;
  if (site.remote && !site.up) list.push(["critical", `${site.name} does not answer. Visitors see an error page.`]);
  if (problems.unknown_proxy) list.push(["critical", `All visitors seem to come from ${problems.unknown_proxy}, because this proxy is not listed in TRUSTED_PROXIES. Add it before you start protecting, or visitors are locked out together.`]);
  if (status.mode === "observe") {
    list.push(["warning", "Observe mode: nothing is stopped. " + (totals.would_stop ? `${plural(totals.would_stop, "request")} would have been stopped so far.` : "Attacks are reported here, and rules can be prepared.")]);
  }
  if (problems.own_errors) list.push(["critical", `${plural(problems.own_errors, "request")} could not be checked because of a defect in Fearless24, see its log.`]);
  if (problems.unwritten > 5) list.push(["critical", `The disk has not taken anything for ${problems.unwritten} seconds. The site stays protected, but what happens is only written down once the disk answers. Is it full?`]);
  if (problems.lines_lost) list.push(["serious", `${plural(problems.lines_lost, "line")} of the log for other systems could not be written.`]);
  if (status.bus.dropped) list.push(["serious", `${plural(status.bus.dropped, "request")} came too fast to be recorded. They were still checked.`]);
  if (alerts.last_error) list.push(["warning", `The last alert was not delivered: ${alerts.last_error}.`]);
  return list;
}
function renderStatus(status) {
  latest = status;
  const real = status.site.remote;
  renderSwitcher();
  $("simulation").hidden = real;
  for (const [id, on] of [["fix-auto", status.autopilot], ["fix-human", !status.autopilot]]) {
    $(id).setAttribute("aria-pressed", on);
    $(id).disabled = !mayDecide();
  }
  $("stopped-label").textContent = real ? "Stopped" : "Decoy";
  $("honeypot-title").textContent = real ? "Stopped visitors" : "Honeypot";
  for (const mode of ["observe", "protect"]) {
    $("mode-" + mode).setAttribute("aria-pressed", status.mode === mode);
    $("mode-" + mode).disabled = !mayDecide() || status.mode === mode;
  }
  const said = notices(status), key = JSON.stringify(said);
  if ($("notices").dataset.key !== key) {  // screen readers read this list aloud, so it only changes when its content does
    $("notices").dataset.key = key;
    $("notices").replaceChildren(...said.map(([kind, text]) => el("li", {}, el("span", { class: "pill " + kind }, text))));
  }
  const threat = { calm: ["Calm", "good"], elevated: ["Under attack", "serious"], high: ["Heavy attack", "critical"] }[status.health.threat];
  $("threat").textContent = threat[0];
  $("threat").className = "pill " + threat[1];
  $("health").textContent = status.health.score;
  $("meter").setAttribute("aria-valuenow", status.health.score);
  $("meter").firstElementChild.style.width = status.health.score + "%";
  $("reasons").replaceChildren(...(status.health.reasons.length
    ? status.health.reasons.map((reason) => el("li", {}, el("b", {}, `−${-reason.points}`), el("span", {}, reason.why)))
    : [el("li", {}, "No open holes, no attacks in the last minute")]));

  const llm = status.llm;
  const agents = !llm.allowed ? "rules only, models may not see this site" : !llm.enabled ? "rules only, no model key" : llm.last_error ? `${llm.provider}, last call failed` : `${llm.provider}, ${llm.in_use}/${llm.units} ${llm.provider === "Featherless" ? "units" : "calls"} busy`;
  $("engines").replaceChildren(...[
    ["Agents", agents], ["Events", status.bus.engine], ["Memory", `${status.memory.engine}, ${plural(status.memory.size, "attack")}`],
    ...(real ? [["Site", status.site.up ? "answers" : "does not answer"]] : [["Sandbox", status.sandbox.ready ? "Docker ready" : status.sandbox.detail], ["Shop", `version ${status.app_version}${status.deployed?.leaving ? ", the old one finishes its last answers" : ""}`]]),
    ...(status.proofs?.proven || status.proofs?.inert ? [["Verdicts", `${status.proofs.proven} proven, ${status.proofs.inert} harmless, 95% within ${status.proofs.ms} ms`]] : []),
    ...(status.alerts.on ? [["Alerts", "on"]] : []), ...(llm.enabled && llm.per_day ? [["Model calls today", `${llm.today} of ${llm.per_day}`]] : []),
  ].map(([name, value]) => el("li", { title: name === "Agents" ? llm.last_error : "" }, name + " ", el("b", {}, value))));

  $("tiles").replaceChildren(...[
    ["Requests", number(status.totals.requests)], status.mode === "observe" ? ["Would have been stopped", number(status.totals.would_stop)] : [real ? "Stopped" : "Served by decoy", number(status.totals.trapped)],
    ["Recognised by memory", number(status.totals.memory_hits)], ["Checks per request", status.overhead_ms ? `${status.overhead_ms} ms` : "–"],
  ].map(([label, value]) => el("div", {}, el("dt", {}, label), el("dd", {}, value))));
  $("honeypot-note").textContent = real ? `${number(status.honeypot.bait)} pieces of bait` : status.quarantined.length
    ? `${status.quarantined.length} address${status.quarantined.length === 1 ? "" : "es"} inside, ${number(status.honeypot.bait)} pieces of bait` : "Nobody inside";
  $("traffic-note").textContent = `${real ? status.site.name : "Shop"} on port ${status.gateway_port}`;
  renderLocked(status.quarantined);
  for (const button of $("scenarios").children) button.disabled = status.running.includes(button.dataset.name);
  guard($("reset"));
  if (!mayDecide()) for (const button of $("scenarios").children) button.disabled = true;
  renderChart(status);
}

function renderChart(status) {
  const box = $("chart"), width = box.clientWidth, height = box.clientHeight;
  if (!width) return;
  const step = 2, count = 60, left = 30, bottom = 18, top = 8;
  const end = Math.floor(status.now / step) * step;
  const buckets = Array.from({ length: count }, (_, index) => ({ at: end - (count - 1 - index) * step, app: 0, decoy: 0 }));
  for (const [second, app, decoy] of status.seconds) {
    const bucket = buckets[count - 1 - (end - Math.floor(second / step) * step) / step];
    if (bucket) { bucket.app += app; bucket.decoy += decoy; }
  }
  const peak = Math.max(4, ...buckets.map((bucket) => bucket.app + bucket.decoy));
  const unit = [1, 2, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000, 2000, 5000].find((size) => peak / size <= 4) ?? Math.ceil(peak / 4);
  const max = Math.ceil(peak / unit) * unit;
  const plot = height - bottom - top, slot = (width - left) / count, bar = Math.min(24, Math.max(2, slot - 2));
  const y = (value) => top + plot - (value / max) * plot;
  const parts = [];
  for (let value = 0; value <= max; value += unit) {
    parts.push(svg("line", { x1: left, x2: width, y1: y(value), y2: y(value), class: value ? "grid" : "base" }));
    parts.push(svg("text", { x: left - 6, y: y(value) + 4, "text-anchor": "end" }, value));
  }
  for (const [index, label] of [[0, "2 min ago"], [30, "1 min ago"], [59, "now"]]) {
    parts.push(svg("text", { x: left + slot * index + (index === 59 ? slot : 0), y: height - 3, "text-anchor": index === 59 ? "end" : "start" }, label));
  }
  const column = (x, y0, y1, rounded, kind) => {
    const tall = y0 - y1, r = rounded ? Math.min(4, bar / 2, tall) : 0;
    return svg("path", { class: "bar-" + kind, d: `M${x},${y0}V${y1 + r}Q${x},${y1} ${x + r},${y1}H${x + bar - r}Q${x + bar},${y1} ${x + bar},${y1 + r}V${y0}Z` });
  };
  buckets.forEach((bucket, index) => {
    const x = left + slot * index + (slot - bar) / 2, group = svg("g", { class: "column" });
    if (bucket.app) group.append(column(x, y(0), y(bucket.app), !bucket.decoy, "app"));
    if (bucket.decoy) {
      const base = y(bucket.app) - (bucket.app ? 2 : 0);
      group.append(column(x, base, Math.min(base - 1, y(bucket.app + bucket.decoy)), true, "decoy"));
    }
    const hit = svg("rect", { class: "hit", x: left + slot * index, y: top, width: slot, height: plot });
    hit.addEventListener("pointermove", () => showTooltip(bucket, left + slot * index, step));
    hit.addEventListener("pointerleave", () => ($("tooltip").hidden = true));
    group.append(hit);
    parts.push(group);
  });
  const total = (key) => buckets.reduce((sum, bucket) => sum + bucket[key], 0);
  box.replaceChildren(svg("svg", { viewBox: `0 0 ${width} ${height}`, role: "img",
    "aria-label": `Requests in the last two minutes: ${total("app")} served by the real site, ${total("decoy")} ${remote() ? "stopped" : "by the decoy"}` }, ...parts));
  if ($("chart-table").closest("details").open) {
    table($("chart-table"), ["Time", "Real site", remote() ? "Stopped" : "Decoy"], buckets.filter((bucket) => bucket.app + bucket.decoy).reverse().map((bucket) => [clock(bucket.at), bucket.app, bucket.decoy]));
  }
}
function showTooltip(bucket, x, step) {
  const tip = $("tooltip");
  tip.replaceChildren(el("div", { class: "quiet" }, `${clock(bucket.at)}, ${step} seconds`),
    el("div", {}, el("i", { class: "app" }), el("b", {}, bucket.app), "real site"), el("div", {}, el("i", { class: "decoy" }), el("b", {}, bucket.decoy), remote() ? "stopped" : "decoy"));
  tip.hidden = false;
  tip.style.top = "44px";
  tip.style.left = Math.min(x + 28, $("chart").clientWidth - tip.offsetWidth) + "px";
}

// --- incidents ----------------------------------------------------------------------
function renderIncidents() {
  const order = { patch_ready: 0, needs_attention: 1, patching: 2, investigating: 3, watching: 4 };
  const items = [...incidents.values()].sort((a, b) => (order[a.status] ?? 9) - (order[b.status] ?? 9) || b.number - a.number);
  $("no-incidents").hidden = items.length > 0;
  $("no-incidents").textContent = remote() ? "No incidents. Attacks on your site show up here." : "No incidents. Run an attack simulation to see one unfold.";
  const focused = document.activeElement?.dataset?.incident;
  $("incidents").replaceChildren(...items.map((item) => {
    const button = el("button", { on: () => { selected = item.id; renderIncidents(); renderDetail(); } },
      el("span", { class: "row" }, el("span", { class: "title" }, item.title), el("span", { class: "quiet nowrap" }, item.id)),
      el("code", {}, `${item.method} ${item.route}`),
      el("span", { class: "row" }, pill(item.status), el("span", { class: "quiet" }, `${plural(item.count, "request")}, risk ${item.score}`)));
    button.dataset.incident = item.id;
    button.setAttribute("aria-current", item.id === selected);
    return el("li", {}, button);
  }));
  if (focused) $("incidents").querySelector(`[data-incident="${CSS.escape(focused)}"]`)?.focus();
}

function diffView(diff) {
  return el("pre", { tabIndex: 0 }, ...diff.trimEnd().split("\n").map((line) => el("span", {
    class: line.startsWith("+++") || line.startsWith("---") || line.startsWith("@@") ? "meta" : line.startsWith("+") ? "add" : line.startsWith("-") ? "del" : "" }, line || " ")));
}

// The way of an attack through Fearless24, as far as it got.
function pipeline(item, inCode) {
  const watched = latest?.mode === "observe" && !item.stopped, proof = item.proof?.verdict, patch = item.patch, live = ["patched", "shielded"].includes(item.status), out = item.status === "dismissed";
  const steps = [["Seen", "done", `risk ${item.score}`],
    item.stopped ? ["Contained", "done", remote() ? "refused" : "in the decoy"] : ["Contained", out ? "none" : "wait", out ? "no attack" : watched ? "only observed" : "not certain yet"],
    proof === "proven" ? ["Proven", "done", item.proof.seconds ? `${item.proof.seconds} s in the sandbox` : "in the sandbox"] : inCode?.level === "proven" ? ["Proven", "done", "on a copy of your project"]
      : item.code_fix === "looking" ? ["Proven", "now", "on a copy of your project"] : proof === "inert" ? ["Proven", "none", "harmless"] : ["Proven", "none", remote() ? (code?.repository ? "no copy could be tried" : "needs the repository") : "not replayed"],
    patch ? ["Fixed", "done", patch.kind === "rule" ? "rule tested" : "patch tested"] : item.status === "patching" ? ["Fixed", "now", "being written"] : ["Fixed", item.status === "needs_attention" ? "bad" : "none", item.status === "needs_attention" ? "needs a person" : out ? "" : "nothing to fix"],
    live ? ["Live", "done", patch?.kind === "rule" ? "rule in force" : "without downtime"] : item.status === "patch_ready" ? ["Live", latest?.autopilot && !patch?.thin ? "now" : "wait", !latest?.autopilot ? "waits for you" : patch?.thin ? "waits for more visitors" : "going live by itself"] : ["Live", "none", ""]];
  if (remote() && (inCode || code?.repository)) {
    const pull = inCode?.pull_request;
    steps.push(pull ? ["Pull request", "done", `number ${pull.number}, ${pull.state}`] : inCode ? ["Pull request", ["writing", "testing"].includes(inCode.status) ? "now" : "wait", FIX[inCode.status]?.[0].toLowerCase() ?? ""] : item.code_fix === "looking" ? ["Pull request", "now", "being prepared"] : ["Pull request", "none", item.code_fix === "none" ? "place not found" : ""]);
  }
  const words = { done: "done", now: "in progress", wait: "waiting", bad: "failed", none: "not reached" };
  return el("ol", { class: "pipeline", "aria-label": "What happened to this attack" }, ...steps.map(([name, state, note]) => el("li", { class: state }, el("b", {}, name), el("span", { class: "hidden" }, ` ${words[state]}. `), el("span", { class: "quiet" }, note))));
}
const logText = (log) => (Array.isArray(log) ? log : [log]).map((line) => (typeof line === "string" ? line : `→ ${line.request}\n← ${line.status}, ${plural(line.bytes, "byte")}${line.outcome || line.note ? ", " + (line.outcome || line.note) : ""}`)).join("\n");
function proofLog(proof) {
  const words = { proven: ["The attack works on a copy of the site", "critical"], inert: ["Harmless on a copy of the site", "good"], unclear: ["The sandbox had no verdict", "warning"] }[proof.verdict];
  return [el("h3", {}, "Proof"), el("p", {}, el("span", { class: "pill " + words[1] }, words[0]), " ", el("span", { class: "quiet" }, proof.reason)),
    ...(proof.log?.length ? [el("details", { class: "log" }, el("summary", {}, "What the sandbox did"), el("pre", { class: "text", tabIndex: 0 }, logText(proof.log)))] : [])];
}

function renderDetail() {
  const item = incidents.get(selected);
  const inCode = item && code?.fixes.find((fix) => fix.id === item.code_fix);
  const fingerprint = item ? JSON.stringify(item) + JSON.stringify(inCode ?? "") + latest?.github + latest?.mode + latest?.autopilot + me.role : "";
  if (fingerprint === shownDetail) return;
  shownDetail = fingerprint;
  if (!item) {
    $("detail").replaceChildren(el("p", { class: "empty" }, "Select an incident to see its evidence, fix and timeline."));
    return;
  }
  const patch = item.patch, isRule = patch?.kind === "rule";
  const act = (label, action, props = {}, after) => {
    const button = el("button", props, label);
    button.addEventListener("click", attempt(() => button, async () => {
      button.textContent = action === "approve" && !isRule ? "Testing and deploying…" : label;
      try { const data = await call(`/api/incidents/${item.id}/${action}`); after?.(data); } finally { button.textContent = label; }
    }));
    return guard(button);
  };
  const file = (name, label) => el("a", { class: "button", href: of(`/api/incidents/${item.id}/files/${name}`) }, label);
  const verdict = item.verdict, body = [];
  body.push(el("h2", {}, item.title), el("div", { class: "facts" }, pill(item.status),
    el("span", {}, "Target ", el("b", {}, `${item.method} ${item.route}`)), el("span", {}, "Risk ", el("b", {}, `${item.score}/100`)),
    el("span", {}, "From ", el("b", {}, [...new Set(item.actors.map((actor) => actor.ip))].slice(0, 6).join(", ")))), pipeline(item, inCode));

  if (item.status === "patch_ready" && isRule) {
    body.push(el("div", { class: "callout" }, el("b", {}, latest?.autopilot ? "This rule passed its tests on few honest requests. It goes live by itself once enough are known. You can decide now." : "This rule passed its tests. Review it, then decide."),
      el("div", { class: "actions" }, act("Switch on this rule", "approve", { class: "primary" }, () => toast(latest.mode === "observe" ? "The rule is on. It takes effect in protect mode." : "The rule is in force.")), act("Reject", "reject"))));
  } else if (item.status === "patch_ready") {
    body.push(el("div", { class: "callout" }, el("b", {}, latest?.autopilot ? "This patch closed the hole in the sandbox. It goes live by itself." : "This patch closed the hole in the sandbox. Review it, then decide."),
      latest?.autopilot ? "" : el("div", { class: "actions" }, act("Approve and deploy", "approve", { class: "primary" }, () => toast(`${item.id} is patched and live.`)), act("Reject", "reject"))));
  }
  const actions = [];
  if (isRule) actions.push(file("rule.json", "Rule file"));
  if (patch && !isRule && ["patch_ready", "patched"].includes(item.status)) {
    const pull = act("Open pull request", "pull-request", {}, (data) => toast("Opened " + data.url));
    if (!latest?.github) {
      pull.disabled = true;
      pull.title = "Set GITHUB_REPO and GITHUB_TOKEN in .env first";
    }
    actions.push(pull, file("fix.patch", "Patch file"), file("pull-request.md", "Pull request text"));
  }
  if (["needs_attention", "watching"].includes(item.status)) actions.push(act(remote() ? "Write a rule" : "Write a patch", "retry"));
  if (["watching", "contained", "needs_attention", "patch_ready"].includes(item.status)) {
    actions.push(act("Mark as false alarm", "dismiss", { title: "The same wording passes from now on, and its visitors are let back in" }));
    if (item.injection) actions.push(act("Allow this field for signed-in visitors", "excuse-field", { title: "For editors who write about code. Strangers are still checked." }));
  }
  if (["watching", "needs_attention", "patch_ready"].includes(item.status) && latest?.mode === "protect" && (remote() || !item.certain)) actions.push(act("Lock its visitors out", "block"));
  body.push(el("div", { class: "actions" }, ...actions, file("report.md", "Report")));

  if (verdict) {
    body.push(el("h3", {}, "Assessment"), el("p", {}, verdict.summary),
      el("p", { class: "quiet" }, `${verdict.verdict}, ${verdict.confidence}% confident. Written by ${verdict.engine}. ${verdict.note ?? ""}`));
    if (verdict.kill_chain.length) body.push(el("h3", {}, "Kill chain"), el("ol", { class: "chain" }, ...verdict.kill_chain.map((step) => el("li", {}, el("span", {}, step.stage), el("span", {}, step.evidence)))));
  }
  if (item.proof) body.push(...proofLog(item.proof));
  if (inCode) body.push(el("h3", {}, "Fix in the code"), ...fixView(inCode));
  if (patch) {
    body.push(el("h3", {}, isRule ? "Tests of the rule" : "Sandbox checks"), el("ul", { class: "checks" }, ...patch.steps.map((step) => el("li", {},
      el("span", { class: "pill " + (step.ok ? "good" : "critical") }, step.ok ? "Pass" : "Fail"), el("span", {}, step.name), el("span", { class: "quiet" }, step.detail)))),
      el("h3", {}, isRule ? "Rule" : "Patch"), el("p", {}, patch.explanation), isRule ? el("pre", { class: "text", tabIndex: 0 }, patch.diff)
        : el("div", {}, el("p", { class: "quiet" }, `Written by ${patch.engine}, attempt ${patch.attempts}.`), diffView(patch.diff)));
  }
  body.push(el("h3", {}, "Captured request"), el("pre", { class: "text", tabIndex: 0 }, JSON.stringify(item.requests.at(-1), null, 2)),
    el("h3", {}, "Timeline"), el("ul", { class: "timeline" }, ...item.timeline.slice().reverse().map((entry) => el("li", {}, el("span", {}, clock(entry.at)), el("span", {}, entry.agent), el("span", {}, entry.note)))));
  $("detail").replaceChildren(...body);
}

// --- rules and people ------------------------------------------------------------------
const small = (label, work, name) => {
  const button = el("button", { "aria-label": name }, label);
  button.addEventListener("click", attempt(() => button, work));
  return guard(button);
};
const nothing = (node, text) => node.replaceChildren(el("tbody", {}, el("tr", {}, el("td", { class: "quiet" }, text))));
function renderRules() {
  const change = async (rule, action) => { rules = (await call(`/api/rules/${rule.id}/${action}`)).rules; renderRules(); };
  table($("rules"), ["Rule", "Used", "Switched on by", "State", ""], rules.slice().reverse().map((rule) => [
    wide(rule.title, el("div", { class: "quiet" }, `${rule.id} from ${rule.incident}`)), number(rule.hits), rule.by,
    el("td", { class: "fixed" }, el("span", { class: "pill " + (rule.on ? "good" : "") }, rule.on ? "On" : "Off")),
    el("td", {}, el("div", { class: "actions" }, small(rule.on ? "Switch off" : "Switch on", () => change(rule, rule.on ? "off" : "on"), `${rule.on ? "Switch off" : "Switch on"} ${rule.id}`),
      small("Delete", () => confirm(`Delete ${rule.id}? ${rule.title}`) && change(rule, "delete"), `Delete ${rule.id}`)))]));
  if (!rules.length) nothing($("rules"), "No rules yet. A rule appears here once it is in force, or once somebody excuses a false alarm.");
}
let shownLocked = "";
function renderLocked(visitors) {
  $("locked-note").textContent = visitors.length ? plural(visitors.length, "address").replace("addresss", "addresses") : "";
  const key = visitors.join() + me.role;
  if (key === shownLocked) return;
  shownLocked = key;
  table($("locked"), ["Address", ""], visitors.map((visitor) => [visitor,
    el("td", {}, small("Let back in", async () => { renderLocked((await call("/api/release", "POST", { visitor })).quarantined); toast(`${visitor} is back on the real site.`); }, `Let ${visitor} back in`))]));
  if (!visitors.length) nothing($("locked"), "Nobody is locked out.");
}
async function loadAudit() {
  const { audit, intact, entries, broken_at } = await call("/api/audit", "GET");
  $("audit-state").replaceChildren(el("span", { class: "pill " + (intact ? "good" : "critical") }, intact ? `Nobody has changed this list. ${plural(entries, "entry").replace("entrys", "entries")}, all seals fit.`
    : `This list was changed outside of Fearless24${broken_at ? ", from " + new Date(broken_at * 1000).toLocaleString([], { hour12: false }) + " on" : ""}. Compare it with your last export.`));
  table($("audit"), ["Time", "Who", "What", "Detail"], audit.map((entry) => [new Date(entry.at * 1000).toLocaleString([], { hour12: false }), entry.who, wide(entry.action), wide(entry.detail)]));
  if (!audit.length) nothing($("audit"), "Nobody has decided anything yet.");
}

// --- logs ----------------------------------------------------------------------------
function table(node, headings, rows) {
  node.replaceChildren(el("thead", {}, el("tr", {}, ...headings.map((heading) => el("th", {}, heading)))),
    el("tbody", {}, ...rows.map((row) => el("tr", {}, ...row.map((cell) => (cell instanceof HTMLTableCellElement ? cell : el("td", { class: "fixed" }, cell ?? "")))))));
}
const wide = (...content) => el("td", { class: "wide" }, ...content);
function renderHoneypot(all = decoyLog) {
  decoyLog = all;
  const visitors = new Map();
  for (const entry of all) visitors.set(entry.ip, (visitors.get(entry.ip) ?? 0) + 1);
  if (!visitors.has(decoyVisitor)) decoyVisitor = "";
  $("trapped").replaceChildren(...(visitors.size > 1 ? [["", all.length], ...visitors].slice(0, 13).map(([ip, count]) => el("button", { "aria-pressed": ip === decoyVisitor, on: () => { decoyVisitor = ip; renderHoneypot(); } }, `${ip || "All"} (${count})`)) : []));
  const entries = all.filter((entry) => !decoyVisitor || entry.ip === decoyVisitor);
  table($("honeypot"), ["Time", "Address", "Did what", "Technique", "Answered by"], entries.map((entry) => [
    clock(entry.at), entry.ip, wide(el("code", {}, `${entry.method} ${entry.path}`), " ", el("span", { class: "quiet" }, entry.detail === "{}" ? "" : entry.detail)), wide(entry.technique), wide(entry.answered_by)]));
  if (!entries.length) nothing($("honeypot"), remote() ? "Visitors show up here once a request of theirs was stopped." : "Attackers show up here once they are moved to the decoy.");
}
const servedBy = (row) => row.route === "limited" ? "Limit reached" : row.route === "decoy" ? (remote() ? "Stopped" : "Decoy") : row.would_stop ? "Real site, only observed" : "Real site";
function renderTraffic() {
  table($("traffic"), ["Time", "Address", "Request", "Served by", "Risk", "Finding"], traffic.slice(0, 80).map((row) => [
    clock(row.at), row.ip, wide(el("code", {}, `${row.method} ${row.path}`), " ", el("span", { class: "quiet" }, row.status)), servedBy(row),
    row.score || "", wide(row.finding, row.memory ? ` (memory: ${row.memory})` : "")]));
  if (!traffic.length) nothing($("traffic"), "No requests yet.");
}
let trafficDue = false;
function trafficSoon() {
  if (trafficDue) return;
  trafficDue = true;
  setTimeout(() => { trafficDue = false; renderTraffic(); }, 250);
}

// --- start ----------------------------------------------------------------------------
async function load() {
  const state = await call("/api/state", "GET");
  incidents.clear();
  state.incidents.forEach((item) => incidents.set(item.id, item));
  if (!incidents.has(selected)) selected = null;
  traffic = state.traffic;
  rules = state.rules;
  code = state.code;
  if (place().site === "main") sites = state.sites;
  else sites = (await call("/api/sites", "GET")).sites;
  renderStatus(state.status); renderRules(); renderIncidents(); renderDetail(); renderHoneypot(state.honeypot); renderTraffic(); renderCode(); renderSites(); renderTraining(state.dataset);
  if (state.status.empty && place().view === "live") go("main", "sites");
}
// --- finding one's way -------------------------------------------------------------------
let shownSites = "";
function renderSwitcher() {
  const own = latest && place().site === "main" ? latest.site.name : $("site").options[0]?.textContent ?? "Main site";
  const list = [["main", latest?.empty && place().site === "main" ? "No site yet" : own], ...sites.map((site) => [site.id, site.name])], key = JSON.stringify([list, place().site]);
  if (key === shownSites) return;
  shownSites = key;
  $("site").replaceChildren(...list.map(([id, name]) => el("option", { value: id, selected: id === place().site }, name)));
}
let shownPlace = "";
function show() {
  const { site, view } = place();
  for (const part of document.querySelectorAll(".view")) part.hidden = part.dataset.view !== view;
  for (const link of $("views").children) {
    link.href = `#/${site}/${link.dataset.view}`;
    if (link.dataset.view === view) link.setAttribute("aria-current", "page"); else link.removeAttribute("aria-current");
  }
  $("summary-link").href = of("/api/summary?days=30");
  $("export-link").href = of("/api/audit/export");
  if (shownPlace && shownPlace !== site) { incidents.clear(); selected = pickedFinding = null; shownDetail = shownLocked = shownCode = ""; connect(); }
  shownPlace = site;
  if (view === "records") { loadAudit().catch(() => {}); loadAccount().catch(() => {}); }
  if (view === "live" && latest) requestAnimationFrame(() => renderChart(latest));
}
addEventListener("hashchange", show);
$("site").addEventListener("change", () => go($("site").value, place().view === "sites" ? "live" : place().view));
let feed = null;
function connect() {
  feed?.close();
  feed = new EventSource(of("/api/stream"));
  feed.addEventListener("rules", (event) => { rules = JSON.parse(event.data); renderRules(); if (place().view === "records") loadAudit().catch(() => {}); });
  feed.addEventListener("code", (event) => { code = JSON.parse(event.data); renderCode(); renderDetail(); });
  feed.addEventListener("sites", (event) => { sites = JSON.parse(event.data); renderSwitcher(); renderSites(); });
  feed.addEventListener("dataset", (event) => renderTraining(JSON.parse(event.data)));
  feed.addEventListener("status", (event) => renderStatus(JSON.parse(event.data)));
  feed.addEventListener("honeypot", (event) => renderHoneypot(JSON.parse(event.data)));
  feed.addEventListener("traffic", (event) => { traffic.unshift(JSON.parse(event.data)); traffic.length = Math.min(traffic.length, 200); trafficSoon(); });
  feed.addEventListener("incident", (event) => {
    const item = JSON.parse(event.data);
    incidents.set(item.id, item);
    if (!selected) selected = item.id;
    renderIncidents(); renderDetail();
  });
  feed.addEventListener("simulation", (event) => { $("simulation-note").textContent = "Finished: " + JSON.parse(event.data).result; });
  feed.onopen = () => load().catch((error) => toast(error.message));
  feed.onerror = () => {
    $("threat").textContent = "Connection lost, retrying";
    $("threat").className = "pill critical";
    if (feed.readyState === EventSource.CLOSED) setTimeout(start, 3000);  // refused, for example because the session ended
  };
}
function askToSignIn() {
  feed?.close();
  if (!$("sign-in").open) $("sign-in").showModal();
}
async function start() {
  try { me = await call("/api/session", "GET"); } catch { setTimeout(start, 3000); return; }
  $("user").textContent = me.name && me.needed ? `${me.name}${me.role === "viewer" ? ", may look only" : ""}` : "";
  $("sign-out").hidden = !(me.needed && me.name);
  if (me.second_factor_missing) { go("main", "records"); show(); return; }
  if (me.needed && !me.name) askToSignIn(); else { show(); connect(); }
}
$("sign-in").addEventListener("cancel", (event) => event.preventDefault());
$("sign-in-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.target, button = form.querySelector("button");
  button.disabled = true;
  $("sign-in-error").textContent = "";
  try {
    await call("/api/session", "POST", { name: form.elements.name.value, password: form.elements.password.value, code: form.elements.code.value });
    form.reset();
    $("code-field").hidden = true;
    $("sign-in").close();
    shownLocked = shownDetail = "";
    await start();
  } catch (error) {
    $("sign-in-error").textContent = error.message;
    if (error.data?.code_needed) { $("code-field").hidden = false; form.elements.code.focus(); }
  } finally { button.disabled = false; }
});
$("sign-out").addEventListener("click", async () => { await call("/api/session", "DELETE").catch(() => {}); location.reload(); });
for (const [mode, question] of [["protect", "Start protecting? From now on attacks are stopped before they reach the site."], ["observe", "Only observe? From now on nothing is stopped, not even known attacks."]]) {
  $("mode-" + mode).addEventListener("click", attempt(() => $("mode-" + mode), async () => {
    if (!confirm(question)) return;
    await call(`/api/mode/${mode}`);
    await load();
    toast(mode === "protect" ? "Attacks are stopped from now on." : "Nothing is stopped any more. Attacks are only reported.");
  }));
}
$("lookup").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    $("found").textContent = JSON.stringify(await call(`/api/requests/${encodeURIComponent($("reference").value.trim())}`, "GET"), null, 2);
    $("found").hidden = false;
  } catch (error) { $("found").hidden = true; toast(error.message); }
});
for (const [id, on] of [["fix-auto", true], ["fix-human", false]]) {
  $(id).addEventListener("click", attempt(() => $(id), async () => {
    if (latest.autopilot === on) return;
    if (on && !confirm(remote() ? "Switch to auto-patch? Rules that passed their tests take effect, and proven fixes are merged into your branch, without asking you. This includes those that wait now."
      : "Switch to auto-patch? Patches that passed their tests go live without asking you. This includes those that wait now.")) return;
    await call("/api/autopilot", "POST", { on });
    await load();
    toast(on ? "Proven fixes go live by themselves from now on." : "From now on every fix waits for your approval.");
  }));
}
$("scenarios").replaceChildren(...SCENARIOS.map(([name, label]) => {
  const button = el("button", { class: name === "everything" ? "primary" : "" }, label);
  button.dataset.name = name;
  button.addEventListener("click", async () => {
    button.disabled = true;
    try { await call(`/api/simulate/${name}`); $("simulation-note").textContent = `Running: ${label}`; } catch (error) { toast(error.message); }
  });
  return button;
}));
$("reset").addEventListener("click", attempt(() => $("reset"), async () => {
  if (!confirm("Reset the demo? This deletes all incidents, the immune memory and deployed patches. Exported files stay.")) return;
  await call("/api/reset"); selected = null; await load(); toast("The shop is vulnerable again and the memory is empty.");
}));
addEventListener("resize", () => latest && renderChart(latest));
addEventListener("DOMContentLoaded", start);
