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
  patch_ready: ["Patch ready for review", "serious"], patched: ["Patched", "good"], contained: ["Contained", "good"],
  needs_attention: ["Needs attention", "critical"], dismissed: ["False alarm", ""],
};
const SCENARIOS = [
  ["everything", "Full demo"], ["sqli", "SQL injection"], ["sqli_variant", "Same attack, new address"], ["xss", "XSS"], ["idor", "IDOR"],
  ["exfiltration", "Data theft"], ["brute_force", "Password guessing"], ["recon", "Probing and bait"], ["agent_manipulation", "Fool the AI"],
  ["shoppers", "Honest shoppers"],
];
const incidents = new Map();
let selected = null, traffic = [], latest = null, shownDetail = "";

async function call(path, method = "POST") {
  const reply = await fetch(path, { method, headers: { "x-fearless24": "console" } });
  const data = await reply.json().catch(() => ({}));
  if (!reply.ok) throw new Error(data.detail || `Request failed (${reply.status})`);
  return data;
}
let toastTimer, uploading = false;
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
const pill = (status) => el("span", { class: "pill " + (STATUS[status]?.[1] ?? "") }, STATUS[status]?.[0] ?? status);

// --- overview ---------------------------------------------------------------------
function renderStatus(status) {
  latest = status;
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
  const agents = !llm.enabled ? "rules only, no model key" : llm.last_error ? `${llm.provider}, last call failed` : `${llm.provider}, ${llm.in_use}/${llm.units} ${llm.provider === "Featherless" ? "units" : "calls"} busy`;
  $("engines").replaceChildren(...[
    ["Agents", agents], ["Events", status.bus.engine], ["Memory", `${status.memory.engine}, ${plural(status.memory.size, "attack")}`],
    ["Sandbox", status.sandbox.ready ? "Docker ready" : status.sandbox.detail], ["Shop", `version ${status.app_version}`],
  ].map(([name, value]) => el("li", { title: name === "Agents" ? llm.last_error : "" }, name + " ", el("b", {}, value))));

  $("tiles").replaceChildren(...[
    ["Requests", number(status.totals.requests)], ["Served by decoy", number(status.totals.trapped)],
    ["Recognised by memory", number(status.totals.memory_hits)], ["Checks per request", status.overhead_ms ? `${status.overhead_ms} ms` : "–"],
  ].map(([label, value]) => el("div", {}, el("dt", {}, label), el("dd", {}, value))));
  $("honeypot-note").textContent = status.quarantined.length
    ? `${status.quarantined.length} address${status.quarantined.length === 1 ? "" : "es"} inside, ${number(status.honeypot.bait)} pieces of bait` : "Nobody inside";
  $("traffic-note").textContent = `Shop at 127.0.0.1:${status.gateway_port}`;
  for (const button of $("scenarios").children) button.disabled = status.running.includes(button.dataset.name);
  $("dataset-upload").disabled = uploading || !status.adaption;
  $("dataset-upload").title = status.adaption ? "" : "Set ADAPTION_API_KEY in .env first";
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
    "aria-label": `Requests in the last two minutes: ${total("app")} served by the real site, ${total("decoy")} by the decoy` }, ...parts));
  if ($("chart-table").closest("details").open) {
    table($("chart-table"), ["Time", "Real site", "Decoy"], buckets.filter((bucket) => bucket.app + bucket.decoy).reverse().map((bucket) => [clock(bucket.at), bucket.app, bucket.decoy]));
  }
}
function showTooltip(bucket, x, step) {
  const tip = $("tooltip");
  tip.replaceChildren(el("div", { class: "quiet" }, `${clock(bucket.at)}, ${step} seconds`),
    el("div", {}, el("i", { class: "app" }), el("b", {}, bucket.app), "real site"), el("div", {}, el("i", { class: "decoy" }), el("b", {}, bucket.decoy), "decoy"));
  tip.hidden = false;
  tip.style.top = "44px";
  tip.style.left = Math.min(x + 28, $("chart").clientWidth - tip.offsetWidth) + "px";
}

// --- incidents ----------------------------------------------------------------------
function renderIncidents() {
  const order = { patch_ready: 0, needs_attention: 1, patching: 2, investigating: 3, watching: 4 };
  const items = [...incidents.values()].sort((a, b) => (order[a.status] ?? 9) - (order[b.status] ?? 9) || b.number - a.number);
  $("no-incidents").hidden = items.length > 0;
  const focused = document.activeElement?.dataset?.incident;
  $("incidents").replaceChildren(...items.map((item) => {
    const button = el("button", { on: () => { selected = item.id; renderIncidents(); renderDetail(); } },
      el("span", { class: "row" }, el("span", { class: "title" }, item.title), el("span", { class: "quiet" }, item.id)),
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

function renderDetail() {
  const item = incidents.get(selected);
  const fingerprint = item ? JSON.stringify(item) + latest?.github : "";
  if (fingerprint === shownDetail) return;
  shownDetail = fingerprint;
  if (!item) {
    $("detail").replaceChildren(el("p", { class: "empty" }, "Select an incident to see its evidence, patch and timeline."));
    return;
  }
  const act = (label, action, props = {}, after) => {
    const button = el("button", props, label);
    button.addEventListener("click", attempt(() => button, async () => {
      button.textContent = action === "approve" ? "Testing and deploying…" : label;
      try { const data = await call(`/api/incidents/${item.id}/${action}`); after?.(data); } finally { button.textContent = label; }
    }));
    return button;
  };
  const file = (name, label) => el("a", { class: "button", href: `/api/incidents/${item.id}/files/${name}` }, label);
  const patch = item.patch, verdict = item.verdict, body = [];
  body.push(el("h2", {}, item.title), el("div", { class: "facts" }, pill(item.status),
    el("span", {}, "Target ", el("b", {}, `${item.method} ${item.route}`)), el("span", {}, "Risk ", el("b", {}, `${item.score}/100`)),
    el("span", {}, "From ", el("b", {}, [...new Set(item.actors.map((actor) => actor.ip))].slice(0, 6).join(", ")))));

  if (item.status === "patch_ready") {
    body.push(el("div", { class: "callout" }, el("b", {}, "This patch closed the hole in the sandbox. Review it, then decide."),
      el("div", { class: "actions" }, act("Approve and deploy", "approve", { class: "primary" }, () => toast(`${item.id} is patched and live.`)), act("Reject", "reject"))));
  }
  const actions = [];
  if (patch && ["patch_ready", "patched"].includes(item.status)) {
    const pull = act("Open pull request", "pull-request", {}, (data) => toast("Opened " + data.url));
    pull.disabled = !latest?.github;
    pull.title = latest?.github ? "" : "Set GITHUB_REPO and GITHUB_TOKEN in .env first";
    actions.push(pull, file("fix.patch", "Patch file"), file("pull-request.md", "Pull request text"));
  }
  if (["needs_attention", "watching"].includes(item.status)) actions.push(act("Write a patch", "retry"));
  if (["watching", "contained", "needs_attention", "patch_ready"].includes(item.status)) actions.push(act("Mark as false alarm", "dismiss"));
  body.push(el("div", { class: "actions" }, ...actions, file("report.md", "Report")));

  if (verdict) {
    body.push(el("h3", {}, "Assessment"), el("p", {}, verdict.summary),
      el("p", { class: "quiet" }, `${verdict.verdict}, ${verdict.confidence}% confident. Written by ${verdict.engine}. ${verdict.note ?? ""}`));
    if (verdict.kill_chain.length) body.push(el("h3", {}, "Kill chain"), el("ol", { class: "chain" }, ...verdict.kill_chain.map((step) => el("li", {}, el("span", {}, step.stage), el("span", {}, step.evidence)))));
  }
  if (patch) {
    body.push(el("h3", {}, "Sandbox checks"), el("ul", { class: "checks" }, ...patch.steps.map((step) => el("li", {},
      el("span", { class: "pill " + (step.ok ? "good" : "critical") }, step.ok ? "Pass" : "Fail"), el("span", {}, step.name), el("span", { class: "quiet" }, step.detail)))),
      el("h3", {}, "Patch"), el("p", {}, patch.explanation), el("p", { class: "quiet" }, `Written by ${patch.engine}, attempt ${patch.attempts}.`), diffView(patch.diff));
  }
  body.push(el("h3", {}, "Captured request"), el("pre", { class: "text", tabIndex: 0 }, JSON.stringify(item.requests.at(-1), null, 2)),
    el("h3", {}, "Timeline"), el("ul", { class: "timeline" }, ...item.timeline.slice().reverse().map((entry) => el("li", {}, el("span", {}, clock(entry.at)), el("span", {}, entry.agent), el("span", {}, entry.note)))));
  $("detail").replaceChildren(...body);
}

// --- logs ----------------------------------------------------------------------------
function table(node, headings, rows) {
  node.replaceChildren(el("thead", {}, el("tr", {}, ...headings.map((heading) => el("th", {}, heading)))),
    el("tbody", {}, ...rows.map((row) => el("tr", {}, ...row.map((cell) => (cell instanceof HTMLTableCellElement ? cell : el("td", { class: "fixed" }, cell ?? "")))))));
}
const wide = (...content) => el("td", { class: "wide" }, ...content);
function renderHoneypot(entries) {
  table($("honeypot"), ["Time", "Address", "Did what", "Technique", "Answered by"], entries.map((entry) => [
    clock(entry.at), entry.ip, wide(el("code", {}, `${entry.method} ${entry.path}`), " ", el("span", { class: "quiet" }, entry.detail === "{}" ? "" : entry.detail)), wide(entry.technique), wide(entry.answered_by)]));
  if (!entries.length) $("honeypot").replaceChildren(el("tbody", {}, el("tr", {}, el("td", { class: "quiet" }, "Attackers show up here once they are moved to the decoy."))));
}
function renderTraffic() {
  table($("traffic"), ["Time", "Address", "Request", "Served by", "Risk", "Finding"], traffic.slice(0, 80).map((row) => [
    clock(row.at), row.ip, wide(el("code", {}, `${row.method} ${row.path}`), " ", el("span", { class: "quiet" }, row.status)), row.route === "decoy" ? "Decoy" : "Real site",
    row.score || "", wide(row.finding, row.memory ? ` (memory: ${row.memory})` : "")]));
  if (!traffic.length) $("traffic").replaceChildren(el("tbody", {}, el("tr", {}, el("td", { class: "quiet" }, "No requests yet."))));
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
  renderStatus(state.status); renderIncidents(); renderDetail(); renderHoneypot(state.honeypot); renderTraffic();
}
function connect() {
  const feed = new EventSource("/api/stream");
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
  feed.onerror = () => { $("threat").textContent = "Connection lost, retrying"; $("threat").className = "pill critical"; };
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
$("dataset-export").addEventListener("click", attempt(() => $("dataset-export"), async () => {
  const data = await call("/api/dataset/export");
  $("dataset-note").textContent = `${plural(data.examples, "example")} written to ${data.file} (${data.attacks} attacks, ${data.honest} honest).`;
}));
$("dataset-upload").addEventListener("click", attempt(() => $("dataset-upload"), async () => {
  if (!confirm("Upload the exported dataset to your Adaption account?")) return;
  uploading = true;
  $("dataset-note").textContent = "Uploading to Adaption. This can take a minute.";
  try {
    const data = await call("/api/dataset/upload");
    $("dataset-note").textContent = data.rows === null ? `Uploaded to Adaption as dataset ${data.dataset_id}, which is still being read.`
      : `Adaption read ${plural(data.rows, "example")} into dataset ${data.dataset_id}.`;
  } catch (error) { $("dataset-note").textContent = "The upload did not work."; throw error; } finally { uploading = false; }
}));
addEventListener("resize", () => latest && renderChart(latest));
connect();
