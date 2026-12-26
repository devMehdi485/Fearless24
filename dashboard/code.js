"use strict";
// The site's repository: what is weak in it, the fixes, and how each fix was tested.

const SEVERITY = { high: ["Serious", "critical"], medium: ["Medium", "serious"], low: ["Minor", "warning"] };
const FIX = {
  writing: ["Writing a fix", "warning"], testing: ["Testing the fix", "warning"], ready: ["Fix tested", "good"], unproven: ["Fix not tested", "warning"], harmless: ["Not open to attack", "good"],
  failed: ["No fix found", "critical"], proposed: ["Pull request open", "good"], merged: ["Merged", "good"], closed: ["Pull request closed", ""], outdated: ["Outdated", ""],
};
const PERMISSIONS = [
  ["run", "Run the project to test fixes", "In a locked container on this machine, without network."],
  ["build", "Download its packages for that", "From the package servers the project names, while its container is built."],
  ["models", "Show weak functions to the AI", "One function at a time goes to your model provider, when no exact rule can write the fix."],
  ["packages", "Look up known holes of its packages", "Names and versions go to osv.dev."],
];
let pickedFinding = null, shownCode = "";
const fixPill = (fix) => el("span", { class: "pill " + (FIX[fix.status]?.[1] ?? "") }, FIX[fix.status]?.[0] ?? fix.status);
const when = (at) => (at ? new Date(at * 1000).toLocaleString([], { hour12: false }) : "never");

const flip = (label, on, change, note = "") => {
  const box = el("input", { type: "checkbox", checked: on, disabled: !mayDecide() });
  box.addEventListener("change", async () => {
    box.disabled = true;
    try { await change(box.checked); } catch (error) { box.checked = !box.checked; toast(error.message); } finally { box.disabled = !mayDecide(); }
  });
  return el("label", { class: "check" }, box, el("span", {}, label, note ? el("span", { class: "quiet block" }, note) : ""));
};

function renderCode() {
  if (!code) return;
  const open = code.findings.length;
  $("code-count").hidden = !open;
  $("code-count").textContent = open;
  const key = JSON.stringify(code) + pickedFinding + me.role + latest?.autopilot + latest?.mode;
  if (key === shownCode) return;
  // Somebody may be typing here. A new audit must not wipe that out.
  const typing = $("repository").contains(document.activeElement) && document.activeElement.matches("input[type=text], input[type=password], input[type=search]");
  shownCode = key;
  if (!typing) renderRepository();
  renderFindings();
  renderFinding();
}
const updateCode = async (path, body) => { code = await call(path, "POST", body); shownCode = ""; renderCode(); };

function renderRepository() {
  const box = $("repository"), repo = code.repository;
  const facts = el("div", { class: "facts" }, el("span", {}, "Last look ", el("b", {}, when(code.at))), code.commit ? el("span", {}, "Commit ", el("b", {}, code.commit)) : "",
    el("span", {}, el("b", {}, number(code.lines)), " lines in ", el("b", {}, plural(code.files, "file"))), code.languages.length ? el("span", {}, "Read in depth: ", el("b", {}, code.languages.join(", "))) : "",
    code.unread.length ? el("span", { title: code.unread.map((item) => `${item.path}: ${item.why ?? ""}`).join("\n") }, el("b", {}, code.unread.length), " files could not be read") : "");
  const look = small(code.busy ? "Reading…" : "Look again now", () => call("/api/code/audit"));
  look.disabled ||= Boolean(code.busy);
  const problem = code.last_error ? el("p", {}, el("span", { class: "pill critical" }, code.last_error)) : "";
  if (!repo) {
    const picker = el("div", { class: "picker" });
    box.replaceChildren(el("div", { class: "card-head" }, el("h2", {}, code.local ? "Repository: the demo shop on this computer" : "No repository connected"), code.local ? look : ""), code.local ? facts : "", problem,
      el("p", { class: "quiet" }, `${code.local ? "To watch your own project instead, connect it here." : "Connect the site's repository."} Fearless24 reads it every ${code.every === 1 ? "minute" : `${code.every} minutes`} and after each attack, finds weak places, and tests each fix before it proposes it.`), picker);
    githubPicker(picker, { action: "Connect this repository", done: async (choice) => { await call("/api/code/connect", "POST", { repository: choice.name, branch: choice.branch, auto: choice.auto }); toast(`${choice.name} is connected. The first look takes a few seconds.`); await load(); } });
    return;
  }
  const leave = small("Disconnect", async () => { if (confirm(`Stop watching ${repo.name}?`)) await updateCode("/api/code/disconnect"); });
  box.replaceChildren(
    el("div", { class: "card-head" }, el("h2", {}, "Repository ", el("a", { href: safeLink(`https://github.com/${repo.name}`), target: "_blank", rel: "noreferrer" }, repo.name), el("span", { class: "quiet" }, `, branch ${repo.branch}`)), el("div", { class: "actions" }, look, leave)),
    facts, problem, repo.may_write === false ? el("p", {}, el("span", { class: "pill warning" }, "Your token may read this repository but not write to it, so no pull request can be opened.")) : "",
    el("div", { class: "checks-list" },
      flip("Open pull requests by itself", repo.auto, async (on) => {
        if (on && !repo.private && !confirm(`${repo.name} is public. A pull request shows everybody the weak place before the fix is merged. Open them by itself anyway?`)) { shownCode = ""; renderCode(); return; }
        await updateCode("/api/code/auto", { on });
      }, repo.private ? "Only for fixes that passed all tests." : "Only for tested fixes. This repository is public, so each pull request shows the weak place to everybody."),
      el("p", { class: "quiet" }, !latest?.autopilot ? "Human approval: nothing is merged without you." : latest.mode === "observe" ? "Auto-patch: once this site is in protect mode, proven fixes are merged by themselves. While you only observe, nothing is merged."
        : `Auto-patch: a proven fix is opened as a pull request and merged into ${repo.branch} by itself, once the repository's own checks have passed. If GitHub asks for a review, it waits for one.`),
      ...PERMISSIONS.map(([name, label, note]) => flip(label, code.may[name], (on) => updateCode(`/api/code/may/${name}`, { on }), note))));
}

const entries = () => {
  const shown = new Set(code.findings.map((item) => item.fix));
  return [...code.findings, ...code.fixes.filter((fix) => !shown.has(fix.id)).map((fix) => ({ ...fix.finding, fix: fix.id, gone: true }))];
};
function renderFindings() {
  const list = entries();
  $("findings-note").textContent = code.ignored ? `${code.ignored} called harmless` : "";
  $("no-findings").hidden = list.length > 0;
  $("no-findings").textContent = code.at ? "No weak place was found. That is no proof that there is none." : code.repository || code.local ? "The first look is under way." : "Connect a repository first.";
  if (!list.some((item) => item.id === pickedFinding)) pickedFinding = list[0]?.id ?? null;
  const focused = document.activeElement?.dataset?.finding;
  $("findings").replaceChildren(...list.map((item) => {
    const fix = code.fixes.find((other) => other.id === item.fix), severity = SEVERITY[item.severity] ?? [item.severity, ""];
    const button = el("button", { on: () => { pickedFinding = item.id; shownCode = ""; renderCode(); } },
      el("span", { class: "row" }, el("span", { class: "title" }, item.title), item.new ? el("span", { class: "quiet" }, "New") : ""), el("code", {}, `${item.path}:${item.line}`),
      el("span", { class: "row" }, fix ? fixPill(fix) : el("span", { class: "pill " + severity[1] }, severity[0]), el("span", { class: "quiet" }, item.route ? `${item.method} ${item.route}` : "")));
    button.dataset.finding = item.id;
    button.setAttribute("aria-current", item.id === pickedFinding);
    return el("li", {}, button);
  }));
  if (focused) $("findings").querySelector(`[data-finding="${CSS.escape(focused)}"]`)?.focus();
}

function fixView(fix) {
  const parts = [el("p", {}, fixPill(fix), " ", fix.explanation), fix.reason ? el("p", { class: "quiet" }, fix.reason) : ""];
  const pull = fix.pull_request, link = safeLink(pull?.url);
  const buttons = [];
  if (link) buttons.push(el("a", { class: "button", href: link, target: "_blank", rel: "noreferrer" }, `Pull request ${pull.number} on GitHub`));
  if (["ready", "unproven"].includes(fix.status) && code.repository) {
    const button = el("button", { class: fix.status === "ready" ? "primary" : "" }, fix.status === "ready" ? "Open the pull request" : "Open a draft pull request");
    button.addEventListener("click", attempt(() => button, async () => {
      if (!code.repository.private && !confirm(`${code.repository.name} is public. The pull request shows everybody the weak place. Open it?`)) return;
      toast("Opened " + (await call(`/api/code/fixes/${fix.id}/pull-request`)).url);
    }));
    buttons.push(guard(button));
  }
  if (fix.diff) buttons.push(el("a", { class: "button", href: of(`/api/code/fixes/${fix.id}/patch`) }, "Patch file"));
  parts.push(el("div", { class: "actions" }, ...buttons));
  if (fix.steps?.length) parts.push(el("ul", { class: "checks" }, ...fix.steps.map((step) => el("li", {}, el("span", { class: "pill " + (step.ok ? "good" : "critical") }, step.ok ? "Pass" : "Fail"), el("span", {}, step.name), el("span", { class: "quiet" }, step.detail)))));
  if (fix.diff) parts.push(diffView(fix.diff));
  for (const [title, log] of [["The attack on the project as it is", fix.log], ["The same attack with the fix", fix.log_after]]) {
    if (log?.length) parts.push(el("details", { class: "log" }, el("summary", {}, title), el("pre", { class: "text", tabIndex: 0 }, logText(log))));
  }
  return parts;
}

function renderFinding() {
  const item = entries().find((entry) => entry.id === pickedFinding);
  if (!item) return $("finding").replaceChildren(el("p", { class: "empty" }, "Select a weak place to see why it is one, and its fix."));
  const fix = code.fixes.find((other) => other.id === item.fix), severity = SEVERITY[item.severity] ?? [item.severity, ""];
  const actions = [];
  if (!item.gone && code.repository && (!fix || ["failed", "closed", "outdated", "unproven"].includes(fix.status))) {
    const write = el("button", { class: fix ? "" : "primary" }, fix ? "Try again" : "Write and test a fix");
    write.addEventListener("click", attempt(() => write, () => call(`/api/code/findings/${encodeURIComponent(item.id)}/fix`)));
    actions.push(guard(write));
  }
  if (!item.gone) actions.push(small("Not a problem", async () => { if (confirm("Call this harmless? It stays out of this list from now on.")) { await call(`/api/code/findings/${encodeURIComponent(item.id)}/ignore`); await load(); } }));
  $("finding").replaceChildren(el("h2", {}, item.title),
    el("div", { class: "facts" }, el("span", { class: "pill " + severity[1] }, severity[0]), el("span", {}, "Place ", el("b", {}, `${item.path}, line ${item.line}`)), item.route ? el("span", {}, "Page ", el("b", {}, `${item.method} ${item.route}`)) : "", item.field ? el("span", {}, "Field ", el("b", {}, item.field)) : "",
      el("span", {}, item.sure ? "Traced from the visitor to here" : "Looks weak, please check")),
    el("p", {}, item.why), el("pre", { class: "text", tabIndex: 0 }, item.code), el("div", { class: "actions" }, ...actions),
    !code.repository && !item.gone ? el("p", { class: "quiet" }, "The demo shop is patched under Live when somebody attacks this place.") : "", ...(fix ? [el("h3", {}, "Fix"), ...fixView(fix)] : []));
}
