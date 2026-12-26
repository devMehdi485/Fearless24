"use strict";
// Putting a site behind Fearless24: choose the repository, name the site, done.

// --- GitHub ----------------------------------------------------------------------------------
let account = null;  // { who, repositories } once GitHub is connected
async function githubPicker(box, { action, done, skip }) {
  const draw = (...parts) => box.replaceChildren(...parts);
  const failed = (error) => el("p", {}, el("span", { class: "pill critical" }, error.message));
  const signIn = (error) => {
    const token = el("input", { type: "password", autocomplete: "off", spellcheck: false, placeholder: "github_pat_…", "aria-label": "GitHub token" }), save = el("button", {}, "Connect");
    save.addEventListener("click", attempt(() => save, async () => { account = await call("/api/code/token", "POST", { token: token.value }); choose(); }));
    const parts = [];
    if (code?.sign_in) {
      const begin = el("button", { class: "primary" }, "Connect GitHub");
      begin.addEventListener("click", attempt(() => begin, async () => {
        const shown = await call("/api/code/sign-in");
        draw(el("p", {}, "Open ", el("a", { href: safeLink(shown.address), target: "_blank", rel: "noreferrer" }, shown.address), ", type this code and agree:"), el("p", { class: "hero" }, shown.code), el("p", { class: "quiet" }, "This page goes on by itself once you agreed there."));
        for (;;) {
          await new Promise((resolve) => setTimeout(resolve, 5000));
          if (!box.isConnected) return;
          try { const answer = await call("/api/code/sign-in/check"); if (!answer.waiting) { account = answer; return choose(); } } catch (error) { return signIn(error); }
        }
      }));
      parts.push(el("div", { class: "actions" }, begin, skip ? el("button", { class: "plain", on: () => skip() }, "Go on without code") : ""), el("p", { class: "quiet" }, "Or paste a token:"));
    }
    draw(error ? failed(error) : "", ...parts,
      el("div", { class: "actions" }, token, save, !code?.sign_in && skip ? el("button", { class: "plain", on: () => skip() }, "Go on without code") : ""),
      el("p", { class: "quiet" }, "Create one at ", el("a", { href: "https://github.com/settings/personal-access-tokens/new", target: "_blank", rel: "noreferrer" }, "GitHub, fine-grained tokens"),
        ". Choose only the repositories to protect, with Contents and Pull requests set to read and write. It stays in a file on this machine."));
  };
  const choose = () => {
    const search = el("input", { type: "search", placeholder: "Search, or type owner/name", "aria-label": "Search repositories" }), list = el("ul", { class: "repositories" });
    const fill = () => {
      const wanted = search.value.trim().toLowerCase(), found = account.repositories.filter((item) => item.name.toLowerCase().includes(wanted)).slice(0, 30);
      if (!found.length && /^[\w.-]+\/[\w.-]+$/.test(search.value.trim())) found.push({ name: search.value.trim(), branch: "", private: null, language: "" });
      list.replaceChildren(...found.map((item) => el("li", {}, el("span", {}, el("b", {}, item.name), el("span", { class: "quiet" }, [item.private === false ? "public" : item.private ? "private" : "", item.language].filter(Boolean).map((word) => ", " + word).join(""))), (() => {
        const pick = el("button", {}, action);
        pick.addEventListener("click", attempt(() => pick, () => done({ name: item.name, branch: item.branch, private: item.private, homepage: item.homepage, auto: item.private === true })));
        return guard(pick);
      })())));
      if (!found.length) list.replaceChildren(el("li", { class: "quiet" }, "No repository of this name. You can type any as owner/name."));
    };
    search.addEventListener("input", fill);
    const change = el("button", { class: "plain" }, "Use another account");
    change.addEventListener("click", attempt(() => change, async () => { await call("/api/code/token", "DELETE"); account = null; signIn(); }));
    draw(el("div", { class: "actions" }, search, el("span", { class: "quiet" }, `Connected as ${account.who}`), change, skip ? el("button", { class: "plain", on: () => skip() }, "Go on without code") : ""), list);
    fill();
  };
  if (account) return choose();
  if (!code?.token) return signIn();
  draw(el("p", { class: "quiet" }, "Looking for your GitHub account…"));
  try { account = await call("/api/code/repositories", "GET"); choose(); } catch (error) { signIn(error); }
}

// --- the way in ----------------------------------------------------------------------------------
let wizard = null;
function openWizard() {
  wizard = { step: 1, repository: null, seen: null };
  drawWizard();
  $("wizard").hidden = false;
  $("wizard").scrollIntoView({ block: "start" });
}
function closeWizard() { wizard = null; $("wizard").hidden = true; $("wizard").replaceChildren(); }
function drawWizard() {
  const box = $("wizard"), { step, repository } = wizard;
  const part = (index, title, summary, ...content) => el("li", { class: step === index ? "now" : step > index ? "done" : "" }, el("div", { class: "card-head" }, el("h3", {}, title), step > index ? el("span", { class: "quiet" }, summary) : ""), ...(step === index ? content : []));
  const picker = el("div", { class: "picker" });
  const next = (values) => { Object.assign(wizard, values); drawWizard(); };

  const url = el("input", { type: "text", inputMode: "url", placeholder: "https://origin.example.com or http://127.0.0.1:3000", value: wizard.url ?? repository?.homepage ?? "", "aria-label": "Address of the site", autocomplete: "off", spellcheck: false });
  const domain = el("input", { type: "text", placeholder: "shop.example.com", value: wizard.domain ?? "", "aria-label": "Domain your visitors type", autocomplete: "off", spellcheck: false });
  const check = el("button", { class: "primary" }, "Check the site");
  check.addEventListener("click", attempt(() => check, async () => next({ seen: await call("/api/sites/check", "POST", { url: url.value, domain: domain.value }), url: url.value, domain: domain.value, step: 3 })));

  const name = el("input", { type: "text", maxLength: 60, value: wizard.name || wizard.seen?.title || wizard.domain || repository?.name.split("/")[1] || "", "aria-label": "Name", autocomplete: "off" });
  const observe = el("input", { type: "radio", name: "mode", checked: true }), protect = el("input", { type: "radio", name: "mode" });
  const auto = el("input", { type: "checkbox", checked: Boolean(repository?.auto) });
  const finish = el("button", { class: "primary" }, "Protect this site");
  finish.addEventListener("click", attempt(() => finish, async () => {
    finish.textContent = "Starting its gate…";
    try {
      const site = await call("/api/sites", "POST", { url: wizard.url, name: name.value, domain: wizard.domain, mode: protect.checked ? "protect" : "observe", repository: repository?.name ?? "", branch: repository?.branch ?? "", auto: Boolean(repository) && auto.checked });
      sites = (await call("/api/sites", "GET")).sites;
      closeWizard(); renderSwitcher(); renderSites();
      toast(site.problem || `${site.name} is behind Fearless24, on port ${site.port}.`);
      await showGuide(site.id);
    } finally { finish.textContent = "Protect this site"; }
  }));

  box.replaceChildren(el("div", { class: "card-head" }, el("h2", {}, "Protect a site"), sites.length || !latest?.empty ? el("button", { class: "plain", on: closeWizard }, "Cancel") : ""),
    el("ol", { class: "wizard" },
      part(1, "Its code", repository ? repository.name : "Without code", el("p", { class: "quiet" }, "With the repository, attacks are traced to their line and fixed there. Without it, the site is protected from the front only."), picker),
      part(2, "Its address", wizard.seen ? `${wizard.seen.url}${wizard.seen.title ? `, “${wizard.seen.title}”` : ""}` : "", el("div", { class: "fields" },
        el("label", {}, "Where the site runs now", url), el("label", {}, "Domain your visitors type (optional)", domain)), el("div", { class: "actions" }, check, el("button", { class: "plain", on: () => next({ step: 1 }) }, "Back"))),
      part(3, "How to begin", "", wizard.seen && wizard.seen.status >= 400 ? el("p", {}, el("span", { class: "pill warning" }, `The site answers with an error (${wizard.seen.status}). It can be protected all the same.`)) : el("p", {}, el("span", { class: "pill good" }, "The site answers.")),
        el("div", { class: "fields" }, el("label", {}, "Name", name)),
        el("label", { class: "check" }, observe, el("span", {}, "Watch first", el("span", { class: "quiet block" }, "Nothing is stopped. After a few days you see what would have been, then you switch over. Best for a site with real customers."))),
        el("label", { class: "check" }, protect, el("span", {}, "Protect at once", el("span", { class: "quiet block" }, "Requests that are certainly attacks are refused from the first minute. With auto-patch, proven fixes go live by themselves."))),
        repository ? el("label", { class: "check" }, auto, el("span", {}, "Open pull requests by itself", el("span", { class: "quiet block" }, repository.private === true ? "For fixes that passed all tests." : "This repository is public or its state is unknown. A pull request may show the weak place to everybody before it is closed."))) : "",
        el("div", { class: "actions" }, guard(finish), el("button", { class: "plain", on: () => next({ step: 2, name: name.value }) }, "Back")))));
  if (step === 1) githubPicker(picker, { action: "Choose", skip: () => next({ repository: null, step: 2 }), done: async (choice) => next({ repository: choice, step: 2 }) });
  if (step === 2) url.focus();
}

// --- the sites ----------------------------------------------------------------------------------
let shownList = "";
function renderSites() {
  const waiting = sites.reduce((sum, site) => sum + (site.brief.decisions ?? 0), 0);
  $("sites-count").hidden = !waiting;
  $("sites-count").textContent = waiting;
  if (latest?.empty && !sites.length && !wizard) openWizard();
  else if (!wizard) $("wizard").hidden = true;
  guard($("add-site"));
  $("add-site").hidden = Boolean(wizard);
  $("no-sites").hidden = sites.length > 0;
  $("no-sites").textContent = latest?.empty ? "No site yet." : "Only the main site so far.";
  const key = JSON.stringify(sites) + me.role;
  if (key === shownList) return;
  shownList = key;
  $("sites").replaceChildren(...sites.map((site) => {
    const brief = site.brief, state = !site.up ? [site.starting ? "Starting" : "Stopped, starting again", "critical"] : !brief.site_up ? ["The site does not answer", "critical"]
      : brief.mode === "observe" ? ["Watching only", "warning"] : brief.threat !== "calm" ? ["Under attack", "serious"] : ["Protected", "good"];
    const facts = site.up ? [["Health", brief.health], ["Requests", number(brief.requests)], brief.mode === "observe" ? ["Would have stopped", number(brief.would_stop)] : ["Stopped", number(brief.stopped)], ["Added per request", brief.overhead_ms ? `${brief.overhead_ms} ms` : "–"],
      ["Decisions waiting", brief.decisions], ...(brief.repository ? [["Weak places", brief.findings], ["Open pull requests", brief.pull_requests]] : [])] : [];
    return el("li", {}, el("div", { class: "card-head" }, el("h3", {}, site.name), el("span", { class: "pill " + state[1] }, state[0])),
      el("p", { class: "quiet" }, `${site.domain ? site.domain + ", " : ""}port ${site.port}, in front of ${site.url}${brief.repository ? ", code in " + brief.repository : ""}${site.restarts ? `, restarted ${site.restarts} times` : ""}`), site.error ? el("p", { class: "quiet" }, site.error) : "",
      el("dl", { class: "facts" }, ...facts.map(([label, value]) => el("span", {}, el("dt", {}, label), " ", el("dd", {}, value)))),
      el("div", { class: "actions" }, el("button", { on: () => go(site.id, "live") }, "Open"), small("Send visitors here", () => showGuide(site.id)),
        small("Remove", async () => { if (confirm(`Stop protecting ${site.name}? Visitors that arrive on port ${site.port} get no answer any more.`)) { sites = (await call(`/api/sites/${site.id}`, "DELETE")).sites; $("guide").hidden = true; if (place().site === site.id) go("main", "sites"); renderSwitcher(); renderSites(); } }, `Remove ${site.name}`)));
  }));
}
async function showGuide(id) {
  const site = sites.find((item) => item.id === id), guide = await call(`/api/sites/${id}/guide`, "GET");
  const block = (title, text) => el("details", { class: "log" }, el("summary", {}, title), el("pre", { class: "text", tabIndex: 0 }, text));
  $("guide").hidden = false;
  $("guide").replaceChildren(el("div", { class: "card-head" }, el("h2", {}, `Send the visitors of ${site.name} here`), el("button", { class: "plain", on: () => ($("guide").hidden = true) }, "Close")),
    el("p", {}, `The gate of ${site.name} answers on port ${site.port}. Visitors are protected from the moment they arrive there instead of at the site itself.`),
    el("ol", { class: "plain-list" }, el("li", {}, "Let a web server with a certificate hand the domain to this port. Caddy gets the certificate by itself and finds its settings in the file that CADDYFILE names, or in the file Caddyfile in the data folder."),
      el("li", {}, "Point the domain to this machine."), el("li", {}, "Close the old address to everybody but this machine, or attackers go around.")),
    block("Caddy", guide.caddy), block("nginx", guide.nginx), block("DNS", guide.dns));
  $("guide").scrollIntoView({ block: "nearest" });
}
$("add-site").addEventListener("click", () => { openWizard(); $("add-site").hidden = true; });
