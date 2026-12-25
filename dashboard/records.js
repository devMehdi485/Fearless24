"use strict";
// Accounts with their second factor, and the way of the training examples through Adaption.

async function loadAccount() {
  const { accounts } = await call("/api/audit", "GET").catch(() => ({ accounts: [] })), box = $("account"), parts = [el("div", { class: "card-head" }, el("h2", {}, "Accounts"))];
  if (!me.needed) {
    parts.push(el("p", { class: "quiet" }, "There are no accounts, so this console is open on this computer only. Create one to reach it from elsewhere:"), el("pre", { class: "text" }, "python run.py add-user NAME"));
    return box.replaceChildren(...parts);
  }
  if (me.second_factor_missing) parts.push(el("p", {}, el("span", { class: "pill warning" }, "This console asks for a second factor. Set yours up to go on.")));
  const list = el("table");
  if (accounts?.length && place().site === "main") { table(list, ["Name", "May", "Second factor"], accounts.map((item) => [item.name, item.role === "admin" ? "decide" : "look", item.second_factor ? "On" : "Off"])); parts.push(el("div", { class: "scroll short" }, list)); }
  const steps = el("div", { class: "second-factor" });
  if (me.second_factor) {
    const code = el("input", { type: "text", autocomplete: "one-time-code", inputMode: "numeric", maxLength: 20 }), end = el("button", {}, "Turn off my second factor");
    end.addEventListener("click", attempt(() => end, async () => { await call("/api/second-factor/end", "POST", { code: code.value }); toast("Your second factor is off."); await refreshMe(); }));
    steps.append(el("div", { class: "actions" }, el("label", { class: "inline" }, "Code ", code), end));
  } else {
    const begin = el("button", { class: "primary" }, "Set up my second factor");
    begin.addEventListener("click", attempt(() => begin, async () => {
      const { secret, link } = await call("/api/second-factor/begin"), code = el("input", { type: "text", autocomplete: "one-time-code", inputMode: "numeric", maxLength: 10 }), confirmed = el("button", { class: "primary" }, "Confirm");
      confirmed.addEventListener("click", attempt(() => confirmed, async () => {
        const { spare } = await call("/api/second-factor/confirm", "POST", { code: code.value });
        const back = el("button", { class: "primary", on: () => { me.needed = true; location.reload(); } }, "I have kept them. Sign in again");
        steps.replaceChildren(el("p", {}, "Your second factor is on. Keep these spare codes where you keep your papers. Each works once, and they are not shown again."), el("pre", { class: "text" }, spare.join("\n")), back);
      }));
      steps.replaceChildren(el("p", {}, "Add this key to your authenticator app, then type the six digits it shows."), el("pre", { class: "text" }, secret.match(/.{1,4}/g).join(" ")),
        el("div", { class: "actions" }, el("a", { class: "button", href: link.startsWith("otpauth://") ? link : "" }, "Open in an app on this device"), el("label", { class: "inline" }, "Six digits ", code), confirmed));
      code.focus();
    }));
    steps.append(el("div", { class: "actions" }, begin));
  }
  box.replaceChildren(...parts, steps);
}
async function refreshMe() { me = await call("/api/session", "GET"); await loadAccount(); }

// --- training data ------------------------------------------------------------------------
let training = {}, trainingBusy = "";
function renderTraining(data = training) {
  training = data ?? {};
  const { exported, dataset_id, price, result_id, result, check } = training, real = remote(), key = Boolean(latest?.adaption);
  const run = (action, words, body) => {
    const button = el("button", {}, trainingBusy === action ? "Working…" : words);
    button.disabled = Boolean(trainingBusy);
    button.addEventListener("click", async () => {
      trainingBusy = action;
      renderTraining();
      try { training = await call(`/api/dataset/${action}`, "POST", body); } catch (error) { toast(error.message); } finally { trainingBusy = ""; renderTraining(); }
    });
    return guard(button);
  };
  const asking = (question, button) => { button.addEventListener("click", (event) => { if (!confirm(question)) event.stopImmediatePropagation(); }, { capture: true }); return button; };
  const closed = (button, why) => { button.disabled = true; button.title = why; return button; };
  const steps = [["Collect", exported ? `${plural(exported.examples, "example")}: ${exported.attacks} attacks, ${exported.honest} honest. In ${exported.file}` : "Captured attacks and honest requests become labelled examples. Names, addresses and secrets are taken out.", Boolean(exported), run("export", exported ? "Collect again" : "Collect examples")]];
  if (real) steps.push(["Adaption", "These examples hold what your visitors wrote, so they stay on this machine.", false, ""]);
  else {
    const upload = asking(`Send ${exported ? plural(exported.examples, "example") : "the examples"} to your Adaption account?`, run("upload", dataset_id ? "Send again" : "Send to Adaption"));
    steps.push(["Send", dataset_id ? `Dataset ${dataset_id}. ` + (training.rows === null ? "Adaption is still reading it." : `Adaption read ${plural(training.rows, "example")}.`) : key ? "Goes to your own Adaption account." : "Needs ADAPTION_API_KEY in .env.", Boolean(dataset_id), !exported ? closed(upload, "Collect the examples first") : key ? upload : closed(upload, "Set ADAPTION_API_KEY in .env first")]);
    const buttons = [run("estimate", price ? "Ask again" : "Ask for the price")];
    if (price && !result_id) buttons.push(asking(`This spends about ${price.credits} Adaption credits of your account. Start?`, run("improve", `Improve for ${price.credits} credits`, { credits: price.credits })));
    if (result_id && !result?.done) buttons.splice(0, 1, run("follow", "How far is it?"));
    if (!dataset_id) buttons.forEach((button) => closed(button, "Send the examples first"));
    steps.push(["Improve", result?.done ? `Done. ${plural(result.rows, "row")} fetched to sentinel-improved.jsonl.` : result_id ? `Running at Adaption${result?.percent != null ? `, ${result.percent}%` : ""}.` : price ? `About ${price.credits} credits and ${price.minutes} minutes.` : "Adaption cleans and extends the examples. Asking for the price is free, improving costs credits.", Boolean(result?.done), result?.done ? "" : el("div", { class: "actions" }, ...buttons)]);
  }
  const examined = run("check", check ? "Test again" : "Test the gate with them");
  steps.push(["Test", check ? `${check.recognised} of ${check.attacks} attacks recognised, ${check.false_alarms} of ${check.honest} honest requests stopped.${check.unread ? ` ${check.unread} rows could not be read.` : ""}` : "Plays the newest examples against this gate and lists what it misses.", Boolean(check), exported ? examined : closed(examined, "Collect the examples first")]);
  $("training").replaceChildren(el("div", { class: "card-head" }, el("h2", {}, "Training data for the Sentinel"), el("span", { class: "quiet" }, real ? "" : "With Adaption")),
    el("ol", { class: "stages" }, ...steps.map(([name, note, done, button]) => el("li", { class: done ? "done" : "" }, el("b", {}, name), el("span", { class: "quiet" }, note), button))),
    ...(check?.missed.length ? [el("details", { class: "log" }, el("summary", {}, `${plural(check.missed.length, "attack")} the gate does not recognise by itself`), el("pre", { class: "text", tabIndex: 0 }, check.missed.map((item) => `${item.attack_type}: ${item.request}`).join("\n")))] : []));
}
