"""Forensic exports: incident report, patch file, pull request text, raw evidence."""
import json
import time

import httpx

from . import config, source
from .agents import NAMES
from .honeypot import TECHNIQUES


def _when(at):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(at))


def _fence(text):
    """A code fence longer than any run of backticks in the attacker's text."""
    ticks = "```"
    while ticks in text:
        ticks += "`"
    return f"{ticks}\n{text}\n{ticks}"


def _cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ").replace("<", "&lt;")


def report(incident):
    verdict, patch = incident.get("verdict"), incident.get("patch")
    lines = [
        f"# {incident['id']}: {incident['title']}", "",
        f"- **Status:** {incident['status'].replace('_', ' ')}",
        f"- **Opened:** {_when(incident['opened_at'])}",
        f"- **Target:** `{incident['method']} {incident['route']}`",
        f"- **Risk score:** {incident['score']}/100",
        f"- **Technique:** {TECHNIQUES.get(incident['attack_type'], 'not classified')}",
        f"- **Requests:** {incident['count']} from {', '.join(sorted({actor['ip'] for actor in incident['actors']}))}", "",
    ]
    if verdict:
        lines += ["## Assessment", "", _cell(verdict["summary"]), "",
                  f"Verdict: {verdict['verdict']}, {verdict['confidence']}% confident. Written by: {verdict['engine']}.", ""]
        if verdict["kill_chain"]:
            lines += ["## Kill chain", "", "| Stage | Evidence |", "|---|---|"]
            lines += [f"| {_cell(step['stage'])} | {_cell(step['evidence'])} |" for step in verdict["kill_chain"]] + [""]
    lines += ["## Captured request", "", _fence(json.dumps(incident["requests"][-1], indent=2, ensure_ascii=False)), ""]
    if patch:
        rule = patch.get("kind") == "rule"
        lines += ["## Rule in front of the site" if rule else "## Patch", "", _cell(patch["explanation"]), "", f"Written by: {patch['engine']}, attempt {patch['attempts']}.", "",
                  f"| {'Test' if rule else 'Sandbox check'} | Result | Detail |", "|---|---|---|"]
        lines += [f"| {_cell(step['name'])} | {'pass' if step['ok'] else 'FAIL'} | {_cell(step['detail'])} |" for step in patch["steps"]]
        lines += ["", _fence(patch["diff"]), ""]
    lines += ["## Timeline", "", "| Time | Who | What |", "|---|---|---|"]
    lines += [f"| {_when(item['at'])} | {_cell(item['agent'])} | {_cell(item['note'])} |" for item in incident["timeline"]]
    return "\n".join(lines) + "\n"


def pull_request(incident):
    patch = incident["patch"]
    title = f"Fix {NAMES[incident['attack_type']]} in {incident['method']} {incident['route']}"
    body = "\n".join([
        f"Closes a hole that was attacked on {_when(incident['opened_at'])} ({incident['id']}).", "",
        f"**Problem:** {_cell(patch['damage'])}", "", f"**Fix:** {_cell(patch['explanation'])}", "", "**Verified in an isolated sandbox:**",
        *[f"- [{'x' if step['ok'] else ' '}] {_cell(step['name'])}" for step in patch["steps"]], "",
        f"Patch written by: {patch['engine']}. Please review before merging.",
    ])
    return title, body


def export(incident):
    folder = config.EXPORTS / incident["id"]
    folder.mkdir(parents=True, exist_ok=True)
    files = {"report.md": report(incident), "evidence.json": json.dumps(
        {key: incident[key] for key in ("id", "attack_type", "actors", "signals", "requests", "timeline")}, indent=2, ensure_ascii=False)}
    if (incident.get("patch") or {}).get("kind") == "rule":
        files["rule.json"] = incident["patch"]["diff"] + "\n"
    elif incident.get("patch"):
        title, body = pull_request(incident)
        files |= {"fix.patch": incident["patch"]["diff"], "pull-request.md": f"# {title}\n\n{body}\n"}
    for name, text in files.items():
        (folder / name).write_text(text, encoding="utf-8", newline="\n")
    return folder


def summary(store, policy, days):
    """What happened on the site in the last days, for people who do not use the console."""
    since = time.time() - days * 86400
    rows, incidents = store.statistics(days), [item for item in store.incidents.values() if item["opened_at"] >= since]
    kinds = {}
    for row in rows:
        total = kinds.setdefault(row["attack_type"], [0, 0])
        total[0] += row["requests"]
        total[1] += row["stopped"]
    fixed = sorted(item["updated_at"] - item["opened_at"] for item in incidents if item["status"] in ("patched", "shielded"))
    count = lambda *statuses: sum(item["status"] in statuses for item in incidents)
    lines = [
        f"# {_cell(config.SITE_NAME)}: the last {days} days", "", f"Written on {_when(time.time())}. Mode today: {policy.mode}.", "",
        f"- **Requests checked:** {sum(total[0] for total in kinds.values())}", f"- **Requests stopped:** {sum(total[1] for total in kinds.values())}",
        f"- **Incidents:** {len(incidents)}, of which {count('patched', 'shielded')} fixed, {count('dismissed')} false alarms and "
        f"{count('patch_ready', 'needs_attention', 'watching')} waiting for a person",
    ]
    if fixed:
        lines.append(f"- **Time from attack to approved fix:** {max(1, round(fixed[len(fixed) // 2] / 60))} minutes in the median")
    attacks = sorted(((kind, *total) for kind, total in kinds.items() if kind), key=lambda row: -row[1])
    lines += ["", "## Attacks", "", *(["| Kind | Requests | Stopped |", "|---|---|---|", *(f"| {NAMES.get(kind, kind)} | {seen} | {stopped} |" for kind, seen, stopped in attacks)]
                                      if attacks else ["No attack was seen."])]
    if any(seen > stopped for _, seen, stopped in attacks):
        lines += ["", "An attack that was not stopped reached the site: in observe mode, or because it was only recognised afterwards."]
    lines += ["", "## Rules in force", "", *([f"- {rule['id']}: {_cell(rule['title'])}. Used {rule['hits']} times." for rule in policy.rules if rule["on"]] or ["None."])]
    return "\n".join(lines) + "\n"


class PullRequestError(Exception):
    pass


async def open_pull_request(incident, transport=None):
    """Creates a branch with the patched file and opens a pull request. Never merges."""
    if not (config.GITHUB_REPO and config.GITHUB_TOKEN):
        raise PullRequestError("Set GITHUB_REPO and GITHUB_TOKEN in .env first")
    import base64

    title, body = pull_request(incident)
    branch = f"fearless24/{incident['id'].lower()}-{int(time.time())}"
    headers = {"Authorization": f"Bearer {config.GITHUB_TOKEN}", "Accept": "application/vnd.github+json"}
    async with httpx.AsyncClient(base_url=f"https://api.github.com/repos/{config.GITHUB_REPO}/", headers=headers, timeout=20, transport=transport) as http:

        async def call(method, path, **options):
            reply = await http.request(method, path, **options)
            if reply.status_code >= 300:
                raise PullRequestError(f"GitHub answered {reply.status_code} to {method} {path}: {reply.text[:200]}")
            return reply.json()

        base = await call("GET", f"git/ref/heads/{config.GITHUB_BASE}")
        current = await call("GET", f"contents/{config.GITHUB_FILE}", params={"ref": config.GITHUB_BASE})
        # Applied to the file as it is in the repository, so only this fix ends up in the request.
        patch, theirs = incident["patch"], base64.b64decode(current["content"]).decode()
        try:
            patched = source.splice(theirs, patch["handler"], patch["imports"], patch["helpers"], patch["function"])
        except source.PatchRejected as error:
            raise PullRequestError(f"The patch does not fit the file on GitHub: {error}") from error
        content = base64.b64encode(patched.encode()).decode()
        await call("POST", "git/refs", json={"ref": f"refs/heads/{branch}", "sha": base["object"]["sha"]})
        await call("PUT", f"contents/{config.GITHUB_FILE}", json={"message": title, "content": content, "sha": current["sha"], "branch": branch})
        opened = await call("POST", "pulls", json={"title": title, "body": body, "head": branch, "base": config.GITHUB_BASE})
    return opened["html_url"]
