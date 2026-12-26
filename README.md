# Fearless24

An autonomous immune system for websites. It stands in front of a site day and night, catches attacks, works out what happened, and patches the hole in real time: a fix that passed its tests in the sandbox goes live by itself. One switch in the dashboard makes every fix wait for your approval instead.

| | Your own site, with its repository | Your own site, address only | The included demo shop |
|---|---|---|---|
| What it knows | The traffic and the code | The traffic, whatever the site is written in | The shop's code |
| A fix is | A pull request, tried in containers by attacking the project before and after, then merged | A rule in front of the site, tested on recorded traffic | A patch that goes live without downtime |
| An attacker gets | A block page, or an invented file | The same | A decoy shop with invented customers |

What was proven, what was measured and what nobody can promise is in the [engineering audit](docs/engineering-audit.md).

> The demo shop, NovaShop, is **vulnerable on purpose**. It listens on this machine only (127.0.0.1), and Fearless24 refuses to open it to a network.

## Start the demo

You need Python 3.11+ and Docker Desktop (running).

```powershell
py -3.12 -m venv .venv
```
```powershell
.venv\Scripts\pip install -r requirements.txt
```
```powershell
.venv\Scripts\python run.py
```

| Address | What it is |
|---|---|
| http://127.0.0.1:9000 | SOC dashboard |
| http://127.0.0.1:8080 | The shop, protected by Fearless24 |

Everything works without accounts. To use the full set of services, copy `.env.example` to `.env`:

| Setting | Without it | With it |
|---|---|---|
| `OPENROUTER_API_KEY` | Agents use rules and codemods | Agents use NVIDIA Nemotron 3 Nano on OpenRouter, free up to 50 calls a day |
| `A2AGENT_API_KEY` | | Agents use DeepSeek on A2Agent (prepaid) instead of OpenRouter |
| `FEATHERLESS_API_KEY` | | The same on Featherless AI, if neither of the other keys is set |
| `REDIS_URL` | In-process queue | Redis Streams (`docker compose up -d`) |
| `QDRANT_URL` | Qdrant embedded in the program | Qdrant server (`docker compose up -d`) |
| `GITHUB_REPO`, `GITHUB_TOKEN` | Patch and pull request text as files | Fixes become pull requests |
| `ADAPTION_API_KEY` | Training data as a file | Upload to Adaption |

The dashboard and every report say which engine wrote what, so rule output is never passed off as model output.

## Protect your own site

Try it on a test copy of your site first.

1. Start with `DEMO=0` in `.env`, or keep the demo shop next to your sites. Open the console at http://127.0.0.1:9000.
2. **Sites → Protect a site:**
   1. *Repository.* Sign in to GitHub or paste a token, and choose one. You can also leave it out.
   2. *Address.* Where the site is now. Fearless24 looks at it and says what it found.
   3. *How to begin.* **Observe** lets every visitor through and shows what would have been stopped. **Protect** stops it, and with auto-patch proven fixes go live by themselves.
3. Send visitors to the new address. The console shows what to paste into Caddy, nginx and your DNS.
4. **Code** shows what Fearless24 found in the repository, and what it may do there: run the project in locked containers, download its packages, show a model the lines that need a fix, open pull requests by itself. Each is a switch. Models and package servers are off at first. Opening pull requests by itself is preselected for private repositories only, because on a public one a pull request shows the weak place to everybody.

From then on:

- **Live traffic** passes through the gate. Attacks stop there.
- **The code** is read again whenever somebody pushes, at the latest ten minutes later. Suspicious places are listed with file and line.
- **A live attack** is traced to its line. Fearless24 writes a fix, starts the project twice in containers without a network, attacks both, and compares what honest visitors see. Only then it opens a pull request. A fix that could not be tried becomes a draft and says so.

**Auto-patch or human approval.** The switch at the top of the console decides what happens to a fix that passed its tests:

| | Auto-patch, the default | Human approval |
|---|---|---|
| Demo shop | The new version goes live at once | Waits for **Approve and deploy** |
| Rule in front of a site | In force at once. If fewer than 20 honest requests of that page are known, it is tested again every minute until there are enough | Waits for you |
| Fix in your repository | In protect mode the pull request is merged as soon as the repository's own checks have passed. While you only observe, nothing is merged | You merge it |

Auto-patch merges nothing but what was tested: exactly this fix on exactly this state of the branch. If somebody pushed meanwhile, everything is tested again. If a check fails, if GitHub asks for a review, or if somebody changed the pull request, it stays open and a person is told. What reaches your visitors after the merge depends on how your site is deployed from that branch.

**Start with Observe.** Meanwhile Fearless24 learns how much people usually do on each page and what they write in each field. "Mark as false alarm" lets the same wording pass from then on. "Allow this field for signed-in visitors" is for people who write about code. After about a week, switch to Protect: one attack is refused, a second one within ten minutes locks the visitor out for half an hour. The block page shows a reference. When a customer calls about it, look it up in the console and let them back in.

**On a server** it needs HTTPS in front, accounts and a closed side door: see [docs/deployment.md](docs/deployment.md).

### If your project does not start by itself

Projects with FastAPI, Flask, Django, `npm start`, PHP or a Dockerfile are recognised. For others, or when a database is needed, add a file `fearless24.json`:

```json
{
  "image": "python:3.12-slim",
  "start": "python manage.py migrate && python manage.py runserver 127.0.0.1:8000",
  "port": 8000,
  "env": {"DATABASE_URL": "postgresql://postgres:test@127.0.0.1/app"},
  "services": {"db": {"image": "postgres:17", "env": {"POSTGRES_PASSWORD": "test", "POSTGRES_DB": "app"}, "port": 5432}},
  "requests": [{"method": "GET", "path": "/"}],
  "test": "python -m pytest -q"
}
```

### What happens to your visitors' data

- It stays on the machine that runs Fearless24. No model sees a request of a real site unless you set `MODELS_SEE_TRAFFIC=1`. Even then, e-mail addresses, long numbers, passwords and the visitors' addresses are taken out first.
- Passwords, tokens and card numbers are never stored, except when the field itself carries an attack. Cookies and rare headers are checked but not stored. Of an attack in one of them, only the attack is kept. Of a request without an attack only the last few thousand are remembered, in memory.
- Closed incidents, statistics and logs are deleted after 30 days (`RETENTION_DAYS`).
- Uploading training data and running the attack simulation are locked for a real site.

## How it works

```
visitor ──> Gateway ──────────────> real shop
              │  certain attack, or already caught
              ├───────────────────> decoy shop (invented people, AI-written files)
              │
              └─ copy of each event ─> Redis Streams ─> Sentinel ─> Investigator ─> Surgeon ─> Sandbox ─> live
                                                                       │
                                                        Immune memory (Qdrant)
```

1. **Gateway.** Checks each request, and each message of a live connection, with signatures, rules, immune memory and one-minute behaviour windows. This takes about a millisecond and calls no model. What looks like an attack waits for the sandbox, about a second, and only when it does real damage there the visitor is moved. Answers are checked as well: other people's data and password hashes do not leave.
2. **Sentinel** (answers without reasoning, for speed) scores what the rules find odd but not conclusive.
3. **Investigator** (reasons before it answers) reads the visitor's whole history, builds the kill chain and dismisses false alarms.
4. **Surgeon** replaces the one vulnerable function. If the model fails three times, a rule-based code transformation takes over.
   Each agent can run on its own model, set in `.env`.
5. **Sandbox.** A container with no network and no privileges accepts a patch only if the attack worked before, fails now, its variants fail too, every normal feature still works, and earlier fixes hold.
6. **Auto-patch** puts the fix live. The new version starts next to the old one and takes over without downtime. With the switch on *Human approval* it waits for you first.

### Decisions worth knowing

- **A copy of the traffic cannot block anything.** That is why the quick checks sit in the request path and only the models run beside it.
- **Similarity alone never blocks.** An exact match of a payload's shape does; a merely similar one needs a signature as well.
- **The agents read text written by attackers.** So a model can raise a risk score but not lower it, cannot dismiss conclusive evidence, closes other alerts only when it is at least 75% sure, and its code must pass an allow-list and the sandbox. With human approval a person looks at it as well.
- **A model's word alone moves nobody.** When only the AI finds a request suspicious, the sandbox replays it. The visitor is moved to the decoy only if that text does real damage; otherwise the incident stays under watch for a human.
- **No Docker, no patch.** AI-written code never runs untested on the host.
- **Nobody is isolated without proof.** Where the code is known, the suspicious request is first tried on a copy of the shop. Text that does nothing there passes, even if it looks terrible. On a real site a visitor is only locked out for attacks that are certain, or by a person.
- **The victim is not the attacker.** Another website can make an honest visitor's browser send an attack, with a link or a picture. The attack is refused, the visitor is not locked out.
- **No fix without an attack.** A patch or pull request counts as tested only when the attack worked before it, fails after it, and honest visitors see the same pages.
- **A defect in Fearless24 does not take your site down.** A request it cannot check passes, and the console says so. `FAIL_CLOSED=1` turns that around.
- **The log of decisions is sealed.** Each entry carries a seal over itself and the one before, so a change in the database shows.
- **The strictest rule nobody honest has broken.** If a field only ever held numbers, the rule demands a number. If one customer is called O'Neill, it lets apostrophes through.

## Demo script (about 3 minutes)

1. Open the dashboard. Press **Honest shoppers**: all traffic goes to the real site, including a customer named O'Neill.
2. Press **SQL injection**. The incident opens, the attacker moves to the decoy, and the timeline shows the exploit being proven and patched.
3. Look at **Honeypot**: the attacker is reading invented customers and believes it worked.
4. Open the incident. Show the sandbox checks, the diff, and that the patch went live by itself seconds later. To show the other way, switch to **Human approval** first and press **Approve and deploy**.
5. Press **Same attack, new address**. Immune memory recognises the disguised payload at once, without a model.
6. Press **Fool the AI**. A payload tells the agents to score it 0. It is trapped anyway.
7. Press **Probing and bait**. A password stolen from the decoy gives away the next visitor who uses it.

**Full demo** plays all attacks with honest traffic in the background. **Reset demo** makes the shop vulnerable again.

## Tests

```powershell
.venv\Scripts\python -m pytest
```

They need no key, no model and no internet. With Docker running they take about 20 minutes, because they start the real program, real containers and real attacks. The Redis and Qdrant tests are skipped unless those services are running.

To see everything at once, honest customers, 14 kinds of attack and an AI that works for the attackers:

```powershell
.venv\Scripts\python simulator\stress.py 36 25
```

It compares every answer with the shop's own database, so it does not rely on what Fearless24 says about itself.

## Limits

- **It is one layer, not a replacement for secure code, and not a certificate.** Nobody outside this project has tested it. Before it stands in front of money, it needs an independent penetration test.
- **It misses attacks.** It stopped 73% of 973 basic tests of the OWASP Core Rule Set that were kept unseen while its rules were written, and 62% without the many similar tests for Java. Use it beside an established web application firewall, not in place of one. The figures are in [project_status.md](project_status.md#detection-measured-with-attacks-we-did-not-choose).
- **With auto-patch nobody looks at a fix before it is live.** The tests compare up to 30 honest requests before and after, not every feature of your site. Checks of your own in the repository make this much safer. There is no automatic way back yet. If you undo a merge on GitHub or close a pull request, auto-patch leaves that place to you.
- **A flaw in the logic of a site,** such as a wrong price, looks like normal use. So does a stolen password that is right at the first try.
- **It does not stop floods from many addresses.** That takes a network provider.
- **One process protects one site.** While it restarts, visitors wait a few seconds on Linux, and are refused for about five seconds on Windows. Two processes do not share what they know.
- **The proof before isolation needs the code.** For a site that is known by its address only, nothing can be tried, so Fearless24 waits for certain signs instead.
- **Fixes in your code:** Python is read thoroughly, JavaScript, TypeScript and PHP by pattern, other languages only for secrets. Fixes were proven in containers for Python and PHP. For Node.js they are written, but were not run here. Access checks, listings and password throttling need a model or a person, and stay behind a rule until then.
- **The decoy shop belongs to the demo.** Attackers of your own site get a block page or an invented file.
- **Quarantine goes by address plus browser, or by session.** Two people behind one address with identical browsers are treated as one.
- **Old browsers** that send neither `Sec-Fetch-Site` nor `Referer` cannot be told from a tool.

## Layout

| Path | Content |
|---|---|
| `fearless/door.py`, `gateway.py`, `websocket.py`, `capture.py` | Connections, requests and live messages |
| `fearless/detect.py`, `signatures.py`, `leaks.py` | What looks like an attack, and what an answer must not carry out |
| `fearless/proof.py`, `sandbox.py`, `programs.py`, `sandbox/` | Trying a request or a patch in locked containers |
| `fearless/policy.py`, `accounts.py`, `alerts.py`, `store.py`, `writer.py` | Modes, rules and habits; who may decide; messages; what is kept, and the thread that writes it |
| `fearless/agents.py`, `brain.py`, `llm.py`, `memory.py`, `bus.py` | Agents, their coordination, memory and event stream |
| `fearless/honeypot.py`, `targets.py` | The decoy, and swapping versions without downtime |
| `fearless/fleet.py` | Several sites behind one console |
| `fearless/github.py`, `audit.py`, `repair.py`, `workshop.py`, `guardian.py` | Your repository: reading it, writing fixes, proving them, opening and merging pull requests |
| `fearless/source.py`, `codemods.py` | Patches of the demo shop |
| `dashboard/`, `fearless/console.py` | The console |
| `target_app/`, `simulator/` | Vulnerable shop, attack scenarios and stress run |
| `docs/` | Deployment, engineering audit |
| `data/`, `exports/` | Created at run time: databases; reports and patches |
