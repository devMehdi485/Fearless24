# Fearless24

An autonomous immune system for websites. It stands in front of a site day and night, catches attacks, works out what happened, and hands you a tested fix to approve.

It works in two ways:

| | Your own site | The included demo shop |
|---|---|---|
| What it knows | Nothing but the traffic, whatever the site is written in | The shop's code |
| A fix is | A rule in front of the site, tested on recorded traffic | A patch of the code, tested in a sandbox |
| An attacker gets | A block page, or an invented file | A decoy shop with invented customers |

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
| `GITHUB_REPO`, `GITHUB_TOKEN` | Patch and pull request text as files | One click opens the pull request |
| `ADAPTION_API_KEY` | Training data as a file | Upload to Adaption |

The dashboard and every report say which engine wrote what, so rule output is never passed off as model output.

## Protect your own site

Try it on a test copy of your site first.

1. Copy `.env.example` to `.env` and set where the site is:
   ```ini
   PROTECT_URL=http://127.0.0.1:3000
   SITE_NAME=My site
   ```
2. Start it with `python run.py` and open your site through http://127.0.0.1:8080.
3. **Watch first.** A new site starts in **Observe** mode: every visitor reaches it, and the console at http://127.0.0.1:9000 shows what would have been stopped. Meanwhile Fearless24 learns how much people usually do on each page and what they write in each field. Leave it like this until the false alarms are dealt with, for a week for example.
4. **Deal with false alarms.** "Mark as false alarm" lets the same wording pass from then on. "Allow this field for signed-in visitors" is for people who write about code.
5. **Approve rules.** A rule closes one hole on one page. You only see it after it stopped the recorded attack and its disguises and let the recorded honest requests through.
6. Switch to **Protect**. One attack is refused, a second one within ten minutes locks the visitor out for half an hour. The block page shows a reference. When a customer calls about it, look the reference up in the console and let them back in.

### Put it on a server

- **HTTPS** is the job of a proxy in front, such as Caddy, nginx or a load balancer. List its address in `TRUSTED_PROXIES`, otherwise all visitors look like one. The console warns you about this.
- **Close the side door.** The site itself should accept connections from Fearless24 only, or attackers go around it.
- **Accounts.** `python run.py add-user NAME` creates one, `--viewer` makes one that can look but not decide. Without an account the console only opens on the same computer.
- **Docker.** Set `PROTECT_URL` in `.env`, then:
  ```powershell
  docker compose run --rm fearless24 python run.py add-user NAME
  ```
  ```powershell
  docker compose up -d --build fearless24
  ```
- **Alerts.** `ALERT_WEBHOOK` sends a short message to Slack, Discord or your own address when an attack is certain, a rule waits for you, or the site is down.

All settings are explained in `.env.example`.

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
              └─ copy of each event ─> Redis Streams ─> Sentinel ─> Investigator ─> Surgeon ─> Sandbox ─> you
                                                                       │
                                                        Immune memory (Qdrant)
```

1. **Gateway.** Checks each request with signatures, approved rules, immune memory and one-minute behaviour windows. This takes about a millisecond and calls no model. Attacks it is certain about never reach the real shop. Everything else passes, and the agents look at a copy afterwards.
2. **Sentinel** (answers without reasoning, for speed) scores what the rules find odd but not conclusive.
3. **Investigator** (reasons before it answers) reads the visitor's whole history, builds the kill chain and dismisses false alarms.
4. **Surgeon** replaces the one vulnerable function. If the model fails three times, a rule-based code transformation takes over.
   Each agent can run on its own model, set in `.env`.
5. **Sandbox.** A container with no network and no privileges accepts a patch only if the attack worked before, fails now, its variants fail too, every normal feature still works, and earlier fixes hold.
6. **You** approve. The new version starts next to the old one and takes over without downtime.

### Decisions worth knowing

- **A copy of the traffic cannot block anything.** That is why the quick checks sit in the request path and only the models run beside it.
- **Similarity alone never blocks.** An exact match of a payload's shape does; a merely similar one needs a signature as well.
- **The agents read text written by attackers.** So a model can raise a risk score but not lower it, cannot dismiss conclusive evidence, closes other alerts only when it is at least 75% sure, and its code must pass an allow-list, the sandbox and a human.
- **A model's word alone moves nobody.** When only the AI finds a request suspicious, the sandbox replays it. The visitor is moved to the decoy only if that text does real damage; otherwise the incident stays under watch for a human.
- **No Docker, no patch.** AI-written code never runs untested on the host.
- **On a real site, likely is not enough.** A visitor is only locked out for attacks that are certain, or by a person. A rule never comes into force by itself.
- **A defect in Fearless24 does not take your site down.** A request it cannot check passes, and the console says so.
- **The strictest rule nobody honest has broken.** If a field only ever held numbers, the rule demands a number. If one customer is called O'Neill, it lets apostrophes through.

## Demo script (about 3 minutes)

1. Open the dashboard. Press **Honest shoppers**: all traffic goes to the real site, including a customer named O'Neill.
2. Press **SQL injection**. The incident opens, the attacker moves to the decoy, and the timeline shows the exploit being proven and patched.
3. Look at **Honeypot**: the attacker is reading invented customers and believes it worked.
4. Open the incident. Show the sandbox checks and the diff, then **Approve and deploy**.
5. Press **Same attack, new address**. Immune memory recognises the disguised payload at once, without a model.
6. Press **Fool the AI**. A payload tells the agents to score it 0. It is trapped anyway.
7. Press **Probing and bait**. A password stolen from the decoy gives away the next visitor who uses it.

**Full demo** plays all attacks with honest traffic in the background. **Reset demo** makes the shop vulnerable again.

## Tests

```powershell
.venv\Scripts\python -m pytest
```

`tests/test_real_site.py` puts Fearless24 in front of a second, completely different site and plays a customer's first days. `tests/test_end_to_end.py` attacks the demo shop, approves every patch and checks that the holes are closed and the shop still works. `tests/test_paranoid_model.py` does the same with a model that accuses everybody, and checks that no honest visitor is moved. The Redis and Qdrant tests are skipped unless those services are running.

## Limits

- **It is one layer, not a replacement for secure code.** Signatures and rules stop known kinds of attacks. A flaw in the logic of a site, such as a wrong price, looks like normal use.
- **One Fearless24 protects one site**, in one process. For several sites, run several.
- **WebSockets are not supported.** Let the proxy in front send them straight to the site.
- **It misses many attacks.** It stopped 73% of 973 basic tests of the OWASP Core Rule Set that were kept unseen while its rules were written, and 62% without the many similar tests for Java. Use it beside an established web application firewall, not in place of one. The figures are in [project_status.md](project_status.md#detection-measured-with-attacks-we-did-not-choose).
- **It does not stop floods from many addresses.** That takes a network provider.
- **The checks of a very long request run beside the others, not for free.** While requests of 1 MB are checked, other visitors wait a little longer.
- **Detection of data theft and IDOR needs evidence.** The first few records an attacker reads are real. The pages after that are not.
- **A first attack the rules only find odd still reaches the shop.** The models judge it afterwards and stop the next one.
- **Quarantine goes by address plus browser, or by session.** Two people behind one address with identical browsers are treated as one.
- **Patches cover five kinds of holes:** SQL injection, XSS, IDOR, missing login throttling and unrestricted listings. Path traversal, command injection and probing are trapped but not patched.
- **Code patches are for the demo shop.** The sandbox replays attacks against a FastAPI app with NovaShop's structure. Patching another app's code means giving it a seed file and a list of normal-behaviour checks like the two in `target_app/`. Any other site gets rules.

## Layout

| Path | Content |
|---|---|
| `fearless/gateway.py`, `capture.py`, `detect.py`, `signatures.py` | Fast path. `signatures.py` lists what attacks look like |
| `fearless/policy.py` | Observe and protect mode, rules, exceptions, habits of a site |
| `fearless/accounts.py`, `alerts.py`, `store.py` | Who may decide, messages, what is kept and for how long |
| `fearless/agents.py`, `brain.py`, `llm.py` | Agents and their coordination |
| `fearless/memory.py`, `bus.py`, `honeypot.py` | Memory, event stream, decoy |
| `fearless/source.py`, `codemods.py`, `sandbox.py` | Finding, changing and testing code |
| `sandbox/` | The judge that runs inside the container |
| `dashboard/`, `fearless/console.py` | SOC interface |
| `target_app/`, `simulator/` | Vulnerable shop and attack scenarios |
| `Dockerfile`, `docker-compose.yml` | Fearless24 on a server, optional services |
| `data/`, `exports/` | Created at run time: databases; reports and patches |
