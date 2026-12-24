# Fearless24

An autonomous immune system for web apps. It catches an attack, moves the attacker into a decoy without telling them, proves the hole in a sandbox, writes a patch, tests it, and hands you a verified fix to approve.

> The included shop, NovaShop, is **vulnerable on purpose**. Everything listens on this machine only (127.0.0.1). Do not expose it to a network.

## Start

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

1. **Gateway.** Checks each request with signatures, immune memory and one-minute behaviour windows. This takes about a millisecond and calls no model. Attacks it is certain about never reach the real shop. Everything else passes, and the agents look at a copy afterwards.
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

`tests/test_end_to_end.py` starts the real program, attacks it, approves every patch and checks that the holes are closed and the shop still works. `tests/test_paranoid_model.py` does the same with a model that accuses everybody, and checks that no honest visitor is moved. The Redis and Qdrant tests are skipped unless those services are running.

## Limits

- **Detection of data theft and IDOR needs evidence.** The first few records an attacker reads are real. The pages after that are not.
- **A first attack the rules only find odd still reaches the shop.** The models judge it afterwards and stop the next one.
- **Quarantine goes by address plus browser, or by session.** Two people behind one address with identical browsers are treated as one.
- **Patches cover five kinds of holes:** SQL injection, XSS, IDOR, missing login throttling and unrestricted listings. Path traversal, command injection and probing are trapped but not patched.
- **The sandbox replays attacks against a FastAPI app with NovaShop's structure.** Protecting another app means giving it a seed file and a list of normal-behaviour checks like the two in `target_app/`.

## Layout

| Path | Content |
|---|---|
| `fearless/gateway.py`, `detect.py` | Fast path |
| `fearless/agents.py`, `brain.py`, `llm.py` | Agents and their coordination |
| `fearless/memory.py`, `bus.py`, `honeypot.py` | Memory, event stream, decoy |
| `fearless/source.py`, `codemods.py`, `sandbox.py` | Finding, changing and testing code |
| `sandbox/` | The judge that runs inside the container |
| `dashboard/`, `fearless/console.py` | SOC interface |
| `target_app/`, `simulator/` | Vulnerable shop and attack scenarios |
| `data/`, `exports/` | Created at run time: databases; reports and patches |
