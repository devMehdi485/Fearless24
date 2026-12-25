# Project status

Last updated: 25 December 2026. Setup, design and demo script are in the [README](README.md).

**Fearless24 works from end to end.** It detects an attack, moves the attacker to a decoy, proves the hole in a sandbox, writes and tests a patch, and puts it live once a human approves. In the three latest live demos the AI patched all seven holes of the demo shop, and no honest visitor was sent to the decoy.

## What is done

| Part | State |
|---|---|
| Gateway and fast detection (signatures, behaviour, immune memory) | Done, tested |
| Sentinel, Investigator and Surgeon agents | Done, tested, run live |
| Decoy shop with files written by the AI and bait passwords | Done, tested, run live |
| Docker sandbox that judges every patch | Done, tested, run live |
| Human approval and deployment without downtime | Done, tested, run live |
| SOC dashboard and attack simulator (10 scenarios) | Done, run live |
| Reports, patch files and training data as files | Done, tested |
| Redis Streams and Qdrant server | Done, tested; the live demos used the built-in versions |
| Pull requests on GitHub | Written, never tried on a real repository |
| Upload to Adaption | Done. On 25 December 2026 a real account received 30 examples from a live demo, and Adaption read all 30 |

## Live results

Each run is the **Full demo**: seven attacks on real holes, a scan, an attempt to fool the AI, and six honest shoppers at the same time.

| Models | Holes patched by the AI | Honest visitors in the decoy | Duration | Price (estimate) |
|---|---|---|---|---|
| DeepSeek V4 Flash and V4.1 Flash on A2Agent, 3 runs | 7 of 7 each time | 0 | 102, 151 and 193 s | under $0.03 a run |
| NVIDIA Nemotron 3 Nano on OpenRouter, free, 1 run | 6 of 7, the last one by the rule-based fix | 6, before the guard below existed | 161 s | $0 |

- **The guard.** The free model took honest shoppers for attackers. Since then an accusation that comes from the AI alone moves nobody, unless the sandbox proves real damage. This was tested with a fake model that accuses everybody, but not yet live with Nemotron.
- **The latest fix.** Every password shown by the decoy is now watched. After that change only the scan scenario was run live again, not the full demo.

## Tests

138 automated tests, all passing on 24 December 2026.

| File | Tests | What it checks |
|---|---|---|
| `test_detect.py` | 51 | Attacks are caught, honest text is not |
| `test_agents.py` | 46 | Agents, model client, code policy, failures of the provider |
| `test_end_to_end.py` | 20 | The real program is attacked, patched and checked again, without a model |
| `test_sandbox.py` | 15 | Good patches pass, bad ones are refused |
| `test_services.py` | 4 | Redis and Qdrant servers |
| `test_paranoid_model.py` | 2 | A model that accuses everybody harms no honest visitor |

## Still open

1. Try one pull request on a real test repository, or leave this button out of the demo.
2. Let Adaption improve the uploaded examples and use the result. This costs Adaption credits; the SDK can estimate them first.
3. Run the full demo once more on the final version, then record it.
4. Prepare the submission text and the public video (3 minutes at most).
5. Submit on Devpost before 27 December 2026, 12:00 PM Eastern Time.

## Good to know before a demo

- **Start Docker Desktop first.** Without it no patch is written.
- **Let the laptop cool down and plug it in.** After many test runs in a row Windows held its processor at a quarter of its speed, and some sandbox checks took ten times longer.
- **Know which model runs.** The first key set in `.env` decides: A2Agent, then OpenRouter, then Featherless AI. The dashboard shows the provider, and the pitch should name the same one.
- **Mind the free limit.** Nemotron on OpenRouter is free for 50 calls a day, and one demo takes about 33.
- **Redis may refuse to start on Windows.** Windows sometimes reserves port 6379, and then `docker compose up -d` fails with "ports are not available". This happened on 24 December; the Redis and Qdrant tests passed on other ports. The demo does not need these services, and a restart usually changes the reserved ports.
- **Without any key the demo still works.** Rules and rule-based fixes close all seven holes.

## Known limits

The holes it can patch, what an attacker still sees before being caught, and what it takes to protect another app are listed under [Limits](README.md#limits) in the README.
