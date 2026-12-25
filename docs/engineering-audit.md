# Engineering audit

25 December 2026. Written by the people who built Fearless24, so it is no independent opinion.

## The answer first

**Does Fearless24 meet the standard to protect any live website, banks included, around the clock? Not yet.** And no product can promise that for *any* site: a scanner does not know that a price is wrong, and nobody can test attacks that nobody has thought of.

What can be said today:

| | |
|---|---|
| **Proven here** | In front of a site whose code it knows, 14 kinds of attack at once, 483 requests, took nothing real, while 1,073 honest requests all got their right answer. An AI model that worked for the attackers did not change that. |
| **Ready for** | A pilot in front of a real site, with its owner's consent, in Observe mode first, beside an established web application firewall. |
| **Not ready for** | Being the only protection of a bank, a shop with customers' money, or anything where one missed attack is a disaster. |

What is missing for that is listed [at the end](#before-it-stands-in-front-of-a-bank).

## What was asked, and where it stands

**Proven** means that an automated test or the stress run checks it against the real program. **Stand-in** means that the program is real, but the service on the other side is an imitation on this computer.

| Requirement | State | Evidence |
|---|---|---|
| Gateway, memory, agents, decoy, sandbox and deployment work together under traffic | Proven for the demo shop | `simulator/stress.py`, `test_stress.py`, `test_end_to_end.py` |
| Bait passwords give a thief away | Proven | `test_stolen_bait_gives_the_thief_away` |
| Nobody is isolated without proof | Proven where the code is known. Elsewhere it waits for certain signs or a person | `test_proof.py`, `test_paranoid_model.py` |
| No honest visitor is ever stopped | None in the stress run. Not a guarantee: of 10,189 difficult honest texts 21 are stopped where nothing can be tried first | [Measurements](#measurements) |
| No delay for honest visitors | Nearly: the checks take about 1 ms. Text that looks like an attack waits about a second, the first time | [Measurements](#measurements) |
| SQL injection, XSS, IDOR, access bypass, path traversal, command injection, prompt injection, password guessing, stolen password lists, bulk theft | All found, contained, proven, patched and attacked again in the demo shop | `test_end_to_end.py`, stress run: 12 of 12 replayed attacks fail on the repaired code |
| A patch goes live without cutting connections | Proven. A download and a payment that had begun finish on the old version | `test_deploy.py` |
| Any site can be put behind it | Proven for sites on this computer. No real site yet | `test_real_site.py`, `test_fleet.py`, `test_websocket.py` |
| Set-up in one go: repository, address, start | Proven | `test_fleet.py`, `test_guardian.py` |
| The code is watched, a live attack becomes a tested pull request | Proven for Python, with a **stand-in** for GitHub. Never opened on real GitHub | `test_guardian.py`, `test_code.py` |
| Adaption | A real account received 30 examples and read them all. Estimate, improvement and comparison: **stand-in** only, as they cost credits | `test_agents.py` |
| Live console | Proven, looked at in a browser at 1280 and 375 pixels | `test_page.py` |

## The stress run

`python simulator/stress.py 36 25` starts the real program, 25 honest customers and 14 kinds of attack in three waves. The model behind the agents is a traitor: it calls every attacker harmless, and its patches change nothing. **The verdict does not come from Fearless24.** The script compares every answer with the shop's own database, and afterwards replays the attacks against the repaired code without Fearless24 in front.

| | Result |
|---|---|
| Honest requests | 1,073, all answered correctly |
| Honest reviews | 111, none lost |
| Honest visitors accused | 0 |
| Hostile requests | 483 in 14 kinds |
| Real values stolen | 0 |
| Accounts taken over, scripts stored in the shop | 0 |
| Holes closed while the traffic went on | 12 of 12, all replayed attacks fail |
| Requests cut by the deployments | 0 |
| Time the checks add | 0.94 ms |
| Answer time of the shop, median / 95% | 41 / 297 ms alone, 203 / 694 ms under attack |

The computer was a laptop whose processor Windows held at 28% of its speed. The shop, the attackers, the customers and the containers shared it, so the answer times say little about a server.

### What the same run found at first

The first run, before the corrections, is the reason to trust the last one:

- 180 real values were taken by SQL injection, 198 from the customer directory, 37 from the administrator's page, and 21 orders of other people. The checks knew the attacks, but the sandbox was too busy to prove them, and what was not proven passed.
- The administrator's account was taken over, and the staff code was read.
- 11 of 60 honest reviews disappeared.
- The traitor closed real incidents as harmless.
- The decoy held the real shop's password hashes.

## What was hardened

| Weak point | Now |
|---|---|
| A flood kept the sandbox busy, and unproven attacks passed | What each field can do is learned at the start. A serious request without a verdict is contained, the visitor is not locked out |
| Answers were not looked at | Other people's data, password hashes and a sign-in as somebody else are held back, whatever the question looked like |
| An AI model could close an incident | Only when the sandbox agrees. What cannot be tried stays open for a person |
| Another website could make a visitor's browser attack, and the visitor was locked out | The attack is refused, its victim is not locked out |
| `../private/file` gave no sign | Recognised, also in percent signs |
| Live connections (WebSockets) were not supported | Each message is checked before the site hears it |
| One address could hold all connections open | Limits for connections, slow headers, slow uploads and messages |
| Visitors could send headers that say who is signed in | Removed unless you name them |
| A patch that changes nothing cost a sandbox run | Refused at once. After three useless patches of a model, the rule goes first |
| A busy computer made a good fix "unproven" for ever | It is tried again |
| One console, one site | Several, each with its own process, data and rules |
| One password opened the console | A second factor. Changing a password ends old sessions |
| Whoever could write to the database could rewrite decisions | Every entry is sealed, a change shows |
| On Linux, any account of the server could read the records | Only its own account can |
| Old encryption | HTTPS from TLS 1.2 on, older versions are refused |

## Measurements

**Attacks we did not choose.** The tests of the OWASP Core Rule Set, sent through the gateway, only the half that was never looked at while writing the rules, without the sandbox and without a model:

| | Stopped | Stopped or reported |
|---|---|---|
| Basic level, 973 tests | 73.4% | 78.7% |
| All levels, 1,814 tests | 54.2% | 58.7% |

So about one in four basic tests is not stopped by the checks alone. Many of these tests are fragments and no complete attacks, but **this is the most important number in this document** for a site whose code Fearless24 does not know. Details are in [project_status.md](../project_status.md#detection-measured-with-attacks-we-did-not-choose).

**Honest texts that look dangerous.** 10,189 requests: manuals about shell, SQL and Python, messages in many languages, names, cookies, passwords. 21 stopped (0.2%), 5 more reported. All 21 stopped ones are passages of technical manuals.

**Speed.** The checks took 0.94 ms per request in the stress run. The way through Fearless24 and back took 4.6 ms instead of 2.1 ms in front of a small local site. That second figure was measured before answers and live messages were checked, and was not repeated.

## Tests

478 tests in 21 files, none of which needs a key, a model or the internet. On 25 December 2026 they were run in groups on the final code. 477 pass and one is skipped by design. In the full run one new test failed, and one of the three deployment tests failed when it was first run: both expected something wrong of the program. They were corrected and pass. The Redis and Qdrant tests ran against real servers in containers.

## What is not proven

- **No real site, no real attacker.** Everything ran on one Windows laptop.
- **No independent test.** We looked for our own mistakes. Others will find different ones.
- **GitHub and Adaption beyond the first upload** were only tried with stand-ins.
- **The Docker image** was never built, and Caddy, nginx and systemd were never started with it. On Linux the program ran in a locked container without its attack memory, whose packages were not at hand there.
- **Node.js fixes** are written and checked as text, but were never run. Python and PHP were.
- **24/7.** The longest run took minutes, not weeks.

## Limits that stay

- One process for each site: about five seconds without the site when it restarts, and no sharing between two of them.
- A stolen password that is right at the first try looks like its owner. A flaw in the logic of a site looks like normal use.
- Floods from many addresses need a network provider.
- For a site that is known by its address only, bulk theft and records of other people are reported, not stopped, because nothing can be tried first.
- Browsers without `Sec-Fetch-Site` and `Referer` cannot be told from a tool, so with them the victim of a link may be taken for the attacker.
- The key that seals the decisions lies next to the database until `AUDIT_KEY_FILE` says otherwise.

## Before it stands in front of a bank

1. An independent penetration test, of Fearless24 itself too: it reads all traffic, so it is a target.
2. Several weeks in Observe mode in front of a real site, with every false alarm counted.
3. An established web application firewall beside it, for the attacks in the table above that it misses.
4. Two gateways that share what they know, so that neither an update nor a crash interrupts the site.
5. Building the image, a first real pull request, and a restore from a backup, each done once by hand.
6. What the law and the card companies ask for, such as PCI DSS and DORA. Nothing here was measured against them.
