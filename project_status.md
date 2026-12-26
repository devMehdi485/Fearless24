# Project status

Last updated: 25 December 2026. Setup, design and demo script are in the [README](README.md).

**The goal:** a commercial platform that protects websites continuously with the help of AI. The hackathon is one stop on the way.

**Where it stands:** Fearless24 protects any website that runs behind it, not only its demo shop. This was tested against a second local site that shares nothing with the demo. It has not yet protected a real site with real visitors, and nobody else has tested it. The next step is a trial in observe mode on a real site, not a bank: see [Still open](#still-open).

## What is done

| Part | State |
|---|---|
| Gateway in front of any site: sessions, uploads, downloads, live streams | Done, tested on a second local site |
| Fast detection (signatures, behaviour, immune memory) | Done, tested |
| Observe and protect mode, rules in front of the site, exceptions, habits | Done, tested on a second local site |
| Accounts with two roles, audit list, block page with reference, summary report | Done, tested |
| Alerts by webhook | Done, tested with a stand-in; never sent to Slack or Discord |
| Deleting old data, hiding passwords, no personal data for models | Done, tested |
| Daily limit for model calls | Done, tested |
| Several sites in one console, live connections (WebSockets), HTTPS, second factor, sealed log | Done, tested |
| Reading a site's repository, tracing attacks to their line, proving fixes in containers | Done, tested for Python and PHP |
| Docker image for a server, behind Caddy or nginx, or as a systemd service | Done, tested with the real programs in containers. Never on a rented server |
| Backup while it runs, and restore into an empty folder | Done, tested: the program was killed and came back from the copy with its account, rules, learned attacks and sealed log |
| Sentinel, Investigator and Surgeon agents | Done, tested, run live |
| Decoy shop with files written by the AI and bait passwords | Done, tested, run live |
| Docker sandbox that judges every patch | Done, tested, run live |
| Auto-patch: a fix that passed the sandbox goes live by itself. One switch in the dashboard asks for human approval instead | Done, tested with the demo shop. For repositories tested with a stand-in for GitHub |
| Deployment without downtime | Done, tested, run live |
| SOC dashboard and attack simulator (15 scenarios) | Done, run live |
| Reports, patch files and training data as files | Done, tested |
| Redis Streams and Qdrant server | Done, tested; the live demos used the built-in versions |
| Pull requests on GitHub, merged by auto-patch | Done, tested with a stand-in, never tried on a real repository |
| Upload to Adaption | Done. On 25 December 2026 a real account received 30 examples from a live demo, and Adaption read all 30 |

## What was wrong and is fixed

The review for real sites found defects that the demo never showed:

- **Good customers taken for thieves.** A signed-in customer who looked at five products in a minute was treated like somebody reading other people's orders. Pages that strangers can read no longer count.
- **Mixed-up visitors.** The gateway remembered session cookies, so one visitor could end up signed in as another.
- **Stored passwords.** Passwords in forms, in nested JSON or with an apostrophe were kept in the logs.
- **One request could stall everybody.** A 40 KB request took six seconds to check. Now 1 MB is checked beside the other visitors.
- **Ways around the checks.** Padding of 8,000 letters, very deep JSON and very long comments hid an attack.
- **Many missed and many false alarms.** Of 33 difficult attacks 21 were stopped, and 12 of 49 difficult honest texts were stopped too. Now all 57 attacks and none of the 77 honest texts in `tests/texts.py` are. The texts were chosen by us and used for tuning, so real traffic will be worse than that. Of 4,255 paragraphs of technical documentation, which were not written for this test, two are stopped by mistake.

- **Hundreds of extra fields hid an attack.** From the 301st value on, rules that need the start of a value did not work. Values that are checked together now each keep their own start and end.
- **An overloaded sandbox let attacks pass.** What could not be tried because Docker started nothing went to the shop, and a staff code left it. It is held back now.
- **A hanging disk stopped the whole site.** Records were written where visitors were answered, so everybody waited for the disk, once for 20 seconds in a run of three hours. A thread of its own writes now.
- **Visitors with cookies in other scripts were locked out.** A cookie holding Chinese or Japanese text turned every page into an error 500. Headers now reach the site as they were sent.

## Detection, measured with attacks we did not choose

On 25 December 2026 the regression tests of the [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) (commit `f6d2825`) were sent to the gateway over a local connection, without a model and without its memory. The first result was weak: 10% stopped. The detection was then rebuilt.

The tests were split in two halves by chance. The new rules were written with one half. **The table shows the other half**, which nobody looked at until the rules were finished.

| Attacks at the rule set's basic level, unseen half | Tests | Stopped before | Stopped now | Now only noticed or reported |
|---|---|---|---|---|
| Java | 288 | 12 (4%) | 288 (100%) | 0 |
| Shell commands | 217 | 8 (4%) | 122 (56%) | 33 |
| SQL injection | 149 | 47 (32%) | 98 (66%) | 19 |
| PHP | 138 | 14 (10%) | 100 (72%) | 3 |
| Cross-site scripting | 86 | 16 (19%) | 58 (67%) | 15 |
| Server-side requests, templates, Node.js | 65 | 8 (12%) | 33 (51%) | 11 |
| Local files | 22 | 4 (18%) | 15 (68%) | 0 |
| Remote files | 8 | 0 | 0 | 0 |
| **Total** | **973** | **109 (11%)** | **714 (73%)** | **81** |

- **How to read it.** Each test checks one rule of that rule set, and many hold only a fragment such as `DATABASE(`. Of 60 unseen tests drawn at random, we judged 20 to be complete attacks before looking at the results: 7 were stopped before and 14 now, 5 more are noticed or reported, 1 is missed.
- **Seen and unseen.** On the half used for writing the rules 85% are stopped. The gap to 73% is what the rules learned by heart. The unseen half still comes from the same authors and covers the same subjects, so other attacks may get through more often.
- **Java flatters the total.** Many of its tests differ only in the name of a class. Without Java 62% of the unseen half are stopped (14% before).
- **At all levels** of the rule set, including tests meant for very strict sites, 54% of the unseen half are stopped (11% before).
- **Cookies and rare headers** were not checked at all. Of 135 unseen attacks sent there, 122 are now stopped.
- **It is no comparison.** The rule set is written to pass its own tests. Its tests of answers and web shells are not in the table.
- **Still missing.** Links to a file on a stranger's site, since honest forms hold links too. Session tricks. SQL conditions such as `'x'!='y`, scripts that begin inside a script of the page, and commands from outside our list. Protocol errors are left to the web server.

**False alarms.** Two sets of about 10,200 honest texts each: manuals that explain shell, SQL and Python, messages in many languages, file names, cookies, headers and random passwords. Manuals are the hardest case, as they contain real commands.

| Unseen set | Before | Now |
|---|---|---|
| Honest visitors stopped | 32 | 21 |
| Incidents opened for nothing | 36 | 5 |

All 21 come from manuals. The messages of ordinary customers, the cookies and the passwords stopped nobody. The first count was 26 and 7. Three mistakes it showed were then corrected: "Sleep (8 hours)", a line from a server log, and pictures of WordPress sites.

## Speed

Measured with `python measure/speed.py` on the development laptop, whose processor Windows held at 801 of 2904 MHz, in front of a very small and fast site, so that only Fearless24 counts:

| | Without Fearless24 | With it |
|---|---|---|
| One request at a time, median | 0.24 ms | 2.48 ms |
| 20 visitors without a pause, requests per second | 12,136 | 467 |

Fearless24 adds **2.2 ms** to a request. The first run of this test reached only 263 requests per second: the library's connection pool looked at every open connection for every request. `fearless/lanes.py` replaced it.

While six hostile requests of 1 MB were being checked, other visitors waited 41 ms in the median and 164 ms at worst. Checking one request with the headers and cookies of a real browser takes about 0.7 ms. It was 0.2 ms before the detection was rebuilt.

## Three hours without a pause

On 25 December 2026 the Docker image ran for three hours with 97,281 honest requests and 10,741 attacks from our own collection, and the process of the site was killed five times.

- **No attack got through.** Two honest requests failed, in two of the minutes with a kill.
- **Waiting.** After a kill somebody waited up to 4.3 seconds. In all other minutes nobody waited longer than 0.22 seconds, although the disk hung for 160 seconds in total.
- **Memory** grew from 128 to 155 MB and had not settled at the end. A longer run has to show where it stops.

## Live results

Each run is the **Full demo**: attacks on every hole of the shop (seven at first, twelve now), a scan, an attempt to fool the AI, and six honest shoppers at the same time.

| Models | Holes patched by the AI | Honest visitors in the decoy | Duration | Price (estimate) |
|---|---|---|---|---|
| DeepSeek V4 Flash and V4.1 Flash on A2Agent, 4 runs | 7 of 7 each time | 0 | 102, 144, 151 and 193 s | under $0.03 a run |
| The same models, twelve holes, 1 run | 12 of 12 | 0 | 168 s, all fixes ready after 65 s | $0.026 |
| The same models, twelve holes, 1 run stopped by its spending limit | 12 of 12 written and verified, 10 of them live | 0 | 80 s until all were ready | $0.02 |
| NVIDIA Nemotron 3 Nano on OpenRouter, free, 1 run | 6 of 7, the last one by the rule-based fix | 6, before the guard below existed | 161 s | $0 |

- **The guard.** The free model took honest shoppers for attackers. Since then an accusation that comes from the AI alone moves nobody, unless the sandbox proves real damage. This was tested with a fake model that accuses everybody, but not yet live with Nemotron.
- **The latest run** was on 25 December 2026 with the final code and the twelve holes the shop has now: 47 model calls, 79,588 tokens, 168 seconds with every approval. The AI wrote all twelve fixes and wrote the two for guessed and stolen passwords again each time the sign-in had changed under them. All twelve attacks were then replayed in the sandbox against the code it had put live, and every hole is closed.
- **Where the model struggled.** Twice it used up its tokens on reasoning about guessed passwords. The Surgeon then asked again without reasoning, and that fix passed.
- **The run before it** was stopped by its own spending limit of $0.02 when two fixes were live. The program was started again from the saved data without any model. Eight more fixes of the AI went live as they were, the rules wrote the last two again, and every hole was closed as well.
- **What an earlier run showed.** The AI wrote that attackers had probably received real data, although the decoy had answered them with invented data. It is now told who answered each request, and in the latest run its reports say so correctly.

## Tests

567 automated tests, see the [engineering audit](docs/engineering-audit.md#tests). It also holds the stress run with 14 kinds of attack at once, and what was not proven.

## Still open

**For the product**

1. A few weeks in observe mode in front of a real site, with its owner's consent, and every false alarm counted.
2. A penetration test by somebody independent.
3. A rented server with a public domain.
4. A first real pull request.
5. A run of a night or longer, for the memory.
6. Node.js fixes that are run, not only checked as text. Python and PHP were run.
7. An automatic way back when a fix that passed its tests does harm later. Today a person has to undo it.

The [engineering audit](docs/engineering-audit.md#before-it-stands-in-front-of-a-bank) says what a bank needs beyond that. Also open: billing, terms, a data processing agreement and a decision about where visitors' data may be processed.

**For the hackathon**

1. Try one pull request on a real test repository, or leave this button out of the demo.
2. Let Adaption improve the uploaded examples and use the result. This costs Adaption credits; the SDK can estimate them first.
3. Record the full demo. The AI's summaries no longer speak of a real leak, as the latest run showed.
4. Prepare the submission text and the public video (3 minutes at most).
5. Submit on Devpost before 27 December 2026, 12:00 PM Eastern Time.

## Good to know before a demo

- **Start Docker Desktop first.** Without it no patch is written.
- **Let the laptop cool down and plug it in.** After many test runs in a row Windows held its processor at a quarter of its speed, and some sandbox checks took ten times longer.
- **Know which model runs.** The first key set in `.env` decides: A2Agent, then OpenRouter, then Featherless AI. The dashboard shows the provider, and the pitch should name the same one.
- **Mind the free limit.** Nemotron on OpenRouter is free for 50 calls a day, and one demo takes about 33.
- **Redis may refuse to start on Windows.** Windows sometimes reserves port 6379, and then `docker compose up -d` fails with "ports are not available". This happened on 24 December; the Redis and Qdrant tests passed on other ports. The demo does not need these services, and a restart usually changes the reserved ports.
- **Without any key the demo still works.** Rules and rule-based fixes close all twelve holes.

## Known limits

The holes it can patch, what an attacker still sees before being caught, and what it takes to protect another app are listed under [Limits](README.md#limits) in the README.
