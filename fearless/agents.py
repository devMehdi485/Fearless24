"""Layer 2: the three agents.

Each one works with a model when a key is configured and falls back to
rules when it is not, or when the model fails. Every result carries an "engine" label,
so the dashboard and reports always say which of the two produced it.

Models read text written by attackers. Three limits hold whatever that text says:
  - a model can raise a risk score, never lower one
  - a model cannot dismiss evidence that was certain enough to trap the visitor
  - a model's patch must pass the code policy, the sandbox and a human
"""
import asyncio
import logging
import re

from . import codemods, config, sandbox, source
from .llm import LLMError, ThoughtTooLong, UNTRUSTED_NOTICE, parse_json, quote_untrusted

log = logging.getLogger("fearless.agents")

ATTACK_TYPES = ["sqli", "xss", "idor", "brute_force", "exfiltration", "path_traversal", "command_injection", "auth_bypass", "credential_stuffing", "recon",
                "prompt_injection", "nosqli", "ssrf", "xxe", "other"]
NAMES = {
    "sqli": "SQL injection", "xss": "Cross-site scripting", "idor": "Access to other people's records (IDOR)",
    "brute_force": "Password guessing", "credential_stuffing": "Stolen password lists (credential stuffing)", "auth_bypass": "Getting around the access check", "exfiltration": "Bulk data theft", "path_traversal": "Path traversal",
    "command_injection": "Command injection", "recon": "Probing for weak spots", "honeytoken": "Use of stolen decoy data",
    "prompt_injection": "Manipulation of the AI agents", "nosqli": "NoSQL injection", "ssrf": "Request forgery through the server",
    "xxe": "XML entity injection", "other": "Suspicious request",
}


def _int(value, default=0):
    try:
        return max(0, min(100, int(float(value))))
    except (TypeError, ValueError):
        return default


class Sentinel:
    """Fast triage of requests the rules find odd but not conclusive."""

    SYSTEM = (
        "You are Sentinel, the triage agent of a web security team. You rate one HTTP request to a public website. "
        + UNTRUSTED_NOTICE +
        " Honest customers write apostrophes, symbols and odd sentences; only rate a request high when it would do something "
        "harmful in SQL, HTML, a shell, a file path, or to another customer's data. "
        'Answer with JSON only: {"score": 0-100, "attack_type": "' + "|".join(ATTACK_TYPES) + '|none", "reason": "one short sentence"}'
    )

    def __init__(self, llm):
        self.llm = llm
        self.seen = {}  # shape of request -> assessment, so a flood costs one call
        self.asking = {}  # shape of request -> set once the model has answered; the rest of the flood waits for it

    async def assess(self, event, shape):
        rule_score = event["score"]
        top = event["signals"][0] if event["signals"] else None
        fallback = {"score": rule_score, "attack_type": top["attack_type"] if top else "none",
                    "reason": top["reason"] if top else "nothing unusual", "engine": "rules"}
        others = self.asking.get(shape)
        if others:
            await others.wait()
        if shape in self.seen:
            cached = self.seen[shape]
            return {**cached, "score": max(cached["score"], rule_score)}
        if others or not self.llm.enabled:
            return fallback
        self.asking[shape] = asyncio.Event()
        try:
            return await self._ask(event, shape, rule_score, fallback)
        finally:
            self.asking.pop(shape).set()

    async def _ask(self, event, shape, rule_score, fallback):
        request = {key: event["request"].get(key) for key in ("method", "path", "query", "form", "json", "text", "headers")}
        user = f"Request:\n{quote_untrusted(request)}\nRule findings: {[signal['reason'] for signal in event['signals']] or 'none'}"
        try:
            answer = parse_json(await self.llm.chat("sentinel", config.SENTINEL_MODEL, config.SENTINEL_UNITS,
                                                    self.SYSTEM, user, max_tokens=200, timeout=20, think=False))
        except LLMError as error:
            log.info("Sentinel falls back to rules: %s", error)
            return fallback
        kind = answer.get("attack_type")
        result = {
            "score": max(rule_score, _int(answer.get("score"))),
            "attack_type": kind if kind in ATTACK_TYPES else fallback["attack_type"],
            "reason": str(answer.get("reason", ""))[:300], "engine": config.SENTINEL_MODEL,
        }
        if len(self.seen) > 1000:
            self.seen.clear()
        self.seen[shape] = result
        return result


class Investigator:
    """Correlates one visitor's actions into a kill chain and rules out false alarms."""

    SYSTEM = (
        "You are Investigator, the senior analyst of a web security team. You decide whether an alert is a real attack, using "
        "the visitor's whole history. " + UNTRUSTED_NOTICE +
        " Say benign only when an ordinary customer would plausibly do all of this. Each step of the history says who answered it. "
        "Only the real site can have shown real data. A decoy answers with status 200 and invented data, so never write that an "
        "attack it answered succeeded or exposed anything. Answer with JSON only: "
        '{"verdict": "malicious|benign|uncertain", "confidence": 0-100, "summary": "two or three plain sentences for a report", '
        '"kill_chain": [{"stage": "Reconnaissance|Weaponization|Exploitation|Credential access|Collection|Exfiltration", '
        '"evidence": "what was seen"}]}'
    )
    STAGES = {"recon": "Reconnaissance", "brute_force": "Credential access", "credential_stuffing": "Credential access", "idor": "Collection", "exfiltration": "Exfiltration",
              "honeytoken": "Credential access"}

    def __init__(self, llm):
        self.llm = llm

    async def investigate(self, incident, history, sightings):
        """`history` lists the visitors' recent requests, `sightings` other addresses with the same browser fingerprint."""
        fallback = self._by_rules(incident, history, sightings)
        if not self.llm.enabled:
            return fallback
        user = (
            f"Alert: {NAMES.get(incident['attack_type'], incident['attack_type'])}, risk score {incident['score']}/100.\n"
            f"Findings: {[signal['reason'] for signal in incident['signals']]}\n"
            f"Other addresses using the same browser fingerprint: {len(sightings)}\n"
            f"Visitor history, oldest first:\n{quote_untrusted(history[-40:])}"
        )
        try:
            answer = parse_json(await self.llm.chat("investigator", config.INVESTIGATOR_MODEL, config.INVESTIGATOR_UNITS,
                                                    self.SYSTEM, user, max_tokens=5000, timeout=180))
        except LLMError as error:
            log.info("Investigator falls back to rules: %s", error)
            return {**fallback, "note": f"The model was not available: {error}"}
        verdict = answer.get("verdict")
        chain = [
            {"stage": str(step.get("stage", ""))[:40], "evidence": str(step.get("evidence", ""))[:300]}
            for step in (answer.get("kill_chain") or []) if isinstance(step, dict)
        ]
        return {
            "verdict": verdict if verdict in ("malicious", "benign", "uncertain") else "uncertain",
            "confidence": _int(answer.get("confidence"), 50), "summary": str(answer.get("summary", ""))[:1200] or fallback["summary"],
            "kill_chain": chain[:8] or fallback["kill_chain"], "engine": config.INVESTIGATOR_MODEL,
        }

    def _by_rules(self, incident, history, sightings):
        kinds, chain = [], []
        for step in history:
            kind = step.get("finding")
            if kind and kind not in kinds:
                kinds.append(kind)
                chain.append({"stage": self.STAGES.get(kind, "Exploitation"),
                              "evidence": f"{NAMES.get(kind, kind)} on {step['method']} {step['path']}"[:300]})
        repeated = sum(1 for step in history if step.get("finding") == incident["attack_type"])
        confidence = min(99, incident["score"] + 5 * (len(kinds) - 1) + 3 * (repeated - 1) + (5 if sightings else 0))
        if (incident.get("proof") or {}).get("verdict") == "proven":
            confidence = max(confidence, 98)
        malicious = confidence >= 70
        reasons = "; ".join(dict.fromkeys(signal["reason"] for signal in incident["signals"]))
        summary = (
            f"{len(incident['actors'])} visitor{'s' * (len(incident['actors']) != 1)} sent {incident['count']} suspicious "
            f"request{'s' * (incident['count'] != 1)} to {incident['method']} "
            f"{incident['route']}. Evidence: {reasons}. "
            + ("The pattern does not fit an ordinary customer." if malicious else "The evidence is too thin to act on; the visitor stays under watch.")
        )
        return {"verdict": "malicious" if malicious else "uncertain", "confidence": max(0, confidence), "summary": summary,
                "kill_chain": chain, "engine": "rules"}


class Surgeon:
    """Writes a patch, has it judged in the sandbox, and learns from each refusal."""

    ATTEMPTS = 3
    PATIENCE = 3  # fixes in a row that a rule had to save, after which the rule goes first
    SYSTEM = (
        "You are Surgeon, a security engineer who fixes one vulnerable Python function in a FastAPI app. " + UNTRUSTED_NOTICE +
        "\nRules:\n"
        "- Fix the root cause: bound SQL parameters, output escaping, ownership or role checks, throttling. No keyword filters.\n"
        "- Keep the route, function name, parameters and normal behaviour exactly as they are.\n"
        "- Change as little as possible and keep the existing style.\n"
        "- You may import only from: " + ", ".join(sorted(source.ALLOWED_IMPORTS)) + ".\n"
        "- Helpers may only be functions and constants.\n"
        "Answer in exactly this form, with no code fences:\n"
        "<explanation>one or two plain sentences</explanation>\n<imports>new import lines, or empty</imports>\n"
        "<helpers>new module-level code, or empty</helpers>\n<function>the complete corrected function, decorators included</function>"
    )
    GUIDANCE = {
        "sqli": "Attacker text reaches the SQL statement.",
        "xss": "Stored or submitted text reaches the HTML page unescaped.",
        "idor": "Any signed-in user can read another user's record. Answer 404 for records of others; the admin role may read all.",
        "brute_force": "Sign-in accepts unlimited guesses. Refuse with HTTP 429 after 5 failed attempts per account within 60 seconds, "
                       "counted in process memory. Two typos followed by the right password must still work.",
        "exfiltration": "Any signed-in user can list all customers. Only the admin role may; others get 403. Cap the page size.",
        "credential_stuffing": "Sign-in accepts a list of stolen accounts from one address. The gateway in front names the visitor in the X-Forwarded-For "
                               "header: add the parameter x_forwarded_for: str = Header(default=\"\") and answer HTTP 429 after 15 failed attempts from one address "
                               "within 60 seconds, counted in process memory. An empty header is not limited. Keep every existing throttle.",
        "path_traversal": "Attacker text becomes part of a file path. Accept only a plain file name without any slash, and answer 404 otherwise.",
        "command_injection": "Attacker text becomes part of a shell command. Pass it through shlex.quote together with the text it is joined to, and take the quotes around it away.",
        "prompt_injection": "The visitor's text is pasted into the instructions of a language model, which then obeys it. Pass it as the separate data argument of the model call.",
        "auth_bypass": "The access check believes what the request claims about its sender. Decide by the signed-in user alone and keep the parameter unused.",
    }

    def __init__(self, llm):
        self.llm = llm
        self.let_down = 0

    @staticmethod
    def parse(text):
        parts = {}
        for name in ("explanation", "imports", "helpers", "function"):
            match = re.search(rf"<{name}>(.*?)</{name}>", text, re.S)
            value = match.group(1).strip("\n") if match else ""
            parts[name] = re.sub(r"^```\w*\n?|\n?```\s*$", "", value.strip()) if "```" in value else value.strip()
        if not parts["function"]:
            raise source.PatchRejected("the answer held no complete <function>...</function> section")
        return parts

    async def _ask(self, code, handler, incident, damage, refusals, think):
        context = code.split("\n@app.", 1)[0]
        user = (
            f"Vulnerability: {NAMES[incident['attack_type']]}. {self.GUIDANCE[incident['attack_type']]}\n"
            f"Proven in a sandbox: {damage}\n"
            f"Captured attack:\n{quote_untrusted(incident['requests'][-2:])}\n"
            f"Shared code of the module, for reference:\n{context}\n\nThe vulnerable function:\n{handler.source}"
        )
        if refusals:
            user += "\nEarlier attempts were refused. Avoid repeating them:\n" + "\n".join(f"- {reason}" for reason in refusals)
        return self.parse(await self.llm.chat("surgeon", config.SURGEON_MODEL, config.SURGEON_UNITS, self.SYSTEM, user,
                                              max_tokens=5000 if think else 2000, timeout=120,
                                              temperature=0.1 + 0.2 * len(refusals), think=think))

    async def operate(self, code, incident, plan, regressions, progress):
        """Returns {"status": "ready" | "not_vulnerable" | "failed" | "unverified", ...}."""
        handler = source.handler_named(code, plan["handler"])
        case = plan["case"]
        try:
            progress("Replaying the attack against the current code in the sandbox")
            probe = await sandbox.reproduce(code, case)
        except sandbox.SandboxUnavailable as error:
            return {"status": "unverified", "reason": f"No patch was written, because it could not be tested safely: {error}"}
        if probe.get("reproduced") is None:
            return {"status": "failed", "reason": "The attack could not be replayed: " + probe["reason"]}
        if not probe["reproduced"]:
            return {"status": "not_vulnerable", "reason": "The replayed attack and its variants have no effect on the current code."}
        damage = probe["reason"]
        progress(f"Exploit confirmed: {damage}")

        refusals, engines, number, model_down = [], ["model"] * self.ATTEMPTS * self.llm.enabled + ["codemod"], 0, False
        if self.let_down >= self.PATIENCE:  # this model's patches keep failing, and every test of one leaves the hole open for longer
            engines = engines[::-1]
        think = bool(config.SURGEON_THINKS)
        for kind in engines:
            if kind == "model" and model_down:  # the client has already retried
                continue
            number += 1
            engine = config.SURGEON_MODEL if kind == "model" else "codemod"
            try:
                if kind == "model":
                    progress(f"Writing patch, attempt {number} ({engine})")
                    proposal = await self._ask(code, handler, incident, damage, refusals, think)
                else:
                    progress("Applying a rule-based fix (codemod)")
                    proposal = codemods.propose(incident["attack_type"], handler.source)
                source.check_policy(proposal["imports"], proposal["helpers"], proposal["function"], handler.source)
                patched = source.splice(code, handler.name, proposal["imports"], proposal["helpers"], proposal["function"])
            except LLMError as error:
                if think and isinstance(error, ThoughtTooLong):
                    progress(f"{error}. Asking again without reasoning.")
                    think = False
                    continue
                progress(f"The model was not available: {error}")
                model_down = True
                continue
            except (source.PatchRejected, codemods.NoFix) as error:
                refusals.append(str(error))
                progress(f"Patch refused by the code policy: {error}")
                continue
            progress("Testing the patch in the sandbox")
            try:
                verdict = await sandbox.verify(code, patched, case, regressions)
            except sandbox.SandboxUnavailable as error:
                return {"status": "unverified", "reason": str(error)}
            if verdict["passed"]:
                self.let_down = 0 if kind == "model" else self.let_down + bool(refusals)
                return {"status": "ready", "engine": engine, "attempts": number, "damage": damage, "steps": verdict["steps"],
                        "handler": handler.name, "base_function": handler.source, "patched_source": patched,
                        "diff": source.unified_diff(code, patched), **proposal}
            refusals.append(verdict["reason"])
            progress(f"Patch refused by the sandbox: {verdict['reason']}")
        return {"status": "failed", "damage": damage, "reason": "No candidate passed. Last refusal: " + (refusals[-1] if refusals else "none written")}
