"""What people decided about this site: the mode, the rules in force, the exceptions, and what is usual here.

A rule is a patch in front of the site. It closes one hole on one page without touching the
site's code, so it works for any site. Like a code patch it is proven before a human sees it:
it must stop the captured attack and disguised variants of it, and it is replayed against the
honest requests of this site.
"""
import math
import re
import secrets
import time
from urllib.parse import quote

from . import config
from .capture import route_shape
from .detect import Signal, inspect, skeleton, values_of

MODES = ("observe", "protect")
FIELDS = ("query", "json", "form")  # parts of a request with named fields
ENOUGH = 20  # honest examples needed before anything is concluded from them
# What honest visitors were seen to write in a field, from strict to loose. None of these can carry an injection.
# The number says how many examples it takes: after twenty searches without an apostrophe, O'Neill may still come.
SHAPES = [
    ("a number", r"-?\d{1,18}", ENOUGH),
    ("one word of letters, digits, dots, dashes and @", r"[\w.@+-]{0,200}", 100),
    ("words without quotes, brackets or other code characters", r"[\w\s.,@+:!?€$%/°-]{0,500}", 300),
]
# From how weak a sign on a rule refuses a field, from strict to loose.
SIGNS = [(config.REVIEW_AT, "at the first sign of this attack"), (35, "at a clear sign of this attack"), (config.INVESTIGATE_AT, "when it probably carries this attack")]
SIGN_INS = ("brute_force", "credential_stuffing")
MEASURES = {**dict.fromkeys(SIGN_INS, "failed sign-ins"), "idor": "records", "exfiltration": "kilobytes"}


class Habits:
    """What honest visitors usually do here: how much in a minute, page by page, and what they write in which field.

    Of the texts only counts are kept, never the texts."""

    PAGES, SAMPLES, FIELDS = 300, 100, 500

    def __init__(self, saved=None):
        self.peaks, self.fields = (saved or {}).get("peaks", {}), (saved or {}).get("fields", {})
        self.changed = False

    @staticmethod
    def _field(method, path, where, name):
        return f"{method} {route_shape(path)} {where} {name.split('#')[0]}"

    def see(self, request, signals=()):
        """Counts, for each field of an honest request, which of the SHAPES its value fits and which weak signs it gave."""
        for where, name, value in values_of(request):
            key = self._field(request["method"], request["path"], where, name)
            if where not in FIELDS or not isinstance(value, str) or value in ("", "[redacted]") or (key not in self.fields and len(self.fields) >= self.FIELDS):
                continue
            field = self.fields.setdefault(key, {"seen": 0, "fits": [0] * len(SHAPES), "signs": {}})
            field["seen"] += 1
            for index, (_, shape, _) in enumerate(SHAPES):
                field["fits"][index] += re.fullmatch(shape, value) is not None
            for signal in signals:
                if (signal["where"], signal["name"]) == (where, name):
                    field["signs"][signal["attack_type"]] = max(signal["score"], field["signs"].get(signal["attack_type"], 0))
            self.changed = True

    def field(self, method, path, where, name, attack_type):
        """What a rule for this field may ask for without stopping anybody seen so far: shapes, signs, and from how many examples."""
        field = self.fields.get(self._field(method, path, where, name), {"seen": 0, "fits": [0] * len(SHAPES), "signs": {}})
        shapes = [(label, shape) for (label, shape, needed), fits in zip(SHAPES, field["fits"]) if fits == field["seen"] >= needed]
        return shapes, [(least, words) for least, words in SIGNS if field["signs"].get(attack_type, 0) < least], field["seen"]

    def learn(self, kind, route, peak):
        key = f"{kind} {route_shape(route)}"
        if key not in self.peaks and len(self.peaks) >= self.PAGES:
            return
        self.peaks[key] = [*self.peaks.get(key, []), peak][-self.SAMPLES:]
        self.changed = True

    def usual(self, kind, route):
        """What 19 of 20 visitors stay below, so that a single attacker during the learning phase changes nothing."""
        seen = sorted(self.peaks.get(f"{kind} {route_shape(route)}", ()))
        amount = seen[math.ceil(len(seen) * 0.95) - 1] if len(seen) >= ENOUGH else 0
        return amount // 1000 if kind == "kilobytes" else amount


def variants(value):
    """The same attack in disguise, to see whether a rule only knows the captured wording."""
    return {"upper case": value.upper(), "comments for spaces": value.replace(" ", "/**/"), "percent encoding": quote(value),
            "double encoding": quote(quote(value)), "padding": "x " * 5000 + value}


class Policy:
    def __init__(self, store):
        self.store = store
        mode = store.get("mode", config.START_MODE)
        self.mode = mode if mode in MODES else "observe"
        self.autopilot = bool(store.get("autopilot", config.AUTOPILOT))
        self.rules = store.get("rules", [])
        self.habits = Habits(store.get("habits"))
        self.saved_hits = sum(rule["hits"] for rule in self.rules)

    @property
    def observing(self):
        return self.mode == "observe"

    def switch(self, mode, who):
        if mode not in MODES:
            raise ValueError("The mode is observe or protect")
        self.mode = mode
        self.store.put("mode", mode)
        self.store.audit(who, f"switched to {mode} mode")

    def steer(self, alone, who):
        """Whether a proven fix goes live by itself or waits for a person."""
        self.autopilot = bool(alone)
        self.store.put("autopilot", self.autopilot)
        self.store.audit(who, "switched the autopilot on: proven fixes go live by themselves" if alone else "switched the autopilot off: every fix waits for a person")

    def learn(self, kind, route, peak):
        """Called with the busiest minute of a visitor. While protecting, only what stayed inside the limits counts."""
        if self.observing or peak < config.ODD.get(kind, math.inf) * (1000 if kind == "kilobytes" else 1):
            self.habits.learn(kind, route, peak)

    def tick(self):
        if self.habits.changed:
            self.habits.changed = False
            self.store.put("habits", {"peaks": self.habits.peaks, "fields": self.habits.fields})
        if sum(rule["hits"] for rule in self.rules) != self.saved_hits:
            self._save()

    # --- applying ---------------------------------------------------------------------
    def _on(self, kind, captured, only_here=True):
        for rule in self.rules:
            if rule["kind"] == kind and rule["on"] and (
                    not only_here or (rule["method"], rule["route"]) == (captured["method"], route_shape(captured["path"]))):
                yield rule

    def heed(self, captured, signals):
        """Takes out what a human declared harmless, on the page where it was declared."""
        for rule in self._on("exception", captured):
            if rule["signed_in"] and not captured["authenticated"]:
                continue
            left = [signal for signal in signals if not (
                signal.attack_type == rule["attack_type"] and (signal.where, signal.name) == (rule["where"], rule["name"])
                and (rule["shape"] is None or skeleton(signal.value) == rule["shape"]))]
            if len(left) < len(signals):
                rule["hits"] += 1
            signals = left
        return signals

    @staticmethod
    def breaks(rule, captured, signals):
        """The value that violates a field rule, or None."""
        for where, name, value in values_of(captured):
            if (where, name.split("#")[0]) != (rule["where"], rule["name"]) or not isinstance(value, str):
                continue
            if rule["allow"] and value and not re.fullmatch(rule["allow"], value):
                return value
            if any(signal.attack_type == rule["attack_type"] and signal.score >= rule["least"]
                   and (signal.where, signal.name.split("#")[0]) == (where, rule["name"]) for signal in signals):
                return value
        return None

    def broken(self, captured, signals):
        """The approved rule this request violates, as a signal, or None."""
        for rule in self._on("field", captured):
            value = self.breaks(rule, captured, signals)
            if value is not None:
                rule["hits"] += 1
                return Signal(rule["attack_type"], 90, f"breaks {rule['id']}: {rule['title']}", rule["where"], rule["name"], value[:2000])
        return None

    def limit(self, kind, captured):
        """The approved limit per minute for this page, or None."""
        kinds = SIGN_INS if kind in SIGN_INS else (kind,)
        return min((rule for rule in self._on("limit", captured) if rule["attack_type"] in kinds), key=lambda rule: rule["most"], default=None)

    # --- writing rules ------------------------------------------------------------------
    def _rule(self, **fields):
        return {"id": "RULE-" + secrets.token_hex(3).upper(), "on": True, "hits": 0, "created_at": time.time(), **fields}

    def _honest(self, incident, history):
        actors = {(actor["ip"], actor["client"]) for actor in incident["actors"]}
        return [event for event in history if event["route"] == "app" and event["score"] < config.INVESTIGATE_AT and not event.get("would_stop")
                and (event["ip"], event["client"]) not in actors
                and (event["request"]["method"], route_shape(event["request"]["path"])) == (incident["method"], route_shape(incident["path"]))]

    def propose(self, incident, history):
        """Writes and tests a rule for an incident. Returns it with its test results, or the reason there is none."""
        honest = self._honest(incident, history)
        common = {"attack_type": incident["attack_type"], "incident": incident["id"], "method": incident["method"], "route": route_shape(incident["path"])}
        if incident["attack_type"] in MEASURES:
            return self._propose_limit(incident, history, honest, common)
        spot = incident["injection"]
        if not spot:
            return {"reason": "The attack is not tied to one field of one page, so a rule for it would hit honest visitors too."}
        name = spot["name"].split("#")[0]
        attacks = [value for request in incident["requests"] for where, field, value in values_of(request)
                   if (where, field.split("#")[0]) == (spot["where"], name) and isinstance(value, str)]
        shapes, signs, seen = self.habits.field(incident["method"], incident["path"], spot["where"], name, incident["attack_type"])
        # The strictest rule that no honest visitor has ever broken.
        for words, allow, least in [*((f"may only hold {label}", shape, config.REVIEW_AT) for label, shape in shapes if not any(re.fullmatch(shape, value) for value in attacks)),
                                    *((f"is refused {words}", None, least) for least, words in signs)]:
            rule = self._rule(kind="field", title=f"{name} on {incident['method']} {common['route']} {words}", allow=allow, least=least, where=spot["where"], name=name, **common)
            result = self._result(rule, self._try(rule, incident, attacks, honest), max(len(honest), seen))
            if "rule" in result:
                break
        return result

    def _try(self, rule, incident, attacks, honest):
        """Replays the attack, its disguises and the honest requests against a rule."""
        name, where = rule["name"], rule["where"]

        def stops(value, request=None):
            request = {"method": incident["method"], "path": incident["path"], "headers": {}, "authenticated": False, where: self._nest(where, name, value)}
            return self.breaks(rule, request, inspect(request)) is not None

        caught = sum(map(stops, attacks))
        missed = sorted({label for value in attacks[-3:] for label, disguised in variants(value).items() if not stops(disguised)})
        wrong = sum(self.breaks(rule, event["request"], inspect(event["request"])) is not None for event in honest)
        return [
            {"name": "The captured attack is refused", "ok": bool(attacks) and caught == len(attacks), "detail": f"{caught} of {len(attacks)} recorded values"},
            {"name": "Disguised variants are refused", "ok": bool(attacks) and not missed, "detail": "not yet: " + ", ".join(missed) if missed else "case, comments, encoding, padding"},
            {"name": "Recent honest requests still pass", "ok": not wrong, "detail": f"{len(honest) - wrong} of {len(honest)}"},
        ]

    @staticmethod
    def _nest(where, name, value):
        """Rebuilds items.0.note from its path, so that the test request looks like the captured one."""
        if where != "json":
            return {name: value}
        for part in reversed(name.split(".")):
            value = {part: value}
        return value

    def _propose_limit(self, incident, history, honest, common):
        kind, unit = incident["attack_type"], MEASURES[incident["attack_type"]]
        actors = {(actor["ip"], actor["client"]) for actor in incident["actors"]}
        same_page = [event for event in history if (event["request"]["method"], route_shape(event["request"]["path"])) == (common["method"], common["route"])]

        def busiest(events):
            """The most that one visitor did within a minute."""
            most, visitors = 0, {}
            for event in events:
                visitors.setdefault((event["ip"], event["client"]), []).append(event)
            for mine in visitors.values():
                for start in mine:
                    window = [event for event in mine if start["at"] <= event["at"] < start["at"] + 60]
                    most = max(most, sum(event.get("failed_sign_in", False) for event in window) if kind in SIGN_INS else
                               len({event["request"]["path"] for event in window}) if kind == "idor" else math.ceil(sum(event["size"] for event in window) / 1000))
            return most

        usual, attack = busiest(honest), busiest(event for event in same_page if (event["ip"], event["client"]) in actors)
        most = max(5 if kind in SIGN_INS else 3, 2 * usual)
        rule = self._rule(kind="limit", most=most, title=f"at most {most} {unit} a minute for one visitor "
                                                         f"on {common['method']} {common['route']}", **common)
        steps = [
            {"name": "The captured attack is cut off", "ok": attack > most, "detail": f"it reached {attack} {unit} in a minute, the limit is {most}"},
            {"name": "Honest visitors stay below the limit", "ok": usual <= most, "detail": f"the busiest one reached {usual}"},
        ]
        return self._result(rule, steps, len(honest))

    @staticmethod
    def _result(rule, steps, honest):
        failed = next((step for step in steps if not step["ok"]), None)
        if failed:
            return {"reason": f"No rule passed its tests. {failed['name']}: {failed['detail']}.", "steps": steps}
        return {"rule": rule, "steps": steps, "honest": honest, "thin": honest < ENOUGH}

    # --- decisions of people ---------------------------------------------------------------
    def _save(self):
        self.saved_hits = sum(rule["hits"] for rule in self.rules)
        self.store.put("rules", self.rules)

    def add(self, rule, who):
        self.rules.append({**rule, "by": who})
        self._save()
        self.store.audit(who, f"switched on {rule['id']}", rule["title"])
        return self.rules[-1]

    def excuse(self, incident, who, whole_field=False):
        """Remembers a false alarm. For a whole field only signed-in visitors are excused, such as the editors of a site."""
        # An incident may hold several people's texts. Excused is the one on the screen, which is the latest.
        signals = [signal for signal in incident.get("latest") or incident["signals"] if signal["attack_type"] == incident["attack_type"]]
        spot, value = ({"where": signals[0]["where"], "name": signals[0]["name"]}, signals[0]["value"]) if signals else (None, "")
        if not spot or spot["where"] == "behaviour":
            return None
        where = f"in {spot['name'] or 'the text'} on {incident['method']} {route_shape(incident['path'])}"
        return self.add(self._rule(
            kind="exception", attack_type=incident["attack_type"], incident=incident["id"], method=incident["method"], route=route_shape(incident["path"]),
            where=spot["where"], name=spot["name"], shape=None if whole_field else skeleton(value), signed_in=whole_field,
            title=f"Anything signed-in visitors write {where} is harmless" if whole_field else f"This wording {where} is harmless"), who)

    def change(self, rule_id, action, who):
        rule = next((rule for rule in self.rules if rule["id"] == rule_id), None)
        if rule is None:
            raise KeyError(rule_id)
        if action == "delete":
            self.rules.remove(rule)
        elif action in ("on", "off"):
            rule["on"] = action == "on"
        else:
            raise ValueError("No such action")
        self._save()
        self.store.audit(who, f"{'deleted' if action == 'delete' else 'switched ' + action} {rule_id}", rule["title"])
        return rule
