"""Turns what the immune system saw into training data for a better Sentinel.

Adaption improves datasets; it does not run agents. So the loop is: attacks caught by
the honeypot and honest traffic become labelled examples, Adaption cleans and extends
them, and a model tuned on the result can replace SENTINEL_MODEL.

Addresses, sessions, passwords, e-mail addresses and long numbers are left out.
"""
import hashlib
import json
from contextlib import contextmanager

from . import config
from .llm import without_personal_data

IMPORT_PATIENCE = 90  # seconds to wait until Adaption has read the file


class UploadError(Exception):
    pass


def _example(event, score, kind, reason):
    request = {key: event["request"].get(key) for key in ("method", "path", "query", "form", "json", "text") if event["request"].get(key)}
    return {
        "prompt": f"Rate the risk of this HTTP request to {'a website' if config.PROTECT_URL else 'an online shop'} from 0 to 100.\n"
                  + without_personal_data(json.dumps(request, ensure_ascii=False)),
        "completion": json.dumps({"score": score, "attack_type": kind, "reason": reason}, ensure_ascii=False),
    }


def examples(store):
    attacks, honest = {}, {}
    cleared = [request for item in store.incidents.values() if item["status"] == "dismissed" for request in item["requests"]]
    # What a thief asked for before being caught looks ordinary, but it is no example of an honest customer.
    caught = {actor["ip"] for item in store.incidents.values() if item["status"] not in ("dismissed", "watching") for actor in item["actors"]}
    for event in store.history:
        top = event["signals"][0] if event["signals"] else None
        if event["request"] in cleared:  # a false alarm is the most instructive honest example there is
            row = _example(event, 0, "none", "reviewed and found harmless")
            honest[row["prompt"]] = row
        elif top and event["score"] >= config.INVESTIGATE_AT and top["where"] != "behaviour":
            row = _example(event, event["score"], top["attack_type"], top["reason"])
            attacks[row["prompt"]] = row
        elif event["route"] == "app" and not top and event["status"] < 400 and event["ip"] not in caught:
            row = _example(event, 0, "none", "ordinary request")
            honest[row["prompt"]] = row
    return attacks, honest


def save(found, path):
    attacks, honest = found
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as file:
        for row in [*attacks.values(), *honest.values()]:
            file.write(json.dumps(row, ensure_ascii=False) + "\n")
    return {"file": str(path.relative_to(config.ROOT)) if path.is_relative_to(config.ROOT) else str(path),
            "examples": len(attacks) + len(honest), "attacks": len(attacks), "honest": len(honest)}


def _client():
    if not config.ADAPTION_API_KEY:
        raise UploadError("Set ADAPTION_API_KEY in .env first")
    try:
        from adaption import Adaption
    except ImportError as error:
        raise UploadError("Install the SDK first: .venv\\Scripts\\pip install -r requirements.txt") from error
    return Adaption(api_key=config.ADAPTION_API_KEY)


@contextmanager
def _asking(what):
    """Turns whatever goes wrong at Adaption into a sentence for the person who pressed the button."""
    try:
        yield _client()
    except UploadError:
        raise
    except Exception as error:
        if type(error).__name__ == "AuthenticationError":
            raise UploadError("Adaption does not accept ADAPTION_API_KEY. Create a new key in its settings") from error
        raise UploadError(f"Adaption refused {what}: {error}") from error


# --- the way of the examples through Adaption ----------------------------------------------------
# Nothing here runs by itself. Uploading sends data away and improving costs credits, so each step waits for a person.
def upload(path):
    """Sends the exported file to Adaption and waits until it was read."""
    if not path.exists():
        raise UploadError("Export the dataset first")
    with _asking("the upload") as client:
        dataset_id = client.datasets.upload_file(path, name="fearless24-sentinel").dataset_id
        try:
            state = client.datasets.wait_for_completion(dataset_id, max_interval=4, timeout=IMPORT_PATIENCE)
        except Exception as error:
            if type(error).__name__ != "DatasetTimeout":
                raise
            return {"dataset_id": dataset_id, "rows": None}  # it arrived, and Adaption is still reading it
        if state.status == "failed":
            raise UploadError(f"Adaption could not read the file: {(state.error_data and state.error_data.message) or 'no reason given'}")
        return {"dataset_id": dataset_id, "rows": state.row_count}


COLUMNS = {"prompt": "prompt", "completion": "completion"}


def estimate(dataset_id):
    """What improving would cost. Asking is free and starts nothing."""
    with _asking("the question for the price") as client:
        answer = client.datasets.adapt(dataset_id, column_mapping=COLUMNS, estimate=True)
        return {"credits": answer.estimated_credits_consumed, "minutes": answer.estimated_minutes}


def improve(dataset_id, credits):
    """Starts the improvement. It costs credits, so the price is asked again and must not be higher than the one the person agreed to."""
    now = estimate(dataset_id)
    if now["credits"] > credits:
        raise UploadError(f"The price went up from {credits:g} to {now['credits']:g} credits. Nothing was started. Please look again")
    with _asking("the run") as client:
        # The same key for the same data and price: pressing twice, or after a lost answer, never pays twice.
        key = hashlib.sha256(f"{dataset_id} {credits:g}".encode()).hexdigest()[:32]
        run = client.datasets.adapt(dataset_id, column_mapping=COLUMNS, job_specification={"idempotency_key": key})
        return {"run_id": run.run_id, "result_id": run.dataset_id or dataset_id}


def follow(result_id, path):
    """How far the run is. When it is done, its rows are fetched into a file."""
    with _asking("the question for the state") as client:
        state = client.datasets.get_status(result_id)
        if state.status == "failed":
            raise UploadError(f"Adaption could not finish: {(state.error_data and state.error_data.message) or 'no reason given'}")
        if state.status != "succeeded":
            return {"done": False, "percent": getattr(state.progress, "percent", None) if state.progress else None}
        raw = client.datasets.download(result_id, file_format="jsonl").read()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return {"done": True, "rows": sum(bool(line.strip()) for line in raw.splitlines())}


def check(path):
    """Plays the improved examples against our own checks: how many attacks are recognised, and which honest requests would be stopped.
    What is missed here is the work list for better signatures, or for a model that is tuned on this file."""
    from .detect import inspect

    result = {"attacks": 0, "recognised": 0, "honest": 0, "false_alarms": 0, "unread": 0, "missed": []}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            prompt, answer = (next(row[key] for key in names if row.get(key)) for names in (("enhanced_prompt", "prompt"), ("enhanced_completion", "completion")))
            request, answer = json.loads(prompt[prompt.index("{"):prompt.rindex("}") + 1]), json.loads(answer[answer.index("{"):answer.rindex("}") + 1])
            attack = float(answer["score"]) >= config.INVESTIGATE_AT
            signals = inspect({"method": "GET", "path": "/", "query": {}, "headers": {}, "authenticated": False, **request})
        except (ValueError, KeyError, TypeError, StopIteration, AttributeError):
            result["unread"] += 1
            continue
        score = signals[0].score if signals else 0
        result["attacks" if attack else "honest"] += 1
        if attack and score >= config.INVESTIGATE_AT:
            result["recognised"] += 1
        elif attack:
            result["missed"] = [*result["missed"], {"attack_type": str(answer.get("attack_type"))[:40], "request": json.dumps(request, ensure_ascii=False)[:300]}][:20]
        elif score >= config.TRAP_AT:
            result["false_alarms"] += 1
    return result
