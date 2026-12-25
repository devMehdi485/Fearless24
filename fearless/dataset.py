"""Turns what the immune system saw into training data for a better Sentinel.

Adaption improves datasets; it does not run agents. So the loop is: attacks caught by
the honeypot and honest traffic become labelled examples, Adaption cleans and extends
them, and a model tuned on the result can replace SENTINEL_MODEL.

Addresses, sessions, passwords, e-mail addresses and long numbers are left out.
"""
import json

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


def export(store, path):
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
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as file:
        for row in [*attacks.values(), *honest.values()]:
            file.write(json.dumps(row, ensure_ascii=False) + "\n")
    return {"file": str(path.relative_to(config.ROOT)) if path.is_relative_to(config.ROOT) else str(path),
            "examples": len(attacks) + len(honest), "attacks": len(attacks), "honest": len(honest)}


def upload(path):
    """Sends the exported file to Adaption and waits until it was read. Only runs when someone presses the button."""
    if not config.ADAPTION_API_KEY:
        raise UploadError("Set ADAPTION_API_KEY in .env first")
    if not path.exists():
        raise UploadError("Export the dataset first")
    try:
        from adaption import Adaption, AuthenticationError, DatasetTimeout
    except ImportError as error:
        raise UploadError("Install the SDK first: .venv\\Scripts\\pip install -r requirements.txt") from error
    try:
        client = Adaption(api_key=config.ADAPTION_API_KEY)
        dataset_id = client.datasets.upload_file(path, name="fearless24-sentinel").dataset_id
        try:
            state = client.datasets.wait_for_completion(dataset_id, max_interval=4, timeout=IMPORT_PATIENCE)
        except DatasetTimeout:
            return {"dataset_id": dataset_id, "rows": None}  # it arrived, and Adaption is still reading it
    except AuthenticationError as error:
        raise UploadError("Adaption does not accept ADAPTION_API_KEY. Create a new key in its settings") from error
    except Exception as error:
        raise UploadError(f"Adaption refused the upload: {error}") from error
    if state.status == "failed":
        raise UploadError(f"Adaption could not read the file: {(state.error_data and state.error_data.message) or 'no reason given'}")
    return {"dataset_id": dataset_id, "rows": state.row_count}
