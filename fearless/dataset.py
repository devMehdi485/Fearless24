"""Turns what the immune system saw into training data for a better Sentinel.

Adaption improves datasets; it does not run agents. So the loop is: attacks caught by
the honeypot and honest traffic become labelled examples, Adaption cleans and extends
them, and a model tuned on the result can replace SENTINEL_MODEL.

Addresses, sessions and passwords are left out.
"""
import json

import httpx

from . import config


class UploadError(Exception):
    pass


def _example(event, score, kind, reason):
    request = {key: event["request"].get(key) for key in ("method", "path", "query", "json", "text") if event["request"].get(key)}
    return {
        "prompt": "Rate the risk of this HTTP request to an online shop from 0 to 100.\n" + json.dumps(request, ensure_ascii=False),
        "completion": json.dumps({"score": score, "attack_type": kind, "reason": reason}, ensure_ascii=False),
    }


def export(store, path):
    attacks, honest = {}, {}
    cleared = [request for item in store.incidents.values() if item["status"] == "dismissed" for request in item["requests"]]
    for event in store.history:
        top = event["signals"][0] if event["signals"] else None
        if event["request"] in cleared:  # a false alarm is the most instructive honest example there is
            row = _example(event, 0, "none", "reviewed and found harmless")
            honest[row["prompt"]] = row
        elif top and event["score"] >= config.INVESTIGATE_AT and top["where"] != "behaviour":
            row = _example(event, event["score"], top["attack_type"], top["reason"])
            attacks[row["prompt"]] = row
        elif event["route"] == "app" and not top and event["status"] < 400:
            row = _example(event, 0, "none", "ordinary shop request")
            honest[row["prompt"]] = row
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as file:
        for row in [*attacks.values(), *honest.values()]:
            file.write(json.dumps(row, ensure_ascii=False) + "\n")
    return {"file": str(path.relative_to(config.ROOT)) if path.is_relative_to(config.ROOT) else str(path),
            "examples": len(attacks) + len(honest), "attacks": len(attacks), "honest": len(honest)}


def upload(path):
    """Sends the exported file to Adaption. Only runs when someone presses the button."""
    if not config.ADAPTION_API_KEY:
        raise UploadError("Set ADAPTION_API_KEY in .env first")
    if not path.exists():
        raise UploadError("Export the dataset first")
    try:
        from adaption import Adaption
    except ImportError as error:
        raise UploadError("Install the SDK first: .venv\\Scripts\\pip install adaption") from error
    content = path.read_bytes()
    try:
        client = Adaption(api_key=config.ADAPTION_API_KEY)
        created = client.datasets.create(source={"name": "fearless24-sentinel", "file_format": "jsonl"})
        httpx.request(created.upload_instructions.method, created.upload_instructions.url, content=content, timeout=60).raise_for_status()
        client.datasets.upload.complete_by_id(created.dataset_id, file_size_bytes=len(content))
    except Exception as error:
        raise UploadError(f"Adaption refused the upload: {error}") from error
    return {"dataset_id": created.dataset_id}
