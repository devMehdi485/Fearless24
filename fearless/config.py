"""All settings in one place. Values come from .env or the environment."""
import os
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")


def _int(name, default):
    return int(os.environ.get(name) or default)


DATA = Path(os.environ.get("FEARLESS_DATA") or ROOT / "data")
EXPORTS = Path(os.environ.get("FEARLESS_EXPORTS") or ROOT / "exports")

HOST = "127.0.0.1"
GATEWAY_PORT = _int("GATEWAY_PORT", 8080)  # what visitors use
CONSOLE_PORT = _int("CONSOLE_PORT", 9000)  # the SOC dashboard, never routed through the gateway

# Peers allowed to state the visitor's address in X-Forwarded-For.
TRUSTED_PROXIES = set((os.environ.get("TRUSTED_PROXIES") or "127.0.0.1,::1").split(","))

# Featherless AI (OpenAI-compatible). Without a key the agents use rules and codemods only.
FEATHERLESS_API_KEY = os.environ.get("FEATHERLESS_API_KEY", "").strip()
FEATHERLESS_BASE_URL = os.environ.get("FEATHERLESS_BASE_URL") or "https://api.featherless.ai/v1"
FEATHERLESS_UNITS = _int("FEATHERLESS_UNITS", 4)  # concurrent units in your plan
SENTINEL_MODEL = os.environ.get("SENTINEL_MODEL") or "Qwen/Qwen2.5-7B-Instruct"
SENTINEL_UNITS = _int("SENTINEL_UNITS", 1)
INVESTIGATOR_MODEL = os.environ.get("INVESTIGATOR_MODEL") or "deepseek-ai/DeepSeek-R1-0528"
INVESTIGATOR_UNITS = _int("INVESTIGATOR_UNITS", 4)
SURGEON_MODEL = os.environ.get("SURGEON_MODEL") or "Qwen/Qwen2.5-Coder-32B-Instruct"
SURGEON_UNITS = _int("SURGEON_UNITS", 2)
DECOY_MODEL = os.environ.get("DECOY_MODEL") or SENTINEL_MODEL

REDIS_URL = os.environ.get("REDIS_URL", "").strip()
QDRANT_URL = os.environ.get("QDRANT_URL", "").strip()

# Risk scores run from 0 to 100.
REVIEW_AT = 15  # below this the request is clean and no model is called
INVESTIGATE_AT = 60  # open an incident and wake the Investigator
TRAP_AT = 85  # certain enough to divert the request before it reaches the app
QUARANTINE_SECONDS = _int("QUARANTINE_SECONDS", 1800)

# Pull requests are optional: owner/name plus a token that can write to it.
GITHUB_REPO = os.environ.get("GITHUB_REPO", "").strip()
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()
GITHUB_BASE = os.environ.get("GITHUB_BASE") or "main"
GITHUB_FILE = os.environ.get("GITHUB_FILE") or "target_app/app.py"

ADAPTION_API_KEY = os.environ.get("ADAPTION_API_KEY", "").strip()
