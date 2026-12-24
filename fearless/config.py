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

# The agents' models come from A2Agent, OpenRouter or Featherless AI, all OpenAI-compatible. The first of
# them that has a key is used. Without a key the agents use rules and codemods only.
A2AGENT_API_KEY = os.environ.get("A2AGENT_API_KEY", "").strip()
OPENROUTER_API_KEY = os.environ.get("OPENROUTER_API_KEY", "").strip()
FEATHERLESS_API_KEY = os.environ.get("FEATHERLESS_API_KEY", "").strip()
if A2AGENT_API_KEY:
    LLM_PROVIDER, LLM_API_KEY = "A2Agent", A2AGENT_API_KEY
    LLM_BASE_URL = os.environ.get("A2AGENT_BASE_URL") or "https://api.a2agent.me/v1"
    LLM_UNITS = _int("A2AGENT_PARALLEL", 8)  # calls at the same time; every model counts as one
    _models = ("deepseek-v4-flash", 1), ("deepseek-v4.1-flash", 1), ("deepseek-v4.1-flash", 1)
elif FEATHERLESS_API_KEY and not OPENROUTER_API_KEY:
    LLM_PROVIDER, LLM_API_KEY = "Featherless", FEATHERLESS_API_KEY
    LLM_BASE_URL = os.environ.get("FEATHERLESS_BASE_URL") or "https://api.featherless.ai/v1"
    LLM_UNITS = _int("FEATHERLESS_UNITS", 4)  # concurrent units in the plan; big models cost several
    _models = ("Qwen/Qwen2.5-7B-Instruct", 1), ("deepseek-ai/DeepSeek-R1-0528", 4), ("Qwen/Qwen2.5-Coder-32B-Instruct", 2)
else:
    LLM_PROVIDER, LLM_API_KEY = "OpenRouter", OPENROUTER_API_KEY
    LLM_BASE_URL = os.environ.get("OPENROUTER_BASE_URL") or "https://openrouter.ai/api/v1"
    LLM_UNITS = _int("OPENROUTER_PARALLEL", 8)  # calls at the same time; every model counts as one
    _models = (("nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free", 1),) * 3  # costs nothing
SENTINEL_MODEL = os.environ.get("SENTINEL_MODEL") or _models[0][0]
SENTINEL_UNITS = _int("SENTINEL_UNITS", _models[0][1])
INVESTIGATOR_MODEL = os.environ.get("INVESTIGATOR_MODEL") or _models[1][0]
INVESTIGATOR_UNITS = _int("INVESTIGATOR_UNITS", _models[1][1])
SURGEON_MODEL = os.environ.get("SURGEON_MODEL") or _models[2][0]
SURGEON_UNITS = _int("SURGEON_UNITS", _models[2][1])
DECOY_MODEL = os.environ.get("DECOY_MODEL") or SENTINEL_MODEL
SURGEON_THINKS = _int("SURGEON_THINKS", 1)  # small models patch better when they reason first; big ones do not need to
# OpenRouter allows 20 calls a minute to free models, and 50 a day (1000 once 10 credits were bought).
LLM_FREE = LLM_PROVIDER == "OpenRouter" and any(name.endswith(":free") for name in (SENTINEL_MODEL, INVESTIGATOR_MODEL, SURGEON_MODEL))
LLM_PER_MINUTE = _int("LLM_PER_MINUTE", 18 if LLM_FREE else 0)  # 0 means no limit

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
