"""All settings in one place. Values come from .env or the environment."""
import ipaddress
import os
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")


def _get(name, default=""):
    """A setting. An empty one, or one of blanks, counts as not set."""
    return os.environ.get(name, "").strip() or default


def _int(name, default):
    return int(_get(name, default))


def _list(name, default=""):
    return [item.strip() for item in _get(name, default).split(",") if item.strip()]


DATA = Path(_get("FEARLESS_DATA", ROOT / "data"))
EXPORTS = Path(_get("FEARLESS_EXPORTS", ROOT / "exports"))

# The site to protect. Empty means the demo shop, which Fearless24 runs itself.
PROTECT_URL = _get("PROTECT_URL").rstrip("/")
SITE_NAME = _get("SITE_NAME") or (urlsplit(PROTECT_URL).hostname or "" if PROTECT_URL else "NovaShop")
KEEP_HOST = _int("KEEP_HOST", 1)  # pass on the name the visitor typed, as sites with several names expect
# A new site is only observed at first. Once somebody switches in the console, that choice counts.
START_MODE = _get("START_MODE").lower() or ("observe" if PROTECT_URL else "protect")

HOST = "127.0.0.1"
GATEWAY_HOST = _get("GATEWAY_HOST", HOST)
GATEWAY_PORT = _int("GATEWAY_PORT", 8080)  # what visitors use
CONSOLE_HOST = _get("CONSOLE_HOST", HOST)
CONSOLE_PORT = _int("CONSOLE_PORT", 9000)  # the SOC dashboard, never routed through the gateway
# With these two files Fearless24 speaks HTTPS itself. Usually a web server in front does that.
TLS_CERT, TLS_KEY = _get("TLS_CERT"), _get("TLS_KEY")
TWO_FACTOR = _int("CONSOLE_TWO_FACTOR", 0)  # 1: whoever signs in needs an authenticator app before anything else
CONSOLE_NAMES = {"127.0.0.1", "localhost", *_list("CONSOLE_NAMES")}  # host names the dashboard answers to
CONSOLE_HTTPS = _int("CONSOLE_HTTPS", 0)  # 1 when a proxy in front of the dashboard speaks HTTPS

# More sites, added in the console. Each gets a port of its own, from this one on.
DEMO = _int("DEMO", 1)  # 0: without PROTECT_URL there is no demo shop, only the console and the sites that are added there
SITES_HOST = _get("SITES_HOST", GATEWAY_HOST)
SITES_FROM_PORT = _int("SITES_FROM_PORT", 8081)
SITES_NAME = _get("SITES_NAME", "127.0.0.1")  # under which name the web server in front reaches those ports
CADDYFILE = Path(_get("CADDYFILE", DATA / "Caddyfile"))  # written for the web server Caddy whenever a site is added
CHILD_KEY = _get("CHILD_KEY")  # set by the fleet for the process of one site. Its console answers to nobody else
GATEWAY_SOCKET = _get("GATEWAY_SOCKET")  # set by the fleet as well: the number of the open port that it hands over

# Peers allowed to state the visitor's address in X-Forwarded-For: addresses or networks such as 10.0.0.0/8.
TRUSTED_PROXIES = [ipaddress.ip_network(item, strict=False) for item in _list("TRUSTED_PROXIES", "127.0.0.1,::1")]
SESSION_COOKIES = set(_list("SESSION_COOKIES"))  # empty: recognised by their usual names

INSPECT_BYTES = _int("INSPECT_KB", 1024) * 1024  # longer JSON and forms are refused, longer files pass after the first part
MAX_UPLOAD = _int("MAX_UPLOAD_MB", 100) * 1024 * 1024
FAIL_CLOSED = _int("FAIL_CLOSED", 0)  # 1: a request that could not be checked, because of a defect in here, is refused. 0: it passes
EVENT_LOG = _get("EVENT_LOG")  # a file that gets one line of JSON for each suspicious request and each decision, for a SIEM
PASS_HEADERS = set(_list("PASS_HEADERS"))  # headers that say who is signed in and that a proxy of yours really sets
MAX_MESSAGE = _int("MAX_MESSAGE_MB", 16) * 1024 * 1024  # of a live connection. It is held back in memory until it is complete
CONNECTIONS_PER_ADDRESS = _int("CONNECTIONS_PER_ADDRESS", 200)  # at the same time, trusted proxies excepted. 0 means no limit
HEADER_SECONDS = _int("HEADER_SECONDS", 20)  # how long a visitor may take to say what they want
BODY_SECONDS = _int("BODY_SECONDS", 30)  # how long an upload may pause
MESSAGES_PER_MINUTE = _int("MESSAGES_PER_MINUTE", 6000)  # on one live connection. 0 means no limit
REQUESTS_PER_MINUTE = _int("REQUESTS_PER_MINUTE", 3000)  # for one address, 0 means no limit
SITE_TIMEOUT = _int("SITE_TIMEOUT", 60)  # seconds to wait for the protected site
# What one visitor may do in a minute before it looks odd. The demo shop is small, a real site is not.
ODD = {"records": _int("ODD_RECORDS", 20 if PROTECT_URL else 5), "kilobytes": _int("ODD_KILOBYTES", 2000 if PROTECT_URL else 16),
       "accounts": _int("ODD_ACCOUNTS", 20 if PROTECT_URL else 12), "people": _int("ODD_PEOPLE", 200 if PROTECT_URL else 10),
       "foreign": _int("ODD_FOREIGN", 3 if PROTECT_URL else 1)}

# The agents' models come from A2Agent, OpenRouter or Featherless AI, all OpenAI-compatible. The first of
# them that has a key is used. Without a key the agents use rules and codemods only.
A2AGENT_API_KEY = _get("A2AGENT_API_KEY")
OPENROUTER_API_KEY = _get("OPENROUTER_API_KEY")
FEATHERLESS_API_KEY = _get("FEATHERLESS_API_KEY")
if A2AGENT_API_KEY:
    LLM_PROVIDER, LLM_API_KEY = "A2Agent", A2AGENT_API_KEY
    LLM_BASE_URL = _get("A2AGENT_BASE_URL", "https://api.a2agent.me/v1")
    LLM_UNITS = _int("A2AGENT_PARALLEL", 8)  # calls at the same time; every model counts as one
    _models = ("deepseek-v4-flash", 1), ("deepseek-v4.1-flash", 1), ("deepseek-v4.1-flash", 1)
elif FEATHERLESS_API_KEY and not OPENROUTER_API_KEY:
    LLM_PROVIDER, LLM_API_KEY = "Featherless", FEATHERLESS_API_KEY
    LLM_BASE_URL = _get("FEATHERLESS_BASE_URL", "https://api.featherless.ai/v1")
    LLM_UNITS = _int("FEATHERLESS_UNITS", 4)  # concurrent units in the plan; big models cost several
    _models = ("Qwen/Qwen2.5-7B-Instruct", 1), ("deepseek-ai/DeepSeek-R1-0528", 4), ("Qwen/Qwen2.5-Coder-32B-Instruct", 2)
else:
    LLM_PROVIDER, LLM_API_KEY = "OpenRouter", OPENROUTER_API_KEY
    LLM_BASE_URL = _get("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1")
    LLM_UNITS = _int("OPENROUTER_PARALLEL", 8)  # calls at the same time; every model counts as one
    _models = (("nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free", 1),) * 3  # costs nothing
SENTINEL_MODEL = _get("SENTINEL_MODEL", _models[0][0])
SENTINEL_UNITS = _int("SENTINEL_UNITS", _models[0][1])
INVESTIGATOR_MODEL = _get("INVESTIGATOR_MODEL", _models[1][0])
INVESTIGATOR_UNITS = _int("INVESTIGATOR_UNITS", _models[1][1])
SURGEON_MODEL = _get("SURGEON_MODEL", _models[2][0])
SURGEON_UNITS = _int("SURGEON_UNITS", _models[2][1])
DECOY_MODEL = _get("DECOY_MODEL", SENTINEL_MODEL)
SURGEON_THINKS = _int("SURGEON_THINKS", 1)  # small models patch better when they reason first; big ones do not need to
# OpenRouter allows 20 calls a minute to free models, and 50 a day (1000 once 10 credits were bought).
LLM_FREE = LLM_PROVIDER == "OpenRouter" and any(name.endswith(":free") for name in (SENTINEL_MODEL, INVESTIGATOR_MODEL, SURGEON_MODEL))
LLM_PER_MINUTE = _int("LLM_PER_MINUTE", 18 if LLM_FREE else 0)  # 0 means no limit

# A provider of models is a third party. On a real site the agents may show it visitors' requests only when somebody
# allowed that here. E-mail addresses, card numbers and secrets are taken out in any case.
MODELS_SEE_TRAFFIC = _int("MODELS_SEE_TRAFFIC", 0 if PROTECT_URL else 1)
LLM_PER_DAY = _int("LLM_PER_DAY", 500 if PROTECT_URL else 0)  # so an attacker cannot run up a bill, 0 means no limit

# Alerts are optional: one web address that receives a short message, without any visitor data.
ALERT_WEBHOOK = _get("ALERT_WEBHOOK")
ALERT_SECRET = _get("ALERT_SECRET")  # signs each message, so the receiver can check its origin

REDIS_URL = _get("REDIS_URL")
QDRANT_URL = _get("QDRANT_URL")

# Risk scores run from 0 to 100.
REVIEW_AT = 15  # below this the request is clean and no model is called
TRIAGE_AT = _int("TRIAGE_AT", 30 if PROTECT_URL else REVIEW_AT)  # the Sentinel looks from here on; on a real site not at every apostrophe
INVESTIGATE_AT = 60  # open an incident and wake the Investigator
TRAP_AT = 85  # certain enough to divert the request before it reaches the app
QUARANTINE_SECONDS = _int("QUARANTINE_SECONDS", 1800)
PROOF_SECONDS = _int("PROOF_SECONDS", 8)  # how long a request that looks like an attack may wait for the sandbox's verdict
WARM_SANDBOXES = _int("WARM_SANDBOXES", 2)  # containers that stand ready, so that a verdict takes about a second
DRAIN_SECONDS = _int("DRAIN_SECONDS", 60)  # how long an old version may finish its requests after a deployment
UPKEEP_SECONDS = _int("UPKEEP_SECONDS", 60)
AUTOPILOT = _int("AUTOPILOT", 1)  # 1, auto-patch: proven fixes go live by themselves. 0: a person approves each. The switch in the console counts once it was used
MERGE_AFTER = _int("MERGE_AFTER", 30)  # seconds a pull request stands before it is merged, so that the repository's own checks can begin
AUDIT_KEY_FILE = Path(_get("AUDIT_KEY_FILE")) if _get("AUDIT_KEY_FILE") else None  # seals the log of decisions. Best kept away from the database
RETENTION_DAYS = _int("RETENTION_DAYS", 30)  # closed incidents, statistics and the decoy's log

# The site's code on GitHub: owner/name, and a token that may read it and open pull requests.
GITHUB_REPO = _get("GITHUB_REPO")
GITHUB_TOKEN = _get("GITHUB_TOKEN")
GITHUB_BASE = _get("GITHUB_BASE", "main")
GITHUB_FILE = _get("GITHUB_FILE", "target_app/app.py")  # where the demo shop's code is in that repository
GITHUB_TOKEN_FILE = Path(_get("GITHUB_TOKEN_FILE", DATA / "github-token"))  # what was typed into the console, for all sites
GITHUB_CLIENT_ID = _get("GITHUB_CLIENT_ID")  # of an OAuth app, for signing in without copying a token
GITHUB_API = _get("GITHUB_API", "https://api.github.com")
GITHUB_WEB = _get("GITHUB_WEB", "https://github.com")
AUDIT_MINUTES = _int("AUDIT_MINUTES", 10)  # how often the repository is looked at for new commits
OPEN_PULL_REQUESTS = _int("OPEN_PULL_REQUESTS", 0)  # 1: a tested fix for a live attack becomes a pull request by itself
RUN_CODE = _int("RUN_CODE", 1)  # the project may be run in locked containers, to test fixes
BUILD_CODE = _int("BUILD_CODE", 0)  # its packages may be downloaded for that
MODELS_SEE_CODE = _int("MODELS_SEE_CODE", 0)  # the models' provider may be shown the few lines that need a fix
CHECK_PACKAGES = _int("CHECK_PACKAGES", 0)  # names and versions of its packages may be looked up at osv.dev

ADAPTION_API_KEY = _get("ADAPTION_API_KEY")
