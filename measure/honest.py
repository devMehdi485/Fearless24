"""How often honest people would be stopped: requests that look dangerous and are not.

    python measure/honest.py [examples to show for each reason]

Manuals about shells, SQL and Python that lie on this computer anyway (from the installed packages, from Python and, if it
is there, from Git), messages in many languages, names, cookies, browsers, passwords, addresses and JSON. The rules in
signatures.py were adjusted with one half of them. This counts the other half, without a sandbox, a model or a memory.
Takes one to three minutes. The numbers differ a little from computer to computer, because the manuals do.
"""
import base64
import hashlib
import json
import random
import re
import shutil
import string
import sys
import time
import uuid
from collections import Counter, defaultdict
from pathlib import Path
from pydoc_data import topics
from urllib.parse import unquote, urlencode

import fastapi
from starlette.requests import Request

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from fearless import config  # noqa: E402
from fearless.capture import capture  # noqa: E402
from fearless.detect import inspect  # noqa: E402
from texts import HONEST_TEXTS  # noqa: E402

rnd = random.Random(5)


def token(length):
    return "".join(rnd.choices(string.ascii_letters + string.digits + "-_", k=length))


def b64(text):
    return base64.b64encode(text.encode()).decode()


def paragraphs(texts):
    return sorted({part.strip() for text in texts for part in re.split(r"\n\s*\n", text) if 20 < len(part.strip()) < 2500})


def manuals():
    names = {"METADATA", "LICENSE", "LICENSE.txt", "README.md", "LICENSE.md", "AUTHORS"}
    packages = Path(fastapi.__file__).parent.parent
    return paragraphs(file.read_text(encoding="utf-8", errors="ignore") for file in packages.rglob("*") if file.name in names and file.is_file()) + paragraphs(topics.topics.values())


def git_manuals():
    git = shutil.which("git")
    folders = [folder for parent in Path(git).resolve().parents[:3] for folder in parent.glob("**/share/doc/git*")][:4] if git and sys.platform == "win32" else [Path("/usr/share/doc/git")]
    return paragraphs(file.read_text(encoding="utf-8", errors="ignore") for file in {file for folder in folders for ending in ("*.adoc", "*.txt") for file in folder.glob(ending)})


NAMES = [
    'photo.jpg', 'IMG_2024 (1).JPG', 'facture-2026.pdf', "résumé d'Ann.docx", 'report.final.v2.xlsx', 'song.mp3', 'archive.tar.gz',
    'my.photo.of.php-conference.png', 'index.html.txt', 'notes.md', 'data.csv', 'screenshot 2026-01-02 at 10.11.12.png', 'logo.svg', 'video.mp4',
    'sessions_2026.xlsx', 'sess_plan.pdf', 'contract;v2.pdf', '平面图.pdf', 'photo.jpeg', 'asp-list.txt', "O'Neill.pdf", 'budget & plan.xls', 'a..b.jpg',
    'cv_java_dev.pdf', 'backup.zip', 'environment.pdf', 'PHP-intro.pdf',
]
PATHS = [
    '/', '/products/12', "/fr/produits/lampe-d'appoint", '/.well-known/assetlinks.json', '/.well-known/acme-challenge/abc_def-123',
    '/wp-content/uploads/2026/01/photo.jpg', '/wp-content/themes/x/style.css', '/wp-includes/js/jquery.js', '/assets/app.8f3a2b.js', '/@vite/client',
    '/_next/static/chunks/main.js', '/_next/image', '/api/v1/users/me', '/search/red%20lamp', '/tags/c%2B%2B', '/blog/how-to-select-a-lamp-from-the-list',
    '/blog/java-lang-basics', '/docs/etc', '/process', '/system', '/sys', '/proc', '/static/fonts/a.woff2', '/index.php', '/index.php/cart', '/shop/item.jsp',
    '/default.aspx', '/wiki/Shell_(computing)', '/wiki/Function_(mathematics)', '/en/orders;v=1', '/a/b/c.d/e', '/files/report%20(final).pdf', '/environment',
    '/config-guide', '/.netlify/functions/hello', '/cdn-cgi/trace', '/admin-guide', '/user/~ann/', '/feed', '/sitemap.xml', '/robots.txt', '/favicon.ico',
    '/r/python', '/@ann', '/@ann/posts/12', '/manifest.webmanifest',
]
HEADERS = [
    {'x-requested-with': 'XMLHttpRequest', 'x-csrf-token': token(40)},
    {'x-forwarded-for': '203.0.113.7, 10.0.0.2', 'forwarded': 'for=192.0.2.60;proto=http;by=203.0.113.43'},
    {'sec-ch-ua': '"Chromium";v="131", "Not_A Brand";v="24", "Google Chrome";v="131"', 'sec-ch-ua-platform': '"Windows"', 'sec-ch-ua-mobile': '?0'},
    {'if-none-match': 'W/"5e-1a2b3c"', 'if-modified-since': 'Wed, 21 Oct 2026 07:28:00 GMT', 'cache-control': 'no-cache, no-store; max-age=0'},
    {'traceparent': '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01', 'tracestate': 'rojo=00f067aa0ba902b7,congo=t61rcWkgMzE'},
    {'range': 'bytes=0-1023', 'accept-language': 'fr-FR,fr;q=0.9,en;q=0.8'},
    {'next-router-state-tree': '%5B%22%22%2C%7B%22children%22%3A%5B%22__PAGE__%22%2C%7B%7D%5D%7D%2Cnull%2Cnull%2Ctrue%5D', 'rsc': '1', 'next-url': '/fr/products'},
    {'hx-request': 'true', 'hx-current-url': 'https://shop.example/list?q=a&sort=price', 'hx-trigger-name': 'q'},
    {'x-shopify-hmac-sha256': b64(token(32)), 'x-shopify-topic': 'orders/create'},
    {'stripe-signature': f't=1700000000,v1={token(64).lower()},v0={token(64).lower()}'},
    {'x-hub-signature-256': 'sha256=' + token(64).lower(), 'x-github-event': 'push'},
    {'origin': 'https://shop.example', 'x-client-data': b64(token(20)), 'priority': 'u=1, i'},
    {'via': '1.1 varnish (Varnish/7.1), 1.1 google', 'cdn-loop': 'cloudflare', 'cf-visitor': '{"scheme":"https"}', 'cf-ray': '8a1b2c3d4e5f6a7b-CDG'},
    {'x-amzn-trace-id': 'Root=1-67891233-abcdef012345678912345678', 'x-amz-date': '20260101T000000Z'},
    {'content-disposition': 'attachment; filename="photo.jpg"'},
    {'x-file-name': 'facture%20d%27avril.pdf'},
    {'baggage': 'sentry-environment=production,sentry-release=1.2.3,sentry-public_key=' + token(32).lower()},
    {'sentry-trace': token(32).lower() + '-' + token(16).lower() + '-0'},
    {'referer': 'https://www.google.com/search?q=lampe+d%27appoint+%22aurora%22&oq=lampe'},
    {'referer': 'https://shop.example/list?sort=price&filter[color]=red&filter[size]=38/40'},
    {'referer': 'http://localhost:3000/'},
    {'x-real-ip': '203.0.113.9', 'true-client-ip': '2001:db8::1'},
    {'save-data': 'on', 'dpr': '1.5', 'viewport-width': '1280'},
    {'x-b3-traceid': token(32).lower()},
    {'x-apollo-operation-name': 'GetProduct', 'apollo-require-preflight': 'true'},
]
JSONS = [
    {'query': 'query GetProduct($id: ID!) { product(id: $id) { name price ... on Lamp { watt } } }', 'variables': {'id': '12'}},
    {'filter': {'price': {'min': 1, 'max': 20}}, 'sort': '-date'},
    {'event': 'page_view', 'properties': {'$browser': 'Chrome', '$current_url': 'https://shop.example/', '$lib': 'web'}},
    {'html': '<p>Hello <strong>Ann</strong>,<br>thanks &amp; see you</p>'},
    {'formula': '=SUM(A1:A10)'},
    {'cron': '*/5 * * * *'},
    {'color': '#ff00aa', 'shadow': '0 1px 2px rgba(0,0,0,.3)'},
    {'address': {'street': "12, rue d'Alésia", 'city': 'Abidjan'}, 'phone': '+225 07 00 00 00'},
    {'md': '# Title\n\n- [x] done\n- [ ] todo\n\n```\nnpm install\n```'},
    {'image': 'data:image/png;base64,' + b64(token(300))},
    {'tz': 'Africa/Abidjan', 'date': '2026-12-25T10:00:00Z'},
    {'regex': '^[a-z]+$'},
    {'items': [{'sku': 'LMP-01', 'qty': 2}, {'sku': "MUG'S", 'qty': 1}]},
    {'msg': 'Ligne 1\nLigne 2; suite\n- point (a)\n- point (b)'},
    {'user_input': {'type': 'text', 'content': 'Peux-tu résumer ce texte ?'}},
]


def cookies():
    g = f"GA1.2.{rnd.randrange(10**9)}.{rnd.randrange(10**9)}"
    return [
        f'_ga={g}; _gid={g}; _gat=1; _fbp=fb.1.{rnd.randrange(10 ** 12)}.{rnd.randrange(10 ** 9)}; _gcl_au=1.1.{rnd.randrange(10 ** 9)}.{rnd.randrange(10 ** 9)}',
        f'PHPSESSID={token(26).lower()}; lang=fr_FR; theme=dark',
        f'connect.sid=s%3A{token(32)}.{token(43)}%2F{token(6)}%3D',
        f'JSESSIONID={token(32).upper()}.node1; XSRF-TOKEN={uuid.uuid4()}',
        'laravel_session=' + b64(json.dumps({'iv': token(16), 'value': token(80), 'mac': token(64), 'tag': ''})).replace('=', '%3D'),
        f'csrftoken={token(64)}; sessionid={token(32)}; messages="W1siX19qc29uX21lc3NhZ2UiLDAsMjUsIkhpIl1d:1abc:{token(27)}"',
        'OptanonConsent=isGpcEnabled=0&datestamp=Tue+Mar+05+2026+10%3A11%3A12+GMT%2B0100+(Central+European+Standard+Time)&version=202401.2.0&browserGpcFlag=0&isIABGlobal=false&hosts=&consentId='
        + str(uuid.uuid4())
        + '&interactionCount=1&landingPath=NotLandingPage&groups=C0001%3A1%2CC0002%3A0%2CC0003%3A0&geolocation=FR%3BIDF&AwaitingReconsent=false',
        'cookieyes-consent=consentid:' + token(32) + ',consent:yes,action:yes,necessary:yes,functional:no,analytics:no',
        'CookieConsent={stamp:%27' + token(40)
        + '==%27%2Cnecessary:true%2Cpreferences:false%2Cstatistics:false%2Cmarketing:false%2Cmethod:%27explicit%27%2Cver:1%2Cutc:1700000000000%2Cregion:%27fr%27}',
        'mp_' + token(32).lower() + '_mixpanel=%7B%22distinct_id%22%3A%20%22%24device%3A' + token(20) + '%22%2C%22%24device_id%22%3A%20%22' + token(20)
        + '%22%2C%22%24initial_referrer%22%3A%20%22https%3A%2F%2Fwww.google.com%2F%22%2C%22%24initial_referring_domain%22%3A%20%22www.google.com%22%7D',
        '_pk_ref.1.1fff=%5B%22%22%2C%22%22%2C1700000000%2C%22https%3A%2F%2Fwww.google.com%2F%22%5D; _pk_id.1.1fff=' + token(16) + '.1700000000.',
        'wordpress_logged_in_' + token(32).lower() + '=ann%7C1700000000%7C' + token(43) + '%7C' + token(64),
        'wp-settings-1=libraryContent%3Dbrowse%26editor%3Dtinymce%26hidetb%3D1; wp-settings-time-1=1700000000',
        'cart=%5B%7B%22id%22%3A12%2C%22qty%22%3A2%2C%22name%22%3A%22Lampe%20%5C%22Aurora%5C%22%20d%27appoint%22%7D%5D',
        '__stripe_mid=' + str(uuid.uuid4()) + token(6) + '; __stripe_sid=' + str(uuid.uuid4()),
        '_dd_s=logs=1&id=' + str(uuid.uuid4()) + '&created=1700000000000&expire=1700000900000',
        'ajs_user_id=%2212345%22; ajs_anonymous_id=%22' + str(uuid.uuid4()) + '%22',
        '__cf_bm=' + token(43) + '-1700000000-1.0.1.1-' + token(80),
        'euconsent-v2=' + token(200) + '.YAAAAAAAAAAA',
        'next-auth.session-token=eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..' + token(16) + '.' + token(200),
        'ASP.NET_SessionId=' + token(24).lower() + '; .ASPXAUTH=' + token(180).upper(),
        'utm=source=google|medium=cpc|campaign=(not set)|term=(not provided)',
        '__utmz=111872281.1700000000.1.1.utmcsr=google|utmccn=(organic)|utmcmd=organic|utmctr=(not%20provided)',
        'prefs=%7B%22view%22%3A%22grid%22%2C%22sort%22%3A%22price%22%2C%22per_page%22%3A24%7D',
        'recently_viewed=12|45|78|99',
        'country=CI; currency=XOF; name=' + 'é'.encode().decode('latin-1'),
        'phpbb3_x_u=1; phpbb3_x_k=; phpbb3_x_sid=' + token(32).lower(),
        'a="quoted value"; b=\'x\'',
        'token=eyJhbGciOiJIUzI1NiJ9.' + b64('{"sub":"1","name":"Ann"}').rstrip('=') + '.' + token(43),
    ]


# --- the requests ------------------------------------------------------------------------------------
def ask(method="GET", path="/", query="", headers=(), body=b"", kind=None):
    told = {"host": "shop.example", "accept": "text/html,application/xhtml+xml;q=0.9,image/avif,*/*;q=0.8", "user-agent": BROWSERS[0], **dict(headers), **({"content-type": kind} if kind else {})}
    return Request({"type": "http", "method": method, "path": unquote(path), "raw_path": path.encode(), "query_string": query.encode(), "headers": [(name.encode(), text.encode()) for name, text in told.items()],
                    "server": ("shop.example", 443), "scheme": "https", "client": ("203.0.113.1", 1)}), body


def form(**fields):
    return ask("POST", "/contact", body=urlencode(fields).encode(), kind="application/x-www-form-urlencoded")


def as_json(content):
    return ask("POST", "/api/x", body=json.dumps(content).encode(), kind="application/json")


def upload(name):
    return ask("POST", "/upload", body=(f'--X\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\nContent-Type: image/png\r\n\r\nabc\r\n--X--\r\n').encode(), kind="multipart/form-data; boundary=X")


BROWSERS, PEOPLE = [(Path(__file__).parent / name).read_text(encoding="utf-8").strip("\n").split("\n") for name in ("honest_browsers.txt", "honest_texts.txt")]


def all_requests():
    passwords = ["".join(rnd.choices(string.ascii_letters + string.digits + string.punctuation, k=rnd.randint(8, 20))) for _ in range(3000)]
    return {
        "technical manuals": [(text, form(text=text)) for text in manuals()],
        "manuals of Git": [(text, form(text=text)) for text in git_manuals()],
        "people, in a form": [(text, form(message=text)) for text in PEOPLE + HONEST_TEXTS],
        "people, in a search": [(text, ask(query=urlencode({"q": text}))) for text in PEOPLE + HONEST_TEXTS],
        "people, in JSON": [(text, as_json({"note": text})) for text in PEOPLE],
        "file names": [(name, upload(name)) for name in NAMES],
        "cookies": [(cookie, ask(headers={"cookie": cookie})) for _ in range(6) for cookie in cookies()],
        "browsers and programs": [(browser, ask(headers={"user-agent": browser})) for browser in BROWSERS],
        "headers": [(str(headers), ask(headers=headers)) for headers in HEADERS],
        "passwords": [(password, form(username="ann", password=password)) for password in passwords],
        "paths": [(path, ask(path=path)) for path in PATHS],
        "JSON": [(json.dumps(content)[:200], as_json(content)) for content in JSONS],
    }


def measured(text):
    return hashlib.sha256(text.encode()).digest()[1] % 2 == 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    show, totals, reasons, began = int(sys.argv[1]) if len(sys.argv) > 1 else 0, Counter(), defaultdict(list), time.monotonic()
    print(f"{'':24}{'requests':>9}{'stopped':>9}{'reported':>10}{'noticed':>9}")
    for name, requests in all_requests().items():
        count = Counter()
        for text, (request, body) in requests:
            if measured(text):
                signals = inspect(capture(request, body, ""))
                score = signals[0].score if signals else 0
                verdict = "stopped" if score >= config.TRAP_AT else "reported" if score >= config.INVESTIGATE_AT else "noticed" if score >= 30 else "passed"
                count["all"] += 1
                count[verdict] += 1
                if verdict in ("stopped", "reported"):
                    reasons[verdict, signals[0].reason].append(f"[{name}] {text[:150]!r}")
        print(f"{name:24}{count['all']:9}{count['stopped']:9}{count['reported']:10}{count['noticed']:9}")
        totals += count
    print(f"{'ALL':24}{totals['all']:9}{totals['stopped']:9}{totals['reported']:10}{totals['noticed']:9}   stopped {totals['stopped'] / totals['all']:.2%}   {time.monotonic() - began:.0f} s\n")
    for (verdict, reason), found in sorted(reasons.items(), key=lambda item: (item[0][0] != "stopped", -len(item[1]))):
        print(f"{verdict:9}{len(found):4}  {reason}", *found[:show], sep="\n      ")
