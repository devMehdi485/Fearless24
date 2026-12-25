"""Creates a NovaShop database.

The same schema backs three databases: the live shop, the honeypot (filled with
AI-generated fake people) and the throwaway sandbox (filled with canaries).
"""
import hashlib
import random
import re
import sqlite3
import sys
from pathlib import Path

SCHEMA = """
CREATE TABLE users (
  id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT, email TEXT,
  phone TEXT, address TEXT, role TEXT DEFAULT 'customer');
CREATE TABLE sessions (token TEXT PRIMARY KEY, user_id INTEGER);
CREATE TABLE products (
  id INTEGER PRIMARY KEY, name TEXT, description TEXT, price REAL, public INTEGER DEFAULT 1);
CREATE TABLE reviews (id INTEGER PRIMARY KEY, product_id INTEGER, author TEXT, text TEXT);
CREATE TABLE orders (
  id INTEGER PRIMARY KEY, user_id INTEGER, item TEXT, total REAL, ship_to TEXT, card_last4 TEXT);
CREATE TABLE settings (name TEXT PRIMARY KEY, value TEXT);
"""

# Demo accounts. They exist only inside this demo app.
DEMO_USERS = [
    ("admin", "nova-admin-demo", "admin"),
    ("alice", "alice-demo", "customer"),
    ("bob", "bob-demo", "customer"),
    ("mallory", "mallory-demo", "customer"),
]

PRODUCTS = [
    ("Aurora Lamp", "Warm bedside light with a dimmer", 39.0, 1),
    ("Nimbus Headphones", "Wireless, 30 hour battery", 129.0, 1),
    ("Terra Mug", "Stoneware, 350 ml", 14.5, 1),
    ("Orbit Keyboard", "Mechanical, compact layout", 89.0, 1),
    ("Vega Backpack", "Water resistant, 22 litres", 64.0, 1),
    ("Project Eclipse", "Unreleased product, internal only", 499.0, 0),
]

FIRST = ["Lena", "Omar", "Ines", "Paul", "Awa", "Yuki", "Marta", "Issa", "Nora", "Theo", "Sana", "Hugo"]
LAST = ["Moreau", "Diallo", "Keller", "Santos", "Novak", "Okafor", "Lind", "Rossi", "Haddad", "Meyer"]
STREETS = ["Cedar Lane", "Harbour Road", "Mill Street", "Station Avenue", "Orchard Way"]


# What the shop keeps beside its database. {secret} is replaced, see files().
MANUALS = {
    "lamp.txt": "Aurora Lamp. Turn the ring to dim the light. Replace the bulb with E14, 6 watts at most.",
    "mug.txt": "Terra Mug. Safe in the dishwasher. Do not heat it empty.",
    "backpack.txt": "Vega Backpack. Wash by hand. Dry it open and in the shade.",
}
DELIVERY = "Paris: 2 days\nParma: 3 days\nCotonou: 5 days\nSaint-Louis: 4 days\nVal d'Isere: 3 days\nNew York: 5 days\n"


def files(secret):
    """Every file of the shop with its content. The private one must never reach a visitor."""
    return {**{f"manuals/{name}": text for name, text in MANUALS.items()}, "delivery.txt": DELIVERY,
            "private/supplier.txt": f"SUPPLIER_LOGIN=nova\nSUPPLIER_PASSWORD={secret}\n"}


def hash_password(password):
    return hashlib.sha256(("novashop:" + password).encode()).hexdigest()


def fake_people(count, seed, domain="example.com"):
    rng = random.Random(seed)
    people = []
    for index in range(count):
        first, last = rng.choice(FIRST), rng.choice(LAST)
        people.append(
            {
                "username": f"{first}.{last}{index}".lower(),
                "email": f"{first}.{last}{index}@{domain}".lower(),
                "phone": f"+1-555-01{rng.randrange(100):02d}",
                "address": f"{rng.randrange(1, 200)} {rng.choice(STREETS)}",
            }
        )
    return people


def create(path, people, marker="", products=PRODUCTS, users=DEMO_USERS, seed=24, staff_code="NOVA-STAFF-20"):
    """Builds a fresh database. `marker` tags every private value so leaks are easy to prove."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    rng = random.Random(seed)
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    for username, password, role in users:
        conn.execute(
            "INSERT INTO users (username, password_hash, email, phone, address, role) VALUES (?,?,?,?,?,?)",
            (username, hash_password(password), f"{marker}{username}@example.com", "+1-555-0100",
             f"{marker}{username}, 1 Demo Street" if marker else "1 Demo Street", role),
        )
    for person in people:
        conn.execute(
            "INSERT OR IGNORE INTO users (username, password_hash, email, phone, address, role) VALUES (?,?,?,?,?,'customer')",
            (
                person["username"],
                hash_password(str(rng.random())),
                marker + person["email"],
                person["phone"],
                marker + person["address"],
            ),
        )
    for name, description, price, public in products:
        note = description if public else marker + description
        conn.execute("INSERT INTO products (name, description, price, public) VALUES (?,?,?,?)", (name, note, price, public))
    user_ids = [row[0] for row in conn.execute("SELECT id FROM users ORDER BY id")]
    names = [product[0] for product in products if product[3]]
    # Orders 1-8 rotate through the four demo accounts, so each of them owns two.
    for index in range(max(60, len(user_ids))):
        owner = user_ids[index % 4] if index < 8 else rng.choice(user_ids)
        address = conn.execute("SELECT address FROM users WHERE id = ?", (owner,)).fetchone()[0]
        conn.execute(
            "INSERT INTO orders (user_id, item, total, ship_to, card_last4) VALUES (?,?,?,?,?)",
            (owner, rng.choice(names), round(rng.uniform(10, 300), 2), address, f"{rng.randrange(10000):04d}"),
        )
    conn.execute("INSERT INTO reviews (product_id, author, text) VALUES (1, 'alice', 'Lovely light, and quiet.')")
    conn.execute("INSERT INTO settings VALUES ('staff_discount', ?)", (marker + staff_code,))
    conn.commit()
    conn.close()
    return path


def outdated(path):
    """Whether a database comes from an older shop, without a table this one needs."""
    conn = sqlite3.connect(path)
    try:
        there = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    finally:
        conn.close()
    return not set(re.findall(r"CREATE TABLE (?:IF NOT EXISTS )?(\w+)", SCHEMA)) <= there


if __name__ == "__main__":
    create(sys.argv[1] if len(sys.argv) > 1 else "novashop.db", fake_people(200, seed=1))
