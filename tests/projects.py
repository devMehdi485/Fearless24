"""Two small projects as they could lie in anybody's repository. Vulnerable on purpose, for tests only.
They are texts here and run only in locked containers."""

PYTHON = {
    "README.md": "# Bookshop\n",
    "shop/__init__.py": "",
    "shop/main.py": '''import os
import sqlite3
import subprocess

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse

from shop.store import find_books, open_store

app = FastAPI()
SESSIONS = {}
FOLDER = "/tmp/covers"
os.makedirs(FOLDER, exist_ok=True)
with open(os.path.join(FOLDER, "one.txt"), "w") as cover:
    cover.write("a blue cover")


def reader(request):
    return SESSIONS.get(request.cookies.get("session"))


@app.post("/login")
async def login(request: Request):
    body = await request.json()
    if body.get("password") != f"{body.get('name')}-test-only":
        raise HTTPException(401)
    answer = RedirectResponse("/", 303)
    SESSIONS[body["name"]] = body["name"]
    answer.set_cookie("session", body["name"])
    return answer


@app.get("/")
def home():
    rows = open_store().execute("SELECT text FROM notes").fetchall()
    return HTMLResponse("<h1>Books</h1>" + "".join(f"<p>{row[0]}</p>" for row in rows))


@app.get("/books")
def books(title: str = ""):
    return [{"title": row[0]} for row in find_books(title)]


@app.post("/notes")
async def note(request: Request):
    body = await request.json()
    store = open_store()
    store.execute("INSERT INTO notes VALUES (?)", (body["text"],))
    store.commit()
    return {"saved": True}


@app.get("/hello")
def hello(name: str = "you"):
    return HTMLResponse(f"<h1>Hello {name}</h1>")


@app.get("/cover")
def cover(file: str = "one.txt"):
    path = os.path.join(FOLDER, file)
    if not os.path.isfile(path):
        raise HTTPException(404)
    return FileResponse(path)


@app.get("/count")
def count(word: str = "blue"):
    done = subprocess.run(f"grep -c {word} {FOLDER}/one.txt", shell=True, capture_output=True, text=True)
    return {"count": done.stdout}


@app.get("/leave")
def leave(to: str = "/"):
    return RedirectResponse(to)


@app.get("/loans/{loan_id}")
def loan(loan_id: int, request: Request):
    name = reader(request)
    if name is None:
        raise HTTPException(401)
    row = open_store().execute("SELECT id, reader, title FROM orders WHERE id = ?", (loan_id,)).fetchone()
    if row is None:
        raise HTTPException(404)
    return {"id": row[0], "title": row[2]}


@app.get("/report")
def report(x_user_role: str = Header("")):
    if x_user_role != "admin":
        raise HTTPException(403)
    return {"loans": 3}
''',
    "shop/store.py": '''import os
import sqlite3

PATH = "/tmp/books.db"


def open_store():
    new = not os.path.exists(PATH)
    store = sqlite3.connect(PATH)
    if new:
        store.executescript("""CREATE TABLE books (title TEXT); CREATE TABLE notes (text TEXT); CREATE TABLE orders (id INTEGER, reader TEXT, title TEXT);
            INSERT INTO books VALUES ('Sand'), ('Sea'), ('O''Brien'); INSERT INTO orders VALUES (1, 'ada', 'Sand'), (2, 'bob', 'Sea'), (3, 'ada', 'Sea');""")
    return store


def find_books(title):
    query = f"SELECT title FROM books WHERE title LIKE '%{title}%' ORDER BY title"
    return open_store().execute(query).fetchall()
''',
    "fearless24.json": '''{"start": "exec python -m uvicorn shop.main:app --host 127.0.0.1 --port 8000",
 "accounts": [{"method": "POST", "path": "/login", "json": {"name": "ada", "password": "ada-test-only"}}, {"method": "POST", "path": "/login", "json": {"name": "bob", "password": "bob-test-only"}}],
 "requests": [{"method": "GET", "path": "/books", "query": {"title": "S"}}, {"method": "GET", "path": "/books", "query": {"title": "O'Brien"}}, {"method": "GET", "path": "/cover"},
              {"method": "GET", "path": "/count"}, {"method": "GET", "path": "/hello", "query": {"name": "Zoe"}}, {"method": "GET", "path": "/loans/1", "account": 0}, {"method": "GET", "path": "/leave"}]}''',
}

PHP = {
    "public/index.php": '''<?php
$db = new PDO("sqlite:/tmp/shop.db");
$db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$db->exec("CREATE TABLE IF NOT EXISTS books (title TEXT)");
if (!$db->query("SELECT COUNT(*) FROM books")->fetchColumn()) {
    $db->exec("INSERT INTO books VALUES ('Sand'), ('Sea')");
}
$q = $_GET['q'] ?? '';
echo "<h1>Results for $q</h1>";
foreach ($db->query("SELECT title FROM books WHERE title LIKE '%$q%'") as $row) {
    echo '<p>' . htmlspecialchars($row['title']) . '</p>';
}
''',
    "public/read.php": '''<?php
readfile("/app/texts/" . ($_GET['file'] ?? 'one.txt'));
''',
    "public/lines.php": '''<?php
system("grep -c " . ($_GET['word'] ?? 'sun') . " /app/texts/one.txt");
''',
    "texts/one.txt": "the sun\nthe sea\n",
}
