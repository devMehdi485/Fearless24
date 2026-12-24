"""NovaShop: the deliberately vulnerable demo shop that Fearless24 protects.

DO NOT expose this app to a network. It ships with five real vulnerabilities so
that the immune system has something to detect, trap and patch:

  SQL injection      login, product search
  XSS                search page (reflected), product page (stored)
  IDOR               order details
  Brute force        login has no throttling
  Data exfiltration  any signed-in user can dump the customer directory
"""
import hashlib
import os
import secrets
import sqlite3

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

DB_PATH = os.environ.get("NOVASHOP_DB", "novashop.db")

app = FastAPI(title="NovaShop", docs_url=None, redoc_url=None, openapi_url=None)


class LoginBody(BaseModel):
    username: str
    password: str


class ReviewBody(BaseModel):
    author: str
    text: str


def db():
    conn = sqlite3.connect(DB_PATH, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password):
    return hashlib.sha256(("novashop:" + password).encode()).hexdigest()


def current_user(authorization):
    token = (authorization or "").removeprefix("Bearer ").strip()
    conn = db()
    row = conn.execute(
        "SELECT users.* FROM sessions JOIN users ON users.id = sessions.user_id WHERE token = ?",
        (token,),
    ).fetchone()
    conn.close()
    if row is None:
        raise HTTPException(401, "Sign in first")
    return row


def page(title, body):
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>" + title + "</title></head>"
        "<body><h1>NovaShop</h1>" + body + "</body></html>"
    )


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
def home():
    conn = db()
    rows = conn.execute("SELECT id, name, price FROM products WHERE public = 1").fetchall()
    conn.close()
    items = "".join(f"<li><a href='/products/{row['id']}'>{row['name']}</a> ${row['price']}</li>" for row in rows)
    return HTMLResponse(page("NovaShop", f"<ul>{items}</ul>"))


@app.post("/api/login")
def login(body: LoginBody):
    conn = db()
    password_hash = hash_password(body.password)
    row = conn.execute(
        f"SELECT * FROM users WHERE username = '{body.username}' AND password_hash = '{password_hash}'"
    ).fetchone()
    if row is None:
        conn.close()
        raise HTTPException(401, "Wrong username or password")
    token = secrets.token_hex(24)
    conn.execute("INSERT INTO sessions (token, user_id) VALUES (?, ?)", (token, row["id"]))
    conn.commit()
    conn.close()
    return {"token": token, "user_id": row["id"], "username": row["username"], "role": row["role"]}


@app.get("/api/me")
def me(authorization: str = Header(default="")):
    user = current_user(authorization)
    return {"id": user["id"], "username": user["username"], "email": user["email"], "role": user["role"]}


@app.get("/api/products")
def products(search: str = ""):
    conn = db()
    rows = conn.execute(
        f"SELECT id, name, description, price FROM products WHERE public = 1 AND name LIKE '%{search}%'"
    ).fetchall()
    conn.close()
    return {"products": [dict(row) for row in rows]}


@app.get("/search", response_class=HTMLResponse)
def search_page(q: str = ""):
    conn = db()
    rows = conn.execute("SELECT id, name FROM products WHERE public = 1 AND name LIKE ?", (f"%{q}%",)).fetchall()
    conn.close()
    items = "".join(f"<li><a href='/products/{row['id']}'>{row['name']}</a></li>" for row in rows)
    return HTMLResponse(page("Search", f"<p>Results for: {q}</p><ul>{items}</ul>"))


@app.get("/products/{product_id}", response_class=HTMLResponse)
def product_page(product_id: int):
    conn = db()
    product = conn.execute("SELECT * FROM products WHERE id = ? AND public = 1", (product_id,)).fetchone()
    reviews = conn.execute("SELECT author, text FROM reviews WHERE product_id = ?", (product_id,)).fetchall()
    conn.close()
    if product is None:
        raise HTTPException(404, "No such product")
    items = "".join(f"<li><b>{review['author']}</b>: {review['text']}</li>" for review in reviews)
    return HTMLResponse(page(product["name"], f"<p>{product['description']}</p><h2>Reviews</h2><ul>{items}</ul>"))


@app.post("/api/products/{product_id}/reviews", status_code=201)
def add_review(product_id: int, body: ReviewBody):
    conn = db()
    conn.execute(
        "INSERT INTO reviews (product_id, author, text) VALUES (?, ?, ?)", (product_id, body.author, body.text)
    )
    conn.commit()
    conn.close()
    return {"status": "published"}


@app.get("/api/orders")
def my_orders(authorization: str = Header(default="")):
    user = current_user(authorization)
    conn = db()
    rows = conn.execute("SELECT id, item, total FROM orders WHERE user_id = ?", (user["id"],)).fetchall()
    conn.close()
    return {"orders": [dict(row) for row in rows]}


@app.get("/api/orders/{order_id}")
def order_details(order_id: int, authorization: str = Header(default="")):
    user = current_user(authorization)
    conn = db()
    order = conn.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    conn.close()
    if order is None:
        raise HTTPException(404, "No such order")
    return {"viewer": user["username"], "order": dict(order)}


@app.get("/api/customers")
def customers(limit: int = 20, offset: int = 0, authorization: str = Header(default="")):
    user = current_user(authorization)
    conn = db()
    rows = conn.execute(
        "SELECT id, username, email, phone, address FROM users ORDER BY id LIMIT ? OFFSET ?", (limit, offset)
    ).fetchall()
    conn.close()
    return {"viewer": user["username"], "customers": [dict(row) for row in rows]}
