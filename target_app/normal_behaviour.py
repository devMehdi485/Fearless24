"""What NovaShop must keep doing for honest users.

The sandbox runs these checks against every candidate patch, so a "fix" that
simply breaks a feature is rejected. Each check gets an httpx.Client.
"""


def _login(client, username, password):
    reply = client.post("/api/login", json={"username": username, "password": password})
    assert reply.status_code == 200, f"{username} could not sign in ({reply.status_code})"
    return {"Authorization": "Bearer " + reply.json()["token"]}


def check_home_lists_public_products(client):
    text = client.get("/").text
    assert "Aurora Lamp" in text and "Project Eclipse" not in text


def check_product_search_finds_matches(client):
    names = [item["name"] for item in client.get("/api/products", params={"search": "lamp"}).json()["products"]]
    assert names == ["Aurora Lamp"], names


def check_empty_search_lists_the_catalogue(client):
    assert len(client.get("/api/products").json()["products"]) == 5


def check_search_accepts_an_apostrophe_or_reports_no_match(client):
    # An honest shopper may type O'Neill. The unpatched app crashes on it, so this
    # check is advisory: the runner only counts it when the original app passes it.
    assert client.get("/api/products", params={"search": "O'Neill"}).status_code == 200


def check_search_page_shows_the_query(client):
    reply = client.get("/search", params={"q": "mug"})
    assert reply.status_code == 200 and "mug" in reply.text and "Terra Mug" in reply.text


def check_wrong_password_is_refused(client):
    assert client.post("/api/login", json={"username": "bob", "password": "nope"}).status_code == 401


def check_a_typo_does_not_lock_the_account(client):
    for _ in range(2):
        client.post("/api/login", json={"username": "alice", "password": "typo"})
    _login(client, "alice", "alice-demo")


def check_profile(client):
    reply = client.get("/api/me", headers=_login(client, "alice", "alice-demo"))
    assert reply.json()["username"] == "alice"


def check_customer_sees_own_orders(client):
    headers = _login(client, "alice", "alice-demo")
    orders = client.get("/api/orders", headers=headers).json()["orders"]
    assert orders, "alice should own orders"
    detail = client.get(f"/api/orders/{orders[0]['id']}", headers=headers)
    assert detail.status_code == 200 and detail.json()["order"]["id"] == orders[0]["id"]


def check_orders_need_a_session(client):
    assert client.get("/api/orders/1").status_code == 401


def check_admin_can_use_the_customer_directory(client):
    reply = client.get("/api/customers", params={"limit": 10}, headers=_login(client, "admin", "nova-admin-demo"))
    assert reply.status_code == 200 and len(reply.json()["customers"]) == 10


def check_reviews_are_published_and_shown(client):
    reply = client.post("/api/products/3/reviews", json={"author": "bob", "text": "Keeps coffee hot"})
    assert reply.status_code == 201
    text = client.get("/products/3").text
    assert "Keeps coffee hot" in text and "bob" in text


CHECKS = [value for name, value in list(globals().items()) if name.startswith("check_")]
