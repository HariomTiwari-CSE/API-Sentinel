"""Synthetic labelled traffic against a deliberately BOLA-vulnerable fake API.

Contains: 8 benign shoppers (one uses deep links), an admin, a BOLA attacker that
enumerates order IDs, and a BFLA attacker that calls admin functions.
"""
from __future__ import annotations

import random

BENIGN_USERS = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi"]


def generate(seed: int = 7) -> list[dict]:
    rng = random.Random(seed)
    ips = {u: f"10.0.0.{11 + i}" for i, u in enumerate(BENIGN_USERS)}
    ips.update({"mallory": "203.0.113.50", "trudy": "198.51.100.77", "root": "10.0.9.1"})

    orders: dict[int, str] = {}
    next_id = 1001
    for user in BENIGN_USERS:  # 1001-1024
        for _ in range(3):
            orders[next_id] = user
            next_id += 1
    
    for _ in range(2):  # 1025-1026
        orders[next_id] = "mallory"
        next_id += 1
    for _ in range(4):  # 1027-1030 belong to a user who never appears in traffic
        orders[next_id] = "ghost"
        next_id += 1
    created_id = [1041]  # 1031-1040 do not exist

    events: list[dict] = []

    def emit(ts, user, role, method, path, status, resp=None, label="benign", req=None):
        events.append(
            {
                "ts": round(ts, 3), "user": user, "method": method, "path": path,
                "status": status, "req_body": req, "resp_body": resp,
                "latency_ms": round(rng.uniform(8, 40), 1),
                "src_ip": ips[user], "role": role, "label": label,
            }
        )
    def order_body(oid):
        return {"id": oid, "total": round(rng.uniform(10, 500), 2),
                "status": rng.choice(["paid", "shipped", "pending"])}

    def mine(user):
        return [i for i, owner in orders.items() if owner == user]

    def shopper(user, t, idx, deeplink=False):
        own = mine(user)

        if not deeplink:
            t += rng.uniform(1, 3)
            emit(t, user, "user", "GET", "/api/orders", 200, {"data": [{"id": i} for i in own]})
        for oid in own:
            t += rng.uniform(1, 4)
            emit(t, user, "user", "GET", f"/api/orders/{oid}", 200, order_body(oid))
        t += rng.uniform(1, 4)
        emit(t, user, "user", "GET", f"/api/orders/{own[0]}/billing", 200,
             {"id": own[0] * 10, "order_id": own[0], "amount": round(rng.uniform(10, 500), 2)})
        t += rng.uniform(1, 4)
        emit(t, user, "user", "GET", "/api/profile", 200, {"id": 500 + idx, "name": user})
        for _ in range(2):
            pid = rng.randint(1, 200)
            t += rng.uniform(1, 3)
            emit(t, user, "user", "GET", f"/api/products/{pid}", 200, {"id": pid})
        if rng.random() < 0.5:
            new = created_id[0]
            created_id[0] += 1
            orders[new] = user
            t += rng.uniform(1, 3)
            emit(t, user, "user", "POST", "/api/orders", 201, {"id": new}, req={"item": "book"})
            t += rng.uniform(1, 3)
            emit(t, user, "user", "GET", f"/api/orders/{new}", 200, order_body(new))

    for idx, user in enumerate(BENIGN_USERS):
        shopper(user, rng.uniform(0, 40), idx, deeplink=(user == "heidi"))

    # admin using admin functions and reading arbitrary orders (legitimate)
    for k, t in enumerate((20, 35, 50)):
        emit(t, "root", "admin", "GET", "/api/admin/users", 200, {"data": [{"id": 1}]})
        emit(t + 1, "root", "admin", "DELETE", f"/api/users/{900 + k}", 204)
        oid = rng.choice(list(orders)[:24])
        emit(t + 2, "root", "admin", "GET", f"/api/orders/{oid}", 200, order_body(oid))

    # BOLA attacker: legit browsing, then ID enumeration
    own = mine("mallory")
    emit(90, "mallory", "user", "GET", "/api/orders", 200, {"data": [{"id": i} for i in own]})

    for k, oid in enumerate(own):
        emit(91 + k, "mallory", "user", "GET", f"/api/orders/{oid}", 200, order_body(oid))
    for k, oid in enumerate(range(1001, 1041)):
        ts = 100 + 0.25 * k
        if oid in orders:
            label = "benign" if orders[oid] == "mallory" else "bola_attack"
            emit(ts, "mallory", "user", "GET", f"/api/orders/{oid}", 200, order_body(oid), label)
        else:
            emit(ts, "mallory", "user", "GET", f"/api/orders/{oid}", 404, {"error": "not found"}, "bola_attack")

    # BFLA attacker: normal user calling admin functions
    emit(118, "trudy", "user", "GET", "/api/profile", 200, {"id": 700, "name": "trudy"})
    emit(125, "trudy", "user", "GET", "/api/admin/users", 200, {"data": [{"id": 1}]}, "bfla_attack")
    emit(126, "trudy", "user", "GET", "/api/admin/reports", 200, {"data": []}, "bfla_attack")
    emit(127, "trudy", "user", "DELETE", "/api/users/42", 204, None, "bfla_attack")

    events.sort(key=lambda e: e["ts"])
    return events
