# `detector/` — Behavioral BOLA & BFLA Detection Module

> **Language:** Python 3 (zero third-party dependencies — sirf Python standard library)  
> **OWASP Coverage:** `API1:2023` (BOLA) aur `API5:2023` (BFLA)

---

## 1. Detector Kya Karta Hai?

Jab `parser/` raw network traffic ko clean HTTP `Record` mein badal deta hai, tab `detector/` un records ko check karke yeh pata lagata hai ki koi user **authorization rules tod raha hai ya nahi**.

Is module ka kaam sirf payload read karna nahi, balki **user behaviour aur ownership** track karna hai:
1. **Ownership Learning (`OwnershipMap`):** Jab server kisi user ko `GET /api/orders` ya `POST /api/orders` mein object IDs (jaise `1001`, `1002`) deta hai, toh detector yaad rakh leta hai ki ye IDs kis user ke hain.
2. **BOLA Detection (`BolaDetector`):** Agar User A kisi aise object ID ko access karne ki koshish kare jo usse kabhi assign nahi hui (ya jo User B ki hai), ya lagatar `1001, 1002, 1003, 1004` jaise IDs guess kare, toh BOLA alert/block nikalta hai.
3. **BFLA Detection (`BflaDetector`):** Agar normal `"user"` role wala caller kisi `"admin"` ya `"internal"` endpoint ko call kare (explicit rule se ya traffic se seekhe hue privileged pattern se), toh BFLA pakda jata hai.
4. **Verdict Engine (`VerdictEngine`):** Har finding par decide karta hai ki sirf `"alert"` bhejna hai ya `"block"` order (`BlocklistSink`) trigger karna hai.

---

## 2. BOLA aur BFLA ka Simple Example

### BOLA (`OWASP API1` — Broken Object Level Authorization)
- **Normal flow:** Alice ne login kiya, `GET /api/orders` call kiya, server ne usse order `1001` diya. `OwnershipMap` note kar leta hai: `alice -> orders:1001`.
- **Attack:** Ab Alice URL badal kar `GET /api/orders/1002` call karti hai (jo Bob ka order hai), ya `1001..1040` loop chala kar IDs scan karti hai.
- **Detector action:** `BolaDetector` dekhta hai `1002` Bob ko issued hua tha (`object_issued_to_other_user`, `severity="critical"`) ya lagatar unauthorized IDs hit ho rahe hain (`id_enumeration`, `severity="high"`). `VerdictEngine` ise `action="block"` ya `"alert"` mark karta hai.

### BFLA (`OWASP API5` — Broken Function Level Authorization)
- **Rule / Learned Privilege:** `/identity/api/v2/admin/users` ya `/api/admin/users` sirf `role == "admin"` ke liye allowed hai. Iske alawa agar koi route (jaise `DELETE /api/users/{id}`) sirf `"admin"` callers dwara successfully use hota raha hai (`min_samples >= 3`), toh detector use bhi privileged maan leta hai.
- **Attack:** Normal user Carol (`role="user"`) `GET /identity/api/v2/admin/users` call karti hai.
- **Detector action:** `BflaDetector` `role_not_allowed` (`OWASP API5`) flag karta hai.

---

## 3. Input aur Output Contract

### Input: `Record` (Rust `parser/` se aane wala JSON / dict)
`DetectorEngine.process(rec)` dono accept karta hai: `detector.models.Record` object ya raw `dict` (jise `Record.from_dict()` normalize karta hai):
```json
{
  "ts": 1731312000.104,
  "user": "user_101",
  "role": "user",
  "method": "GET",
  "path": "/workshop/api/shop/orders/1002",
  "status": 200,
  "req_body": null,
  "resp_body": {"id": 1002, "owner": "user_102"},
  "latency_ms": 14.25,
  "src_ip": "10.0.0.77"
}
```
- **Safe Boundary Handling:** Agar `req_body` / `resp_body` JSON string ke roop mein aaye (e.g. `'{"id": 1002}'`), `coerce_json_body()` use safely parse kar leta hai; plain-text ya `null` bodies crash nahi kartin.
- **Orphan / Malformed Records:** `method == "UNKNOWN"`, empty `path`, `NaN` timestamps, ya missing fields safely ignore/default hote hain.

### Output: `Finding` (Downstream `masking/` aur `dashboard/` ke liye) + `BlocklistSink`
```json
{
  "type": "BOLA",
  "owasp": "API1",
  "user": "user_101",
  "src_ip": "10.0.0.77",
  "endpoint": "GET /workshop/api/shop/orders/{id}",
  "severity": "critical",
  "action": "block",
  "reason": "object_issued_to_other_user",
  "ts": 1731312000.104,
  "evidence": {
    "resource": "orders",
    "object_id": "1002",
    "status": 200,
    "owner_count": 1,
    "verdict_policy": "severity_threshold",
    "block_key": "10.0.0.77",
    "ttl_s": 300
  }
}
```
- Jab `action == "block"` hota hai, `VerdictEngine` configured `BlocklistSink` (`InMemorySink` ya `JsonlSink`, aur aage chal kar Linux eBPF `sensor/` map) par `sink.block(key, reason, ttl_s, ts)` call karta hai.

---

## 4. Important Files

| File | Kaam |
| :--- | :--- |
| `__init__.py` | Package exports (`DetectorEngine`, `EngineConfig`, `Record`, `Finding`, etc.) |
| `models.py` | `Record`, `Finding`, `SEVERITY_ORDER`, aur safe JSON/type coercion (`Record.from_dict`) |
| `normalize.py` | `parse_path()` — query/fragment strip karke `/orders/{id}`, `resource`, `object_id`, `learn_resource` nikalta hai |
| `ownership.py` | `OwnershipMap` — response bodies se owned IDs seekhna aur authorization check karna |
| `bola.py` | `BolaDetector` & `BolaConfig` — cross-user access aur sequential/distinct/404 enumeration detection |
| `bfla.py` | `BflaDetector`, `BflaConfig` & `Rule` — explicit admin/internal rules + learned privilege detection |
| `verdict.py` | `VerdictEngine`, `VerdictConfig`, `BlocklistSink`, `InMemorySink`, `JsonlSink` |
| `engine.py` | `DetectorEngine` & `EngineConfig` — unified single entry point (`process` / `process_stream`) |
| `io.py` | `load_jsonl()` aur `dump_jsonl()` helpers |
| `simulate.py` | Synthetic labelled traffic generator (`generate(seed=7)`) |
| `tests/test_detector.py` | Unit tests (imports, normalization, ownership, BOLA, BFLA, malformed inputs, verdicts) |

---

## 5. Run & Test Commands

Repo root se run karein:
```bash
# Syntax / bytecode compile check
python -m compileall -q detector

# Unit tests run karein
python -m unittest discover -s detector/tests -v
```

---

## 6. Current Limitations

1. **Deterministic Heuristics (No ML/AI Model Yet):** Detection stateful ownership mapping, sliding-window enumeration counts, aur role/privilege rules par based hai — isme abhi koi trained machine-learning model nahi hai.
2. **In-Memory State:** `OwnershipMap`, `_attempts`, aur `_roles_seen` single-process Python memory mein rehte hain (process restart par reset ho jate hain).
3. **Sensor / Pipeline Bridge Pending:** `BlocklistSink` abhi `InMemorySink` ya `JsonlSink` mein block orders likhta hai; Linux eBPF XDP `BLOCKLIST_MAP` (`sensor/`) aur Python backend orchestrator ke saath live wiring aage ke integration steps mein hogi.
