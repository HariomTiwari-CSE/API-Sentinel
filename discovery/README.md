# `discovery/` — Shadow API Discovery & OpenAPI Schema Inference Engine

> **Language:** Python 3 (sirf Python standard library — optional `PyYAML` support agar installed ho)  
> **OWASP Coverage:** `API9:2023` (Improper Inventory Management)

---

## 1. Discovery Engine Kya Karta Hai?

Modern microservices mein developers naye endpoints add karte rehte hain aur purane routes bhool jate hain. `discovery/` engine live API traffic (`Record` stream) ko observe karke teen main kaam karta hai:

1. **Endpoint Inventory & Normalization:** Har request ke raw URL (jaise `/workshop/api/shop/orders/1002?expand=1`) ko clean route template (`/workshop/api/shop/orders/{order_id}`) mein normalize karta hai, bina `/v1/` ya `/v2/` jaise API versions ko ID samjhe.
2. **Automatic OpenAPI 3.0 Schema Inference:** Observed requests, query parameters, JSON request bodies, aur HTTP responses (`200`, `201`, `404`, etc.) ko merge karke ek deterministic **OpenAPI 3.0.3** specification (JSON ya YAML) infer karta hai — bina secrets ya PII leak kiye.
3. **Baseline Comparison (`Shadow` & `Zombie` Detection):** Official baseline OpenAPI spec (jaise `testbed/openapi.yaml`) ke saath live traffic compare karke undocumented **Shadow APIs** aur lambi inactivity wale **Zombie API candidates** ko flag karta hai.

---

## 2. Shadow API aur Zombie API Kya Hote Hain?

- **Shadow API (`SHADOW_API`):** Aisa endpoint ya HTTP method jo live traffic mein chal raha hai, par company ke official OpenAPI documentation (`openapi.yaml`) mein **likha hi nahi hai** (jaise forgotten debug route `GET /api/v1/debug/users`). Kyunki security team ko iska pata hi nahi hota, ye aksar unprotected rehta hai.
- **Zombie API Candidate (`ZOMBIE_API_CANDIDATE`):** Aisa endpoint jo official OpenAPI doc mein maujood hai (aur shayad deprecated ya purana ho), par ek configurable inactivity period (`zombie_inactivity_s`) ke dauran us par **koi traffic nahi aaya**. Short capture mein koi route quiet ho toh turant zombie nahi maana jata — sirf poora inactivity window guzarne par hi candidate flag hota hai.

---

## 3. Input aur Output Contract

### Input
- `DiscoveryEngine.observe(record)` / `DiscoveryEngine.process(record)` / `process_stream(records)` accept karte hain:
  - `detector.models.Record` object
  - Compatible `dict` (`ts`, `user`, `method`, `path`, `status`, `req_body`, `resp_body`, `latency_ms`, `src_ip`, `role`)
- Malformed records, `None`, missing fields, ya orphan records (`method == "UNKNOWN"`) safely ignore/count hote hain; pipeline crash nahi hota.

### Output
- **`DiscoveryFinding` (`OWASP API9`):**
  - `type`: `"SHADOW_API"` ya `"ZOMBIE_API_CANDIDATE"`
  - `endpoint`: e.g. `"GET /api/v1/debug/users"`
  - `severity`: `"high"` (`SHADOW_API`), `"low"`/`"medium"` (`ZOMBIE_API_CANDIDATE`)
  - `action`: `"alert"`
  - `evidence`: `method`, `endpoint`, `first_seen`, `last_seen`, `request_count`, `in_baseline`, aur zombie ke liye `inactivity_seconds`.
  - **Deduplication:** Ek hi endpoint par har request par duplicate findings nahi bante — ek `(type, method, canonical_key)` ke liye sirf ek finding emit hota hai aur uska `request_count` / `last_seen` update hota rehta hai.
- **Inferred OpenAPI Document (`generate_openapi()` / `export_openapi("json" | "yaml")`):**
  - Valid deterministic OpenAPI 3.0.3 JSON/YAML with `x-inferred: true`, `x-authoritative: false`, `x-observed-samples`, aur `x-uncertainty` labels.

---

## 4. Schema Kaise Infer Hota Hai?

1. **Path & Query Params:** Numeric IDs (`1002`), UUIDs, hex IDs, aur prefixed IDs (`ord_123`) parameter ban jate hain (`{order_id}` -> `integer` ya `string`/`uuid`), jabki `v1`/`v2` preserve rehte hain. Query parameters ke values se `boolean`, `integer`, `number`, ya `string` infer hota hai (raw secret values example mein nahi store hote).
2. **JSON Body Inference:** `req_body` aur per-status `resp_body` recursively scan hokar `object`, `array`, `integer`, `number`, `boolean`, `string` types nikalte hain. Multiple requests aane par `integer` + `number` automatically `number` mein merge hota hai, optional fields `required` list se bahar nikalte hain, aur mixed types `oneOf` + `x-inferred-uncertainty` mark hote hain.
3. **Secret & PII Redaction:** OpenAPI `example` values generate karne se pehle `redact.py` JWT tokens, `Bearer` headers, API keys, passwords, emails, SSNs, credit cards, aur phones ko `[REDACTED_*]` mein badal deta hai.

---

## 5. Important Files

| File | Responsibility |
| :--- | :--- |
| `__init__.py` | Public API exports (`DiscoveryEngine`, `DiscoveryConfig`, `DiscoveryFinding`, etc.) |
| `models.py` | `DiscoveryConfig`, `NormalizedRecord` (safe input coercion), `DiscoveryFinding` |
| `normalize.py` | `normalize_route()` aur `canonicalize_openapi_path()` (version-safe ID normalization + query parsing) |
| `redact.py` | `sanitize_example()` & `sanitize_text()` (secrets/PII ko OpenAPI examples se rokna) |
| `openapi.py` | Recursive JSON schema inference/merging, stdlib YAML/JSON loader & deterministic exporter |
| `engine.py` | `DiscoveryEngine` (`observe`, `process`, `compare_baseline`, `generate_openapi`, `export_openapi`, `get_findings`, `get_inventory`) |
| `tests/test_discovery.py` | Unit tests (`unittest`) — normalization, schema inference, Shadow/Zombie, redaction, deduplication |

---

## 6. Run & Test Commands

Repo root se run karein:
```bash
# Syntax / bytecode compile check
python -m compileall -q discovery

# Discovery unit tests run karein
python -m unittest discover -s discovery/tests -v
```

---

## 7. Current Limitations

1. **Non-Authoritative Inferred Schema:** Traffic-se-generated OpenAPI schema sirf observed requests par based hai — unseen status codes, optional fields, authentication securitySchemes, ya unvisited endpoints usme nahi honge (`x-authoritative: false` explicitly set hai).
2. **Zombie Candidate vs. Definitive Zombie:** Inactivity check sirf observation window ke dauran absence dekhta hai; koi rarely-called endpoint (e.g. yearly report) `ZOMBIE_API_CANDIDATE` ban sakta hai jab tak team verify na kare.
3. **YAML Subset Fallback:** Agar environment mein `PyYAML` (`yaml`) installed nahi hai, toh `openapi.py` ek built-in stdlib YAML parser/serializer use karta hai jo standard OpenAPI 3.0 YAML cover karta hai, par complex YAML anchors/aliases (`&`/`*`) ke liye `PyYAML` recommended hai.
4. **In-Memory State & Pipeline Integration:** Learned endpoints aur deduplicated findings abhi single-process memory mein rehte hain; live Python backend orchestrator aur `masking/server.py` ke saath wiring aage ke prompts mein hogi.
