# API-Sentinel — Master Architecture & Developer Walkthrough (Hinglish)

> **Project 1:** API-Sentinel (Runtime eBPF-Powered API Security & Zero-Trust Posture Management Engine)
> **Integration Branch:** `integration/api-sentinel`
> **Audience:** Team members aur reviewers jo samajhna chahte hain ki pura system andar se ek-saath kaise kaam karta hai.

---

## 1. Sabse Pehle: Poora System Ek Example Se Samjhein

Maan lijiye `user_101` (Prince) ne e-commerce API testbed (`testbed/app/server.py`) par login kiya aur ab woh chupke se `user_102` (Hariom) ka order `#1002` padhne ki koshish karta hai: `GET /workshop/api/shop/orders/1002`.

Yahan step-by-step exact flow dekhein ki API-Sentinel is attack ko kaise pakadta hai:

1. **Packet Capture (`sensor/`):**
   - **Linux par:** Kernel ke Traffic Control (`tc_ingress` / `tc_egress` in `sensor/ebpf/src/main.rs`) hooks socket packet ki copy lete hain (app code change kiye bina) aur `SensorPacketEvent` (`2120` bytes) ko kernel Ring Buffer ke through `sensor/agent` ko bhejte hain. Agent `RawFragment` JSON emit karta hai:
     `{"connection_id": "10.0.0.77:45110->10.0.0.1:8888", "ts": ..., "direction": "ingress", "payload": "GET /workshop/api/shop/orders/1002 HTTP/1.1\r\nAuthorization: Bearer <JWT>..."}`
   - **Windows par:** `sensor/replay.py` offline saved `2120`-byte frames decode karke wahi exact `RawFragment` dict banata hai (`MOCK/REPLAY` mode).

2. **HTTP Reconstruction (`parser/`):**
   - Fragment chunks Rust parser (`StreamReassembler` in [parser/src/reassembler.rs](parser/src/reassembler.rs) via [sentinel_parser.rs](parser/src/bin/sentinel_parser.rs)) mein jate hain.
   - Parser HTTP request headers + body jodta hai, JWT token ke `sub`/`role` claims read karta hai (`user="user_101"`, `role="user"`), matching `200 OK` response pair karta hai, `latency_ms` measure karta hai, aur `Record` JSON line emit karta hai:
     `{"ts": ..., "user": "user_101", "role": "user", "method": "GET", "path": "/workshop/api/shop/orders/1002", "status": 200, "resp_body": {"id": 1002, "email": "hariom@crapi.local", "card_number": "5500-..."}, "latency_ms": 1.2, "src_ip": "10.0.0.77"}`

3. **Backend Orchestration (`backend/`):**
   - [backend/pipeline.py](backend/pipeline.py) (`ApiSentinelBackend`) [backend/models.py](backend/models.py) (`validate_record`) se Record verify karta hai aur **teen analysis engines ko parallel bhejta hai**:
     - **`detector/`:** `OwnershipMap` pehle hi seekh chuka tha ki order `1002` Hariom (`user_102`) ko issue hua tha (`GET /workshop/api/shop/orders`). Ab `BolaDetector` dekhta hai `user_101` ne `orders:1002` access kiya (`object_issued_to_other_user`), isliye `Finding(type="BOLA", owasp="API1", severity="critical")` banta hai. `VerdictEngine` `action="block"` mark karta hai.
     - **`discovery/`:** `DiscoveryEngine` path ko `/workshop/api/shop/orders/{order_id}` banakar observed traffic schema update karta hai aur [testbed/openapi.yaml](testbed/openapi.yaml) se check karta hai. Kyunki ye route documented hai, BOLA par Discovery silence rakhta hai; par agar Prince `/api/v1/debug/users` call kare toh Discovery turant **`SHADOW_API` (`API9`, `action="alert"`)** nikalta hai.
     - **`ratelimit/`:** `RateLimitEngine` check karta hai ki kya IP `10.0.0.77` ya `user_101` burst limits ya bot scan rules tod raha hai (using bounded `OrderedDict` LRU+TTL state tables taaki DDoS se RAM full na ho).

4. **Proposed Decision vs. Confirmed Kernel Blocking:**
   - [backend/models.py](backend/models.py) har finding ko tag karta hai (`source_module`, `mode`, `enforcement_status`).
   - Windows / Replay mode mein `enforcement_active` **hamesha `False`** rehta hai — matlab `action="block"` ek **`proposed_decision_only`** hai (dry-run proposal).
   - Sirf Linux host par jab `sensor/agent` XDP hook lagakar `BLOCKLIST_V4`/`BLOCKLIST_V6` eBPF map update karta hai, tab packets `XDP_DROP` hokar `kernel_enforced` bante hain.

5. **PII Redaction & Safe API (`masking/`):**
   - Finding aur Record aage badhne se pehle `PIIMasker` (`masking/pii.py`) se guzarte hain: `hariom@crapi.local` → `h***@crapi.local`, `5500-0000-0000-0004` → `****-****-****-0004`, SSNs/JWTs/Passwords → `[REDACTED_*]`, jabki order ID `1002` (non-Luhn) preserve rehta hai.
   - Agar kabhi masker crash ho jaye, tab bhi fail-safe stub `[REDACTED_DUE_TO_MASKING_ERROR]` deta hai — raw secret leak nahi hone deta.
   - `masking/server.py` `/api/records` par kabhi raw `req_body`/`resp_body` nahi bhejta (`bodies_redacted: true` summary hi deta hai).

6. **SOC Dashboard (`dashboard/`):**
   - React + Vite dashboard (`dashboard/src/api/sentinelClient.js` & `App.jsx`) backend REST (`/health`, `/api/findings`, `/api/inventory`, `/api/records`, `/api/stats`) aur WebSocket (`/ws/findings`) se live findings aur inventory dikhata hai, aur offline mode par honest **"Offline Demo (Seed Data)"** badge dikhata hai.

---

## 2. Har Module Ki Deep-Dive Architecture & Verification Status

| Module | File Responsibilities | Verified What Works Now | Honest Caveat / Blocker |
| :--- | :--- | :--- | :--- |
| **`sensor/`** | `ebpf/src/main.rs` (`tc_ingress`/`tc_egress`, `XDP`), `agent/` (RingBuf + blocklist CLI), `common/src/lib.rs` (`2120B` ABI), `replay.py` | `cargo check --manifest-path sensor/Cargo.toml` (`exit 0`); `sensor/tests` (`3/3` pass on ABI & truncation) | Windows cannot run native eBPF or drop live kernel packets (requires Linux `>= 5.15`, Rust `nightly`, `bpf-linker`, root). |
| **`parser/`** | `request.rs`, `response.rs`, `auth.rs`, `models.rs`, `reassembler.rs`, `bin/sentinel_parser.rs` (JSONL CLI bridge) | Compliance & 1,500-iter fuzz Python mirrors pass (`exit 0`); CLI IPC tested in `backend/tests` | Windows host par MSVC `link.exe` missing hone se `cargo test` & binary compile blocked (`cargo fmt` App Control `os error 4551`). |
| **`backend/`** | `config.py`, `models.py` (validation + unified finding), `parser_bridge.py` (`RustParserCliAdapter`), `pipeline.py`, `demo.py` | `backend/tests` (`6/6` pass), `python -m backend.demo` (`exit 0`) | Raises explicit `ParserUnavailableError` if `sentinel-parser` binary missing — never invents parser records. |
| **`detector/`** | `ownership.py`, `bola.py`, `bfla.py`, `normalize.py`, `verdict.py`, `engine.py`, `simulate.py` | `detector/tests` (`7/7` pass), crAPI scenarios verified | Replay verdicts remain `proposed_decision_only`. |
| **`discovery/`** | `normalize.py` (`{order_id}` safe versioning), `openapi.py` (3.0.3 schema inference + stdlib YAML), `redact.py`, `engine.py` | `discovery/tests` (`6/6` pass), Shadow & Zombie candidate checks | Inferred schema is `x-authoritative: false`; complex YAML anchors need `PyYAML`; discovery never emits `block`. |
| **`ratelimit/`** | `limiters.py` (`BoundedStateTable`, TokenBucket, SlidingWindow, BusinessFlow), `bot.py`, `engine.py`, `models.py` | `ratelimit/tests` (`6/6` pass), `pipeline_perf.py` proves cap `<= 250` & TTL prune `0` | Heuristic detection based strictly on `Record` fields. |
| **`masking/`** | `pii.py` (`PIIMasker`), `server.py` (`TelemetryStore`, restricted CORS, paginated API, safe `/api/records`, WS) | `masking/tests` (**14/14 pass** in `.venv` with `fastapi` installed; 13 pass + 1 skip on stdlib-only Python) | Live REST/WS gateway requires `.venv` / `requirements.txt`. |
| **`dashboard/`** | `src/api/sentinelClient.js` (REST/WS + backoff + dedup), `src/App.jsx`, `vite.config.js` (`127.0.0.1:8000` proxy), `tests/sentinelClient.test.mjs` | `npm --prefix dashboard test` (`8/8` pass); `npm --prefix dashboard run build` (`dist/` in `1.18s`); live Vite + Uvicorn daemons started | Automated Chrome DevTools browser verification failed to attach (`DevToolsActivePort` missing when Chrome remote debugging disabled); open `http://localhost:5173/` manually to inspect UI. |
| **`testbed/`** | `app/server.py` (Flask crAPI), `openapi.yaml`, `attacks/`, `validate_offline.py`, `benchmarks/pipeline_perf.py`, `latency_audit.py` | `testbed/tests` (**14/14 pass** in `.venv`; 9 pass + 5 skip on stdlib); `validate_offline` passes 6 Python stages | Stage 2 (`parsing`) marks `BLOCKED/SKIPPED` when compiled Rust binary is unavailable; benchmarks are informational local Python replay numbers only. |

---

## 3. Inter-Module Contracts (Zero-Drift Schema Summary)

1. **`sensor/` → `parser/` (`RawFragment` JSON):**
   `connection_id`, `ts`, `direction` (`"ingress"` | `"egress"`), `payload` (`string` or byte array).
2. **`parser/` → `backend/` (`Record` JSON):**
   `ts`, `user`, `role`, `method`, `path`, `status`, `req_body`, `resp_body`, `latency_ms`, `src_ip`.
3. **`backend/` → `masking/` & `dashboard/` (`Finding` JSON):**
   `source_module`, `type`, `owasp`, `user`, `src_ip`, `endpoint`, `severity`, `action`, `enforcement_status` (`"proposed_decision_only"` | `"alert_only"` | `"kernel_enforced"`), `mode`, `reason`, `ts`, `evidence`, `pii_masked`, `redacted_fields`.

---

## 4. Team Runbooks (Windows & Linux)

### A. Windows Offline Validation & Security Scenarios
```bash
python -m testbed.validate_offline
python -m backend.demo
python -m testbed.benchmarks.pipeline_perf --records 2000 --cardinality 4000 --state-cap 250
```

### B. Dashboard + Backend Live Server (Local `.venv`)
```bash
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m uvicorn masking.server:app --host 127.0.0.1 --port 8000

# Doosre terminal mein:
cd dashboard
npm install
npm run dev    # Opens http://localhost:5173/
```

### C. Linux Live Sensor + Rust Parser Compilation
```bash
cargo test --manifest-path parser/Cargo.toml
cargo build --manifest-path parser/Cargo.toml --bin sentinel-parser --release
cargo +nightly build --manifest-path sensor/ebpf/Cargo.toml --target bpfel-unknown-none -Z build-std=core --release
cargo test --workspace --manifest-path sensor/Cargo.toml
sudo ./sensor/target/release/api-sentinel-sensor-agent --mode linux-ebpf --iface eth0 --xdp --ebpf-obj sensor/ebpf/target/bpfel-unknown-none/release/api-sentinel-sensor-ebpf
```

---

## 5. Git & Repository Rules Followed
- Integration changes sirf **`integration/api-sentinel`** branch par hain; original branches (`main`, `Prince`, `Hariom`, `Meet`, `Agam`, `pranav`) untouched hain.
- `.venv/`, `dashboard/node_modules/`, `dashboard/dist/`, `__pycache__/`, `**/target/`, `Cargo.lock`, `AGENT_PROJECT_INSTRUCTIONS.md`, `powershell.bat` `.gitignore` mein safely excluded hain.
- Contributor histories `origin/Hariom:contribution.md` aur `origin/Meet:contribution.md` par untouched preserved hain (`docs/contributions/` root par exist nahi karta).
