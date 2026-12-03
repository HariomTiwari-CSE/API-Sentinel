# API-Sentinel (Project 1) — Handover Guide & System Overview

**API-Sentinel** ek Runtime eBPF-powered API Security aur Zero-Trust Posture Management engine hai. Iska goal bina microservice app code badle runtime API traffic ko monitor karna aur **OWASP API Security Top 10** attacks (jaise BOLA, BFLA, Shadow/Zombie APIs, aur Rate-Limit abuse) ko real-time mein detect karna hai — saath hi dashboard par bhejne se pehle sensitive PII/secrets ko strip karna hai.

> **Branch:** `integration/api-sentinel`  
> **Scope:** Official Project 1 ONLY (`sensor/`, `parser/`, `backend/`, `detector/`, `discovery/`, `ratelimit/`, `masking/`, `dashboard/`, `testbed/`).

---

## 1. Har Module Ka Kaam Kya Hai?

| Folder | Stack | Simple Explanation |
| :--- | :--- | :--- |
| **`sensor/`** | Rust + Aya eBPF (Linux) + Python replay | Traffic intercept karta hai. Linux kernel mein `TC`/`XDP` hooks se packet slices (`SensorPacketEvent`, `2120` bytes) pakadta hai aur `XDP_DROP` blocklist map rakhta hai. Windows par `sensor/replay.py` sirf offline binary replay/mock testing karta hai. |
| **`parser/`** | Rust (`api-sentinel-parser`) | Raw `RawFragment` byte slices ko TCP stream mein jodkar (`StreamReassembler`) HTTP/1.x request-response pairs (`Record` JSONL) banata hai, `latency_ms` nikalta hai, JWT/API-key se user identity read karta hai, aur `sentinel-parser` JSONL CLI bridge (`parser/src/bin/sentinel_parser.rs`) deta hai. |
| **`backend/`** | Python (stdlib) | Central orchestrator (`ApiSentinelBackend`). Sensor replay / parser CLI se aane wale `Record`s ko `detector/`, `discovery/`, aur `ratelimit/` mein bhejta hai, aur sabhi outputs ko `masking/` ke through sanitize karta hai. |
| **`detector/`** | Python (stdlib) | Authorization anomalies pakadta hai: **BOLA (`API1`)** (doosre user ke object IDs access karna / ID enumeration) aur **BFLA (`API5`)** (normal user ka admin/privileged routes call karna). `VerdictEngine` `alert` ya `block` decision banata hai. |
| **`discovery/`** | Python (stdlib + optional PyYAML) | Live traffic se endpoints normalize karta hai (`/orders/{order_id}`), **OpenAPI 3.0.3** schema infer karta hai, aur [testbed/openapi.yaml](testbed/openapi.yaml) se compare karke **Shadow APIs** aur inactive **Zombie API candidates** (`API9`) nikalta hai. Kabhi blocking verdict nahi deta. |
| **`ratelimit/`** | Python (stdlib) | Token Bucket, Sliding Window, Business-Flow rules (jaise coupon brute-force burst), aur deterministic Bot signals (`API4` / `API6`) check karta hai bounded LRU/TTL tables ke saath. |
| **`masking/`** | Python (`PIIMasker` + FastAPI/WS) | Emails, passwords, JWTs, API keys, URL userinfo, query secrets, SSNs, aur Luhn-verified credit cards mask karta hai. [masking/server.py](masking/server.py) dashboard ke liye REST (`/api/findings`, `/api/records`, `/api/inventory`, `/api/stats`, `/health`) aur WebSocket (`/ws/findings`) gateway chalata hai (restricted localhost CORS ke saath). |
| **`dashboard/`** | React 18 + Vite | 5-tab SOC Threat Dashboard (`Overview`, `Live Alerts`, `Endpoint Inventory`, `OWASP Top 10`, `PII Masking & SLA`). Offline demo seed aur live WebSocket telemetry ko clearly alag label karta hai, aur `Proposed Block (Dry-Run)` vs `Kernel XDP Enforced` dikhata hai. |
| **`testbed/`** | Python + Flask crAPI + Validation/Perf | Intentionally vulnerable crAPI target (`testbed/app/server.py`), baseline `openapi.yaml`, deterministic security tests (`testbed/tests/test_security_scenarios.py`), single-command offline harness (`testbed/validate_offline.py`), aur informational perf benchmark (`testbed/benchmarks/pipeline_perf.py`). |

---

## 2. Modules Ke Beech Data Flow Kaise Hota Hai

```text
  [1] Traffic Source:
      • Linux Live: Kernel eBPF TC/XDP probes (sensor/ebpf) -> Ring Buffer -> sensor agent
      • Windows / Offline: Saved 2120B frames (sensor/replay.py) ya offline JSONL fixture
            │
            ▼  RawFragment JSONL (connection_id, ts, direction, payload)
  [2] Rust HTTP Parser (`parser/` -> `sentinel-parser` stdin/stdout CLI):
      • TCP reassembly, chunked/Content-Length HTTP decoding, JWT identity, latency_ms
            │
            ▼  Normalized Record JSONL (ts, user, role, method, path, status, req/resp_body, src_ip)
  [3] Python Backend (`backend/pipeline.py` -> ApiSentinelBackend):
      ├──► detector/   (BOLA API1, BFLA API5 -> alert / proposed block)
      ├──► discovery/  (OpenAPI diff -> SHADOW_API / ZOMBIE_API_CANDIDATE, alert only)
      └──► ratelimit/  (Token bucket, sliding window, flow burst, bot API4/API6)
            │
            ▼  Unified Findings (source_module, enforcement_status, mode)
  [4] Privacy & Gateway (`masking/pii.py` + `masking/server.py`):
      • Emails, cards, SSNs, JWTs, secrets scrub + safe `/api/records` (no raw bodies)
            │
            ▼  REST + WebSocket (/ws/findings)
  [5] React SOC Dashboard (`dashboard/`)
      *(Note: Kernel XDP blocking sirf Linux par active hoti hai; Windows/replay par sirf `proposed_decision_only` nikalta hai.)*
```

---

## 3. Windows Par Kya Chalta Hai vs Linux/Toolchain Par Kya Depend Karta Hai

### Abhi Windows Par Working (Mock / Replay & Offline Validated)
- Saare Python modules bina extra install ke stdlib mode par test hote hain: `detector/`, `discovery/`, `ratelimit/`, `backend/`, `sensor/replay.py`, `masking/pii.py`, `masking/server.py` (`TelemetryStore`), aur offline security tests (`testbed/tests/test_security_scenarios.py`).
- Single-command offline staged validator (`python -m testbed.validate_offline`) — bina parser output fake kiye pure offline crAPI pipeline verify karta hai.
- Informational throughput & bounded-state eviction benchmark (`python -m testbed.benchmarks.pipeline_perf`).
- Dashboard client logic unit tests (`npm --prefix dashboard test` Node v24 par bina `node_modules` ke chalte hain).

### Abhi Blocked / Environment Dependencies Jo Chahiye
1. **Rust Parser CLI Binary (`sentinel-parser`) Build Karna:**
   - Current Windows host par Visual Studio C++ Build Tools (`link.exe`) missing hone se `cargo test` aur `cargo build --bin sentinel-parser` blocked hain (`cargo fmt` App Control `os error 4551` se blocked hai).
   - Jahan MSVC `link.exe` (Windows) ya GCC (Linux) available ho:
     ```bash
     cargo test --manifest-path parser/Cargo.toml
     cargo build --manifest-path parser/Cargo.toml --bin sentinel-parser --release
     ```
2. **Linux Live eBPF Sensor & Real XDP Enforcement (`sensor/`):**
   - Windows par native Linux kernel eBPF nahi chalta (`sensor/` sirf `MOCK/REPLAY` framing aur `cargo check` pass karta hai).
   - Real eBPF tracing aur XDP IP blocklist ke liye chahiye: **Linux kernel >= 5.15** (BTF + `RingBuf` + `TC`/`XDP`), Rust `nightly` (`rustup toolchain install nightly --component rust-src`), `bpf-linker`, `clang`/`gcc`, aur root/`CAP_BPF` + `CAP_NET_ADMIN`.
3. **Optional Python Packages & Dashboard Vite Build:**
   - Live Flask crAPI app (`testbed/app/server.py`), YAML helper tests, aur FastAPI telemetry server (`masking/server.py`) chalane ke liye install karein:
     ```bash
     pip install -r requirements.txt
     ```
   - Dashboard Vite dev server aur production bundle ke liye `dashboard/node_modules` install karna hoga (`npm install`).

---

## 4. Essential Commands (Tests, Replay & Dashboard)

### A. Tests & Offline Validation (Windows / Stdlib Ready)
```bash
# 1. Bytecode compile check
python -m compileall -q backend detector discovery ratelimit masking sensor testbed

# 2. Sabhi module unit & scenario suites
python -m unittest discover -s detector/tests -v
python -m unittest discover -s discovery/tests -v
python -m unittest discover -s ratelimit/tests -v
python -m unittest discover -s sensor/tests -v
python -m unittest discover -s masking/tests -v
python -m unittest discover -s backend/tests -v
python -m unittest discover -s testbed/tests -v

# 3. Single-command offline staged pipeline validation (non-live, non-enforcing)
python -m testbed.validate_offline

# 4. Backend replay demo
python -m backend.demo

# 5. Informational throughput & bounded-state benchmarks
python -m testbed.benchmarks.pipeline_perf --records 2000 --cardinality 4000 --state-cap 250

# 6. Parser Python compliance/fuzz verification mirrors & Dashboard JS tests
python parser/tests/verify_compliance.py
python parser/tests/verify_fuzz_and_exhaustion.py
npm --prefix dashboard test
```

### B. Dashboard & Backend Live Server Run Karna (Deps Install Hone Ke Baad)
```bash
# Terminal 1: FastAPI Masking & Telemetry Gateway (port 8000)
pip install -r requirements.txt
uvicorn masking.server:app --host 127.0.0.1 --port 8000

# Terminal 2: (Optional) Vulnerable Flask crAPI Target (port 8888)
python -m testbed.app.server

# Terminal 3: React + Vite Dashboard (port 5173)
cd dashboard
npm install
npm run dev      # Dev server (/api, /health, /ws -> :8000)
npm run build    # Production bundle build check
```

### C. Linux Live eBPF Capture & XDP Attach Commands (Privileged Linux Host Only)
```bash
cargo +nightly build --manifest-path sensor/ebpf/Cargo.toml --target bpfel-unknown-none -Z build-std=core --release
cargo build --manifest-path parser/Cargo.toml --bin sentinel-parser --release
cargo test --workspace --manifest-path sensor/Cargo.toml
sudo ./sensor/target/release/api-sentinel-sensor-agent --mode linux-ebpf --iface eth0 --xdp --ebpf-obj sensor/ebpf/target/bpfel-unknown-none/release/api-sentinel-sensor-ebpf
```

---

## 5. Known Limitations & Contributor History Notes
- **Mock vs Live Integrity:** Windows par `enforcement_active` hamesha `False` rehta hai. Dashboard/Backend par dikhne wale `block` alerts userspace **proposed decisions** hain, confirmed XDP packet drops nahi.
- **No Fabricated Parser Output:** Jab `sentinel-parser` binary available nahi hoti, `validate_offline.py` aur `backend.demo` parser stage ko explicitly `BLOCKED/SKIPPED` mark karte hain aur Python analyzers ko pre-captured crAPI records par independently check karte hain.
- **Contributor History (`origin/*`):**
  - `origin/Prince`: `parser/` Rust HTTP parser (`cargo` crates & test suites).
  - `origin/Hariom`: `Detector/` authorization logic + original `contribution.md` on branch `origin/Hariom`.
  - `origin/Meet`: `masking/`, `dashboard/`, `testbed/` + original `contribution.md` & `README.md` on branch `origin/Meet`.
  - *(Note: Root path `docs/contributions/hariom.md` aur `docs/contributions/meet.md` repo mein present nahi hain; unka original source contributor branches `origin/Hariom:contribution.md` aur `origin/Meet:contribution.md` par intact hai.)*
