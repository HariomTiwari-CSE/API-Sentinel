# API-Sentinel — Master Architecture & Integration Handover Guide (Hinglish)

> **Project 1:** API-Sentinel (Runtime eBPF-Powered API Security & Zero-Trust Posture Management Engine)  
> **Integration Branch:** `integration/api-sentinel`  
> **Official Sources:** Axlero Project 1 Specification PDF + verified contributor branches (`origin/Prince`, `origin/Hariom`, `origin/Meet`)  
> *(Note: Purane Phase-1 audit ke samay ke gaps — jaise broken `Detector/`, missing `discovery/`, `ratelimit/`, `sensor/`, aur `backend/` — is branch par complete aur test kiye ja chuke hain. Neeche abhi ki exact verified status di gayi hai.)*

---

## 1. Complete System Architecture (Integrated on `integration/api-sentinel`)

```text
  API Clients & Microservices (testbed/app/server.py crAPI Flask OR Docker crAPI)
        │
        ▼ (Linux Kernel TC/XDP hooks OR Windows Saved Binary Replay)
┌────────────────────────────────────────────────────────────────────────────┐
│ SENSOR LAYER (`sensor/`)                                                   │
│  • Linux eBPF (`sensor/ebpf`): tc_ingress, tc_egress -> EVENTS RingBuf     │
│  • Linux XDP/TC Enforcement: BLOCKLIST_V4 / BLOCKLIST_V6 (max 10k)         │
│  • Rust User Agent (`sensor/agent`) + Windows Python Replay (`replay.py`)  │
└───────────────────────────────────────┬────────────────────────────────────┘
                                        │ RawFragment JSONL
                                        ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ RUST HTTP PARSER (`parser/`) + CLI BRIDGE (`sentinel-parser`)              │
│  • StreamReassembler: TCP fragment glueing, chunked/CL, smuggling guards   │
│  • Auth: Zero-dep JWT/API-key extraction; FIFO latency_ms computation      │
│  • Bridge (`parser/src/bin/sentinel_parser.rs`): stdin/stdout JSONL        │
└───────────────────────────────────────┬────────────────────────────────────┘
                                        │ Normalized Record JSONL
                                        ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ PYTHON BACKEND ORCHESTRATOR (`backend/pipeline.py` -> ApiSentinelBackend)  │
│        ┌──────────────────────────────┼──────────────────────────────┐     │
│        ▼                              ▼                              ▼     │
│  discovery/                     detector/                      ratelimit/  │
│  • OpenAPI 3.0.3 inference      • BOLA (`API1`) OwnershipMap   • TokenBucket│
│  • Shadow & Zombie (`API9`)     • BFLA (`API5`) Rules+Learned  • SlidingWin│
│  • Never emits `block`          • VerdictEngine -> JsonlSink   • Flow & Bot│
│        │                              │                              │     │
│        └──────────────────────────────┼──────────────────────────────┘     │
│                                       ▼ Unified Findings + Error Isolation │
│  masking/ (`pii.py` + `server.py`)                                         │
│  • PIIMasker scrubs passwords, JWTs, API keys, SSNs, cards, emails, URLs   │
│  • TelemetryStore + FastAPI REST (`/api/*`, `/health`) + WS (`/ws/findings`)│
└───────────────────────────────────────┬────────────────────────────────────┘
                                        │ Masked Telemetry & Proposed/XDP State
                                        ▼
                       React SOC Dashboard (`dashboard/`)
```

---

## 2. Har Module Ki Current Verification & Status Summary

| Module | Implementation Status | Verified Where? | Honest Caveat / Blocker |
| :--- | :--- | :--- | :--- |
| **`parser/`** | Code Complete + `sentinel-parser` CLI bridge added | Python mirrors `verify_compliance.py`, `verify_fuzz_and_exhaustion.py`, IPC mock CLI tests (`backend/tests`) | Windows host par MSVC `link.exe` missing hone se `cargo test` & binary build blocked; Linux ya MSVC tools se compile karein. |
| **`sensor/`** | Rust eBPF workspace + Windows 2120B binary replay | `cargo check --manifest-path sensor/Cargo.toml`, `sensor/tests` (`3/3` pass) | Windows par live eBPF capture & XDP drop nahi chal sakte; Linux kernel `>= 5.15` + `nightly` + `bpf-linker` + root required. |
| **`detector/`** | Repaired & complete (`Detector/` -> `detector/`) | `detector/tests` (`7/7` pass), `test_security_scenarios.py` | Replay/Windows mode mein `VerdictEngine` sirf `proposed_decision_only` emit karta hai. |
| **`discovery/`** | Built from scratch (stdlib + optional PyYAML) | `discovery/tests` (`6/6` pass), `validate_offline.py` | Inferred OpenAPI (`x-authoritative: false`) sirf observed traffic par based hai; discovery kabhi block nahi karta. |
| **`ratelimit/`** | Built from scratch (stdlib + `BoundedStateTable`) | `ratelimit/tests` (`6/6` pass), `pipeline_perf.py` (4k-client cap=250 + TTL=0 eviction verified) | Heuristic signals (`Record`-based only; no raw TLS fingerprint/ML claim). |
| **`backend/`** | Built (`ApiSentinelBackend`, `RustParserCliAdapter`) | `backend/tests` (`6/6` pass), `python -m backend.demo` | Missing Rust binary par explicit `ParserUnavailableError` deta hai — fake parser `Record`s kabhi nahi banata. |
| **`masking/`** | Hardened (`PIIMasker` + `TelemetryStore` + `server.py`) | `masking/tests` (`13` pass, `1` skipped without `fastapi`) | Live HTTP/WebSocket run ke liye `pip install -r requirements.txt` zaroori hai. |
| **`dashboard/`** | Connected (`sentinelClient.js` + `App.jsx` REST/WS) | `npm --prefix dashboard test` (`8/8` pass via Node test runner) | `npm run build` blocked on current host jab tak `dashboard/` mein `npm install` na chale. |
| **`testbed/`** | Complete (`validate_offline.py`, `pipeline_perf.py`, scenarios) | `testbed/tests` (`9` pass, `5` skipped without `flask`/`httpx`/`yaml`) | Live crAPI Flask HTTP tests optional dependencies install hone par run hote hain. |

---

## 3. Data Contracts (Zero-Drift Compatibility Across Rust & Python)

1. **`sensor/` → `parser/` (`RawFragment`):**
   - `connection_id` (`"10.0.0.5:45000->10.0.0.1:8080"`), `ts` (`float`), `direction` (`"ingress"` | `"egress"`), `payload` (`UTF-8 string` or byte array).
   - Binary RingBuf struct `SensorPacketEvent` (`sensor/common/src/lib.rs` & `sensor/replay.py`): exact `2120` bytes (`MAX_PAYLOAD_BYTES = 2048`, `truncated` flag when larger).
2. **`parser/` → `backend/` (`Record`):**
   - `ts`, `user`, `role`, `method`, `path`, `status`, `req_body`, `resp_body`, `latency_ms`, `src_ip`.
   - `user == "anonymous"` when unauthenticated; `method == "UNKNOWN"` (`is_orphan`) signals safely ignored downstream.
3. **`backend/` → `masking/` & `dashboard/` (Unified `Finding` & Safe Record Summary):**
   - Finding fields: `source_module`, `type`, `owasp`, `user`, `src_ip`, `endpoint`, `severity`, `action`, `enforcement_status` (`"proposed_decision_only"` | `"alert_only"` | `"kernel_enforced"`), `mode`, `reason`, `ts`, `evidence`, `pii_masked`, `redacted_fields`.
   - `/api/records` sirf safe summaries (`has_req_body`, `has_resp_body`, `bodies_redacted: true`) bhejta hai — raw `req_body`/`resp_body` HTTP/WS se kabhi expose nahi hote.

---

## 4. Quick Handover Runbooks

### Windows Local Replay & Validation (Current Host)
```bash
python -m testbed.validate_offline
python -m backend.demo
python -m testbed.benchmarks.pipeline_perf --records 2000 --cardinality 4000 --state-cap 250
python -m unittest discover -s testbed/tests -v
npm --prefix dashboard test
```

### Full Stack Local Setup (After Installing Dependencies)
```bash
pip install -r requirements.txt
uvicorn masking.server:app --host 127.0.0.1 --port 8000
python -m testbed.app.server
cd dashboard
npm install
npm run dev
```

### Linux Live Sensor + Rust Parser Build
```bash
cargo test --manifest-path parser/Cargo.toml
cargo build --manifest-path parser/Cargo.toml --bin sentinel-parser --release
cargo +nightly build --manifest-path sensor/ebpf/Cargo.toml --target bpfel-unknown-none -Z build-std=core --release
cargo test --workspace --manifest-path sensor/Cargo.toml
sudo ./sensor/target/release/api-sentinel-sensor-agent --mode linux-ebpf --iface eth0 --xdp --ebpf-obj sensor/ebpf/target/bpfel-unknown-none/release/api-sentinel-sensor-ebpf
```

---

## 5. Git & Branch Preservation Rules
- Integration work strictly branch **`integration/api-sentinel`** par hai.
- Original branches (`main`, `Prince`, `Hariom`, `Meet`, `Agam`, `pranav`) untampered hain; full ref bundle scratch backup directory mein preserved hai.
- Original contributor histories `origin/Hariom:contribution.md` aur `origin/Meet:contribution.md` par untouched hain (root `docs/contributions/` folder repo mein nahi tha aur invent nahi kiya gaya hai).
- Root `main` placeholder aur untracked `GUIDE.md` / git-ignored `AGENT_PROJECT_INSTRUCTIONS.md` & `powershell.bat` preserved hain.
