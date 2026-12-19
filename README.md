<div align="center">

# 🛡️ API-Sentinel

### **Watch Live API Traffic, Catch Sneaky Attacks & Hide Private Data**

*A runtime API security project that spots broken access checks, hidden endpoints, and bot floods--without changing your app's source code.*

<p>
  <img src="https://img.shields.io/badge/Project-01%20%7C%20API--Sentinel-0ea5e9?style=for-the-badge" alt="Project 1: API-Sentinel" />
  <img src="https://img.shields.io/badge/Rust-eBPF%20Sensor%20%26%20HTTP%20Parser-f97316?style=for-the-badge&logo=rust&logoColor=white" alt="Rust Sensor and Parser" />
  <img src="https://img.shields.io/badge/Python-Detection%20%C2%B7%20Discovery%20%C2%B7%20Masking-3b82f6?style=for-the-badge&logo=python&logoColor=white" alt="Python Backend and Analysis Engines" />
  <img src="https://img.shields.io/badge/React%20%2B%20Vite-SOC%20Dashboard-6366f1?style=for-the-badge&logo=react&logoColor=white" alt="React Vite SOC Dashboard" />
  <img src="https://img.shields.io/badge/OWASP-API%20Top%2010-ef4444?style=for-the-badge" alt="OWASP API Top 10 Coverage" />
</p>

<p>
  <a href="#quick-start-running-the-project">Quick Start</a> &nbsp;•&nbsp;
  <a href="#1-how-it-all-works-in-simple-words">How It Works</a> &nbsp;•&nbsp;
  <a href="#2-team-members-and-who-built-what">Team &amp; Modules</a> &nbsp;•&nbsp;
  <a href="#3-data-flow-diagram">Data Flow</a> &nbsp;•&nbsp;
  <a href="#4-windows-vs-linux">Windows vs Linux</a> &nbsp;•&nbsp;
  <a href="#5-run-and-test-commands">Run &amp; Test Commands</a>
</p>

</div>

---

Normal firewalls look for bad symbols in text (like `<script>` or `OR 1=1`). They cannot tell when a logged-in user uses a valid token to peek at someone else's order or runs an admin link they should not touch.

**API-Sentinel** sits on the network side, reads the full API request and reply, and catches those logic mistakes in real time--while hiding sensitive details like passwords, emails, and card numbers before anything shows up on screen.

| Part | What It Does in Plain Words | OWASP Link |
| :--- | :--- | :--- |
| **Capture & Parsing (`sensor/`, `parser/`)** | Grabs network traffic (`eBPF` on Linux, replay file on Windows) and stitches broken TCP packets into clean HTTP records in Rust. | Traffic Base |
| **Ownership & Role Checks (`detector/`)** | Learns who owns each order or vehicle, then catches users reading other people's data (`BOLA`) or calling admin routes (`BFLA`). | `API1:2023` · `API5:2023` |
| **API Discovery & Rate Limit (`discovery/`, `ratelimit/`)** | Finds forgotten or undocumented routes (`Shadow` / `Zombie` APIs) and catches bot bursts or repeated guessing attacks. | `API4:2023` · `API6:2023` · `API9:2023` |
| **Privacy Masking & UI (`masking/`, `dashboard/`)** | Hides private user details before saving anything, then streams safe alerts and live charts to the React dashboard. | Privacy & UI |

> **Honest Windows vs. Linux Note:**
> On **Windows**, all Python security checks, the FastAPI + WebSocket gateway, the crAPI test app, and the React dashboard work in **replay / dry-run mode** (`enforcement_active = False`, so block alerts are suggestions only). Compiling the native `sentinel-parser` binary and really dropping packets in the kernel (`eBPF` / `XDP`) require **Linux (`kernel >= 5.15`)**.

---

## Quick Start: Running the Project

API-Sentinel helps you spot risky API calls and see them clearly on a dashboard. It works alongside your app--it does **not** replace login checks or access rules inside your backend code.

### Run on Windows (3 Simple Steps)

First, set up the Python environment once from the main project folder:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Next, open two terminals:

**Terminal 1 -- Start the FastAPI Gateway** (`http://127.0.0.1:8000`):
```powershell
.\.venv\Scripts\python.exe -m uvicorn masking.server:app --host 127.0.0.1 --port 8000
```

**Terminal 2 -- Start the React Dashboard** (`http://localhost:5173/`):
```powershell
npm --prefix dashboard install
npm --prefix dashboard run dev
```

*(Optional Terminal 3 -- Start the built-in crAPI vulnerable test app on `http://127.0.0.1:8888`):*
```powershell
.\.venv\Scripts\python.exe -m testbed.app.server
```

Open **`http://localhost:5173/`** in your browser. If the FastAPI server is running, the top status pill shows **`Connected (API Seed Store)`**. If the server is off, it switches cleanly to **`Offline Demo (Seed Data)`** so you never mistake sample data for live traffic.

---

### What You Can Do Inside the Dashboard

- **Overview Tab (Charts & Summary):**
  - **Summary Cards:** Shows total alerts, block suggestions, discovered endpoints, masked private fields, and masking speed (`p95`).
  - **Alert Severity Breakdown (Donut Chart):** Interactive ring showing `Critical`, `High`, `Medium`, and `Low` alert counts plus **Proposed Block** vs **Alert Only** counts.
  - **Attack Types Detected (Bar Chart):** Column chart comparing `BOLA`, `BFLA`, `Shadow API`, `Zombie API`, and `Rate Limit` hits.
  - **Top Endpoints: Traffic & Latency:** Shows your busiest API routes with hit counts, average speed (`ms`), and a toggle to view **Both**, **Hits**, or **Latency**.
  - **OWASP API Top 10 Distribution:** Shows which OWASP risk categories (`API1`, `API5`, `API9`, `API4`) have alerts.
  - **Tables:** Quick view of unmanaged (`Shadow`/`Zombie`) endpoints, recent alerts, and safe HTTP records (raw request/response bodies are always left out).
- **Live Alerts Tab:** Search alerts or filter by severity, OWASP tag, or verdict. Click any row to see the masked evidence.
- **Endpoint Inventory Tab:** Browse `documented`, `shadow`, and `zombie` routes with hit counts and average latency.
- **OWASP Top 10 Tab:** Simple explanations and fix ideas for all 10 OWASP API security risks.
- **PII Masking & SLA Tab:** Paste sample JSON to test `PIIMasker` live and view the `< 5 ms` speed audit.
- **Topbar Buttons (`Sync`, `Demo Seed`, `Simulate Attack`):**
  - **`Sync`:** Pulls fresh alerts and stats from the backend and reconnects the `/ws/findings` WebSocket.
  - **`Demo Seed`:** Switches to offline sample crAPI data so you can explore the UI even without the backend.
  - **`Simulate Attack`:** Sends a sample BOLA attack to the gateway (or previews it locally in demo mode) and updates the charts right away.

---

### Simple Meaning of the Terms Used

| Term | Plain Meaning |
| :--- | :--- |
| **BOLA (`API1`)** | User A changes an ID in the link (like `/orders/1002`) and views User B's private order or car location. |
| **BFLA (`API5`)** | A regular user runs an admin-only link (like `/admin/users`) because the server forgot to check their role. |
| **Shadow API (`API9`)** | An active route running on the server that is missing from the official `openapi.yaml` list. |
| **Zombie API (`API9`)** | An old route that was supposed to be turned off, but still replies to requests. |
| **Rate Limit (`API4`)** | Sending way too many requests in seconds (like guessing coupon codes non-stop). |
| **Proposed Block** | The system flags a request to be blocked, but on Windows/replay mode no real network packet is dropped. |
| **Kernel XDP Enforced** | On a Linux server with eBPF/XDP turned on, the kernel drops traffic from that IP right away. |

---

## 1. How It All Works (in Simple Words)

Suppose `user_101` logs into the shop app and tries to read `user_102`'s order `#1002` at `GET /workshop/api/shop/orders/1002`. Here is how API-Sentinel catches it step by step:

1. **Catching Traffic (`sensor/`):**
   On Linux, our eBPF hook ([sensor/ebpf/src/main.rs](sensor/ebpf/src/main.rs)) copies TCP packets without touching the app and sends `2120`-byte events to `sensor/agent`. On Windows, [sensor/replay.py](sensor/replay.py) reads saved binary frames instead (`MOCK/REPLAY` mode). Both pass out `RawFragment` JSON.
2. **Stitching Packets & Reading HTTP (`parser/`):**
   A single HTTP call often arrives broken into small TCP chunks. Our Rust `StreamReassembler` ([parser/src/reassembler.rs](parser/src/reassembler.rs)) joins those chunks in order, matches each request to its reply to calculate `latency_ms`, and reads the caller's `user` and `role` from JWTs or API keys ([parser/src/auth.rs](parser/src/auth.rs)). The `sentinel-parser` CLI emits one clean `Record` JSON line per call.
3. **Checking for Attacks (`backend/` -> `detector/`, `discovery/`, `ratelimit/`):**
   - `detector/` remembers who owns order `1002` (`OwnershipMap`) and raises a **BOLA** (`API1`) or **BFLA** (`API5`) alert when someone else touches it.
   - `discovery/` simplifies paths (`/orders/1002` -> `/orders/{order_id}`), compares them against [testbed/openapi.yaml](testbed/openapi.yaml), and spots **Shadow** or **Zombie** routes (`API9`).
   - `ratelimit/` checks burst limits, sliding windows, and bot patterns (`API4`/`API6`) using bounded memory so floods cannot crash RAM.
4. **Deciding Block vs. Alert:**
   On Windows/replay, `action="block"` stays a dry-run suggestion (`proposed_decision_only`). On Linux with XDP running, `sensor/agent/src/blocklist.rs` pushes abusive IPs into kernel maps (`BLOCKLIST_V4` / `BLOCKLIST_V6`) to drop them with `XDP_DROP`.
5. **Hiding Private Data (`masking/`):**
   Before anything is saved or sent out, [masking/pii.py](masking/pii.py) hides emails (`a***@crapi.local`), JWTs (`[REDACTED_JWT]`), passwords, SSNs, and Luhn-verified credit cards (`****-****-****-4242`), while leaving normal order IDs (`1002`) intact. [masking/server.py](masking/server.py) also strips raw bodies from `/api/records`.
6. **Updating the Dashboard (`dashboard/`):**
   The React UI ([dashboard/src/App.jsx](dashboard/src/App.jsx) & [dashboard/src/components/AnalyticsCharts.jsx](dashboard/src/components/AnalyticsCharts.jsx)) receives live updates over `/ws/findings` and refreshes the charts, KPIs, and alert tables automatically.

---

## 2. Team Members and Who Built What

| Team Member | Modules Owned | Tech Stack | What They Built |
| :--- | :--- | :--- | :--- |
| **Prince** | `sensor/`, `parser/` | Rust + Aya eBPF + Python | Captures packets (`eBPF` on Linux / binary replay on Windows), stitches split TCP streams, parses HTTP/1.x & JWTs, and outputs clean `Record` JSON via `sentinel-parser`. |
| **Hariom** | `detector/`, `discovery/`, `ratelimit/` | Python | Tracks object ownership & user roles for BOLA/BFLA (`API1`/`API5`), finds Shadow/Zombie routes (`API9`), and stops rate-limit & bot floods (`API4`/`API6`). |
| **Meet** | `masking/`, `dashboard/`, `testbed/` | Python (`FastAPI`/`Flask`) + React + Vite | Masks private PII fields, runs the FastAPI + WebSocket gateway, builds the SOC dashboard & charts, and maintains the crAPI testbed. |
| **Shared Glue** | `backend/` | Python | Connects `sensor/` -> `parser/` -> `detector/`, `discovery/`, `ratelimit/` -> `masking/`. |

### Folder Map

| Folder | What It Handles | Main Entry Files |
| :--- | :--- | :--- |
| **`sensor/`** | Kernel packet capture (`TC`), `XDP_DROP` blocklist, Windows binary replay | [sensor/replay.py](sensor/replay.py), [sensor/ebpf/src/main.rs](sensor/ebpf/src/main.rs), [sensor/agent/src/main.rs](sensor/agent/src/main.rs) |
| **`parser/`** | TCP stream reassembly, HTTP/1.x parsing, JWT auth, latency, JSONL CLI | [parser/src/reassembler.rs](parser/src/reassembler.rs), [parser/src/bin/sentinel_parser.rs](parser/src/bin/sentinel_parser.rs) |
| **`backend/`** | Main pipeline connecting sensor, parser CLI, detectors & masking | [backend/pipeline.py](backend/pipeline.py), [backend/parser_bridge.py](backend/parser_bridge.py) |
| **`detector/`** | Ownership tracking, BOLA (`API1`), BFLA (`API5`), verdict escalation | [detector/engine.py](detector/engine.py), [detector/verdict.py](detector/verdict.py) |
| **`discovery/`** | Path normalization, OpenAPI inference, Shadow & Zombie (`API9`) | [discovery/engine.py](discovery/engine.py), [discovery/openapi.py](discovery/openapi.py) |
| **`ratelimit/`** | Token bucket, sliding window, business-flow & bot checks (`API4`/`API6`) | [ratelimit/engine.py](ratelimit/engine.py), [ratelimit/limiters.py](ratelimit/limiters.py) |
| **`masking/`** | PII scrubbing (`PIIMasker`) + FastAPI REST & WebSocket telemetry server | [masking/pii.py](masking/pii.py), [masking/server.py](masking/server.py) |
| **`dashboard/`** | 5-tab React + Vite SOC UI, interactive SVG charts, WebSocket client | [dashboard/src/App.jsx](dashboard/src/App.jsx), [dashboard/src/components/AnalyticsCharts.jsx](dashboard/src/components/AnalyticsCharts.jsx) |
| **`testbed/`** | Vulnerable crAPI Flask target, OpenAPI spec, offline validator & benchmarks | [testbed/validate_offline.py](testbed/validate_offline.py), [testbed/app/server.py](testbed/app/server.py) |

---

## 3. Data Flow Diagram

```text
  API Traffic (testbed crAPI / Microservice)
        │
        ├──[Linux Kernel]──► sensor/ebpf (tc_ingress/egress -> RingBuf) ──► sensor/agent
        └──[Windows Dev]───► sensor/replay.py (saved 2120B binary frames -- MOCK ONLY)
                                    │
                                    ▼  RawFragment JSONL
                      parser/ (`sentinel-parser` stdin/stdout CLI)
                      • TCP reassembly, HTTP/1.x decode, JWT user/role, latency_ms
                                    │
                                    ▼  Normalized Record JSONL
                      backend/pipeline.py (`ApiSentinelBackend`)
                        ├──► discovery/  (OpenAPI diff -> SHADOW_API / ZOMBIE_API_CANDIDATE)
                        ├──► detector/   (OwnershipMap -> BOLA API1, BFLA API5 -> Block/Alert)
                        └──► ratelimit/  (Bucket/Window/Flow/Bot -> RATE_LIMIT API4/API6)
                                    │
                                    ▼  Unified Finding (source_module, enforcement_status, mode)
                      masking/pii.py + masking/server.py
                      • Hide secrets & PII; drop raw bodies on /api/records
                                    │
                                    ▼  REST + WebSocket (/ws/findings)
                      dashboard/ (React 18 + Vite SOC UI + Interactive SVG Charts)
                                    ▲
                                    └─► (Linux only) Block IPs -> XDP BLOCKLIST_V4/V6
```

---

## 4. Windows vs. Linux

### Works Right Out of the Box on Windows
- All Python analysis modules (`detector/`, `discovery/`, `ratelimit/`, `masking/`, `backend/`, `sensor/replay.py`, `testbed/`).
- Live FastAPI + WebSocket gateway (`uvicorn masking.server:app`), React dashboard (`npm --prefix dashboard run dev`), and Flask crAPI test app (`testbed.app.server`).
- Single-command offline validator (`testbed.validate_offline`) and throughput benchmark (`testbed.benchmarks.pipeline_perf`).

### Needs Native Build Tools / Linux Kernel
1. **Native Rust Parser Binary (`sentinel-parser`):** Building the executable needs MSVC `link.exe` on Windows or GCC on Linux. If the binary is missing, the offline validator clearly reports the parsing stage as `BLOCKED/SKIPPED` instead of making up fake data.
2. **Live Linux eBPF Capture & XDP Packet Blocking (`sensor/`):** Needs a Linux machine (`kernel >= 5.15` with BTF, `RingBuf`, Rust `nightly`, `bpf-linker`, and `sudo` / `CAP_BPF` + `CAP_NET_ADMIN`).

---

## 5. Run and Test Commands

### A. Quick Windows Demo & Live Dashboard
```powershell
# 1. Setup Python venv & dependencies
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 2. Terminal 1: FastAPI Telemetry & Masking Gateway (http://127.0.0.1:8000)
.\.venv\Scripts\python.exe -m uvicorn masking.server:app --host 127.0.0.1 --port 8000

# 3. Terminal 2: React SOC Dashboard (http://localhost:5173/)
npm --prefix dashboard install
npm --prefix dashboard run dev

# 4. Terminal 3 (optional): crAPI Flask Testbed (http://127.0.0.1:8888)
.\.venv\Scripts\python.exe -m testbed.app.server
```

### B. Full Test & Offline Checks
```powershell
# Python syntax check
.\.venv\Scripts\python.exe -m compileall -q backend detector discovery ratelimit masking sensor testbed

# Unit & integration tests
.\.venv\Scripts\python.exe -m unittest discover -s detector/tests -v
.\.venv\Scripts\python.exe -m unittest discover -s discovery/tests -v
.\.venv\Scripts\python.exe -m unittest discover -s ratelimit/tests -v
.\.venv\Scripts\python.exe -m unittest discover -s sensor/tests -v
.\.venv\Scripts\python.exe -m unittest discover -s backend/tests -v
.\.venv\Scripts\python.exe -m unittest discover -s masking/tests -v
.\.venv\Scripts\python.exe -m unittest discover -s testbed/tests -v

# Offline pipeline validator, backend demo & benchmark
.\.venv\Scripts\python.exe -m testbed.validate_offline
.\.venv\Scripts\python.exe -m backend.demo
.\.venv\Scripts\python.exe -m testbed.benchmarks.pipeline_perf --records 2000 --cardinality 4000 --state-cap 250

# Parser verification mirrors & Dashboard JS tests / build
.\.venv\Scripts\python.exe parser/tests/verify_compliance.py
.\.venv\Scripts\python.exe parser/tests/verify_fuzz_and_exhaustion.py
npm --prefix dashboard test
npm --prefix dashboard run build
```

### C. Run on Linux (Full Stack + Live eBPF Sensor & Rust Parser)

#### 1. Python Backend, Testbed & React Dashboard (Linux)
```bash
# 1. Setup Python virtual environment + dependencies
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt

# 2. Terminal 1: Start Telemetry & Masking Gateway (http://127.0.0.1:8000)
.venv/bin/python -m uvicorn masking.server:app --host 127.0.0.1 --port 8000

# 3. Terminal 2: Start React Dashboard (http://localhost:5173/)
npm --prefix dashboard install
npm --prefix dashboard run dev

# 4. Terminal 3 (optional): Start crAPI Flask Testbed (http://127.0.0.1:8888)
.venv/bin/python -m testbed.app.server
```

#### 2. Rust Parser + Live Kernel eBPF/XDP Sensor (Linux Kernel >= 5.15 with BTF)
```bash
# One-time toolchain setup on Linux (requires clang, llvm, gcc)
rustup toolchain install nightly --component rust-src
cargo install bpf-linker

# Build & test Rust HTTP parser CLI (sentinel-parser)
cargo test --manifest-path parser/Cargo.toml
cargo build --manifest-path parser/Cargo.toml --bin sentinel-parser --release

# Build eBPF kernel program + user-space sensor agent
cargo +nightly build --manifest-path sensor/ebpf/Cargo.toml --target bpfel-unknown-none -Z build-std=core --release
cargo test --workspace --manifest-path sensor/Cargo.toml
cargo build --workspace --manifest-path sensor/Cargo.toml --release

# Run live eBPF capture + XDP enforcement (replace eth0 with lo for local loopback testbed)
sudo ./sensor/target/release/api-sentinel-sensor-agent --mode linux-ebpf --iface eth0 --xdp --ebpf-obj sensor/ebpf/target/bpfel-unknown-none/release/api-sentinel-sensor-ebpf
```

---

## 6. Contributor Branch Notes
- `origin/Prince`: Rust HTTP Parser (`parser/`) and Sensor (`sensor/`) history.
- `origin/Hariom`: Authorization Detector (`detector/`), Discovery & Rate Limiting + `origin/Hariom:contribution.md`.
- `origin/Meet`: Privacy Masking (`masking/`), Dashboard (`dashboard/`), Testbed (`testbed/`) + `origin/Meet:contribution.md`.
