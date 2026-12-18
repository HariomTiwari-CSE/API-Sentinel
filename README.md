<div align="center">

# 🛡️ API-Sentinel

### **Runtime eBPF-Powered API Security & Zero-Trust Posture Management Engine**

*Zero-code-change API telemetry, behavioral BOLA/BFLA detection, Shadow & Zombie API discovery, deterministic rate-limiting, PII scrubbing, and real-time SOC visualization.*

<p>
  <img src="https://img.shields.io/badge/Project-01%20%7C%20API--Sentinel-0ea5e9?style=for-the-badge" alt="Project 1: API-Sentinel" />
  <img src="https://img.shields.io/badge/Rust-HTTP%20Parser%20%26%20Aya%20eBPF-f97316?style=for-the-badge&logo=rust&logoColor=white" alt="Rust Parser and Aya eBPF" />
  <img src="https://img.shields.io/badge/Python-Detection%20%C2%B7%20Discovery%20%C2%B7%20Masking-3b82f6?style=for-the-badge&logo=python&logoColor=white" alt="Python Backend and Analysis Engines" />
  <img src="https://img.shields.io/badge/React%20%2B%20Vite-SOC%20Dashboard-6366f1?style=for-the-badge&logo=react&logoColor=white" alt="React Vite SOC Dashboard" />
  <img src="https://img.shields.io/badge/OWASP-API%20Top%2010-ef4444?style=for-the-badge" alt="OWASP API Top 10 Coverage" />
</p>

<p>
  <a href="#quick-start-api-sentinel-kaise-use-karein">Quick Start &amp; User Guide</a> &nbsp;•&nbsp;
  <a href="#1-project-kaise-kaam-karta-hai-simple-step-by-step-story">How It Works</a> &nbsp;•&nbsp;
  <a href="#2-modules-quick-reference">Modules</a> &nbsp;•&nbsp;
  <a href="#3-data-flow-diagram">Architecture & Data Flow</a> &nbsp;•&nbsp;
  <a href="#4-windows-par-kya-chalta-hai-vs-linuxtoolchain-requirements">Windows vs Linux</a> &nbsp;•&nbsp;
  <a href="#5-run--test-commands">Run & Test Commands</a>
</p>

</div>

---

| Pillar | What API-Sentinel Solves | OWASP Coverage |
| :--- | :--- | :--- |
| **Kernel Capture & Reassembly** | Intercepts TCP socket traffic (`eBPF` on Linux / binary replay on Windows) and reconstructs HTTP/1.x request-response pairs in Rust | Telemetry Foundation |
| **Behavioral Authorization** | Learns object ownership dynamically to detect cross-user tampering (`BOLA`) and non-admin privilege abuse (`BFLA`) | `API1:2023` · `API5:2023` |
| **API Posture Discovery** | Normalizes live routes, infers OpenAPI 3.0.3 specs, and diffs traffic against official contracts for `Shadow` & `Zombie` APIs | `API9:2023` |
| **Rate Limit, Masking & SOC UI** | Throttles bursts/bots with bounded memory, redacts secrets/cards/SSNs before storage, and streams safe alerts to React SOC UI | `API4:2023` · `API6:2023` |

> **Integration Branch (`integration/api-sentinel`) --Scope & Runtime Notice:**
> Official **Project 1** modules (`sensor/`, `parser/`, `backend/`, `detector/`, `discovery/`, `ratelimit/`, `masking/`, `dashboard/`, `testbed/`). Windows runs full Python analysis, FastAPI/Flask testbed, and React dashboard in **userspace mock/replay mode** (`enforcement_active=False`); native `sentinel-parser` binary compilation and live kernel eBPF/XDP packet drops require the respective C/Rust linker and Linux kernel toolchain documented below.

---

## Quick Start: API-Sentinel Kaise Use Karein

API-Sentinel API requests par nazar rakhta hai. Yeh risky activity pehchanta hai, private details hide karta hai, aur findings dashboard par dikhata hai. Yeh aapki API ke login ya access rules ki jagah nahi leta.

### Yeh tool kis kaam aata hai?

- **API developer:** Check karo ki ek user doosre user ka order ya private data toh nahi dekh sakta (BOLA), ya normal user admin-only route toh nahi chala sakta (BFLA).
- **Security team:** Unknown ya purane API endpoints aur unusual request activity ko jaldi pehchano.
- **Platform team:** Rate-limit alerts dekho aur safe, masked request details se issue samjho.
- **Student ya tester:** Sample data aur local crAPI testbed se API security seekho; practice ke liye real service ki zaroorat nahi.

Is tool ka kaam risk dikhana aur investigation mein madad karna hai. Finding milne par API ke access rules ya rate limits ko app mein fix karo. **Proposed Block** khud se request ko rokta nahi hai.

### Ek request project se kaise guzarti hai

1. **Traffic lena:** Linux par sensor eBPF se packets dekhta hai. Windows aur demo mode mein saved sample data use hota hai; live traffic capture nahi hota.
2. **Request padhna:** Rust parser packets jodkar HTTP request banata hai aur zaroori details nikalta hai.
3. **Risk check:** Python backend BOLA/BFLA, unknown ya purane endpoints, aur bahut tez repeated requests check karta hai.
4. **Private data hide karna:** `PIIMasker` passwords aur doosri private details ko save ya dikhane se pehle chhupa deta hai.
5. **Dashboard par dekhna:** FastAPI gateway safe findings React dashboard tak bhejta hai. **Proposed Block** sirf ek suggestion hai. Asli packet drop ke liye Linux XDP setup zaroori hai.

### Windows par dashboard chalao

Repository ke main folder se Python setup ek baar karo:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Do terminals kholo. Pehle terminal mein API gateway chalao:

```powershell
.venv\Scripts\python.exe -m uvicorn masking.server:app --host 127.0.0.1 --port 8000
```

Doosre terminal mein dashboard chalao:

```powershell
cd dashboard
npm install
npm run dev
```

Browser mein `http://localhost:5173/` kholo. Upar ka status batayega ki dashboard API gateway se connected hai ya **Offline Demo (Seed Data)** dikha raha hai. Gateway connected ho sakta hai, phir bhi findings khaali ho sakti hain jab tak usmein data na bheja jaye.

### Dashboard kaise use karein

- **Overview:** Findings, block suggestions, API endpoints aur hidden private details ke counts dekho.
- **Live Alerts:** Findings search ya filter karo. Kisi row ko select karke hidden details, source aur block status dekho.
- **Endpoint Inventory:** Documented, shadow aur zombie endpoints dekho.
- **OWASP Top 10:** Risk categories aur unke fix karne ke notes padho.
- **PII Masking & SLA:** Sample JSON badlo aur masking preview chalao. Gateway connected ho toh API use hogi; warna local preview chalega.
- **Simulate Attack:** Sample BOLA finding banao. Gateway connected ho toh yeh `/api/ingest/finding` par jaati hai; warna dashboard mein masked demo finding dikhti hai. Isse real API par attack ya network block nahi hota.

### Run mode ka matlab

| Mode | Is mode mein kya kar sakte ho | Iska matlab kya nahi hai |
| :--- | :--- | :--- |
| **Offline Demo** | Dashboard ko sample findings aur endpoints ke saath dekho. | Yeh sample data live traffic nahi hai. |
| **Backend/API connected** | Gateway ko bheja gaya data aur uske live updates dekho. | Sirf connected status ka matlab yeh nahi ki sensor live traffic bhej raha hai. |
| **Offline pipeline demo** | Main folder se `python -m testbed.validate_offline` ya `python -m backend.demo` chala kar terminal mein analysis results dekho. | In commands ke results apne aap dashboard mein nahi aate. |
| **Linux sensor / XDP** | Sahi setup wale Linux host par traffic capture aur kernel enforcement use karo. | Windows replay live packets capture ya drop nahi karta. |

> **Abhi ka setup:** Is branch mein analysis pipeline, offline checks, dashboard gateway aur dashboard UI hain. CLI demos sample files process karke results terminal mein dikhate hain; yeh results apne aap gateway tak nahi bhejte. Dashboard ka **Simulate Attack** button gateway par sample finding bhejne ka demo hai. Alag demo, validation aur Linux sensor commands neeche diye gaye hain.

### Naye team member ke liye pehle steps

1. Upar **Yeh tool kis kaam aata hai?** aur **Ek request project se kaise guzarti hai** padho.
2. Windows setup follow karke dashboard kholo. **Simulate Attack** chalao aur **Live Alerts** mein sample finding dekho.
3. Repository ke main folder se `python -m testbed.validate_offline` chalao. Isse pipeline ke alag steps ka result terminal mein milega.
4. `python -m backend.demo` chala kar sample records par analysis ka summary dekho. Yeh output dashboard mein apne aap nahi aata.
5. **Modules Quick Reference** table mein apne kaam ka folder dhoondo. Phir us folder ka README aur entry files padho.
6. Code badalne ke baad us module ke checks chalao. Commands neeche **Section 5B** mein hain.

> Windows par Rust parser binary build na hui ho toh offline validator parsing step ko **SKIPPED/BLOCKED** dikha sakta hai. Iska matlab parser ne fake result nahi banaya; baaki offline checks sample records par chal sakte hain.

### Mushkil words ka seedha matlab

| Word | Seedha matlab |
| :--- | :--- |
| **BOLA** | Ek user doosre user ka order ya private data dekhne ki koshish kare. |
| **BFLA** | Normal user admin ke liye bana kaam karne ki koshish kare. |
| **Shadow API** | API ka aisa route jo official API list mein nahi hai. |
| **Zombie API** | Purana route jo band hona chahiye tha, par abhi bhi chal raha hai. |
| **Proposed Block** | System request rokne ka suggestion deta hai; is mode mein request waqai nahi rukti. |
| **Kernel XDP Enforced** | Sahi Linux setup mein kernel packet ko sach mein drop karta hai. |

### Team members ke modules ek saath kaise kaam karte hain

| Team member | Module | Project mein iska kaam |
| :--- | :--- | :--- |
| **Prince** | `parser/` | Sensor se aaye packet pieces jodkar HTTP `Record` banata hai. Backend isi record ko security checks ke liye aage bhejta hai. |
| **Hariom** | `detector/` | Record dekhkar check karta hai ki user kisi aur ka data ya admin-only route toh access nahi kar raha. Risk mile toh finding aur block suggestion banata hai. |
| **Meet** | `masking/`, `dashboard/`, `testbed/` | Masking private details chhupati hai; dashboard findings dikhata hai; testbed sample API traffic aur security cases practice ke liye deta hai. |

In modules ko `backend/` jodta hai. Seedha flow hai: **sensor/replay → Prince ka parser → backend ke security checks (Hariom ka detector bhi) → Meet ka masking aur dashboard**. `discovery/` aur `ratelimit/` bhi backend ke saath parallel chalte hain.

### Main branch par changes kab bhejne chahiye?

Suggested workflow mein kaam pehle `integration/api-sentinel` par push hota hai. Isse team changes dekh aur test kar sakti hai, jabki `main` stable rehta hai.

1. Apna code `integration/api-sentinel` par push karo.
2. Relevant checks chalao: offline pipeline, module tests, aur dashboard build. Commands **Section 5B** mein hain.
3. Team se code aur results review karwao. Adhoore kaam aur unresolved issues pehle clear karo.
4. `integration/api-sentinel` se `main` ke liye Pull Request (PR) kholo.
5. Review approve ho aur required checks pass hon, tab PR merge karo. **Merge hone par hi changes `main` mein aayenge.**

Isliye normal feature work ko seedha `main` par push nahi karte: review se bug ya incomplete integration pakadna aasaan hota hai. Agar urgent fix ho, tab bhi team ke agreed review process ko follow karo.

---

## 1. Project Kaise Kaam Karta Hai? (Simple Step-by-Step Story)

Socho ek microservice chal raha hai (jaise humara testbed `crAPI` shop app) jisme users orders dekhte hain, coupons lagate hain, aur admin routes hote hain. Normal Firewall (WAF) sirf `<script>` ya `OR 1=1` jaise text patterns pakadta hai --woh yeh nahi samajh sakta ki **"Prince ne apna token use karke Hariom ka Order #1002 kyun maanga?"** ya **"Koi `/api/v1/debug/users` endpoint bina documentation ke production mein chal raha hai"**.

API-Sentinel is problem ko **6 clear stages** mein solve karta hai:

### Stage 1: Traffic Pakadna (`sensor/`)
- **Linux Live Server par:** `sensor/ebpf/src/main.rs` Linux kernel ke `TC` (`tc_ingress`, `tc_egress`) hook par chipak jata hai. Jab bhi koi TCP API request aati hai ya response jata hai, kernel packet ka data (`src_ip`, `dst_ip`, ports, TCP sequence, aur payload bytes up to 2048B) ek `2120`-byte `SensorPacketEvent` mein pack karke `EVENTS` Ring Buffer ke through user-space agent (`sensor/agent`) ko bhej deta hai. Agent usse **`RawFragment` JSON** banata hai.
- **Windows / Offline Test Mode par:** Windows par Linux kernel eBPF nahi chalta, isliye `sensor/replay.py` saved `2120`-byte binary frames read karke bilkul wahi `RawFragment` JSON banata hai (`MOCK/REPLAY` mode --koi live network sniff ya kernel packet drop nahi hota).

### Stage 2: Broken Packets Jodna & HTTP Samajhna (`parser/`)
Network par ek bada HTTP request ya JSON response kai chhote-chhote TCP packets mein toot kar aata hai.
- Rust crate `api-sentinel-parser` (`StreamReassembler` in `parser/src/reassembler.rs`) `RawFragment` chunks ko connection 4-tuple aur direction (`ingress`/`egress`) ke hisaab se jodta hai.
- Yeh HTTP/1.x request-line, headers, query params, URL form data, chunked/Content-Length bodies decode karta hai, aur har request ko uske FIFO matching response se jodd kar `latency_ms` nikalta hai.
- `parser/src/auth.rs` `Authorization: Bearer <JWT>` ya API key se bina external dependency ke caller ka **`user`** aur **`role`** nikalta hai.
- Bridge binary `sentinel-parser` (`parser/src/bin/sentinel_parser.rs`) `stdin` par `RawFragment` JSONL padhta hai aur `stdout` par ek clean, standardized **`Record` JSON** line emit karta hai.
- *(Agar compiled `sentinel-parser` binary host par nahi hai, toh `backend/` fake records nahi banata --explicit error/blocked state dikhata hai.)*

### Stage 3: Parallel Security Analysis (`backend/` → `detector/`, `discovery/`, `ratelimit/`)
[backend/pipeline.py](backend/pipeline.py) (`ApiSentinelBackend`) har valid `Record` ko **ek saath teen engines** ko bhejta hai (har engine alag `try/except` mein rehta hai taaki ek ke fail hone par baaki na ruken):

1. **`detector/` (Authorization Engine --BOLA `API1` & BFLA `API5`):**
   - **BOLA (`OwnershipMap` + `BolaDetector`):** Pehle normal traffic dekhta hai. Jab `hariom` `GET /workshop/api/shop/orders` call karta hai aur response mein order `1002` aata hai, `OwnershipMap` note kar leta hai: `hariom -> orders:1002`. Agar thodi der baad `prince` `/workshop/api/shop/orders/1002` ya lagatar `1003, 1004, 1005` maangta hai, toh BOLA pakda jata hai (`object_issued_to_other_user` ya `id_enumeration`).
   - **BFLA (`BflaDetector`):** Agar `"user"` role wala caller `/identity/api/v2/admin/users` (explicit rule) ya kisi aise route ko hit kare jo sirf `"admin"` callers ne use kiya ho (learned privilege), toh BFLA flag hota hai.
   - **Verdict (`VerdictEngine`):** Severity aur repeat offenses dekh kar `"alert"` ya `"block"` finding banata hai aur optional `BlocklistSink` (`JsonlSink`) mein likhta hai.

2. **`discovery/` (OpenAPI Inference & Shadow/Zombie `API9`):**
   - Har path ko normalize karta hai (jaise `/workshop/api/shop/orders/1002` → `/workshop/api/shop/orders/{order_id}`, jabki `/v1/`, `/v2/` jaise API versions safe preserve rehte hain).
   - Observed traffic se JSON schemas aur **OpenAPI 3.0.3** contract infer karta hai (`x-authoritative: false`).
   - Official spec ([testbed/openapi.yaml](testbed/openapi.yaml)) se compare karke undocumented routes (e.g. `GET /api/v1/debug/users`) par **`SHADOW_API`** aur lamba time inactive rahe official routes par **`ZOMBIE_API_CANDIDATE`** flag karta hai. Discovery **kabhi `block` verdict nahi deta** (sirf `alert`).

3. **`ratelimit/` (Resource Consumption & Bot Abuse --`API4` & `API6`):**
   - Har request par 4 checks chalti hain: **Token Bucket** (burst + refill), **Sliding Window** (IP/user/endpoint limits), **Business-Flow Rules** (jaise `/coupons/validate` brute-force ya `login -> order` loop), aur **Bot Signals** (high burst frequency, rapid endpoint scan, repeated identical calls, high error ratio).
   - Saare tracking tables `BoundedStateTable` use karte hain jo LRU max keys + TTL expiry enforce karta hai taaki flood attacks se memory exhaust na ho.

### Stage 4: Blocking --Proposed Decision vs Real Kernel XDP Enforcement
Yeh fark samajhna sabse zaroori hai:
- **`proposed_decision_only` (Windows / Replay / Userspace):** Jab `detector/` ya `ratelimit/` `action="block"` bolta hai, backend `enforcement_status = "proposed_decision_only"` aur `enforcement_active = False` set karta hai. Matlab system ne block karne ka decision liya hai, par abhi kernel mein koi packet drop nahi hua.
- **`kernel_enforced` (Linux eBPF Only):** Jab Linux host par `sensor/ebpf` XDP hook attached ho aur `sensor/agent/src/blocklist.rs` IP ko `BLOCKLIST_V4` / `BLOCKLIST_V6` eBPF map mein push kare, tab kernel `XDP_DROP` se packet turant drop karta hai.

### Stage 5: Privacy & Secret Scrubbing (`masking/`)
Findings aur records dashboard par jaane se pehle [masking/pii.py](masking/pii.py) (`PIIMasker`) ke through filter hote hain:
- Emails partial mask (`a***@crapi.local`), JWT tokens (`[REDACTED_JWT]`), Passwords/API keys/Bearer headers (`[REDACTED_SECRET]`), SSNs (`[REDACTED_SSN]`), URL credentials (`user:pass@...`), query secret params (`?token=...`), aur Luhn-verified Credit Cards (`****-****-****-4242`) redact hote hain.
- **Luhn check ka fayda:** Normal order IDs (jaise `1000000000002`) false-positive bankar redact nahi hote!
- [masking/server.py](masking/server.py) (`TelemetryStore` + FastAPI/WS) `/api/records` endpoint se kabhi raw `req_body` ya `resp_body` return nahi karta (sirf safe `has_req_body` / `bodies_redacted: true` summary bhejta hai).

### Stage 6: Live Visualization (`dashboard/`)
React 18 + Vite UI ([dashboard/src/App.jsx](dashboard/src/App.jsx) & [dashboard/src/api/sentinelClient.js](dashboard/src/api/sentinelClient.js)):
- Backend se `/health`, `/api/findings`, `/api/inventory`, `/api/records`, `/api/stats` load karta hai aur `/ws/findings` WebSocket par real-time updates leta hai (exponential backoff reconnect ke saath).
- Agar backend band ho toh cleanly **"Offline Demo (Seed Data)"** badge dikhata hai (kabhi offline mock data ko live traffic nahi bolta), aur every alert par **Proposed Block (Dry-Run)** vs **Kernel XDP Enforced** clearly dikhata hai.

---

## 2. Modules Quick Reference

| Folder | Language / Stack | Primary Role | Key Entry File |
| :--- | :--- | :--- | :--- |
| **`sensor/`** | Rust + Aya eBPF + Python replay | Kernel packet capture (`TC`), `XDP_DROP` blocklist, Windows binary replay | [sensor/replay.py](sensor/replay.py), [sensor/ebpf/src/main.rs](sensor/ebpf/src/main.rs) |
| **`parser/`** | Rust (`api-sentinel-parser`) | TCP stream reassembly, HTTP/1.x parsing, JWT auth, latency, JSONL CLI | [parser/src/reassembler.rs](parser/src/reassembler.rs), [parser/src/bin/sentinel_parser.rs](parser/src/bin/sentinel_parser.rs) |
| **`backend/`** | Python (stdlib) | Central orchestrator connecting sensor, parser CLI, engines, masking | [backend/pipeline.py](backend/pipeline.py), [backend/parser_bridge.py](backend/parser_bridge.py) |
| **`detector/`** | Python (stdlib) | Ownership tracking, BOLA (`API1`), BFLA (`API5`), verdict escalation | [detector/engine.py](detector/engine.py), [detector/verdict.py](detector/verdict.py) |
| **`discovery/`** | Python (stdlib + optional PyYAML) | Route normalization, OpenAPI inference, Shadow & Zombie (`API9`) | [discovery/engine.py](discovery/engine.py), [discovery/openapi.py](discovery/openapi.py) |
| **`ratelimit/`** | Python (stdlib) | Token bucket, sliding window, business-flow, bot heuristics (`API4`/`API6`) | [ratelimit/engine.py](ratelimit/engine.py), [ratelimit/limiters.py](ratelimit/limiters.py) |
| **`masking/`** | Python (`FastAPI` + `PIIMasker`) | PII/secret scrubbing, CORS-hardened REST & WebSocket telemetry server | [masking/pii.py](masking/pii.py), [masking/server.py](masking/server.py) |
| **`dashboard/`** | React 18 + Vite | 5-tab SOC dashboard, WebSocket client, evidence drawer, PII sandbox | [dashboard/src/App.jsx](dashboard/src/App.jsx), [dashboard/src/api/sentinelClient.js](dashboard/src/api/sentinelClient.js) |
| **`testbed/`** | Python + Flask crAPI + Tools | Vulnerable crAPI target, OpenAPI baseline, offline validator & benchmarks | [testbed/validate_offline.py](testbed/validate_offline.py), [testbed/app/server.py](testbed/app/server.py) |

---

## 3. Data Flow Diagram

```text
  API Traffic (testbed crAPI / Microservice)
        │
        ├──[Linux Kernel]──► sensor/ebpf (tc_ingress/egress -> RingBuf) ──► sensor/agent
        └──[Windows Dev]───► sensor/replay.py (saved 2120B binary frames --MOCK ONLY)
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
                      • Redact secrets & PII; drop raw bodies on /api/records
                                    │
                                    ▼  REST + WebSocket (/ws/findings)
                      dashboard/ (React 18 + Vite SOC UI)
                                    ▲
                                    └─► (Linux only) Block IPs -> XDP BLOCKLIST_V4/V6
```

---

## 4. Windows Par Kya Chalta Hai vs Linux/Toolchain Requirements

### Windows Par Abhi Ready & Verified
- **All Python Analysis & Orchestration:** `detector/`, `discovery/`, `ratelimit/`, `masking/`, `backend/`, `sensor/replay.py`, aur `testbed/` suites pass hoti hain (optional dependencies `.venv` mein install karke FastAPI aur live Flask crAPI tests bhi pass hote hain).
- **Single-Command Offline Staged Validation:** `python -m testbed.validate_offline` (6 Python/replay stages `PASS`, missing Rust binary par Stage 2 honestly `BLOCKED/SKIPPED`).
- **Informational Perf & Bounded-State Benchmark:** `python -m testbed.benchmarks.pipeline_perf`.
- **Dashboard Web UI & Client Tests:** `npm --prefix dashboard test`, `npm --prefix dashboard run build`, aur `npm --prefix dashboard run dev` + `uvicorn masking.server:app`.

### Remaining Environment / Toolchain Dependencies (Unverified on Windows)
1. **Rust Parser CLI Binary (`sentinel-parser`):** Current Windows host par Visual Studio C++ Build Tools (`link.exe`) missing hone se `cargo test --manifest-path parser/Cargo.toml` aur binary compilation blocked hai (`cargo fmt` App Control `os error 4551` se blocked hai). MSVC `link.exe` (Windows) ya GCC (Linux) par build hota hai.
2. **Linux Live eBPF Capture & XDP Packet Blocking (`sensor/`):** Windows native Linux eBPF support nahi karta (`sensor/Cargo.toml` `cargo check` pass karta hai aur replay tests chalte hain). Live eBPF tracing & XDP packet drop sirf privileged Linux (`kernel >= 5.15`, BTF, `RingBuf`, Rust `nightly` + `bpf-linker`, `CAP_BPF`/`CAP_NET_ADMIN`) par chalenge.

---

## 5. Run & Test Commands

### A. Quick Windows Demo & Live Dashboard Setup
```bash
# 1. Python virtual environment + dependencies setup
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt

# 2. Terminal 1: Telemetry & Masking Gateway start karein (http://127.0.0.1:8000)
.venv\Scripts\python.exe -m uvicorn masking.server:app --host 127.0.0.1 --port 8000

# 3. Terminal 2: React Dashboard start karein (http://localhost:5173/)
cd dashboard
npm install
npm run dev
```
*(Optional Terminal 3: `.venv\Scripts\python.exe -m testbed.app.server` se port `8888` par vulnerable crAPI Flask target chalayein.)*

### B. Full Test & Offline Validation Commands
```bash
# Python bytecode compile check
python -m compileall -q backend detector discovery ratelimit masking sensor testbed

# Unit & integration test suites
python -m unittest discover -s detector/tests -v
python -m unittest discover -s discovery/tests -v
python -m unittest discover -s ratelimit/tests -v
python -m unittest discover -s sensor/tests -v
python -m unittest discover -s backend/tests -v
.venv\Scripts\python.exe -m unittest discover -s masking/tests -v
.venv\Scripts\python.exe -m unittest discover -s testbed/tests -v

# Single-command offline staged pipeline validation & backend demo
python -m testbed.validate_offline
python -m backend.demo

# Informational throughput, latency & bounded-state eviction benchmark
python -m testbed.benchmarks.pipeline_perf --records 2000 --cardinality 4000 --state-cap 250

# Parser Python verification mirrors & Dashboard JS tests/build
python parser/tests/verify_compliance.py
python parser/tests/verify_fuzz_and_exhaustion.py
npm --prefix dashboard test
npm --prefix dashboard run build
```

### C. Run on Linux (Full Stack + Live eBPF Sensor & Rust Parser)

#### 1. Python Backend, Testbed & React Dashboard (Linux)
```bash
# 1. Python virtual environment + dependencies setup
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt

# 2. Terminal 1: Telemetry & Masking Gateway start karein (http://127.0.0.1:8000)
.venv/bin/python -m uvicorn masking.server:app --host 127.0.0.1 --port 8000

# 3. Terminal 2: React Dashboard start karein (http://localhost:5173/)
npm --prefix dashboard install
npm --prefix dashboard run dev

# 4. (Optional Terminal 3): crAPI Flask Testbed start karein (http://127.0.0.1:8888)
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

## 6. Contributor History Notes
- `origin/Prince`: Rust HTTP Parser (`parser/`).
- `origin/Hariom`: Authorization Detector (`Detector/`) + `origin/Hariom:contribution.md`.
- `origin/Meet`: Privacy Masking (`masking/`), Dashboard (`dashboard/`), Testbed (`testbed/`) + `origin/Meet:contribution.md`.
- Root path `docs/contributions/hariom.md` aur `docs/contributions/meet.md` repo mein alag se present nahi hain; unke original docs respective remote branches (`origin/Hariom` aur `origin/Meet`) par preserved hain.
