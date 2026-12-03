# `backend/` — API-Sentinel Python Backend Orchestrator

> **Language:** Python 3 (sirf Python standard library; connects Rust `parser/`, `sensor/`, `detector/`, `discovery/`, `ratelimit/`, aur `masking/`)

---

## 1. Backend Ka Role Kya Hai?

`backend/` API-Sentinel ka central **orchestrator** hai jo saare alag-alag modules ko ek clean, fault-tolerant pipeline mein jodta hai:
- Sensor replay / kernel raw fragments ko `parser/` ke JSONL CLI (`sentinel-parser`) ke through `Record` mein convert karta hai.
- Har valid `Record` ko **teen parallel engines** mein bhejta hai: `detector/`, `discovery/`, aur `ratelimit/`.
- Sabhi findings par `source_module`, `enforcement_status`, aur `mode` tag lagata hai.
- Har finding aur stored record ko `masking/pii.py` (`PIIMasker`) se sanitize karke hi output deta hai taaki passwords, JWTs, SSNs, ya emails leak na hon.

---

## 2. Data Flow

```text
  Sensor Binary Replay / eBPF RingBuf (sensor/)
        │  RawFragment JSONL
        ▼
  Rust Parser CLI Bridge (sentinel-parser via RustParserCliAdapter)
        │  Normalized Record JSONL
        ▼
  ApiSentinelBackend.process_records()
        ├──► detector.DetectorEngine      (BOLA API1, BFLA API5)
        ├──► discovery.DiscoveryEngine    (OpenAPI inference + Shadow/Zombie API9)
        └──► ratelimit.RateLimitEngine    (TokenBucket / SlidingWindow / Flow / Bot API4/API6)
        │
        ▼  Unified Findings
  masking.PIIMasker (strips secrets & PII)
        │
        ▼
  Bounded Outputs + Proposed Block Directives (dry-run in replay mode)
```

---

## 3. Windows Replay Demo Kaise Chalayein

Repo root se run karein:
```bash
python -m backend.demo
```
Yeh offline demo:
1. `sensor/replay.py` se sample binary frames decode karke `RawFragment` handoff dikhata hai.
2. Check karta hai ki compiled `sentinel-parser` binary available hai ya nahi (bina fake result banaye).
3. `testbed/data/traffic_records.jsonl` (`41` records) aur `testbed/openapi.yaml` ko `DetectorEngine`, `DiscoveryEngine`, `RateLimitEngine`, aur `PIIMasker` ke through run karke complete metrics print karta hai.

---

## 4. Tests Kaise Run Karein

```bash
# Bytecode / syntax check
python -m compileall -q backend

# Backend end-to-end integration tests
python -m unittest discover -s backend/tests -v
```

---

## 5. Module Interfaces & Error Handling

- **Parser Bridge (`backend/parser_bridge.py`):** `RustParserCliAdapter` `sentinel-parser` ko `stdin` par `RawFragment` JSONL deta hai aur `stdout` se `Record` JSONL padhta hai; `stderr` diagnostics alag capture hote hain. Agar compiled binary nahi mila toh explicit `ParserUnavailableError` aata hai.
- **Fault Isolation (`backend/pipeline.py`):** Har engine (`detector`, `discovery`, `ratelimit`) alag `try/except` block mein chalta hai. Agar ek module crash kare toh `metrics["module_errors"][name]` badhta hai par baaki modules rukte nahi. Agar `PIIMasker` fail ho toh raw secret output karne ki jagah fallback redaction lagti hai.
- **Bounded Memory:** Findings aur records `collections.deque(maxlen=5000)` mein store hote hain.

---

## 6. Live vs. Replay / Mock Status

- **Abhi Replay / Offline Ready:** `detector/`, `discovery/`, `ratelimit/`, `masking.pii.PIIMasker`, `sensor/replay.py`, aur `backend/` orchestrator Windows par Python stdlib se live run aur test hote hain.
- **Abhi Mock / Proposed Only:** Replay mode mein `enforcement_active` hamesha `False` rehta hai. `action="block"` ka matlab sirf `"proposed_decision_only"` hai — backend khud network packets ya HTTP requests block nahi karta.

---

## 7. Remaining Linux eBPF & Enforcement Dependencies

1. **Compiled Rust Binary (`sentinel-parser`):** Windows host par MSVC `link.exe` missing hone se `cargo build --bin sentinel-parser` abhi compile nahi ho sakta; Linux GCC ya Windows Visual Studio Build Tools wale environment mein build hoga.
2. **Linux Kernel eBPF (`sensor/ebpf`):** Live kernel packet capture aur real XDP/TC `BLOCKLIST_V4`/`BLOCKLIST_V6` IP blocking sirf privileged Linux host (kernel >= 5.15, Rust `nightly`, `bpf-linker`, `CAP_BPF`/`CAP_NET_ADMIN`) par run hoga.
3. **Optional Dashboard FastAPI Gateway:** `masking/server.py` WebSocket broadcast ke liye `requirements.txt` (`fastapi`, `uvicorn`, `pydantic`, `flask`, `httpx`, `pyyaml`) install karna zaroori hai.
