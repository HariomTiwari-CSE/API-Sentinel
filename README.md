<div align="center">

# 🛡️ API-Sentinel (`Prince` Branch -- Sensor & HTTP Parser)

### **Network Packet Capture (`sensor/`) & Rust HTTP/1.x Stream Parser (`parser/`)**

*Grabbing raw network traffic, stitching broken TCP chunks back together, and handing clean `Record` JSON to the security engines.*

<p>
  <img src="https://img.shields.io/badge/Branch-Prince%20%7C%20Sensor%20%26%20Parser-0ea5e9?style=for-the-badge" alt="Branch Prince: Sensor and Parser" />
  <img src="https://img.shields.io/badge/Rust-2021%20Edition-f97316?style=for-the-badge&logo=rust&logoColor=white" alt="Rust 2021 Edition" />
  <img src="https://img.shields.io/badge/Kernel-Aya%20eBPF%20%2F%20XDP-ea580c?style=for-the-badge&logo=linux&logoColor=white" alt="Linux eBPF and XDP" />
  <img src="https://img.shields.io/badge/OWASP-API%20Top%2010-ef4444?style=for-the-badge" alt="OWASP API Top 10" />
</p>

</div>

---

## What This Branch Covers

Normal firewalls only look for obvious bad text (like `<script>` or SQL keywords). They miss API logic attacks—like a logged-in user changing an ID in a URL to read someone else's order (`BOLA`) or calling an admin link (`BFLA`).

This **`Prince`** branch holds the two lowest-level, high-speed modules of **API-Sentinel**, both built in **Rust** (with Python test/replay helpers):

1. **`sensor/` — Packet Capture & Blocking** ([sensor/README.md](sensor/README.md))
   - On **Linux (`kernel >= 5.15`)**, attaches Aya `eBPF` hooks (`tc_ingress`, `tc_egress`) to copy TCP traffic quietly without changing any app code, and uses `XDP_DROP` (`BLOCKLIST_V4` / `BLOCKLIST_V6`) to drop blocked IPs at the network driver.
   - On **Windows**, runs in safe **mock/replay mode** ([sensor/replay.py](sensor/replay.py)), reading saved `2120`-byte binary frames into `RawFragment` JSON lines.
2. **`parser/` — HTTP/1.x Stream Reassembly & Auth Extraction** ([parser/README.md](parser/README.md))
   - Network traffic arrives split across small TCP fragments. `StreamReassembler` ([parser/src/reassembler.rs](parser/src/reassembler.rs)) joins those chunks back in order and pairs each request with its response to measure `latency_ms`.
   - Extracts method, path, query parameters, JSON/form bodies, and reads caller `user` & `role` from JWTs or API keys without external crypto libraries ([parser/src/auth.rs](parser/src/auth.rs)).
   - Enforces `ParserLimits`, blocks HTTP smuggling headers (`CL-TE`, `TE-CL`, `CL-CL`), cleans up idle streams, and hides secrets inside bounded `ParserErrorKind` diagnostics.
   - Exposes the `sentinel-parser` CLI ([parser/src/bin/sentinel_parser.rs](parser/src/bin/sentinel_parser.rs)) to stream `RawFragment` JSONL in and `Record` JSONL out to `backend/` on `main`.

> **Looking for the React Dashboard, FastAPI Gateway, or Python Detectors?**
> Those integrated modules (`backend/`, `detector/`, `discovery/`, `ratelimit/`, `masking/`, `dashboard/`, `testbed/`) live on the **`main`** branch.

---

## How Traffic Flows Across the 3-Member Team

```text
  API Traffic
       │
       ▼
  [1] sensor/  ──(Prince)──► Captures packets (Linux eBPF / Windows replay)
       │                     Outputs: RawFragment JSONL
       ▼
  [2] parser/  ──(Prince)──► Stitches TCP streams, parses HTTP & JWTs, times latency
       │                     Outputs: Clean Record JSONL (`sentinel-parser` CLI)
       ▼
  [3] detector/, discovery/, ratelimit/  ──(Hariom)──► BOLA, BFLA, Shadow/Zombie APIs & Bot limits
       │
       ▼
  [4] masking/, dashboard/, testbed/     ──(Meet)───► Masks PII, streams WebSocket alerts & charts
```

| Team Member | Modules Owned | Simple Role |
| :--- | :--- | :--- |
| **Prince** | `sensor/`, `parser/` | Packet capture (Linux eBPF / Windows replay), TCP reassembly, HTTP/1.x & JWT parsing, `sentinel-parser` CLI. |
| **Hariom** | `detector/`, `discovery/`, `ratelimit/` | BOLA (`API1`) & BFLA (`API5`) detection, Shadow/Zombie APIs (`API9`), rate-limit & bot protection (`API4`/`API6`). |
| **Meet** | `masking/`, `dashboard/`, `testbed/` | Private PII masking, FastAPI + WebSocket gateway, React SOC dashboard & charts, crAPI testbed. |

---

## 4-Week Progress Summary

- **Week 1 (Foundation & HTTP Decoding):** Built the pure Rust `parser/` crate, `StreamReassembler`, request/response parsing, query & JSON/form body handling, JWT identity reader, and `ParserLimits`.
- **Week 2 (Hardening & Performance):** Hardened auth extraction (zero secret leaks), anti-smuggling checks, zero-allocation parsing optimizations, public `Record` API stability, and connection lifecycle bounds.
- **Week 3 (Diagnostics, Fuzzing & Audit):** Added `ParserErrorKind` classification + redacted diagnostic ring buffer, RFC 7230/7231 compliance (`obs-fold`, `HEAD`/`CONNECT`), 1,500-iteration fuzz verification, and release readiness audit.
- **Week 4 (Sensor Integration & CLI Bridge):** Added `sensor/` (Linux Aya eBPF + Windows replay), `sentinel-parser` JSONL stdin/stdout CLI (`parser/src/bin/sentinel_parser.rs`), and full integration into `main`.

---

## Quick Test & Run Commands

### On Windows (Replay & Python Verification Mirrors)
```powershell
# Sensor replay unit tests
.\.venv\Scripts\python.exe -m compileall -q sensor
.\.venv\Scripts\python.exe -m unittest discover -s sensor/tests -v

# Parser protocol compliance & 1,500-iteration fuzz checks
.\.venv\Scripts\python.exe parser/tests/verify_compliance.py
.\.venv\Scripts\python.exe parser/tests/verify_fuzz_and_exhaustion.py
```

*(Note: Compiling native Rust binaries on Windows requires MSVC Build Tools `link.exe`. Without it, `cargo check --workspace --manifest-path sensor/Cargo.toml` and the Python verification scripts above can still run.)*

### On Linux (Native Rust Parser + Live eBPF/XDP Sensor)
```bash
# One-time eBPF toolchain setup (Linux kernel >= 5.15 with BTF, clang, llvm, gcc)
rustup toolchain install nightly --component rust-src
cargo install bpf-linker

# Build & test Rust HTTP parser CLI
cargo test --manifest-path parser/Cargo.toml
cargo build --manifest-path parser/Cargo.toml --bin sentinel-parser --release

# Build eBPF kernel program + user-space sensor agent
cargo +nightly build --manifest-path sensor/ebpf/Cargo.toml --target bpfel-unknown-none -Z build-std=core --release
cargo test --workspace --manifest-path sensor/Cargo.toml
cargo build --workspace --manifest-path sensor/Cargo.toml --release

# Run live eBPF traffic capture + XDP blocklist (replace eth0 with lo for local testing)
sudo ./sensor/target/release/api-sentinel-sensor-agent --mode linux-ebpf --iface eth0 --xdp --ebpf-obj sensor/ebpf/target/bpfel-unknown-none/release/api-sentinel-sensor-ebpf
```
