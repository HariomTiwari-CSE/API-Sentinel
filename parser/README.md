# 🧩 HTTP Parser Module (`parser/`)

> **Assigned to:** Prince Kumar (Contributor 2)  
> **Language:** Rust (Rust 2021 edition)  
> **Crate Name:** `api-sentinel-parser`  
> **Upstream input:** Raw socket chunks from Pranav's eBPF sensor & Rust agent (`sensor/`)  
> **Downstream output:** Clean, structured `Record`s for Agam (`discovery/`) and Hariom (`detector/`)

---

## 💡 What Does This Module Do?

When network traffic is captured in the Linux kernel by eBPF, it comes out as messy, broken byte slices. A single HTTP call might be split across several packets.

The **Rust HTTP Parser** module turns those messy bytes into clean, structured data:

1. **Glues Broken Packets Together:** Buffers and rebuilds fragmented TCP network streams so that partial pieces become full HTTP messages.
2. **Parses HTTP Requests:** Extracts the method (`GET`, `POST`, etc.), the path, case-insensitive headers, and unpacks JSON request bodies safely.
3. **Identifies the Caller:** Reads `Authorization: Bearer <JWT>` tokens or API keys to know *who* made the call (e.g. `user_55`) and their *role* (`admin` or `user`) with zero external crypto libraries.
4. **Times the Response:** Pairs every request with its matching response to calculate exact round-trip time in milliseconds (`latency_ms`).
5. **Parses Query Parameters & Form Bodies:** Decodes percent-encoded URL queries (`?key=val`), maps `+` to spaces, preserves repeated keys as arrays, and parses `application/x-www-form-urlencoded` form bodies into structured JSON objects.
6. **Hardened Against Malicious Payloads & Overflows:** Enforces configurable `ParserLimits` (max body size, header sizes, and line lengths), preserves attack payloads (SQLi, Path Traversal) without crash, and catches CL-CL smuggling attempts.
7. **Outputs Clean Records:** Emits a standardized `Record` struct that can be serialized directly to JSON for downstream detection engines.

---

## 📦 How the Code is Organized

```text
parser/
├── Cargo.toml                  # Rust package setup and dependencies (serde, serde_json)
├── src/
│   ├── lib.rs                  # Module exports
│   ├── models.rs               # Data structures (Record, RawFragment, ConnectionKey)
│   ├── request.rs              # HTTP request-line, header, and body parser
│   ├── response.rs             # HTTP response status-line, header, and body parser
│   ├── auth.rs                 # Zero-dependency JWT and API-key identity reader
│   ├── base.rs                 # HttpParser trait interface
│   └── reassembler.rs          # TCP stream reassembly, request-response matching, latency
├── benches/
│   ├── parser_benchmarks.rs          # Reproducible Rust benchmarks (GET, POST JSON, Chunked, Pipelined, 50-conn)
│   └── bench_runner.py               # Empirical benchmark measurement runner
├── tests/
│   ├── foundation_tests.rs           # Core unit tests (Days 1–5)
│   ├── traffic_and_security_tests.rs # Synthetic traffic, security payloads, regressions & perf (Day 6)
│   ├── body_parsing_tests.rs         # Advanced JSON, form-urlencoded & body limits tests (Day 7)
│   ├── integration_contract_tests.rs # Downstream Detector & Discovery contract review tests (Day 8)
│   ├── auth_hardening_tests.rs       # Hardened auth, malformed JWTs, precedence & zero secret leaks (Day 9)
│   ├── robustness_edge_case_tests.rs # Edge-case robustness, framing, smuggling defense & recovery (Day 10)
│   ├── performance_and_resource_tests.rs # Zero-allocation line/token parity & cursor draining tests (Day 11)
│   ├── day12_regression_and_stability_tests.rs # Complete end-to-end pipeline, Day 11 parity & security regressions (Day 12)
│   ├── public_api_integration_tests.rs   # Downstream public API integration readiness & contract tests (Day 13)
│   ├── connection_lifecycle_and_reassembly_tests.rs # Connection lifecycle, reassembly reliability & DoS queue bounds (Day 14)
│   ├── error_classification_and_diagnostics_tests.rs # Error classification, redaction & bounded diagnostics (Day 15)
│   ├── day16_diagnostics_validation_and_recovery_tests.rs # Diagnostics validation, recovery hardening & zero-leak tests (Day 16)
│   ├── day17_security_hardening_and_adversarial_tests.rs # Smuggling defenses, chunked exploits & stream isolation (Day 17)
│   ├── day18_protocol_compliance_and_compatibility_tests.rs # RFC 7230/7231 targets, obs-fold, HEAD rules & keep-alive (Day 18)
│   └── day19_fuzz_and_resource_exhaustion_tests.rs # Deterministic fuzzing, property invariants & DoS exhaustion bounds (Day 19)
└── README.md                         # This documentation
```

---

## 📜 The Data Contracts

### 1. What Comes In (`RawFragment` from Rust agent):
```rust
pub struct RawFragment {
    pub connection_id: String,
    pub ts: f64,
    pub direction: TrafficDirection, // Ingress (request) or Egress (response)
    pub payload: Vec<u8>,
}
```

### 2. What Goes Out (`Record` to Detector & Discovery):
```rust
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub ts: f64,
    pub user: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub req_body: Option<serde_json::Value>,
    pub resp_body: Option<serde_json::Value>,
    pub latency_ms: f64,
    pub src_ip: String,
    pub role: String,
}
```

JSON Output:
```json
{
  "ts": 1731312000.104,
  "user": "user_55",
  "role": "user",
  "method": "GET",
  "path": "/api/orders/1002",
  "status": 200,
  "req_body": null,
  "resp_body": {"id": 1002, "item": "Keyboard"},
  "latency_ms": 14.25,
  "src_ip": "10.0.0.7"
}
```

---

## 🧪 Testing

Run all unit tests via Cargo:
```bash
cargo test --manifest-path parser/Cargo.toml
```

Tests cover:
* `Record` creation, default values, `.ok()` 2xx checks, and JSON roundtrip serialization
* `TrafficDirection` string parsing and normalization
* `ConnectionKey` forward, reverse, and bidirectional ID invariance
* JWT claim decoding and role extraction
* Connection buffer state and latency calculation
* HTTP request-line, headers, chunked encoding, query parameters, and JSON body parsing
* HTTP response parsing, FIFO request-response matching, and orphan response handling
* Pipelined requests, heavily fragmented TCP packets, and sustained traffic throughput/memory checks
* Security payload preservation (SQLi, Path Traversal, BOLA/BFLA, CL-CL smuggling defense) and UTF-8 / memory-cap regression tests
* Day 7 Advanced body parsing: JSON primitives, nested objects/arrays, malformed fallback, form-urlencoded key-value extraction, raw body preservation, and ParserLimits body size enforcement
* Day 8 End-to-End integration contract review: Downstream `Record` compatibility (`Detector/model.py`), raw body byte retention vs decoded text, multi-connection concurrency stress (50 streams), bounded memory buffers, and idle connection timeout sweeps
* Day 9 Authentication & caller identity extraction hardening: JWT Bearer & API-key resilience, case-insensitive headers, whitespace tolerance, deterministic Tier 1–4 precedence, and zero secret leakage
* Day 10 HTTP parsing robustness & edge-case hardening: RFC 7230 §3.2.4 whitespace-before-colon smuggling rejection, framing conflict precedence (chunked overrides Content-Length), 1xx/204/304 special status body omission, fuzz resilience, and byte-by-byte TCP fragmentation
* Day 11 Parser performance & resource efficiency: Zero-allocation lazy line splitting, token pattern matching, pre-allocated header hash maps, cursor-based buffer draining for pipelined traffic, and empirical benchmark harness
* Day 12 Complete regression suite & parser stability: End-to-end fragmented request to chunked response pipeline, latency matching, Record JSON contract round-trip serialization, Day 11 optimization parity validation, multibyte UTF-8 panic-free auth extraction, ParserLimits enforcement, and idle connection cleanup (`clean_idle_connections`)
* Day 13 Public API review & integration readiness: Crate root public interface (`api_sentinel_parser::*`), ambiguity-free downstream caller identity (`is_anonymous()`, `is_orphan()`), forward/backward JSON schema resilience, and connection lifecycle management
* Day 14 Connection lifecycle & stream reassembly reliability: 50-cycle connection creation/reset/reconnect, byte-by-byte trickle fragmentation, boundary splits, pipelining with delayed responses, pending-request queue limits, and active vs. idle connection discrimination
* Day 15 Error classification & safe diagnostics: Deterministic `ParserErrorKind` taxonomy (`IncompleteData`, `MalformedStartLine`, `InvalidHeader`, `FramingOrBodyError`, `LimitViolation`, `ReassemblyFailure`), credential/JWT/query redaction (`redact_sensitive_preview`), bounded diagnostic ring buffer (`ParserDiagnostic`), and malformed traffic recovery
* Day 16 Diagnostics validation & recovery hardening: Deterministic unknown error classification, ring buffer eviction, multi-layer credential and query string redaction, and stream state recovery after malformed requests
* Day 17 Security hardening & adversarial traffic testing: RFC 7230 §3.3.3 request smuggling defenses (CL-TE, TE-CL non-final chunked, TE-TE), chunked exploit vectors, Slowloris protection, multi-stream isolation, and zero-leak guarantees
* Day 18 HTTP protocol compliance & compatibility hardening: RFC 7230 §5.3 request target normalization (origin-form, absolute-form, authority-form, asterisk-form), RFC 7230 §3.2.4 obsolete line folding (obs-fold) unfolding, RFC 7230 §3.3.3 special response body rules (HEAD zero-body termination, 1xx/204/304, CONNECT tunnel), persistent connection keep-alive semantics (`is_keep_alive()`, `is_close()`), and case-insensitive duplicate header comma-merging
* Day 19 Advanced fuzz testing & resource exhaustion hardening: Deterministic PRNG fuzzing across requests/responses/chunks/streams, arbitrary fragmentation equivalence properties, chunked empty-trailer pipelining fix, mixed LF/CRLF earliest-boundary ordering, integer overflow & Slowloris chunk line/trailer bounds, connection table exhaustion limits (`max_connections`), non-finite timestamp latency sanitization, deeply nested JSON resilience, and zero-allocation JWT splitting

---

## ⚡ Empirical Benchmark Results

Measured on host system using `parser/benches/bench_runner.py`:

| Benchmark Scenario | Latency per Op | Throughput | Wire Bandwidth | Stability |
| :--- | :---: | :---: | :---: | :---: |
| **Simple GET Requests** | **0.94 µs** | **1,058,394 req/s** | 136.26 MB/s | ✅ Passed |
| **POST Requests (JSON Body)** | **2.81 µs** | **355,986 req/s** | 71.63 MB/s | ✅ Passed |
| **Chunked Responses** | **0.60 µs** | **1,661,439 resp/s** | 228.16 MB/s | ✅ Passed |
| **Pipelined Traffic (4x batch)** | **0.15 µs** | **6,645,401 req/s** | 304.20 MB/s | ✅ Passed |
| **50 Concurrent Streams** | **0.29 µs** | **3,468,994 tx/s** | Zero cross-talk | ✅ Passed |
| **Diagnostics & Redaction** | **4.64 µs** | **215,585 ops/s** | Bounded Memory | ✅ Passed |
| **Adversarial Mixed Traffic** | **0.34 µs** | **2,920,220 ops/s** | Smuggling Defended | ✅ Passed |
| **RFC Compliance & Obs-Fold** | **1.00 µs** | **997,781 req/s** | 176.99 MB/s | ✅ Passed |
| **Connection Bound & Fuzz** | **0.65 µs** | **1,527,632 ops/s** | Bounded Connections | ✅ Passed |

