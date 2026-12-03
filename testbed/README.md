# `testbed/` — crAPI Target App, Security Scenarios & Benchmarks (Hinglish Guide)

Ye folder API-Sentinel ka **vulnerable testbed, security scenario suite, offline end-to-end validator, aur local benchmarks** provide karta hai.

## Purpose (Ye Folder Kyun Hai)
- Intentionally vulnerable crAPI-compatible Flask microservice (`testbed/app/server.py`, port `8888`) aur `openapi.yaml` baseline deta hai jisse real-world OWASP API attacks simulate aur verify kiye ja sakein — **zero external network calls** ke saath, sirf localhost / offline fixtures par.

## Key Files
- [app/server.py](app/server.py): Vulnerable crAPI target (`API1` BOLA, `API4` no rate limit, `API5` BFLA, `API9` Shadow & Zombie routes).
- [openapi.yaml](openapi.yaml): Official baseline contract (Shadow `/api/v1/debug/users` aur Zombie `/api/v1/orders/export-legacy` routes intentionally isme nahi hain).
- [attacks/](attacks): `bola_enum.py`, `bfla_and_shadow.py`, `run_suite.py` (optional `flask`/`httpx`/`pyyaml` ke saath live/in-process Flask runs ke liye).
- [validate_offline.py](validate_offline.py): **Single-command offline end-to-end validation harness** jo har pipeline stage ko alag report karta hai (`replay_input` -> `parsing` -> `detection` -> `discovery` -> `rate_limiting` -> `masking` -> `output`).
- [benchmarks/pipeline_perf.py](benchmarks/pipeline_perf.py): Informational throughput, latency percentiles, masking speed, aur high-cardinality bounded-state / TTL eviction benchmark.
- [benchmarks/latency_audit.py](benchmarks/latency_audit.py): Legacy `< 5 ms` PII masking audit (requires `flask`).
- [tests/test_security_scenarios.py](tests/test_security_scenarios.py): Deterministic security scenario tests (BOLA, BFLA, Shadow/Zombie, Rate-Limit bursts, malformed fragments, masking, aur proposed-vs-enforced distinction).

## Commands Kaise Run Karein

### 1. Security Tests Run Karein
```bash
python -m unittest discover -s testbed/tests -v
```
*(Note: `test_testbed.py` ke Flask/PyYAML tests optional dependencies na hone par cleanly skip hote hain; deterministic security tests stdlib-only Python par bhi run hote hain.)*

### 2. Full Offline Validation (Single Command)
```bash
python -m testbed.validate_offline
```
Optional JSON output ke liye `--json`, aur parser binary missing par non-zero exit chahiye toh `--strict-parser` pass karein.

### 3. Local Informational Benchmarks Run Karein
```bash
python -m testbed.benchmarks.pipeline_perf --records 2000 --cardinality 4000 --state-cap 250
```

## Covered Security Scenarios
- **BOLA (`API1`):** Cross-user object ID access aur sequential ID enumeration detection (`detector/`).
- **BFLA (`API5`):** Explicit admin role violation aur learned-privilege abuse (`detector/`).
- **Shadow & Zombie API (`API9`):** `openapi.yaml` diff, undocumented route discovery, aur stale route flagging (`discovery/`, never emits blocks).
- **Rate Limiting & Bot Abuse (`API4` / `API6`):** Rapid coupon burst + multi-endpoint enumeration + deduplication (`ratelimit/`).
- **Malformed & Truncated Payloads:** Oversized (`> 2048B`) truncated `SensorPacketEvent` frames, corrupt short frames, aur invalid `Record` drops.
- **Sensitive-Data Masking:** Passwords, JWTs, API keys, URL userinfo, query secrets, cards, aur SSNs ka full redaction (`masking/`).
- **Proposed vs Confirmed Enforcement:** Verified checks ki userspace/replay mode mein `enforcement_active=False` rehta hai aur block decisions sirf `proposed_decision_only` maane jaate hain.

## Limitations & Results Kya Prove Nahi Karte
- **Rust Parser Binary / Toolchain:** Agar host par MSVC `link.exe` (Windows) ya GCC (Linux) nahi hai toh `sentinel-parser` binary build nahi hoti — aisi haalat mein `validate_offline.py` Stage 2 (`parsing`) ko **BLOCKED/SKIPPED** dikhata hai aur parser `Record`s kabhi fake nahi karta; downstream stages offline crAPI JSONL fixture (`data/traffic_records.jsonl`) par independently test hote hain.
- **Linux eBPF / XDP Capture:** Windows par live Linux kernel eBPF socket tracing ya XDP packet drop nahi chalta (`sensor/` replay mode sirf `MOCK/REPLAY` binary framing check karta hai).
- **What Benchmarks Prove / Do NOT Prove:** `pipeline_perf.py` sirf is local machine par Python pipeline throughput aur bounded-state eviction (`<= max_tracked_keys`, zero TTL leak) verify karta hai; ye production kernel packet-rate ya multi-node SLA proof nahi hai.
