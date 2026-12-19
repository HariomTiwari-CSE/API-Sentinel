# `sensor/` — Linux eBPF Network Sensor & Windows Mock Replay

> **Assigned to:** Prince Kumar  
> **Kernel Stack (Linux only):** Rust + Aya eBPF (`TC` ingress/egress + `XDP` IP blocklist)  
> **User-Space Stack:** Rust (`api-sentinel-sensor-agent`) + Windows Python mock/replay harness (`replay.py`)  
> **Output Contract:** `RawFragment` JSONL for `parser/` (`api-sentinel-parser`)

---

## 1. What This Module Does

API-Sentinel watches API traffic without changing any application code. `sensor/` is the lowest (network-level) layer of the system:

1. **Live Traffic Capture (Linux eBPF):** Attaches to Linux kernel Traffic Control (`tc_ingress`, `tc_egress`) hooks, copies TCP payload bytes and metadata (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `tcp_seq`, `tcp_flags`, `ifindex`, `timestamp_ns`), and sends them through the kernel `EVENTS` ring buffer.
2. **Parser Handoff:** The user-space Rust agent (`api-sentinel-sensor-agent`) reads events from the ring buffer and converts them into `RawFragment` JSON lines for `parser/`.
3. **IP Blocklist Enforcement (Linux eBPF):** Uses `BLOCKLIST_V4` and `BLOCKLIST_V6` kernel hash maps (`max_entries = 10,000`) to drop traffic from blocked IPs immediately via `XDP_DROP` (or `TC_ACT_SHOT`). *(Note: eBPF drops by IP; HTTP/JSON logic like BOLA runs in user-space `detector/`.)*

---

## 2. Linux Prerequisites (Live eBPF Capture & Enforcement)

Native eBPF execution **only runs on Linux** (Windows does not support native Linux eBPF):
- Linux kernel >= 5.15 with eBPF, `RingBuf`, BTF (`/sys/kernel/btf/vmlinux`), and `tc` / `xdp` support
- Rust `nightly` toolchain + `rust-src` (`rustup toolchain install nightly --component rust-src`)
- `bpf-linker` (`cargo install bpf-linker`) + `clang` / `llvm` / `gcc`
- Root or Linux capabilities: `CAP_BPF`, `CAP_NET_ADMIN` (and `CAP_PERFMON` or `sudo` for XDP/perf)

---

## 3. Linux Build & Run Commands

```bash
# 1. Build eBPF kernel bytecode (on Linux)
cargo +nightly build --manifest-path sensor/ebpf/Cargo.toml \
  --target bpfel-unknown-none -Z build-std=core --release

# 2. Build & test the user-space sensor agent
cargo test --workspace --manifest-path sensor/Cargo.toml
cargo build --workspace --manifest-path sensor/Cargo.toml --release

# 3. Run live capture + optional XDP blocklist (on privileged Linux host)
sudo ./sensor/target/release/api-sentinel-sensor-agent \
  --mode linux-ebpf --iface eth0 --xdp \
  --ebpf-obj sensor/ebpf/target/bpfel-unknown-none/release/api-sentinel-sensor-ebpf
```

*(Press `Ctrl+C` / `SIGINT` to stop cleanly and print health stats. Kernel enforcement is only reported active when live eBPF/XDP is running on Linux.)*

---

## 4. Windows Mock / Replay Mode (Development Only)

Windows cannot run live kernel eBPF capture. For Windows development and offline pipeline testing, `sensor/` provides two safe replay options:
1. **Rust agent replay CLI:** `--mode replay --input <events.bin> --output <fragments.jsonl>`
2. **Python mock/replay harness (`sensor/replay.py`):** Decodes saved `2120`-byte binary `SensorPacketEvent` frames into `RawFragment` JSON lines.

> **Important:** Mock/replay mode only reads saved frames — it does not sniff live network packets or drop kernel traffic (`blocklist_status = dry_run_not_enforced`).

Run the replay unit tests on Windows:
```powershell
.\.venv\Scripts\python.exe -m compileall -q sensor
.\.venv\Scripts\python.exe -m unittest discover -s sensor/tests -v
```

---

## 5. Event Format (`SensorPacketEvent` v1) & Parser Handoff

### Binary Ring Buffer Schema (`sensor/common/src/lib.rs`, `2120` bytes, `#[repr(C)]`)
- Little-endian header fields (`version=1`, `ip_family` `4|6`, `direction` `0=ingress|1=egress`, `tcp_flags`, `truncated`, `ifindex`, `src_port`, `dst_port`, `payload_len <= 2048`, `orig_payload_len`, `timestamp_ns`, `tcp_seq`)
- `src_ip` (`16` bytes, network byte order) and `dst_ip` (`16` bytes, network byte order)
- `payload` (`[u8; 2048]`) — payloads larger than `2048` bytes set `truncated = 1` and record the full size in `orig_payload_len`. Non-TCP and empty-payload TCP packets are skipped.

### Parser Handoff (`RawFragment` JSONL)
Matches `parser/src/models.rs::RawFragment`:
```json
{"connection_id":"10.0.0.5:45000->10.0.0.1:8080","ts":1731312000.250000,"direction":"ingress","payload":"GET /api/orders/1002 HTTP/1.1\r\nHost: api.local\r\n\r\n"}
```
- Valid UTF-8 payloads emit as strings; binary/non-UTF-8 slices emit as JSON byte arrays (`serde_bytes_or_vec` compatible).
- Health counters tracked: `packets_seen`, `payload_events`, `ringbuf_drops`, `truncations`, `parse_errors`, `loader_errors`, `blocked_packets`, `blocklist_updates`.

---

## 6. Notes & Current Scope

1. **Parser CLI Bridge:** `parser/src/bin/sentinel_parser.rs` provides the `sentinel-parser` JSONL stdin/stdout CLI consumed by `backend/parser_bridge.py`.
2. **Detector -> Sensor Live Sync:** `detector/verdict.py::JsonlSink` format (`parse_blocklist_jsonl_line`) is supported; continuous live map sync runs when the Rust agent executes in Linux eBPF mode.
3. **Host Toolchain Status:** On Windows without MSVC `link.exe`, `cargo check --workspace` passes while native Rust binary linking requires MSVC Build Tools or Linux GCC (`ebpf/` requires Linux `nightly` + `bpf-linker`).
4. **TLS Traffic:** Kernel `tc` hooks see plaintext HTTP payloads; inspecting encrypted HTTPS/TLS requires TLS termination upstream or future OpenSSL uprobes.
