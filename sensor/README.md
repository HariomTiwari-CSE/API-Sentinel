# `sensor/` — Linux eBPF Network Sensor & Windows Mock Replay

> **Kernel Stack (Linux only):** Rust + Aya eBPF (`TC` ingress/egress + `XDP` IP blocklist)  
> **User-Space Stack:** Rust (`api-sentinel-sensor-agent`) + Windows Python mock/replay harness (`replay.py`)  
> **Output Contract:** `RawFragment` JSONL for `parser/` (`api-sentinel-parser`)

---

## 1. Sensor Ka Role Kya Hai?

API-Sentinel application code mein koi badlav kiye bina traffic monitor karta hai. `sensor/` system ka sabse niche wala (kernel-level) hissa hai:
1. **Live Traffic Capture (Linux eBPF):** Linux kernel ke Traffic Control (`tc_ingress`, `tc_egress`) hook par har TCP packet ka payload aur metadata (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `tcp_seq`, `tcp_flags`, `ifindex`, `timestamp_ns`) utha kar `EVENTS` Ring Buffer mein bhejta hai.
2. **Parser Handoff:** User-space agent (`api-sentinel-sensor-agent`) ring buffer se events nikal kar `parser/` ke exact `RawFragment` JSONL format mein convert karta hai.
3. **IP Blocklist Enforcement (Linux eBPF):** `BLOCKLIST_V4` aur `BLOCKLIST_V6` kernel hash maps (`max_entries = 10,000`) se blocked IPs ko `XDP_DROP` (ya `TC_ACT_SHOT`) par turant drop karta hai. *(Note: eBPF sirf IP-level packet drop karta hai — HTTP/JSON property-level BOLA logic user-space `detector/` mein hota hai.)*

---

## 2. Linux Prerequisites (Live eBPF Capture & Enforcement)

Native eBPF execution **sirf Linux par chalta hai** (Windows native Linux eBPF run nahi karta):
- Linux kernel >= 5.15 with eBPF, `RingBuf`, BTF (`/sys/kernel/btf/vmlinux`), aur `tc` / `xdp` support
- Rust `nightly` toolchain + `rust-src` component (`rustup toolchain install nightly --component rust-src`)
- `bpf-linker` (`cargo install bpf-linker`) + `clang` / `llvm` / `gcc`
- Root ya capabilities: `CAP_BPF`, `CAP_NET_ADMIN` (aur XDP/perf ke liye `CAP_PERFMON` ya `sudo`)

---

## 3. Linux Build & Run Commands

```bash
# 1. eBPF kernel bytecode build karein (Linux par)
cargo +nightly build --manifest-path sensor/ebpf/Cargo.toml \
  --target bpfel-unknown-none -Z build-std=core --release

# 2. User-space sensor agent build & test karein
cargo test --workspace --manifest-path sensor/Cargo.toml

# 3. Live capture + optional XDP blocklist attach karein (privileged Linux host par)
sudo ./sensor/target/release/api-sentinel-sensor-agent \
  --mode linux-ebpf --iface eth0 --xdp \
  --ebpf-obj sensor/ebpf/target/bpfel-unknown-none/release/api-sentinel-sensor-ebpf
```

*(Agent cleanly shutdown ke liye `SIGINT` / loop exit par stats report karta hai; live capture sirf Linux interface par verified hone par hi enforcement active maana jata hai.)*

---

## 4. Windows Mock / Replay Mode (Development Only)

Windows par live kernel eBPF capture **possible nahi hai**. Windows development aur offline pipeline testing ke liye do mock/replay options hain:
1. **Rust agent replay CLI:** `--mode replay --input <events.bin> --output <fragments.jsonl>`
2. **Python mock/replay harness (`sensor/replay.py`):** Saved 2120-byte binary `SensorPacketEvent` frames ko decode karke `RawFragment` JSONL banata hai.

> **Important:** Mock/replay mode sirf saved frames read karta hai — yeh live network packets capture nahi karta aur koi kernel packet drop nahi karta (`blocklist_status = dry_run_not_enforced`).

Windows par replay unit tests run karein:
```bash
python -m compileall -q sensor
python -m unittest discover -s sensor/tests -v
```

---

## 5. Event Format (`SensorPacketEvent` v1) aur Parser Handoff

### Binary Ring Buffer Schema (`sensor/common/src/lib.rs`, `2120` bytes, `#[repr(C)]`)
- Scalar integers little-endian (`version=1`, `ip_family` `4|6`, `direction` `0=ingress|1=egress`, `tcp_flags`, `truncated`, `ifindex`, `src_port`, `dst_port`, `payload_len <= 2048`, `orig_payload_len`, `timestamp_ns`, `tcp_seq`)
- `src_ip` (`16` bytes, network byte order), `dst_ip` (`16` bytes, network byte order)
- `payload` (`[u8; 2048]`) — agar packet payload `2048` bytes se bada ho toh `truncated = 1` set hota hai aur `orig_payload_len` full size batata hai. Non-TCP aur empty-payload TCP packets skip kiye jate hain.

### Parser Handoff (`RawFragment` JSONL)
`parser/src/models.rs::RawFragment` ke saath exact compatibility:
```json
{"connection_id":"10.0.0.5:45000->10.0.0.1:8080","ts":1731312000.250000,"direction":"ingress","payload":"GET /api/orders/1002 HTTP/1.1\r\nHost: api.local\r\n\r\n"}
```
- Valid UTF-8 payload string ke roop mein emit hota hai; non-UTF-8/binary slices JSON byte array `[255, 0, ...]` ke roop mein emit hote hain (`serde_bytes_or_vec` compatible).
- Health counters track hote hain: `packets_seen`, `payload_events`, `ringbuf_drops`, `truncations`, `parse_errors`, `loader_errors`, `blocked_packets`, `blocklist_updates`.

---

## 6. Limitations & Pending Integration

1. **Parser CLI Bridge Pending:** `parser/` abhi ek library crate (`[lib]`) hai; usmein `RawFragment` JSONL stdin/stdout binary (`[[bin]]`) agle integration step mein add hoga.
2. **Detector -> Sensor Live Sync Pending:** `detector/verdict.py::JsonlSink` format (`parse_blocklist_jsonl_line`) supported hai, par continuous file/socket watcher aur kernel map sync loop Python orchestrator wiring ke baad live chalega.
3. **Host Toolchain Status:** Current Windows machine par `cargo check --workspace` pass hota hai, par `cargo test` MSVC `link.exe` na hone se fail hota hai, `cargo-fmt` App Control policy (`os error 4551`) se blocked hai, aur `ebpf/` compile ke liye Linux `nightly` + `bpf-linker` chahiye.
4. **TLS Traffic:** Kernel `tc` hooks plaintext HTTP payload dekhte hain; encrypted HTTPS/TLS traffic inspect karne ke liye future mein OpenSSL uprobes ya TLS-terminating proxy chahiye hoga.
