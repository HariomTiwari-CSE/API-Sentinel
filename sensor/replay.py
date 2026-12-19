"""Windows / Cross-Platform Mock & Replay Sensor Harness.

IMPORTANT: This module is a MOCK/REPLAY development harness for non-Linux hosts
(such as Windows) or offline tests. It does NOT execute live Linux kernel eBPF
probes and does NOT drop live network packets.

It mirrors the exact 2120-byte `SensorPacketEvent` binary ABI defined in
`sensor/common/src/lib.rs` and outputs `RawFragment` JSONL matching
`parser/src/models.rs::RawFragment`.
"""
from __future__ import annotations

import ipaddress
import json
import struct
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

EVENT_ABI_VERSION = 1
MAX_PAYLOAD_BYTES = 2048
SENSOR_EVENT_SIZE = 2120
BLOCKLIST_MAX_ENTRIES = 10_000

IP_FAMILY_V4 = 4
IP_FAMILY_V6 = 6
DIR_INGRESS = 0
DIR_EGRESS = 1

# Exact byte-for-byte match with `SensorPacketEvent` in `sensor/common/src/lib.rs`:
# < = little-endian scalar fields; 16s/2048s = raw byte arrays
EVENT_STRUCT = struct.Struct("<HBBBBHIHHIIQII16s16s2048s")
assert EVENT_STRUCT.size == SENSOR_EVENT_SIZE


@dataclass
class SensorHealthCounters:
    packets_seen: int = 0
    payload_events: int = 0
    ringbuf_drops: int = 0
    truncations: int = 0
    parse_errors: int = 0
    loader_errors: int = 0
    blocked_packets: int = 0
    blocklist_updates: int = 0

    def to_dict(self) -> dict[str, int]:
        return asdict(self)


def encode_sensor_event(
    *,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    direction: str = "ingress",
    tcp_seq: int = 1,
    tcp_flags: int = 0x18,
    ifindex: int = 1,
    timestamp_ns: int = 0,
    payload: bytes = b"",
    orig_payload_len: int | None = None,
    version: int = EVENT_ABI_VERSION,
) -> bytes:
    """Pack a `SensorPacketEvent` binary frame matching `sensor/common/src/lib.rs`."""
    src_addr = ipaddress.ip_address(src_ip)
    dst_addr = ipaddress.ip_address(dst_ip)
    if src_addr.version != dst_addr.version:
        raise ValueError("Source and destination IP families must match")

    if src_addr.version == 4:
        ip_family = IP_FAMILY_V4
        src_bytes = src_addr.packed + (b"\x00" * 12)
        dst_bytes = dst_addr.packed + (b"\x00" * 12)
    else:
        ip_family = IP_FAMILY_V6
        src_bytes = src_addr.packed
        dst_bytes = dst_addr.packed

    dir_byte = DIR_INGRESS if direction == "ingress" else DIR_EGRESS
    actual_orig = len(payload) if orig_payload_len is None else int(orig_payload_len)
    copy_len = min(len(payload), MAX_PAYLOAD_BYTES)
    truncated = 1 if actual_orig > MAX_PAYLOAD_BYTES else 0
    padded_payload = payload[:copy_len].ljust(MAX_PAYLOAD_BYTES, b"\x00")

    return EVENT_STRUCT.pack(
        version,
        ip_family,
        dir_byte,
        tcp_flags & 0xFF,
        truncated,
        0,
        ifindex,
        src_port,
        dst_port,
        copy_len,
        actual_orig,
        timestamp_ns,
        tcp_seq & 0xFFFFFFFF,
        0,
        src_bytes,
        dst_bytes,
        padded_payload,
    )


def decode_sensor_event(raw_bytes: bytes) -> dict[str, Any]:
    """Decode and validate a 2120-byte `SensorPacketEvent` binary frame."""
    if len(raw_bytes) < SENSOR_EVENT_SIZE:
        raise ValueError(f"Expected {SENSOR_EVENT_SIZE} bytes, got {len(raw_bytes)}")

    (
        version,
        ip_family,
        direction,
        tcp_flags,
        truncated,
        _res1,
        ifindex,
        src_port,
        dst_port,
        payload_len,
        orig_payload_len,
        timestamp_ns,
        tcp_seq,
        _res2,
        src_raw,
        dst_raw,
        payload_raw,
    ) = EVENT_STRUCT.unpack(raw_bytes[:SENSOR_EVENT_SIZE])

    if version != EVENT_ABI_VERSION:
        raise ValueError(f"Unsupported ABI version: {version}")
    if ip_family == IP_FAMILY_V4:
        src_ip = str(ipaddress.IPv4Address(src_raw[:4]))
        dst_ip = str(ipaddress.IPv4Address(dst_raw[:4]))
    elif ip_family == IP_FAMILY_V6:
        src_ip = str(ipaddress.IPv6Address(src_raw))
        dst_ip = str(ipaddress.IPv6Address(dst_raw))
    else:
        raise ValueError(f"Invalid ip_family: {ip_family}")

    if direction not in (DIR_INGRESS, DIR_EGRESS):
        raise ValueError(f"Invalid direction: {direction}")
    if payload_len > MAX_PAYLOAD_BYTES:
        raise ValueError(f"payload_len {payload_len} exceeds MAX_PAYLOAD_BYTES")
    if orig_payload_len < payload_len:
        raise ValueError("orig_payload_len smaller than payload_len")
    if orig_payload_len > MAX_PAYLOAD_BYTES and truncated != 1:
        raise ValueError("Missing truncated flag on oversized payload")

    return {
        "version": version,
        "ip_family": ip_family,
        "direction": "ingress" if direction == DIR_INGRESS else "egress",
        "tcp_flags": tcp_flags,
        "truncated": bool(truncated),
        "ifindex": ifindex,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "tcp_seq": tcp_seq,
        "timestamp_ns": timestamp_ns,
        "payload_len": payload_len,
        "orig_payload_len": orig_payload_len,
        "payload": payload_raw[:payload_len],
    }


def event_to_raw_fragment(event: dict[str, Any], boot_epoch_secs: float = 1_731_312_000.0) -> dict[str, Any]:
    """Convert a decoded sensor event into `parser/src/models.rs::RawFragment` wire format."""
    conn_id = f"{event['src_ip']}:{event['src_port']}->{event['dst_ip']}:{event['dst_port']}"
    ts = round(boot_epoch_secs + (event["timestamp_ns"] / 1_000_000_000.0), 6)
    raw_payload: bytes = event["payload"]
    try:
        encoded_payload: str | list[int] = raw_payload.decode("utf-8")
    except UnicodeDecodeError:
        encoded_payload = list(raw_payload)

    return {
        "connection_id": conn_id,
        "ts": ts,
        "direction": event["direction"],
        "payload": encoded_payload,
    }


def validate_blocklist_key(key: str) -> tuple[str, bytes]:
    """Validate an IPv4/IPv6 blocklist key matching eBPF BLOCKLIST_V4 / BLOCKLIST_V6 maps."""
    addr = ipaddress.ip_address((key or "").strip())
    return ("v4" if addr.version == 4 else "v6", addr.packed)


def replay_binary_stream(
    frames: list[bytes],
    *,
    boot_epoch_secs: float = 1_731_312_000.0,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], SensorHealthCounters]:
    """Replay saved 2120-byte sensor frames into `RawFragment` dicts (mock/offline mode)."""
    counters = SensorHealthCounters()
    fragments: list[dict[str, Any]] = []
    metadata: list[dict[str, Any]] = []

    for frame in frames:
        counters.packets_seen += 1
        try:
            ev = decode_sensor_event(frame)
            if ev["truncated"]:
                counters.truncations += 1
            frag = event_to_raw_fragment(ev, boot_epoch_secs=boot_epoch_secs)
            fragments.append(frag)
            metadata.append(
                {
                    "connection_id": frag["connection_id"],
                    "tcp_seq": ev["tcp_seq"],
                    "tcp_flags": ev["tcp_flags"],
                    "ifindex": ev["ifindex"],
                    "truncated": ev["truncated"],
                    "orig_payload_len": ev["orig_payload_len"],
                    "mode": "mock_replay_not_live_ebpf",
                }
            )
            counters.payload_events += 1
        except ValueError:
            counters.parse_errors += 1

    return fragments, metadata, counters


def replay_file(input_path: str | Path, output_jsonl: str | Path | None = None) -> SensorHealthCounters:
    raw = Path(input_path).read_bytes()
    frames = [raw[i : i + SENSOR_EVENT_SIZE] for i in range(0, len(raw), SENSOR_EVENT_SIZE) if i < len(raw)]
    fragments, _meta, counters = replay_binary_stream(frames)
    if output_jsonl is not None:
        lines = [json.dumps(f) for f in fragments]
        Path(output_jsonl).write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return counters
