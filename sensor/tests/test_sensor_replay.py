"""Tests verifying sensor ABI layout, truncation, TCP metadata, blocklist keys, and Windows replay."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from sensor.replay import (
    EVENT_ABI_VERSION,
    MAX_PAYLOAD_BYTES,
    SENSOR_EVENT_SIZE,
    decode_sensor_event,
    encode_sensor_event,
    event_to_raw_fragment,
    replay_binary_stream,
    replay_file,
    validate_blocklist_key,
)


class TestSensorAbiAndReplay(unittest.TestCase):
    def test_ipv4_and_ipv6_event_schema_and_parser_handoff(self) -> None:
        raw_v4 = encode_sensor_event(
            src_ip="10.0.0.5",
            dst_ip="10.0.0.1",
            src_port=45000,
            dst_port=8080,
            direction="ingress",
            tcp_seq=987654321,
            tcp_flags=0x18,
            ifindex=2,
            timestamp_ns=250_000_000,
            payload=b"GET /api/orders/1002 HTTP/1.1\r\nHost: api.local\r\n\r\n",
        )
        self.assertEqual(len(raw_v4), SENSOR_EVENT_SIZE)
        decoded = decode_sensor_event(raw_v4)
        self.assertEqual(decoded["version"], EVENT_ABI_VERSION)
        self.assertEqual(decoded["tcp_seq"], 987654321)
        self.assertEqual(decoded["tcp_flags"], 0x18)
        self.assertFalse(decoded["truncated"])

        frag = event_to_raw_fragment(decoded, boot_epoch_secs=1_731_312_000.0)
        self.assertEqual(frag["connection_id"], "10.0.0.5:45000->10.0.0.1:8080")
        self.assertEqual(frag["direction"], "ingress")
        self.assertAlmostEqual(frag["ts"], 1_731_312_000.25)
        self.assertIn("GET /api/orders/1002", frag["payload"])

        # Binary non-UTF-8 IPv6 egress payload must serialize as byte list matching serde_bytes_or_vec
        raw_v6 = encode_sensor_event(
            src_ip="2001:db8::1",
            dst_ip="2001:db8::2",
            src_port=8080,
            dst_port=45000,
            direction="egress",
            tcp_seq=42,
            tcp_flags=0x18,
            payload=b"\xff\x00\xfe",
        )
        frag_v6 = event_to_raw_fragment(decode_sensor_event(raw_v6))
        self.assertEqual(frag_v6["connection_id"], "2001:db8::1:8080->2001:db8::2:45000")
        self.assertEqual(frag_v6["payload"], [255, 0, 254])

    def test_payload_truncation_and_malformed_frame_handling(self) -> None:
        oversized = b"X" * 3000
        truncated_frame = encode_sensor_event(
            src_ip="10.0.0.7",
            dst_ip="10.0.0.2",
            src_port=51000,
            dst_port=80,
            payload=oversized,
            orig_payload_len=len(oversized),
        )
        bad_short_frame = b"\x01\x00" * 10
        bad_version_frame = encode_sensor_event(
            src_ip="10.0.0.7",
            dst_ip="10.0.0.2",
            src_port=51000,
            dst_port=80,
            payload=b"ok",
            version=99,
        )

        fragments, metadata, counters = replay_binary_stream(
            [truncated_frame, bad_short_frame, bad_version_frame]
        )
        self.assertEqual(counters.packets_seen, 3)
        self.assertEqual(counters.payload_events, 1)
        self.assertEqual(counters.truncations, 1)
        self.assertEqual(counters.parse_errors, 2)
        self.assertEqual(len(fragments[0]["payload"]), MAX_PAYLOAD_BYTES)
        self.assertTrue(metadata[0]["truncated"])
        self.assertEqual(metadata[0]["orig_payload_len"], 3000)

    def test_blocklist_key_validation_and_file_replay(self) -> None:
        kind4, bytes4 = validate_blocklist_key("10.0.0.77")
        self.assertEqual(kind4, "v4")
        self.assertEqual(len(bytes4), 4)

        kind6, bytes6 = validate_blocklist_key("2001:db8::99")
        self.assertEqual(kind6, "v6")
        self.assertEqual(len(bytes6), 16)

        with self.assertRaises(ValueError):
            validate_blocklist_key("user_101")

        req = encode_sensor_event(
            src_ip="10.0.0.11",
            dst_ip="10.0.0.1",
            src_port=40000,
            dst_port=8888,
            direction="ingress",
            tcp_seq=100,
            payload=b"GET /workshop/api/shop/orders/1002 HTTP/1.1\r\nHost: crapi.local\r\n\r\n",
        )
        resp = encode_sensor_event(
            src_ip="10.0.0.1",
            dst_ip="10.0.0.11",
            src_port=8888,
            dst_port=40000,
            direction="egress",
            tcp_seq=200,
            timestamp_ns=15_000_000,
            payload=b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"id\":1002}",
        )

        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / "capture.bin"
            out_path = Path(tmp) / "fragments.jsonl"
            bin_path.write_bytes(req + resp)
            counters = replay_file(bin_path, out_path)
            self.assertEqual(counters.payload_events, 2)
            lines = out_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            parsed0 = json.loads(lines[0])
            parsed1 = json.loads(lines[1])
            self.assertEqual(parsed0["direction"], "ingress")
            self.assertEqual(parsed1["direction"], "egress")


if __name__ == "__main__":
    unittest.main()
