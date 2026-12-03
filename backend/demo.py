"""Offline end-to-end Windows/local replay demo for API-Sentinel.

Run from the repository root:
    python -m backend.demo
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from sensor.replay import encode_sensor_event, replay_binary_stream

from .config import BackendConfig
from .parser_bridge import find_parser_binary
from .pipeline import ApiSentinelBackend


def run_offline_demo() -> dict:
    repo_root = Path(__file__).resolve().parent.parent
    traffic_path = repo_root / "testbed" / "data" / "traffic_records.jsonl"
    openapi_path = repo_root / "testbed" / "openapi.yaml"

    print("=" * 72)
    print("API-Sentinel Offline Replay & Backend Integration Demo")
    print("=" * 72)

    # Stage 1: Sensor replay -> RawFragment handoff + Rust CLI status check
    sample_frames = [
        encode_sensor_event(
            src_ip="10.0.0.11",
            dst_ip="10.0.0.1",
            src_port=45000,
            dst_port=8888,
            direction="ingress",
            tcp_seq=100,
            payload=b"GET /workshop/api/shop/orders/1002 HTTP/1.1\r\nHost: crapi.local\r\n\r\n",
        ),
        encode_sensor_event(
            src_ip="10.0.0.1",
            dst_ip="10.0.0.11",
            src_port=8888,
            dst_port=45000,
            direction="egress",
            tcp_seq=200,
            timestamp_ns=15_000_000,
            payload=b'HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{"id":1002}',
        ),
    ]
    frags, _meta, sensor_counters = replay_binary_stream(sample_frames)
    print(
        f"[Stage 1 - Sensor Mock Replay] decoded={sensor_counters.payload_events} fragments "
        f"(mode=MOCK/REPLAY, no live kernel capture)"
    )

    parser_bin = find_parser_binary()
    backend = ApiSentinelBackend(
        BackendConfig(
            mode="replay",
            baseline_openapi_path=str(openapi_path),
        )
    )

    if parser_bin is not None:
        frag_res = backend.process_fragments(frags)
        print(f"[Stage 2 - Rust Parser CLI] binary={parser_bin} parsed={frag_res.records_processed}")
    else:
        print(
            "[Stage 2 - Rust Parser CLI] SKIPPED (compiled `sentinel-parser` binary unavailable on this host; "
            "requires MSVC link.exe on Windows or GCC on Linux)."
        )

    # Stage 3: Full Testbed Record pipeline -> Detector + Discovery + RateLimit -> PIIMasker
    records = [
        json.loads(line)
        for line in traffic_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    run_res = backend.process_records(records)
    backend.finalize_discovery()

    findings = backend.get_findings()
    metrics = backend.get_metrics()
    openapi_doc = backend.get_discovered_openapi()
    by_module = Counter(f["source_module"] for f in findings)
    by_type = Counter(f["type"] for f in findings)

    print(f"[Stage 3 - Pipeline] processed={run_res.records_processed} dropped={run_res.records_dropped}")
    print(f"  Findings total   : {len(findings)}")
    print(f"  By source module : {dict(by_module)}")
    print(f"  By finding type  : {dict(by_type)}")
    print(f"  Proposed blocks  : {metrics['proposed_blocks']} (enforcement_active={metrics['enforcement_active']})")
    print(f"  PII redactions   : {metrics['pii_redactions_total']}")
    print(f"  Inferred paths   : {len(openapi_doc.get('paths', {}))}")
    print(f"  Health metrics   : {json.dumps(metrics)}")
    print("=" * 72)

    return {
        "sensor_fragments": len(frags),
        "parser_binary_found": parser_bin is not None,
        "findings_total": len(findings),
        "by_module": dict(by_module),
        "by_type": dict(by_type),
        "metrics": metrics,
        "inferred_paths_count": len(openapi_doc.get("paths", {})),
    }


if __name__ == "__main__":
    run_offline_demo()
