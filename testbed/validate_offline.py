"""Reproducible single-command offline end-to-end validation harness for API-Sentinel.

Run from the repository root:
    python -m testbed.validate_offline

This harness is strictly NON-LIVE and NON-ENFORCING (`enforcement_active=False`).
If the compiled Rust `sentinel-parser` binary is unavailable on this host, the
parser stage is explicitly reported as `BLOCKED/SKIPPED` (never fabricated) while
all downstream Python modules validate independently against offline crAPI fixtures.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from backend.config import BackendConfig
from backend.parser_bridge import find_parser_binary
from backend.pipeline import ApiSentinelBackend
from masking.server import TelemetryStore
from sensor.replay import encode_sensor_event, replay_binary_stream

_REPO_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_TRAFFIC = _REPO_ROOT / "testbed" / "data" / "traffic_records.jsonl"
_DEFAULT_OPENAPI = _REPO_ROOT / "testbed" / "openapi.yaml"


def _build_replay_frames() -> list[bytes]:
    """Build deterministic synthetic sensor binary frames covering fragment reassembly & edge cases."""
    f1 = encode_sensor_event(
        src_ip="10.0.0.77",
        dst_ip="10.0.0.1",
        src_port=45110,
        dst_port=8888,
        direction="ingress",
        tcp_seq=1,
        timestamp_ns=100_000_000,
        payload=b"GET /workshop/api/shop/orders/1002 HTTP/1.1\r\n",
    )
    f2 = encode_sensor_event(
        src_ip="10.0.0.77",
        dst_ip="10.0.0.1",
        src_port=45110,
        dst_port=8888,
        direction="ingress",
        tcp_seq=45,
        timestamp_ns=101_000_000,
        payload=b"Host: crapi.local\r\nAuthorization: Bearer syn.header.token\r\n\r\n",
    )
    f3 = encode_sensor_event(
        src_ip="10.0.0.77",
        dst_ip="10.0.0.1",
        src_port=45110,
        dst_port=8888,
        direction="egress",
        tcp_seq=1,
        timestamp_ns=112_000_000,
        payload=b'HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{"id":1002}',
    )
    oversized = b"GET /workshop/api/shop/products HTTP/1.1\r\nHost: crapi.local\r\n\r\n" + (b"X" * 2400)
    f_trunc = encode_sensor_event(
        src_ip="10.0.0.78",
        dst_ip="10.0.0.1",
        src_port=45111,
        dst_port=8888,
        direction="ingress",
        payload=oversized,
        orig_payload_len=len(oversized),
    )
    f_malformed = b"\x00\x01\x02"
    return [f1, f2, f3, f_trunc, f_malformed]


def run_offline_validation(
    *,
    parser_bin: str | Path | None = None,
    traffic_path: Path | None = None,
    openapi_path: Path | None = None,
) -> dict[str, Any]:
    """Execute staged offline validation and return structured per-stage status."""
    traffic_file = traffic_path or _DEFAULT_TRAFFIC
    spec_file = openapi_path or _DEFAULT_OPENAPI

    stages: dict[str, dict[str, Any]] = {}

    # Stage 1: Replay / Sensor Input (non-live MOCK/REPLAY)
    frames = _build_replay_frames()
    fragments, _meta, sensor_counters = replay_binary_stream(frames, boot_epoch_secs=1_731_312_000.0)
    stages["replay_input"] = {
        "status": "PASS" if len(fragments) == 4 and sensor_counters.parse_errors == 1 else "FAIL",
        "mode": "MOCK/REPLAY (non-live, non-enforcing)",
        "frames_total": len(frames),
        "decoded_fragments": len(fragments),
        "truncations": sensor_counters.truncations,
        "malformed_frames": sensor_counters.parse_errors,
    }

    # Stage 2: Rust Parser Bridge (never fabricate parser output if binary is absent)
    resolved_bin = find_parser_binary(parser_bin)
    backend = ApiSentinelBackend(
        BackendConfig(
            mode="replay",
            baseline_openapi_path=str(spec_file),
            parser_bin_path=str(resolved_bin) if resolved_bin else None,
        )
    )

    parser_records_parsed = 0
    if resolved_bin is not None:
        frag_res = backend.process_fragments(fragments)
        parser_records_parsed = frag_res.records_processed
        parser_ok = len(frag_res.errors) == 0 and parser_records_parsed >= 1
        stages["parsing"] = {
            "status": "PASS" if parser_ok else "FAIL",
            "binary": str(resolved_bin),
            "records_parsed": parser_records_parsed,
            "diagnostics_count": len(frag_res.parser_diagnostics),
            "fabricated_records": False,
        }
    else:
        stages["parsing"] = {
            "status": "BLOCKED/SKIPPED",
            "binary": None,
            "records_parsed": 0,
            "fabricated_records": False,
            "reason": (
                "Compiled Rust `sentinel-parser` CLI binary unavailable on host "
                "(requires MSVC link.exe on Windows or GCC on Linux). "
                "Downstream Python stages run independently on pre-captured crAPI fixtures."
            ),
        }

    # Load offline crAPI fixture + malformed record + synthetic raw-PII probe
    fixture_records = [
        json.loads(line)
        for line in traffic_file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    probe_records = [
        *fixture_records,
        {
            "ts": 1795769780.0,
            "user": "probe_attacker@syn.local",
            "method": "GET",
            "path": "/workshop/api/shop/orders/1002?token=synValidateToken",
            "status": 200,
            "req_body": {"password": "synValidatePassword"},
            "resp_body": {"id": 1002, "email": "victim_bob@syn.local", "ssn": "123-45-6789"},
            "latency_ms": 1.1,
            "src_ip": "10.0.0.99",
            "role": "user",
        },
        {"method": "UNKNOWN", "path": "", "ts": 1.0},  # malformed drop verification
    ]
    run_res = backend.process_records(probe_records)
    backend.finalize_discovery()

    findings = backend.get_findings()
    metrics = backend.get_metrics()
    by_module = Counter(f["source_module"] for f in findings)
    by_type = Counter(f["type"] for f in findings)

    # Stage 3: Detection (BOLA + BFLA)
    stages["detection"] = {
        "status": "PASS" if by_type["BOLA"] > 0 and by_type["BFLA"] > 0 else "FAIL",
        "source_module": "detector",
        "input_source": (
            "rust_parser_cli + offline_testbed_fixture"
            if resolved_bin is not None
            else "offline_testbed_fixture (parser CLI unavailable)"
        ),
        "detector_findings": by_module["detector"],
        "bola_count": by_type["BOLA"],
        "bfla_count": by_type["BFLA"],
    }

    # Stage 4: Discovery (Shadow APIs + OpenAPI Inference)
    openapi_doc = backend.get_discovered_openapi()
    discovery_findings = [f for f in findings if f["source_module"] == "discovery"]
    discovery_blocks = sum(1 for f in discovery_findings if f["action"] == "block")
    stages["discovery"] = {
        "status": (
            "PASS"
            if by_type["SHADOW_API"] > 0 and len(openapi_doc.get("paths", {})) > 5 and discovery_blocks == 0
            else "FAIL"
        ),
        "source_module": "discovery",
        "baseline": str(spec_file.name),
        "shadow_api_count": by_type["SHADOW_API"],
        "inferred_paths_count": len(openapi_doc.get("paths", {})),
        "blocking_verdicts_emitted": discovery_blocks,
    }

    # Stage 5: Rate Limiting & Bot Detection
    stages["rate_limiting"] = {
        "status": "PASS" if by_type["RATE_LIMIT"] > 0 else "FAIL",
        "source_module": "ratelimit",
        "rate_limit_findings": by_module["ratelimit"],
    }

    # Stage 6: PII Masking & Telemetry Store Safety
    store = TelemetryStore()
    for f in findings:
        store.ingest_finding(f)
    for r in backend.get_records():
        store.ingest_record(r)

    safe_records, safe_rec_total = store.list_safe_records(limit=200)
    serialized = json.dumps({"findings": store.findings, "records": safe_records})
    leaked = [
        tok
        for tok in ("synValidateToken", "synValidatePassword", "victim_bob@syn.local", "123-45-6789")
        if tok in serialized
    ]
    raw_bodies_present = any("req_body" in r or "resp_body" in r for r in safe_records)
    store_stats = store.get_stats()

    stages["masking"] = {
        "status": "PASS" if not leaked and not raw_bodies_present and store_stats["pii_redactions_total"] > 0 else "FAIL",
        "source_module": "masking",
        "pii_redactions_total": metrics["pii_redactions_total"],
        "leaked_canary_count": len(leaked),
        "raw_bodies_exposed_in_records_api": raw_bodies_present,
        "proposed_blocks_total": store_stats["proposed_blocks_total"],
        "confirmed_enforced_total": store_stats["confirmed_enforced_total"],
    }

    # Stage 7: Output & Non-Enforcing Safety Verification
    module_errors_total = sum(metrics["module_errors"].values())
    stages["output"] = {
        "status": (
            "PASS"
            if (
                metrics["enforcement_active"] is False
                and run_res.records_dropped == 1
                and module_errors_total == 0
                and safe_rec_total > 0
            )
            else "FAIL"
        ),
        "mode": metrics["mode"],
        "enforcement_active": metrics["enforcement_active"],
        "records_processed": run_res.records_processed,
        "records_dropped_malformed": run_res.records_dropped,
        "findings_total": len(findings),
        "module_errors": metrics["module_errors"],
    }

    failed_stages = [name for name, info in stages.items() if info["status"] == "FAIL"]
    blocked_stages = [name for name, info in stages.items() if "BLOCKED" in info["status"]]
    return {
        "overall_status": "FAIL" if failed_stages else ("PASS_WITH_BLOCKED_PARSER" if blocked_stages else "PASS"),
        "non_live_replay": True,
        "enforcement_active": False,
        "failed_stages": failed_stages,
        "blocked_stages": blocked_stages,
        "stages": stages,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run API-Sentinel offline end-to-end staged validation harness."
    )
    parser.add_argument("--parser-bin", default=None, help="Optional path to compiled sentinel-parser binary")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary instead of formatted table")
    parser.add_argument(
        "--strict-parser",
        action="store_true",
        help="Return non-zero if compiled Rust parser binary is missing",
    )
    args = parser.parse_args(argv)

    report = run_offline_validation(parser_bin=args.parser_bin)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("=" * 76)
        print("API-Sentinel Offline End-to-End Validation Harness (Non-Live / Dry-Run)")
        print("=" * 76)
        for idx, (stage_name, info) in enumerate(report["stages"].items(), start=1):
            print(f"[Stage {idx} - {stage_name}] status={info['status']} | {json.dumps(info)}")
        print("-" * 76)
        print(
            f"Overall: {report['overall_status']} | non_live_replay={report['non_live_replay']} "
            f"| enforcement_active={report['enforcement_active']}"
        )
        print("=" * 76)

    if report["failed_stages"]:
        return 1
    if args.strict_parser and report["blocked_stages"]:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
