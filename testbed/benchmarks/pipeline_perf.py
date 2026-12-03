"""Reproducible informational local performance & bounded-state benchmarks.

Run from the repository root:
    python -m testbed.benchmarks.pipeline_perf

Notes & Caveats:
- Informational local benchmark only; results depend on CPU load and Python build.
- Runs purely in-process over synthetic offline data (NO live Linux eBPF/XDP capture
  and NO external network calls).
- Stores zero raw passwords, JWTs, or secret strings in printed/saved metrics.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import time
import tracemalloc
from pathlib import Path
from typing import Any

from backend.config import BackendConfig
from backend.pipeline import ApiSentinelBackend
from masking.pii import PIIMasker
from ratelimit import RateLimitConfig, RateLimitEngine


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return round(sorted_vals[idx], 4)


def _generate_synthetic_records(count: int, *, base_ts: float = 1_795_770_000.0) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    # Seed baseline order ownership first for 3 synthetic users
    for idx, uid in enumerate(("syn_user_1", "syn_user_2", "syn_user_3")):
        oid = 5001 + idx
        records.append(
            {
                "ts": base_ts + idx * 0.001,
                "user": uid,
                "method": "GET",
                "path": f"/workshop/api/shop/orders/{oid}",
                "status": 200,
                "req_body": None,
                "resp_body": {"id": oid, "email": f"{uid}@syn.local"},
                "latency_ms": 0.4,
                "src_ip": f"10.10.0.{idx + 1}",
                "role": "user",
            }
        )

    for i in range(max(0, count - 3)):
        ts = base_ts + 0.05 + (i * 0.0005)
        mod = i % 20
        if mod == 0:
            # Cross-user BOLA probe
            records.append(
                {
                    "ts": ts,
                    "user": "syn_user_1",
                    "method": "GET",
                    "path": "/workshop/api/shop/orders/5002",
                    "status": 200,
                    "req_body": None,
                    "resp_body": {"id": 5002, "email": "syn_user_2@syn.local"},
                    "latency_ms": 0.5,
                    "src_ip": "10.10.0.90",
                    "role": "user",
                }
            )
        elif mod == 5:
            # Shadow API probe
            records.append(
                {
                    "ts": ts,
                    "user": "syn_user_3",
                    "method": "GET",
                    "path": "/api/v1/debug/users",
                    "status": 200,
                    "req_body": None,
                    "resp_body": {"count": 3},
                    "latency_ms": 0.6,
                    "src_ip": "10.10.0.91",
                    "role": "user",
                }
            )
        elif mod == 10:
            # BFLA probe
            records.append(
                {
                    "ts": ts,
                    "user": "syn_user_3",
                    "method": "GET",
                    "path": "/identity/api/v2/admin/users",
                    "status": 200,
                    "req_body": None,
                    "resp_body": {"users": []},
                    "latency_ms": 0.7,
                    "src_ip": "10.10.0.92",
                    "role": "user",
                }
            )
        else:
            # Normal public catalog traffic
            records.append(
                {
                    "ts": ts,
                    "user": f"syn_user_{(i % 3) + 1}",
                    "method": "GET",
                    "path": f"/workshop/api/shop/products/{(i % 3) + 1}",
                    "status": 200,
                    "req_body": None,
                    "resp_body": {"id": (i % 3) + 1, "price": 49.99},
                    "latency_ms": 0.3,
                    "src_ip": f"10.10.1.{(i % 20) + 1}",
                    "role": "user",
                }
            )
    return records


def run_pipeline_benchmarks(
    *,
    records_count: int = 2000,
    cardinality: int = 4000,
    mask_count: int = 2000,
    state_cap: int = 250,
) -> dict[str, Any]:
    """Run local informational throughput, latency, bounded-state, and masking benchmarks."""
    repo_root = Path(__file__).resolve().parents[2]
    openapi_path = repo_root / "testbed" / "openapi.yaml"

    # 1 & 2. Pipeline throughput + per-record & finding generation latency
    synthetic_records = _generate_synthetic_records(max(10, records_count))
    backend = ApiSentinelBackend(
        BackendConfig(
            mode="replay",
            baseline_openapi_path=str(openapi_path),
            max_buffered_findings=max(100, records_count),
            max_buffered_records=max(100, records_count),
        )
    )

    per_record_ms: list[float] = []
    finding_call_ms: list[float] = []
    findings_emitted = 0

    t_start = time.perf_counter()
    for rec in synthetic_records:
        r0 = time.perf_counter()
        emitted = backend.process_record(rec)
        r1 = time.perf_counter()
        elapsed_ms = (r1 - r0) * 1000.0
        per_record_ms.append(elapsed_ms)
        if emitted:
            findings_emitted += len(emitted)
            finding_call_ms.append(elapsed_ms)
    backend.finalize_discovery()
    t_total = max(1e-9, time.perf_counter() - t_start)

    all_sorted = sorted(per_record_ms)
    find_sorted = sorted(finding_call_ms)
    metrics = backend.get_metrics()

    # 3. High-cardinality IPs/users + bounded state & TTL eviction + tracemalloc
    tracemalloc.start()
    rl_engine = RateLimitEngine(
        RateLimitConfig(max_tracked_keys=max(10, state_cap), state_ttl_s=60.0),
        cleanup_interval=128,
    )
    bounded_backend = ApiSentinelBackend(
        BackendConfig(
            mode="replay",
            baseline_openapi_path=str(openapi_path),
            max_buffered_findings=max(10, state_cap),
            max_buffered_records=max(10, state_cap),
        )
    )
    flood_base_ts = 1_800_000_000.0
    flood_start = time.perf_counter()
    for idx in range(max(10, cardinality)):
        octet3 = (idx // 250) % 250
        octet4 = (idx % 250) + 1
        rec = {
            "ts": flood_base_ts + (idx * 0.001),
            "user": f"card_user_{idx}",
            "method": "GET",
            "path": "/identity/api/v2/admin/users" if idx % 5 == 0 else "/workshop/api/shop/products",
            "status": 200,
            "req_body": None,
            "resp_body": None,
            "latency_ms": 0.2,
            "src_ip": f"10.20.{octet3}.{octet4}",
            "role": "user",
        }
        rl_engine.process(rec)
        bounded_backend.process_record(rec)
    flood_duration_s = max(1e-9, time.perf_counter() - flood_start)

    def _evicted_total(engine: RateLimitEngine) -> int:
        return (
            engine.token_bucket._state.evicted_count
            + engine.sliding_window._state.evicted_count
            + engine.business_flow._state.evicted_count
            + engine.bot_detector._state.evicted_count
            + engine._dedup.evicted_count
        )

    state_before_ttl = rl_engine.get_metrics()
    evicted_during_flood = _evicted_total(rl_engine)
    pruned_on_expiry = rl_engine.prune_expired(flood_base_ts + 200.0)
    state_after_ttl = rl_engine.get_metrics()
    heap_current_b, heap_peak_b = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    # 4. Masking throughput on synthetic records (without retaining raw output secrets)
    masker = PIIMasker()
    mask_template = {
        "ts": 1_800_000_100.0,
        "user": "mask_bench_user@syn.local",
        "method": "POST",
        "path": "/api/orders/1001?token=synBenchTok123",
        "status": 200,
        "req_body": {"email": "buyer@syn.local", "password": "synBenchPassword"},
        "resp_body": {"card": "4111-1111-1111-1111", "ssn": "123-45-6789"},
        "latency_ms": 0.9,
        "src_ip": "10.0.0.50",
        "role": "user",
    }
    m_start = time.perf_counter()
    total_redactions = 0
    for _ in range(max(10, mask_count)):
        m_res = masker.mask_record(dict(mask_template))
        total_redactions += m_res.redactions
    mask_duration_s = max(1e-9, time.perf_counter() - m_start)

    return {
        "informational_only": True,
        "environment": {
            "platform": platform.platform(),
            "python_version": platform.python_version(),
            "cpu_count": os.cpu_count(),
            "caveats": (
                "Single-process Python replay benchmark over synthetic records. "
                "Excludes live Linux eBPF/XDP kernel overhead and unbuilt Rust parser subprocess time."
            ),
        },
        "record_throughput": {
            "records": len(synthetic_records),
            "duration_s": round(t_total, 4),
            "records_per_sec": round(len(synthetic_records) / t_total, 1),
            "findings_emitted_inline": findings_emitted,
            "total_findings_after_discovery": len(backend.get_findings()),
            "module_errors_total": sum(metrics["module_errors"].values()),
        },
        "finding_generation_latency_ms": {
            "all_records_mean": round(statistics.mean(all_sorted), 4),
            "all_records_p50": _percentile(all_sorted, 50),
            "all_records_p95": _percentile(all_sorted, 95),
            "all_records_p99": _percentile(all_sorted, 99),
            "finding_trigger_records": len(find_sorted),
            "finding_trigger_mean": round(statistics.mean(find_sorted), 4) if find_sorted else 0.0,
            "finding_trigger_p95": _percentile(find_sorted, 95),
        },
        "bounded_state_and_memory": {
            "distinct_synthetic_clients": cardinality,
            "configured_state_cap": state_cap,
            "flood_duration_s": round(flood_duration_s, 4),
            "flood_records_per_sec": round(cardinality / flood_duration_s, 1),
            "active_keys_after_flood": state_before_ttl["active_keys"],
            "max_table_keys_after_flood": max(state_before_ttl["active_keys"].values()),
            "evictions_during_flood": evicted_during_flood,
            "pruned_after_ttl_expiry": pruned_on_expiry,
            "active_keys_after_ttl_expiry": state_after_ttl["active_keys"],
            "backend_buffered_records": len(bounded_backend.get_records()),
            "backend_buffered_findings": len(bounded_backend.get_findings()),
            "tracemalloc_current_mib": round(heap_current_b / (1024 * 1024), 3),
            "tracemalloc_peak_mib": round(heap_peak_b / (1024 * 1024), 3),
        },
        "masking_throughput": {
            "records": max(10, mask_count),
            "duration_s": round(mask_duration_s, 4),
            "records_per_sec": round(max(10, mask_count) / mask_duration_s, 1),
            "total_redactions": total_redactions,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run API-Sentinel informational pipeline benchmarks.")
    parser.add_argument("--records", type=int, default=2000, help="Number of synthetic records for throughput run")
    parser.add_argument("--cardinality", type=int, default=4000, help="Distinct synthetic IPs/users for state test")
    parser.add_argument("--mask-records", type=int, default=2000, help="Number of records for PIIMasker benchmark")
    parser.add_argument("--state-cap", type=int, default=250, help="Max keys / buffer size cap for bounded-state test")
    parser.add_argument("--out", default=None, help="Optional path to save JSON benchmark report")
    args = parser.parse_args(argv)

    report = run_pipeline_benchmarks(
        records_count=args.records,
        cardinality=args.cardinality,
        mask_count=args.mask_records,
        state_cap=args.state_cap,
    )
    rendered = json.dumps(report, indent=2)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
