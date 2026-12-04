"""Deterministic security scenario & end-to-end offline validation tests for API-Sentinel."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from backend.config import BackendConfig
from backend.parser_bridge import ParserUnavailableError, RustParserCliAdapter, find_parser_binary
from backend.pipeline import ApiSentinelBackend
from detector import BflaConfig, DetectorEngine, EngineConfig
from discovery import DiscoveryConfig, DiscoveryEngine
from discovery.openapi import load_openapi_document
from masking.server import TelemetryStore
from sensor.replay import encode_sensor_event, replay_binary_stream
from testbed.benchmarks.pipeline_perf import run_pipeline_benchmarks
from testbed.validate_offline import run_offline_validation

try:
    from testbed.attacks.bfla_and_shadow import run_bfla_shadow_and_rate_attacks
    from testbed.attacks.bola_enum import run_bola_enumeration
    from testbed.attacks.common import TrafficSession

    _HAS_FLASK_HTTPX = True
except ImportError:  # pragma: no cover - optional on stdlib-only Python hosts
    _HAS_FLASK_HTTPX = False

_TESTBED_DIR = Path(__file__).resolve().parents[1]
_OPENAPI_PATH = _TESTBED_DIR / "openapi.yaml"


class TestSecurityScenariosAndHarness(unittest.TestCase):
    def test_openapi_baseline_contract_stdlib(self) -> None:
        doc = load_openapi_document(_OPENAPI_PATH)
        paths = doc.get("paths", {})
        self.assertIn("/workshop/api/shop/orders/{order_id}", paths)
        self.assertIn("/identity/api/v2/admin/users", paths)
        self.assertNotIn("/api/v1/debug/users", paths)
        self.assertNotIn("/api/v1/orders/export-legacy", paths)

    def test_bola_cross_user_and_sequential_enumeration(self) -> None:
        backend = ApiSentinelBackend(
            BackendConfig(mode="replay", baseline_openapi_path=str(_OPENAPI_PATH))
        )
        base_ts = 1_800_100_000.0
        records = [
            # Legitimate ownership baseline for syn_alice and syn_bob
            {
                "ts": base_ts + 0.1,
                "user": "syn_bob",
                "method": "GET",
                "path": "/workshop/api/shop/orders",
                "status": 200,
                "resp_body": {"orders": [{"id": 1002, "email": "bob@syn.local"}]},
                "src_ip": "10.0.1.20",
                "role": "user",
            },
            {
                "ts": base_ts + 0.2,
                "user": "syn_alice",
                "method": "GET",
                "path": "/workshop/api/shop/orders",
                "status": 200,
                "resp_body": {"orders": [{"id": 1001, "email": "alice@syn.local"}]},
                "src_ip": "10.0.1.77",
                "role": "user",
            },
            # Cross-user tampered object ID access
            {
                "ts": base_ts + 1.0,
                "user": "syn_alice",
                "method": "GET",
                "path": "/workshop/api/shop/orders/1002",
                "status": 200,
                "resp_body": {"id": 1002, "owner": "syn_bob", "email": "bob@syn.local"},
                "src_ip": "10.0.1.77",
                "role": "user",
            },
            # Sequential enumeration across unowned IDs
            *[
                {
                    "ts": base_ts + 1.1 + idx * 0.1,
                    "user": "syn_alice",
                    "method": "GET",
                    "path": f"/workshop/api/shop/orders/{oid}",
                    "status": 404,
                    "resp_body": {"detail": "Order not found"},
                    "src_ip": "10.0.1.77",
                    "role": "user",
                }
                for idx, oid in enumerate((1003, 1004, 1005, 1006))
            ],
        ]
        res = backend.process_records(records)
        bola = [f for f in res.findings if f["type"] == "BOLA"]
        self.assertGreaterEqual(len(bola), 2)
        self.assertTrue(all(f["owasp"] == "API1" for f in bola))
        self.assertTrue(any(f["action"] == "block" and f["severity"] == "critical" for f in bola))
        self.assertTrue(
            all(f["enforcement_status"] == "proposed_decision_only" for f in bola if f["action"] == "block")
        )
        self.assertNotIn("bob@syn.local", json.dumps(bola))

    def test_bfla_explicit_and_learned_privilege_abuse(self) -> None:
        cfg = BackendConfig(
            mode="replay",
            baseline_openapi_path=str(_OPENAPI_PATH),
            detector_config=EngineConfig(bfla=BflaConfig(min_samples=3)),
        )
        backend = ApiSentinelBackend(cfg)
        base_ts = 1_800_200_000.0
        records = [
            # Teach learned privilege on a custom internal endpoint via 3 admin calls
            *[
                {
                    "ts": base_ts + i * 0.1,
                    "user": "syn_admin",
                    "method": "POST",
                    "path": "/billing/reconcile",
                    "status": 200,
                    "src_ip": "10.0.2.5",
                    "role": "admin",
                }
                for i in range(3)
            ],
            # Explicit rule BFLA: regular user hits /identity/api/v2/admin/users
            {
                "ts": base_ts + 1.0,
                "user": "syn_carol",
                "method": "GET",
                "path": "/identity/api/v2/admin/users",
                "status": 200,
                "src_ip": "10.0.2.88",
                "role": "user",
            },
            # Learned privilege BFLA: regular user calls /billing/reconcile
            {
                "ts": base_ts + 1.1,
                "user": "syn_carol",
                "method": "POST",
                "path": "/billing/reconcile",
                "status": 200,
                "src_ip": "10.0.2.88",
                "role": "user",
            },
        ]
        res = backend.process_records(records)
        bfla = [f for f in res.findings if f["type"] == "BFLA"]
        self.assertEqual(len(bfla), 2)
        self.assertTrue(all(f["owasp"] == "API5" for f in bfla))
        self.assertEqual({f["endpoint"] for f in bfla}, {"GET /identity/api/v2/admin/users", "POST /billing/reconcile"})

    def test_shadow_and_zombie_api_discovery_from_traffic(self) -> None:
        cfg = BackendConfig(
            mode="replay",
            baseline_openapi_path=str(_OPENAPI_PATH),
            discovery_config=DiscoveryConfig(zombie_inactivity_s=60.0),
        )
        backend = ApiSentinelBackend(cfg)
        base_ts = 1_800_300_000.0

        # Active route seen near window end + deprecated v1 route stale for > 60s + shadow route
        backend.process_records(
            [
                {
                    "ts": base_ts,
                    "user": "syn_alice",
                    "method": "GET",
                    "path": "/api/v1/orders/export-legacy",
                    "status": 200,
                    "src_ip": "10.0.3.10",
                },
                {
                    "ts": base_ts + 5.0,
                    "user": "syn_alice",
                    "method": "GET",
                    "path": "/api/v1/debug/users",
                    "status": 200,
                    "src_ip": "10.0.3.10",
                },
                {
                    "ts": base_ts + 100.0,
                    "user": "syn_alice",
                    "method": "GET",
                    "path": "/workshop/api/shop/orders/1001",
                    "status": 200,
                    "src_ip": "10.0.3.11",
                },
            ]
        )
        zombie_findings = backend.finalize_discovery(now_ts=base_ts + 100.0)
        all_disc = [f for f in backend.get_findings() if f["source_module"] == "discovery"]
        disc_types = {f["type"] for f in all_disc}
        self.assertIn("SHADOW_API", disc_types)
        self.assertIn("ZOMBIE_API_CANDIDATE", disc_types)
        self.assertTrue(any(f["type"] == "ZOMBIE_API_CANDIDATE" for f in zombie_findings))
        self.assertTrue(all(f["action"] == "alert" for f in all_disc))
        self.assertIn("/workshop/api/shop/orders/{order_id}", backend.get_discovered_openapi()["paths"])

    def test_rate_limit_burst_and_repeated_endpoint_enumeration(self) -> None:
        backend = ApiSentinelBackend(
            BackendConfig(mode="replay", baseline_openapi_path=str(_OPENAPI_PATH))
        )
        base_ts = 1_800_400_000.0
        records = []
        # Coupon validation burst (> 8 hits in 30s)
        for i in range(12):
            records.append(
                {
                    "ts": base_ts + i * 0.05,
                    "user": "syn_bot@syn.local",
                    "method": "POST",
                    "path": "/workshop/api/shop/coupons/validate",
                    "status": 200,
                    "req_body": {"code": f"GUESS_{i}"},
                    "src_ip": "10.0.4.50",
                    "role": "user",
                }
            )
        # Distinct endpoint enumeration scan (>= 8 endpoints within 15s from second actor)
        for idx, ep in enumerate(
            [
                "/workshop/api/shop/products",
                "/workshop/api/shop/products/1",
                "/workshop/api/shop/orders/1001",
                "/identity/api/v2/user/dashboard",
                "/identity/api/v2/vehicle/2001/location",
                "/community/api/v2/posts/3001",
                "/identity/api/v2/admin/users",
                "/api/v1/debug/users",
            ]
        ):
            records.append(
                {
                    "ts": base_ts + 1.0 + idx * 0.05,
                    "user": "syn_scanner",
                    "method": "GET",
                    "path": ep,
                    "status": 404 if "admin" in ep else 200,
                    "src_ip": "10.0.4.60",
                    "role": "user",
                }
            )

        res = backend.process_records(records)
        rl_findings = [f for f in res.findings if f["source_module"] == "ratelimit"]
        self.assertGreaterEqual(len(rl_findings), 2)
        self.assertTrue(any(f["owasp"] == "API4" for f in rl_findings))
        self.assertNotIn("syn_bot@syn.local", json.dumps(rl_findings))
        self.assertTrue(
            all(f["enforcement_status"] == "proposed_decision_only" for f in rl_findings if f["action"] == "block")
        )

    def test_malformed_http_fragments_truncated_payloads_and_sensor_handoff(self) -> None:
        backend = ApiSentinelBackend(
            BackendConfig(mode="replay", baseline_openapi_path=str(_OPENAPI_PATH))
        )
        oversized = b"GET /workshop/api/shop/products HTTP/1.1\r\nHost: crapi\r\n\r\n" + (b"Z" * 2400)
        f_frag = encode_sensor_event(
            src_ip="10.0.5.10",
            dst_ip="10.0.5.1",
            src_port=45001,
            dst_port=8888,
            direction="ingress",
            payload=b"GET /api/v1/debug/users HTTP/1.1\r\nHost: crapi\r\n\r\n",
        )
        f_trunc = encode_sensor_event(
            src_ip="10.0.5.11",
            dst_ip="10.0.5.1",
            src_port=45002,
            dst_port=8888,
            direction="ingress",
            payload=oversized,
            orig_payload_len=len(oversized),
        )
        f_bad = b"\x00\x01\x02\x03"

        frags, _meta, counters = replay_binary_stream([f_frag, f_trunc, f_bad])
        self.assertEqual(len(frags), 2)
        self.assertEqual(counters.truncations, 1)
        self.assertEqual(counters.parse_errors, 1)

        if find_parser_binary() is None:
            with self.assertRaises(ParserUnavailableError):
                RustParserCliAdapter().parse_fragments(frags)

        res = backend.process_records([{"method": "UNKNOWN", "path": "", "ts": 10.0}, {"invalid": True}])
        self.assertEqual(res.records_dropped, 2)
        self.assertEqual(res.records_processed, 0)

    def test_sensitive_data_masking_and_proposed_vs_confirmed_enforcement(self) -> None:
        backend = ApiSentinelBackend(
            BackendConfig(mode="replay", baseline_openapi_path=str(_OPENAPI_PATH))
        )
        store = TelemetryStore()
        canary_secrets = (
            "synPass_991!",
            "syn_sig_secret_991",
            "sk_test_synKey991234",
            "synUrlSecret",
            "syn_victim@syn.local",
            "123-45-6789",
        )
        rec = {
            "ts": 1_800_500_000.0,
            "user": "syn_victim@syn.local",
            "method": "POST",
            "path": "/api/v1/debug/users?api_key=sk_test_synKey991234",
            "status": 200,
            "req_body": {
                "password": "synPass_991!",
                "redirect": "https://user:synUrlSecret@crapi.local/cb",
            },
            "resp_body": {
                "ssn": "123-45-6789",
                "token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.syn_sig_secret_991",
            },
            "latency_ms": 1.4,
            "src_ip": "10.0.6.10",
            "role": "user",
        }
        backend.process_record(rec)
        for f in backend.get_findings():
            store.ingest_finding(f)
        for r in backend.get_records():
            store.ingest_record(r)

        # Spoofed kernel_enforced without evidence.enforcement_active=True must downgrade to proposed_decision_only
        spoofed = store.ingest_finding(
            {
                "type": "BOLA",
                "owasp": "API1",
                "user": "syn_victim@syn.local",
                "endpoint": "GET /orders/1002",
                "severity": "critical",
                "action": "block",
                "enforcement_status": "kernel_enforced",
                "evidence": {"enforcement_active": False},
            }
        )
        self.assertEqual(spoofed["enforcement_status"], "proposed_decision_only")

        safe_records, _ = store.list_safe_records(limit=50)
        blob = json.dumps(
            {
                "backend_findings": backend.get_findings(),
                "backend_records": backend.get_records(),
                "store_findings": store.findings,
                "store_safe_records": safe_records,
            }
        )
        for secret in canary_secrets:
            self.assertNotIn(secret, blob)
        self.assertFalse(any("req_body" in r or "resp_body" in r for r in safe_records))
        self.assertEqual(store.get_stats()["confirmed_enforced_total"], 0)
        self.assertFalse(backend.get_metrics()["enforcement_active"])

    def test_offline_validation_harness_stages(self) -> None:
        report = run_offline_validation()
        self.assertTrue(report["non_live_replay"])
        self.assertFalse(report["enforcement_active"])
        self.assertEqual(report["failed_stages"], [])
        for stage_key in (
            "replay_input",
            "parsing",
            "detection",
            "discovery",
            "rate_limiting",
            "masking",
            "output",
        ):
            self.assertIn(stage_key, report["stages"])
        if find_parser_binary() is None:
            self.assertEqual(report["stages"]["parsing"]["status"], "BLOCKED/SKIPPED")
            self.assertFalse(report["stages"]["parsing"]["fabricated_records"])

    def test_informational_benchmark_bounded_state_and_no_raw_secrets(self) -> None:
        bench = run_pipeline_benchmarks(
            records_count=80,
            cardinality=150,
            mask_count=40,
            state_cap=30,
        )
        self.assertTrue(bench["informational_only"])
        self.assertEqual(bench["record_throughput"]["module_errors_total"], 0)
        bounded = bench["bounded_state_and_memory"]
        self.assertLessEqual(bounded["max_table_keys_after_flood"], 30)
        self.assertGreater(bounded["evictions_during_flood"], 0)
        self.assertLessEqual(bounded["backend_buffered_records"], 30)
        self.assertGreater(bounded["backend_buffered_findings"], 0)
        self.assertLessEqual(bounded["backend_buffered_findings"], 30)
        self.assertTrue(all(v == 0 for v in bounded["active_keys_after_ttl_expiry"].values()))
        dumped = json.dumps(bench)
        for secret in ("synBenchTok123", "synBenchPassword", "4111-1111-1111-1111", "123-45-6789"):
            self.assertNotIn(secret, dumped)

    @unittest.skipUnless(_HAS_FLASK_HTTPX, "flask/httpx not installed in host Python environment")
    def test_live_flask_crapi_end_to_end_when_installed(self) -> None:
        session = TrafficSession()
        run_bola_enumeration(session)
        run_bfla_shadow_and_rate_attacks(session)

        backend = ApiSentinelBackend(
            BackendConfig(mode="replay", baseline_openapi_path=str(_OPENAPI_PATH))
        )
        res = backend.process_records(session.records)
        backend.finalize_discovery()
        self.assertEqual(res.records_dropped, 0)
        sources = {f["source_module"] for f in backend.get_findings()}
        self.assertEqual(sources, {"detector", "discovery", "ratelimit"})


if __name__ == "__main__":
    unittest.main()
