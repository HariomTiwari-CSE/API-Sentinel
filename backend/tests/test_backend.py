"""End-to-end backend orchestrator integration tests."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

from backend import (
    ApiSentinelBackend,
    BackendConfig,
    ParserUnavailableError,
    RustParserCliAdapter,
)
from backend.demo import run_offline_demo
from sensor.replay import encode_sensor_event

_TESTBED_OPENAPI = Path(__file__).resolve().parents[2] / "testbed" / "openapi.yaml"
_TESTBED_TRAFFIC = Path(__file__).resolve().parents[2] / "testbed" / "data" / "traffic_records.jsonl"

# Small subprocess script simulating the compiled Rust `sentinel-parser` stdin/stdout JSONL CLI
# contract strictly for testing RustParserCliAdapter IPC, multi-fragment pairing, stderr, and EOF.
_CLI_TEST_HARNESS = r"""
import json, sys
pending = {}
for raw_line in sys.stdin:
    line = raw_line.strip()
    if not line:
        continue
    frag = json.loads(line)
    cid = frag["connection_id"]
    if frag["direction"] == "ingress":
        pending.setdefault(cid, []).append(frag)
    elif frag["direction"] == "egress":
        chunks = pending.pop(cid, [])
        joined = "".join(c["payload"] if isinstance(c["payload"], str) else "" for c in chunks)
        if not joined:
            sys.stderr.write("[mock-cli] orphan egress\n")
            continue
        first = joined.splitlines()[0].split()
        method, path = (first[0], first[1]) if len(first) >= 2 else ("GET", "/")
        user = "user_101" if "Authorization:" in joined else "anonymous"
        rec = {
            "ts": chunks[0]["ts"],
            "user": user,
            "method": method,
            "path": path,
            "status": 200,
            "req_body": None,
            "resp_body": {"id": 1002, "email": "bob@crapi.local"},
            "latency_ms": round((frag["ts"] - chunks[0]["ts"]) * 1000.0, 2),
            "src_ip": cid.split(":", 1)[0],
            "role": "user",
        }
        sys.stdout.write(json.dumps(rec) + "\n")
        sys.stdout.flush()
sys.stderr.write("[mock-cli] EOF complete\n")
"""


class TestBackendOrchestrator(unittest.TestCase):
    def test_unbuilt_rust_binary_raises_explicit_error(self) -> None:
        adapter = RustParserCliAdapter(binary_path="nonexistent/sentinel-parser-missing")
        with self.assertRaises(ParserUnavailableError):
            adapter.parse_fragments(
                [{"connection_id": "1.1.1.1:1->2.2.2.2:80", "ts": 1.0, "direction": "ingress", "payload": "GET / HTTP/1.1\r\n\r\n"}]
            )

    def test_sensor_frames_multi_fragment_truncated_and_malformed_pipeline(self) -> None:
        cli_adapter = RustParserCliAdapter(command=[sys.executable, "-c", _CLI_TEST_HARNESS])
        backend = ApiSentinelBackend(
            BackendConfig(
                mode="replay",
                baseline_openapi_path=str(_TESTBED_OPENAPI),
                max_buffered_findings=50,
                max_buffered_records=50,
            ),
            parser_adapter=cli_adapter,
        )

        # Multi-fragment HTTP request (2 ingress fragments) + 1 egress response for shadow route
        f1 = encode_sensor_event(
            src_ip="10.0.0.55",
            dst_ip="10.0.0.1",
            src_port=45123,
            dst_port=8888,
            direction="ingress",
            tcp_seq=1,
            timestamp_ns=100_000_000,
            payload=b"GET /api/v1/debug/users HTTP/1.1\r\n",
        )
        f2 = encode_sensor_event(
            src_ip="10.0.0.55",
            dst_ip="10.0.0.1",
            src_port=45123,
            dst_port=8888,
            direction="ingress",
            tcp_seq=35,
            timestamp_ns=101_000_000,
            payload=b"Host: crapi.local\r\nAuthorization: Bearer x\r\n\r\n",
        )
        f3 = encode_sensor_event(
            src_ip="10.0.0.55",
            dst_ip="10.0.0.1",
            src_port=45123,
            dst_port=8888,
            direction="egress",
            tcp_seq=1,
            timestamp_ns=115_000_000,
            payload=b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}',
        )
        # Truncated (>2048B) ingress packet + malformed short frame
        oversized = b"GET /workshop/api/shop/products HTTP/1.1\r\nHost: crapi\r\n\r\n" + (b"A" * 2500)
        f_trunc = encode_sensor_event(
            src_ip="10.0.0.56",
            dst_ip="10.0.0.1",
            src_port=45124,
            dst_port=8888,
            direction="ingress",
            payload=oversized,
            orig_payload_len=len(oversized),
        )
        f_bad = b"\x00\x01\x02"

        res = backend.ingest_sensor_frames([f1, f2, f3, f_trunc, f_bad])
        self.assertEqual(res.records_processed, 1)
        self.assertGreaterEqual(len(res.findings), 1)
        self.assertEqual(res.findings[0]["source_module"], "discovery")
        self.assertEqual(res.findings[0]["type"], "SHADOW_API")
        self.assertEqual(res.findings[0]["action"], "alert")
        self.assertFalse(backend.get_metrics()["enforcement_active"])
        self.assertEqual(backend.get_metrics()["sensor_events_in"], 5)
        self.assertEqual(backend.get_metrics()["module_errors"]["sensor"], 1)
        self.assertTrue(any("EOF complete" in line for line in backend.get_parser_diagnostics()))

    def test_unified_pipeline_masking_and_replay_safety_on_testbed_data(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            blocklist_file = Path(tmp) / "blocklist.jsonl"
            backend = ApiSentinelBackend(
                BackendConfig(
                    mode="replay",
                    baseline_openapi_path=str(_TESTBED_OPENAPI),
                    blocklist_output_path=str(blocklist_file),
                )
            )
            records = [
                json.loads(line)
                for line in _TESTBED_TRAFFIC.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            # Inject an explicit raw PII/secret cross-user BOLA record to test masking directly
            records.append(
                {
                    "ts": 1795769775.0,
                    "user": "attacker@crapi.local",
                    "method": "GET",
                    "path": "/workshop/api/shop/orders/1002",
                    "status": 200,
                    "req_body": {"password": "raw-password-secret", "token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sig12345"},
                    "resp_body": {"id": 1002, "email": "victim@crapi.local", "ssn": "123-45-6789"},
                    "latency_ms": 2.0,
                    "src_ip": "10.0.0.77",
                    "role": "user",
                }
            )
            # Also inject malformed record
            records.append({"method": "UNKNOWN", "path": "", "ts": 10.0})

            res = backend.process_records(records)
            backend.finalize_discovery()

            self.assertEqual(res.records_dropped, 1)
            findings = backend.get_findings()
            sources = {f["source_module"] for f in findings}
            self.assertEqual(sources, {"detector", "discovery", "ratelimit"})

            # Discovery findings are never blocking verdicts
            for f in findings:
                if f["source_module"] == "discovery":
                    self.assertEqual(f["action"], "alert")
                if f["action"] == "block":
                    self.assertEqual(f["enforcement_status"], "proposed_decision_only")
                    self.assertFalse(f["evidence"]["enforcement_active"])

            # Verify no raw secrets/PII appear in stored findings or records
            serialized_findings = json.dumps(findings)
            serialized_records = json.dumps(backend.get_records())
            for secret in ("raw-password-secret", "victim@crapi.local", "123-45-6789", "sig12345"):
                self.assertNotIn(secret, serialized_findings)
                self.assertNotIn(secret, serialized_records)

            self.assertTrue(blocklist_file.exists())
            self.assertGreater(len(backend.get_discovered_openapi()["paths"]), 10)

    def test_module_failure_isolation_does_not_halt_other_modules(self) -> None:
        backend = ApiSentinelBackend(
            BackendConfig(mode="replay", baseline_openapi_path=str(_TESTBED_OPENAPI))
        )

        def broken_detector(_rec):
            raise RuntimeError("simulated detector crash")

        backend.detector.process = broken_detector  # type: ignore[method-assign]

        findings = backend.process_record(
            {
                "ts": 100.0,
                "user": "user_103",
                "method": "GET",
                "path": "/api/v1/debug/users",
                "status": 200,
                "src_ip": "10.0.0.88",
            }
        )
        # Discovery still emits SHADOW_API even though detector raised RuntimeError
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["source_module"], "discovery")
        self.assertEqual(backend.get_metrics()["module_errors"]["detector"], 1)

    def test_offline_demo_runs_cleanly(self) -> None:
        summary = run_offline_demo()
        self.assertGreater(summary["findings_total"], 0)
        self.assertFalse(summary["metrics"]["enforcement_active"])

    def test_masking_exception_fallback_and_query_secret_redaction(self) -> None:
        # 1. Verify query parameters and malformed JSON in findings/records are scrubbed
        backend = ApiSentinelBackend(
            BackendConfig(mode="replay", baseline_openapi_path=str(_TESTBED_OPENAPI))
        )
        backend.process_record(
            {
                "ts": 1795769776.0,
                "user": "alice@syn.local",
                "method": "GET",
                "path": "/api/v1/debug/users?token=synQuerySecret&api_key=sk_test_synKey123456",
                "status": 200,
                "req_body": '{"password": "synMalformedJsonPw", "broken": ',
                "resp_body": "Bearer synRespBearerToken12345",
                "latency_ms": 1.2,
                "src_ip": "10.0.0.77",
                "role": "user",
            }
        )
        dumped = json.dumps({"findings": backend.get_findings(), "records": backend.get_records()})
        for secret in ("synQuerySecret", "sk_test_synKey123456", "synMalformedJsonPw", "synRespBearerToken12345", "alice@syn.local"):
            self.assertNotIn(secret, dumped)

        # 2. Verify masking failure triggers safe fallback without leaking raw secrets or halting pipeline
        def broken_mask(_obj):
            raise RuntimeError("simulated masker crash")

        backend.masker.mask_finding = broken_mask  # type: ignore[method-assign]
        backend.masker.mask_record = broken_mask  # type: ignore[method-assign]

        emitted = backend.process_record(
            {
                "ts": 1795769777.0,
                "user": "target@syn.local",
                "method": "GET",
                "path": "/identity/api/v2/admin/users?password=synCrashPathPw",
                "status": 200,
                "req_body": {"password": "synCrashReqPw"},
                "resp_body": {"ssn": "123-45-6789"},
                "src_ip": "10.0.0.88",
                "role": "user",
            }
        )
        self.assertEqual(len(emitted), 1)
        self.assertFalse(emitted[0]["pii_masked"])
        self.assertGreaterEqual(backend.get_metrics()["module_errors"]["masking"], 1)
        dumped_after = json.dumps({"last_finding": emitted[0], "last_record": backend.get_records()[-1]})
        for secret in ("target@syn.local", "synCrashPathPw", "synCrashReqPw", "123-45-6789"):
            self.assertNotIn(secret, dumped_after)


if __name__ == "__main__":
    unittest.main()
