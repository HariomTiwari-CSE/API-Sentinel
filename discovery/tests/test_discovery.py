"""Focused unit and integration tests for the `discovery` package."""
from __future__ import annotations

import json
import math
import unittest
from pathlib import Path

from detector.models import Record as DetectorRecord
from discovery import (
    DiscoveryConfig,
    DiscoveryEngine,
    load_openapi_document,
    normalize_route,
)
from discovery.openapi import _parse_simple_yaml

_TESTBED_OPENAPI = Path(__file__).resolve().parents[2] / "testbed" / "openapi.yaml"
_TESTBED_TRAFFIC = Path(__file__).resolve().parents[2] / "testbed" / "data" / "traffic_records.jsonl"


class TestSimpleYamlParser(unittest.TestCase):
    def test_parses_indentless_lists_without_dropping_following_keys(self) -> None:
        parsed = _parse_simple_yaml(
            "openapi: 3.0.3\n"
            "paths:\n"
            "  /users:\n"
            "    description: A plain scalar value that continues\n"
            "      on a more-indented line.\n"
            "    get:\n"
            "      parameters:\n"
            "      - name: limit\n"
            "        in: query\n"
            "        schema:\n"
            "          type: integer\n"
            "      responses:\n"
            "        '200':\n"
            "          description: ok\n"
        )

        self.assertEqual(parsed["openapi"], "3.0.3")
        path_item = parsed["paths"]["/users"]
        self.assertEqual(
            path_item["description"],
            "A plain scalar value that continues on a more-indented line.",
        )
        operation = path_item["get"]
        self.assertEqual(operation["parameters"][0]["name"], "limit")
        self.assertEqual(operation["parameters"][0]["schema"]["type"], "integer")
        self.assertIn("200", operation["responses"])


class TestRouteNormalization(unittest.TestCase):
    def test_preserves_api_versions_and_extracts_numeric_and_uuid_params(self) -> None:
        v1_debug = normalize_route("/api/v1/debug/users")
        self.assertEqual(v1_debug.template, "/api/v1/debug/users")
        self.assertEqual(v1_debug.canonical_key, "/api/v1/debug/users")
        self.assertEqual(v1_debug.path_params, ())

        v2_vehicle = normalize_route("/identity/api/v2/vehicle/2001/location")
        self.assertEqual(v2_vehicle.template, "/identity/api/v2/vehicle/{vehicle_id}/location")
        self.assertEqual(v2_vehicle.canonical_key, "/identity/api/v2/vehicle/{}/location")
        self.assertEqual(v2_vehicle.path_params[0].inferred_type, "integer")

        uuid_route = normalize_route("/api/v2/orders/550e8400-e29b-41d4-a716-446655440000")
        self.assertEqual(uuid_route.template, "/api/v2/orders/{order_id}")
        self.assertEqual(uuid_route.path_params[0].inferred_type, "string")
        self.assertEqual(uuid_route.path_params[0].fmt, "uuid")

        nested = normalize_route("/api/users/5/orders/1001")
        self.assertEqual(nested.template, "/api/users/{user_id}/orders/{order_id}")
        self.assertEqual(nested.canonical_key, "/api/users/{}/orders/{}")

    def test_observed_endpoints_and_findings_have_configurable_caps(self) -> None:
        baseline = {
            "openapi": "3.0.3",
            "info": {"title": "test", "version": "1"},
            "paths": {"/known": {"get": {"responses": {"200": {"description": "ok"}}}}},
        }
        engine = DiscoveryEngine(
            DiscoveryConfig(max_observed_endpoints=2, max_retained_findings=1),
            baseline=baseline,
        )
        for idx, suffix in enumerate(("alpha", "beta", "gamma")):
            engine.observe(
                {
                    "ts": 100.0 + idx,
                    "method": "GET",
                    "path": f"/shadow/{suffix}",
                    "status": 200,
                }
            )

        self.assertEqual(len(engine._endpoints), 2)
        self.assertEqual(engine.dropped_endpoint_count, 1)
        diff = engine.compare_baseline()
        self.assertEqual(len(diff["newly_emitted_findings"]), 2)
        self.assertEqual(len(engine.get_findings()), 1)
        self.assertEqual(engine.dropped_finding_count, 1)


class TestSchemaAndOpenApiInference(unittest.TestCase):
    def test_learns_query_params_json_schemas_and_deterministic_openapi(self) -> None:
        records_a = [
            DetectorRecord(
                ts=100.0,
                user="user_1",
                method="POST",
                path="/api/v1/orders?dry_run=true&limit=20",
                status=201,
                req_body={"item": "keyboard", "qty": 2},
                resp_body={"id": 1001, "total": 99},
                latency_ms=4.2,
                src_ip="10.0.0.10",
            ),
            {
                "ts": 105.0,
                "user": "user_2",
                "method": "POST",
                "path": "/api/v1/orders?dry_run=false&limit=50&tag=fast",
                "status": 201,
                "req_body": '{"item": "mouse", "qty": 1, "coupon": "SAVE10"}',
                "resp_body": {"id": 1002, "total": 49.5, "tags": ["promo"]},
                "latency_ms": 5.8,
                "src_ip": "10.0.0.11",
            },
        ]

        eng_a = DiscoveryEngine()
        eng_a.observe_stream(records_a)
        eng_b = DiscoveryEngine()
        eng_b.observe_stream(list(reversed(records_a)))

        doc_a = eng_a.generate_openapi()
        self.assertEqual(doc_a["openapi"], "3.0.3")
        self.assertFalse(doc_a["info"]["x-authoritative"])
        self.assertEqual(doc_a["info"]["x-generated-by"], "api-sentinel-discovery")

        op = doc_a["paths"]["/api/v1/orders"]["post"]
        self.assertTrue(op["x-inferred"])
        self.assertEqual(op["x-observed-samples"], 2)
        self.assertEqual(op["x-first-seen"], 100.0)
        self.assertEqual(op["x-last-seen"], 105.0)
        self.assertIn("low_sample_count:2<3", op["x-uncertainty"])

        q_params = {p["name"]: p for p in op["parameters"] if p["in"] == "query"}
        self.assertEqual(q_params["dry_run"]["schema"]["type"], "boolean")
        self.assertEqual(q_params["limit"]["schema"]["type"], "integer")
        self.assertEqual(q_params["tag"]["schema"]["type"], "string")

        req_schema = op["requestBody"]["content"]["application/json"]["schema"]
        self.assertEqual(req_schema["type"], "object")
        self.assertEqual(sorted(req_schema["required"]), ["item", "qty"])
        self.assertIn("coupon", req_schema["properties"])
        self.assertEqual(req_schema["x-inferred-uncertainty"], "optional_fields_varied")

        resp_schema = op["responses"]["201"]["content"]["application/json"]["schema"]
        self.assertEqual(resp_schema["properties"]["total"]["type"], "number")
        self.assertEqual(resp_schema["properties"]["tags"]["items"]["type"], "string")

        # Deterministic export across insertion orders and valid YAML/JSON parsing
        self.assertEqual(eng_a.export_openapi("json"), eng_b.export_openapi("json"))
        yaml_a = eng_a.export_openapi("yaml")
        self.assertEqual(yaml_a, eng_b.export_openapi("yaml"))
        reparsed = _parse_simple_yaml(yaml_a)
        self.assertEqual(reparsed["openapi"], "3.0.3")
        self.assertIn("/api/v1/orders", reparsed["paths"])


class TestShadowAndZombieDetection(unittest.TestCase):
    def test_shadow_detection_deduplication_and_testbed_baseline(self) -> None:
        baseline = load_openapi_document(_TESTBED_OPENAPI)
        self.assertIn("paths", baseline)

        engine = DiscoveryEngine(baseline=baseline)
        # Documented route should produce 0 shadow findings
        self.assertEqual(
            engine.process(
                {
                    "ts": 1000.0,
                    "user": "user_101",
                    "method": "GET",
                    "path": "/workshop/api/shop/orders/1001",
                    "status": 200,
                    "src_ip": "10.0.0.11",
                }
            ),
            [],
        )

        # Shadow route hit twice -> only 1 SHADOW_API finding emitted
        first = engine.process(
            {
                "ts": 1001.0,
                "user": "user_103",
                "method": "GET",
                "path": "/api/v1/debug/users",
                "status": 200,
                "src_ip": "10.0.0.88",
            }
        )
        second = engine.process(
            {
                "ts": 1005.0,
                "user": "user_103",
                "method": "GET",
                "path": "/api/v1/debug/users",
                "status": 200,
                "src_ip": "10.0.0.88",
            }
        )
        self.assertEqual(len(first), 1)
        self.assertEqual(second, [])
        self.assertEqual(first[0].type, "SHADOW_API")
        self.assertEqual(first[0].owasp, "API9")

        findings = engine.get_findings()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence["request_count"], 2)
        self.assertEqual(findings[0].evidence["first_seen"], 1001.0)
        self.assertEqual(findings[0].evidence["last_seen"], 1005.0)

    def test_zombie_candidate_requires_configured_inactivity_window(self) -> None:
        baseline = {
            "openapi": "3.0.3",
            "paths": {
                "/api/v1/health": {"get": {"responses": {"200": {"description": "ok"}}}},
                "/api/v1/legacy/export": {
                    "get": {"deprecated": True, "responses": {"200": {"description": "old"}}}
                },
            },
        }
        cfg = DiscoveryConfig(zombie_inactivity_s=300.0, min_observation_window_s=60.0)
        engine = DiscoveryEngine(config=cfg, baseline=baseline)

        # Short capture (10s) must NOT flag quiet baseline endpoint as zombie candidate
        engine.process({"ts": 1000.0, "method": "GET", "path": "/api/v1/health", "status": 200})
        short_diff = engine.compare_baseline(now_ts=1010.0)
        self.assertEqual(short_diff["zombie_candidates"], [])

        # After 400s (> 300s inactivity threshold), legacy route is flagged once as ZOMBIE_API_CANDIDATE
        engine.process({"ts": 1400.0, "method": "GET", "path": "/api/v1/health", "status": 200})
        long_diff = engine.compare_baseline(now_ts=1400.0)
        self.assertEqual(long_diff["zombie_candidates"], ["GET /api/v1/legacy/export"])
        self.assertEqual(len(long_diff["newly_emitted_findings"]), 1)

        # Calling compare_baseline again must NOT emit duplicate findings
        repeat_diff = engine.compare_baseline(now_ts=1450.0)
        self.assertEqual(repeat_diff["newly_emitted_findings"], [])

        findings = engine.get_findings()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].type, "ZOMBIE_API_CANDIDATE")
        self.assertEqual(findings[0].owasp, "API9")
        self.assertEqual(findings[0].severity, "medium")
        self.assertEqual(findings[0].evidence["inactivity_seconds"], 400.0)


class TestSafetyRedactionAndMalformedInputs(unittest.TestCase):
    def test_malformed_records_and_secret_pii_redaction_in_examples(self) -> None:
        engine = DiscoveryEngine()
        self.assertIsNone(engine.observe(None))
        self.assertIsNone(engine.observe("bad-string"))
        self.assertIsNone(engine.observe({"method": "UNKNOWN", "path": "", "status": 500}))
        self.assertEqual(engine.malformed_records_count, 3)

        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyXzEifQ.secretSig1234"
        engine.observe(
            {
                "ts": math.nan,
                "user": "alice@corp.local",
                "method": "post",
                "path": "/api/v1/login?api_key=sk_live_secret1234567890",
                "status": "200",
                "req_body": {
                    "email": "alice@corp.local",
                    "password": "my-super-password",
                    "token": jwt,
                    "ssn": "123-45-6789",
                },
                "resp_body": f"Bearer {jwt} user alice@corp.local phone +1-415-555-0199",
            }
        )

        exported = engine.export_openapi("json")
        self.assertNotIn("my-super-password", exported)
        self.assertNotIn("alice@corp.local", exported)
        self.assertNotIn("123-45-6789", exported)
        self.assertNotIn("secretSig1234", exported)
        self.assertNotIn("sk_live_secret1234567890", exported)
        self.assertNotIn("415-555-0199", exported)

        parsed = json.loads(exported)
        req_ex = parsed["paths"]["/api/v1/login"]["post"]["requestBody"]["content"]["application/json"]["example"]
        self.assertEqual(req_ex["password"], "[REDACTED_SECRET]")
        self.assertEqual(req_ex["email"], "[REDACTED_EMAIL]")
        self.assertEqual(req_ex["ssn"], "[REDACTED_SSN]")

    def test_runs_cleanly_on_testbed_sample_traffic(self) -> None:
        records = [
            json.loads(line)
            for line in _TESTBED_TRAFFIC.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        engine = DiscoveryEngine(baseline=_TESTBED_OPENAPI)
        emitted = engine.process_stream(records)
        shadow_endpoints = sorted(f.endpoint for f in emitted)
        self.assertEqual(
            shadow_endpoints,
            ["GET /api/v1/debug/users", "GET /api/v1/orders/export-legacy"],
        )


if __name__ == "__main__":
    unittest.main()
