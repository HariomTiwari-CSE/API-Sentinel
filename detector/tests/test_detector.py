"""Focused unit and contract tests for the repaired `detector` package."""
from __future__ import annotations

import json
import math
import tempfile
import unittest
from pathlib import Path

import detector
from detector import (
    BflaConfig,
    BflaDetector,
    BolaConfig,
    BolaDetector,
    DetectorEngine,
    EngineConfig,
    Finding,
    InMemorySink,
    OwnershipMap,
    Record,
    VerdictConfig,
    VerdictEngine,
    parse_path,
)
from detector.io import dump_jsonl, load_jsonl
from detector.simulate import generate


class TestPublicApiAndNormalization(unittest.TestCase):
    def test_public_exports_and_path_normalization(self) -> None:
        self.assertEqual(detector.__version__, "0.2.0")

        order_info = parse_path("/workshop/api/shop/orders/1002?expand=items#top")
        self.assertEqual(order_info.template, "/workshop/api/shop/orders/{id}")
        self.assertEqual(order_info.resource, "orders")
        self.assertEqual(order_info.object_id, "1002")
        self.assertEqual(order_info.learn_resource, "orders")

        billing_info = parse_path("/api/orders/1001/billing")
        self.assertEqual(billing_info.template, "/api/orders/{id}/billing")
        self.assertEqual(billing_info.resource, "orders")
        self.assertEqual(billing_info.object_id, "1001")
        self.assertEqual(billing_info.learn_resource, "billing")

        admin_info = parse_path("/identity/api/v2/admin/users")
        self.assertEqual(admin_info.template, "/identity/api/v2/admin/users")
        self.assertIsNone(admin_info.object_id)

        uuid_info = parse_path("/api/orders/550e8400-e29b-41d4-a716-446655440000")
        self.assertEqual(uuid_info.template, "/api/orders/{id}")
        self.assertEqual(uuid_info.object_id, "550e8400-e29b-41d4-a716-446655440000")


class TestOwnershipAndBola(unittest.TestCase):
    def test_ownership_learning_handles_dicts_lists_and_json_strings(self) -> None:
        omap = OwnershipMap()
        learned = omap.learn_response(
            "alice",
            "orders",
            json.dumps({"orders": [{"id": 1001, "product_id": 99}, {"id": 1002}]}),
        )
        self.assertEqual(learned, 2)
        self.assertTrue(omap.is_authorized("alice", "orders", "1001"))
        self.assertTrue(omap.is_authorized("alice", "orders", 1002))
        self.assertFalse(omap.is_authorized("alice", "orders", "99"))
        self.assertEqual(omap.learn_response("anonymous", "orders", {"id": 555}), 0)

    def test_ownership_associations_are_lru_bounded(self) -> None:
        omap = OwnershipMap(max_entries=2)
        self.assertTrue(omap.learn("alice", "orders", 1))
        self.assertTrue(omap.learn("bob", "orders", 2))
        self.assertTrue(omap.is_authorized("alice", "orders", 1))  # refresh LRU position
        self.assertTrue(omap.learn("carol", "orders", 3))

        self.assertTrue(omap.is_authorized("alice", "orders", 1))
        self.assertFalse(omap.is_authorized("bob", "orders", 2))
        self.assertEqual(omap.owners("orders", 2), set())
        self.assertEqual(len(omap._association_lru), 2)

    def test_bola_attempt_actor_map_has_a_key_cap(self) -> None:
        detector = BolaDetector(config=BolaConfig(max_tracked_attempt_keys=2))
        for idx in range(3):
            detector.inspect(
                Record(
                    ts=100.0 + idx,
                    user=f"user-{idx}",
                    method="GET",
                    path=f"/api/orders/{idx + 1}",
                    status=200,
                )
            )
        self.assertLessEqual(len(detector._attempts), 2)

    def test_cross_user_bola_flagged_critical_and_blocked(self) -> None:
        sink = InMemorySink()
        engine = DetectorEngine(sink=sink)

        # Bob legitimately lists his order 1002
        self.assertEqual(
            engine.process(
                Record(
                    ts=100.0,
                    user="bob",
                    method="GET",
                    path="/workshop/api/shop/orders",
                    status=200,
                    resp_body={"orders": [{"id": 1002}]},
                    src_ip="10.0.0.21",
                )
            ),
            [],
        )

        # Alice accesses Bob's order 1002
        findings = engine.process(
            Record(
                ts=101.0,
                user="alice",
                method="GET",
                path="/workshop/api/shop/orders/1002",
                status=200,
                resp_body={"id": 1002, "owner": "bob"},
                src_ip="10.0.0.77",
            )
        )
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.type, "BOLA")
        self.assertEqual(f.owasp, "API1")
        self.assertEqual(f.severity, "critical")
        self.assertEqual(f.action, "block")
        self.assertEqual(f.reason, "object_issued_to_other_user")
        self.assertEqual(f.evidence["object_id"], "1002")
        self.assertEqual(len(sink.entries), 1)
        self.assertEqual(sink.entries[0]["key"], "10.0.0.77")

    def test_bola_sequential_enumeration_and_404_escalation(self) -> None:
        sink = InMemorySink()
        engine = DetectorEngine(
            sink=sink,
            config=EngineConfig(
                bola=BolaConfig(sequential_run=4, fail_threshold=4),
                verdict=VerdictConfig(escalate_threshold=2, escalate_min_severity="high"),
            ),
        )

        all_findings: list[Finding] = []
        for idx, oid in enumerate(range(1010, 1015)):
            all_findings.extend(
                engine.process(
                    Record(
                        ts=200.0 + idx,
                        user="mallory",
                        method="GET",
                        path=f"/api/orders/{oid}",
                        status=404,
                        src_ip="203.0.113.50",
                    )
                )
            )

        # 4th and 5th consecutive 404s trigger high id_enumeration and escalate to block
        self.assertEqual(len(all_findings), 2)
        self.assertEqual(all_findings[0].severity, "high")
        self.assertEqual(all_findings[0].reason, "id_enumeration")
        self.assertEqual(all_findings[0].action, "alert")
        self.assertEqual(all_findings[1].action, "block")
        self.assertEqual(all_findings[1].evidence["verdict_policy"], "repeat_offense_escalation")
        self.assertEqual(len(sink.entries), 1)


class TestBflaAndVerdict(unittest.TestCase):
    def test_bfla_learned_endpoint_map_has_a_cap(self) -> None:
        detector = BflaDetector(BflaConfig(max_tracked_endpoints=2))
        for idx in range(3):
            detector.learn_only(
                Record(
                    ts=10.0 + idx,
                    user="admin-user",
                    role="admin",
                    method="GET",
                    path=f"/admin/area-{idx}",
                    status=200,
                )
            )
        self.assertLessEqual(len(detector._roles_seen), 2)

    def test_verdict_history_is_bounded_and_ignores_stale_out_of_order_events(self) -> None:
        engine = VerdictEngine(
            config=VerdictConfig(
                block_on_severities=frozenset(),
                escalate_min_severity="high",
                escalate_threshold=2,
                window_s=10.0,
                max_tracked_keys=2,
            )
        )

        def finding(ts: float, src_ip: str = "10.0.0.1") -> Finding:
            return Finding(
                type="BOLA",
                owasp="API1",
                user="attacker",
                src_ip=src_ip,
                endpoint="GET /orders/{id}",
                severity="high",
                action="alert",
                ts=ts,
            )

        self.assertEqual(engine.decide(finding(100.0)).action, "alert")
        self.assertEqual(engine.decide(finding(111.0)).action, "alert")
        self.assertEqual(engine.decide(finding(99.0)).action, "alert")
        self.assertEqual(engine.decide(finding(112.0)).action, "block")
        for idx in range(3):
            engine.decide(finding(200.0 + idx, f"10.0.0.{idx + 2}"))
        self.assertLessEqual(len(engine._history), 2)

    def test_bfla_explicit_crapi_and_learned_privilege(self) -> None:
        sink = InMemorySink()
        engine = DetectorEngine(sink=sink, config=EngineConfig(bfla=BflaConfig(min_samples=3)))

        # Explicit crAPI admin route called by normal user
        explicit = engine.process(
            Record(
                ts=10.0,
                user="carol",
                role="user",
                method="GET",
                path="/identity/api/v2/admin/users",
                status=200,
                src_ip="10.0.0.88",
            )
        )
        self.assertEqual(len(explicit), 1)
        self.assertEqual(explicit[0].type, "BFLA")
        self.assertEqual(explicit[0].owasp, "API5")
        self.assertEqual(explicit[0].reason, "role_not_allowed")
        self.assertEqual(explicit[0].action, "block")

        # Train learned privileged endpoint with 3 admin DELETE calls
        for k in range(3):
            self.assertEqual(
                engine.process(
                    Record(
                        ts=20.0 + k,
                        user="root",
                        role="admin",
                        method="DELETE",
                        path=f"/api/users/{900 + k}",
                        status=204,
                        src_ip="10.0.9.1",
                    )
                ),
                [],
            )

        # Normal user invokes learned privileged endpoint -> denied with 403 -> medium alert
        learned = engine.process(
            Record(
                ts=30.0,
                user="trudy",
                role="user",
                method="DELETE",
                path="/api/users/42",
                status=403,
                src_ip="198.51.100.77",
            )
        )
        self.assertEqual(len(learned), 1)
        self.assertEqual(learned[0].reason, "learned_privileged_endpoint")
        self.assertEqual(learned[0].severity, "medium")
        self.assertEqual(learned[0].action, "alert")


class TestMalformedRecordsAndSimulation(unittest.TestCase):
    def test_malformed_and_orphan_records_handled_safely(self) -> None:
        rec_empty = Record.from_dict({})
        self.assertEqual(rec_empty.user, "anonymous")
        self.assertEqual(rec_empty.method, "UNKNOWN")
        self.assertTrue(rec_empty.is_orphan)

        rec_weird = Record.from_dict(
            {
                "ts": math.nan,
                "user": None,
                "method": "get",
                "path": "/api/orders/1001?foo=bar",
                "status": "200",
                "req_body": "plain text payload",
                "resp_body": '{"id": 1001}',
                "latency_ms": "bad-float",
                "src_ip": None,
                "role": "",
            }
        )
        self.assertEqual(rec_weird.ts, 0.0)
        self.assertEqual(rec_weird.user, "anonymous")
        self.assertEqual(rec_weird.method, "GET")
        self.assertEqual(rec_weird.status, 200)
        self.assertEqual(rec_weird.req_body, "plain text payload")
        self.assertEqual(rec_weird.resp_body, {"id": 1001})
        self.assertEqual(rec_weird.latency_ms, 0.0)
        self.assertEqual(rec_weird.role, "user")

        engine = DetectorEngine()
        self.assertEqual(engine.process(rec_empty), [])
        self.assertEqual(engine.process({"method": "UNKNOWN", "path": "", "status": 500}), [])

        # Plain-text response body on collection endpoint must not crash OwnershipMap
        self.assertEqual(
            engine.process(
                {
                    "ts": 50.0,
                    "user": "alice",
                    "method": "GET",
                    "path": "/api/orders",
                    "status": 200,
                    "resp_body": "not json at all",
                }
            ),
            [],
        )

    def test_simulation_and_jsonl_roundtrip(self) -> None:
        events = generate(seed=7)
        self.assertGreater(len(events), 50)

        with tempfile.TemporaryDirectory() as tmp:
            jsonl_path = Path(tmp) / "traffic.jsonl"
            dump_jsonl(events, str(jsonl_path))
            loaded = load_jsonl(str(jsonl_path))

        engine = DetectorEngine(sink=InMemorySink())
        flagged_users: set[str] = set()
        flagged_types: set[str] = set()
        for rec, _label in loaded:
            for finding in engine.process(rec):
                flagged_users.add(finding.user)
                flagged_types.add(finding.type)

        self.assertIn("mallory", flagged_users)
        self.assertIn("trudy", flagged_users)
        self.assertNotIn("alice", flagged_users)
        self.assertNotIn("root", flagged_users)
        self.assertEqual(flagged_types, {"BOLA", "BFLA"})


if __name__ == "__main__":
    unittest.main()
