"""Focused unit and integration tests for the `ratelimit` package."""
from __future__ import annotations

import json
import math
import unittest
from pathlib import Path

from detector.models import Record as DetectorRecord
from ratelimit import (
    BotDetectionConfig,
    BusinessFlowRule,
    RateLimitConfig,
    RateLimitEngine,
    SlidingWindowConfig,
    TokenBucketConfig,
)

_TESTBED_TRAFFIC = Path(__file__).resolve().parents[2] / "testbed" / "data" / "traffic_records.jsonl"


def _minimal_config(**overrides) -> RateLimitConfig:
    defaults = dict(
        token_buckets=(),
        sliding_windows=(),
        flow_rules=(),
        bot=BotDetectionConfig(enabled=False),
        max_tracked_keys=1000,
        state_ttl_s=60.0,
        dedup_cooldown_s=30.0,
    )
    defaults.update(overrides)
    return RateLimitConfig(**defaults)


class TestTokenBucketAndSlidingWindow(unittest.TestCase):
    def test_token_bucket_capacity_refill_and_out_of_order_safety(self) -> None:
        cfg = _minimal_config(
            token_buckets=(
                TokenBucketConfig(
                    name="tight_bucket",
                    scope="ip",
                    capacity=3.0,
                    refill_rate_per_sec=1.0,
                ),
            ),
            dedup_cooldown_s=0.0,
        )
        engine = RateLimitEngine(cfg)

        # 3 requests at t=100 exhaust capacity=3.0
        for i in range(3):
            self.assertEqual(
                engine.process(
                    {
                        "ts": 100.0,
                        "user": "u1",
                        "src_ip": "10.0.0.5",
                        "method": "GET",
                        "path": f"/api/items/{i}",
                        "status": 200,
                    }
                ),
                [],
            )

        # Out-of-order slightly older timestamp must NOT falsely refill or crash
        out_of_order = engine.process(
            {
                "ts": 99.5,
                "user": "u1",
                "src_ip": "10.0.0.5",
                "method": "GET",
                "path": "/api/items/9",
                "status": 200,
            }
        )
        self.assertEqual(len(out_of_order), 1)
        self.assertEqual(out_of_order[0].owasp, "API4")
        self.assertEqual(out_of_order[0].evidence["strategy"], "token_bucket")

        # After 2.0 seconds, 2 tokens refill -> next 2 requests succeed
        self.assertEqual(
            engine.process(
                {
                    "ts": 102.0,
                    "user": "u1",
                    "src_ip": "10.0.0.5",
                    "method": "GET",
                    "path": "/api/items/1",
                    "status": 200,
                }
            ),
            [],
        )

    def test_sliding_window_boundaries_and_per_user_per_ip_isolation(self) -> None:
        cfg = _minimal_config(
            sliding_windows=(
                SlidingWindowConfig(name="per_user", scope="user", limit=2, window_s=10.0),
                SlidingWindowConfig(name="per_ip", scope="ip", limit=3, window_s=10.0),
            ),
            dedup_cooldown_s=0.0,
        )
        engine = RateLimitEngine(cfg)

        # User A sends 2 requests at t=100.0 and t=105.0 -> allowed
        self.assertEqual(
            engine.process({"ts": 100.0, "user": "alice", "src_ip": "10.0.0.1", "method": "GET", "path": "/a", "status": 200}),
            [],
        )
        self.assertEqual(
            engine.process({"ts": 105.0, "user": "alice", "src_ip": "10.0.0.1", "method": "GET", "path": "/a", "status": 200}),
            [],
        )

        # 3rd request at t=109.9 exceeds per_user limit=2
        over = engine.process({"ts": 109.9, "user": "alice", "src_ip": "10.0.0.1", "method": "GET", "path": "/a", "status": 200})
        self.assertEqual(len(over), 1)
        self.assertEqual(over[0].evidence["rule"], "per_user")

        # User B on same IP at t=109.9 triggers per_ip (4th request on IP 10.0.0.1 in 10s), not per_user
        bob_hit = engine.process({"ts": 109.9, "user": "bob", "src_ip": "10.0.0.1", "method": "GET", "path": "/a", "status": 200})
        self.assertEqual(len(bob_hit), 1)
        self.assertEqual(bob_hit[0].evidence["rule"], "per_ip")

        # At exact window boundary t=115.0 (for t=105.0), t=100.0 and t=105.0 aged out;
        # new user charlie on fresh IP should have clean window, and at t=120.0 alice also resets
        self.assertEqual(
            engine.process({"ts": 120.0, "user": "alice", "src_ip": "10.0.0.2", "method": "GET", "path": "/a", "status": 200}),
            [],
        )


class TestBusinessFlowAndBotDetection(unittest.TestCase):
    def test_business_flow_sequence_detection(self) -> None:
        cfg = _minimal_config(
            flow_rules=(
                BusinessFlowRule(
                    name="account_takeover_checkout_flow",
                    steps=(("POST", "/api/auth/login"), ("POST", "/api/orders")),
                    window_s=30.0,
                    max_hits=2,
                    require_sequence=True,
                    scope="ip",
                    owasp="API6",
                ),
            ),
            dedup_cooldown_s=30.0,
        )
        engine = RateLimitEngine(cfg)

        # Complete login -> order sequence twice within 30s -> triggers on 2nd completion
        events = [
            (10.0, "/api/auth/login"),
            (11.0, "/api/orders"),
            (12.0, "/api/auth/login"),
            (13.0, "/api/orders"),
        ]
        all_findings = []
        for ts, path in events:
            all_findings.extend(
                engine.process(
                    DetectorRecord(ts=ts, user="u1", src_ip="198.51.100.5", method="POST", path=path, status=200)
                )
            )

        self.assertEqual(len(all_findings), 1)
        f = all_findings[0]
        self.assertEqual(f.type, "RATE_LIMIT")
        self.assertEqual(f.owasp, "API6")
        self.assertEqual(f.action, "block")
        self.assertIn("account_takeover_checkout_flow", f.reason)
        self.assertEqual(f.evidence["flow_rule"], "account_takeover_checkout_flow")
        self.assertEqual(f.evidence["observed_count"], 2)

    def test_bot_burst_enumeration_identical_repeat_and_failure_signals(self) -> None:
        cfg = _minimal_config(
            bot=BotDetectionConfig(
                enabled=True,
                burst_window_s=2.0,
                burst_threshold=4,
                enum_window_s=10.0,
                enum_unique_endpoints=4,
                repeat_window_s=10.0,
                repeat_identical_threshold=4,
                fail_window_s=10.0,
                fail_count_threshold=4,
                fail_ratio_threshold=0.5,
            ),
            dedup_cooldown_s=0.0,
        )
        engine = RateLimitEngine(cfg)

        # Identical repeated coupon requests failing with 400
        findings = []
        for i in range(4):
            findings = engine.process(
                {
                    "ts": 50.0 + (0.1 * i),
                    "user": "bot_user",
                    "src_ip": "203.0.113.99",
                    "method": "POST",
                    "path": "/workshop/api/shop/coupons/validate",
                    "status": 400,
                    "req_body": {"code": "SAME123"},
                }
            )
        self.assertEqual(len(findings), 1)
        sigs = set(findings[0].evidence["signals"])
        self.assertIn("high_burst_frequency", sigs)
        self.assertIn("repeated_identical_requests", sigs)
        self.assertIn("excessive_failed_responses", sigs)


class TestSafetyMemoryAndDeduplication(unittest.TestCase):
    def test_malformed_records_and_memory_expiry_and_dedup(self) -> None:
        cfg = _minimal_config(
            sliding_windows=(SlidingWindowConfig(name="w1", scope="ip", limit=2, window_s=10.0),),
            max_tracked_keys=5,
            state_ttl_s=20.0,
            dedup_cooldown_s=15.0,
        )
        engine = RateLimitEngine(cfg)

        # Malformed inputs must be dropped cleanly without counting
        self.assertEqual(engine.process(None), [])
        self.assertEqual(engine.process("not-a-record"), [])
        self.assertEqual(engine.process({"method": "UNKNOWN", "path": "", "ts": 100.0}), [])
        self.assertEqual(engine.process({"method": "GET", "path": "/ok", "ts": math.nan}), [])
        self.assertEqual(engine.process({"method": "GET", "path": "/ok", "ts": -5.0}), [])
        self.assertEqual(engine.malformed_dropped_count, 5)
        self.assertEqual(engine.processed_count, 0)

        # Duplicate finding suppression within dedup_cooldown_s=15.0
        for i in range(5):
            engine.process({"ts": 100.0 + i, "src_ip": "10.1.1.1", "method": "GET", "path": "/x", "status": 200})
        self.assertEqual(len(engine.get_findings()), 1)
        self.assertEqual(engine.get_findings()[0].evidence["suppressed_duplicates"], 2)

        # After cooldown expires (t=120.0), burst emits again
        for i in range(3):
            engine.process({"ts": 120.0 + (0.1 * i), "src_ip": "10.1.1.1", "method": "GET", "path": "/x", "status": 200})
        self.assertEqual(len(engine.get_findings()), 2)

        # Bounded key table under unique IP flood (max_tracked_keys=5)
        for idx in range(20):
            engine.process({"ts": 130.0, "src_ip": f"192.0.2.{idx}", "method": "GET", "path": "/x", "status": 200})
        self.assertLessEqual(engine.sliding_window.active_keys(), 5)

        # State TTL expiry removes stale entries cleanly
        evicted = engine.prune_expired(now_ts=200.0)
        self.assertGreater(evicted, 0)
        self.assertEqual(engine.sliding_window.active_keys(), 0)

    def test_runs_cleanly_on_testbed_sample_traffic(self) -> None:
        records = [
            json.loads(line)
            for line in _TESTBED_TRAFFIC.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        engine = RateLimitEngine()
        findings = engine.process_stream(records)
        self.assertGreaterEqual(len(findings), 1)
        endpoints = {f.endpoint for f in findings}
        self.assertIn("POST /workshop/api/shop/coupons/validate", endpoints)
        for f in findings:
            payload = f.to_dict()
            for field_name in ("type", "owasp", "user", "src_ip", "endpoint", "severity", "action", "reason", "ts", "evidence"):
                self.assertIn(field_name, payload)

    def test_retained_findings_have_a_configurable_cap(self) -> None:
        config = _minimal_config(
            sliding_windows=(
                SlidingWindowConfig(name="one_over", scope="ip", limit=1, window_s=10.0),
            ),
            max_retained_findings=2,
        )
        engine = RateLimitEngine(config)

        for idx in range(3):
            ip = f"192.0.2.{idx + 1}"
            engine.process({"ts": 1.0, "src_ip": ip, "method": "GET", "path": "/x"})
            emitted = engine.process({"ts": 2.0, "src_ip": ip, "method": "GET", "path": "/x"})

        self.assertEqual(len(emitted), 1)
        self.assertEqual(len(engine.get_findings()), 2)

    def test_window_and_bot_event_buffers_stay_bounded(self) -> None:
        config = _minimal_config(
            sliding_windows=(
                SlidingWindowConfig(name="tiny_window", scope="ip", limit=2, window_s=10.0),
            ),
            bot=BotDetectionConfig(enabled=True, burst_threshold=2),
            max_events_per_key=3,
        )
        engine = RateLimitEngine(config)
        emitted = []
        for idx in range(20):
            emitted.extend(
                engine.process(
                    {
                        "ts": 1.0 + (idx / 100.0),
                        "src_ip": "192.0.2.7",
                        "method": "GET",
                        "path": "/x",
                        "status": 200,
                    }
                )
            )

        window_states = list(engine.sliding_window._state._items.values())
        bot_states = list(engine.bot_detector._state._items.values())
        self.assertTrue(emitted)
        self.assertLessEqual(max(len(state.timestamps) for state in window_states), 3)
        self.assertLessEqual(len(bot_states[0].events), 3)


if __name__ == "__main__":
    unittest.main()
