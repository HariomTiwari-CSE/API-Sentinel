"""Security hardening tests for `masking.pii` and `masking.server.TelemetryStore`."""
from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from masking.pii import MaskingConfig, PIIMasker
from masking.server import (
    DEFAULT_CORS_ORIGINS,
    TelemetryStore,
    resolve_cors_origins,
    validate_filter_token,
    validate_pagination,
)


class TestMaskingSecurityHardening(unittest.TestCase):
    def setUp(self) -> None:
        self.masker = PIIMasker(MaskingConfig())

    def test_nested_case_variations_and_no_over_redaction(self) -> None:
        payload = {
            "endpoint": "GET /workshop/api/shop/orders/1002",
            "method": "GET",
            "status": 200,
            "token_count": 5,
            "object_id": "1002",
            "Password": "syn-pw-top",
            "auth": {
                "USER_PASSWORD": "syn-pw-nested",
                "apiKey": "syn-apikey-camel",
                "X-Auth-Token": "syn-xauth-header",
                "clientSecret": "syn-client-secret",
                "Refresh_Token": "syn-refresh-token",
            },
        }
        res = self.masker.mask_any(payload)
        masked = res.data
        self.assertEqual(masked["endpoint"], "GET /workshop/api/shop/orders/1002")
        self.assertEqual(masked["method"], "GET")
        self.assertEqual(masked["status"], 200)
        self.assertEqual(masked["token_count"], 5)
        self.assertEqual(masked["object_id"], "1002")
        self.assertEqual(masked["Password"], "[REDACTED_SECRET]")
        self.assertEqual(masked["auth"]["USER_PASSWORD"], "[REDACTED_SECRET]")
        self.assertEqual(masked["auth"]["apiKey"], "[REDACTED_SECRET]")
        self.assertEqual(masked["auth"]["X-Auth-Token"], "[REDACTED_SECRET]")
        self.assertEqual(masked["auth"]["clientSecret"], "[REDACTED_SECRET]")
        self.assertEqual(masked["auth"]["Refresh_Token"], "[REDACTED_SECRET]")

    def test_jwt_auth_headers_url_userinfo_and_query_params(self) -> None:
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyXzQ0In0.synSig999"
        finding = {
            "type": "BOLA",
            "owasp": "API1",
            "user": "alice@syn.local",
            "src_ip": "10.0.0.5",
            "endpoint": "GET /api/orders?page=2&token=synTokVal&api_key=sk_test_synthetic123456&password=synQueryPw",
            "severity": "high",
            "action": "alert",
            "reason": f"Authorization: Basic dXNlcjpwYXNz and Bearer {jwt} via https://bob:synUrlPass@api.local/x",
            "evidence": {
                "query_page": "2",
                "raw_header": "X-API-Key: synHeaderKey123",
            },
        }
        res = self.masker.mask_finding(finding)
        dumped = json.dumps(res.data)
        for secret in ("synTokVal", "sk_test_synthetic123456", "synQueryPw", "dXNlcjpwYXNz", "synSig999", "synUrlPass", "synHeaderKey123"):
            self.assertNotIn(secret, dumped)
        self.assertIn("page=2", res.data["endpoint"])
        self.assertEqual(res.data["user"], "a***@syn.local")
        self.assertEqual(res.data["evidence"]["query_page"], "2")

    def test_malformed_json_binary_bytes_and_invalid_unicode(self) -> None:
        malformed = '{"password": "synMalformedPw", "email": "bob@syn.local", "broken": '
        binary_blob = b"\xff\xfe\x00Authorization: Bearer synBinTok123456 &password=synBinPw"
        res = self.masker.mask_any({"malformed": malformed, "raw": binary_blob})
        dumped = json.dumps(res.data)
        self.assertNotIn("synMalformedPw", dumped)
        self.assertNotIn("synBinTok123456", dumped)
        self.assertNotIn("synBinPw", dumped)
        self.assertIn("b***@syn.local", dumped)

    def test_depth_and_size_bounds_prevent_recursion_or_hang(self) -> None:
        deep: dict = {"password": "synDeepPassword"}
        cur = deep
        for _ in range(50):
            cur = {"nested": cur}

        huge_str = ("safe " * 6000) + " password=synTailSecret"
        res = self.masker.mask_any({"deep": cur, "huge": huge_str})
        dumped = json.dumps(res.data)
        self.assertIn("[TRUNCATED_DEPTH]", dumped)
        self.assertIn("...[TRUNCATED]", dumped)
        self.assertNotIn("synDeepPassword", dumped)
        self.assertNotIn("synTailSecret", dumped)

    def test_collection_limit_does_not_consume_unbounded_input(self) -> None:
        class GuardedList(list):
            def __iter__(self):
                for idx in range(len(self)):
                    if idx >= 4:
                        raise AssertionError("masker consumed past the configured cap")
                    yield self[idx]

        masker = PIIMasker(MaskingConfig(max_items_per_collection=3))
        result = masker.mask_any(GuardedList(range(10_000)))

        self.assertEqual(result.data, [0, 1, 2, "[TRUNCATED_ITEMS]"])
        self.assertEqual(result.categories["truncated_items"], 1)

    def test_telemetry_store_fallback_blocks_raw_secrets_on_masker_error(self) -> None:
        store = TelemetryStore()

        def boom(_obj):
            raise RuntimeError("simulated masker failure")

        store.masker.mask_finding = boom  # type: ignore[method-assign]
        store.masker.mask_record = boom  # type: ignore[method-assign]

        stored_f = store.ingest_finding(
            {
                "type": "BOLA",
                "owasp": "API1",
                "user": "victim@syn.local",
                "endpoint": "GET /api/orders?token=synLeakyTok",
                "reason": "raw password=synLeakyPw",
                "evidence": {"secret": "synLeakySecret"},
            }
        )
        stored_r = store.ingest_record(
            {
                "user": "victim@syn.local",
                "method": "POST",
                "path": "/login?password=synLeakyPw",
                "status": 200,
                "req_body": {"password": "synLeakyPw"},
            }
        )
        dumped = json.dumps([stored_f, stored_r])
        for secret in ("victim@syn.local", "synLeakyTok", "synLeakyPw", "synLeakySecret"):
            self.assertNotIn(secret, dumped)
        self.assertFalse(stored_f["pii_masked"])

    def test_cors_origins_never_wildcard(self) -> None:
        self.assertEqual(resolve_cors_origins(""), list(DEFAULT_CORS_ORIGINS))
        self.assertEqual(resolve_cors_origins("*"), list(DEFAULT_CORS_ORIGINS))
        self.assertEqual(
            resolve_cors_origins("*, https://soc.local:8443/ , ftp://bad.local, http://localhost:3000"),
            ["https://soc.local:8443", "http://localhost:3000"],
        )

    def test_inventory_lru_cap_evicts_oldest_endpoint(self) -> None:
        store = TelemetryStore()
        with patch("masking.server.MAX_INVENTORY_ENTRIES", 2):
            store.ingest_record({"method": "GET", "path": "/one", "status": 200})
            store.ingest_record({"method": "GET", "path": "/two", "status": 200})
            store.ingest_record({"method": "GET", "path": "/one", "status": 200})
            store.ingest_record({"method": "GET", "path": "/three", "status": 200})

        self.assertEqual(set(store.inventory), {"GET /one", "GET /three"})

    def test_query_filter_and_pagination_validation(self) -> None:
        self.assertEqual(validate_pagination(50, 0), (50, 0))
        with self.assertRaises(ValueError):
            validate_pagination(0, 0)
        with self.assertRaises(ValueError):
            validate_pagination(9999, 0)
        with self.assertRaises(ValueError):
            validate_pagination(10, -1)
        with self.assertRaises(ValueError):
            validate_pagination(True, 0)
        with self.assertRaises(ValueError):
            validate_filter_token("<script>", name="severity")
        with self.assertRaises(ValueError):
            validate_filter_token("unknown_action", name="action", allowed=frozenset({"block", "alert"}))

    def test_safe_record_summaries_omit_bodies_and_handle_empty_store(self) -> None:
        store = TelemetryStore()
        empty_findings, f_total = store.query_findings(limit=50, offset=0)
        empty_records, r_total = store.list_safe_records(limit=50, offset=0)
        self.assertEqual((empty_findings, f_total), ([], 0))
        self.assertEqual((empty_records, r_total), ([], 0))
        self.assertEqual(store.get_stats()["findings_total"], 0)

        store.ingest_record(
            {
                "ts": 1731312000.0,
                "user": "alice@syn.local",
                "method": "POST",
                "path": "/api/login?token=synQueryLeak",
                "status": 200,
                "req_body": {"password": "synPasswordSecret"},
                "resp_body": {"jwt": "synJwtSecret"},
                "latency_ms": 1.2,
            }
        )
        summaries, total = store.list_safe_records(limit=10, offset=0)
        self.assertEqual(total, 1)
        self.assertEqual(len(summaries), 1)
        summary = summaries[0]
        self.assertEqual(summary["path"], "/api/login")
        self.assertEqual(summary["user"], "a***@syn.local")
        self.assertNotIn("req_body", summary)
        self.assertNotIn("resp_body", summary)
        self.assertTrue(summary["bodies_redacted"])
        dumped = json.dumps(summary)
        for secret in ("synQueryLeak", "synPasswordSecret", "synJwtSecret", "alice@syn.local"):
            self.assertNotIn(secret, dumped)

    def test_proposed_block_vs_confirmed_enforcement_in_store(self) -> None:
        store = TelemetryStore()
        stored = store.ingest_finding(
            {
                "type": "BOLA",
                "owasp": "API1",
                "user": "bob@syn.local",
                "endpoint": "GET /orders/1002",
                "severity": "critical",
                "action": "block",
                "enforcement_status": "kernel_enforced",
                "evidence": {"enforcement_active": False},
            }
        )
        self.assertEqual(stored["enforcement_status"], "proposed_decision_only")
        stats = store.get_stats()
        self.assertEqual(stats["proposed_blocks_total"], 1)
        self.assertEqual(stats["confirmed_enforced_total"], 0)


if __name__ == "__main__":
    unittest.main()
