//! Day 19: Advanced Fuzz Testing & Resource Exhaustion Hardening Test Suite.
//!
//! Validates:
//! 1. Deterministic PRNG fuzzing across HTTP request parsing, response parsing,
//!    chunked decoding, JWT/auth extraction, and stateful stream reassembly.
//! 2. Property-style invariants: arbitrary TCP fragmentation equivalence, finite
//!    Record serialization contracts, and bounded bytes_consumed guarantees.
//! 3. Regression tests for Day 19 discovered bugs:
//!    - Pipelined chunked `0\r\n\r\n` empty trailer swallowing subsequent requests.
//!    - Mixed LF (`\n\n`) and CRLF (`\r\n\r\n`) boundary ordering in pipelined streams.
//!    - Integer overflow guard in `decode_chunked_body_with_limits` with huge `ParserLimits`.
//!    - Unbounded chunk size line & chunk trailer Slowloris buffering DoS.
//!    - `NaN` / `Infinity` timestamp poisoning of latency calculation and idle sweeps.
//!    - Excessive-dot JWT resilience and IPv6 endpoint extraction.
//! 4. Extreme input & resource exhaustion tests:
//!    - Deeply nested JSON (500+ and 2,000+ levels) without stack overflow.
//!    - Connection table flood exhaustion (`max_connections`) with idle-first eviction.
//!    - Same-stream & cross-stream recovery with zero sensitive data leakage.

use api_sentinel_parser::{
    decode_chunked_body_with_limits, decode_jwt_payload, extract_identity_and_role,
    find_header_boundary, parse_endpoints, parse_http_request_with_limits,
    parse_http_response_for_request, redact_sensitive_preview, HttpParser, ParserErrorKind,
    ParserLimits, StreamReassembler, TrafficDirection,
};
use std::collections::HashMap;

/// Simple, self-contained deterministic PRNG (SplitMix64) for reproducible fuzzing.
struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, max_exclusive: usize) -> usize {
        if max_exclusive == 0 {
            return 0;
        }
        (self.next_u64() as usize) % max_exclusive
    }

    fn next_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push((self.next_u64() & 0xFF) as u8);
        }
        out
    }

    fn mutate_http_bytes(&mut self, base: &[u8]) -> Vec<u8> {
        let mut buf = base.to_vec();
        let mutations = 1 + self.next_usize(6);
        let interesting: &[u8] = b"\r\n\0\t :;?=&%{}[]\"'+-0xFf\x80\xff";
        for _ in 0..mutations {
            if buf.is_empty() {
                buf.extend_from_slice(&self.next_bytes(8));
                continue;
            }
            let op = self.next_usize(4);
            let idx = self.next_usize(buf.len());
            match op {
                0 => {
                    // Replace byte with boundary/control/UTF-8 character
                    buf[idx] = interesting[self.next_usize(interesting.len())];
                }
                1 => {
                    // Insert random slice
                    let ch = interesting[self.next_usize(interesting.len())];
                    buf.insert(idx, ch);
                }
                2 => {
                    // Delete byte
                    buf.remove(idx);
                }
                _ => {
                    // Splice duplicate slice
                    let end = (idx + 1 + self.next_usize(12)).min(buf.len());
                    let slice = buf[idx..end].to_vec();
                    let target = self.next_usize(buf.len() + 1);
                    buf.splice(target..target, slice);
                }
            }
        }
        buf
    }
}

// =========================================================================
// 1. Deterministic Fuzzing Across Core Parsing Engines
// =========================================================================

#[test]
fn test_day19_fuzz_http_request_and_response_parsers_no_panic() {
    let mut rng = DeterministicRng::new(0xD19_F022_0001);
    let seeds: &[&[u8]] = &[
        b"GET /api/v1/orders?id=1 HTTP/1.1\r\nHost: api.local\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.s\r\n\r\n",
        b"POST /items HTTP/1.1\r\nHost: api.local\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n5\r\n{\"a\"}\r\n0\r\n\r\n",
        b"HEAD /health HTTP/1.1\r\nHost: api.local\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}\r\n",
        b"HTTP/1.1 204 No Content\r\nX-Fold: a\r\n\tb\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=1\r\ntest\r\n0\r\n\r\n",
    ];

    let limits = ParserLimits::default()
        .with_max_header_size(4096)
        .with_max_body_size(8192)
        .with_max_chunk_size(4096)
        .with_max_line_length(1024);

    let methods = [
        None,
        Some("GET"),
        Some("POST"),
        Some("HEAD"),
        Some("CONNECT"),
    ];

    for i in 0..1500 {
        let input = if i % 3 == 0 {
            let len = rng.next_usize(512);
            rng.next_bytes(len)
        } else {
            let base = seeds[rng.next_usize(seeds.len())];
            rng.mutate_http_bytes(base)
        };

        let req_res = parse_http_request_with_limits(
            &input,
            1000.0 + (i as f64) * 0.001,
            "10.0.0.1",
            40000,
            "10.0.0.2",
            80,
            &limits,
        );
        assert!(
            req_res.bytes_consumed <= input.len(),
            "Request bytes_consumed {} exceeded input len {}",
            req_res.bytes_consumed,
            input.len()
        );
        if req_res.is_complete {
            assert!(req_res.request.is_some());
        }

        let m = methods[rng.next_usize(methods.len())];
        let resp_res =
            parse_http_response_for_request(&input, 1000.0 + (i as f64) * 0.001, m, &limits);
        assert!(
            resp_res.bytes_consumed <= input.len(),
            "Response bytes_consumed {} exceeded input len {}",
            resp_res.bytes_consumed,
            input.len()
        );

        let (_decoded, wire_consumed, _done, _err) =
            decode_chunked_body_with_limits(&input, &limits);
        assert!(wire_consumed <= input.len());
    }
}

#[test]
fn test_day19_fuzz_stream_reassembler_interleaved_streams() {
    let mut rng = DeterministicRng::new(0xD19_57EA_3002);
    let mut parser = StreamReassembler::with_config(
        10.0,
        ParserLimits::default()
            .with_max_header_size(2048)
            .with_max_body_size(4096)
            .with_max_pending_requests(16),
    )
    .with_max_connections(32);

    let templates: &[&[u8]] = &[
        b"GET /users/42?secret=keepout HTTP/1.1\r\nHost: api\r\nX-API-Key: supersecret999\r\n\r\n",
        b"POST /orders HTTP/1.1\r\nHost: api\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n{\"id\":123}",
        b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}",
        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
    ];

    let special_ts = [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -5.0, 0.0];

    for step in 0..800 {
        let conn_idx = rng.next_usize(60); // Intentionally exceeds max_connections=32
        let conn_id = format!(
            "10.0.1.{}:{}->10.0.0.1:8080",
            conn_idx % 20,
            30000 + conn_idx
        );
        let dir = if step % 2 == 0 {
            TrafficDirection::Ingress
        } else {
            TrafficDirection::Egress
        };
        let payload = if step % 4 == 0 {
            rng.next_bytes(1 + rng.next_usize(300))
        } else {
            rng.mutate_http_bytes(templates[rng.next_usize(templates.len())])
        };

        let ts = if step % 29 == 0 {
            special_ts[rng.next_usize(special_ts.len())]
        } else {
            100.0 + (step as f64) * 0.05
        };

        let records = parser.feed_raw(&conn_id, ts, dir, &payload);
        for rec in records {
            assert!(
                rec.latency_ms.is_finite(),
                "Record latency_ms must always be finite"
            );
            assert!(
                rec.to_json().is_ok(),
                "Every emitted Record must serialize cleanly to JSON"
            );
        }

        assert!(
            parser.connection_count() <= 32,
            "Connection count {} exceeded max_connections 32",
            parser.connection_count()
        );
    }

    // Ensure no raw secrets leaked into diagnostic previews
    for diag in parser.diagnostics() {
        assert!(!diag.message.contains("supersecret999"));
        assert!(!diag.message.contains("keepout"));
    }
}

// =========================================================================
// 2. Property Invariant: Arbitrary Fragmentation Equivalence
// =========================================================================

#[test]
fn test_day19_property_arbitrary_fragmentation_preserves_records() {
    let ingress_stream = b"POST /api/v1/pay HTTP/1.1\r\n\
Host: api.local\r\n\
Content-Type: application/json\r\n\
Transfer-Encoding: chunked\r\n\
\r\n\
10\r\n\
{\"amount\":99.50}\r\n\
0\r\n\
\r\n\
HEAD /api/v1/status HTTP/1.1\r\n\
Host: api.local\r\n\
\r\n\
GET /api/v1/ping HTTP/1.1\r\n\
Host: api.local\r\n\
\r\n";

    let egress_stream = b"HTTP/1.1 201 Created\r\n\
Content-Length: 14\r\n\
Content-Type: application/json\r\n\
\r\n\
{\"paid\":true}\n\
HTTP/1.1 200 OK\r\n\
Content-Length: 500000\r\n\
\r\n\
HTTP/1.1 200 OK\r\n\
Content-Length: 4\r\n\
\r\n\
pong";

    // Baseline single-shot parse
    let mut baseline = StreamReassembler::new();
    let conn = "192.168.5.1:51000->10.0.0.9:80";
    assert!(baseline
        .feed_raw(conn, 200.0, TrafficDirection::Ingress, ingress_stream)
        .is_empty());
    let expected = baseline.feed_raw(conn, 200.025, TrafficDirection::Egress, egress_stream);
    assert_eq!(expected.len(), 3);

    // Pseudo-random multi-fragment split across 10 seeds
    for seed in 1..=10u64 {
        let mut rng = DeterministicRng::new(seed * 777);
        let mut fragmented = StreamReassembler::new();

        let mut pos = 0;
        while pos < ingress_stream.len() {
            let step = 1 + rng.next_usize(11);
            let end = (pos + step).min(ingress_stream.len());
            assert!(fragmented
                .feed_raw(
                    conn,
                    200.0,
                    TrafficDirection::Ingress,
                    &ingress_stream[pos..end]
                )
                .is_empty());
            pos = end;
        }

        let mut got = Vec::new();
        let mut epos = 0;
        while epos < egress_stream.len() {
            let step = 1 + rng.next_usize(9);
            let end = (epos + step).min(egress_stream.len());
            got.extend(fragmented.feed_raw(
                conn,
                200.025,
                TrafficDirection::Egress,
                &egress_stream[epos..end],
            ));
            epos = end;
        }

        assert_eq!(got, expected, "Fragmentation seed {} diverged!", seed);
    }
}

// =========================================================================
// 3. Day 19 Bug Regression Tests
// =========================================================================

#[test]
fn test_day19_regression_chunked_empty_trailer_does_not_swallow_pipelined_request() {
    // Regression: decode_chunked_body_with_limits previously scanned for `\r\n\r\n`
    // BEFORE checking `tail.starts_with(b"\r\n")`, swallowing the next pipelined request!
    let mut parser = StreamReassembler::new();
    let conn = "10.1.1.1:41000->10.1.1.2:80";

    let pipelined_req = b"POST /chunked HTTP/1.1\r\n\
Host: api.local\r\n\
Transfer-Encoding: chunked\r\n\
\r\n\
5\r\n\
hello\r\n\
0\r\n\
\r\n\
GET /after-chunked HTTP/1.1\r\n\
Host: api.local\r\n\
\r\n";

    parser.feed_raw(conn, 10.0, TrafficDirection::Ingress, pipelined_req);
    assert_eq!(
        parser.total_pending_requests(),
        2,
        "Both chunked POST and trailing pipelined GET must be parsed cleanly"
    );

    let resps = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok\
HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone";
    let records = parser.feed_raw(conn, 10.010, TrafficDirection::Egress, resps);
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].path, "/chunked");
    assert_eq!(
        records[0].req_body,
        Some(serde_json::Value::String("hello".to_string()))
    );
    assert_eq!(records[1].method, "GET");
    assert_eq!(records[1].path, "/after-chunked");
}

#[test]
fn test_day19_regression_mixed_lf_and_crlf_boundary_ordering() {
    // Regression: find_header_boundary must select earliest boundary (`\n\n` vs `\r\n\r\n`).
    let mixed = b"GET /lf-first HTTP/1.1\nHost: a\n\nGET /crlf-second HTTP/1.1\r\nHost: b\r\n\r\n";
    let boundary = find_header_boundary(mixed).expect("Should find boundary");
    assert_eq!(
        boundary,
        (30, 32),
        "Must split at earliest \\n\\n rather than skipping to second request's \\r\\n\\r\\n"
    );

    let mut parser = StreamReassembler::new();
    let conn = "10.1.1.2:41001->10.1.1.2:80";
    parser.feed_raw(conn, 5.0, TrafficDirection::Ingress, mixed);
    assert_eq!(parser.total_pending_requests(), 2);
}

#[test]
fn test_day19_regression_chunked_integer_overflow_and_slowloris_line_trailer() {
    // 1. Integer overflow protection even with huge configured limits
    let huge_limits = ParserLimits::default()
        .with_max_chunk_size(usize::MAX)
        .with_max_body_size(usize::MAX);
    let near_max_chunk = b"ffffffffffffffff\r\nabcdef";
    let (decoded, consumed, complete, err) =
        decode_chunked_body_with_limits(near_max_chunk, &huge_limits);
    assert!(decoded.is_none());
    assert_eq!(consumed, 0);
    assert!(!complete);
    assert!(
        err.is_none(),
        "Incomplete huge chunk must not overflow-panic"
    );

    // 2. Unbounded incomplete chunk size line Slowloris DoS rejected immediately
    let small_limits = ParserLimits::default()
        .with_max_line_length(32)
        .with_max_header_size(64);
    let long_incomplete_chunk_line = vec![b'0'; 64];
    let (_, _, complete_line, err_line) =
        decode_chunked_body_with_limits(&long_incomplete_chunk_line, &small_limits);
    assert!(!complete_line);
    assert!(
        err_line.is_some(),
        "Chunk line exceeding max_line_length without newline must fail cleanly"
    );

    // 3. Unbounded incomplete chunk trailer Slowloris DoS rejected immediately
    let mut trailer_flood = b"0\r\n".to_vec();
    trailer_flood.extend(vec![b'X'; 128]);
    let (_, _, complete_trailer, err_trailer) =
        decode_chunked_body_with_limits(&trailer_flood, &small_limits);
    assert!(!complete_trailer);
    assert!(
        err_trailer.is_some(),
        "Chunk trailer exceeding max_header_size must fail cleanly"
    );
}

#[test]
fn test_day19_regression_non_finite_timestamps_and_ipv6_endpoints() {
    let mut parser = StreamReassembler::with_timeout(30.0);
    let ipv6_conn = "[2001:db8::10]:55000->[2001:db8::1]:8443";

    parser.feed_raw(
        ipv6_conn,
        f64::NAN,
        TrafficDirection::Ingress,
        b"GET /v6 HTTP/1.1\r\nHost: ipv6.local\r\n\r\n",
    );
    let records = parser.feed_raw(
        ipv6_conn,
        f64::INFINITY,
        TrafficDirection::Egress,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    );

    assert_eq!(records.len(), 1);
    assert_eq!(records[0].src_ip, "[2001:db8::10]");
    assert_eq!(records[0].latency_ms, 0.0);
    assert!(records[0].to_json().is_ok());

    let (sip, sport, dip, dport) = parse_endpoints(ipv6_conn);
    assert_eq!(sip, "[2001:db8::10]");
    assert_eq!(sport, 55000);
    assert_eq!(dip, "[2001:db8::1]");
    assert_eq!(dport, 8443);
}

#[test]
fn test_day19_regression_excessive_jwt_dots_and_bounded_redaction() {
    // 1. 20,000-dot Authorization token must not panic or allocate large dot Vec
    let mut dot_token = String::from("Bearer ");
    for _ in 0..20_000 {
        dot_token.push('.');
    }
    let mut headers = HashMap::new();
    headers.insert("Authorization".to_string(), dot_token.clone());
    let (user, role) = extract_identity_and_role(&headers);
    assert_eq!(user, "anonymous");
    assert_eq!(role, "user");
    assert!(decode_jwt_payload(&dot_token).is_none());

    // 2. Massive whitespace-separated error preview must remain O(1) bounded
    let huge_words = "word ".repeat(50_000);
    let preview = redact_sensitive_preview(&huge_words, 64);
    assert!(preview.len() <= 68);
    assert!(preview.ends_with("..."));
}

// =========================================================================
// 4. Extreme Inputs, Resource Exhaustion & Recovery Hardening
// =========================================================================

#[test]
fn test_day19_extreme_deeply_nested_json_no_stack_overflow() {
    // Test 500-level and 2,000-level nested JSON objects/arrays
    for depth in [500usize, 2000usize] {
        let mut nested = String::with_capacity(depth * 7);
        for _ in 0..depth {
            nested.push_str("{\"a\":");
        }
        nested.push('1');
        for _ in 0..depth {
            nested.push('}');
        }

        let raw_req = format!(
            "POST /nested HTTP/1.1\r\nHost: api.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            nested.len(),
            nested
        );

        let res = parse_http_request_with_limits(
            raw_req.as_bytes(),
            10.0,
            "10.0.0.1",
            1000,
            "10.0.0.2",
            80,
            &ParserLimits::default(),
        );
        assert!(
            res.is_complete,
            "Deeply nested JSON (depth {}) must complete safely via fallback",
            depth
        );
        let req = res.request.unwrap();
        // serde_json enforces recursion limit 128, so parser falls back cleanly to String
        assert!(matches!(req.body, Some(serde_json::Value::String(_))));
    }
}

#[test]
fn test_day19_connection_flood_exhaustion_bounds_and_recovery() {
    let mut parser = StreamReassembler::with_timeout(60.0).with_max_connections(50);

    // 1. Open one active connection with an in-flight GET request
    let active_conn = "10.0.0.99:55555->10.0.0.1:80";
    parser.feed_raw(
        active_conn,
        100.0,
        TrafficDirection::Ingress,
        b"GET /vip HTTP/1.1\r\nHost: api\r\n\r\n",
    );

    // 2. Flood with 300 idle connections (completed req+resp cycles or idle traffic)
    for i in 0..300 {
        let flood_conn = format!("10.9.{}.{}:{}->10.0.0.1:80", i / 256, i % 256, 10000 + i);
        let ts = 100.0 + (i as f64) * 0.01;
        parser.feed_raw(
            &flood_conn,
            ts,
            TrafficDirection::Ingress,
            b"GET /flood HTTP/1.1\r\nHost: api\r\n\r\n",
        );
        parser.feed_raw(
            &flood_conn,
            ts + 0.001,
            TrafficDirection::Egress,
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        );
    }

    assert!(
        parser.connection_count() <= 50,
        "Connection flood must be strictly capped at max_connections=50"
    );
    assert!(
        parser.error_count(ParserErrorKind::LimitViolation) > 0,
        "Connection eviction must record LimitViolation diagnostics"
    );

    // 3. Active connection's pending request must remain intact (idle connections were evicted first!)
    let vip_records = parser.feed_raw(
        active_conn,
        105.0,
        TrafficDirection::Egress,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    );
    assert_eq!(vip_records.len(), 1);
    assert_eq!(vip_records[0].method, "GET");
    assert_eq!(vip_records[0].path, "/vip");
}

#[test]
fn test_day19_recovery_after_chunked_exhaustion_on_same_and_other_streams() {
    let limits = ParserLimits::default()
        .with_max_header_size(512)
        .with_max_body_size(1024)
        .with_max_line_length(128);
    let mut parser = StreamReassembler::with_config(60.0, limits);

    let bad_conn = "10.0.0.5:40000->10.0.0.1:80";
    let good_conn = "10.0.0.6:40001->10.0.0.1:80";

    // Malformed oversized chunked request followed immediately by a valid request on SAME stream
    let mut attack_then_valid =
        b"POST /bad HTTP/1.1\r\nHost: api\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    attack_then_valid.extend(vec![b'9'; 256]);
    attack_then_valid.extend_from_slice(b"\r\nGET /recovered HTTP/1.1\r\nHost: api\r\n\r\n");

    parser.feed_raw(bad_conn, 1.0, TrafficDirection::Ingress, &attack_then_valid);
    let bad_recs = parser.feed_raw(
        bad_conn,
        1.01,
        TrafficDirection::Egress,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    );
    assert_eq!(bad_recs.len(), 1);
    assert_eq!(bad_recs[0].path, "/recovered");

    // Separate stream remains 100% isolated and uncorrupted
    parser.feed_raw(
        good_conn,
        1.02,
        TrafficDirection::Ingress,
        b"GET /isolated HTTP/1.1\r\nHost: api\r\n\r\n",
    );
    let good_recs = parser.feed_raw(
        good_conn,
        1.03,
        TrafficDirection::Egress,
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ngood",
    );
    assert_eq!(good_recs.len(), 1);
    assert_eq!(good_recs[0].path, "/isolated");
}
