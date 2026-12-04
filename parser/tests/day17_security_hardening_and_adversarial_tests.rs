//! Day 17: Parser Security Hardening & Adversarial Traffic Test Suite.
//!
//! Validates:
//! 1. RFC 7230 §3.3.3 HTTP Request Smuggling Defenses (CL-TE priority, TE-CL non-final chunked rejection,
//!    multi-line TE-TE obfuscation, whitespace-before-colon rejection).
//! 2. Malformed chunked encoding exploit vectors (signed hex, 0x prefix, malicious chunk extensions,
//!    truncated chunks, missing delimiters).
//! 3. Invalid length attacks (negative Content-Length, overflow, non-numeric, slowloris header floods).
//! 4. Multi-connection stream isolation ensuring adversarial traffic on one stream cannot corrupt or delay another.
//! 5. Memory and resource boundedness under adversarial flood attacks.
//! 6. Zero credential or query string leakage across all adversarial diagnostic outputs.

use api_sentinel_parser::{
    parse_http_request, parse_http_request_with_limits, parse_http_response,
    parse_http_response_with_limits, HttpParser, ParserErrorKind, ParserLimits, StreamReassembler,
    TrafficDirection,
};

// =========================================================================
// 1. HTTP Request Smuggling Defenses (RFC 7230 §3.3.3)
// =========================================================================

#[test]
fn test_day17_smuggling_cl_te_transfer_encoding_precedence() {
    // When both Content-Length and Transfer-Encoding: chunked are present,
    // RFC 7230 §3.3.3 mandates Transfer-Encoding overrides Content-Length.
    let raw_cl_te = b"POST /api/transfer HTTP/1.1\r\n\
Host: bank.local\r\n\
Content-Length: 4\r\n\
Transfer-Encoding: chunked\r\n\
\r\n\
B\r\n\
hello world\r\n\
0\r\n\
\r\n";

    let res = parse_http_request(raw_cl_te, 1.0, "10.0.0.1", 50000, "10.0.0.2", 80);
    assert!(
        res.is_complete,
        "Request should parse completely via chunked encoding"
    );
    let req = res.request.expect("Request should be parsed");
    assert_eq!(req.method, "POST");
    assert_eq!(req.path, "/api/transfer");
    assert_eq!(req.raw_body_bytes(), Some(b"hello world".as_slice()));
}

#[test]
fn test_day17_smuggling_te_cl_non_final_chunked_rejected() {
    // RFC 7230 §3.3.3: If Transfer-Encoding is present and chunked is NOT the final
    // encoding (e.g. "chunked, identity"), the body length cannot be determined reliably.
    let raw_te_cl = b"POST /smuggle HTTP/1.1\r\n\
Host: victim.local\r\n\
Transfer-Encoding: chunked, identity\r\n\
Content-Length: 10\r\n\
\r\n\
0\r\n\r\n";

    let res = parse_http_request(raw_te_cl, 1.0, "10.0.0.1", 50000, "10.0.0.2", 80);
    assert!(!res.is_complete);
    assert_eq!(res.error_kind(), Some(ParserErrorKind::FramingOrBodyError));
    let err = res.error.expect("Should return framing conflict error");
    assert!(err.contains("Transfer-Encoding framing conflict"));
}

#[test]
fn test_day17_smuggling_te_te_multiline_obfuscation_rejected() {
    // Multi-line Transfer-Encoding headers where the final coding is not chunked
    let raw_te_te = b"POST /smuggle HTTP/1.1\r\n\
Host: victim.local\r\n\
Transfer-Encoding: chunked\r\n\
Transfer-Encoding: cow\r\n\
\r\n\
0\r\n\r\n";

    let res = parse_http_request(raw_te_te, 1.0, "10.0.0.1", 50000, "10.0.0.2", 80);
    assert!(!res.is_complete);
    assert_eq!(res.error_kind(), Some(ParserErrorKind::FramingOrBodyError));
    let err = res
        .error
        .expect("Should reject non-final chunked Transfer-Encoding");
    assert!(err.contains("Transfer-Encoding framing conflict"));
}

#[test]
fn test_day17_smuggling_whitespace_before_colon_rejected() {
    // RFC 7230 §3.2.4: Reject whitespace between header field name and colon
    // Attackers use "Transfer-Encoding : chunked" to bypass front-end proxy filters
    let raw_bad_header = b"POST /smuggle HTTP/1.1\r\n\
Host: victim.local\r\n\
Transfer-Encoding : chunked\r\n\
\r\n";

    let res = parse_http_request(raw_bad_header, 1.0, "10.0.0.1", 50000, "10.0.0.2", 80);
    assert!(!res.is_complete);
    assert_eq!(res.error_kind(), Some(ParserErrorKind::InvalidHeader));
    let err = res.error.expect("Should reject whitespace before colon");
    assert!(err.contains("Whitespace disallowed"));
}

// =========================================================================
// 2. Malformed Chunked Encoding Exploit Vectors
// =========================================================================

#[test]
fn test_day17_chunked_signed_hex_and_prefix_attacks() {
    // Vector 1: Signed hex "+5"
    let signed_hex =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n";
    let res1 = parse_http_response(signed_hex, 1.0);
    assert!(!res1.is_complete);
    assert_eq!(res1.error_kind(), Some(ParserErrorKind::FramingOrBodyError));

    // Vector 2: Hex prefix "0x5"
    let prefix_hex =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0x5\r\nhello\r\n0\r\n\r\n";
    let res2 = parse_http_response(prefix_hex, 1.0);
    assert!(!res2.is_complete);
    assert_eq!(res2.error_kind(), Some(ParserErrorKind::FramingOrBodyError));

    // Vector 3: Malformed chunk extension with unescaped control character
    let ctrl_ext =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=\x01bad\r\nhello\r\n0\r\n\r\n";
    let res3 = parse_http_response(ctrl_ext, 1.0);
    assert!(!res3.is_complete);
    assert_eq!(res3.error_kind(), Some(ParserErrorKind::FramingOrBodyError));
}

#[test]
fn test_day17_chunked_truncated_body_waits_for_data() {
    // Chunk declares 10 bytes (0xA), but only 4 bytes are received
    let truncated_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nA\r\n1234";
    let res = parse_http_response(truncated_chunk, 1.0);
    assert!(!res.is_complete);
    assert_eq!(
        res.bytes_consumed, 0,
        "Must not consume bytes on incomplete chunk data"
    );
    assert!(
        res.error.is_none(),
        "Incomplete chunk data is not a fatal error yet"
    );
}

// =========================================================================
// 3. Invalid Length & Overflow Attacks
// =========================================================================

#[test]
fn test_day17_invalid_content_length_attacks() {
    // Vector 1: Negative Content-Length
    let raw_neg = b"POST /data HTTP/1.1\r\nHost: test.com\r\nContent-Length: -10\r\n\r\n";
    let res1 = parse_http_request(raw_neg, 1.0, "1.1.1.1", 1, "2.2.2.2", 80);
    assert!(!res1.is_complete);
    assert_eq!(res1.error_kind(), Some(ParserErrorKind::FramingOrBodyError));

    // Vector 2: Non-numeric Content-Length
    let raw_letters = b"POST /data HTTP/1.1\r\nHost: test.com\r\nContent-Length: 10abc\r\n\r\n";
    let res2 = parse_http_request(raw_letters, 1.0, "1.1.1.1", 1, "2.2.2.2", 80);
    assert!(!res2.is_complete);
    assert_eq!(res2.error_kind(), Some(ParserErrorKind::FramingOrBodyError));

    // Vector 3: Giant integer overflow in Content-Length
    let raw_overflow = b"POST /data HTTP/1.1\r\nHost: test.com\r\nContent-Length: 99999999999999999999999999999999\r\n\r\n";
    let res3 = parse_http_request(raw_overflow, 1.0, "1.1.1.1", 1, "2.2.2.2", 80);
    assert!(!res3.is_complete);
    assert_eq!(res3.error_kind(), Some(ParserErrorKind::FramingOrBodyError));

    // Vector 4: Conflicting duplicate Content-Length headers
    let raw_conflict = b"POST /data HTTP/1.1\r\nHost: test.com\r\nContent-Length: 10\r\nContent-Length: 20\r\n\r\n";
    let res4 = parse_http_request(raw_conflict, 1.0, "1.1.1.1", 1, "2.2.2.2", 80);
    assert!(!res4.is_complete);
    assert_eq!(res4.error_kind(), Some(ParserErrorKind::FramingOrBodyError));
}

#[test]
fn test_day17_slowloris_oversized_header_flood_rejection() {
    let limits = ParserLimits::new().with_max_header_size(1024);

    // Flood with 2KB of headers without delimiter (Slowloris pattern)
    let flood = format!("GET /stream HTTP/1.1\r\nX-Spam: {}\r\n", "A".repeat(2048));
    let res = parse_http_request_with_limits(
        flood.as_bytes(),
        1.0,
        "10.0.0.1",
        1234,
        "10.0.0.2",
        80,
        &limits,
    );
    assert!(!res.is_complete);
    assert_eq!(res.error_kind(), Some(ParserErrorKind::LimitViolation));
    assert!(
        res.bytes_consumed > 0,
        "Must consume/drain buffer to prevent memory exhaustion"
    );
}

// =========================================================================
// 4. Stream Isolation: Malformed Traffic Cannot Corrupt Other Connections
// =========================================================================

#[test]
fn test_day17_stream_isolation_adversarial_vs_legitimate() {
    let mut reassembler = StreamReassembler::new();

    let conn_attacker = "192.168.1.66:44444->10.0.0.1:80";
    let conn_legit = "192.168.1.77:55555->10.0.0.1:80";

    // 1. Attacker sends smuggling / malformed attack on Connection A
    let attack_payload = b"POST /smuggle HTTP/1.1\r\nTransfer-Encoding : chunked\r\n\r\nGARBAGE";
    let recs_a = reassembler.feed_raw(
        conn_attacker,
        100.0,
        TrafficDirection::Ingress,
        attack_payload,
    );
    assert!(
        recs_a.is_empty(),
        "Attack payload should not emit valid records"
    );
    assert_eq!(reassembler.error_count(ParserErrorKind::InvalidHeader), 1);

    // 2. Legitimate user sends request on Connection B
    let legit_req =
        b"GET /api/v1/profile HTTP/1.1\r\nHost: api.sentinel\r\nX-User-Id: alice_user\r\n\r\n";
    let recs_b1 = reassembler.feed_raw(conn_legit, 100.1, TrafficDirection::Ingress, legit_req);
    assert!(
        recs_b1.is_empty(),
        "Legitimate request buffered waiting for response"
    );

    // 3. Attacker sends another corrupted fragment
    let attack_payload2 = b"BADMETHOD /break HTTP/1.1\r\n\r\n";
    reassembler.feed_raw(
        conn_attacker,
        100.15,
        TrafficDirection::Ingress,
        attack_payload2,
    );

    // 4. Legitimate server responds on Connection B
    let legit_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n{\"status\":\"good\"}";
    let recs_b2 = reassembler.feed_raw(conn_legit, 100.125, TrafficDirection::Egress, legit_resp);

    // 5. Verify complete stream isolation: Connection B successfully emitted its record!
    assert_eq!(
        recs_b2.len(),
        1,
        "Connection B must emit record cleanly despite Connection A attacks"
    );
    let rec = &recs_b2[0];
    assert_eq!(rec.user, "alice_user");
    assert_eq!(rec.method, "GET");
    assert_eq!(rec.path, "/api/v1/profile");
    assert_eq!(rec.status, 200);
    assert!((rec.latency_ms - 25.0).abs() < 1.0);
    assert_eq!(rec.src_ip, "192.168.1.77");

    // Verify diagnostics are accurately attributed to Connection A
    let diags = reassembler.diagnostics();
    assert_eq!(diags.len(), 2);
    for d in diags {
        assert!(
            d.connection_id.contains("44444"),
            "All errors must be attributed to attacker connection"
        );
        assert!(
            !d.connection_id.contains("55555"),
            "Legitimate connection must have zero errors"
        );
    }
}

// =========================================================================
// 5. Zero-Leak Credential Redaction Under Adversarial Input
// =========================================================================

#[test]
fn test_day17_zero_leak_credential_exposure_under_attack() {
    let mut reassembler = StreamReassembler::new();
    let conn = "10.0.0.99:54321->10.0.0.1:8080";

    // Adversarial malformed request attempting to leak bearer token and secret query param
    let evil_traffic =
        b"MALFORMED_METHOD /admin?token=SUPER_SECRET_TOKEN_XYZ&api_key=SECRET_KEY_123 HTTP/1.1\r\n\
Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.secret_signature\r\n\
Cookie: session_id=SECRET_SESSION_456\r\n\
\r\n";

    reassembler.feed_raw(conn, 50.0, TrafficDirection::Ingress, evil_traffic);

    let diags = reassembler.diagnostics();
    assert!(!diags.is_empty());
    for d in diags {
        assert!(
            !d.message.contains("SUPER_SECRET_TOKEN_XYZ"),
            "Secret query token must be redacted"
        );
        assert!(
            !d.message.contains("SECRET_KEY_123"),
            "Secret API key must be redacted"
        );
        assert!(
            !d.message.contains("secret_signature"),
            "JWT signature must be redacted"
        );
        assert!(
            !d.message.contains("SECRET_SESSION_456"),
            "Cookie session ID must be redacted"
        );
    }
}
