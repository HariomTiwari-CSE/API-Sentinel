//! Day 18: HTTP Protocol Compliance & Compatibility Hardening Test Suite.
//!
//! Validates:
//! 1. RFC 7230 §5.3 Request Target Normalization (origin-form, absolute-form, authority-form, asterisk-form).
//! 2. RFC 7230 §3.2.4 Obsolete Line Folding (obs-fold) unfolding and whitespace validation.
//! 3. RFC 7230 §3.3.3 Special Response Body Termination Rules:
//!    - HEAD response zero-body termination regardless of Content-Length or chunked headers.
//!    - 1xx (101 Switching Protocols), 204 No Content, 304 Not Modified bodyless status codes.
//!    - 2xx CONNECT tunnel body termination.
//! 4. StreamReassembler pipelined HEAD followed by GET request-response matching without stalling.
//! 5. RFC 7230 §6.3 Persistent Connection & Keep-Alive Semantics:
//!    - HTTP/1.1 default keep-alive vs. explicit `Connection: close`.
//!    - HTTP/1.0 default close vs. explicit `Connection: keep-alive`.
//! 6. Case-insensitive header lookup (`get_header`) and RFC 7230 §3.2.2 duplicate header comma-merging.
//! 7. HTTP/1.0 request parsing without Host header and status line with omitted reason phrase.

use api_sentinel_parser::{
    normalize_request_target, parse_http_request, parse_http_response,
    parse_http_response_for_request, unfold_header_lines, HttpParser, ParserLimits,
    StreamReassembler, TrafficDirection,
};

// =========================================================================
// 1. RFC 7230 §5.3: Request Target Normalization
// =========================================================================

#[test]
fn test_day18_absolute_form_target_normalization() {
    let raw = b"GET http://example.com/api/v1/users?id=123 HTTP/1.1\r\n\
Host: example.com\r\n\
\r\n";

    let res = parse_http_request(raw, 100.0, "192.168.1.10", 50000, "10.0.0.1", 80);
    assert!(
        res.is_complete,
        "Absolute-form request must parse completely"
    );
    let req = res.request.expect("Request should be parsed");

    assert_eq!(req.method, "GET");
    assert_eq!(
        req.path, "/api/v1/users?id=123",
        "Path should be normalized to origin-form"
    );
    assert_eq!(
        req.raw_path, "http://example.com/api/v1/users?id=123",
        "Raw path must preserve exact wire target"
    );
    assert_eq!(req.base_path(), "/api/v1/users");
    assert_eq!(req.get_query_param("id"), Some("123"));
}

#[test]
fn test_day18_absolute_form_empty_path_normalizes_to_slash() {
    // RFC 7230 §5.3.2: If target URI path is empty, normalizes to "/"
    let raw = b"GET http://api.sentinel.internal HTTP/1.1\r\n\r\n";

    let res = parse_http_request(raw, 100.0, "192.168.1.10", 50000, "10.0.0.1", 80);
    assert!(res.is_complete);
    let req = res.request.expect("Request should be parsed");

    assert_eq!(req.path, "/");
    assert_eq!(req.raw_path, "http://api.sentinel.internal");
    assert_eq!(
        req.get_header("host"),
        Some("api.sentinel.internal"),
        "Host should be extracted from absolute URI"
    );
}

#[test]
fn test_day18_absolute_form_query_only_normalizes_to_slash_query() {
    let raw = b"GET http://example.com?search=security HTTP/1.1\r\n\r\n";

    let res = parse_http_request(raw, 100.0, "192.168.1.10", 50000, "10.0.0.1", 80);
    assert!(res.is_complete);
    let req = res.request.expect("Request should be parsed");

    assert_eq!(req.path, "/?search=security");
    assert_eq!(req.base_path(), "/");
    assert_eq!(req.get_query_param("search"), Some("security"));
}

#[test]
fn test_day18_asterisk_form_options_target() {
    // RFC 7230 §5.3.4: asterisk-form for server-wide OPTIONS
    let raw = b"OPTIONS * HTTP/1.1\r\nHost: api.sentinel.internal\r\n\r\n";

    let res = parse_http_request(raw, 100.0, "192.168.1.10", 50000, "10.0.0.1", 80);
    assert!(res.is_complete);
    let req = res.request.expect("Request should be parsed");

    assert_eq!(req.method, "OPTIONS");
    assert_eq!(req.path, "*");
    assert_eq!(req.raw_path, "*");
}

#[test]
fn test_day18_authority_form_connect_target() {
    // RFC 7230 §5.3.3: authority-form for CONNECT
    let raw = b"CONNECT proxy.internal:8080 HTTP/1.1\r\nHost: proxy.internal:8080\r\n\r\n";

    let res = parse_http_request(raw, 100.0, "192.168.1.10", 50000, "10.0.0.1", 80);
    assert!(res.is_complete);
    let req = res.request.expect("Request should be parsed");

    assert_eq!(req.method, "CONNECT");
    assert_eq!(req.path, "proxy.internal:8080");
    assert_eq!(req.raw_path, "proxy.internal:8080");
}

#[test]
fn test_day18_normalize_request_target_standalone_helper() {
    let (p1, h1) = normalize_request_target("GET", "http://myhost:8080/v1/test");
    assert_eq!(p1, "/v1/test");
    assert_eq!(h1, Some("myhost:8080".to_string()));

    let (p2, h2) = normalize_request_target("OPTIONS", "*");
    assert_eq!(p2, "*");
    assert_eq!(h2, None);

    let (p3, h3) = normalize_request_target("GET", "/local/resource");
    assert_eq!(p3, "/local/resource");
    assert_eq!(h3, None);
}

// =========================================================================
// 2. RFC 7230 §3.2.4: Obsolete Line Folding (obs-fold)
// =========================================================================

#[test]
fn test_day18_obs_fold_request_headers_unfolded() {
    let raw = b"GET /api/v1/alerts HTTP/1.1\r\n\
Host: sentinel.local\r\n\
X-Custom-Header: value1\r\n\
   continued-value2\r\n\
\tcontinued-value3\r\n\
Authorization: Bearer secret-token-42\r\n\
\r\n";

    let res = parse_http_request(raw, 100.0, "10.0.0.1", 50000, "10.0.0.2", 80);
    assert!(
        res.is_complete,
        "Request with obs-fold must parse successfully"
    );
    let req = res.request.expect("Request should be parsed");

    assert_eq!(
        req.get_header("x-custom-header"),
        Some("value1 continued-value2 continued-value3"),
        "Folded header lines should be unfolded with a single SP"
    );
    assert_eq!(req.get_header("host"), Some("sentinel.local"));
    assert_eq!(
        req.get_header("authorization"),
        Some("Bearer secret-token-42")
    );
}

#[test]
fn test_day18_obs_fold_response_headers_unfolded() {
    let raw = b"HTTP/1.1 200 OK\r\n\
Content-Length: 0\r\n\
X-Notice: System\r\n\
 maintenance\r\n\
\tscheduled\r\n\
\r\n";

    let res = parse_http_response(raw, 100.0);
    assert!(
        res.is_complete,
        "Response with obs-fold must parse successfully"
    );
    let resp = res.response.expect("Response should be parsed");

    assert_eq!(
        resp.get_header("x-notice"),
        Some("System maintenance scheduled")
    );
}

#[test]
fn test_day18_obs_fold_initial_whitespace_rejected() {
    // If the first header line itself starts with SP/HTAB (no previous header), it's malformed
    let raw = b"GET /api HTTP/1.1\r\n   orphan-obs-fold: val\r\n\r\n";

    let res = parse_http_request(raw, 100.0, "10.0.0.1", 50000, "10.0.0.2", 80);
    assert!(!res.is_complete);
    assert!(res.error.is_some());
    let err = res.error.unwrap();
    assert!(err.contains("obs-fold whitespace"));
}

#[test]
fn test_day18_unfold_header_lines_helper() {
    let lines = vec![
        "Host: example.com",
        "X-Fold: first",
        "  second",
        "\tthird",
        "Content-Type: text/plain",
    ];

    let unfolded = unfold_header_lines(lines.into_iter()).expect("Should unfold cleanly");
    assert_eq!(unfolded.len(), 3);
    assert_eq!(unfolded[0], "Host: example.com");
    assert_eq!(unfolded[1], "X-Fold: first second third");
    assert_eq!(unfolded[2], "Content-Type: text/plain");
}

// =========================================================================
// 3. RFC 7230 §3.3.3: Special Response Body Rules
// =========================================================================

#[test]
fn test_day18_head_response_terminates_at_headers_despite_content_length() {
    // In HTTP/1.1, a response to a HEAD request contains headers (e.g. Content-Length: 10485760)
    // but MUST NOT include a message body. The parser must terminate at header end.
    let raw = b"HTTP/1.1 200 OK\r\n\
Content-Length: 10485760\r\n\
Content-Type: video/mp4\r\n\
\r\n";

    let limits = ParserLimits::default();
    let res = parse_http_response_for_request(raw, 100.0, Some("HEAD"), &limits);
    assert!(
        res.is_complete,
        "HEAD response must complete immediately at headers"
    );
    assert_eq!(res.bytes_consumed, raw.len());
    let resp = res.response.expect("Response should be parsed");
    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.raw_body_bytes(),
        None,
        "HEAD response body must be empty"
    );
}

#[test]
fn test_day18_head_response_terminates_despite_chunked_transfer_encoding() {
    let raw = b"HTTP/1.1 200 OK\r\n\
Transfer-Encoding: chunked\r\n\
Content-Type: text/plain\r\n\
\r\n";

    let limits = ParserLimits::default();
    let res = parse_http_response_for_request(raw, 100.0, Some("HEAD"), &limits);
    assert!(
        res.is_complete,
        "HEAD response with chunked header terminates at header delimiter"
    );
    assert_eq!(res.bytes_consumed, raw.len());
    let resp = res.response.unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.raw_body_bytes(), None);
}

#[test]
fn test_day18_bodyless_status_codes_204_304_101() {
    let limits = ParserLimits::default();

    // 204 No Content
    let raw_204 = b"HTTP/1.1 204 No Content\r\nContent-Length: 1000\r\n\r\n";
    let res_204 = parse_http_response_for_request(raw_204, 100.0, Some("GET"), &limits);
    assert!(res_204.is_complete);
    assert_eq!(res_204.bytes_consumed, raw_204.len());
    assert_eq!(res_204.response.unwrap().raw_body_bytes(), None);

    // 304 Not Modified
    let raw_304 = b"HTTP/1.1 304 Not Modified\r\nETag: \"123456\"\r\nContent-Length: 5000\r\n\r\n";
    let res_304 = parse_http_response_for_request(raw_304, 100.0, Some("GET"), &limits);
    assert!(res_304.is_complete);
    assert_eq!(res_304.bytes_consumed, raw_304.len());
    assert_eq!(res_304.response.unwrap().raw_body_bytes(), None);

    // 101 Switching Protocols
    let raw_101 = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n";
    let res_101 = parse_http_response_for_request(raw_101, 100.0, Some("GET"), &limits);
    assert!(res_101.is_complete);
    assert_eq!(res_101.bytes_consumed, raw_101.len());
    assert_eq!(res_101.response.unwrap().raw_body_bytes(), None);
}

#[test]
fn test_day18_connect_tunnel_200_terminates_at_headers() {
    let raw = b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: SentinelProxy/1.0\r\n\r\n";
    let limits = ParserLimits::default();

    let res = parse_http_response_for_request(raw, 100.0, Some("CONNECT"), &limits);
    assert!(res.is_complete);
    assert_eq!(res.bytes_consumed, raw.len());
    assert_eq!(res.response.unwrap().raw_body_bytes(), None);
}

// =========================================================================
// 4. StreamReassembler: Pipelined HEAD and GET Matching
// =========================================================================

#[test]
fn test_day18_reassembler_pipelined_head_followed_by_get() {
    let mut parser = StreamReassembler::new();
    let conn_id = "10.0.0.5:45000->10.0.0.1:8080";

    // 1. Client sends pipelined HEAD followed by GET
    let req1 = b"HEAD /media/movie.mp4 HTTP/1.1\r\nHost: cdn.local\r\n\r\n";
    let req2 = b"GET /api/v1/status HTTP/1.1\r\nHost: cdn.local\r\n\r\n";
    let mut ingress_stream = Vec::new();
    ingress_stream.extend_from_slice(req1);
    ingress_stream.extend_from_slice(req2);

    let out_req = parser.feed_raw(conn_id, 100.0, TrafficDirection::Ingress, &ingress_stream);
    assert!(out_req.is_empty(), "No records until responses arrive");
    assert_eq!(
        parser.total_pending_requests(),
        2,
        "Both HEAD and GET should be queued"
    );

    // 2. Server sends responses: HEAD response (large Content-Length, 0 body) + GET response (with body)
    let resp1 = b"HTTP/1.1 200 OK\r\nContent-Length: 104857600\r\nContent-Type: video/mp4\r\n\r\n";
    let resp2 = b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nContent-Type: application/json\r\n\r\n{\"status\":\"ok\"}";
    let mut egress_stream = Vec::new();
    egress_stream.extend_from_slice(resp1);
    egress_stream.extend_from_slice(resp2);

    let out_resp = parser.feed_raw(conn_id, 100.020, TrafficDirection::Egress, &egress_stream);
    assert_eq!(
        out_resp.len(),
        2,
        "Both HEAD and GET transactions must complete cleanly"
    );

    // First record: HEAD
    let rec1 = &out_resp[0];
    assert_eq!(rec1.method, "HEAD");
    assert_eq!(rec1.path, "/media/movie.mp4");
    assert_eq!(rec1.status, 200);
    assert_eq!(rec1.resp_body, None, "HEAD response must have no body");

    // Second record: GET
    let rec2 = &out_resp[1];
    assert_eq!(rec2.method, "GET");
    assert_eq!(rec2.path, "/api/v1/status");
    assert_eq!(rec2.status, 200);
    assert!(
        rec2.resp_body.is_some(),
        "GET response body must be decoded"
    );
    assert_eq!(
        parser.total_pending_requests(),
        0,
        "All pending requests fulfilled"
    );
}

// =========================================================================
// 5. RFC 7230 §6.3: Persistent Connection & Keep-Alive Semantics
// =========================================================================

#[test]
fn test_day18_http11_connection_persistence_semantics() {
    // HTTP/1.1 defaults to keep-alive
    let raw_default = b"GET /items HTTP/1.1\r\nHost: api.local\r\n\r\n";
    let res1 = parse_http_request(raw_default, 1.0, "10.0.0.1", 1000, "10.0.0.2", 80);
    let req1 = res1.request.unwrap();
    assert!(req1.is_keep_alive(), "HTTP/1.1 defaults to keep-alive");
    assert!(!req1.is_close());

    // Explicit Connection: close
    let raw_close = b"GET /items HTTP/1.1\r\nHost: api.local\r\nConnection: close\r\n\r\n";
    let res2 = parse_http_request(raw_close, 1.0, "10.0.0.1", 1000, "10.0.0.2", 80);
    let req2 = res2.request.unwrap();
    assert!(!req2.is_keep_alive());
    assert!(
        req2.is_close(),
        "Connection: close signals socket termination"
    );
}

#[test]
fn test_day18_http10_connection_persistence_semantics() {
    // HTTP/1.0 defaults to close
    let raw_default = b"GET /index.html HTTP/1.0\r\n\r\n";
    let res1 = parse_http_request(raw_default, 1.0, "10.0.0.1", 1000, "10.0.0.2", 80);
    let req1 = res1.request.unwrap();
    assert!(!req1.is_keep_alive(), "HTTP/1.0 defaults to close");
    assert!(req1.is_close());

    // Explicit Connection: keep-alive
    let raw_keep_alive = b"GET /index.html HTTP/1.0\r\nConnection: keep-alive\r\n\r\n";
    let res2 = parse_http_request(raw_keep_alive, 1.0, "10.0.0.1", 1000, "10.0.0.2", 80);
    let req2 = res2.request.unwrap();
    assert!(
        req2.is_keep_alive(),
        "HTTP/1.0 with Connection: keep-alive must stay open"
    );
    assert!(!req2.is_close());
}

#[test]
fn test_day18_response_connection_persistence_semantics() {
    let raw_resp_close = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let res1 = parse_http_response(raw_resp_close, 1.0);
    let resp1 = res1.response.unwrap();
    assert!(resp1.is_close());
    assert!(!resp1.is_keep_alive());

    let raw_resp_ka = b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
    let res2 = parse_http_response(raw_resp_ka, 1.0);
    let resp2 = res2.response.unwrap();
    assert!(resp2.is_keep_alive());
    assert!(!resp2.is_close());
}

// =========================================================================
// 6. Case-Insensitive Header Lookup & Duplicate Header Merging
// =========================================================================

#[test]
fn test_day18_case_insensitive_header_lookup() {
    let raw = b"GET /auth HTTP/1.1\r\n\
HOST: api.sentinel.com\r\n\
x-api-key: my-secret-api-key\r\n\
CONTENT-TYPE: application/json\r\n\
\r\n";

    let res = parse_http_request(raw, 1.0, "10.0.0.1", 1000, "10.0.0.2", 80);
    let req = res.request.unwrap();

    assert_eq!(req.get_header("host"), Some("api.sentinel.com"));
    assert_eq!(req.get_header("Host"), Some("api.sentinel.com"));
    assert_eq!(req.get_header("HOST"), Some("api.sentinel.com"));
    assert_eq!(req.get_header("X-Api-Key"), Some("my-secret-api-key"));
    assert_eq!(req.get_header("content-type"), Some("application/json"));
    assert_eq!(req.get_header("non-existent"), None);
}

#[test]
fn test_day18_duplicate_headers_comma_separated_merging() {
    // RFC 7230 §3.2.2: multiple header fields with the same name combined into a comma-separated list
    let raw = b"GET /data HTTP/1.1\r\n\
Host: example.com\r\n\
Accept: text/html\r\n\
Accept: application/xhtml+xml\r\n\
Accept: application/xml;q=0.9\r\n\
\r\n";

    let res = parse_http_request(raw, 1.0, "10.0.0.1", 1000, "10.0.0.2", 80);
    let req = res.request.unwrap();

    assert_eq!(
        req.get_header("accept"),
        Some("text/html, application/xhtml+xml, application/xml;q=0.9")
    );
}

// =========================================================================
// 7. Protocol Compatibility & Edge Cases
// =========================================================================

#[test]
fn test_day18_http10_request_without_host_header_is_valid() {
    // HTTP/1.0 does not mandate the Host header (RFC 1945)
    let raw = b"GET /pub/info.txt HTTP/1.0\r\nUser-Agent: LegacyClient/1.0\r\n\r\n";

    let res = parse_http_request(raw, 1.0, "10.0.0.1", 1000, "10.0.0.2", 80);
    assert!(res.is_complete, "HTTP/1.0 without Host header is valid");
    let req = res.request.unwrap();
    assert_eq!(req.http_version, "HTTP/1.0");
    assert_eq!(req.path, "/pub/info.txt");
    assert_eq!(req.get_header("user-agent"), Some("LegacyClient/1.0"));
}

#[test]
fn test_day18_status_line_omitted_reason_phrase_is_valid() {
    // RFC 7230 §3.1.2: reason-phrase is optional in status line
    let raw = b"HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n";

    let res = parse_http_response(raw, 1.0);
    assert!(res.is_complete);
    let resp = res.response.unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.status_text, "OK",
        "Default reason phrase provided when omitted on wire"
    );
}
