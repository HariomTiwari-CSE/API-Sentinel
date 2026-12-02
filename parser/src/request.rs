//! Core HTTP/1.x Request Parsing Engine in Rust.
//!
//! Handles:
//! - Request-line parsing: method, URI/path, HTTP version.
//! - Case-insensitive HTTP header parsing.
//! - Content-Length and chunked Transfer-Encoding request body parsing.
//! - Hardened against malformed chunk extensions, invalid line breaks, and trailing garbage.
//! - Memory exhaustion protection via configurable `ParserLimits`.
//! - Safe JSON body decoding.
//! - Fault-tolerant handling of incomplete, malformed, and empty requests.

use crate::models::{
    classify_error_message, redact_sensitive_preview, ParsedHTTPRequest, ParserErrorKind,
    ParserLimits,
};
use std::collections::HashMap;

/// Result of attempting to parse an HTTP request from a byte buffer.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct RequestParseResult {
    pub request: Option<ParsedHTTPRequest>,
    pub bytes_consumed: usize,
    pub is_complete: bool,
    pub error: Option<String>,
}

impl RequestParseResult {
    /// Classify the outcome into a `ParserErrorKind` if parsing did not complete cleanly.
    pub fn error_kind(&self) -> Option<ParserErrorKind> {
        if self.is_complete {
            None
        } else if let Some(ref err) = self.error {
            Some(classify_error_message(err))
        } else {
            Some(ParserErrorKind::IncompleteData)
        }
    }
}

/// Standard known HTTP methods.
pub const STANDARD_HTTP_METHODS: &[&str] = &[
    "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT",
];

/// Find the earliest boundary separating HTTP headers from the body.
/// Returns (header_end_offset, body_start_offset).
pub fn find_header_boundary(buf: &[u8]) -> Option<(usize, usize)> {
    let crlf_pos = buf.windows(4).position(|window| window == b"\r\n\r\n");
    let lf_pos = buf.windows(2).position(|window| window == b"\n\n");

    match (crlf_pos, lf_pos) {
        (Some(p1), Some(p2)) => {
            if p1 <= p2 {
                Some((p1, p1 + 4))
            } else {
                Some((p2, p2 + 2))
            }
        }
        (Some(p1), None) => Some((p1, p1 + 4)),
        (None, Some(p2)) => Some((p2, p2 + 2)),
        (None, None) => None,
    }
}

/// Decode a chunked transfer-encoded payload using default limits.
pub fn decode_chunked_body(payload: &[u8]) -> (Option<Vec<u8>>, usize, bool, Option<String>) {
    decode_chunked_body_with_limits(payload, &ParserLimits::default())
}

/// Decode a chunked transfer-encoded payload with strict limits and edge-case hardening.
///
/// Hardened against:
/// - Malformed chunk extensions (invalid control characters, excessive length)
/// - Invalid hex characters, signed hex numbers (+/-), and "0x" prefixes
/// - Invalid line breaks (bare CR without LF)
/// - Excessive chunk size or total accumulated body size exceeding limits
/// Returns (decoded_bytes, wire_bytes_consumed, is_complete, error).
pub fn decode_chunked_body_with_limits(
    payload: &[u8],
    limits: &ParserLimits,
) -> (Option<Vec<u8>>, usize, bool, Option<String>) {
    let mut offset = 0;
    let mut body_chunks = Vec::new();

    while offset < payload.len() {
        // Bound single chunked message wire overhead against extension/zero-chunk amplification
        let max_wire = limits
            .max_body_size
            .saturating_mul(2)
            .saturating_add(limits.max_header_size);
        if offset > max_wire {
            return (
                None,
                0,
                false,
                Some("Chunked body wire size exceeds maximum allowed limit".to_string()),
            );
        }

        let remaining = &payload[offset..];
        let (line_end, delim_len) =
            if let Some(pos) = remaining.windows(2).position(|w| w == b"\r\n") {
                (pos, 2)
            } else if let Some(pos) = remaining.iter().position(|&b| b == b'\n') {
                (pos, 1)
            } else {
                if remaining.len() > limits.max_line_length {
                    return (
                        None,
                        0,
                        false,
                        Some("Chunk size line exceeds maximum allowed length".to_string()),
                    );
                }
                return (None, 0, false, None); // Incomplete chunk header line
            };

        let size_slice = &remaining[..line_end];
        if size_slice.len() > limits.max_line_length {
            return (
                None,
                0,
                false,
                Some("Chunk size line exceeds maximum allowed length".to_string()),
            );
        }

        // Reject bare CR inside line per RFC 7230 §3.5
        if size_slice.contains(&b'\r') {
            return (
                None,
                0,
                false,
                Some("Invalid bare CR in chunk size line".to_string()),
            );
        }

        let size_str = match std::str::from_utf8(size_slice) {
            Ok(s) => s.trim(),
            Err(_) => {
                return (
                    None,
                    0,
                    false,
                    Some("Invalid UTF-8 in chunk size".to_string()),
                )
            }
        };

        // Separate chunk size from optional chunk extensions (;ext_name=ext_value)
        let (hex_str, extension) = if let Some(semi) = size_str.find(';') {
            (size_str[..semi].trim(), Some(&size_str[semi + 1..]))
        } else {
            (size_str, None)
        };

        if hex_str.is_empty() {
            return (None, 0, false, Some("Empty chunk size hex".to_string()));
        }

        // RFC 7230 §4.1: Chunk size must be unsigned hex digits without sign or 0x prefix
        if hex_str.starts_with('+') || hex_str.starts_with('-') {
            return (
                None,
                0,
                false,
                Some(format!("Invalid signed chunk size hex: {}", hex_str)),
            );
        }
        if hex_str.to_ascii_lowercase().starts_with("0x") {
            return (
                None,
                0,
                false,
                Some(format!("Invalid 0x prefix in chunk size hex: {}", hex_str)),
            );
        }
        if hex_str.chars().any(|c| !c.is_ascii_hexdigit()) {
            return (
                None,
                0,
                false,
                Some(format!(
                    "Invalid non-hex character in chunk size: {}",
                    hex_str
                )),
            );
        }

        // Validate chunk extensions if present
        if let Some(ext) = extension {
            if ext.len() > limits.max_line_length {
                return (
                    None,
                    0,
                    false,
                    Some("Chunk extension exceeds maximum allowed line length".to_string()),
                );
            }
            // Disallow unescaped ASCII control characters
            if ext.chars().any(|c| (c as u32) < 0x20 && c != '\t') {
                return (
                    None,
                    0,
                    false,
                    Some("Invalid control character in chunk extension".to_string()),
                );
            }
        }

        let chunk_size = match usize::from_str_radix(hex_str, 16) {
            Ok(size) => size,
            Err(_) => {
                return (
                    None,
                    0,
                    false,
                    Some(format!("Failed to parse chunk size hex: {}", hex_str)),
                )
            }
        };

        // Enforce maximum chunk size
        if chunk_size > limits.max_chunk_size {
            return (
                None,
                0,
                false,
                Some(format!(
                    "Chunk size {} exceeds limit {}",
                    chunk_size, limits.max_chunk_size
                )),
            );
        }

        // Enforce maximum accumulated body size
        if body_chunks.len().saturating_add(chunk_size) > limits.max_body_size {
            return (
                None,
                0,
                false,
                Some(format!(
                    "Accumulated chunked body exceeds limit {}",
                    limits.max_body_size
                )),
            );
        }

        offset = offset.saturating_add(line_end + delim_len);

        // Final chunk of size 0 marks completion (check empty trailers FIRST before searching ahead)
        if chunk_size == 0 {
            if offset <= payload.len() {
                let tail = &payload[offset..];
                if tail.starts_with(b"\r\n") {
                    return (Some(body_chunks), offset + 2, true, None);
                }
                if tail.starts_with(b"\n") {
                    return (Some(body_chunks), offset + 1, true, None);
                }
                if let Some((end_pos, t_delim)) = find_header_boundary(tail) {
                    if end_pos > limits.max_header_size {
                        return (
                            None,
                            0,
                            false,
                            Some("Chunk trailer exceeds maximum allowed header limit".to_string()),
                        );
                    }
                    return (Some(body_chunks), offset + t_delim, true, None);
                }
                if tail.len() > limits.max_header_size {
                    return (
                        None,
                        0,
                        false,
                        Some("Chunk trailer exceeds maximum allowed header limit".to_string()),
                    );
                }
            }
            return (None, 0, false, None); // Incomplete chunk trailer
        }

        // Check if full chunk data is available without arithmetic overflow
        if payload.len().saturating_sub(offset) < chunk_size {
            return (None, 0, false, None); // Incomplete chunk body
        }

        let chunk_end = offset + chunk_size;
        body_chunks.extend_from_slice(&payload[offset..chunk_end]);
        offset = chunk_end;

        // Skip trailing CRLF/LF after chunk data safely via slicing
        let after_chunk = &payload[offset..];
        if after_chunk.starts_with(b"\r\n") {
            offset += 2;
        } else if after_chunk.starts_with(b"\n") {
            offset += 1;
        } else if after_chunk.starts_with(b"\r") {
            return (
                None,
                0,
                false,
                Some("Invalid bare CR following chunk body".to_string()),
            );
        } else if after_chunk.is_empty() {
            return (None, 0, false, None); // Incomplete chunk terminator
        } else {
            return (
                None,
                0,
                false,
                Some("Missing CRLF chunk delimiter after chunk data".to_string()),
            );
        }
    }

    (None, 0, false, None)
}

/// Parse an `application/x-www-form-urlencoded` string into a structured `serde_json::Value`.
///
/// Decodes percent-encoded characters, maps `+` to spaces, handles repeated keys
/// as `serde_json::Value::Array`, and single values as `serde_json::Value::String`.
/// If the body cannot be parsed into key-value pairs, returns `serde_json::Value::String`.
pub fn parse_form_urlencoded(body: &str) -> serde_json::Value {
    let params = parse_query_params(body);
    if params.is_empty() {
        return serde_json::Value::String(body.to_string());
    }

    let mut map = serde_json::Map::new();
    for (key, values) in params {
        if values.len() == 1 {
            map.insert(key, serde_json::Value::String(values[0].clone()));
        } else {
            map.insert(
                key,
                serde_json::Value::Array(
                    values.into_iter().map(serde_json::Value::String).collect(),
                ),
            );
        }
    }
    serde_json::Value::Object(map)
}

/// Decode raw request body into JSON value or keep as text/None using default ParserLimits.
pub fn decode_body_content(raw_bytes: &[u8], content_type: &str) -> Option<serde_json::Value> {
    decode_body_content_with_limits(raw_bytes, content_type, &ParserLimits::default())
}

/// Decode raw request body into JSON value respecting configurable ParserLimits.
///
/// Supports:
/// 1. `application/json` (and `*+json`): nested objects, arrays, numbers, booleans, and null values.
///    Malformed JSON does not panic; raw string is safely preserved.
/// 2. `application/x-www-form-urlencoded`: decoded into a structured `serde_json::Value::Object`.
/// 3. `text/*` (such as `text/plain`, `text/html`): preserved as `serde_json::Value::String`.
/// 4. Payloads without explicit Content-Type: heuristics detect JSON (`{...}` or `[...]`),
///    falling back to `serde_json::Value::String`.
/// 5. Invalid UTF-8 / binary payloads: decoded losslessly via `String::from_utf8_lossy`.
/// 6. Empty / whitespace-only payloads: safely return `None`.
/// 7. Enforces `limits.max_body_size`.
pub fn decode_body_content_with_limits(
    raw_bytes: &[u8],
    content_type: &str,
    limits: &ParserLimits,
) -> Option<serde_json::Value> {
    if raw_bytes.is_empty() {
        return None;
    }

    // Enforce maximum body size
    let effective_bytes = if raw_bytes.len() > limits.max_body_size {
        &raw_bytes[..limits.max_body_size]
    } else {
        raw_bytes
    };

    let ct_lower = content_type.to_lowercase();
    let is_json_header = ct_lower.contains("application/json") || ct_lower.contains("+json");
    let is_form_header = ct_lower.contains("application/x-www-form-urlencoded");

    if let Ok(text) = std::str::from_utf8(effective_bytes) {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return None;
        }

        // Case A: Form urlencoded
        if is_form_header {
            return Some(parse_form_urlencoded(trimmed));
        }

        // Case B: Explicit JSON Content-Type
        if is_json_header {
            match serde_json::from_str::<serde_json::Value>(trimmed) {
                Ok(val) => return Some(val),
                Err(_) => {
                    // Malformed JSON: preserve raw string safely without panicking
                    return Some(serde_json::Value::String(text.to_string()));
                }
            }
        }

        // Case C: Heuristic JSON detection for untyped or text/plain payloads that look like JSON
        let looks_like_json = (trimmed.starts_with('{') && trimmed.ends_with('}'))
            || (trimmed.starts_with('[') && trimmed.ends_with(']'));

        if looks_like_json {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
                return Some(val);
            }
        }

        // Case D: Plain text or unknown text format
        Some(serde_json::Value::String(text.to_string()))
    } else {
        // Case E: Non-UTF-8 / Binary payloads
        let lossy = String::from_utf8_lossy(effective_bytes).to_string();
        if lossy.trim().is_empty() {
            None
        } else {
            Some(serde_json::Value::String(lossy))
        }
    }
}

/// Decode a percent-encoded URL component (key or value).
///
/// Converts `+` to space (' ') and decodes `%XX` hex sequences.
/// Preserves malformed percent sequences gracefully without panicking.
pub fn decode_url_component(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut decoded: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                decoded.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let h1 = bytes[i + 1];
                let h2 = bytes[i + 2];
                if h1.is_ascii_hexdigit() && h2.is_ascii_hexdigit() {
                    let hex_str = match std::str::from_utf8(&bytes[i + 1..i + 3]) {
                        Ok(h) => h,
                        Err(_) => {
                            decoded.push(b'%');
                            i += 1;
                            continue;
                        }
                    };
                    if let Ok(byte) = u8::from_str_radix(hex_str, 16) {
                        decoded.push(byte);
                        i += 3;
                    } else {
                        decoded.push(b'%');
                        i += 1;
                    }
                } else {
                    decoded.push(b'%');
                    i += 1;
                }
            }
            b => {
                decoded.push(b);
                i += 1;
            }
        }
    }

    String::from_utf8_lossy(&decoded).to_string()
}

/// Parse a query string into a map of keys to lists of values.
///
/// Supports repeated keys (e.g. `id=1&id=2`), empty values, missing `=` (e.g. `flag`),
/// percent-decoding, and proper `+` space decoding.
pub fn parse_query_params(query_str: &str) -> HashMap<String, Vec<String>> {
    let mut params: HashMap<String, Vec<String>> = HashMap::new();
    let trimmed = query_str.trim().trim_start_matches('?');
    if trimmed.is_empty() {
        return params;
    }

    for segment in trimmed.split('&') {
        let seg = segment.trim();
        if seg.is_empty() {
            continue;
        }

        let (raw_key, raw_val) = match seg.split_once('=') {
            Some((k, v)) => (k, v),
            None => (seg, ""),
        };

        let key = decode_url_component(raw_key.trim());
        let val = decode_url_component(raw_val.trim());

        if !key.is_empty() {
            params.entry(key).or_default().push(val);
        }
    }

    params
}

/// Extract base path and query parameters from a full URI.
pub fn parse_uri_query(uri: &str) -> (String, HashMap<String, Vec<String>>) {
    let uri_no_frag = if let Some(frag_pos) = uri.find('#') {
        &uri[..frag_pos]
    } else {
        uri
    };

    if let Some(q_pos) = uri_no_frag.find('?') {
        let base_path = uri_no_frag[..q_pos].to_string();
        let query_str = &uri_no_frag[q_pos + 1..];
        (base_path, parse_query_params(query_str))
    } else {
        (uri_no_frag.to_string(), HashMap::new())
    }
}

/// Normalize an HTTP request target according to RFC 7230 §5.3.
/// Returns `(normalized_path, extracted_host_from_uri)`.
///
/// Handles all 4 RFC 7230 request target forms:
/// 1. **origin-form** (§5.3.1): `/path?query` (standard)
/// 2. **absolute-form** (§5.3.2): `http://host/path?query` (proxy or forward requests).
///    Normalizes the path to `/path?query` (or `/` if path is empty) and extracts the host.
/// 3. **authority-form** (§5.3.3): `host:port` (used only with CONNECT).
/// 4. **asterisk-form** (§5.3.4): `*` (used only with server-wide OPTIONS).
pub fn normalize_request_target(method: &str, target: &str) -> (String, Option<String>) {
    let lower_target = target.to_ascii_lowercase();
    if lower_target.starts_with("http://") || lower_target.starts_with("https://") {
        let scheme_end = if lower_target.starts_with("http://") {
            7
        } else {
            8
        };
        let after_scheme = &target[scheme_end..];

        // Locate where authority ends: at the first '/' or '?'
        let (authority, path_and_query) = if let Some(slash_idx) = after_scheme.find('/') {
            (&after_scheme[..slash_idx], &after_scheme[slash_idx..])
        } else if let Some(q_idx) = after_scheme.find('?') {
            (&after_scheme[..q_idx], &after_scheme[q_idx..])
        } else {
            (after_scheme, "")
        };

        let host = if !authority.is_empty() {
            Some(authority.to_string())
        } else {
            None
        };

        let normalized_path = if path_and_query.is_empty() {
            "/".to_string()
        } else if !path_and_query.starts_with('/') {
            format!("/{}", path_and_query)
        } else {
            path_and_query.to_string()
        };

        (normalized_path, host)
    } else if method.eq_ignore_ascii_case("OPTIONS") && target == "*" {
        ("*".to_string(), None)
    } else if method.eq_ignore_ascii_case("CONNECT") {
        (target.to_string(), None)
    } else {
        (target.to_string(), None)
    }
}

/// Unfold header lines according to RFC 7230 §3.2.4 (obs-fold).
///
/// Obsolete line folding allows header field values to span multiple lines
/// if each continuation line starts with SP or HTAB. This function unfolds
/// continuation lines into the preceding header line separated by a single SP.
/// Returns an error if the first header line starts with whitespace.
pub fn unfold_header_lines<'a, I>(lines: I) -> Result<Vec<String>, String>
where
    I: Iterator<Item = &'a str>,
{
    let mut unfolded: Vec<String> = Vec::new();
    for line in lines {
        let clean = line.trim_end_matches('\r');
        if clean.is_empty() {
            continue;
        }
        if clean.starts_with(' ') || clean.starts_with('\t') {
            if let Some(prev) = unfolded.last_mut() {
                prev.push(' ');
                prev.push_str(clean.trim_start_matches(|c| c == ' ' || c == '\t'));
            } else {
                return Err(format!(
                    "Malformed header line: initial line starts with obs-fold whitespace: '{}'",
                    redact_sensitive_preview(clean, 32)
                ));
            }
        } else {
            unfolded.push(clean.to_string());
        }
    }
    Ok(unfolded)
}

/// Parse a single HTTP/1.x request from a raw byte buffer using default limits.
pub fn parse_http_request(
    data: &[u8],
    ts: f64,
    src_ip: &str,
    src_port: u16,
    dst_ip: &str,
    dst_port: u16,
) -> RequestParseResult {
    parse_http_request_with_limits(
        data,
        ts,
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        &ParserLimits::default(),
    )
}

/// Parse a single HTTP/1.x request with configurable limits.
pub fn parse_http_request_with_limits(
    data: &[u8],
    ts: f64,
    src_ip: &str,
    src_port: u16,
    dst_ip: &str,
    dst_port: u16,
    limits: &ParserLimits,
) -> RequestParseResult {
    if data.is_empty() {
        return RequestParseResult {
            request: None,
            bytes_consumed: 0,
            is_complete: false,
            error: None,
        };
    }

    // 1. Locate headers boundary with slowloris / max-size defense
    let (header_end, body_start) = match find_header_boundary(data) {
        Some((h_end, b_start)) => {
            if h_end > limits.max_header_size {
                return RequestParseResult {
                    request: None,
                    bytes_consumed: b_start,
                    is_complete: false,
                    error: Some(format!(
                        "Header section size {} exceeds maximum allowed limit {}",
                        h_end, limits.max_header_size
                    )),
                };
            }
            (h_end, b_start)
        }
        None => {
            // Memory limit defense: if buffer exceeds max_header_size without finding boundary, reject
            if data.len() > limits.max_header_size {
                return RequestParseResult {
                    request: None,
                    bytes_consumed: data.len(),
                    is_complete: false,
                    error: Some(
                        "Header size exceeds maximum allowed limit without delimiter".to_string(),
                    ),
                };
            }

            // Check if first line exists but headers are incomplete
            if let Some((pos, delim_len)) = data
                .windows(2)
                .position(|w| w == b"\r\n")
                .map(|p| (p, 2))
                .or_else(|| data.iter().position(|&b| b == b'\n').map(|p| (p, 1)))
            {
                let first_line = String::from_utf8_lossy(&data[..pos]);
                if let Some(method) = first_line.split_whitespace().next() {
                    let m_upper = method.to_uppercase();
                    if !STANDARD_HTTP_METHODS.contains(&m_upper.as_str()) {
                        return RequestParseResult {
                            request: None,
                            bytes_consumed: pos + delim_len,
                            is_complete: false,
                            error: Some(format!(
                                "Malformed request line: {}",
                                redact_sensitive_preview(&first_line, 64)
                            )),
                        };
                    }
                }
            }
            return RequestParseResult {
                request: None,
                bytes_consumed: 0,
                is_complete: false,
                error: None,
            };
        }
    };

    // Helper: length of first line including delimiter for minimal malformed-line drain
    let first_line_consumed = data
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|p| p + 2)
        .or_else(|| data.iter().position(|&b| b == b'\n').map(|p| p + 1))
        .unwrap_or(body_start);

    // 2. Extract and parse header lines lazily without heap vector allocation
    let headers_raw = String::from_utf8_lossy(&data[..header_end]);
    let mut line_iter = headers_raw.split('\n').map(|l| l.trim_end_matches('\r'));

    let request_line_raw = match line_iter.next() {
        Some(l) if !l.trim().is_empty() => l,
        _ => {
            return RequestParseResult {
                request: None,
                bytes_consumed: first_line_consumed,
                is_complete: false,
                error: Some("Empty request line".to_string()),
            };
        }
    };

    // Reject bare CR in request line
    if request_line_raw.contains('\r') {
        return RequestParseResult {
            request: None,
            bytes_consumed: body_start,
            is_complete: false,
            error: Some("Invalid bare CR in request line".to_string()),
        };
    }

    // 3. Parse Request-Line: METHOD PATH HTTP_VERSION
    let request_line = request_line_raw.trim();
    if request_line.len() > limits.max_line_length {
        return RequestParseResult {
            request: None,
            bytes_consumed: body_start,
            is_complete: false,
            error: Some("Request line exceeds maximum allowed length".to_string()),
        };
    }

    let mut token_iter = request_line.split_whitespace();
    let t0 = token_iter.next();
    let t1 = token_iter.next();
    let t2 = token_iter.next();
    let t3 = token_iter.next();

    let (method, path, http_version) = match (t0, t1, t2, t3) {
        (Some(m), Some(p), None, None) => {
            let m_str = if m.bytes().any(|b| b.is_ascii_lowercase()) {
                m.to_ascii_uppercase()
            } else {
                m.to_string()
            };
            (m_str, p.to_string(), "HTTP/1.1".to_string())
        }
        (Some(m), Some(p), Some(v), None) => {
            let m_str = if m.bytes().any(|b| b.is_ascii_lowercase()) {
                m.to_ascii_uppercase()
            } else {
                m.to_string()
            };
            (m_str, p.to_string(), v.to_string())
        }
        (Some(m), Some(p), Some(v), Some(rest)) => {
            // Path contains embedded unencoded spaces (rare edge case)
            let m_str = if m.bytes().any(|b| b.is_ascii_lowercase()) {
                m.to_ascii_uppercase()
            } else {
                m.to_string()
            };
            let mut parts = vec![p, v, rest];
            parts.extend(token_iter);
            let final_ver = parts.pop().unwrap().to_string();
            let final_path = parts.join(" ");
            (m_str, final_path, final_ver)
        }
        _ => {
            return RequestParseResult {
                request: None,
                bytes_consumed: first_line_consumed,
                is_complete: false,
                error: Some(format!(
                    "Malformed request line tokens: {}",
                    redact_sensitive_preview(request_line, 64)
                )),
            };
        }
    };

    if !STANDARD_HTTP_METHODS.contains(&method.as_str()) {
        return RequestParseResult {
            request: None,
            bytes_consumed: first_line_consumed,
            is_complete: false,
            error: Some(format!(
                "Unknown or malformed HTTP method: {}",
                redact_sensitive_preview(&method, 32)
            )),
        };
    }

    let v_upper = http_version.to_uppercase();
    if !v_upper.starts_with("HTTP/")
        || v_upper.len() < 6
        || !v_upper[5..]
            .chars()
            .next()
            .map_or(false, |c| c.is_ascii_digit())
    {
        return RequestParseResult {
            request: None,
            bytes_consumed: first_line_consumed,
            is_complete: false,
            error: Some(format!(
                "Invalid HTTP version in request line: {}",
                redact_sensitive_preview(&http_version, 32)
            )),
        };
    }

    // RFC 7230 §5.3: Normalize request target (origin-form, absolute-form, authority-form, asterisk-form)
    let raw_target = path;
    let (normalized_path, extracted_host) = normalize_request_target(&method, &raw_target);

    // 4. Parse Header Lines with RFC 7230 §3.2.4 obsolete line folding (obs-fold) support
    let mut raw_lines: Vec<&str> = Vec::new();
    for line in line_iter {
        if line.contains('\r') {
            return RequestParseResult {
                request: None,
                bytes_consumed: body_start,
                is_complete: false,
                error: Some("Invalid bare CR in header line".to_string()),
            };
        }
        raw_lines.push(line);
    }

    let header_lines = match unfold_header_lines(raw_lines.into_iter()) {
        Ok(lines) => lines,
        Err(err) => {
            return RequestParseResult {
                request: None,
                bytes_consumed: body_start,
                is_complete: false,
                error: Some(err),
            };
        }
    };

    let mut headers: HashMap<String, String> = HashMap::with_capacity(16);
    let mut content_type = String::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut header_count = 0;
    let mut raw_te_codings: Vec<String> = Vec::new();

    for line in &header_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if trimmed.len() > limits.max_line_length {
            return RequestParseResult {
                request: None,
                bytes_consumed: body_start,
                is_complete: false,
                error: Some("Header line exceeds maximum allowed length".to_string()),
            };
        }

        header_count += 1;
        if header_count > limits.max_headers_count {
            return RequestParseResult {
                request: None,
                bytes_consumed: body_start,
                is_complete: false,
                error: Some(format!(
                    "Header count exceeds maximum allowed limit {}",
                    limits.max_headers_count
                )),
            };
        }

        let (name, val) = match trimmed.split_once(':') {
            Some(pair) => pair,
            None => {
                return RequestParseResult {
                    request: None,
                    bytes_consumed: body_start,
                    is_complete: false,
                    error: Some(format!(
                        "Malformed header line missing colon delimiter: {}",
                        redact_sensitive_preview(trimmed, 48)
                    )),
                };
            }
        };

        if name.ends_with(' ') || name.ends_with('\t') {
            return RequestParseResult {
                request: None,
                bytes_consumed: body_start,
                is_complete: false,
                error: Some(format!(
                    "Whitespace disallowed between header name and colon: '{}'",
                    redact_sensitive_preview(name, 32)
                )),
            };
        }

        let h_name = name.trim().to_string();
        if h_name.is_empty() {
            return RequestParseResult {
                request: None,
                bytes_consumed: body_start,
                is_complete: false,
                error: Some("Empty header name before colon delimiter".to_string()),
            };
        }
        let h_val = val.trim_matches(|c| c == ' ' || c == '\t').to_string();
        let lower_name = h_name.to_lowercase();

        if lower_name == "content-type" {
            content_type = h_val.clone();
        } else if lower_name == "content-length" {
            if let Ok(len) = h_val.parse::<usize>() {
                if let Some(prev) = content_length {
                    if prev != len {
                        return RequestParseResult {
                            request: None,
                            bytes_consumed: body_start,
                            is_complete: false,
                            error: Some(format!(
                                "Conflicting duplicate Content-Length headers: {} vs {}",
                                prev, len
                            )),
                        };
                    }
                }
                content_length = Some(len);
            } else {
                return RequestParseResult {
                    request: None,
                    bytes_consumed: body_start,
                    is_complete: false,
                    error: Some(format!(
                        "Invalid non-numeric Content-Length: {}",
                        redact_sensitive_preview(&h_val, 32)
                    )),
                };
            }
        } else if lower_name == "transfer-encoding" {
            for c in h_val.split(',') {
                let trimmed_c = c.trim();
                if !trimmed_c.is_empty() {
                    raw_te_codings.push(trimmed_c.to_string());
                }
            }
        }

        // Merge duplicate headers case-insensitively while preserving first-seen key casing
        let existing_key = headers
            .keys()
            .find(|k| k.eq_ignore_ascii_case(&h_name))
            .cloned();

        if let Some(key) = existing_key {
            if let Some(existing) = headers.get_mut(&key) {
                existing.push_str(", ");
                existing.push_str(&h_val);
            }
        } else {
            headers.insert(h_name, h_val);
        }
    }

    // RFC 7230 §3.3.3: Validate Transfer-Encoding codings
    if !raw_te_codings.is_empty() {
        if let Some(last) = raw_te_codings.last() {
            if last.eq_ignore_ascii_case("chunked") {
                is_chunked = true;
            } else if raw_te_codings
                .iter()
                .any(|c| c.eq_ignore_ascii_case("chunked"))
            {
                // Chunked present but not final encoding -> HTTP smuggling vector rejected
                return RequestParseResult {
                    request: None,
                    bytes_consumed: body_start,
                    is_complete: false,
                    error: Some(format!(
                        "Transfer-Encoding framing conflict: 'chunked' must be the final encoding (got '{}')",
                        redact_sensitive_preview(&raw_te_codings.join(", "), 48)
                    )),
                };
            } else {
                return RequestParseResult {
                    request: None,
                    bytes_consumed: body_start,
                    is_complete: false,
                    error: Some(format!(
                        "Unsupported Transfer-Encoding '{}'; only 'chunked' is supported",
                        redact_sensitive_preview(&raw_te_codings.join(", "), 48)
                    )),
                };
            }
        }
    }

    // 5. Determine Body Boundaries and Transfer Encoding
    let available_body = &data[body_start..];
    let (raw_body_bytes, total_consumed) = if is_chunked {
        let (chunk_body, wire_consumed, complete, chunk_err) =
            decode_chunked_body_with_limits(available_body, limits);
        if let Some(err) = chunk_err {
            return RequestParseResult {
                request: None,
                bytes_consumed: body_start,
                is_complete: false,
                error: Some(format!("Chunked encoding error: {}", err)),
            };
        }
        if !complete {
            return RequestParseResult {
                request: None,
                bytes_consumed: 0,
                is_complete: false,
                error: None,
            };
        }
        (chunk_body.unwrap_or_default(), body_start + wire_consumed)
    } else if let Some(cl) = content_length {
        if cl > limits.max_body_size {
            return RequestParseResult {
                request: None,
                bytes_consumed: body_start,
                is_complete: false,
                error: Some(format!(
                    "Content-Length {} exceeds maximum allowed body limit {}",
                    cl, limits.max_body_size
                )),
            };
        }
        if available_body.len() < cl {
            // Need more data
            return RequestParseResult {
                request: None,
                bytes_consumed: 0,
                is_complete: false,
                error: None,
            };
        }
        (available_body[..cl].to_vec(), body_start + cl)
    } else {
        (Vec::new(), body_start)
    };

    // If absolute-form URI provided authority/host, ensure Host header is populated if missing
    if let Some(ref host_val) = extracted_host {
        let has_host = headers.keys().any(|k| k.eq_ignore_ascii_case("host"));
        if !has_host {
            headers.insert("Host".to_string(), host_val.clone());
        }
    }

    // 6. Decode Body
    let decoded_body = decode_body_content_with_limits(&raw_body_bytes, &content_type, limits);

    let (_, query_params) = parse_uri_query(&normalized_path);

    let parsed_req = ParsedHTTPRequest {
        method,
        path: normalized_path,
        raw_path: raw_target,
        query_params,
        http_version,
        headers,
        body: decoded_body,
        raw_body: if raw_body_bytes.is_empty() {
            None
        } else {
            Some(raw_body_bytes)
        },
        ts,
        src_ip: src_ip.to_string(),
        src_port,
        dst_ip: dst_ip.to_string(),
        dst_port,
    };

    RequestParseResult {
        request: Some(parsed_req),
        bytes_consumed: total_consumed,
        is_complete: true,
        error: None,
    }
}

/// Parse all pipelined or consecutive requests present in a buffer using default limits.
pub fn parse_all_requests(
    data: &[u8],
    ts: f64,
    src_ip: &str,
    src_port: u16,
    dst_ip: &str,
    dst_port: u16,
) -> Vec<ParsedHTTPRequest> {
    parse_all_requests_with_limits(
        data,
        ts,
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        &ParserLimits::default(),
    )
}

/// Parse all pipelined or consecutive requests present in a buffer with limits.
pub fn parse_all_requests_with_limits(
    data: &[u8],
    ts: f64,
    src_ip: &str,
    src_port: u16,
    dst_ip: &str,
    dst_port: u16,
    limits: &ParserLimits,
) -> Vec<ParsedHTTPRequest> {
    let mut requests = Vec::new();
    let mut offset = 0;

    while offset < data.len() {
        let remaining = &data[offset..];
        let res = parse_http_request_with_limits(
            remaining, ts, src_ip, src_port, dst_ip, dst_port, limits,
        );
        if !res.is_complete || res.request.is_none() || res.bytes_consumed == 0 {
            break;
        }
        requests.push(res.request.unwrap());
        offset += res.bytes_consumed;
    }

    requests
}
