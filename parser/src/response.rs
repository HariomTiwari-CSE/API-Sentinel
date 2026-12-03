//! Core HTTP/1.x Response Parsing Engine in Rust.
//!
//! Handles:
//! - Response Status-Line parsing: HTTP version, status code, reason phrase.
//! - Case-insensitive HTTP response header parsing.
//! - Content-Length and chunked Transfer-Encoding response body parsing.
//! - Hardened against malformed chunk extensions, invalid line breaks, and trailing garbage.
//! - Memory exhaustion protection via configurable `ParserLimits`.
//! - Safe JSON body decoding.
//! - Special status code semantics (204 No Content, 304 Not Modified, 1xx).
//! - Fault-tolerant handling of incomplete, malformed, and empty responses.

use crate::models::{
    classify_error_message, redact_sensitive_preview, ParsedHTTPResponse, ParserErrorKind,
    ParserLimits,
};
use crate::request::{
    decode_body_content, decode_body_content_with_limits, decode_chunked_body_with_limits,
    find_header_boundary, unfold_header_lines,
};
use std::collections::HashMap;

/// Result of attempting to parse an HTTP response from a byte buffer.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ResponseParseResult {
    pub response: Option<ParsedHTTPResponse>,
    pub bytes_consumed: usize,
    pub is_complete: bool,
    pub error: Option<String>,
}

impl ResponseParseResult {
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

/// Parse a single HTTP/1.x response from a raw byte buffer using default limits.
pub fn parse_http_response(data: &[u8], ts: f64) -> ResponseParseResult {
    parse_http_response_with_limits(data, ts, &ParserLimits::default())
}

/// Parse a single HTTP/1.x response with configurable limits and edge-case defenses.
pub fn parse_http_response_with_limits(
    data: &[u8],
    ts: f64,
    limits: &ParserLimits,
) -> ResponseParseResult {
    parse_http_response_for_request(data, ts, None, limits)
}

/// Parse a single HTTP/1.x response with request-method context, configurable limits, and RFC 7230 §3.3.3 rules.
///
/// If `request_method` is `Some("HEAD")` or (for 2xx) `Some("CONNECT")`, the response body is always terminated
/// at the header delimiter (`body_start`) regardless of `Content-Length` or `Transfer-Encoding`.
pub fn parse_http_response_for_request(
    data: &[u8],
    ts: f64,
    request_method: Option<&str>,
    limits: &ParserLimits,
) -> ResponseParseResult {
    if data.is_empty() {
        return ResponseParseResult {
            response: None,
            bytes_consumed: 0,
            is_complete: false,
            error: None,
        };
    }

    // 1. Locate headers boundary with slowloris / max-size defense
    let (header_end, body_start) = match find_header_boundary(data) {
        Some((h_end, b_start)) => {
            if h_end > limits.max_header_size {
                return ResponseParseResult {
                    response: None,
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
            if data.len() > limits.max_header_size {
                return ResponseParseResult {
                    response: None,
                    bytes_consumed: data.len(),
                    is_complete: false,
                    error: Some(
                        "Header size exceeds maximum allowed limit without delimiter".to_string(),
                    ),
                };
            }

            // Check if first line exists to validate response line prefix
            if let Some((pos, delim_len)) = data
                .windows(2)
                .position(|w| w == b"\r\n")
                .map(|p| (p, 2))
                .or_else(|| data.iter().position(|&b| b == b'\n').map(|p| (p, 1)))
            {
                let first_line = String::from_utf8_lossy(&data[..pos]);
                let trimmed = first_line.trim();
                if !trimmed.to_uppercase().starts_with("HTTP/") {
                    return ResponseParseResult {
                        response: None,
                        bytes_consumed: pos + delim_len,
                        is_complete: false,
                        error: Some(format!(
                            "Malformed response line prefix: {}",
                            redact_sensitive_preview(trimmed, 48)
                        )),
                    };
                }
            }
            return ResponseParseResult {
                response: None,
                bytes_consumed: 0,
                is_complete: false,
                error: None,
            };
        }
    };

    let first_line_consumed = data
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|p| p + 2)
        .or_else(|| data.iter().position(|&b| b == b'\n').map(|p| p + 1))
        .unwrap_or(body_start);

    // 2. Extract and parse header lines lazily without heap vector allocation
    let headers_raw = String::from_utf8_lossy(&data[..header_end]);
    let mut line_iter = headers_raw.split('\n').map(|l| l.trim_end_matches('\r'));

    let status_line_raw = match line_iter.next() {
        Some(l) if !l.trim().is_empty() => l,
        _ => {
            return ResponseParseResult {
                response: None,
                bytes_consumed: first_line_consumed,
                is_complete: false,
                error: Some("Empty response line".to_string()),
            };
        }
    };

    // Reject bare CR in status line
    if status_line_raw.contains('\r') {
        return ResponseParseResult {
            response: None,
            bytes_consumed: body_start,
            is_complete: false,
            error: Some("Invalid bare CR in status line".to_string()),
        };
    }

    // 3. Parse Status-Line: HTTP_VERSION STATUS_CODE [REASON_PHRASE]
    let status_line = status_line_raw.trim();
    if status_line.len() > limits.max_line_length {
        return ResponseParseResult {
            response: None,
            bytes_consumed: body_start,
            is_complete: false,
            error: Some("Status line exceeds maximum allowed length".to_string()),
        };
    }

    let mut token_iter = status_line.split_whitespace();
    let t_ver = token_iter.next();
    let t_code = token_iter.next();

    let (http_version, status_code_raw) = match (t_ver, t_code) {
        (Some(v), Some(c)) => (v, c),
        _ => {
            return ResponseParseResult {
                response: None,
                bytes_consumed: first_line_consumed,
                is_complete: false,
                error: Some(format!(
                    "Malformed status line tokens: {}",
                    redact_sensitive_preview(status_line, 48)
                )),
            };
        }
    };

    let v_upper = http_version.to_uppercase();
    if !v_upper.starts_with("HTTP/")
        || v_upper.len() < 6
        || !v_upper[5..]
            .chars()
            .next()
            .map_or(false, |c| c.is_ascii_digit())
    {
        return ResponseParseResult {
            response: None,
            bytes_consumed: first_line_consumed,
            is_complete: false,
            error: Some(format!(
                "Invalid HTTP version in status line: {}",
                redact_sensitive_preview(http_version, 32)
            )),
        };
    }

    let status_code: u16 = match status_code_raw.parse::<u16>() {
        Ok(code) if (100..=599).contains(&code) => code,
        _ => {
            return ResponseParseResult {
                response: None,
                bytes_consumed: first_line_consumed,
                is_complete: false,
                error: Some(format!(
                    "Invalid status code in status line: {}",
                    redact_sensitive_preview(status_code_raw, 32)
                )),
            };
        }
    };

    let rest_phrase: Vec<&str> = token_iter.collect();
    let status_text = if !rest_phrase.is_empty() {
        rest_phrase.join(" ")
    } else {
        default_status_text(status_code).to_string()
    };

    // 4. Parse Header Lines with RFC 7230 §3.2.4 obsolete line folding (obs-fold) support
    let mut raw_lines: Vec<&str> = Vec::new();
    for line in line_iter {
        if line.contains('\r') {
            return ResponseParseResult {
                response: None,
                bytes_consumed: body_start,
                is_complete: false,
                error: Some("Invalid bare CR in response header line".to_string()),
            };
        }
        raw_lines.push(line);
    }

    let header_lines = match unfold_header_lines(raw_lines.into_iter()) {
        Ok(lines) => lines,
        Err(err) => {
            return ResponseParseResult {
                response: None,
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
            return ResponseParseResult {
                response: None,
                bytes_consumed: body_start,
                is_complete: false,
                error: Some("Header line exceeds maximum allowed length".to_string()),
            };
        }

        header_count += 1;
        if header_count > limits.max_headers_count {
            return ResponseParseResult {
                response: None,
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
                return ResponseParseResult {
                    response: None,
                    bytes_consumed: body_start,
                    is_complete: false,
                    error: Some(format!(
                        "Malformed response header line missing colon delimiter: {}",
                        redact_sensitive_preview(trimmed, 48)
                    )),
                };
            }
        };

        if name.ends_with(' ') || name.ends_with('\t') {
            return ResponseParseResult {
                response: None,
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
            return ResponseParseResult {
                response: None,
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
                        return ResponseParseResult {
                            response: None,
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
                return ResponseParseResult {
                    response: None,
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
                return ResponseParseResult {
                    response: None,
                    bytes_consumed: body_start,
                    is_complete: false,
                    error: Some(format!(
                        "Transfer-Encoding framing conflict: 'chunked' must be the final encoding (got '{}')",
                        redact_sensitive_preview(&raw_te_codings.join(", "), 48)
                    )),
                };
            } else {
                return ResponseParseResult {
                    response: None,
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

    // 5. Determine Body Boundaries
    // RFC 7230 §3.3.3:
    // 1. Any response to a HEAD request and any response with a 1xx (Informational),
    //    204 (No Content), or 304 (Not Modified) status code is always terminated by
    //    the first empty line after the header fields, regardless of the header fields
    //    present in the message, and thus cannot contain a message body.
    // 2. Any 2xx (Successful) response to a CONNECT request ceases after the 2xx status line
    //    and headers and becomes a tunnel.
    let available_body = &data[body_start..];
    let is_head_response = request_method.map_or(false, |m| m.eq_ignore_ascii_case("HEAD"));
    let is_connect_tunnel = request_method.map_or(false, |m| m.eq_ignore_ascii_case("CONNECT"))
        && (200..300).contains(&status_code);
    let is_bodyless_status =
        status_code == 204 || status_code == 304 || (100..200).contains(&status_code);

    let (raw_body_bytes, total_consumed) =
        if is_head_response || is_connect_tunnel || is_bodyless_status {
            (Vec::new(), body_start)
        } else if is_chunked {
            let (chunk_body, wire_consumed, complete, chunk_err) =
                decode_chunked_body_with_limits(available_body, limits);
            if let Some(err) = chunk_err {
                return ResponseParseResult {
                    response: None,
                    bytes_consumed: body_start,
                    is_complete: false,
                    error: Some(format!("Chunked encoding error: {}", err)),
                };
            }
            if !complete {
                return ResponseParseResult {
                    response: None,
                    bytes_consumed: 0,
                    is_complete: false,
                    error: None,
                };
            }
            (chunk_body.unwrap_or_default(), body_start + wire_consumed)
        } else if let Some(cl) = content_length {
            if cl > limits.max_body_size {
                return ResponseParseResult {
                    response: None,
                    bytes_consumed: body_start,
                    is_complete: false,
                    error: Some(format!(
                        "Content-Length {} exceeds maximum allowed body limit {}",
                        cl, limits.max_body_size
                    )),
                };
            }
            if available_body.len() < cl {
                // Incomplete body, need more packets
                return ResponseParseResult {
                    response: None,
                    bytes_consumed: 0,
                    is_complete: false,
                    error: None,
                };
            }
            (available_body[..cl].to_vec(), body_start + cl)
        } else {
            // Without Content-Length or chunked encoding, body is empty
            (Vec::new(), body_start)
        };

    // 6. Decode Body safely
    let decoded_body = decode_body_content_with_limits(&raw_body_bytes, &content_type, limits);

    let parsed_resp = ParsedHTTPResponse {
        status: status_code,
        status_text,
        http_version,
        headers,
        body: decoded_body,
        raw_body: if raw_body_bytes.is_empty() {
            None
        } else {
            Some(raw_body_bytes)
        },
        ts,
    };

    ResponseParseResult {
        response: Some(parsed_resp),
        bytes_consumed: total_consumed,
        is_complete: true,
        error: None,
    }
}

/// Helper to provide standard HTTP reason phrase if missing.
fn default_status_text(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

/// Parse all pipelined or consecutive responses present in a buffer using default limits.
pub fn parse_all_responses(data: &[u8], ts: f64) -> Vec<ParsedHTTPResponse> {
    parse_all_responses_with_limits(data, ts, &ParserLimits::default())
}

/// Parse all pipelined or consecutive responses present in a buffer with limits.
pub fn parse_all_responses_with_limits(
    data: &[u8],
    ts: f64,
    limits: &ParserLimits,
) -> Vec<ParsedHTTPResponse> {
    let mut responses = Vec::new();
    let mut offset = 0;

    while offset < data.len() {
        let remaining = &data[offset..];
        let res = parse_http_response_with_limits(remaining, ts, limits);
        if !res.is_complete || res.response.is_none() || res.bytes_consumed == 0 {
            break;
        }
        responses.push(res.response.unwrap());
        offset += res.bytes_consumed;
    }

    responses
}

/// Parse all pipelined or consecutive responses present in a buffer for a given request method with limits.
pub fn parse_all_responses_for_request(
    data: &[u8],
    ts: f64,
    request_method: Option<&str>,
    limits: &ParserLimits,
) -> Vec<ParsedHTTPResponse> {
    let mut responses = Vec::new();
    let mut offset = 0;

    while offset < data.len() {
        let remaining = &data[offset..];
        let res = parse_http_response_for_request(remaining, ts, request_method, limits);
        if !res.is_complete || res.response.is_none() || res.bytes_consumed == 0 {
            break;
        }
        responses.push(res.response.unwrap());
        offset += res.bytes_consumed;
    }

    responses
}
