//! Stateful TCP stream reassembly, connection buffer tracking, and request-response matching.
//!
//! Maintains per-connection in-flight buffers to reassemble TCP segments across
//! multiple kernel socket syscalls, pairs HTTP requests with responses in FIFO order,
//! and computes accurate transaction round-trip latencies.
//!
//! Day 4 Hardening:
//! - Connection idle timeout / TTL sweep (`sweep_idle_connections`) to prevent memory leaks
//! - Configurable `ParserLimits` to bound memory usage
//! - Safe handling of orphan/unmatched responses when capture starts mid-session
//! - Trailing garbage drain to prevent buffer deadlocks on malformed payloads

use crate::auth::extract_identity_and_role;
use crate::base::HttpParser;
use crate::models::{
    classify_error_message, redact_sensitive_preview, ParsedHTTPRequest, ParsedHTTPResponse,
    ParserDiagnostic, ParserErrorKind, ParserLimits, RawFragment, Record, TrafficDirection,
};
use crate::request::parse_http_request_with_limits;
use crate::response::{parse_http_response_for_request, parse_http_response_with_limits};
use std::collections::{HashMap, VecDeque};

/// Tracks the byte buffers and in-flight transactions for a single TCP connection.
#[derive(Debug, Clone, Default)]
pub struct ConnectionState {
    pub connection_id: String,
    pub created_at: f64,
    pub last_activity: f64,
    pub ingress_buffer: Vec<u8>,
    pub egress_buffer: Vec<u8>,
    pub pending_requests: Vec<ParsedHTTPRequest>,
}

impl ConnectionState {
    pub fn new(connection_id: impl Into<String>, ts: f64) -> Self {
        Self {
            connection_id: connection_id.into(),
            created_at: ts,
            last_activity: ts,
            ingress_buffer: Vec::new(),
            egress_buffer: Vec::new(),
            pending_requests: Vec::new(),
        }
    }

    /// Append incoming request bytes to the ingress buffer.
    pub fn append_ingress(&mut self, chunk: &[u8], ts: f64) {
        self.ingress_buffer.extend_from_slice(chunk);
        if ts.is_finite() {
            self.last_activity = ts;
        }
    }

    /// Append incoming response bytes to the egress buffer.
    pub fn append_egress(&mut self, chunk: &[u8], ts: f64) {
        self.egress_buffer.extend_from_slice(chunk);
        if ts.is_finite() {
            self.last_activity = ts;
        }
    }

    /// Calculate round-trip transaction latency in milliseconds.
    pub fn calculate_latency_ms(&self, req: &ParsedHTTPRequest, resp: &ParsedHTTPResponse) -> f64 {
        if req.ts.is_finite() && resp.ts.is_finite() && req.ts > 0.0 && resp.ts >= req.ts {
            let ms = ((resp.ts - req.ts) * 1000.0 * 100.0).round() / 100.0;
            if ms.is_finite() {
                ms
            } else {
                0.0
            }
        } else {
            0.0
        }
    }

    /// Check if this connection state has no in-flight buffers or pending requests.
    pub fn is_idle(&self) -> bool {
        self.ingress_buffer.is_empty()
            && self.egress_buffer.is_empty()
            && self.pending_requests.is_empty()
    }

    /// Clear all internal stream buffers and pending requests.
    pub fn clear(&mut self) {
        self.ingress_buffer.clear();
        self.egress_buffer.clear();
        self.pending_requests.clear();
    }
}

/// Canonical bidirectional connection key helper.
///
/// Normalizes "10.0.0.5:45000->10.0.0.1:8080" and "10.0.0.1:8080->10.0.0.5:45000"
/// into a canonical bidirectional key so ingress and egress fragments map to the same state.
/// Also normalizes pre-existing "<->" pairs symmetrically.
pub fn canonical_connection_key(conn_id: &str) -> String {
    if let Some((left, right)) = conn_id.split_once("->") {
        let left = left.trim();
        let right = right.trim();
        if left <= right {
            format!("{}<->{}", left, right)
        } else {
            format!("{}<->{}", right, left)
        }
    } else if let Some((left, right)) = conn_id.split_once("<->") {
        let left = left.trim();
        let right = right.trim();
        if left <= right {
            format!("{}<->{}", left, right)
        } else {
            format!("{}<->{}", right, left)
        }
    } else {
        conn_id.to_string()
    }
}

/// Parse source IP and port from a connection ID string (e.g. "10.0.0.5:45000->10.0.0.1:8080").
pub fn parse_endpoints(conn_id: &str) -> (String, u16, String, u16) {
    let split_endpoint = |ep: &str| -> (String, u16) {
        let trimmed = ep.trim();
        let (ip, port) = trimmed.rsplit_once(':').unwrap_or((trimmed, "0"));
        (ip.to_string(), port.parse().unwrap_or(0))
    };

    if let Some((src, dst)) = conn_id.split_once("->") {
        let (s_ip, s_port) = split_endpoint(src);
        let (d_ip, d_port) = split_endpoint(dst);
        (s_ip, s_port, d_ip, d_port)
    } else if let Some((src, dst)) = conn_id.split_once("<->") {
        let (s_ip, s_port) = split_endpoint(src);
        let (d_ip, d_port) = split_endpoint(dst);
        (s_ip, s_port, d_ip, d_port)
    } else {
        (String::new(), 0, String::new(), 0)
    }
}

/// Helper to find next line boundary when skipping malformed stream bytes.
fn find_next_line_boundary(buf: &[u8]) -> usize {
    if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
        pos + 2
    } else if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
        pos + 1
    } else {
        buf.len()
    }
}

/// Buffer capacity threshold above which drained empty buffers are shrunk to prevent memory retention.
const BUFFER_SHRINK_THRESHOLD: usize = 64 * 1024;
const BUFFER_SHRINK_TARGET: usize = 4096;
/// Maximum number of diagnostic entries retained in memory to prevent unbounded growth.
const DEFAULT_MAX_DIAGNOSTICS: usize = 128;
/// Default maximum concurrent tracked TCP connections to protect against connection-flood exhaustion.
const DEFAULT_MAX_CONNECTIONS: usize = 10_000;

/// Enforce per-stream buffer cap on incomplete data and shrink excess capacity after drain.
fn enforce_buffer_bounds(
    buf: &mut Vec<u8>,
    limits: &ParserLimits,
    label: &str,
    pending_diags: &mut Vec<(ParserErrorKind, String)>,
) {
    let max_stream_buf = limits
        .max_header_size
        .saturating_add(limits.max_body_size.saturating_mul(2));
    if buf.len() > max_stream_buf {
        pending_diags.push((
            ParserErrorKind::LimitViolation,
            format!(
                "{} buffer size {} exceeds maximum stream bound {}; dropping stalled buffer",
                label,
                buf.len(),
                max_stream_buf
            ),
        ));
        buf.clear();
    }
    if buf.is_empty() && buf.capacity() > BUFFER_SHRINK_THRESHOLD {
        buf.shrink_to(BUFFER_SHRINK_TARGET);
    }
}

/// Core stream reassembly engine that buffers network fragments, parses HTTP/1.x
/// transactions, matches requests with responses in FIFO order, and emits standardized `Record`s.
#[derive(Debug, Clone)]
pub struct StreamReassembler {
    pub connections: HashMap<String, ConnectionState>,
    pub idle_timeout_secs: f64,
    pub limits: ParserLimits,
    pub unmatched_responses_count: usize,
    pub swept_connections_count: usize,
    pub last_sweep_ts: f64,
    pub diagnostics: VecDeque<ParserDiagnostic>,
    pub max_diagnostics: usize,
    pub max_connections: usize,
    pub error_counts: HashMap<ParserErrorKind, usize>,
}

impl Default for StreamReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamReassembler {
    pub fn new() -> Self {
        Self::with_config(60.0, ParserLimits::default())
    }

    pub fn with_timeout(timeout_secs: f64) -> Self {
        Self::with_config(timeout_secs, ParserLimits::default())
    }

    pub fn with_config(timeout_secs: f64, limits: ParserLimits) -> Self {
        Self::with_diagnostic_capacity(timeout_secs, limits, DEFAULT_MAX_DIAGNOSTICS)
    }

    /// Create a new StreamReassembler with custom timeout, limits, and diagnostic buffer capacity.
    pub fn with_diagnostic_capacity(
        timeout_secs: f64,
        limits: ParserLimits,
        max_diagnostics: usize,
    ) -> Self {
        Self {
            connections: HashMap::new(),
            idle_timeout_secs: timeout_secs,
            limits,
            unmatched_responses_count: 0,
            swept_connections_count: 0,
            last_sweep_ts: 0.0,
            diagnostics: VecDeque::with_capacity(max_diagnostics),
            max_diagnostics,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            error_counts: HashMap::new(),
        }
    }

    /// Builder method to configure maximum concurrent tracked connections (0 = unlimited).
    pub fn with_max_connections(mut self, max: usize) -> Self {
        self.set_max_connections(max);
        self
    }

    /// Set maximum concurrent tracked connections (0 = unlimited).
    pub fn set_max_connections(&mut self, max: usize) {
        self.max_connections = max;
        if max > 0 {
            while self.connections.len() > max {
                if !self.evict_one_connection() {
                    break;
                }
            }
        }
    }

    /// Evict a single stale connection, preferring idle connections before active ones.
    fn evict_one_connection(&mut self) -> bool {
        let victim_key = self
            .connections
            .iter()
            .min_by(|(_, a), (_, b)| {
                let idle_cmp = b.is_idle().cmp(&a.is_idle());
                if idle_cmp != std::cmp::Ordering::Equal {
                    return idle_cmp;
                }
                a.last_activity
                    .partial_cmp(&b.last_activity)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|(k, _)| k.clone());

        if let Some(key) = victim_key {
            self.connections.remove(&key);
            self.swept_connections_count += 1;
            true
        } else {
            false
        }
    }

    /// Builder method to configure maximum retained diagnostic entries.
    pub fn with_max_diagnostics(mut self, max: usize) -> Self {
        self.set_max_diagnostics(max);
        self
    }

    /// Set maximum retained diagnostic entries, evicting oldest if buffer exceeds new limit.
    pub fn set_max_diagnostics(&mut self, max: usize) {
        self.max_diagnostics = max;
        while self.diagnostics.len() > self.max_diagnostics {
            self.diagnostics.pop_front();
        }
    }

    /// Record a bounded, redacted diagnostic entry without exposing credentials or bodies.
    pub fn record_diagnostic(
        &mut self,
        ts: f64,
        connection_id: &str,
        direction: TrafficDirection,
        kind: ParserErrorKind,
        raw_msg: &str,
    ) {
        *self.error_counts.entry(kind).or_insert(0) += 1;
        if self.max_diagnostics == 0 {
            return;
        }
        if self.diagnostics.len() >= self.max_diagnostics {
            self.diagnostics.pop_front();
        }
        self.diagnostics.push_back(ParserDiagnostic {
            ts,
            connection_id: connection_id.to_string(),
            direction,
            kind,
            message: redact_sensitive_preview(raw_msg, 120),
        });
    }

    /// Return all retained bounded diagnostic entries.
    pub fn diagnostics(&self) -> Vec<ParserDiagnostic> {
        self.diagnostics.iter().cloned().collect()
    }

    /// Return the count of errors observed for a specific `ParserErrorKind`.
    pub fn error_count(&self, kind: ParserErrorKind) -> usize {
        self.error_counts.get(&kind).copied().unwrap_or(0)
    }

    /// Return the total count of classified errors observed across all categories.
    pub fn total_errors(&self) -> usize {
        self.error_counts.values().sum()
    }

    /// Clear retained diagnostic logs and error counters.
    pub fn clear_diagnostics(&mut self) {
        self.diagnostics.clear();
        self.error_counts.clear();
    }

    /// Sweep and evict connections that have been inactive longer than `idle_timeout_secs`.
    /// Returns the number of connections evicted.
    pub fn sweep_idle_connections(&mut self, current_ts: f64) -> usize {
        let timeout = self.idle_timeout_secs;
        if timeout <= 0.0 {
            return 0;
        }

        self.last_sweep_ts = current_ts;
        let before_count = self.connections.len();
        self.connections.retain(|_, state| {
            if state.last_activity > 0.0 && current_ts >= state.last_activity {
                (current_ts - state.last_activity) <= timeout
            } else {
                true
            }
        });
        let evicted = before_count - self.connections.len();
        self.swept_connections_count += evicted;
        evicted
    }

    /// Alias for `sweep_idle_connections` to clean idle connections exceeding timeout.
    pub fn clean_idle_connections(&mut self, current_ts: f64) -> usize {
        self.sweep_idle_connections(current_ts)
    }

    /// Return the total number of tracked connections (both active and in-flight).
    pub fn connection_count(&self) -> usize {
        self.connections.len()
    }

    /// Return the total count of pending unmatched requests across all active connections.
    pub fn total_pending_requests(&self) -> usize {
        self.connections
            .values()
            .map(|s| s.pending_requests.len())
            .sum()
    }
}

impl HttpParser for StreamReassembler {
    fn feed_fragment(&mut self, fragment: &RawFragment) -> Vec<Record> {
        let safe_ts = if fragment.ts.is_finite() {
            fragment.ts
        } else {
            0.0
        };

        // Throttled periodic cleanup of expired idle connections (avoids O(N) scan on every packet)
        if safe_ts > 0.0 && self.idle_timeout_secs > 0.0 {
            let sweep_interval = (self.idle_timeout_secs / 4.0).max(1.0);
            if self.last_sweep_ts == 0.0 {
                self.last_sweep_ts = safe_ts;
            } else if safe_ts - self.last_sweep_ts >= sweep_interval {
                self.sweep_idle_connections(safe_ts);
            }
        }

        let canon_id = canonical_connection_key(&fragment.connection_id);
        let diag_conn_id = canon_id.clone();
        let (src_ip, src_port, dst_ip, dst_port) = parse_endpoints(&fragment.connection_id);

        let limits = self.limits;
        let mut finalized_records = Vec::new();
        let mut pending_diags: Vec<(ParserErrorKind, String)> = Vec::new();

        // Protect against connection-table exhaustion floods
        if !self.connections.contains_key(&canon_id)
            && self.max_connections > 0
            && self.connections.len() >= self.max_connections
        {
            if safe_ts > 0.0 && self.idle_timeout_secs > 0.0 {
                self.sweep_idle_connections(safe_ts);
            }
            if self.connections.len() >= self.max_connections && self.evict_one_connection() {
                pending_diags.push((
                    ParserErrorKind::LimitViolation,
                    format!(
                        "Connection table limit {} reached; evicted oldest stale connection",
                        self.max_connections
                    ),
                ));
            }
        }

        let state = self
            .connections
            .entry(canon_id.clone())
            .or_insert_with(|| ConnectionState::new(canon_id, safe_ts));

        match fragment.direction {
            TrafficDirection::Ingress => {
                state.append_ingress(&fragment.payload, safe_ts);

                // Drain complete requests from ingress buffer using cursor to avoid repeated memmove shifts
                let mut cursor = 0;
                loop {
                    if cursor >= state.ingress_buffer.len() {
                        break;
                    }

                    let res = parse_http_request_with_limits(
                        &state.ingress_buffer[cursor..],
                        safe_ts,
                        &src_ip,
                        src_port,
                        &dst_ip,
                        dst_port,
                        &limits,
                    );

                    if res.is_complete && res.request.is_some() && res.bytes_consumed > 0 {
                        let req = res.request.unwrap();
                        let consumed = res.bytes_consumed;
                        if limits.max_pending_requests > 0
                            && state.pending_requests.len() >= limits.max_pending_requests
                        {
                            // Evict oldest unmatched pending request to bound memory growth
                            state.pending_requests.remove(0);
                            pending_diags.push((
                                ParserErrorKind::LimitViolation,
                                format!(
                                    "Pending request queue limit {} reached; evicted oldest request",
                                    limits.max_pending_requests
                                ),
                            ));
                        }
                        state.pending_requests.push(req);
                        cursor += consumed;
                    } else if let Some(ref err_msg) = res.error {
                        let kind = classify_error_message(err_msg);
                        pending_diags.push((kind, err_msg.clone()));
                        // Malformed request line or unrecoverable error:
                        // Discard the corrupted line and continue scanning for valid pipelined requests
                        let remaining_len = state.ingress_buffer.len() - cursor;
                        let drain_len = if res.bytes_consumed > 0 {
                            res.bytes_consumed.min(remaining_len)
                        } else {
                            find_next_line_boundary(&state.ingress_buffer[cursor..])
                        };
                        if drain_len == 0 {
                            break;
                        }
                        cursor += drain_len;
                    } else {
                        // Incomplete, waiting for more data
                        break;
                    }
                }

                if cursor > 0 {
                    state.ingress_buffer.drain(..cursor);
                }

                // Release excess allocated memory and bound stalled incomplete buffers
                enforce_buffer_bounds(
                    &mut state.ingress_buffer,
                    &limits,
                    "Ingress",
                    &mut pending_diags,
                );
            }
            TrafficDirection::Egress => {
                state.append_egress(&fragment.payload, safe_ts);

                // Drain complete responses from egress buffer using cursor to avoid repeated memmove shifts
                let mut cursor = 0;
                loop {
                    if cursor >= state.egress_buffer.len() {
                        break;
                    }

                    let pending_method = state.pending_requests.first().map(|r| r.method.as_str());
                    let res = parse_http_response_for_request(
                        &state.egress_buffer[cursor..],
                        safe_ts,
                        pending_method,
                        &limits,
                    );

                    if res.is_complete && res.response.is_some() && res.bytes_consumed > 0 {
                        let resp = res.response.unwrap();
                        let consumed = res.bytes_consumed;
                        cursor += consumed;

                        // Match with pending request (FIFO)
                        if !state.pending_requests.is_empty() {
                            let req = state.pending_requests.remove(0);
                            let latency_ms = state.calculate_latency_ms(&req, &resp);
                            let (user, role) = extract_identity_and_role(&req.headers);
                            let client_ip = if !req.src_ip.is_empty() {
                                req.src_ip
                            } else {
                                src_ip.clone()
                            };

                            let record = Record {
                                ts: req.ts,
                                user,
                                role,
                                method: req.method,
                                path: req.path,
                                status: resp.status,
                                req_body: req.body,
                                resp_body: resp.body,
                                latency_ms,
                                src_ip: client_ip,
                            };
                            finalized_records.push(record);
                        } else {
                            // Task 4: Orphan/unmatched response (e.g. captured mid-session or missing request fragment)
                            self.unmatched_responses_count += 1;
                            pending_diags.push((
                                ParserErrorKind::ReassemblyFailure,
                                format!(
                                    "Orphan response (status {}) received without pending request",
                                    resp.status
                                ),
                            ));
                            let client_ip = if !dst_ip.is_empty() {
                                dst_ip.clone()
                            } else {
                                "unknown".to_string()
                            };
                            let record = Record {
                                ts: resp.ts,
                                user: "anonymous".to_string(),
                                role: "user".to_string(),
                                method: "UNKNOWN".to_string(),
                                path: String::new(),
                                status: resp.status,
                                req_body: None,
                                resp_body: resp.body,
                                latency_ms: 0.0,
                                src_ip: client_ip,
                            };
                            finalized_records.push(record);
                        }
                    } else if let Some(ref err_msg) = res.error {
                        let kind = classify_error_message(err_msg);
                        pending_diags.push((kind, err_msg.clone()));
                        let remaining_len = state.egress_buffer.len() - cursor;
                        let drain_len = if res.bytes_consumed > 0 {
                            res.bytes_consumed.min(remaining_len)
                        } else {
                            find_next_line_boundary(&state.egress_buffer[cursor..])
                        };
                        if drain_len == 0 {
                            break;
                        }
                        cursor += drain_len;
                    } else {
                        break;
                    }
                }

                if cursor > 0 {
                    state.egress_buffer.drain(..cursor);
                }

                // Release excess allocated memory and bound stalled incomplete buffers
                enforce_buffer_bounds(
                    &mut state.egress_buffer,
                    &limits,
                    "Egress",
                    &mut pending_diags,
                );
            }
        }

        for (kind, msg) in pending_diags {
            self.record_diagnostic(safe_ts, &diag_conn_id, fragment.direction, kind, &msg);
        }

        finalized_records
    }

    fn reset(&mut self, connection_id: Option<&str>) {
        if let Some(id) = connection_id {
            let canon_id = canonical_connection_key(id);
            self.connections.remove(&canon_id);
            self.connections.remove(id);
        } else {
            self.connections.clear();
        }
    }

    fn active_connections(&self) -> Vec<String> {
        self.connections
            .iter()
            .filter(|(_, state)| {
                !state.ingress_buffer.is_empty()
                    || !state.egress_buffer.is_empty()
                    || !state.pending_requests.is_empty()
            })
            .map(|(id, _)| id.clone())
            .collect()
    }
}
