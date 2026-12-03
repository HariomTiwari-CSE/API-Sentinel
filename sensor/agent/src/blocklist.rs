use api_sentinel_sensor_common::{
    BlocklistEntry, BlocklistV4Key, BlocklistV6Key, BLOCKLIST_MAX_ENTRIES,
};
use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedBlocklistKey {
    V4(BlocklistV4Key),
    V6(BlocklistV6Key),
}

#[derive(Debug, Clone, PartialEq)]
pub struct BlocklistDirective {
    pub key: String,
    pub ttl_s: u64,
    pub ts: f64,
    pub reason: String,
}

/// Extract a flat JSON string/number field from a `detector/verdict.py::JsonlSink` line.
pub fn parse_blocklist_jsonl_line(line: &str) -> Result<BlocklistDirective, String> {
    let trimmed = line.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err("Expected JSON object line for blocklist directive".to_string());
    }
    let key = extract_json_str_field(trimmed, "key")
        .ok_or_else(|| "Missing 'key' field in blocklist directive".to_string())?;
    let reason = extract_json_str_field(trimmed, "reason").unwrap_or_default();
    let ttl_s = extract_json_num_field(trimmed, "ttl_s")
        .map(|v| if v < 0.0 { 0 } else { v as u64 })
        .unwrap_or(300);
    let ts = extract_json_num_field(trimmed, "ts").unwrap_or(0.0);

    Ok(BlocklistDirective {
        key,
        ttl_s,
        ts,
        reason,
    })
}

fn extract_json_str_field(obj: &str, field: &str) -> Option<String> {
    let needle = format!("\"{}\"", field);
    let pos = obj.find(&needle)?;
    let after_key = obj[pos + needle.len()..].trim_start();
    let after_colon = after_key.strip_prefix(':')?.trim_start();
    let rest = after_colon.strip_prefix('"')?;
    let mut out = String::new();
    let mut escaped = false;
    for ch in rest.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn extract_json_num_field(obj: &str, field: &str) -> Option<f64> {
    let needle = format!("\"{}\"", field);
    let pos = obj.find(&needle)?;
    let after_key = obj[pos + needle.len()..].trim_start();
    let after_colon = after_key.strip_prefix(':')?.trim_start();
    let end = after_colon
        .find(|c: char| c == ',' || c == '}' || c.is_whitespace())
        .unwrap_or(after_colon.len());
    after_colon[..end].parse::<f64>().ok()
}

/// Parses an IPv4 or IPv6 blocklist key matching `detector/verdict.py::BlocklistSink`.
/// Rejects empty values, hostnames, and non-IP identifiers cleanly.
pub fn parse_blocklist_ip(key: &str) -> Result<ParsedBlocklistKey, String> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return Err("Empty blocklist IP key".to_string());
    }
    let ip: IpAddr = trimmed
        .parse()
        .map_err(|_| format!("Unsupported non-IP blocklist key: '{}'", trimmed))?;
    match ip {
        IpAddr::V4(v4) => Ok(ParsedBlocklistKey::V4(BlocklistV4Key { addr: v4.octets() })),
        IpAddr::V6(v6) => Ok(ParsedBlocklistKey::V6(BlocklistV6Key { addr: v6.octets() })),
    }
}

/// Bounded sensor-side blocklist manager tracking whether kernel enforcement is actually active.
#[derive(Debug)]
pub struct BlocklistManager {
    pub max_entries: usize,
    pub kernel_hook_attached: bool,
    v4_entries: HashMap<BlocklistV4Key, BlocklistEntry>,
    v6_entries: HashMap<BlocklistV6Key, BlocklistEntry>,
    pub rejected_keys: u64,
}

impl BlocklistManager {
    pub fn new(kernel_hook_attached: bool) -> Self {
        Self {
            max_entries: BLOCKLIST_MAX_ENTRIES as usize,
            kernel_hook_attached,
            v4_entries: HashMap::new(),
            v6_entries: HashMap::new(),
            rejected_keys: 0,
        }
    }

    pub fn enforcement_status(&self) -> &'static str {
        if self.kernel_hook_attached {
            "kernel_enforced"
        } else {
            "dry_run_not_enforced"
        }
    }

    pub fn total_entries(&self) -> usize {
        self.v4_entries.len() + self.v6_entries.len()
    }

    pub fn apply_directive(
        &mut self,
        key: &str,
        ttl_s: u64,
        now_ns: u64,
    ) -> Result<ParsedBlocklistKey, String> {
        let parsed = match parse_blocklist_ip(key) {
            Ok(p) => p,
            Err(err) => {
                self.rejected_keys += 1;
                return Err(err);
            }
        };

        if self.total_entries() >= self.max_entries {
            self.evict_expired(now_ns);
            if self.total_entries() >= self.max_entries {
                return Err("Sensor blocklist map reached BLOCKLIST_MAX_ENTRIES capacity".to_string());
            }
        }

        let expires_ns = if ttl_s == 0 {
            0
        } else {
            now_ns.saturating_add(ttl_s.saturating_mul(1_000_000_000))
        };
        let entry = BlocklistEntry { expires_ns };

        match parsed {
            ParsedBlocklistKey::V4(k) => {
                self.v4_entries.insert(k, entry);
            }
            ParsedBlocklistKey::V6(k) => {
                self.v6_entries.insert(k, entry);
            }
        }
        Ok(parsed)
    }

    pub fn evict_expired(&mut self, now_ns: u64) -> usize {
        let before = self.total_entries();
        self.v4_entries
            .retain(|_, v| v.expires_ns == 0 || now_ns < v.expires_ns);
        self.v6_entries
            .retain(|_, v| v.expires_ns == 0 || now_ns < v.expires_ns);
        before - self.total_entries()
    }
}
