use api_sentinel_sensor_common::{
    SensorPacketEvent, DIR_EGRESS, DIR_INGRESS, IP_FAMILY_V4, IP_FAMILY_V6, MAX_PAYLOAD_BYTES,
    SENSOR_EVENT_SIZE,
};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Health and error telemetry counters tracked by the user-space sensor agent.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SensorHealthCounters {
    pub packets_seen: u64,
    pub payload_events: u64,
    pub ringbuf_drops: u64,
    pub truncations: u64,
    pub parse_errors: u64,
    pub loader_errors: u64,
    pub blocked_packets: u64,
    pub blocklist_updates: u64,
}

impl SensorHealthCounters {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"packets_seen\":{},\"payload_events\":{},\"ringbuf_drops\":{},\"truncations\":{},\"parse_errors\":{},\"loader_errors\":{},\"blocked_packets\":{},\"blocklist_updates\":{}}}",
            self.packets_seen,
            self.payload_events,
            self.ringbuf_drops,
            self.truncations,
            self.parse_errors,
            self.loader_errors,
            self.blocked_packets,
            self.blocklist_updates
        )
    }
}

/// Output structure matching `api_sentinel_parser::RawFragment` (`parser/src/models.rs`).
#[derive(Debug, Clone, PartialEq)]
pub struct ParserRawFragment {
    pub connection_id: String,
    pub ts: f64,
    pub direction: &'static str,
    pub payload: Vec<u8>,
    pub tcp_seq: u32,
    pub tcp_flags: u8,
    pub ifindex: u32,
    pub truncated: bool,
    pub orig_payload_len: u32,
}

impl ParserRawFragment {
    /// Serialize strictly in `parser/src/models.rs::RawFragment` JSONL wire format:
    /// `{"connection_id": ..., "ts": ..., "direction": "ingress"|"egress", "payload": ...}`
    ///
    /// Matches `serde_bytes_or_vec`: emits `payload` as a JSON string when valid UTF-8,
    /// or as a JSON byte array `[u8, ...]` for binary/non-UTF-8 slices.
    pub fn to_parser_jsonl(&self) -> String {
        let payload_json = match std::str::from_utf8(&self.payload) {
            Ok(text) => json_escape_str(text),
            Err(_) => {
                let mut out = String::from("[");
                for (i, b) in self.payload.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&b.to_string());
                }
                out.push(']');
                out
            }
        };

        format!(
            "{{\"connection_id\":{},\"ts\":{:.6},\"direction\":\"{}\",\"payload\":{}}}",
            json_escape_str(&self.connection_id),
            self.ts,
            self.direction,
            payload_json
        )
    }
}

/// Decode a raw 2120-byte `SensorPacketEvent` from ring buffer or binary replay frame.
pub fn decode_event_bytes(bytes: &[u8]) -> Result<SensorPacketEvent, &'static str> {
    if bytes.len() < SENSOR_EVENT_SIZE {
        return Err("Sensor event buffer smaller than SENSOR_EVENT_SIZE (2120 bytes)");
    }

    let mut ev = SensorPacketEvent::zeroed();
    ev.version = u16::from_le_bytes([bytes[0], bytes[1]]);
    ev.ip_family = bytes[2];
    ev.direction = bytes[3];
    ev.tcp_flags = bytes[4];
    ev.truncated = bytes[5];
    ev.reserved = u16::from_le_bytes([bytes[6], bytes[7]]);
    ev.ifindex = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    ev.src_port = u16::from_le_bytes([bytes[12], bytes[13]]);
    ev.dst_port = u16::from_le_bytes([bytes[14], bytes[15]]);
    ev.payload_len = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    ev.orig_payload_len = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    ev.timestamp_ns = u64::from_le_bytes([
        bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
    ]);
    ev.tcp_seq = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
    ev.reserved2 = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
    ev.src_ip.copy_from_slice(&bytes[40..56]);
    ev.dst_ip.copy_from_slice(&bytes[56..72]);
    ev.payload.copy_from_slice(&bytes[72..72 + MAX_PAYLOAD_BYTES]);

    ev.validate()?;
    Ok(ev)
}

pub fn format_event_ips(ev: &SensorPacketEvent) -> Result<(String, String), &'static str> {
    match ev.ip_family {
        IP_FAMILY_V4 => {
            let src = Ipv4Addr::new(ev.src_ip[0], ev.src_ip[1], ev.src_ip[2], ev.src_ip[3]);
            let dst = Ipv4Addr::new(ev.dst_ip[0], ev.dst_ip[1], ev.dst_ip[2], ev.dst_ip[3]);
            Ok((src.to_string(), dst.to_string()))
        }
        IP_FAMILY_V6 => {
            let src = Ipv6Addr::from(ev.src_ip);
            let dst = Ipv6Addr::from(ev.dst_ip);
            Ok((src.to_string(), dst.to_string()))
        }
        _ => Err("Unsupported IP family"),
    }
}

/// Convert a validated `SensorPacketEvent` into a `ParserRawFragment`.
pub fn event_to_fragment(
    ev: &SensorPacketEvent,
    boot_epoch_secs: f64,
) -> Result<ParserRawFragment, &'static str> {
    ev.validate()?;
    let (src_ip, dst_ip) = format_event_ips(ev)?;
    let connection_id = format!("{}:{}->{}:{}", src_ip, ev.src_port, dst_ip, ev.dst_port);
    let direction = match ev.direction {
        DIR_INGRESS => "ingress",
        DIR_EGRESS => "egress",
        _ => return Err("Invalid direction"),
    };
    let ts = boot_epoch_secs + (ev.timestamp_ns as f64 / 1_000_000_000.0);

    Ok(ParserRawFragment {
        connection_id,
        ts,
        direction,
        payload: ev.payload_slice().to_vec(),
        tcp_seq: ev.tcp_seq,
        tcp_flags: ev.tcp_flags,
        ifindex: ev.ifindex,
        truncated: ev.truncated == 1,
        orig_payload_len: ev.orig_payload_len,
    })
}

pub fn json_escape_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
