#![no_std]

//! Shared `#[repr(C)]` ABI contracts between the Linux eBPF kernel probes
//! (`api-sentinel-sensor-ebpf`) and the user-space sensor agent
//! (`api-sentinel-sensor-agent`).
//!
//! All scalar fields inside `SensorPacketEvent` use host-native little-endian
//! byte order (`x86_64` / `aarch64` Linux) after conversion in eBPF with
//! `u16::from_be` / `u32::from_be`. Network addresses (`src_ip`, `dst_ip`,
//! `BlocklistV4Key`, `BlocklistV6Key`) remain in network byte order (big-endian).

pub const EVENT_ABI_VERSION: u16 = 1;
pub const MAX_PAYLOAD_BYTES: usize = 2048;
pub const SENSOR_EVENT_SIZE: usize = 2120;
pub const BLOCKLIST_MAX_ENTRIES: u32 = 10_000;

pub const IP_FAMILY_V4: u8 = 4;
pub const IP_FAMILY_V6: u8 = 6;

pub const DIR_INGRESS: u8 = 0;
pub const DIR_EGRESS: u8 = 1;

pub const STAT_PACKETS_SEEN: u32 = 0;
pub const STAT_PAYLOAD_EVENTS: u32 = 1;
pub const STAT_RINGBUF_DROPS: u32 = 2;
pub const STAT_TRUNCATED_EVENTS: u32 = 3;
pub const STAT_BLOCKED_PACKETS: u32 = 4;
pub const STAT_NON_TCP_SKIPPED: u32 = 5;
pub const STAT_EMPTY_TCP_SKIPPED: u32 = 6;
pub const STAT_COUNT: u32 = 7;

/// Versioned, fixed-size TCP payload event emitted over the eBPF ring buffer.
///
/// Exact byte layout (2120 bytes, zero implicit padding):
/// - `0..2`: `version` (`u16`, must equal `EVENT_ABI_VERSION = 1`)
/// - `2..3`: `ip_family` (`u8`: `4` = IPv4, `6` = IPv6)
/// - `3..4`: `direction` (`u8`: `0` = Ingress, `1` = Egress)
/// - `4..5`: `tcp_flags` (`u8`: FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10, URG=0x20)
/// - `5..6`: `truncated` (`u8`: `1` if `orig_payload_len > MAX_PAYLOAD_BYTES`, else `0`)
/// - `6..8`: `reserved` (`u16`: `0`)
/// - `8..12`: `ifindex` (`u32`: kernel interface index)
/// - `12..14`: `src_port` (`u16`: host byte order)
/// - `14..16`: `dst_port` (`u16`: host byte order)
/// - `16..20`: `payload_len` (`u32`: captured bytes `<= 2048`)
/// - `20..24`: `orig_payload_len` (`u32`: original TCP payload length before truncation)
/// - `24..32`: `timestamp_ns` (`u64`: monotonic `bpf_ktime_get_ns()`)
/// - `32..36`: `tcp_seq` (`u32`: host byte order TCP sequence number)
/// - `36..40`: `reserved2` (`u32`: `0`)
/// - `40..56`: `src_ip` (`[u8; 16]`: IPv4 in `0..4` network order, IPv6 in `0..16`)
/// - `56..72`: `dst_ip` (`[u8; 16]`: IPv4 in `0..4` network order, IPv6 in `0..16`)
/// - `72..2120`: `payload` (`[u8; 2048]`: raw TCP payload bytes)
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SensorPacketEvent {
    pub version: u16,
    pub ip_family: u8,
    pub direction: u8,
    pub tcp_flags: u8,
    pub truncated: u8,
    pub reserved: u16,
    pub ifindex: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload_len: u32,
    pub orig_payload_len: u32,
    pub timestamp_ns: u64,
    pub tcp_seq: u32,
    pub reserved2: u32,
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub payload: [u8; MAX_PAYLOAD_BYTES],
}

const _: () = assert!(core::mem::size_of::<SensorPacketEvent>() == SENSOR_EVENT_SIZE);

impl SensorPacketEvent {
    pub const fn zeroed() -> Self {
        Self {
            version: EVENT_ABI_VERSION,
            ip_family: 0,
            direction: 0,
            tcp_flags: 0,
            truncated: 0,
            reserved: 0,
            ifindex: 0,
            src_port: 0,
            dst_port: 0,
            payload_len: 0,
            orig_payload_len: 0,
            timestamp_ns: 0,
            tcp_seq: 0,
            reserved2: 0,
            src_ip: [0u8; 16],
            dst_ip: [0u8; 16],
            payload: [0u8; MAX_PAYLOAD_BYTES],
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.version != EVENT_ABI_VERSION {
            return Err("Unsupported sensor event ABI version");
        }
        if self.ip_family != IP_FAMILY_V4 && self.ip_family != IP_FAMILY_V6 {
            return Err("Invalid ip_family in sensor event");
        }
        if self.direction != DIR_INGRESS && self.direction != DIR_EGRESS {
            return Err("Invalid traffic direction in sensor event");
        }
        let plen = self.payload_len as usize;
        if plen > MAX_PAYLOAD_BYTES {
            return Err("payload_len exceeds MAX_PAYLOAD_BYTES");
        }
        if self.orig_payload_len < self.payload_len {
            return Err("orig_payload_len smaller than captured payload_len");
        }
        if self.orig_payload_len as usize > MAX_PAYLOAD_BYTES && self.truncated != 1 {
            return Err("Truncated flag missing when orig_payload_len exceeds MAX_PAYLOAD_BYTES");
        }
        Ok(())
    }

    pub fn payload_slice(&self) -> &[u8] {
        let len = (self.payload_len as usize).min(MAX_PAYLOAD_BYTES);
        &self.payload[..len]
    }
}

/// IPv4 blocklist map key (network byte order).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlocklistV4Key {
    pub addr: [u8; 4],
}

/// IPv6 blocklist map key (network byte order).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlocklistV6Key {
    pub addr: [u8; 16],
}

/// Blocklist value stored in eBPF hash maps.
/// `expires_ns == 0` means no TTL expiration; otherwise kernel compares `bpf_ktime_get_ns() < expires_ns`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlocklistEntry {
    pub expires_ns: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_layout_and_validation() {
        assert_eq!(core::mem::size_of::<SensorPacketEvent>(), SENSOR_EVENT_SIZE);
        assert_eq!(core::mem::size_of::<BlocklistV4Key>(), 4);
        assert_eq!(core::mem::size_of::<BlocklistV6Key>(), 16);
        assert_eq!(core::mem::size_of::<BlocklistEntry>(), 8);

        let mut ev = SensorPacketEvent::zeroed();
        ev.ip_family = IP_FAMILY_V4;
        ev.direction = DIR_INGRESS;
        ev.payload_len = 5;
        ev.orig_payload_len = 5;
        ev.payload[..5].copy_from_slice(b"hello");
        assert!(ev.validate().is_ok());
        assert_eq!(ev.payload_slice(), b"hello");

        ev.version = 99;
        assert!(ev.validate().is_err());
    }
}
