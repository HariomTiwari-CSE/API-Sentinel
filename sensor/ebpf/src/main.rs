#![no_std]
#![no_main]

mod headers;

use api_sentinel_sensor_common::{
    BlocklistEntry, BlocklistV4Key, BlocklistV6Key, SensorPacketEvent, BLOCKLIST_MAX_ENTRIES,
    DIR_EGRESS, DIR_INGRESS, EVENT_ABI_VERSION, IP_FAMILY_V4, IP_FAMILY_V6, MAX_PAYLOAD_BYTES,
    STAT_BLOCKED_PACKETS, STAT_COUNT, STAT_EMPTY_TCP_SKIPPED, STAT_NON_TCP_SKIPPED,
    STAT_PACKETS_SEEN, STAT_PAYLOAD_EVENTS, STAT_RINGBUF_DROPS, STAT_TRUNCATED_EVENTS,
};
use aya_ebpf::{
    bindings::{xdp_action, TC_ACT_PIPE, TC_ACT_SHOT},
    helpers::bpf_ktime_get_ns,
    macros::{classifier, map, xdp},
    maps::{Array, HashMap, RingBuf},
    programs::{TcContext, XdpContext},
};
use headers::{
    EthHdr, Ipv4Hdr, Ipv6Hdr, TcpHdr, ETH_HDR_LEN, ETH_P_8021Q, ETH_P_IP, ETH_P_IPV6, IPPROTO_TCP,
    VLAN_TAG_LEN,
};

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(512 * 1024, 0);

#[map]
static BLOCKLIST_V4: HashMap<BlocklistV4Key, BlocklistEntry> =
    HashMap::with_max_entries(BLOCKLIST_MAX_ENTRIES, 0);

#[map]
static BLOCKLIST_V6: HashMap<BlocklistV6Key, BlocklistEntry> =
    HashMap::with_max_entries(BLOCKLIST_MAX_ENTRIES, 0);

#[map]
static STATS: Array<u64> = Array::with_max_entries(STAT_COUNT, 0);

#[inline(always)]
fn inc_stat(idx: u32) {
    if let Some(ptr) = STATS.get_ptr_mut(idx) {
        unsafe {
            *ptr += 1;
        }
    }
}

#[inline(always)]
fn is_blocked_v4(addr: [u8; 4], now_ns: u64) -> bool {
    let key = BlocklistV4Key { addr };
    if let Some(entry) = unsafe { BLOCKLIST_V4.get(&key) } {
        return entry.expires_ns == 0 || now_ns < entry.expires_ns;
    }
    false
}

#[inline(always)]
fn is_blocked_v6(addr: [u8; 16], now_ns: u64) -> bool {
    let key = BlocklistV6Key { addr };
    if let Some(entry) = unsafe { BLOCKLIST_V6.get(&key) } {
        return entry.expires_ns == 0 || now_ns < entry.expires_ns;
    }
    false
}

#[classifier]
pub fn tc_ingress(ctx: TcContext) -> i32 {
    match handle_tc(&ctx, DIR_INGRESS, true) {
        Ok(act) => act,
        Err(_) => TC_ACT_PIPE,
    }
}

#[classifier]
pub fn tc_egress(ctx: TcContext) -> i32 {
    match handle_tc(&ctx, DIR_EGRESS, false) {
        Ok(act) => act,
        Err(_) => TC_ACT_PIPE,
    }
}

#[xdp]
pub fn xdp_blocklist(ctx: XdpContext) -> u32 {
    match handle_xdp(&ctx) {
        Ok(act) => act,
        Err(_) => xdp_action::XDP_PASS,
    }
}

#[inline(always)]
fn handle_xdp(ctx: &XdpContext) -> Result<u32, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    if start + ETH_HDR_LEN > end {
        return Ok(xdp_action::XDP_PASS);
    }

    let eth = unsafe { &*(start as *const EthHdr) };
    let mut eth_proto = u16::from_be(eth.eth_type);
    let mut l3_offset = ETH_HDR_LEN;

    if eth_proto == ETH_P_8021Q {
        if start + ETH_HDR_LEN + VLAN_TAG_LEN > end {
            return Ok(xdp_action::XDP_PASS);
        }
        let inner_proto_ptr = (start + ETH_HDR_LEN + 2) as *const u16;
        eth_proto = u16::from_be(unsafe { *inner_proto_ptr });
        l3_offset += VLAN_TAG_LEN;
    }

    let now_ns = unsafe { bpf_ktime_get_ns() };
    if eth_proto == ETH_P_IP {
        if start + l3_offset + core::mem::size_of::<Ipv4Hdr>() > end {
            return Ok(xdp_action::XDP_PASS);
        }
        let ip = unsafe { &*((start + l3_offset) as *const Ipv4Hdr) };
        if is_blocked_v4(ip.src_addr, now_ns) {
            inc_stat(STAT_BLOCKED_PACKETS);
            return Ok(xdp_action::XDP_DROP);
        }
    } else if eth_proto == ETH_P_IPV6 {
        if start + l3_offset + core::mem::size_of::<Ipv6Hdr>() > end {
            return Ok(xdp_action::XDP_PASS);
        }
        let ip6 = unsafe { &*((start + l3_offset) as *const Ipv6Hdr) };
        if is_blocked_v6(ip6.src_addr, now_ns) {
            inc_stat(STAT_BLOCKED_PACKETS);
            return Ok(xdp_action::XDP_DROP);
        }
    }

    Ok(xdp_action::XDP_PASS)
}

#[inline(always)]
fn handle_tc(ctx: &TcContext, direction: u8, enforce_blocklist: bool) -> Result<i32, ()> {
    inc_stat(STAT_PACKETS_SEEN);

    let eth: EthHdr = ctx.load(0).map_err(|_| ())?;
    let mut eth_proto = u16::from_be(eth.eth_type);
    let mut l3_offset = ETH_HDR_LEN;

    if eth_proto == ETH_P_8021Q {
        let inner_proto: u16 = ctx.load(ETH_HDR_LEN + 2).map_err(|_| ())?;
        eth_proto = u16::from_be(inner_proto);
        l3_offset += VLAN_TAG_LEN;
    }

    let now_ns = unsafe { bpf_ktime_get_ns() };
    let mut ip_family: u8 = 0;
    let mut src_ip = [0u8; 16];
    let mut dst_ip = [0u8; 16];
    let tcp_offset: usize;

    if eth_proto == ETH_P_IP {
        let ip: Ipv4Hdr = ctx.load(l3_offset).map_err(|_| ())?;
        if enforce_blocklist && is_blocked_v4(ip.src_addr, now_ns) {
            inc_stat(STAT_BLOCKED_PACKETS);
            return Ok(TC_ACT_SHOT);
        }
        if ip.proto != IPPROTO_TCP {
            inc_stat(STAT_NON_TCP_SKIPPED);
            return Ok(TC_ACT_PIPE);
        }
        let ihl = (ip.ver_ihl & 0x0f) as usize;
        if ihl < 5 {
            return Ok(TC_ACT_PIPE);
        }
        ip_family = IP_FAMILY_V4;
        src_ip[..4].copy_from_slice(&ip.src_addr);
        dst_ip[..4].copy_from_slice(&ip.dst_addr);
        tcp_offset = l3_offset + (ihl * 4);
    } else if eth_proto == ETH_P_IPV6 {
        let ip6: Ipv6Hdr = ctx.load(l3_offset).map_err(|_| ())?;
        if enforce_blocklist && is_blocked_v6(ip6.src_addr, now_ns) {
            inc_stat(STAT_BLOCKED_PACKETS);
            return Ok(TC_ACT_SHOT);
        }
        if ip6.next_hdr != IPPROTO_TCP {
            inc_stat(STAT_NON_TCP_SKIPPED);
            return Ok(TC_ACT_PIPE);
        }
        ip_family = IP_FAMILY_V6;
        src_ip = ip6.src_addr;
        dst_ip = ip6.dst_addr;
        tcp_offset = l3_offset + core::mem::size_of::<Ipv6Hdr>();
    } else {
        inc_stat(STAT_NON_TCP_SKIPPED);
        return Ok(TC_ACT_PIPE);
    }

    let tcp: TcpHdr = ctx.load(tcp_offset).map_err(|_| ())?;
    let doff = ((tcp.data_off_res >> 4) & 0x0f) as usize;
    if doff < 5 {
        return Ok(TC_ACT_PIPE);
    }

    let payload_offset = tcp_offset + (doff * 4);
    let total_len = ctx.len() as usize;
    if total_len <= payload_offset {
        inc_stat(STAT_EMPTY_TCP_SKIPPED);
        return Ok(TC_ACT_PIPE);
    }

    let orig_len = total_len - payload_offset;
    let copy_len = orig_len.min(MAX_PAYLOAD_BYTES);
    let truncated: u8 = if orig_len > MAX_PAYLOAD_BYTES { 1 } else { 0 };
    if truncated == 1 {
        inc_stat(STAT_TRUNCATED_EVENTS);
    }

    let Some(mut ring_entry) = EVENTS.reserve::<SensorPacketEvent>(0) else {
        inc_stat(STAT_RINGBUF_DROPS);
        return Ok(TC_ACT_PIPE);
    };

    // Write directly into the RingBuf allocation to avoid overflowing the 512B eBPF stack.
    let evt_ptr = ring_entry.as_mut_ptr();
    unsafe {
        (*evt_ptr).version = EVENT_ABI_VERSION;
        (*evt_ptr).ip_family = ip_family;
        (*evt_ptr).direction = direction;
        (*evt_ptr).tcp_flags = tcp.flags;
        (*evt_ptr).truncated = truncated;
        (*evt_ptr).reserved = 0;
        (*evt_ptr).ifindex = (*ctx.skb.skb).ifindex;
        (*evt_ptr).src_port = u16::from_be(tcp.src_port);
        (*evt_ptr).dst_port = u16::from_be(tcp.dst_port);
        (*evt_ptr).payload_len = copy_len as u32;
        (*evt_ptr).orig_payload_len = orig_len as u32;
        (*evt_ptr).timestamp_ns = now_ns;
        (*evt_ptr).tcp_seq = u32::from_be(tcp.seq);
        (*evt_ptr).reserved2 = 0;
        (*evt_ptr).src_ip = src_ip;
        (*evt_ptr).dst_ip = dst_ip;

        if copy_len > 0 && copy_len <= MAX_PAYLOAD_BYTES {
            let payload_buf = &mut (*evt_ptr).payload[..copy_len];
            if ctx.load_bytes(payload_offset, payload_buf).is_err() {
                ring_entry.discard(0);
                inc_stat(STAT_RINGBUF_DROPS);
                return Ok(TC_ACT_PIPE);
            }
        }
    }

    ring_entry.submit(0);
    inc_stat(STAT_PAYLOAD_EVENTS);
    Ok(TC_ACT_PIPE)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
