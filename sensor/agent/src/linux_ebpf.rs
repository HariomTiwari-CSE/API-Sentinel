use crate::adapter::{decode_event_bytes, event_to_fragment, SensorHealthCounters};
use crate::blocklist::{BlocklistManager, ParsedBlocklistKey};
use api_sentinel_sensor_common::{
    BlocklistEntry, BlocklistV4Key, BlocklistV6Key, STAT_BLOCKED_PACKETS, STAT_PACKETS_SEEN,
    STAT_RINGBUF_DROPS, STAT_TRUNCATED_EVENTS,
};
use aya::maps::{Array, HashMap as AyaHashMap, RingBuf};
use aya::programs::{tc, SchedClassifier, TcAttachType, Xdp, XdpFlags};
use aya::Ebpf;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn run_linux_ebpf(
    iface: &str,
    ebpf_obj_path: &Path,
    attach_xdp: bool,
    initial_block_ips: &[String],
) -> Result<SensorHealthCounters, String> {
    let mut counters = SensorHealthCounters::default();
    let mut bpf = Ebpf::load_file(ebpf_obj_path).map_err(|e| {
        counters.loader_errors += 1;
        format!("Failed loading eBPF ELF '{}': {}", ebpf_obj_path.display(), e)
    })?;

    // Ensure clsact qdisc exists before attaching TC classifiers.
    let _ = tc::qdisc_add_clsact(iface);

    let ingress_prog: &mut SchedClassifier = bpf
        .program_mut("tc_ingress")
        .ok_or_else(|| "Missing 'tc_ingress' program in eBPF ELF".to_string())?
        .try_into()
        .map_err(|e| format!("Invalid tc_ingress program type: {}", e))?;
    ingress_prog
        .load()
        .map_err(|e| format!("Failed loading tc_ingress: {}", e))?;
    ingress_prog
        .attach(iface, TcAttachType::Ingress)
        .map_err(|e| format!("Failed attaching tc_ingress to {}: {}", iface, e))?;

    let egress_prog: &mut SchedClassifier = bpf
        .program_mut("tc_egress")
        .ok_or_else(|| "Missing 'tc_egress' program in eBPF ELF".to_string())?
        .try_into()
        .map_err(|e| format!("Invalid tc_egress program type: {}", e))?;
    egress_prog
        .load()
        .map_err(|e| format!("Failed loading tc_egress: {}", e))?;
    egress_prog
        .attach(iface, TcAttachType::Egress)
        .map_err(|e| format!("Failed attaching tc_egress to {}: {}", iface, e))?;

    if attach_xdp {
        let xdp_prog: &mut Xdp = bpf
            .program_mut("xdp_blocklist")
            .ok_or_else(|| "Missing 'xdp_blocklist' program in eBPF ELF".to_string())?
            .try_into()
            .map_err(|e| format!("Invalid xdp_blocklist program type: {}", e))?;
        xdp_prog
            .load()
            .map_err(|e| format!("Failed loading xdp_blocklist: {}", e))?;
        xdp_prog
            .attach(iface, XdpFlags::default())
            .map_err(|e| format!("Failed attaching xdp_blocklist to {}: {}", iface, e))?;
    }

    let mut block_mgr = BlocklistManager::new(true);
    {
        let mut map_v4: AyaHashMap<_, BlocklistV4Key, BlocklistEntry> =
            AyaHashMap::try_from(bpf.map_mut("BLOCKLIST_V4").ok_or("Missing BLOCKLIST_V4 map")?)
                .map_err(|e| format!("BLOCKLIST_V4 map error: {}", e))?;
        let mut map_v6: AyaHashMap<_, BlocklistV6Key, BlocklistEntry> =
            AyaHashMap::try_from(bpf.map_mut("BLOCKLIST_V6").ok_or("Missing BLOCKLIST_V6 map")?)
                .map_err(|e| format!("BLOCKLIST_V6 map error: {}", e))?;

        for ip in initial_block_ips {
            if let Ok(parsed) = block_mgr.apply_directive(ip, 0, 0) {
                match parsed {
                    ParsedBlocklistKey::V4(k) => {
                        map_v4
                            .insert(k, BlocklistEntry { expires_ns: 0 }, 0)
                            .map_err(|e| {
                                format!("Failed to add IPv4 blocklist key '{}': {}", ip, e)
                            })?;
                    }
                    ParsedBlocklistKey::V6(k) => {
                        map_v6
                            .insert(k, BlocklistEntry { expires_ns: 0 }, 0)
                            .map_err(|e| {
                                format!("Failed to add IPv6 blocklist key '{}': {}", ip, e)
                            })?;
                    }
                }
                counters.blocklist_updates += 1;
            }
        }
    }

    let running = Arc::new(AtomicBool::new(true));
    let mut ring_buf = RingBuf::try_from(bpf.map_mut("EVENTS").ok_or("Missing EVENTS map")?)
        .map_err(|e| format!("EVENTS RingBuf error: {}", e))?;

    let boot_epoch_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);

    eprintln!(
        "[sensor linux-ebpf] Attached TC hooks on '{}' (xdp={}, blocklist_status={})",
        iface,
        attach_xdp,
        block_mgr.enforcement_status()
    );

    while running.load(Ordering::Relaxed) {
        let mut drained = false;
        while let Some(item) = ring_buf.next() {
            drained = true;
            match decode_event_bytes(&item) {
                Ok(ev) => match event_to_fragment(&ev, boot_epoch_secs) {
                    Ok(frag) => {
                        counters.payload_events += 1;
                        println!("{}", frag.to_parser_jsonl());
                    }
                    Err(_) => counters.parse_errors += 1,
                },
                Err(_) => counters.parse_errors += 1,
            }
        }
        if !drained {
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    if let Ok(stats_arr) = Array::<_, u64>::try_from(bpf.map("STATS").ok_or("Missing STATS")?) {
        counters.packets_seen = stats_arr.get(&STAT_PACKETS_SEEN, 0).unwrap_or(0);
        counters.ringbuf_drops = stats_arr.get(&STAT_RINGBUF_DROPS, 0).unwrap_or(0);
        counters.truncations = stats_arr.get(&STAT_TRUNCATED_EVENTS, 0).unwrap_or(0);
        counters.blocked_packets = stats_arr.get(&STAT_BLOCKED_PACKETS, 0).unwrap_or(0);
    }

    Ok(counters)
}
