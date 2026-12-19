mod adapter;
mod blocklist;
#[cfg(target_os = "linux")]
mod linux_ebpf;
mod replay;

use std::path::PathBuf;
use std::process;

fn print_usage() {
    eprintln!(
        "api-sentinel-sensor-agent\n\
         USAGE:\n\
           --mode replay --input <events.bin> [--output <fragments.jsonl>] [--blocklist-ips <file>]\n\
           --mode linux-ebpf --iface <eth0> --ebpf-obj <path> [--xdp] [--blocklist-ips <file>]"
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut mode = String::new();
    let mut iface = String::from("lo");
    let mut ebpf_obj: Option<PathBuf> = None;
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut blocklist_file: Option<PathBuf> = None;
    let mut attach_xdp = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" if i + 1 < args.len() => {
                mode = args[i + 1].clone();
                i += 2;
            }
            "--iface" if i + 1 < args.len() => {
                iface = args[i + 1].clone();
                i += 2;
            }
            "--ebpf-obj" if i + 1 < args.len() => {
                ebpf_obj = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--input" if i + 1 < args.len() => {
                input = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--output" if i + 1 < args.len() => {
                output = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--blocklist-ips" if i + 1 < args.len() => {
                blocklist_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--xdp" => {
                attach_xdp = true;
                i += 1;
            }
            "--help" | "-h" => {
                print_usage();
                return;
            }
            other => {
                eprintln!("Unknown argument: {}", other);
                print_usage();
                process::exit(2);
            }
        }
    }

    let block_ips = match blocklist_file {
        Some(ref path) => match replay::load_ip_lines(path) {
            Ok(list) => list,
            Err(err) => {
                eprintln!("{}", err);
                process::exit(1);
            }
        },
        None => Vec::new(),
    };

    match mode.as_str() {
        "replay" => {
            let Some(in_path) = input else {
                eprintln!("--input <events.bin> is required for --mode replay");
                process::exit(2);
            };
            match replay::run_binary_replay(&in_path, output.as_deref(), 1_731_312_000.0, &block_ips)
            {
                Ok(counters) => eprintln!("Health summary: {}", counters.to_json()),
                Err(err) => {
                    eprintln!("Replay error: {}", err);
                    process::exit(1);
                }
            }
        }
        "linux-ebpf" => {
            #[cfg(target_os = "linux")]
            {
                let Some(obj) = ebpf_obj else {
                    eprintln!("--ebpf-obj <path> is required for --mode linux-ebpf");
                    process::exit(2);
                };
                match linux_ebpf::run_linux_ebpf(&iface, &obj, attach_xdp, &block_ips) {
                    Ok(counters) => eprintln!("Health summary: {}", counters.to_json()),
                    Err(err) => {
                        eprintln!("eBPF error: {}", err);
                        process::exit(1);
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (iface, ebpf_obj, attach_xdp, block_ips);
                eprintln!(
                    "Error: Native Linux eBPF execution is NOT supported on this host OS ({}). Use '--mode replay' for Windows mock/replay testing or run on Linux/WSL2.",
                    std::env::consts::OS
                );
                process::exit(1);
            }
        }
        _ => {
            print_usage();
            process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::adapter::{decode_event_bytes, event_to_fragment};
    use super::blocklist::{
        parse_blocklist_ip, parse_blocklist_jsonl_line, BlocklistManager, ParsedBlocklistKey,
    };
    use api_sentinel_sensor_common::{
        DIR_EGRESS, DIR_INGRESS, EVENT_ABI_VERSION, IP_FAMILY_V4, IP_FAMILY_V6, MAX_PAYLOAD_BYTES,
        SENSOR_EVENT_SIZE,
    };

    fn make_raw_event_bytes(
        ip_family: u8,
        direction: u8,
        src_ip: [u8; 16],
        dst_ip: [u8; 16],
        src_port: u16,
        dst_port: u16,
        tcp_seq: u32,
        tcp_flags: u8,
        orig_len: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut buf = vec![0u8; SENSOR_EVENT_SIZE];
        let copy_len = payload.len().min(MAX_PAYLOAD_BYTES);
        let truncated: u8 = if orig_len as usize > MAX_PAYLOAD_BYTES { 1 } else { 0 };
        buf[0..2].copy_from_slice(&EVENT_ABI_VERSION.to_le_bytes());
        buf[2] = ip_family;
        buf[3] = direction;
        buf[4] = tcp_flags;
        buf[5] = truncated;
        buf[8..12].copy_from_slice(&3u32.to_le_bytes());
        buf[12..14].copy_from_slice(&src_port.to_le_bytes());
        buf[14..16].copy_from_slice(&dst_port.to_le_bytes());
        buf[16..20].copy_from_slice(&(copy_len as u32).to_le_bytes());
        buf[20..24].copy_from_slice(&orig_len.to_le_bytes());
        buf[24..32].copy_from_slice(&500_000_000u64.to_le_bytes());
        buf[32..36].copy_from_slice(&tcp_seq.to_le_bytes());
        buf[40..56].copy_from_slice(&src_ip);
        buf[56..72].copy_from_slice(&dst_ip);
        buf[72..72 + copy_len].copy_from_slice(&payload[..copy_len]);
        buf
    }

    #[test]
    fn decodes_ipv4_and_ipv6_and_formats_parser_jsonl() {
        let mut src = [0u8; 16];
        src[..4].copy_from_slice(&[10, 0, 0, 5]);
        let mut dst = [0u8; 16];
        dst[..4].copy_from_slice(&[10, 0, 0, 1]);
        let raw = make_raw_event_bytes(
            IP_FAMILY_V4,
            DIR_INGRESS,
            src,
            dst,
            45000,
            8080,
            123456,
            0x18,
            34,
            b"GET /api/orders/1 HTTP/1.1\r\n\r\n",
        );
        let ev = decode_event_bytes(&raw).expect("valid v4 event");
        let frag = event_to_fragment(&ev, 1_731_312_000.0).expect("converted fragment");
        assert_eq!(frag.connection_id, "10.0.0.5:45000->10.0.0.1:8080");
        assert_eq!(frag.direction, "ingress");
        assert_eq!(frag.tcp_seq, 123456);
        assert_eq!(frag.tcp_flags, 0x18);
        assert!(!frag.truncated);
        assert!(frag.to_parser_jsonl().contains("\"direction\":\"ingress\""));

        let v6_src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let v6_dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let raw_v6 = make_raw_event_bytes(
            IP_FAMILY_V6,
            DIR_EGRESS,
            v6_src,
            v6_dst,
            8080,
            45000,
            99,
            0x18,
            3,
            &[0xff, 0x00, 0xfe],
        );
        let ev6 = decode_event_bytes(&raw_v6).expect("valid v6 event");
        let frag6 = event_to_fragment(&ev6, 100.0).expect("v6 fragment");
        assert_eq!(frag6.connection_id, "2001:db8::1:8080->2001:db8::2:45000");
        assert!(frag6.to_parser_jsonl().contains("\"payload\":[255,0,254]"));
    }

    #[test]
    fn rejects_malformed_and_tracks_truncation() {
        assert!(decode_event_bytes(&[0u8; 100]).is_err());

        let mut src = [0u8; 16];
        src[..4].copy_from_slice(&[127, 0, 0, 1]);
        let oversized = vec![b'A'; MAX_PAYLOAD_BYTES];
        let raw = make_raw_event_bytes(
            IP_FAMILY_V4,
            DIR_INGRESS,
            src,
            src,
            1234,
            80,
            1,
            0x18,
            4096,
            &oversized,
        );
        let ev = decode_event_bytes(&raw).expect("valid truncated event");
        assert_eq!(ev.truncated, 1);
        assert_eq!(ev.orig_payload_len, 4096);
        assert_eq!(ev.payload_slice().len(), MAX_PAYLOAD_BYTES);
    }

    #[test]
    fn blocklist_handles_v4_v6_and_rejects_non_ips() {
        assert!(matches!(
            parse_blocklist_ip("10.0.0.77"),
            Ok(ParsedBlocklistKey::V4(_))
        ));
        assert!(matches!(
            parse_blocklist_ip("2001:db8::7"),
            Ok(ParsedBlocklistKey::V6(_))
        ));
        assert!(parse_blocklist_ip("user_101").is_err());

        let mut mgr = BlocklistManager::new(false);
        assert_eq!(mgr.enforcement_status(), "dry_run_not_enforced");
        assert!(mgr.apply_directive("10.0.0.77", 60, 100).is_ok());
        assert!(mgr.apply_directive("bad-ip", 60, 100).is_err());
        assert_eq!(mgr.rejected_keys, 1);
        assert_eq!(mgr.total_entries(), 1);

        let dir = parse_blocklist_jsonl_line(
            r#"{"ts": 1731312042.4, "key": "10.0.0.77", "reason": "BOLA:enum", "ttl_s": 300}"#,
        )
        .expect("valid blocklist jsonl");
        assert_eq!(dir.key, "10.0.0.77");
        assert_eq!(dir.ttl_s, 300);
        assert_eq!(dir.reason, "BOLA:enum");
    }
}
