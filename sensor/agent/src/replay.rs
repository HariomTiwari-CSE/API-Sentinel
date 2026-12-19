use crate::adapter::{decode_event_bytes, event_to_fragment, SensorHealthCounters};
use crate::blocklist::{parse_blocklist_jsonl_line, BlocklistManager};
use api_sentinel_sensor_common::SENSOR_EVENT_SIZE;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;

/// Cross-platform mock/replay mode for Windows and non-privileged development.
///
/// IMPORTANT: Replay mode reads saved binary `SensorPacketEvent` frames from disk and converts
/// them into `RawFragment` JSONL for `parser/`. It does NOT attach Linux eBPF probes and does
/// NOT drop live network packets.
pub fn run_binary_replay(
    input_bin: &Path,
    output_jsonl: Option<&Path>,
    boot_epoch_secs: f64,
    blocklist_ips: &[String],
) -> Result<SensorHealthCounters, String> {
    let mut file = File::open(input_bin)
        .map_err(|e| format!("Failed to open replay binary '{}': {}", input_bin.display(), e))?;

    let mut counters = SensorHealthCounters::default();
    let mut blocklist = BlocklistManager::new(false); // Never claim enforcement in replay mode
    for ip in blocklist_ips {
        if blocklist.apply_directive(ip, 300, 0).is_ok() {
            counters.blocklist_updates += 1;
        }
    }

    let mut out_writer: Box<dyn Write> = match output_jsonl {
        Some(path) => {
            let f = File::create(path)
                .map_err(|e| format!("Failed to create output '{}': {}", path.display(), e))?;
            Box::new(f)
        }
        None => Box::new(std::io::stdout()),
    };

    eprintln!(
        "[sensor replay] Running in MOCK/REPLAY mode (no live eBPF capture, blocklist_status={})",
        blocklist.enforcement_status()
    );

    let mut buf = [0u8; SENSOR_EVENT_SIZE];
    loop {
        match file.read_exact(&mut buf) {
            Ok(()) => {
                counters.packets_seen += 1;
                match decode_event_bytes(&buf) {
                    Ok(ev) => {
                        if ev.truncated == 1 {
                            counters.truncations += 1;
                        }
                        match event_to_fragment(&ev, boot_epoch_secs) {
                            Ok(frag) => {
                                counters.payload_events += 1;
                                writeln!(out_writer, "{}", frag.to_parser_jsonl())
                                    .map_err(|e| format!("Failed writing JSONL output: {}", e))?;
                            }
                            Err(_) => counters.parse_errors += 1,
                        }
                    }
                    Err(_) => counters.parse_errors += 1,
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("Replay read error: {}", e)),
        }
    }

    Ok(counters)
}

/// Read newline-delimited IP entries or `JsonlSink` directive lines from a blocklist file.
pub fn load_ip_lines(path: &Path) -> Result<Vec<String>, String> {
    let f = File::open(path)
        .map_err(|e| format!("Failed to open blocklist file '{}': {}", path.display(), e))?;
    let reader = BufReader::new(f);
    let mut ips = Vec::new();
    for line in reader.lines() {
        if let Ok(text) = line {
            let trimmed = text.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.starts_with('{') {
                if let Ok(dir) = parse_blocklist_jsonl_line(trimmed) {
                    ips.push(dir.key);
                }
            } else {
                ips.push(trimmed.to_string());
            }
        }
    }
    Ok(ips)
}
