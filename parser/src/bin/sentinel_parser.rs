//! JSONL stdin/stdout CLI bridge for `api-sentinel-parser`.
//!
//! Reads one `RawFragment` JSON object per line from stdin, runs stateful TCP
//! reassembly via `StreamReassembler`, and emits one normalized `Record` JSON
//! object per line to stdout. All diagnostics and error messages go strictly
//! to stderr so stdout remains clean JSONL.

use api_sentinel_parser::{HttpParser, ParserLimits, RawFragment, StreamReassembler};
use std::io::{self, BufRead, BufWriter, Write};
use std::process;

#[derive(Debug, Default, PartialEq, Eq)]
struct CliStats {
    lines_read: usize,
    fragments_processed: usize,
    records_emitted: usize,
    json_errors: usize,
}

fn process_jsonl_stream<R: BufRead, W: Write, E: Write>(
    reassembler: &mut StreamReassembler,
    mut reader: R,
    mut writer: W,
    mut err_writer: E,
) -> io::Result<CliStats> {
    let mut stats = CliStats::default();
    let mut line = String::new();
    let mut last_diag_count = 0usize;

    loop {
        line.clear();
        let bytes_read = reader.read_line(&mut line)?;
        if bytes_read == 0 {
            break; // Clean EOF
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        stats.lines_read += 1;

        let fragment: RawFragment = match serde_json::from_str(trimmed) {
            Ok(frag) => frag,
            Err(err) => {
                stats.json_errors += 1;
                let _ = writeln!(
                    err_writer,
                    "[sentinel-parser] invalid RawFragment JSON on line {}: {}",
                    stats.lines_read, err
                );
                continue;
            }
        };

        if fragment.connection_id.trim().is_empty() || !fragment.ts.is_finite() {
            stats.json_errors += 1;
            let _ = writeln!(
                err_writer,
                "[sentinel-parser] invalid fragment metadata on line {}",
                stats.lines_read
            );
            continue;
        }

        stats.fragments_processed += 1;
        let records = reassembler.feed_fragment(&fragment);

        for rec in records {
            if let Ok(json_line) = rec.to_json() {
                writeln!(writer, "{}", json_line)?;
                stats.records_emitted += 1;
            }
        }
        writer.flush()?;

        let all_diags = reassembler.diagnostics();
        if all_diags.len() > last_diag_count {
            for diag in &all_diags[last_diag_count..] {
                let _ = writeln!(
                    err_writer,
                    "[sentinel-parser] {:?} ({}): {}",
                    diag.kind, diag.connection_id, diag.message
                );
            }
            last_diag_count = all_diags.len();
        }
    }

    writer.flush()?;
    err_writer.flush()?;
    Ok(stats)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        eprintln!(
            "sentinel-parser: reads RawFragment JSONL from stdin and writes Record JSONL to stdout"
        );
        return;
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    let stderr = io::stderr();

    let mut reassembler =
        StreamReassembler::with_config(60.0, ParserLimits::default()).with_max_connections(10_000);

    let res = process_jsonl_stream(
        &mut reassembler,
        stdin.lock(),
        BufWriter::new(stdout.lock()),
        stderr.lock(),
    );

    match res {
        Ok(stats) => {
            eprintln!(
                "[sentinel-parser] EOF: lines={} fragments={} records={} json_errors={} parser_errors={}",
                stats.lines_read,
                stats.fragments_processed,
                stats.records_emitted,
                stats.json_errors,
                reassembler.total_errors()
            );
        }
        Err(err) => {
            eprintln!("[sentinel-parser] fatal I/O error: {}", err);
            process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn cli_stream_handles_valid_fragments_malformed_json_and_eof() {
        let input = concat!(
            "\n",
            "{bad json line\n",
            "{\"connection_id\":\"10.0.0.5:45000->10.0.0.1:8080\",\"ts\":100.0,\"direction\":\"ingress\",\"payload\":\"GET /api/orders/1002 \"}\n",
            "{\"connection_id\":\"10.0.0.5:45000->10.0.0.1:8080\",\"ts\":100.005,\"direction\":\"ingress\",\"payload\":\"HTTP/1.1\\r\\nHost: api.local\\r\\n\\r\\n\"}\n",
            "{\"connection_id\":\"\",\"ts\":100.008,\"direction\":\"ingress\",\"payload\":\"bad\"}\n",
            "{\"connection_id\":\"10.0.0.5:45000->10.0.0.1:8080\",\"ts\":100.020,\"direction\":\"egress\",\"payload\":\"HTTP/1.1 200 OK\\r\\nContent-Length: 11\\r\\n\\r\\n{\\\"id\\\":1002}\"}\n"
        );

        let mut reassembler = StreamReassembler::new();
        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();

        let stats = process_jsonl_stream(
            &mut reassembler,
            Cursor::new(input.as_bytes()),
            &mut stdout_buf,
            &mut stderr_buf,
        )
        .expect("stream processing succeeds");

        assert_eq!(stats.lines_read, 5);
        assert_eq!(stats.fragments_processed, 3);
        assert_eq!(stats.json_errors, 2);
        assert_eq!(stats.records_emitted, 1);

        let out_str = String::from_utf8(stdout_buf).expect("valid utf8 stdout");
        let lines: Vec<&str> = out_str.lines().collect();
        assert_eq!(lines.len(), 1);
        let rec: api_sentinel_parser::Record =
            serde_json::from_str(lines[0]).expect("valid Record JSON on stdout");
        assert_eq!(rec.method, "GET");
        assert_eq!(rec.path, "/api/orders/1002");
        assert_eq!(rec.status, 200);

        let err_str = String::from_utf8(stderr_buf).expect("valid utf8 stderr");
        assert!(err_str.contains("invalid RawFragment JSON"));
        assert!(err_str.contains("invalid fragment metadata"));
    }
}
