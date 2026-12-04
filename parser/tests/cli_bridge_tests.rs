//! Integration tests for the `sentinel-parser` stdin/stdout JSONL CLI binary.

use api_sentinel_parser::Record;
use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn cli_binary_processes_fragmented_jsonl_to_record_and_isolates_stderr() {
    let bin = env!("CARGO_BIN_EXE_sentinel-parser");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sentinel-parser binary");

    {
        let stdin = child.stdin.as_mut().expect("open stdin");
        let lines = concat!(
            "{not_valid_json}\n",
            "{\"connection_id\":\"10.0.0.5:45000->10.0.0.1:8080\",\"ts\":200.0,\"direction\":\"ingress\",\"payload\":\"POST /api/orders HTTP/1.1\\r\\nHost: api.local\\r\\n\"}\n",
            "{\"connection_id\":\"10.0.0.5:45000->10.0.0.1:8080\",\"ts\":200.002,\"direction\":\"ingress\",\"payload\":\"Content-Length: 10\\r\\n\\r\\n{\\\"x\\\":123}\"}\n",
            "{\"connection_id\":\"10.0.0.5:45000->10.0.0.1:8080\",\"ts\":200.015,\"direction\":\"egress\",\"payload\":\"HTTP/1.1 201 Created\\r\\nContent-Length: 11\\r\\n\\r\\n{\\\"id\\\":999}\"}\n"
        );
        stdin.write_all(lines.as_bytes()).expect("write stdin");
    }

    let output = child.wait_with_output().expect("wait for EOF exit");
    assert!(output.status.success());

    let stdout_text = String::from_utf8(output.stdout).expect("utf8 stdout");
    let out_lines: Vec<&str> = stdout_text.lines().collect();
    assert_eq!(out_lines.len(), 1);

    let record = Record::from_json(out_lines[0]).expect("valid Record JSON on stdout");
    assert_eq!(record.method, "POST");
    assert_eq!(record.path, "/api/orders");
    assert_eq!(record.status, 201);

    let stderr_text = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(stderr_text.contains("invalid RawFragment JSON"));
    assert!(stderr_text.contains("EOF:"));
}
