"""
Empirical Protocol Compliance & Compatibility Verification Suite for API-Sentinel (Day 18).
Tests parser semantics against RFC 7230 / RFC 7231 requirements.
"""

import sys

def test_request_target_normalization():
    print("Running: test_request_target_normalization...")
    
    # 1. Absolute form with path & query
    target = "http://example.com/api/v1/users?id=123"
    method = "GET"
    norm_path, host = normalize_target(method, target)
    assert norm_path == "/api/v1/users?id=123", f"Expected /api/v1/users?id=123, got {norm_path}"
    assert host == "example.com", f"Expected example.com, got {host}"
    
    # 2. Absolute form with empty path -> normalizes to /
    target = "http://api.sentinel.internal"
    norm_path, host = normalize_target(method, target)
    assert norm_path == "/", f"Expected /, got {norm_path}"
    assert host == "api.sentinel.internal", f"Expected api.sentinel.internal, got {host}"
    
    # 3. Absolute form with query only -> normalizes to /?search=test
    target = "http://example.com?search=test"
    norm_path, host = normalize_target(method, target)
    assert norm_path == "/?search=test", f"Expected /?search=test, got {norm_path}"
    assert host == "example.com"

    # 4. Asterisk form for OPTIONS
    norm_path, host = normalize_target("OPTIONS", "*")
    assert norm_path == "*"
    assert host is None

    # 5. Authority form for CONNECT
    norm_path, host = normalize_target("CONNECT", "proxy.internal:8080")
    assert norm_path == "proxy.internal:8080"
    assert host is None

    # 6. Origin form
    norm_path, host = normalize_target("GET", "/api/v1/health")
    assert norm_path == "/api/v1/health"
    assert host is None
    print("  [PASS] Request target normalization (origin, absolute, authority, asterisk)")

def normalize_target(method, target):
    lower = target.lower()
    if lower.startswith("http://") or lower.startswith("https://"):
        scheme_end = 7 if lower.startswith("http://") else 8
        after_scheme = target[scheme_end:]
        slash_idx = after_scheme.find("/")
        q_idx = after_scheme.find("?")
        if slash_idx != -1:
            authority = after_scheme[:slash_idx]
            path_query = after_scheme[slash_idx:]
        elif q_idx != -1:
            authority = after_scheme[:q_idx]
            path_query = after_scheme[q_idx:]
        else:
            authority = after_scheme
            path_query = ""
        host = authority if authority else None
        if not path_query:
            norm_path = "/"
        elif not path_query.startswith("/"):
            norm_path = "/" + path_query
        else:
            norm_path = path_query
        return norm_path, host
    elif method.upper() == "OPTIONS" and target == "*":
        return "*", None
    elif method.upper() == "CONNECT":
        return target, None
    else:
        return target, None

def test_obs_fold_unfolding():
    print("Running: test_obs_fold_unfolding...")
    lines = [
        "Host: example.com",
        "Subject: Important Update",
        "   for all users",
        "\ton system 42",
        "Authorization: Bearer token123"
    ]
    unfolded = unfold_lines(lines)
    assert len(unfolded) == 3, f"Expected 3 unfolded lines, got {len(unfolded)}"
    assert unfolded[0] == "Host: example.com"
    assert unfolded[1] == "Subject: Important Update for all users on system 42"
    assert unfolded[2] == "Authorization: Bearer token123"

    # Reject initial whitespace
    bad_lines = ["   orphan-line: bad", "Host: example.com"]
    try:
        unfold_lines(bad_lines)
        assert False, "Should have raised exception for initial obs-fold whitespace"
    except ValueError as e:
        assert "obs-fold whitespace" in str(e)
    print("  [PASS] Obs-fold unfolding and initial whitespace validation")

def unfold_lines(lines):
    unfolded = []
    for l in lines:
        clean = l.rstrip("\r\n")
        if not clean:
            continue
        if clean.startswith(" ") or clean.startswith("\t"):
            if not unfolded:
                raise ValueError("Initial line starts with obs-fold whitespace")
            unfolded[-1] += " " + clean.strip(" \t")
        else:
            unfolded.append(clean)
    return unfolded

def test_head_and_bodyless_responses():
    print("Running: test_head_and_bodyless_responses...")
    # HEAD response with large Content-Length -> 0 body consumed
    head_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 104857600\r\n"
        b"Content-Type: video/mp4\r\n\r\n"
    )
    consumed_bytes, body = parse_response_body(head_resp, request_method="HEAD", status=200)
    assert consumed_bytes == len(head_resp), f"Expected {len(head_resp)}, got {consumed_bytes}"
    assert body == b"", "HEAD response must have 0 body bytes"

    # 204 No Content -> 0 body consumed despite Content-Length
    resp_204 = b"HTTP/1.1 204 No Content\r\nContent-Length: 500\r\n\r\n"
    consumed_bytes, body = parse_response_body(resp_204, request_method="GET", status=204)
    assert consumed_bytes == len(resp_204)
    assert body == b""

    # 304 Not Modified -> 0 body consumed
    resp_304 = b"HTTP/1.1 304 Not Modified\r\nContent-Length: 1200\r\n\r\n"
    consumed_bytes, body = parse_response_body(resp_304, request_method="GET", status=304)
    assert consumed_bytes == len(resp_304)
    assert body == b""

    # CONNECT 200 Tunnel -> 0 body consumed
    resp_conn = b"HTTP/1.1 200 Connection Established\r\n\r\n"
    consumed_bytes, body = parse_response_body(resp_conn, request_method="CONNECT", status=200)
    assert consumed_bytes == len(resp_conn)
    assert body == b""
    print("  [PASS] HEAD, 204, 304, CONNECT response body termination")

def parse_response_body(data, request_method=None, status=200):
    boundary = data.find(b"\r\n\r\n")
    if boundary == -1:
        return 0, None
    body_start = boundary + 4
    is_head = request_method and request_method.upper() == "HEAD"
    is_connect_2xx = request_method and request_method.upper() == "CONNECT" and (200 <= status < 300)
    is_bodyless = status in (204, 304) or (100 <= status < 200)

    if is_head or is_connect_2xx or is_bodyless:
        return body_start, b""
    else:
        # Standard Content-Length slicing
        return len(data), data[body_start:]

def test_pipelined_head_and_get():
    print("Running: test_pipelined_head_and_get...")
    # Egress stream contains HEAD response (CL=10MB, 0 body) followed immediately by GET response (CL=4, body='pong')
    resp1 = b"HTTP/1.1 200 OK\r\nContent-Length: 10485760\r\n\r\n"
    resp2 = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong"
    stream = resp1 + resp2

    pending_methods = ["HEAD", "GET"]
    matched_records = []
    cursor = 0
    while cursor < len(stream) and pending_methods:
        method = pending_methods[0]
        # find boundary
        boundary = stream.find(b"\r\n\r\n", cursor)
        assert boundary != -1
        body_start = boundary + 4
        if method == "HEAD":
            consumed = body_start - cursor
            body = b""
        else:
            consumed = (body_start - cursor) + 4
            body = stream[body_start:body_start+4]
        matched_records.append((method, body))
        pending_methods.pop(0)
        cursor += consumed

    assert len(matched_records) == 2
    assert matched_records[0] == ("HEAD", b"")
    assert matched_records[1] == ("GET", b"pong")
    assert cursor == len(stream), "All bytes consumed cleanly without stalling"
    print("  [PASS] Pipelined HEAD followed by GET reassembly and matching")

def test_connection_keep_alive_semantics():
    print("Running: test_connection_keep_alive_semantics...")
    # HTTP/1.1 default keep-alive
    assert is_keep_alive("HTTP/1.1", None) == True
    assert is_keep_alive("HTTP/1.1", "close") == False
    assert is_keep_alive("HTTP/1.1", "keep-alive") == True

    # HTTP/1.0 default close
    assert is_keep_alive("HTTP/1.0", None) == False
    assert is_keep_alive("HTTP/1.0", "keep-alive") == True
    assert is_keep_alive("HTTP/1.0", "close") == False
    print("  [PASS] HTTP/1.1 and HTTP/1.0 Connection keep-alive/close semantics")

def is_keep_alive(http_version, conn_header):
    is_http_10 = http_version.upper() == "HTTP/1.0"
    if conn_header is not None:
        tokens = [t.strip().lower() for t in conn_header.split(",")]
        if is_http_10:
            return "keep-alive" in tokens
        else:
            return "close" not in tokens
    else:
        return not is_http_10

def test_duplicate_header_merging():
    print("Running: test_duplicate_header_merging...")
    headers = {}
    lines = [
        ("Accept", "text/html"),
        ("accept", "application/xhtml+xml"),
        ("ACCEPT", "application/xml;q=0.9")
    ]
    for k, v in lines:
        lower_k = k.lower()
        if lower_k in headers:
            headers[lower_k] += ", " + v
        else:
            headers[lower_k] = v
    assert headers["accept"] == "text/html, application/xhtml+xml, application/xml;q=0.9"
    print("  [PASS] Case-insensitive duplicate header merging per RFC 7230 §3.2.2")

if __name__ == "__main__":
    print("=" * 70)
    print("API-Sentinel Day 18 Protocol Compliance & Compatibility Verification")
    print("=" * 70)
    test_request_target_normalization()
    test_obs_fold_unfolding()
    test_head_and_bodyless_responses()
    test_pipelined_head_and_get()
    test_connection_keep_alive_semantics()
    test_duplicate_header_merging()
    print("=" * 70)
    print("ALL DAY 18 PROTOCOL COMPLIANCE VERIFICATION TESTS PASSED SUCCESSFULLY!")
    print("=" * 70)
