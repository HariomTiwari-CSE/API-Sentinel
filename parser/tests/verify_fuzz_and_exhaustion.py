"""
Python Verification Mirror Harness for Day 19: Fuzzing & Resource Exhaustion Hardening.
NOTE: This validates the logic, overflow guards, boundary ordering, and resource bounds
mirrored from the Rust parser implementation, while native `cargo test` execution remains
blocked on this host due to missing MSVC `link.exe`.
"""

import json
import math
import random


def find_header_boundary(buf: bytes):
    crlf_pos = buf.find(b"\r\n\r\n")
    lf_pos = buf.find(b"\n\n")
    candidates = []
    if crlf_pos != -1:
        candidates.append((crlf_pos, crlf_pos + 4))
    if lf_pos != -1:
        candidates.append((lf_pos, lf_pos + 2))
    if not candidates:
        return None
    return min(candidates, key=lambda x: x[0])


def decode_chunked_body_with_limits(payload: bytes, max_line_length=8192, max_header_size=65536, max_chunk_size=10 * 1024 * 1024, max_body_size=10 * 1024 * 1024):
    offset = 0
    body_chunks = bytearray()
    max_wire = max_body_size * 2 + max_header_size

    while offset < len(payload):
        if offset > max_wire:
            return None, 0, False, "Chunked body wire size exceeds maximum allowed limit"

        remaining = payload[offset:]
        crlf = remaining.find(b"\r\n")
        lf = remaining.find(b"\n")
        if crlf != -1 and (lf == -1 or crlf <= lf):
            line_end, delim_len = crlf, 2
        elif lf != -1:
            line_end, delim_len = lf, 1
        else:
            if len(remaining) > max_line_length:
                return None, 0, False, "Chunk size line exceeds maximum allowed length"
            return None, 0, False, None

        size_slice = remaining[:line_end]
        if len(size_slice) > max_line_length:
            return None, 0, False, "Chunk size line exceeds maximum allowed length"
        if b"\r" in size_slice:
            return None, 0, False, "Invalid bare CR in chunk size line"

        try:
            size_str = size_slice.decode("utf-8").strip()
        except UnicodeDecodeError:
            return None, 0, False, "Invalid UTF-8 in chunk size"

        hex_str = size_str.split(";", 1)[0].strip() if ";" in size_str else size_str
        if not hex_str or hex_str[0] in "+-" or hex_str.lower().startswith("0x") or any(c not in "0123456789abcdefABCDEF" for c in hex_str):
            return None, 0, False, f"Invalid chunk size hex"

        chunk_size = int(hex_str, 16)
        if chunk_size > max_chunk_size:
            return None, 0, False, "Chunk size exceeds limit"
        if len(body_chunks) + chunk_size > max_body_size:
            return None, 0, False, "Accumulated chunked body exceeds limit"

        offset += line_end + delim_len

        if chunk_size == 0:
            tail = payload[offset:]
            if tail.startswith(b"\r\n"):
                return bytes(body_chunks), offset + 2, True, None
            if tail.startswith(b"\n"):
                return bytes(body_chunks), offset + 1, True, None
            b_res = find_header_boundary(tail)
            if b_res is not None:
                end_pos, t_delim = b_res
                if end_pos > max_header_size:
                    return None, 0, False, "Chunk trailer exceeds maximum allowed header limit"
                return bytes(body_chunks), offset + t_delim, True, None
            if len(tail) > max_header_size:
                return None, 0, False, "Chunk trailer exceeds maximum allowed header limit"
            return None, 0, False, None

        if len(payload) - offset < chunk_size:
            return None, 0, False, None

        body_chunks.extend(payload[offset:offset + chunk_size])
        offset += chunk_size

        after_chunk = payload[offset:]
        if after_chunk.startswith(b"\r\n"):
            offset += 2
        elif after_chunk.startswith(b"\n"):
            offset += 1
        elif after_chunk.startswith(b"\r"):
            return None, 0, False, "Invalid bare CR following chunk body"
        elif not after_chunk:
            return None, 0, False, None
        else:
            return None, 0, False, "Missing CRLF chunk delimiter after chunk data"

    return None, 0, False, None


def calculate_latency_ms(req_ts: float, resp_ts: float) -> float:
    if math.isfinite(req_ts) and math.isfinite(resp_ts) and req_ts > 0.0 and resp_ts >= req_ts:
        ms = round((resp_ts - req_ts) * 1000.0, 2)
        return ms if math.isfinite(ms) else 0.0
    return 0.0


def test_chunked_pipelined_empty_trailer_regression():
    wire = b"5\r\nhello\r\n0\r\n\r\nGET /next HTTP/1.1\r\nHost: a\r\n\r\n"
    body, consumed, complete, err = decode_chunked_body_with_limits(wire)
    assert complete and err is None
    assert body == b"hello"
    assert wire[consumed:] == b"GET /next HTTP/1.1\r\nHost: a\r\n\r\n", f"Trailing pipeline corrupted: {wire[consumed:]!r}"
    print("  [PASS] Chunked empty trailer preserves trailing pipelined request")


def test_mixed_lf_crlf_boundary_regression():
    wire = b"GET /lf HTTP/1.1\nHost: a\n\nGET /crlf HTTP/1.1\r\nHost: b\r\n\r\n"
    res = find_header_boundary(wire)
    assert res == (24, 26), f"Expected (24, 26), got {res}"
    print("  [PASS] Earliest boundary selected for mixed LF/CRLF pipelining")


def test_chunked_overflow_and_slowloris_bounds():
    huge = (1 << 64) - 1
    body, consumed, complete, err = decode_chunked_body_with_limits(
        b"ffffffffffffffff\r\nabc", max_chunk_size=huge, max_body_size=huge
    )
    assert not complete and err is None and consumed == 0

    _, _, complete_line, err_line = decode_chunked_body_with_limits(b"0" * 64, max_line_length=32)
    assert not complete_line and err_line is not None

    _, _, complete_trailer, err_tr = decode_chunked_body_with_limits(b"0\r\n" + b"X" * 128, max_header_size=64)
    assert not complete_trailer and err_tr is not None
    print("  [PASS] Chunked overflow & Slowloris line/trailer bounds verified")


def test_deterministic_fuzz_1500_iterations():
    rng = random.Random(0xD19F022)
    for _ in range(1500):
        buf = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 256)))
        _, consumed, _, _ = decode_chunked_body_with_limits(buf, max_line_length=256, max_header_size=512, max_chunk_size=1024, max_body_size=2048)
        assert 0 <= consumed <= len(buf)
        _ = find_header_boundary(buf)
    print("  [PASS] Deterministic fuzzing (1,500 iterations) completed with zero crashes")


def test_non_finite_latency_and_json_contract():
    for r_ts in (float("nan"), float("inf"), float("-inf"), -1.0, 100.0):
        for s_ts in (float("nan"), float("inf"), 100.05):
            ms = calculate_latency_ms(r_ts, s_ts)
            assert math.isfinite(ms) and ms >= 0.0
            encoded = json.dumps({"latency_ms": ms}, allow_nan=False)
            assert "NaN" not in encoded and "Infinity" not in encoded
    print("  [PASS] Non-finite timestamp latency sanitization verified")


if __name__ == "__main__":
    print("=" * 72)
    print("API-Sentinel Day 19 Fuzzing & Resource Exhaustion Verification Mirror")
    print("=" * 72)
    test_chunked_pipelined_empty_trailer_regression()
    test_mixed_lf_crlf_boundary_regression()
    test_chunked_overflow_and_slowloris_bounds()
    test_deterministic_fuzz_1500_iterations()
    test_non_finite_latency_and_json_contract()
    print("=" * 72)
    print("ALL DAY 19 PYTHON VERIFICATION MIRROR CHECKS PASSED")
    print("=" * 72)
