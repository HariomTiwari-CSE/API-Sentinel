"""Validation, unified finding contract, and health metrics for `backend/`."""
from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from typing import Any


def _safe_float(value: Any, default: float | None = None) -> float | None:
    if isinstance(value, bool):
        return default
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return default
    return parsed if math.isfinite(parsed) else default


def _safe_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _safe_str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    text = str(value).strip()
    return text if text else default


def validate_raw_fragment(raw: Any) -> dict[str, Any] | None:
    """Validate and normalize a `RawFragment` dict matching `parser/src/models.rs`."""
    if not isinstance(raw, Mapping):
        return None
    conn_id = _safe_str(raw.get("connection_id"), "")
    ts = _safe_float(raw.get("ts"), None)
    direction = _safe_str(raw.get("direction"), "").lower()
    payload = raw.get("payload")

    if not conn_id or ts is None or direction not in ("ingress", "egress"):
        return None

    if isinstance(payload, bytes):
        try:
            norm_payload: str | list[int] = payload.decode("utf-8")
        except UnicodeDecodeError:
            norm_payload = list(payload)
    elif isinstance(payload, str):
        norm_payload = payload
    elif isinstance(payload, list) and all(isinstance(b, int) and 0 <= b <= 255 for b in payload):
        norm_payload = list(payload)
    else:
        return None

    return {
        "connection_id": conn_id,
        "ts": ts,
        "direction": direction,
        "payload": norm_payload,
    }


def validate_record(raw: Any) -> dict[str, Any] | None:
    """Validate a normalized HTTP `Record` emitted by `parser/` or testbed fixtures."""
    if isinstance(raw, Mapping):
        getter = raw.get
    elif hasattr(raw, "method") and hasattr(raw, "path"):
        getter = lambda k, d=None: getattr(raw, k, d)
    else:
        return None

    method = _safe_str(getter("method", "UNKNOWN"), "UNKNOWN").upper()
    path = _safe_str(getter("path", ""), "")
    ts = _safe_float(getter("ts", None), None)
    if method == "UNKNOWN" or not path or ts is None or ts < 0.0:
        return None

    return {
        "ts": ts,
        "user": _safe_str(getter("user", "anonymous"), "anonymous"),
        "method": method,
        "path": path,
        "status": _safe_int(getter("status", 0), 0),
        "req_body": getter("req_body", None),
        "resp_body": getter("resp_body", None),
        "latency_ms": max(0.0, _safe_float(getter("latency_ms", 0.0), 0.0) or 0.0),
        "src_ip": _safe_str(getter("src_ip", ""), ""),
        "role": _safe_str(getter("role", "user"), "user"),
    }


def normalize_unified_finding(
    raw_finding: Any,
    *,
    source_module: str,
    mode: str,
    enforcement_active: bool,
) -> dict[str, Any]:
    """Convert any module's finding into the unified backend contract."""
    if hasattr(raw_finding, "to_dict"):
        data = dict(raw_finding.to_dict())
    elif isinstance(raw_finding, Mapping):
        data = dict(raw_finding)
    else:
        raise TypeError(f"Unsupported finding type: {type(raw_finding).__name__}")

    action = str(data.get("action", "alert")).lower()
    # Discovery outputs visibility/inventory findings, never blocking verdicts.
    if source_module == "discovery":
        action = "alert"

    if action == "block":
        enforcement_status = "kernel_enforced" if enforcement_active else "proposed_decision_only"
    else:
        enforcement_status = "alert_only"

    evidence = dict(data.get("evidence") or {})
    evidence["source_module"] = source_module
    evidence["enforcement_active"] = enforcement_active

    return {
        "source_module": source_module,
        "type": str(data.get("type", "UNKNOWN")),
        "owasp": str(data.get("owasp", "")),
        "user": str(data.get("user", "anonymous")),
        "src_ip": str(data.get("src_ip", "")),
        "endpoint": str(data.get("endpoint", "")),
        "severity": str(data.get("severity", "medium")).lower(),
        "action": action,
        "enforcement_status": enforcement_status,
        "mode": mode,
        "reason": str(data.get("reason", "")),
        "ts": _safe_float(data.get("ts", 0.0), 0.0) or 0.0,
        "evidence": evidence,
    }


@dataclass
class BackendHealthMetrics:
    """Operational counters across all stages of the backend pipeline."""

    mode: str = "replay"
    enforcement_active: bool = False
    sensor_events_in: int = 0
    raw_fragments_in: int = 0
    records_parsed: int = 0
    records_dropped_malformed: int = 0
    parser_errors: int = 0
    detector_findings: int = 0
    discovery_findings: int = 0
    ratelimit_findings: int = 0
    proposed_blocks: int = 0
    pii_redactions_total: int = 0
    module_errors: dict[str, int] = field(
        default_factory=lambda: {
            "sensor": 0,
            "parser": 0,
            "detector": 0,
            "discovery": 0,
            "ratelimit": 0,
            "masking": 0,
        }
    )

    def to_dict(self) -> dict[str, Any]:
        out = asdict(self)
        out["module_errors"] = dict(self.module_errors)
        return out


@dataclass
class BackendRunResult:
    """Return payload for batch/single-record pipeline ingestion."""

    records_processed: int = 0
    records_dropped: int = 0
    findings: list[dict[str, Any]] = field(default_factory=list)
    parser_diagnostics: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
