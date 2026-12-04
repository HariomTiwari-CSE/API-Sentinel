"""Data contracts for detector input (`Record`) and output (`Finding`).

Aligned with the Rust `api_sentinel_parser::Record` schema while tolerating
JSON-string payloads, missing optional fields, and malformed inputs.
"""
from __future__ import annotations

import json
import math
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field, fields
from typing import Any

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def coerce_json_body(value: Any) -> Any:
    """Decode JSON object/array strings when bodies arrive serialized as text."""
    if not isinstance(value, str):
        return value
    stripped = value.strip()
    if not stripped:
        return None
    if (stripped.startswith("{") and stripped.endswith("}")) or (
        stripped.startswith("[") and stripped.endswith("]")
    ):
        try:
            return json.loads(stripped)
        except ValueError:
            return value
    return value


def _safe_float(value: Any, default: float = 0.0) -> float:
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


@dataclass(frozen=True)
class Record:
    ts: float
    user: str
    method: str
    path: str
    status: int
    req_body: Any = None
    resp_body: Any = None
    latency_ms: float = 0.0
    src_ip: str = ""
    role: str = "user"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Record":
        if not isinstance(data, Mapping):
            raise TypeError(f"Record.from_dict expects a mapping, got {type(data).__name__}")
        known = {f.name for f in fields(cls)}
        filtered = {k: v for k, v in data.items() if k in known}
        return cls(
            ts=_safe_float(filtered.get("ts"), 0.0),
            user=_safe_str(filtered.get("user"), "anonymous"),
            method=_safe_str(filtered.get("method"), "UNKNOWN").upper(),
            path=_safe_str(filtered.get("path"), ""),
            status=_safe_int(filtered.get("status"), 0),
            req_body=coerce_json_body(filtered.get("req_body")),
            resp_body=coerce_json_body(filtered.get("resp_body")),
            latency_ms=_safe_float(filtered.get("latency_ms"), 0.0),
            src_ip=_safe_str(filtered.get("src_ip"), ""),
            role=_safe_str(filtered.get("role"), "user"),
        )

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def is_anonymous(self) -> bool:
        return self.user == "anonymous"

    @property
    def is_orphan(self) -> bool:
        return self.method == "UNKNOWN" or not self.path.strip()


@dataclass
class Finding:
    type: str  # "BOLA" | "BFLA"
    owasp: str  # "API1" | "API5"
    user: str
    src_ip: str
    endpoint: str  # e.g. "GET /api/orders/{id}"
    severity: str  # low | medium | high | critical
    action: str  # "alert" | "block"
    reason: str = ""
    ts: float = 0.0
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)
