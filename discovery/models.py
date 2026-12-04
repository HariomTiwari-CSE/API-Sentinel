"""Data models and safe input normalization for the API Discovery Engine."""
from __future__ import annotations

import json
import math
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from typing import Any


def coerce_json_body(value: Any) -> Any:
    """Safely parse JSON object/array strings while keeping plain text intact."""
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
class DiscoveryConfig:
    """Configuration for traffic learning, OpenAPI inference, and Shadow/Zombie checks."""

    baseline_path: str | None = None
    zombie_inactivity_s: float = 3600.0
    min_observation_window_s: float = 60.0
    min_samples_for_confidence: int = 3
    include_examples: bool = True
    max_schema_depth: int = 8
    max_example_keys: int = 20
    max_observed_endpoints: int = 10_000
    max_retained_findings: int = 10_000
    title: str = "API-Sentinel Observed OpenAPI Schema"
    version: str = "0.1.0-inferred"


@dataclass(frozen=True)
class NormalizedRecord:
    """Validated record view adapted from Rust `parser/` `Record` or dict inputs."""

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
    def coerce(cls, raw: Any) -> "NormalizedRecord | None":
        """Convert a `Record` object or dict into a safe `NormalizedRecord`."""
        if raw is None:
            return None
        if isinstance(raw, Mapping):
            getter = raw.get
        elif hasattr(raw, "method") and hasattr(raw, "path"):
            getter = lambda k, d=None: getattr(raw, k, d)
        else:
            return None

        method = _safe_str(getter("method", "UNKNOWN"), "UNKNOWN").upper()
        path = _safe_str(getter("path", ""), "")
        if method == "UNKNOWN" or not path:
            return None

        return cls(
            ts=_safe_float(getter("ts", 0.0), 0.0),
            user=_safe_str(getter("user", "anonymous"), "anonymous"),
            method=method,
            path=path,
            status=_safe_int(getter("status", 0), 0),
            req_body=coerce_json_body(getter("req_body", None)),
            resp_body=coerce_json_body(getter("resp_body", None)),
            latency_ms=_safe_float(getter("latency_ms", 0.0), 0.0),
            src_ip=_safe_str(getter("src_ip", ""), ""),
            role=_safe_str(getter("role", "user"), "user"),
        )


@dataclass
class DiscoveryFinding:
    """OWASP API9 discovery finding compatible with `detector/` and `masking/`."""

    type: str  # "SHADOW_API" | "ZOMBIE_API_CANDIDATE"
    owasp: str  # "API9"
    user: str
    src_ip: str
    endpoint: str  # e.g. "GET /api/v1/debug/users"
    severity: str  # low | medium | high | critical
    action: str  # "alert"
    reason: str = ""
    ts: float = 0.0
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
