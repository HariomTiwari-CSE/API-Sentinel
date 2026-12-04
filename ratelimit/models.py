"""Data contracts and configuration models for rate limiting and bot detection."""
from __future__ import annotations

import json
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


def _coerce_body(value: Any) -> Any:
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


@dataclass(frozen=True)
class NormalizedRecord:
    """Validated record view compatible with `parser/` `Record` and dict payloads."""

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
        """Normalize a `Record` object or dict; return None for invalid/orphan records."""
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
        ts = _safe_float(getter("ts", None), None)
        if method == "UNKNOWN" or not path or ts is None or ts < 0.0:
            return None

        return cls(
            ts=ts,
            user=_safe_str(getter("user", "anonymous"), "anonymous"),
            method=method,
            path=path,
            status=_safe_int(getter("status", 0), 0),
            req_body=_coerce_body(getter("req_body", None)),
            resp_body=_coerce_body(getter("resp_body", None)),
            latency_ms=max(0.0, _safe_float(getter("latency_ms", 0.0), 0.0) or 0.0),
            src_ip=_safe_str(getter("src_ip", ""), ""),
            role=_safe_str(getter("role", "user"), "user"),
        )


@dataclass
class RateLimitFinding:
    """Finding contract compatible with `detector/` and `masking/` pipelines."""

    type: str  # e.g. "RATE_LIMIT"
    owasp: str  # e.g. "API4" | "API6"
    user: str
    src_ip: str
    endpoint: str
    severity: str  # low | medium | high | critical
    action: str  # "alert" | "block"
    reason: str = ""
    ts: float = 0.0
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TokenBucketConfig:
    name: str = "default_token_bucket"
    scope: str = "ip"  # "ip" | "user" | "endpoint" | "ip_endpoint" | "user_endpoint"
    capacity: float = 20.0
    refill_rate_per_sec: float = 5.0
    severity: str = "medium"
    action: str = "block"
    owasp: str = "API4"


@dataclass(frozen=True)
class SlidingWindowConfig:
    name: str = "default_sliding_window"
    scope: str = "ip"  # "ip" | "user" | "endpoint" | "ip_endpoint" | "user_endpoint"
    limit: int = 30
    window_s: float = 10.0
    severity: str = "medium"
    action: str = "block"
    owasp: str = "API4"


@dataclass(frozen=True)
class BusinessFlowRule:
    name: str
    steps: tuple[tuple[str, str], ...]  # e.g. (("POST", "/workshop/api/shop/coupons/validate"),)
    window_s: float = 30.0
    max_hits: int = 8
    require_sequence: bool = False
    scope: str = "ip"  # "ip" | "user"
    severity: str = "high"
    action: str = "block"
    owasp: str = "API6"


@dataclass(frozen=True)
class BotDetectionConfig:
    enabled: bool = True
    burst_window_s: float = 2.0
    burst_threshold: int = 10
    enum_window_s: float = 15.0
    enum_unique_endpoints: int = 8
    repeat_window_s: float = 10.0
    repeat_identical_threshold: int = 6
    fail_window_s: float = 20.0
    fail_count_threshold: int = 6
    fail_ratio_threshold: float = 0.6
    severity: str = "high"
    action: str = "block"
    owasp: str = "API4"


def default_business_flow_rules() -> tuple[BusinessFlowRule, ...]:
    return (
        BusinessFlowRule(
            name="coupon_validation_burst",
            steps=(("POST", "/workshop/api/shop/coupons/validate"),),
            window_s=30.0,
            max_hits=8,
            require_sequence=False,
            scope="ip",
            severity="medium",
            action="block",
            owasp="API4",
        ),
        BusinessFlowRule(
            name="login_then_order_workflow_abuse",
            steps=(
                ("POST", "/identity/api/auth/login"),
                ("POST", "/workshop/api/shop/orders"),
            ),
            window_s=20.0,
            max_hits=3,
            require_sequence=True,
            scope="ip",
            severity="high",
            action="block",
            owasp="API6",
        ),
    )


@dataclass(frozen=True)
class RateLimitConfig:
    token_buckets: tuple[TokenBucketConfig, ...] = field(
        default_factory=lambda: (
            TokenBucketConfig(name="ip_burst_bucket", scope="ip", capacity=25.0, refill_rate_per_sec=5.0),
            TokenBucketConfig(name="user_burst_bucket", scope="user", capacity=25.0, refill_rate_per_sec=5.0),
        )
    )
    sliding_windows: tuple[SlidingWindowConfig, ...] = field(
        default_factory=lambda: (
            SlidingWindowConfig(name="ip_window", scope="ip", limit=40, window_s=10.0),
            SlidingWindowConfig(name="user_window", scope="user", limit=40, window_s=10.0),
            SlidingWindowConfig(name="endpoint_window", scope="ip_endpoint", limit=15, window_s=10.0),
        )
    )
    flow_rules: tuple[BusinessFlowRule, ...] = field(default_factory=default_business_flow_rules)
    bot: BotDetectionConfig = field(default_factory=BotDetectionConfig)
    max_tracked_keys: int = 10_000
    max_retained_findings: int = 5_000
    max_events_per_key: int = 10_000
    state_ttl_s: float = 300.0
    dedup_cooldown_s: float = 30.0
