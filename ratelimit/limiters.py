"""Token bucket, sliding-window, and business-flow rate-limiting engines."""
from __future__ import annotations

import bisect
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any

from discovery.normalize import normalize_route

from .models import (
    BusinessFlowRule,
    NormalizedRecord,
    RateLimitFinding,
    SlidingWindowConfig,
    TokenBucketConfig,
)


def resolve_scope_key(rec: NormalizedRecord, route_template: str, scope: str) -> str:
    """Build a deterministic rate-limit tracking key for the requested scope."""
    ip_or_anon = rec.src_ip or f"user:{rec.user}"
    user_or_anon = rec.user if rec.user != "anonymous" else (rec.src_ip or "anonymous")
    ep = f"{rec.method} {route_template}"

    if scope == "ip":
        return ip_or_anon
    if scope == "user":
        return user_or_anon
    if scope == "endpoint":
        return ep
    if scope == "ip_endpoint":
        return f"{ip_or_anon}|{ep}"
    if scope == "user_endpoint":
        return f"{user_or_anon}|{ep}"
    return ip_or_anon


class BoundedStateTable:
    """OrderedDict-backed state container enforcing both TTL expiry and LRU key cap."""

    def __init__(self, *, max_keys: int = 10_000, ttl_s: float = 300.0) -> None:
        self.max_keys = max(1, max_keys)
        self.ttl_s = max(0.0, ttl_s)
        self._items: OrderedDict[Any, Any] = OrderedDict()
        self._last_seen: dict[Any, float] = {}
        self.evicted_count: int = 0

    def __len__(self) -> int:
        return len(self._items)

    def get(self, key: Any) -> Any | None:
        val = self._items.get(key)
        if val is not None:
            self._items.move_to_end(key)
        return val

    def put(self, key: Any, value: Any, ts: float) -> None:
        self._items[key] = value
        self._items.move_to_end(key)
        self._last_seen[key] = max(self._last_seen.get(key, ts), ts)
        while len(self._items) > self.max_keys:
            oldest_key, _ = self._items.popitem(last=False)
            self._last_seen.pop(oldest_key, None)
            self.evicted_count += 1

    def touch(self, key: Any, ts: float) -> None:
        if key in self._items:
            self._items.move_to_end(key)
            self._last_seen[key] = max(self._last_seen.get(key, ts), ts)

    def prune_expired(self, now_ts: float) -> int:
        if self.ttl_s <= 0.0:
            return 0
        cutoff = now_ts - self.ttl_s
        stale = [k for k, seen_ts in self._last_seen.items() if seen_ts < cutoff]
        for k in stale:
            self._items.pop(k, None)
            self._last_seen.pop(k, None)
        self.evicted_count += len(stale)
        return len(stale)


@dataclass
class _BucketState:
    tokens: float
    last_ts: float


class TokenBucketLimiter:
    """Configurable token-bucket limiter handling out-of-order timestamps safely."""

    def __init__(
        self,
        policies: tuple[TokenBucketConfig, ...],
        *,
        max_keys: int = 10_000,
        ttl_s: float = 300.0,
    ) -> None:
        self.policies = policies
        self._state = BoundedStateTable(max_keys=max_keys, ttl_s=ttl_s)

    def active_keys(self) -> int:
        return len(self._state)

    def prune_expired(self, now_ts: float) -> int:
        return self._state.prune_expired(now_ts)

    def evaluate(self, rec: NormalizedRecord, route_template: str) -> list[RateLimitFinding]:
        findings: list[RateLimitFinding] = []
        ep = f"{rec.method} {route_template}"

        for cfg in self.policies:
            if cfg.capacity <= 0.0 or cfg.refill_rate_per_sec <= 0.0:
                continue
            scope_key = resolve_scope_key(rec, route_template, cfg.scope)
            full_key = (cfg.name, scope_key)
            bucket = self._state.get(full_key)
            if bucket is None:
                bucket = _BucketState(tokens=cfg.capacity, last_ts=rec.ts)
                self._state.put(full_key, bucket, rec.ts)
            else:
                elapsed = max(0.0, rec.ts - bucket.last_ts)
                if elapsed > 0.0:
                    bucket.tokens = min(cfg.capacity, bucket.tokens + elapsed * cfg.refill_rate_per_sec)
                    bucket.last_ts = rec.ts
                self._state.touch(full_key, rec.ts)

            if bucket.tokens >= 1.0:
                bucket.tokens -= 1.0
            else:
                findings.append(
                    RateLimitFinding(
                        type="RATE_LIMIT",
                        owasp=cfg.owasp,
                        user=rec.user,
                        src_ip=rec.src_ip,
                        endpoint=ep,
                        severity=cfg.severity,
                        action=cfg.action,
                        reason=(
                            f"Token bucket '{cfg.name}' exhausted for {cfg.scope}='{scope_key}' "
                            f"(capacity={cfg.capacity}, refill={cfg.refill_rate_per_sec}/s)"
                        ),
                        ts=rec.ts,
                        evidence={
                            "strategy": "token_bucket",
                            "rule": cfg.name,
                            "scope": cfg.scope,
                            "scope_key": scope_key,
                            "tokens_remaining": round(bucket.tokens, 4),
                            "capacity": cfg.capacity,
                            "refill_rate_per_sec": cfg.refill_rate_per_sec,
                            "decision_only": True,
                        },
                    )
                )
        return findings


@dataclass
class _WindowState:
    timestamps: deque[float] = field(default_factory=deque)
    latest_ts: float = 0.0


class SlidingWindowLimiter:
    """Sliding-window request rate limiter with exact boundary expiration."""

    def __init__(
        self,
        policies: tuple[SlidingWindowConfig, ...],
        *,
        max_keys: int = 10_000,
        ttl_s: float = 300.0,
    ) -> None:
        self.policies = policies
        self._state = BoundedStateTable(max_keys=max_keys, ttl_s=ttl_s)

    def active_keys(self) -> int:
        return len(self._state)

    def prune_expired(self, now_ts: float) -> int:
        return self._state.prune_expired(now_ts)

    def evaluate(self, rec: NormalizedRecord, route_template: str) -> list[RateLimitFinding]:
        findings: list[RateLimitFinding] = []
        ep = f"{rec.method} {route_template}"

        for cfg in self.policies:
            if cfg.limit <= 0 or cfg.window_s <= 0.0:
                continue
            scope_key = resolve_scope_key(rec, route_template, cfg.scope)
            full_key = (cfg.name, scope_key)
            state = self._state.get(full_key)
            if state is None:
                state = _WindowState(timestamps=deque(maxlen=max(1, cfg.limit + 1)))
                self._state.put(full_key, state, rec.ts)

            latest = max(state.latest_ts, rec.ts)
            cutoff = latest - cfg.window_s
            if rec.ts <= cutoff:
                # Out-of-order historical event already outside active window
                continue

            if not state.timestamps or rec.ts >= state.timestamps[-1]:
                state.timestamps.append(rec.ts)
            else:
                sorted_ts = list(state.timestamps)
                bisect.insort(sorted_ts, rec.ts)
                max_events = max(1, cfg.limit + 1)
                state.timestamps = deque(sorted_ts[-max_events:], maxlen=max_events)

            state.latest_ts = latest
            while state.timestamps and state.timestamps[0] <= cutoff:
                state.timestamps.popleft()
            self._state.touch(full_key, latest)

            count = len(state.timestamps)
            if count > cfg.limit:
                findings.append(
                    RateLimitFinding(
                        type="RATE_LIMIT",
                        owasp=cfg.owasp,
                        user=rec.user,
                        src_ip=rec.src_ip,
                        endpoint=ep,
                        severity=cfg.severity,
                        action=cfg.action,
                        reason=(
                            f"Sliding window '{cfg.name}' exceeded for {cfg.scope}='{scope_key}' "
                            f"({count} requests in {cfg.window_s}s > limit {cfg.limit})"
                        ),
                        ts=rec.ts,
                        evidence={
                            "strategy": "sliding_window",
                            "rule": cfg.name,
                            "scope": cfg.scope,
                            "scope_key": scope_key,
                            "requests_in_window": count,
                            "limit": cfg.limit,
                            "window_s": cfg.window_s,
                            "decision_only": True,
                        },
                    )
                )
        return findings


@dataclass
class _FlowState:
    events: deque[tuple[float, str, str]] = field(default_factory=deque)  # (ts, method, template)
    completed_sequences: deque[float] = field(default_factory=deque)
    step_idx: int = 0
    latest_ts: float = 0.0


class BusinessFlowLimiter:
    """Detects high-frequency abuse across configured single- or multi-step API workflows."""

    def __init__(
        self,
        rules: tuple[BusinessFlowRule, ...],
        *,
        max_keys: int = 10_000,
        ttl_s: float = 300.0,
    ) -> None:
        self.rules = rules
        self._state = BoundedStateTable(max_keys=max_keys, ttl_s=ttl_s)
        self._normalized_rules: list[tuple[BusinessFlowRule, tuple[tuple[str, str], ...]]] = []
        for rule in rules:
            norm_steps = tuple(
                (m.upper(), normalize_route(p).canonical_key)
                for m, p in rule.steps
            )
            self._normalized_rules.append((rule, norm_steps))

    def active_keys(self) -> int:
        return len(self._state)

    def prune_expired(self, now_ts: float) -> int:
        return self._state.prune_expired(now_ts)

    def evaluate(
        self,
        rec: NormalizedRecord,
        route_template: str,
        canonical_route: str,
    ) -> list[RateLimitFinding]:
        findings: list[RateLimitFinding] = []
        ep = f"{rec.method} {route_template}"
        sig = (rec.method, canonical_route)

        for rule, norm_steps in self._normalized_rules:
            if not norm_steps or sig not in norm_steps:
                continue

            scope_key = resolve_scope_key(rec, route_template, rule.scope)
            full_key = (rule.name, scope_key)
            state = self._state.get(full_key)
            if state is None:
                max_events = max(1, rule.max_hits + 1)
                state = _FlowState(
                    events=deque(maxlen=max_events),
                    completed_sequences=deque(maxlen=max_events),
                )
                self._state.put(full_key, state, rec.ts)

            latest = max(state.latest_ts, rec.ts)
            cutoff = latest - rule.window_s
            if rec.ts <= cutoff:
                continue

            state.latest_ts = latest
            while state.events and state.events[0][0] <= cutoff:
                state.events.popleft()
            while state.completed_sequences and state.completed_sequences[0] <= cutoff:
                state.completed_sequences.popleft()

            state.events.append((rec.ts, rec.method, route_template))
            self._state.touch(full_key, rec.ts)

            triggered = False
            observed_count = 0
            if rule.require_sequence:
                expected = norm_steps[state.step_idx]
                if sig == expected:
                    state.step_idx += 1
                    if state.step_idx >= len(norm_steps):
                        state.completed_sequences.append(rec.ts)
                        state.step_idx = 0
                elif sig == norm_steps[0]:
                    state.step_idx = 1
                observed_count = len(state.completed_sequences)
                triggered = observed_count >= rule.max_hits
            else:
                observed_count = len(state.events)
                triggered = observed_count > rule.max_hits

            if triggered:
                findings.append(
                    RateLimitFinding(
                        type="RATE_LIMIT",
                        owasp=rule.owasp,
                        user=rec.user,
                        src_ip=rec.src_ip,
                        endpoint=ep,
                        severity=rule.severity,
                        action=rule.action,
                        reason=(
                            f"Business-flow rule '{rule.name}' triggered for {rule.scope}='{scope_key}' "
                            f"({observed_count} {'workflows' if rule.require_sequence else 'flow calls'} "
                            f"in {rule.window_s}s; threshold={rule.max_hits})"
                        ),
                        ts=rec.ts,
                        evidence={
                            "strategy": "business_flow",
                            "flow_rule": rule.name,
                            "require_sequence": rule.require_sequence,
                            "steps": [f"{m} {p}" for m, p in rule.steps],
                            "scope": rule.scope,
                            "scope_key": scope_key,
                            "observed_count": observed_count,
                            "threshold": rule.max_hits,
                            "window_s": rule.window_s,
                            "decision_only": True,
                        },
                    )
                )
        return findings
