"""Deterministic bot and automated abuse heuristics using actual `Record` fields."""
from __future__ import annotations

import json
from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Any

from .limiters import BoundedStateTable, resolve_scope_key
from .models import BotDetectionConfig, NormalizedRecord, RateLimitFinding

_FAIL_STATUSES = frozenset({400, 401, 403, 404, 422, 429})


def _canonical_body_sig(body: Any) -> str:
    if body is None:
        return ""
    if isinstance(body, (dict, list)):
        try:
            return json.dumps(body, sort_keys=True)
        except TypeError:
            return str(body)
    return str(body)[:256]


@dataclass
class _ActorTrace:
    # Each tuple: (ts, method, raw_path, route_template, req_sig, status)
    events: deque[tuple[float, str, str, str, str, int]] = field(default_factory=deque)
    latest_ts: float = 0.0


class BotDetector:
    """Deterministic bot heuristics derived strictly from `Record` telemetry."""

    def __init__(
        self,
        config: BotDetectionConfig,
        *,
        max_keys: int = 10_000,
        ttl_s: float = 300.0,
        max_events_per_key: int = 10_000,
    ) -> None:
        self.config = config
        self._state = BoundedStateTable(max_keys=max_keys, ttl_s=ttl_s)
        self.max_events_per_key = max(1, max_events_per_key)
        self._max_window = max(
            config.burst_window_s,
            config.enum_window_s,
            config.repeat_window_s,
            config.fail_window_s,
            1.0,
        )

    def active_keys(self) -> int:
        return len(self._state)

    def prune_expired(self, now_ts: float) -> int:
        return self._state.prune_expired(now_ts)

    def evaluate(self, rec: NormalizedRecord, route_template: str) -> list[RateLimitFinding]:
        cfg = self.config
        if not cfg.enabled:
            return []

        actor_key = resolve_scope_key(rec, route_template, "ip")
        trace = self._state.get(actor_key)
        if trace is None:
            trace = _ActorTrace(events=deque(maxlen=self.max_events_per_key))
            self._state.put(actor_key, trace, rec.ts)

        latest = max(trace.latest_ts, rec.ts)
        max_cutoff = latest - self._max_window
        if rec.ts <= max_cutoff:
            return []

        req_sig = _canonical_body_sig(rec.req_body)
        raw_base_path = rec.path.split("#", 1)[0]
        trace.latest_ts = latest
        trace.events.append((rec.ts, rec.method, raw_base_path, route_template, req_sig, rec.status))
        while trace.events and trace.events[0][0] <= max_cutoff:
            trace.events.popleft()
        self._state.touch(actor_key, latest)

        burst_events: list[float] = []
        distinct_targets: set[tuple[str, str]] = set()
        identical_counts: Counter[tuple[str, str, str]] = Counter()
        fail_total = 0
        fail_errors = 0

        burst_cutoff = latest - cfg.burst_window_s
        enum_cutoff = latest - cfg.enum_window_s
        repeat_cutoff = latest - cfg.repeat_window_s
        fail_cutoff = latest - cfg.fail_window_s

        for ev_ts, ev_method, ev_raw_path, _ev_tpl, ev_req_sig, ev_status in trace.events:
            if ev_ts > burst_cutoff:
                burst_events.append(ev_ts)
            if ev_ts > enum_cutoff:
                distinct_targets.add((ev_method, ev_raw_path))
            if ev_ts > repeat_cutoff:
                identical_counts[(ev_method, ev_raw_path, ev_req_sig)] += 1
            if ev_ts > fail_cutoff:
                fail_total += 1
                if ev_status in _FAIL_STATUSES:
                    fail_errors += 1

        signals: list[str] = []
        if len(burst_events) >= cfg.burst_threshold:
            signals.append("high_burst_frequency")
        if len(distinct_targets) >= cfg.enum_unique_endpoints:
            signals.append("rapid_endpoint_enumeration")
        current_ident = identical_counts[(rec.method, raw_base_path, req_sig)]
        if current_ident >= cfg.repeat_identical_threshold:
            signals.append("repeated_identical_requests")
        fail_ratio = (fail_errors / fail_total) if fail_total > 0 else 0.0
        if fail_errors >= cfg.fail_count_threshold and fail_ratio >= cfg.fail_ratio_threshold:
            signals.append("excessive_failed_responses")

        if not signals:
            return []

        if len(burst_events) >= 5:
            sorted_burst = sorted(burst_events)
            gaps = [sorted_burst[i] - sorted_burst[i - 1] for i in range(1, len(sorted_burst))]
            if gaps and max(gaps) <= 0.35 and (sum(gaps) / len(gaps)) < 0.25:
                signals.append("sub_second_automation_cadence")

        ep = f"{rec.method} {route_template}"
        return [
            RateLimitFinding(
                type="RATE_LIMIT",
                owasp=cfg.owasp,
                user=rec.user,
                src_ip=rec.src_ip,
                endpoint=ep,
                severity=cfg.severity,
                action=cfg.action,
                reason=(
                    f"Automated bot/abuse pattern detected for '{actor_key}': "
                    + ", ".join(signals)
                ),
                ts=rec.ts,
                evidence={
                    "strategy": "bot_heuristics",
                    "rule": "bot_heuristics",
                    "scope_key": actor_key,
                    "signals": signals,
                    "burst_count": len(burst_events),
                    "distinct_targets": len(distinct_targets),
                    "identical_repeat_count": current_ident,
                    "failed_responses": fail_errors,
                    "fail_ratio": round(fail_ratio, 3),
                    "decision_only": True,
                },
            )
        ]
