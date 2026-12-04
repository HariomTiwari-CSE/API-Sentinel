"""Unified RateLimitEngine orchestrating rate limiters, bot heuristics, and deduplication."""
from __future__ import annotations

from collections import deque
from collections.abc import Iterable
from typing import Any

from discovery.normalize import normalize_route

from .bot import BotDetector
from .limiters import (
    BoundedStateTable,
    BusinessFlowLimiter,
    SlidingWindowLimiter,
    TokenBucketLimiter,
)
from .models import NormalizedRecord, RateLimitConfig, RateLimitFinding


class RateLimitEngine:
    """Evaluates normalized traffic records for API4/API6 rate limits and bot patterns."""

    def __init__(
        self,
        config: RateLimitConfig | None = None,
        *,
        cleanup_interval: int = 256,
    ) -> None:
        self.config = config or RateLimitConfig()
        self.cleanup_interval = max(1, cleanup_interval)

        self.token_bucket = TokenBucketLimiter(
            self.config.token_buckets,
            max_keys=self.config.max_tracked_keys,
            ttl_s=self.config.state_ttl_s,
        )
        self.sliding_window = SlidingWindowLimiter(
            self.config.sliding_windows,
            max_keys=self.config.max_tracked_keys,
            ttl_s=self.config.state_ttl_s,
        )
        self.business_flow = BusinessFlowLimiter(
            self.config.flow_rules,
            max_keys=self.config.max_tracked_keys,
            ttl_s=self.config.state_ttl_s,
        )
        self.bot_detector = BotDetector(
            self.config.bot,
            max_keys=self.config.max_tracked_keys,
            ttl_s=self.config.state_ttl_s,
            max_events_per_key=self.config.max_events_per_key,
        )
        self._dedup = BoundedStateTable(
            max_keys=self.config.max_tracked_keys,
            ttl_s=max(self.config.state_ttl_s, self.config.dedup_cooldown_s),
        )
        self._findings: deque[RateLimitFinding] = deque(
            maxlen=max(1, self.config.max_retained_findings)
        )
        self.processed_count: int = 0
        self.malformed_dropped_count: int = 0
        self._latest_ts: float = 0.0

    def _deduplicate(self, candidates: list[RateLimitFinding]) -> list[RateLimitFinding]:
        emitted: list[RateLimitFinding] = []
        cooldown = max(0.0, self.config.dedup_cooldown_s)

        for candidate in candidates:
            ev = candidate.evidence
            dedup_key = (
                candidate.type,
                ev.get("strategy", ""),
                ev.get("rule") or ev.get("flow_rule") or "",
                ev.get("scope_key", ""),
                candidate.endpoint,
            )
            prev_entry = self._dedup.get(dedup_key)
            if prev_entry is not None:
                last_emit_ts, stored_finding = prev_entry
                if cooldown > 0.0 and (candidate.ts - last_emit_ts) < cooldown and candidate.ts >= last_emit_ts:
                    stored_finding.ts = max(stored_finding.ts, candidate.ts)
                    stored_finding.evidence["last_seen"] = candidate.ts
                    stored_finding.evidence["suppressed_duplicates"] = (
                        int(stored_finding.evidence.get("suppressed_duplicates", 0)) + 1
                    )
                    self._dedup.touch(dedup_key, candidate.ts)
                    continue

            candidate.evidence.setdefault("suppressed_duplicates", 0)
            candidate.evidence.setdefault("first_seen", candidate.ts)
            candidate.evidence["last_seen"] = candidate.ts
            self._dedup.put(dedup_key, [candidate.ts, candidate], candidate.ts)
            self._findings.append(candidate)
            emitted.append(candidate)

        return emitted

    def process(self, record: Any) -> list[RateLimitFinding]:
        """Process one `Record` or dict and return newly triggered rate-limit findings."""
        rec = NormalizedRecord.coerce(record)
        if rec is None:
            self.malformed_dropped_count += 1
            return []

        self.processed_count += 1
        self._latest_ts = max(self._latest_ts, rec.ts)

        if self.processed_count % self.cleanup_interval == 0:
            self.prune_expired(self._latest_ts)

        route = normalize_route(rec.path)
        candidates: list[RateLimitFinding] = []
        candidates.extend(self.token_bucket.evaluate(rec, route.template))
        candidates.extend(self.sliding_window.evaluate(rec, route.template))
        candidates.extend(self.business_flow.evaluate(rec, route.template, route.canonical_key))
        candidates.extend(self.bot_detector.evaluate(rec, route.template))

        return self._deduplicate(candidates)

    def process_stream(self, records: Iterable[Any]) -> list[RateLimitFinding]:
        """Process an iterable of records and return all deduplicated emitted findings."""
        out: list[RateLimitFinding] = []
        for rec in records:
            out.extend(self.process(rec))
        return out

    def get_findings(self) -> list[RateLimitFinding]:
        """Return all deduplicated rate-limit findings emitted so far."""
        return list(self._findings)

    def prune_expired(self, now_ts: float | None = None) -> int:
        """Evict expired key states across all limiters and deduplication caches."""
        ref_ts = self._latest_ts if now_ts is None else now_ts
        evicted = 0
        evicted += self.token_bucket.prune_expired(ref_ts)
        evicted += self.sliding_window.prune_expired(ref_ts)
        evicted += self.business_flow.prune_expired(ref_ts)
        evicted += self.bot_detector.prune_expired(ref_ts)
        evicted += self._dedup.prune_expired(ref_ts)
        return evicted

    def get_metrics(self) -> dict[str, Any]:
        """Return diagnostic counts of processed records and tracked key state."""
        return {
            "processed_count": self.processed_count,
            "malformed_dropped_count": self.malformed_dropped_count,
            "findings_count": len(self._findings),
            "active_keys": {
                "token_bucket": self.token_bucket.active_keys(),
                "sliding_window": self.sliding_window.active_keys(),
                "business_flow": self.business_flow.active_keys(),
                "bot_detector": self.bot_detector.active_keys(),
                "dedup": len(self._dedup),
            },
        }
