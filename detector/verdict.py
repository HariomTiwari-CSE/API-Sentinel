"""Verdict engine: decide alert vs block and hand block orders to the sensor."""
from __future__ import annotations

import json
import math
from collections import OrderedDict, deque
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Protocol

from .models import SEVERITY_ORDER, Finding


class BlocklistSink(Protocol):
    def block(self, key: str, reason: str, ttl_s: int, ts: float) -> None: ...


class InMemorySink:
    def __init__(self) -> None:
        self.entries: list[dict] = []

    def block(self, key: str, reason: str, ttl_s: int, ts: float) -> None:
        self.entries.append({"ts": ts, "key": key, "reason": reason, "ttl_s": ttl_s})


class JsonlSink:
    """Append blocklist verdicts as JSON lines for sensor consumption."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def block(self, key: str, reason: str, ttl_s: int, ts: float) -> None:
        entry = {"ts": ts, "key": key, "reason": reason, "ttl_s": ttl_s}
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")


@dataclass
class VerdictConfig:
    block_on_severities: frozenset[str] = frozenset({"critical"})
    escalate_min_severity: str = "high"
    escalate_threshold: int = 3
    window_s: float = 60.0
    ttl_s: int = 300
    block_by: str = "src_ip"
    max_tracked_keys: int = 10_000
    max_history_per_key: int = 1_000


class VerdictEngine:
    """Converts detector findings into `alert` or `block` verdicts."""

    def __init__(self, sink: BlocklistSink | None = None, config: VerdictConfig | None = None):
        self.sink = sink
        self.config = config or VerdictConfig()
        self._history: OrderedDict[str, deque[float]] = OrderedDict()

    def _resolve_key(self, finding: Finding) -> str:
        if self.config.block_by == "user":
            return (finding.user or finding.src_ip or "").strip()
        src_ip = (finding.src_ip or "").strip()
        if src_ip:
            return src_ip
        user = (finding.user or "").strip()
        return "" if user == "anonymous" else user

    def decide(self, finding: Finding) -> Finding:
        cfg = self.config
        ts = finding.ts if math.isfinite(finding.ts) else 0.0
        sev = (finding.severity or "low").lower()
        sev_rank = SEVERITY_ORDER.get(sev, 1)
        min_rank = SEVERITY_ORDER.get(cfg.escalate_min_severity.lower(), 3)

        key = self._resolve_key(finding)
        policy = "severity_threshold"
        should_block = sev in cfg.block_on_severities

        if key and sev_rank >= min_rank:
            q = self._history.get(key)
            if q is None:
                max_keys = max(1, cfg.max_tracked_keys)
                if len(self._history) >= max_keys:
                    self._history.popitem(last=False)
                q = deque()
                self._history[key] = q
            else:
                self._history.move_to_end(key)

            latest_ts = max(q[-1] if q else ts, ts)
            cutoff = latest_ts - cfg.window_s
            while q and q[0] < cutoff:
                q.popleft()
            if ts >= cutoff:
                if not q or ts >= q[-1]:
                    q.append(ts)
                else:
                    ordered = sorted((*q, ts))[-max(1, cfg.max_history_per_key) :]
                    q.clear()
                    q.extend(ordered)
                while len(q) > max(1, cfg.max_history_per_key):
                    q.popleft()
            if not should_block and len(q) >= cfg.escalate_threshold:
                should_block = True
                policy = "repeat_offense_escalation"

        action = "block" if should_block else "alert"
        evidence = dict(finding.evidence)
        evidence["verdict_policy"] = policy if should_block else "alert_only"

        if should_block and key:
            evidence["block_key"] = key
            evidence["ttl_s"] = cfg.ttl_s
            if self.sink is not None:
                self.sink.block(key, f"{finding.type}:{finding.reason}", cfg.ttl_s, ts)

        return replace(finding, action=action, ts=ts, evidence=evidence)
