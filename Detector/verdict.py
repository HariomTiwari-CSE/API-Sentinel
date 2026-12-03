"""Verdict engine: decide alert vs block and hand block orders to the sensor."""
from __future__ import annotations

import json
from collections import defaultdict, deque
from dataclasses import dataclass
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
    """Append block orders as JSON lines. The Rust agent tails this file and
    writes the keys into the kernel blocklist map."""

    def __init__(self, path: str) -> None:
        self.path = path

    def block(self, key: str, reason: str, ttl_s: int, ts: float) -> None:
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"ts": ts, "key": key, "reason": reason, "ttl_s": ttl_s}) + "\n")


@dataclass
class VerdictConfig:
    block_on_critical: bool = False  # one critical finding blocks immediately
    strikes_to_block: int = 3  # high+ findings inside the window
    strike_window_s: float = 300.0
    strike_min_severity: str = "high"
    ttl_s: int = 900
