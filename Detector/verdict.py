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
