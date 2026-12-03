"""DetectorEngine: one entry point that runs every detector and the verdict step."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator

from .bfla import BflaConfig, BflaDetector
from .bola import BolaConfig, BolaDetector
from .models import Finding, Record
from .ownership import OwnershipMap
from .verdict import BlocklistSink, VerdictConfig, VerdictEngine


@dataclass
class EngineConfig:
    learning_records: int = 0  # first N records only teach, nothing is flagged
    bola: BolaConfig = field(default_factory=BolaConfig)
    bfla: BflaConfig = field(default_factory=BflaConfig)
    verdict: VerdictConfig = field(default_factory=VerdictConfig)


class DetectorEngine:
    def __init__(self, sink: BlocklistSink | None = None, config: EngineConfig | None = None):
        self.config = config or EngineConfig()
        self.ownership = OwnershipMap()
        self.bola = BolaDetector(self.ownership, self.config.bola)
        self.bfla = BflaDetector(self.config.bfla)
        self.verdicts = VerdictEngine(sink, self.config.verdict)
        self._seen = 0

    def process(self, rec: Record | Mapping[str, Any]) -> list[Finding]:
        record = rec if isinstance(rec, Record) else Record.from_dict(rec)
        if record.is_orphan:
            return []
        self._seen += 1
        if self._seen <= self.config.learning_records:
            self.bola.learn_only(record)
            self.bfla.learn_only(record)
            return []
        findings = self.bola.inspect(record) + self.bfla.inspect(record)
        return [self.verdicts.decide(f) for f in findings]

    def process_stream(self, records: Iterable[Record | Mapping[str, Any]]) -> Iterator[Finding]:
        for rec in records:
            yield from self.process(rec)
