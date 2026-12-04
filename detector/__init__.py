"""API-Sentinel Behavioral Authorization Detector (BOLA / BFLA)."""

from .bfla import BflaConfig, BflaDetector, Rule
from .bola import BolaConfig, BolaDetector
from .engine import DetectorEngine, EngineConfig
from .models import SEVERITY_ORDER, Finding, Record, coerce_json_body
from .normalize import PathInfo, is_object_id, parse_path
from .ownership import OwnershipMap
from .verdict import BlocklistSink, InMemorySink, JsonlSink, VerdictConfig, VerdictEngine

__all__ = [
    "BflaConfig",
    "BflaDetector",
    "BlocklistSink",
    "BolaConfig",
    "BolaDetector",
    "DetectorEngine",
    "EngineConfig",
    "Finding",
    "InMemorySink",
    "JsonlSink",
    "OwnershipMap",
    "PathInfo",
    "Record",
    "Rule",
    "SEVERITY_ORDER",
    "VerdictConfig",
    "VerdictEngine",
    "coerce_json_body",
    "is_object_id",
    "parse_path",
]
__version__ = "0.2.0"
