"""Configuration objects for the API-Sentinel Python backend orchestrator."""
from __future__ import annotations

from dataclasses import dataclass

from detector import EngineConfig as DetectorEngineConfig
from discovery import DiscoveryConfig
from masking.pii import MaskingConfig
from ratelimit import RateLimitConfig


@dataclass
class BackendConfig:
    """Runtime configuration for `ApiSentinelBackend`."""

    mode: str = "replay"  # "replay" | "live_linux_ebpf"
    baseline_openapi_path: str | None = "testbed/openapi.yaml"
    parser_bin_path: str | None = None
    parser_timeout_s: float = 15.0
    strict_rust_parser: bool = True
    max_buffered_findings: int = 5000
    max_buffered_records: int = 5000
    mask_records_for_storage: bool = True
    blocklist_output_path: str | None = None
    boot_epoch_secs: float = 1_731_312_000.0
    detector_config: DetectorEngineConfig | None = None
    discovery_config: DiscoveryConfig | None = None
    ratelimit_config: RateLimitConfig | None = None
    mask_config: MaskingConfig | None = None
