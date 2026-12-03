"""Core API-Sentinel backend orchestrator connecting all pipeline modules."""
from __future__ import annotations

from collections import deque
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from detector import DetectorEngine, EngineConfig as DetectorEngineConfig, JsonlSink
from discovery import DiscoveryConfig, DiscoveryEngine
from masking.pii import MaskingConfig, PIIMasker
from ratelimit import RateLimitConfig, RateLimitEngine
from sensor.replay import SENSOR_EVENT_SIZE, replay_binary_stream

from .config import BackendConfig
from .models import (
    BackendHealthMetrics,
    BackendRunResult,
    normalize_unified_finding,
    validate_record,
)
from .parser_bridge import (
    ParserAdapter,
    ParserBatchResult,
    ParserBridgeError,
    RustParserCliAdapter,
)


class ApiSentinelBackend:
    """Orchestrates: sensor -> parser -> detector + discovery + ratelimit -> masking."""

    def __init__(
        self,
        config: BackendConfig | None = None,
        *,
        parser_adapter: ParserAdapter | None = None,
    ) -> None:
        self.config = config or BackendConfig()
        # Live enforcement requires an explicitly attached kernel hook; replay/backend defaults False.
        self.enforcement_active: bool = False
        self.metrics = BackendHealthMetrics(
            mode=self.config.mode,
            enforcement_active=self.enforcement_active,
        )

        self.parser_adapter: ParserAdapter = parser_adapter or RustParserCliAdapter(
            binary_path=self.config.parser_bin_path,
            timeout_s=self.config.parser_timeout_s,
        )

        self.blocklist_sink = (
            JsonlSink(self.config.blocklist_output_path)
            if self.config.blocklist_output_path
            else None
        )
        self.detector = DetectorEngine(
            sink=self.blocklist_sink,
            config=self.config.detector_config or DetectorEngineConfig(),
        )
        self.discovery = DiscoveryEngine(
            config=self.config.discovery_config or DiscoveryConfig(),
            baseline=self.config.baseline_openapi_path,
        )
        self.ratelimit = RateLimitEngine(
            config=self.config.ratelimit_config or RateLimitConfig(),
        )
        self.masker = PIIMasker(self.config.mask_config or MaskingConfig())

        self._findings: deque[dict[str, Any]] = deque(
            maxlen=max(1, self.config.max_buffered_findings)
        )
        self._records: deque[dict[str, Any]] = deque(
            maxlen=max(1, self.config.max_buffered_records)
        )
        self._parser_diagnostics: deque[str] = deque(maxlen=512)

    def _mask_and_store_finding(self, unified: dict[str, Any]) -> dict[str, Any]:
        if unified.get("action") == "block":
            self.metrics.proposed_blocks += 1

        try:
            res = self.masker.mask_finding(unified)
            masked = dict(res.data)
            self.metrics.pii_redactions_total += res.redactions
        except Exception:
            self.metrics.module_errors["masking"] += 1
            masked = {
                **unified,
                "user": "[REDACTED_ON_ERROR]",
                "reason": "[REDACTED_DUE_TO_MASKING_ERROR]",
                "evidence": {
                    "redacted_due_to_masking_error": True,
                    "source_module": unified.get("source_module", ""),
                    "enforcement_active": self.enforcement_active,
                },
                "pii_masked": False,
                "redacted_fields": 0,
            }

        self._findings.append(masked)
        return masked

    def _mask_and_store_record(self, rec: dict[str, Any]) -> None:
        if not self.config.mask_records_for_storage:
            self._records.append(dict(rec))
            return
        try:
            res = self.masker.mask_record(rec)
            self.metrics.pii_redactions_total += res.redactions
            self._records.append(dict(res.data))
        except Exception:
            self.metrics.module_errors["masking"] += 1
            safe_stub = {
                "ts": rec.get("ts", 0.0),
                "user": "[REDACTED_ON_ERROR]",
                "method": rec.get("method", "UNKNOWN"),
                "path": str(rec.get("path", "")).split("?", 1)[0],
                "status": rec.get("status", 0),
                "req_body": None,
                "resp_body": None,
                "latency_ms": rec.get("latency_ms", 0.0),
                "src_ip": "",
                "role": rec.get("role", "user"),
            }
            self._records.append(safe_stub)

    def _run_engines_on_record(self, rec: dict[str, Any], result: BackendRunResult) -> list[dict[str, Any]]:
        emitted_for_record: list[dict[str, Any]] = []

        # 1. Detector (BOLA / BFLA)
        try:
            det_findings = self.detector.process(rec)
            for raw_f in det_findings:
                unified = normalize_unified_finding(
                    raw_f,
                    source_module="detector",
                    mode=self.config.mode,
                    enforcement_active=self.enforcement_active,
                )
                masked = self._mask_and_store_finding(unified)
                self.metrics.detector_findings += 1
                emitted_for_record.append(masked)
        except Exception as exc:
            self.metrics.module_errors["detector"] += 1
            result.errors.append(f"detector error: {exc}")

        # 2. Discovery (Shadow API + OpenAPI inference — never a blocking verdict)
        try:
            disc_findings = self.discovery.process(rec)
            for raw_f in disc_findings:
                unified = normalize_unified_finding(
                    raw_f,
                    source_module="discovery",
                    mode=self.config.mode,
                    enforcement_active=self.enforcement_active,
                )
                masked = self._mask_and_store_finding(unified)
                self.metrics.discovery_findings += 1
                emitted_for_record.append(masked)
        except Exception as exc:
            self.metrics.module_errors["discovery"] += 1
            result.errors.append(f"discovery error: {exc}")

        # 3. Rate Limiter & Bot Heuristics
        try:
            rl_findings = self.ratelimit.process(rec)
            for raw_f in rl_findings:
                unified = normalize_unified_finding(
                    raw_f,
                    source_module="ratelimit",
                    mode=self.config.mode,
                    enforcement_active=self.enforcement_active,
                )
                masked = self._mask_and_store_finding(unified)
                self.metrics.ratelimit_findings += 1
                emitted_for_record.append(masked)
        except Exception as exc:
            self.metrics.module_errors["ratelimit"] += 1
            result.errors.append(f"ratelimit error: {exc}")

        return emitted_for_record

    def process_record(self, raw_record: Any) -> list[dict[str, Any]]:
        """Validate and dispatch a single `Record` through all analysis and masking stages."""
        res = self.process_records([raw_record])
        return res.findings

    def process_records(self, records: Iterable[Any]) -> BackendRunResult:
        """Validate and process an iterable of `Record`s through all engines."""
        result = BackendRunResult()
        for raw in records:
            valid = validate_record(raw)
            if valid is None:
                self.metrics.records_dropped_malformed += 1
                result.records_dropped += 1
                continue

            self.metrics.records_parsed += 1
            result.records_processed += 1
            self._mask_and_store_record(valid)
            emitted = self._run_engines_on_record(valid, result)
            result.findings.extend(emitted)
        return result

    def process_fragments(self, fragments: Iterable[Any]) -> BackendRunResult:
        """Send `RawFragment` dicts through the configured parser adapter, then analyze `Record`s."""
        frag_list = list(fragments)
        self.metrics.raw_fragments_in += len(frag_list)

        result = BackendRunResult()
        try:
            batch: ParserBatchResult = self.parser_adapter.parse_fragments(frag_list)
        except ParserBridgeError as exc:
            self.metrics.parser_errors += 1
            self.metrics.module_errors["parser"] += 1
            result.errors.append(str(exc))
            return result
        except Exception as exc:
            self.metrics.parser_errors += 1
            self.metrics.module_errors["parser"] += 1
            result.errors.append(f"Unexpected parser adapter error: {exc}")
            return result

        self.metrics.parser_errors += batch.parser_errors
        self.metrics.records_dropped_malformed += batch.dropped_invalid_fragments
        for diag in batch.stderr_lines:
            self._parser_diagnostics.append(diag)
            result.parser_diagnostics.append(diag)

        rec_res = self.process_records(batch.records)
        result.records_processed = rec_res.records_processed
        result.records_dropped = rec_res.records_dropped + batch.dropped_invalid_fragments
        result.findings = rec_res.findings
        result.errors.extend(rec_res.errors)
        return result

    def ingest_sensor_frames(self, frames: Iterable[bytes]) -> BackendRunResult:
        """Decode binary `SensorPacketEvent` frames (replay mode) and run the full pipeline."""
        frame_list = list(frames)
        fragments, _meta, counters = replay_binary_stream(
            frame_list,
            boot_epoch_secs=self.config.boot_epoch_secs,
        )
        self.metrics.sensor_events_in += counters.packets_seen
        self.metrics.parser_errors += counters.parse_errors
        if counters.parse_errors:
            self.metrics.module_errors["sensor"] += counters.parse_errors
        return self.process_fragments(fragments)

    def ingest_sensor_file(self, bin_path: str | Path) -> BackendRunResult:
        """Read saved 2120-byte `SensorPacketEvent` frames from a binary replay file."""
        raw = Path(bin_path).read_bytes()
        frames = [
            raw[i : i + SENSOR_EVENT_SIZE]
            for i in range(0, len(raw), SENSOR_EVENT_SIZE)
            if i < len(raw)
        ]
        return self.ingest_sensor_frames(frames)

    def finalize_discovery(self, now_ts: float | None = None) -> list[dict[str, Any]]:
        """Run baseline comparison (Shadow + Zombie candidate detection) and mask any new findings."""
        try:
            diff = self.discovery.compare_baseline(now_ts=now_ts)
        except Exception:
            self.metrics.module_errors["discovery"] += 1
            return []

        newly_masked: list[dict[str, Any]] = []
        for raw_f in diff.get("newly_emitted_findings", []):
            unified = normalize_unified_finding(
                raw_f,
                source_module="discovery",
                mode=self.config.mode,
                enforcement_active=self.enforcement_active,
            )
            masked = self._mask_and_store_finding(unified)
            self.metrics.discovery_findings += 1
            newly_masked.append(masked)
        return newly_masked

    def get_findings(self) -> list[dict[str, Any]]:
        return list(self._findings)

    def get_records(self) -> list[dict[str, Any]]:
        return list(self._records)

    def get_inventory(self) -> list[dict[str, Any]]:
        return self.discovery.get_inventory()

    def get_discovered_openapi(self) -> dict[str, Any]:
        return self.discovery.generate_openapi()

    def get_parser_diagnostics(self) -> list[str]:
        return list(self._parser_diagnostics)

    def get_metrics(self) -> dict[str, Any]:
        return self.metrics.to_dict()
