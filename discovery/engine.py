"""Stateful API Discovery Engine: traffic learning, OpenAPI inference, and API9 detection."""
from __future__ import annotations

import json
from collections import Counter, OrderedDict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import DiscoveryConfig, DiscoveryFinding, NormalizedRecord
from .normalize import infer_scalar_type, normalize_route
from .openapi import (
    BaselineEndpoint,
    dump_openapi_json,
    dump_openapi_yaml,
    extract_baseline_endpoints,
    infer_json_schema,
    load_openapi_document,
    merge_json_schemas,
)
from .redact import sanitize_example


@dataclass
class EndpointStats:
    """Accumulated traffic and schema statistics for one normalized `(method, route)`."""

    method: str
    template: str
    canonical_key: str
    first_seen: float
    last_seen: float
    request_count: int = 0
    status_codes: Counter[int] = field(default_factory=Counter)
    path_params: dict[str, dict[str, Any]] = field(default_factory=dict)
    query_params: dict[str, dict[str, Any]] = field(default_factory=dict)
    req_schema: dict[str, Any] | None = None
    req_samples: int = 0
    req_example: Any = None
    req_example_key: tuple[float, str] | None = None
    resp_schemas: dict[str, dict[str, Any]] = field(default_factory=dict)
    resp_samples: dict[str, int] = field(default_factory=dict)
    resp_examples: dict[str, Any] = field(default_factory=dict)
    resp_example_keys: dict[str, tuple[float, str]] = field(default_factory=dict)
    latency_sum_ms: float = 0.0
    last_user: str = "anonymous"
    last_src_ip: str = ""


class DiscoveryEngine:
    """Observes normalized API traffic to infer OpenAPI 3.0 specs and detect Shadow/Zombie APIs."""

    def __init__(
        self,
        config: DiscoveryConfig | None = None,
        baseline: str | Path | Mapping[str, Any] | None = None,
    ) -> None:
        self.config = config or DiscoveryConfig()
        self._endpoints: OrderedDict[tuple[str, str], EndpointStats] = OrderedDict()
        self._baseline: dict[tuple[str, str], BaselineEndpoint] = {}
        self._findings: OrderedDict[tuple[str, str, str], DiscoveryFinding] = OrderedDict()
        self.observation_start_ts: float | None = None
        self.observation_end_ts: float | None = None
        self.malformed_records_count: int = 0
        self.dropped_endpoint_count: int = 0
        self.dropped_finding_count: int = 0

        initial_baseline = baseline if baseline is not None else self.config.baseline_path
        if initial_baseline is not None:
            self.load_baseline(initial_baseline)

    def load_baseline(self, baseline_document: str | Path | Mapping[str, Any]) -> int:
        """Load or replace the official OpenAPI baseline used for Shadow/Zombie comparison."""
        doc = load_openapi_document(baseline_document)
        self._baseline = extract_baseline_endpoints(doc)
        return len(self._baseline)

    def observe(self, record: Any) -> NormalizedRecord | None:
        """Observe one `Record` (or dict), updating endpoint statistics and inferred schemas."""
        rec = NormalizedRecord.coerce(record)
        if rec is None:
            self.malformed_records_count += 1
            return None

        if rec.ts > 0.0:
            if self.observation_start_ts is None or rec.ts < self.observation_start_ts:
                self.observation_start_ts = rec.ts
            if self.observation_end_ts is None or rec.ts > self.observation_end_ts:
                self.observation_end_ts = rec.ts

        route = normalize_route(rec.path)
        key = (rec.method, route.canonical_key)
        stats = self._endpoints.get(key)
        if stats is None:
            if len(self._endpoints) >= max(1, self.config.max_observed_endpoints):
                self.dropped_endpoint_count += 1
                return rec
            stats = EndpointStats(
                method=rec.method,
                template=route.template,
                canonical_key=route.canonical_key,
                first_seen=rec.ts,
                last_seen=rec.ts,
            )
            self._endpoints[key] = stats
        else:
            self._endpoints.move_to_end(key)

        stats.request_count += 1
        if rec.ts > 0.0:
            if stats.first_seen == 0.0 or rec.ts < stats.first_seen:
                stats.first_seen = rec.ts
            if rec.ts > stats.last_seen:
                stats.last_seen = rec.ts
        stats.latency_sum_ms += max(0.0, rec.latency_ms)
        if rec.status > 0:
            stats.status_codes[rec.status] += 1
        stats.last_user = rec.user
        stats.last_src_ip = rec.src_ip

        for param in route.path_params:
            p_entry = stats.path_params.setdefault(
                param.name,
                {"types": set(), "formats": set()},
            )
            p_entry["types"].add(param.inferred_type)
            if param.fmt:
                p_entry["formats"].add(param.fmt)

        for q_name, q_vals in route.query_params.items():
            q_entry = stats.query_params.setdefault(
                q_name,
                {"types": set(), "count": 0},
            )
            q_entry["count"] += 1
            for val in q_vals:
                q_entry["types"].add(infer_scalar_type(val))

        if rec.req_body is not None:
            inferred = infer_json_schema(rec.req_body, max_depth=self.config.max_schema_depth)
            if stats.req_schema is None:
                stats.req_schema = inferred
            else:
                stats.req_schema = merge_json_schemas(stats.req_schema, inferred)
            stats.req_samples += 1
            if self.config.include_examples:
                sanitized_req = sanitize_example(
                    rec.req_body,
                    max_depth=self.config.max_schema_depth,
                    max_keys=self.config.max_example_keys,
                )
                ex_key = (rec.ts, json.dumps(sanitized_req, sort_keys=True))
                if stats.req_example_key is None or ex_key < stats.req_example_key:
                    stats.req_example = sanitized_req
                    stats.req_example_key = ex_key

        if rec.status > 0 and rec.resp_body is not None:
            status_key = str(rec.status)
            inferred_resp = infer_json_schema(rec.resp_body, max_depth=self.config.max_schema_depth)
            if status_key not in stats.resp_schemas:
                stats.resp_schemas[status_key] = inferred_resp
            else:
                stats.resp_schemas[status_key] = merge_json_schemas(
                    stats.resp_schemas[status_key], inferred_resp
                )
            stats.resp_samples[status_key] = stats.resp_samples.get(status_key, 0) + 1
            if self.config.include_examples:
                sanitized_resp = sanitize_example(
                    rec.resp_body,
                    max_depth=self.config.max_schema_depth,
                    max_keys=self.config.max_example_keys,
                )
                ex_key = (rec.ts, json.dumps(sanitized_resp, sort_keys=True))
                prev_key = stats.resp_example_keys.get(status_key)
                if prev_key is None or ex_key < prev_key:
                    stats.resp_examples[status_key] = sanitized_resp
                    stats.resp_example_keys[status_key] = ex_key

        return rec

    def observe_stream(self, records: Iterable[Any]) -> int:
        """Observe an iterable stream of records and return valid record count."""
        accepted = 0
        for rec in records:
            if self.observe(rec) is not None:
                accepted += 1
        return accepted

    def _record_shadow_finding(self, stats: EndpointStats) -> DiscoveryFinding | None:
        fkey = ("SHADOW_API", stats.method, stats.canonical_key)
        existing = self._findings.get(fkey)
        if existing is not None:
            existing.ts = max(existing.ts, stats.last_seen)
            existing.evidence["last_seen"] = stats.last_seen
            existing.evidence["request_count"] = stats.request_count
            return None

        finding = DiscoveryFinding(
            type="SHADOW_API",
            owasp="API9",
            user=stats.last_user,
            src_ip=stats.last_src_ip,
            endpoint=f"{stats.method} {stats.template}",
            severity="high",
            action="alert",
            reason=f"Undocumented endpoint {stats.method} {stats.template} absent from baseline OpenAPI spec",
            ts=stats.last_seen,
            evidence={
                "method": stats.method,
                "endpoint": stats.template,
                "canonical_key": stats.canonical_key,
                "first_seen": stats.first_seen,
                "last_seen": stats.last_seen,
                "request_count": stats.request_count,
                "in_baseline": False,
                "status_codes": sorted(stats.status_codes.keys()),
            },
        )
        self._store_finding(fkey, finding)
        return finding

    def _store_finding(
        self, key: tuple[str, str, str], finding: DiscoveryFinding
    ) -> None:
        if key in self._findings:
            self._findings[key] = finding
            self._findings.move_to_end(key)
            return
        limit = max(1, self.config.max_retained_findings)
        if len(self._findings) >= limit:
            self._findings.popitem(last=False)
            self.dropped_finding_count += 1
        self._findings[key] = finding

    def process(self, record: Any) -> list[DiscoveryFinding]:
        """Observe one record and return any newly triggered Shadow API finding."""
        rec = self.observe(record)
        if rec is None or not self._baseline:
            return []
        route = normalize_route(rec.path)
        key = (rec.method, route.canonical_key)
        if key in self._baseline:
            return []
        stats = self._endpoints[key]
        finding = self._record_shadow_finding(stats)
        return [finding] if finding is not None else []

    def process_stream(self, records: Iterable[Any]) -> list[DiscoveryFinding]:
        """Process a stream of records and return deduplicated new findings."""
        emitted: list[DiscoveryFinding] = []
        for rec in records:
            emitted.extend(self.process(rec))
        return emitted

    def compare_baseline(
        self,
        openapi_document: str | Path | Mapping[str, Any] | None = None,
        *,
        now_ts: float | None = None,
    ) -> dict[str, Any]:
        """Compare observed endpoints against a baseline OpenAPI spec for Shadow & Zombie APIs."""
        if openapi_document is not None:
            self.load_baseline(openapi_document)

        if not self._baseline:
            return {
                "baseline_loaded": False,
                "shadow_endpoints": [],
                "zombie_candidates": [],
                "documented_active": [],
                "newly_emitted_findings": [],
            }

        newly_emitted: list[DiscoveryFinding] = []
        shadow_endpoints: list[str] = []
        documented_active: list[str] = []

        for key, stats in sorted(self._endpoints.items()):
            if key in self._baseline:
                documented_active.append(f"{stats.method} {stats.template}")
            else:
                shadow_endpoints.append(f"{stats.method} {stats.template}")
                f = self._record_shadow_finding(stats)
                if f is not None:
                    newly_emitted.append(f)

        effective_now = now_ts if now_ts is not None else self.observation_end_ts
        zombie_candidates: list[str] = []
        if (
            effective_now is not None
            and self.observation_start_ts is not None
            and effective_now >= self.observation_start_ts
        ):
            window_s = effective_now - self.observation_start_ts
            ready_for_zombie_check = (
                window_s >= self.config.zombie_inactivity_s
                and window_s >= self.config.min_observation_window_s
            )
            if ready_for_zombie_check:
                for key, base_ep in sorted(self._baseline.items()):
                    stats = self._endpoints.get(key)
                    if stats is None:
                        inactivity_s = window_s
                        first_seen = None
                        last_seen = None
                        req_count = 0
                    else:
                        inactivity_s = max(0.0, effective_now - stats.last_seen)
                        first_seen = stats.first_seen
                        last_seen = stats.last_seen
                        req_count = stats.request_count

                    if inactivity_s >= self.config.zombie_inactivity_s:
                        ep_label = f"{base_ep.method} {base_ep.path}"
                        zombie_candidates.append(ep_label)
                        fkey = ("ZOMBIE_API_CANDIDATE", base_ep.method, base_ep.canonical_key)
                        if fkey not in self._findings:
                            z_finding = DiscoveryFinding(
                                type="ZOMBIE_API_CANDIDATE",
                                owasp="API9",
                                user="system",
                                src_ip="",
                                endpoint=ep_label,
                                severity="medium" if base_ep.deprecated else "low",
                                action="alert",
                                reason=(
                                    f"Baseline endpoint {ep_label} had no traffic for "
                                    f"{round(inactivity_s, 1)}s (threshold {self.config.zombie_inactivity_s}s)"
                                ),
                                ts=effective_now,
                                evidence={
                                    "method": base_ep.method,
                                    "endpoint": base_ep.path,
                                    "canonical_key": base_ep.canonical_key,
                                    "first_seen": first_seen,
                                    "last_seen": last_seen,
                                    "request_count": req_count,
                                    "in_baseline": True,
                                    "deprecated_in_baseline": base_ep.deprecated,
                                    "inactivity_seconds": round(inactivity_s, 2),
                                    "inactivity_threshold_s": self.config.zombie_inactivity_s,
                                    "observation_window_s": round(window_s, 2),
                                },
                            )
                            self._store_finding(fkey, z_finding)
                            newly_emitted.append(z_finding)

        return {
            "baseline_loaded": True,
            "baseline_endpoints_count": len(self._baseline),
            "observed_endpoints_count": len(self._endpoints),
            "documented_active": documented_active,
            "shadow_endpoints": shadow_endpoints,
            "zombie_candidates": zombie_candidates,
            "newly_emitted_findings": [f.to_dict() for f in newly_emitted],
        }

    def get_findings(self) -> list[DiscoveryFinding]:
        """Return all deduplicated Shadow API and Zombie API candidate findings."""
        return sorted(
            self._findings.values(),
            key=lambda f: (f.type, f.endpoint),
        )

    def get_inventory(self) -> list[dict[str, Any]]:
        """Return observed endpoint inventory compatible with dashboard/masking views."""
        finding_by_key = {(f.evidence.get("method"), f.evidence.get("canonical_key")): f for f in self._findings.values()}
        items: list[dict[str, Any]] = []
        for key, stats in sorted(self._endpoints.items(), key=lambda kv: (-kv[1].request_count, kv[0])):
            if not self._baseline:
                status = "observed"
            elif key in self._baseline:
                status = "documented"
            else:
                status = "shadow"
            avg_lat = round(stats.latency_sum_ms / stats.request_count, 2) if stats.request_count else 0.0
            owasp_tags = ["API9"] if key in finding_by_key else []
            items.append(
                {
                    "endpoint": stats.template,
                    "method": stats.method,
                    "status": status,
                    "hits": stats.request_count,
                    "avg_latency_ms": avg_lat,
                    "owasp_tags": owasp_tags,
                    "first_seen": stats.first_seen,
                    "last_seen": stats.last_seen,
                }
            )
        return items

    def generate_openapi(self) -> dict[str, Any]:
        """Generate a deterministic, explicitly non-authoritative OpenAPI 3.0.3 document."""
        paths_out: dict[str, dict[str, Any]] = {}

        for (method, _canon), stats in sorted(
            self._endpoints.items(),
            key=lambda kv: (kv[1].template, kv[0][0]),
        ):
            path_item = paths_out.setdefault(stats.template, {})
            parameters: list[dict[str, Any]] = []

            for p_name, p_meta in sorted(stats.path_params.items()):
                types = p_meta["types"]
                p_type = "integer" if types == {"integer"} else "string"
                schema: dict[str, Any] = {"type": p_type}
                if p_type == "string" and p_meta["formats"] == {"uuid"}:
                    schema["format"] = "uuid"
                parameters.append(
                    {
                        "name": p_name,
                        "in": "path",
                        "required": True,
                        "schema": schema,
                        "x-inferred": True,
                    }
                )

            for q_name, q_meta in sorted(stats.query_params.items()):
                types = q_meta["types"]
                if types == {"integer"}:
                    q_schema: dict[str, Any] = {"type": "integer"}
                elif types <= {"integer", "number"}:
                    q_schema = {"type": "number"}
                elif types == {"boolean"}:
                    q_schema = {"type": "boolean"}
                elif len(types) > 1:
                    q_schema = {"type": "string", "x-inferred-uncertainty": f"mixed_query_types:{sorted(types)}"}
                else:
                    q_schema = {"type": "string"}
                parameters.append(
                    {
                        "name": q_name,
                        "in": "query",
                        "required": q_meta["count"] == stats.request_count and stats.request_count >= self.config.min_samples_for_confidence,
                        "schema": q_schema,
                        "x-inferred": True,
                    }
                )

            uncertainty_reasons: list[str] = []
            if stats.request_count < self.config.min_samples_for_confidence:
                uncertainty_reasons.append(
                    f"low_sample_count:{stats.request_count}<{self.config.min_samples_for_confidence}"
                )
            if stats.req_schema is None and method in ("POST", "PUT", "PATCH"):
                uncertainty_reasons.append("no_request_body_observed")
            if not stats.resp_schemas:
                uncertainty_reasons.append("no_response_body_observed")

            operation: dict[str, Any] = {
                "summary": f"Inferred from {stats.request_count} observed call(s)",
                "x-inferred": True,
                "x-observed-samples": stats.request_count,
                "x-first-seen": stats.first_seen,
                "x-last-seen": stats.last_seen,
            }
            if uncertainty_reasons:
                operation["x-uncertainty"] = uncertainty_reasons
            if parameters:
                operation["parameters"] = parameters

            if stats.req_schema is not None:
                media_type = "application/json" if isinstance(stats.req_example, (dict, list)) or stats.req_schema.get("type") in ("object", "array") else "text/plain"
                content_entry: dict[str, Any] = {"schema": stats.req_schema}
                if self.config.include_examples and stats.req_example is not None:
                    content_entry["example"] = stats.req_example
                operation["requestBody"] = {
                    "required": stats.req_samples == stats.request_count,
                    "x-inferred": True,
                    "content": {media_type: content_entry},
                }

            responses: dict[str, Any] = {}
            observed_statuses = sorted(stats.status_codes.keys())
            if not observed_statuses:
                responses["default"] = {
                    "description": "Observed transaction without recorded HTTP status",
                    "x-inferred-uncertainty": "missing_status_code",
                }
            else:
                for code in observed_statuses:
                    code_str = str(code)
                    resp_obj: dict[str, Any] = {
                        "description": f"Observed HTTP {code_str} response ({stats.status_codes[code]}x)",
                        "x-inferred": True,
                    }
                    if code_str in stats.resp_schemas:
                        r_schema = stats.resp_schemas[code_str]
                        r_ex = stats.resp_examples.get(code_str)
                        media = "application/json" if isinstance(r_ex, (dict, list)) or r_schema.get("type") in ("object", "array") else "text/plain"
                        r_content: dict[str, Any] = {"schema": r_schema}
                        if self.config.include_examples and r_ex is not None:
                            r_content["example"] = r_ex
                        resp_obj["content"] = {media: r_content}
                    responses[code_str] = resp_obj

            operation["responses"] = responses
            path_item[method.lower()] = operation

        return {
            "openapi": "3.0.3",
            "info": {
                "title": self.config.title,
                "version": self.config.version,
                "x-generated-by": "api-sentinel-discovery",
                "x-authoritative": False,
                "x-inference-disclaimer": (
                    "Schema inferred automatically from runtime traffic; "
                    "incomplete and not an authoritative API contract."
                ),
            },
            "paths": paths_out,
        }

    def export_openapi(self, fmt: str = "json") -> str:
        """Render the generated OpenAPI 3.0.3 document as deterministic JSON or YAML."""
        doc = self.generate_openapi()
        lower = fmt.strip().lower()
        if lower in ("yaml", "yml"):
            return dump_openapi_yaml(doc)
        if lower == "json":
            return dump_openapi_json(doc)
        raise ValueError(f"Unsupported OpenAPI export format: {fmt}")
