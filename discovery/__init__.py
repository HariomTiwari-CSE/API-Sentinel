"""API-Sentinel Shadow & Zombie API Discovery Engine."""

from .engine import DiscoveryEngine, EndpointStats
from .models import DiscoveryConfig, DiscoveryFinding, NormalizedRecord
from .normalize import NormalizedRoute, PathParamSpec, canonicalize_openapi_path, normalize_route
from .openapi import (
    BaselineEndpoint,
    dump_openapi_json,
    dump_openapi_yaml,
    extract_baseline_endpoints,
    infer_json_schema,
    load_openapi_document,
    merge_json_schemas,
)
from .redact import sanitize_example, sanitize_text

__all__ = [
    "BaselineEndpoint",
    "DiscoveryConfig",
    "DiscoveryEngine",
    "DiscoveryFinding",
    "EndpointStats",
    "NormalizedRecord",
    "NormalizedRoute",
    "PathParamSpec",
    "canonicalize_openapi_path",
    "dump_openapi_json",
    "dump_openapi_yaml",
    "extract_baseline_endpoints",
    "infer_json_schema",
    "load_openapi_document",
    "merge_json_schemas",
    "normalize_route",
    "sanitize_example",
    "sanitize_text",
]
__version__ = "0.1.0"
