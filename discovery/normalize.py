"""Route normalization, path-parameter extraction, and query-parameter parsing."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import parse_qsl

_VERSION_RE = re.compile(r"^v\d+(?:\.\d+)?$", re.IGNORECASE)
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_HEX_ID_RE = re.compile(r"^(?=.*\d)[0-9a-f]{8,}$", re.IGNORECASE)
_PREFIXED_ID_RE = re.compile(r"^[a-z]{2,12}[_-](?:\d+|[0-9a-f]{6,})$", re.IGNORECASE)
_TEMPLATE_PARAM_RE = re.compile(r"^\{[^{}]+\}$")


@dataclass(frozen=True)
class PathParamSpec:
    name: str
    inferred_type: str  # "integer" | "string"
    fmt: str | None = None


@dataclass(frozen=True)
class NormalizedRoute:
    template: str  # e.g. "/workshop/api/shop/orders/{order_id}"
    canonical_key: str  # e.g. "/workshop/api/shop/orders/{}"
    path_params: tuple[PathParamSpec, ...]
    query_params: dict[str, tuple[str, ...]]


def _singularize(segment: str) -> str:
    clean = re.sub(r"[^a-z0-9_]+", "_", segment.lower()).strip("_")
    if clean.endswith("ies") and len(clean) > 3:
        return clean[:-3] + "y"
    if clean.endswith("s") and len(clean) > 1 and not clean.endswith("ss"):
        return clean[:-1]
    return clean


def classify_id_segment(segment: str) -> tuple[bool, str, str | None]:
    """Identify whether a segment is a dynamic ID and infer its OpenAPI type/format."""
    if not segment or _VERSION_RE.match(segment):
        return False, "string", None
    if segment.isdigit():
        return True, "integer", None
    if _UUID_RE.match(segment):
        return True, "string", "uuid"
    if _HEX_ID_RE.match(segment):
        return True, "string", None
    if _PREFIXED_ID_RE.match(segment):
        return True, "string", None
    return False, "string", None


def canonicalize_openapi_path(path: str) -> str:
    """Convert any `{param}` placeholders in a path to `{}` for baseline matching."""
    clean = (path or "").split("?", 1)[0].split("#", 1)[0].strip()
    if not clean:
        return "/"
    segments = [seg for seg in clean.split("/") if seg]
    if not segments:
        return "/"
    canon_segs: list[str] = []
    for seg in segments:
        if _TEMPLATE_PARAM_RE.match(seg):
            canon_segs.append("{}")
        else:
            is_id, _, _ = classify_id_segment(seg)
            canon_segs.append("{}" if is_id else seg)
    return "/" + "/".join(canon_segs)


def infer_scalar_type(raw_val: str) -> str:
    """Infer an OpenAPI JSON schema scalar type from a query string value."""
    lower = raw_val.strip().lower()
    if lower in ("true", "false"):
        return "boolean"
    if re.fullmatch(r"-?\d+", raw_val.strip()):
        return "integer"
    if re.fullmatch(r"-?\d+\.\d+", raw_val.strip()):
        return "number"
    return "string"


def normalize_route(raw_path: str) -> NormalizedRoute:
    """Normalize a raw HTTP target path into an OpenAPI route template + query map."""
    if not isinstance(raw_path, str):
        return NormalizedRoute(
            template="/",
            canonical_key="/",
            path_params=(),
            query_params={},
        )

    no_frag = raw_path.split("#", 1)[0].strip()
    if "?" in no_frag:
        path_part, query_part = no_frag.split("?", 1)
    else:
        path_part, query_part = no_frag, ""

    segments = [seg for seg in path_part.split("/") if seg]
    if not segments:
        template_segs: list[str] = []
        canon_segs: list[str] = []
        params: list[PathParamSpec] = []
    else:
        template_segs = []
        canon_segs = []
        params = []
        used_names: dict[str, int] = {}

        for idx, seg in enumerate(segments):
            is_id, inferred_type, fmt = classify_id_segment(seg)
            if is_id:
                base_name = "id"
                for prev_idx in range(idx - 1, -1, -1):
                    prev = segments[prev_idx]
                    prev_is_id, _, _ = classify_id_segment(prev)
                    if not prev_is_id and not _VERSION_RE.match(prev):
                        singular = _singularize(prev)
                        if singular:
                            base_name = f"{singular}_id"
                        break
                count = used_names.get(base_name, 0) + 1
                used_names[base_name] = count
                param_name = base_name if count == 1 else f"{base_name}_{count}"
                template_segs.append(f"{{{param_name}}}")
                canon_segs.append("{}")
                params.append(PathParamSpec(name=param_name, inferred_type=inferred_type, fmt=fmt))
            else:
                template_segs.append(seg)
                canon_segs.append(seg)

    template = "/" + "/".join(template_segs) if template_segs else "/"
    canonical_key = "/" + "/".join(canon_segs) if canon_segs else "/"

    q_map: dict[str, list[str]] = {}
    if query_part:
        for k, v in parse_qsl(query_part, keep_blank_values=True):
            key = k.strip()
            if key:
                q_map.setdefault(key, []).append(v)

    return NormalizedRoute(
        template=template,
        canonical_key=canonical_key,
        path_params=tuple(params),
        query_params={k: tuple(vs) for k, vs in q_map.items()},
    )
