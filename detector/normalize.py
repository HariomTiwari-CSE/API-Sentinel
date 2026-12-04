"""URL path normalization and resource/object-ID extraction for authorization checks."""
from __future__ import annotations

import re
from dataclasses import dataclass

_VERSION_RE = re.compile(r"^v\d+(?:\.\d+)?$", re.IGNORECASE)
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_HEX_ID_RE = re.compile(r"^(?=.*\d)[0-9a-f]{8,}$", re.IGNORECASE)
_PREFIXED_ID_RE = re.compile(r"^[a-z]{2,12}[_-](?:\d+|[0-9a-f]{6,})$", re.IGNORECASE)


@dataclass(frozen=True)
class PathInfo:
    template: str
    resource: str
    object_id: str | None = None
    learn_resource: str = ""


def is_object_id(segment: str) -> bool:
    """Return True when a URL path segment looks like an object identifier."""
    if not segment or _VERSION_RE.match(segment):
        return False
    if segment.isdigit():
        return True
    if _UUID_RE.match(segment):
        return True
    if _HEX_ID_RE.match(segment):
        return True
    if _PREFIXED_ID_RE.match(segment):
        return True
    return False


def parse_path(raw_path: str) -> PathInfo:
    """Normalize a raw HTTP path (with optional query/fragment) into a PathInfo."""
    if not isinstance(raw_path, str):
        return PathInfo(template="/", resource="", object_id=None, learn_resource="")

    clean = raw_path.split("?", 1)[0].split("#", 1)[0].strip()
    if not clean:
        return PathInfo(template="/", resource="", object_id=None, learn_resource="")

    segments = [seg for seg in clean.split("/") if seg]
    if not segments:
        return PathInfo(template="/", resource="", object_id=None, learn_resource="")

    normalized: list[str] = []
    last_id_idx: int | None = None
    for idx, seg in enumerate(segments):
        if is_object_id(seg):
            normalized.append("{id}")
            last_id_idx = idx
        else:
            normalized.append(seg)

    template = "/" + "/".join(normalized)

    if last_id_idx is not None:
        object_id = segments[last_id_idx]
        resource = ""
        for idx in range(last_id_idx - 1, -1, -1):
            if not is_object_id(segments[idx]) and not _VERSION_RE.match(segments[idx]):
                resource = segments[idx].lower()
                break

        learn_resource = resource
        for idx in range(len(segments) - 1, last_id_idx, -1):
            if not is_object_id(segments[idx]) and not _VERSION_RE.match(segments[idx]):
                learn_resource = segments[idx].lower()
                break

        return PathInfo(
            template=template,
            resource=resource,
            object_id=object_id,
            learn_resource=learn_resource,
        )

    resource = ""
    for seg in reversed(segments):
        if not _VERSION_RE.match(seg):
            resource = seg.lower()
            break

    return PathInfo(
        template=template,
        resource=resource,
        object_id=None,
        learn_resource=resource,
    )
