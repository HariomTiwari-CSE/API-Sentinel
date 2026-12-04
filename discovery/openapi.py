"""OpenAPI 3.0 schema inference, baseline YAML/JSON loading, and deterministic export."""
from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .normalize import canonicalize_openapi_path

try:
    import yaml as _pyyaml  # type: ignore
except ImportError:  # pragma: no cover - stdlib fallback tested directly
    _pyyaml = None

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?$")
_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "trace"})


@dataclass(frozen=True)
class BaselineEndpoint:
    method: str
    path: str
    canonical_key: str
    deprecated: bool = False
    summary: str = ""
    tags: tuple[str, ...] = ()


def infer_json_schema(value: Any, *, max_depth: int = 8, _depth: int = 0) -> dict[str, Any]:
    """Infer an OpenAPI 3.0-compatible schema from an observed Python/JSON value."""
    if _depth >= max_depth:
        return {"x-inferred-uncertainty": "max_schema_depth_reached"}

    if value is None:
        return {"nullable": True, "x-inferred-uncertainty": "null_value_only"}
    if isinstance(value, bool):
        return {"type": "boolean"}
    if isinstance(value, int):
        return {"type": "integer"}
    if isinstance(value, float):
        return {"type": "number"}
    if isinstance(value, str):
        schema: dict[str, Any] = {"type": "string"}
        if _UUID_RE.match(value):
            schema["format"] = "uuid"
        elif _ISO_DT_RE.match(value):
            schema["format"] = "date-time"
        return schema

    if isinstance(value, list):
        if not value:
            return {"type": "array", "items": {}, "x-inferred-uncertainty": "empty_array_observed"}
        item_schema = infer_json_schema(value[0], max_depth=max_depth, _depth=_depth + 1)
        for elem in value[1:25]:
            elem_schema = infer_json_schema(elem, max_depth=max_depth, _depth=_depth + 1)
            item_schema = merge_json_schemas(item_schema, elem_schema)
        return {"type": "array", "items": item_schema}

    if isinstance(value, dict):
        props: dict[str, Any] = {}
        req: list[str] = []
        for k in sorted(value.keys(), key=str):
            ks = str(k)
            props[ks] = infer_json_schema(value[k], max_depth=max_depth, _depth=_depth + 1)
            req.append(ks)
        out: dict[str, Any] = {"type": "object", "properties": props}
        if req:
            out["required"] = req
        return out

    return {"type": "string"}


def _schema_signature(schema: dict[str, Any]) -> str:
    return json.dumps(schema, sort_keys=True)


def merge_json_schemas(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    """Deterministically merge two inferred JSON schemas across observations."""
    if left == right:
        return dict(left)

    if left.get("nullable") and "type" not in left and "oneOf" not in left:
        merged = dict(right)
        merged["nullable"] = True
        return merged
    if right.get("nullable") and "type" not in right and "oneOf" not in right:
        merged = dict(left)
        merged["nullable"] = True
        return merged

    l_type = left.get("type")
    r_type = right.get("type")

    if l_type == "object" and r_type == "object":
        l_props = left.get("properties", {})
        r_props = right.get("properties", {})
        merged_props: dict[str, Any] = {}
        for key in sorted(set(l_props.keys()) | set(r_props.keys())):
            if key in l_props and key in r_props:
                merged_props[key] = merge_json_schemas(l_props[key], r_props[key])
            elif key in l_props:
                merged_props[key] = dict(l_props[key])
            else:
                merged_props[key] = dict(r_props[key])
        l_req = set(left.get("required", []))
        r_req = set(right.get("required", []))
        common_req = sorted(l_req & r_req)
        out: dict[str, Any] = {"type": "object", "properties": merged_props}
        if common_req:
            out["required"] = common_req
        if l_req != r_req:
            out["x-inferred-uncertainty"] = "optional_fields_varied"
        return out

    if l_type == "array" and r_type == "array":
        l_items = left.get("items") or {}
        r_items = right.get("items") or {}
        if not l_items:
            items = dict(r_items)
        elif not r_items:
            items = dict(l_items)
        else:
            items = merge_json_schemas(l_items, r_items)
        out = {"type": "array", "items": items}
        if not l_items or not r_items:
            out["x-inferred-uncertainty"] = "empty_array_observed"
        return out

    if {l_type, r_type} == {"integer", "number"}:
        merged = {"type": "number"}
        if left.get("nullable") or right.get("nullable"):
            merged["nullable"] = True
        return merged

    if l_type == "string" and r_type == "string":
        merged = {"type": "string"}
        if left.get("format") and left.get("format") == right.get("format"):
            merged["format"] = left["format"]
        if left.get("nullable") or right.get("nullable"):
            merged["nullable"] = True
        return merged

    variants: list[dict[str, Any]] = []
    seen_sigs: set[str] = set()
    for candidate in (left, right):
        sub_list = candidate["oneOf"] if "oneOf" in candidate else [candidate]
        for sub in sub_list:
            sig = _schema_signature(sub)
            if sig not in seen_sigs:
                seen_sigs.add(sig)
                variants.append(sub)
    variants.sort(key=_schema_signature)
    return {"oneOf": variants, "x-inferred-uncertainty": "mixed_types_observed"}


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _parse_yaml_scalar(token: str) -> Any:
    s = token.strip()
    if not s or s in ("null", "~"):
        return None
    if s in ("true", "True"):
        return True
    if s in ("false", "False"):
        return False
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        if s.startswith('"'):
            try:
                return json.loads(s)
            except ValueError:
                return s[1:-1]
        return s[1:-1].replace("''", "'")
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(part) for part in inner.split(",")]
    if s.startswith("{") and s.endswith("}"):
        try:
            return json.loads(s)
        except ValueError:
            return {} if s == "{}" else s
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    if re.fullmatch(r"-?\d+\.\d+", s):
        return float(s)
    return s


def _split_yaml_key_val(text: str) -> tuple[str, str] | None:
    in_single = False
    in_double = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                raw_key = text[:idx].strip()
                raw_val = text[idx + 1 :].strip()
                key = str(_parse_yaml_scalar(raw_key)) if raw_key else ""
                return key, raw_val
    return None


def _parse_simple_yaml(text: str) -> Any:
    """Minimal stdlib YAML subset parser covering OpenAPI 3.0 mappings, lists, and block scalars."""
    raw_lines = text.splitlines()
    tokens: list[tuple[int, str]] = []
    idx = 0
    while idx < len(raw_lines):
        raw_line = raw_lines[idx]
        idx += 1
        no_comment = _strip_yaml_comment(raw_line).rstrip()
        if not no_comment.strip() or no_comment.strip() in ("---", "..."):
            continue
        indent = len(no_comment) - len(no_comment.lstrip(" "))
        stripped = no_comment.strip()

        if stripped.endswith((">", "|")) and ":" in stripped:
            kv = _split_yaml_key_val(stripped)
            if kv is not None and kv[1] in (">", "|"):
                key, style = kv
                block_lines: list[str] = []
                block_indent: int | None = None
                while idx < len(raw_lines):
                    nxt = raw_lines[idx]
                    if not nxt.strip():
                        block_lines.append("")
                        idx += 1
                        continue
                    nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                    if nxt_indent <= indent:
                        break
                    if block_indent is None:
                        block_indent = nxt_indent
                    block_lines.append(nxt[block_indent:])
                    idx += 1
                joined = " ".join(l.strip() for l in block_lines if l.strip()) if style == ">" else "\n".join(block_lines)
                tokens.append((indent, f"{json.dumps(key)}: {json.dumps(joined)}"))
                continue

        kv = _split_yaml_key_val(stripped)
        if (
            not stripped.startswith("- ")
            and stripped != "-"
            and kv is not None
            and kv[1]
            and not kv[1].startswith(("'", '"'))
        ):
            key, scalar = kv
            fragments = [scalar]
            while idx < len(raw_lines):
                nxt = _strip_yaml_comment(raw_lines[idx]).rstrip()
                if not nxt.strip():
                    break
                nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                if nxt_indent <= indent:
                    break
                fragments.append(nxt.strip())
                idx += 1
            if len(fragments) > 1:
                folded = " ".join(fragments)
                tokens.append((indent, f"{json.dumps(key)}: {json.dumps(folded)}"))
                continue

        tokens.append((indent, stripped))

    if not tokens:
        return {}

    def parse_block(pos: int, base_indent: int) -> tuple[Any, int]:
        if pos >= len(tokens):
            return {}, pos
        if tokens[pos][1].startswith("- ") or tokens[pos][1] == "-":
            items: list[Any] = []
            while pos < len(tokens) and tokens[pos][0] == base_indent and (
                tokens[pos][1].startswith("- ") or tokens[pos][1] == "-"
            ):
                item_text = tokens[pos][1][1:].strip()
                pos += 1
                if not item_text:
                    if pos < len(tokens) and tokens[pos][0] > base_indent:
                        val, pos = parse_block(pos, tokens[pos][0])
                        items.append(val)
                    else:
                        items.append(None)
                else:
                    kv = _split_yaml_key_val(item_text)
                    if kv is not None:
                        k, v_str = kv
                        item_dict: dict[str, Any] = {}
                        if v_str:
                            item_dict[k] = _parse_yaml_scalar(v_str)
                        elif pos < len(tokens) and tokens[pos][0] > base_indent:
                            child, pos = parse_block(pos, tokens[pos][0])
                            item_dict[k] = child
                        else:
                            item_dict[k] = None
                        if pos < len(tokens) and tokens[pos][0] > base_indent:
                            extra, pos = parse_block(pos, tokens[pos][0])
                            if isinstance(extra, dict):
                                item_dict.update(extra)
                        items.append(item_dict)
                    else:
                        items.append(_parse_yaml_scalar(item_text))
            return items, pos

        mapping: dict[str, Any] = {}
        while pos < len(tokens) and tokens[pos][0] == base_indent:
            line = tokens[pos][1]
            if line.startswith("- ") or line == "-":
                break
            kv = _split_yaml_key_val(line)
            if kv is None:
                pos += 1
                continue
            key, val_str = kv
            pos += 1
            if val_str:
                mapping[key] = _parse_yaml_scalar(val_str)
            elif pos < len(tokens) and (
                tokens[pos][0] > base_indent
                or (
                    tokens[pos][0] == base_indent
                    and (tokens[pos][1].startswith("- ") or tokens[pos][1] == "-")
                )
            ):
                child, pos = parse_block(pos, tokens[pos][0])
                mapping[key] = child
            else:
                mapping[key] = {}
        return mapping, pos

    parsed, _ = parse_block(0, tokens[0][0])
    return parsed


def load_openapi_document(source: str | Path | Mapping[str, Any]) -> dict[str, Any]:
    """Load an OpenAPI 3.0 document from a YAML/JSON path or mapping."""
    if isinstance(source, Mapping):
        return dict(source)
    path = Path(source)
    raw = path.read_text(encoding="utf-8")
    stripped = raw.lstrip()
    if stripped.startswith("{"):
        loaded = json.loads(raw)
        return dict(loaded) if isinstance(loaded, Mapping) else {}
    if _pyyaml is not None:
        loaded = _pyyaml.safe_load(raw)
        return dict(loaded) if isinstance(loaded, Mapping) else {}
    loaded = _parse_simple_yaml(raw)
    return dict(loaded) if isinstance(loaded, Mapping) else {}


def extract_baseline_endpoints(doc: Mapping[str, Any]) -> dict[tuple[str, str], BaselineEndpoint]:
    """Extract normalized `(METHOD, canonical_path)` entries from an OpenAPI doc."""
    paths = doc.get("paths") or {}
    if not isinstance(paths, Mapping):
        return {}

    endpoints: dict[tuple[str, str], BaselineEndpoint] = {}
    for raw_path, path_item in paths.items():
        if not isinstance(raw_path, str) or not isinstance(path_item, Mapping):
            continue
        canon = canonicalize_openapi_path(raw_path)
        for method_key, operation in path_item.items():
            if not isinstance(method_key, str) or method_key.lower() not in _HTTP_METHODS:
                continue
            op = operation if isinstance(operation, Mapping) else {}
            method = method_key.upper()
            tags_raw = op.get("tags") or ()
            tags = tuple(str(t) for t in tags_raw) if isinstance(tags_raw, (list, tuple)) else ()
            endpoints[(method, canon)] = BaselineEndpoint(
                method=method,
                path=raw_path,
                canonical_key=canon,
                deprecated=bool(op.get("deprecated", False)),
                summary=str(op.get("summary", "") or ""),
                tags=tags,
            )
    return endpoints


def dump_openapi_json(doc: Mapping[str, Any]) -> str:
    """Serialize an OpenAPI dictionary as deterministic formatted JSON."""
    return json.dumps(doc, indent=2, sort_keys=True)


def _yaml_scalar(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    text = str(val)
    if (
        not text
        or text in ("true", "false", "null", "~")
        or text[0] in ("-", "*", "&", "@", "!", ">", "|", "%", "?")
        or any(ch in text for ch in (":", "#", "{", "}", "[", "]", "\n", '"', "'"))
        or text[0].isspace()
        or text[-1].isspace()
        or re.fullmatch(r"-?\d+(?:\.\d+)?", text)
    ):
        return json.dumps(text)
    return text


def _dump_yaml_node(node: Any, indent: int = 0) -> list[str]:
    pad = "  " * indent
    if isinstance(node, Mapping):
        if not node:
            return [f"{pad}{{}}"]
        lines: list[str] = []
        for k in sorted(node.keys(), key=str):
            ks = _yaml_scalar(str(k))
            v = node[k]
            if isinstance(v, Mapping) and v:
                lines.append(f"{pad}{ks}:")
                lines.extend(_dump_yaml_node(v, indent + 1))
            elif isinstance(v, list) and v:
                lines.append(f"{pad}{ks}:")
                lines.extend(_dump_yaml_node(v, indent + 1))
            elif isinstance(v, Mapping):
                lines.append(f"{pad}{ks}: {{}}")
            elif isinstance(v, list):
                lines.append(f"{pad}{ks}: []")
            else:
                lines.append(f"{pad}{ks}: {_yaml_scalar(v)}")
        return lines

    if isinstance(node, list):
        if not node:
            return [f"{pad}[]"]
        lines = []
        for item in node:
            if isinstance(item, Mapping) and item:
                sub = _dump_yaml_node(item, indent + 1)
                first = sub[0].lstrip(" ")
                lines.append(f"{pad}- {first}")
                lines.extend(sub[1:])
            elif isinstance(item, list) and item:
                lines.append(f"{pad}-")
                lines.extend(_dump_yaml_node(item, indent + 1))
            elif isinstance(item, Mapping):
                lines.append(f"{pad}- {{}}")
            elif isinstance(item, list):
                lines.append(f"{pad}- []")
            else:
                lines.append(f"{pad}- {_yaml_scalar(item)}")
        return lines

    return [f"{pad}{_yaml_scalar(node)}"]


def dump_openapi_yaml(doc: Mapping[str, Any]) -> str:
    """Serialize an OpenAPI dictionary as deterministic YAML."""
    if _pyyaml is not None:
        return _pyyaml.safe_dump(dict(doc), sort_keys=True, allow_unicode=False)
    return "\n".join(_dump_yaml_node(doc)) + "\n"
