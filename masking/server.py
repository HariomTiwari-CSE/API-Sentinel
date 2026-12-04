"""FastAPI telemetry & PII-masking gateway serving the API-Sentinel React dashboard.

Run with:
    uvicorn masking.server:app --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

import json
import os
import re
import time
from collections import Counter, OrderedDict
from pathlib import Path
from typing import Any

try:
    from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
    from fastapi.middleware.cors import CORSMiddleware
    from pydantic import BaseModel, Field

    _HAS_FASTAPI = True
except ImportError:  # pragma: no cover - allows stdlib TelemetryStore usage without FastAPI
    FastAPI = Any  # type: ignore[misc,assignment]
    HTTPException = RuntimeError  # type: ignore[misc,assignment]
    WebSocket = Any  # type: ignore[misc,assignment]
    WebSocketDisconnect = Exception  # type: ignore[misc,assignment]
    CORSMiddleware = None  # type: ignore[assignment]
    BaseModel = object  # type: ignore[misc,assignment]

    def Field(*_args: Any, **_kwargs: Any) -> Any:  # type: ignore[no-redef]
        return _kwargs.get("default", _args[0] if _args else None)

    _HAS_FASTAPI = False

from .pii import MaskingConfig, PIIMasker

OWASP_CATALOG: list[dict[str, str]] = [
    {
        "id": "API1",
        "code": "API1:2023",
        "name": "Broken Object Level Authorization (BOLA)",
        "description": "Endpoints expose object IDs without validating that the caller owns the requested resource.",
    },
    {
        "id": "API2",
        "code": "API2:2023",
        "name": "Broken Authentication",
        "description": "Weak token validation, credential stuffing exposure, or missing session safeguards.",
    },
    {
        "id": "API3",
        "code": "API3:2023",
        "name": "Broken Object Property Level Authorization",
        "description": "Excessive data exposure or mass-assignment on sensitive object properties.",
    },
    {
        "id": "API4",
        "code": "API4:2023",
        "name": "Unrestricted Resource Consumption",
        "description": "Missing rate limits, pagination caps, or bot throttling allowing abuse.",
    },
    {
        "id": "API5",
        "code": "API5:2023",
        "name": "Broken Function Level Authorization (BFLA)",
        "description": "Regular users invoke administrative or internal functions due to missing role checks.",
    },
    {
        "id": "API6",
        "code": "API6:2023",
        "name": "Unrestricted Access to Sensitive Business Flows",
        "description": "Automated abuse of checkout, coupon redemption, or account creation workflows.",
    },
    {
        "id": "API7",
        "code": "API7:2023",
        "name": "Server Side Request Forgery (SSRF)",
        "description": "API fetches user-supplied remote URLs without allowlist validation.",
    },
    {
        "id": "API8",
        "code": "API8:2023",
        "name": "Security Misconfiguration",
        "description": "Verbose stack traces, permissive CORS, or unhardened headers.",
    },
    {
        "id": "API9",
        "code": "API9:2023",
        "name": "Improper Inventory Management",
        "description": "Undocumented Shadow APIs or deprecated Zombie APIs left exposed in production.",
    },
    {
        "id": "API10",
        "code": "API10:2023",
        "name": "Unsafe Consumption of APIs",
        "description": "Blindly trusting third-party API payloads without validation or sanitization.",
    },
]

_DEFAULT_SEED_DIR = Path(__file__).resolve().parent.parent / "testbed" / "data"

DEFAULT_CORS_ORIGINS: tuple[str, ...] = (
    "http://localhost:5173",
    "http://127.0.0.1:5173",
)
MAX_WS_CLIENTS = 100
MAX_INVENTORY_ENTRIES = 5000
MAX_PAGE_LIMIT = 500
MAX_PREVIEW_BYTES = 65_536
ALLOWED_SEVERITIES: frozenset[str] = frozenset({"critical", "high", "medium", "low", "info"})
ALLOWED_ACTIONS: frozenset[str] = frozenset({"block", "alert", "allow", "log"})
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")


def resolve_cors_origins(env_value: str | None = None) -> list[str]:
    """Return explicit allowed CORS origins; never permits wildcard `*`."""
    raw = os.environ.get("API_SENTINEL_CORS_ORIGINS", "") if env_value is None else env_value
    origins: list[str] = []
    for item in raw.split(","):
        candidate = item.strip().rstrip("/")
        if not candidate or candidate == "*":
            continue
        if candidate.startswith(("http://", "https://")) and candidate not in origins:
            origins.append(candidate)
    return origins or list(DEFAULT_CORS_ORIGINS)


def validate_filter_token(
    value: str | None,
    *,
    name: str,
    allowed: frozenset[str] | None = None,
    max_len: int = 32,
) -> str | None:
    """Validate optional API filter token (`owasp`, `severity`, `action`)."""
    if value is None:
        return None
    cleaned = str(value).strip()
    if not cleaned:
        return None
    if len(cleaned) > max_len or not _TOKEN_RE.match(cleaned):
        raise ValueError(f"Invalid `{name}` query filter")
    if allowed is not None and cleaned.lower() not in allowed:
        raise ValueError(f"Unsupported `{name}` filter value: {cleaned}")
    return cleaned


def validate_pagination(
    limit: int,
    offset: int = 0,
    *,
    max_limit: int = MAX_PAGE_LIMIT,
) -> tuple[int, int]:
    """Validate pagination bounds so clients cannot request unbounded slices."""
    if isinstance(limit, bool) or isinstance(offset, bool):
        raise ValueError("Pagination parameters must be integers")
    if limit < 1 or limit > max_limit:
        raise ValueError(f"`limit` must be between 1 and {max_limit}")
    if offset < 0 or offset > 100_000:
        raise ValueError("`offset` must be between 0 and 100000")
    return int(limit), int(offset)


def sanitize_record_summary(record: dict[str, Any]) -> dict[str, Any]:
    """Build a telemetry-safe record summary without raw request/response bodies."""
    raw_path = str(record.get("path", "/"))
    clean_path = raw_path.split("?", 1)[0]
    return {
        "ts": float(record.get("ts", 0.0)),
        "user": str(record.get("user", "anonymous")),
        "method": str(record.get("method", "GET")),
        "path": clean_path,
        "status": int(record.get("status", 0)),
        "latency_ms": float(record.get("latency_ms", 0.0)),
        "src_ip": str(record.get("src_ip", "")),
        "role": str(record.get("role", "user")),
        "has_req_body": record.get("req_body") is not None,
        "has_resp_body": record.get("resp_body") is not None,
        "bodies_redacted": True,
    }


class FindingIn(BaseModel):
    type: str = Field(..., max_length=64)
    owasp: str = Field(..., max_length=32)
    user: str = Field(..., max_length=256)
    src_ip: str = Field(default="", max_length=64)
    endpoint: str = Field(..., max_length=512)
    severity: str = Field(default="medium", max_length=16)
    action: str = Field(default="alert", max_length=16)
    reason: str = Field(default="", max_length=2048)
    ts: float = Field(default_factory=time.time)
    source_module: str = Field(default="external", max_length=32)
    enforcement_status: str = Field(default="", max_length=32)
    mode: str = Field(default="", max_length=32)
    evidence: dict[str, Any] = Field(default_factory=dict)


class RecordIn(BaseModel):
    ts: float = Field(default_factory=time.time)
    user: str = Field(..., max_length=256)
    method: str = Field(..., max_length=16)
    path: str = Field(..., max_length=1024)
    status: int = Field(..., ge=0, le=999)
    req_body: Any = None
    resp_body: Any = None
    latency_ms: float = Field(default=0.0, ge=0.0)
    src_ip: str = Field(default="", max_length=64)
    role: str = Field(default="user", max_length=64)


class MaskPreviewIn(BaseModel):
    payload: Any


class EndpointEntry(BaseModel):
    endpoint: str
    method: str
    status: str = "documented"  # documented | shadow | zombie
    hits: int = 1
    avg_latency_ms: float = 0.0
    owasp_tags: list[str] = Field(default_factory=list)
    last_seen: float = Field(default_factory=time.time)


class TelemetryStore:
    """In-memory masked store for findings, endpoint inventory, and PII stats."""

    def __init__(self, masker: PIIMasker | None = None) -> None:
        self.masker = masker or PIIMasker(MaskingConfig())
        self.findings: list[dict[str, Any]] = []
        self.records: list[dict[str, Any]] = []
        self.inventory: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self.redaction_totals: Counter[str] = Counter()
        self.clients: list[WebSocket] = []
        self.seeded: bool = False

    def ingest_finding(self, raw: dict[str, Any]) -> dict[str, Any]:
        try:
            result = self.masker.mask_finding(raw)
            masked = result.data
            for cat, count in result.categories.items():
                self.redaction_totals[cat] += count
        except Exception:
            masked = {
                "type": str(raw.get("type", "UNKNOWN")) if isinstance(raw, dict) else "UNKNOWN",
                "owasp": str(raw.get("owasp", "")) if isinstance(raw, dict) else "",
                "user": "[REDACTED_ON_ERROR]",
                "src_ip": "",
                "endpoint": str(raw.get("endpoint", "")).split("?", 1)[0] if isinstance(raw, dict) else "",
                "severity": str(raw.get("severity", "medium")) if isinstance(raw, dict) else "medium",
                "action": str(raw.get("action", "alert")) if isinstance(raw, dict) else "alert",
                "reason": "[REDACTED_DUE_TO_MASKING_ERROR]",
                "ts": float(raw.get("ts", time.time())) if isinstance(raw, dict) else time.time(),
                "evidence": {"redacted_due_to_masking_error": True},
                "pii_masked": False,
                "redacted_fields": 0,
            }

        action = str(masked.get("action", "alert")).lower()
        evidence = masked.get("evidence")
        confirmed_kernel = (
            masked.get("enforcement_status") == "kernel_enforced"
            and isinstance(evidence, dict)
            and evidence.get("enforcement_active") is True
        )
        if confirmed_kernel:
            masked["enforcement_status"] = "kernel_enforced"
        elif action == "block":
            masked["enforcement_status"] = "proposed_decision_only"
        else:
            masked["enforcement_status"] = "alert_only"

        masked["source_module"] = str(
            masked.get("source_module")
            or (evidence.get("source_module") if isinstance(evidence, dict) else "")
            or "external"
        )
        masked["mode"] = str(masked.get("mode") or "live")

        self.findings.insert(0, masked)
        self.findings = self.findings[:1000]

        ep_key = masked.get("endpoint", "")
        if ep_key:
            parts = ep_key.split(" ", 1)
            method, path = (parts[0], parts[1]) if len(parts) == 2 else ("GET", ep_key)
            entry = self._get_or_create_inventory_entry(
                ep_key,
                {
                    "endpoint": path,
                    "method": method,
                    "status": self._classify_from_finding(masked),
                    "hits": 0,
                    "avg_latency_ms": 0.0,
                    "owasp_tags": [],
                    "last_seen": masked.get("ts", time.time()),
                },
            )
            entry["hits"] += 1
            entry["last_seen"] = max(entry["last_seen"], masked.get("ts", time.time()))
            if masked.get("owasp") and masked["owasp"] not in entry["owasp_tags"]:
                entry["owasp_tags"].append(masked["owasp"])
            if masked.get("type") == "SHADOW_API":
                entry["status"] = "shadow"
            elif masked.get("type") == "ZOMBIE_API":
                entry["status"] = "zombie"
        return masked

    def ingest_record(self, raw: dict[str, Any]) -> dict[str, Any]:
        try:
            result = self.masker.mask_record(raw)
            masked = result.data
            for cat, count in result.categories.items():
                self.redaction_totals[cat] += count
        except Exception:
            masked = {
                "ts": float(raw.get("ts", time.time())) if isinstance(raw, dict) else time.time(),
                "user": "[REDACTED_ON_ERROR]",
                "method": str(raw.get("method", "UNKNOWN")) if isinstance(raw, dict) else "UNKNOWN",
                "path": str(raw.get("path", "")).split("?", 1)[0] if isinstance(raw, dict) else "",
                "status": int(raw.get("status", 0)) if isinstance(raw, dict) else 0,
                "req_body": None,
                "resp_body": None,
                "latency_ms": 0.0,
                "src_ip": "",
                "role": "user",
            }
        self.records.insert(0, masked)
        self.records = self.records[:1000]

        ep_key = f"{masked.get('method', 'GET')} {self._normalize_path(masked.get('path', '/'))}"
        entry = self._get_or_create_inventory_entry(
            ep_key,
            {
                "endpoint": self._normalize_path(masked.get("path", "/")),
                "method": masked.get("method", "GET"),
                "status": "documented",
                "hits": 0,
                "avg_latency_ms": 0.0,
                "owasp_tags": [],
                "last_seen": masked.get("ts", time.time()),
            },
        )
        prev_hits = entry["hits"]
        new_hits = prev_hits + 1
        entry["avg_latency_ms"] = round(
            ((entry["avg_latency_ms"] * prev_hits) + float(masked.get("latency_ms", 0.0))) / new_hits,
            2,
        )
        entry["hits"] = new_hits
        entry["last_seen"] = max(entry["last_seen"], masked.get("ts", time.time()))
        return masked

    def query_findings(
        self,
        *,
        owasp: str | None = None,
        severity: str | None = None,
        action: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        owasp_f = validate_filter_token(owasp, name="owasp")
        sev_f = validate_filter_token(severity, name="severity", allowed=ALLOWED_SEVERITIES)
        act_f = validate_filter_token(action, name="action", allowed=ALLOWED_ACTIONS)
        bounded_limit, bounded_offset = validate_pagination(limit, offset, max_limit=MAX_PAGE_LIMIT)

        items = self.findings
        if owasp_f:
            items = [f for f in items if str(f.get("owasp", "")).upper() == owasp_f.upper()]
        if sev_f:
            items = [f for f in items if str(f.get("severity", "")).lower() == sev_f.lower()]
        if act_f:
            items = [f for f in items if str(f.get("action", "")).lower() == act_f.lower()]

        total = len(items)
        return items[bounded_offset : bounded_offset + bounded_limit], total

    def list_safe_records(self, *, limit: int = 50, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
        bounded_limit, bounded_offset = validate_pagination(limit, offset, max_limit=200)
        sliced = self.records[bounded_offset : bounded_offset + bounded_limit]
        return [sanitize_record_summary(r) for r in sliced], len(self.records)

    def get_stats(self) -> dict[str, Any]:
        sev = Counter(f.get("severity", "low") for f in self.findings)
        types = Counter(f.get("type", "UNKNOWN") for f in self.findings)
        inv_status = Counter(e.get("status", "documented") for e in self.inventory.values())
        proposed_blocks = sum(
            1
            for f in self.findings
            if f.get("action") == "block" and f.get("enforcement_status") != "kernel_enforced"
        )
        confirmed_enforced = sum(
            1 for f in self.findings if f.get("enforcement_status") == "kernel_enforced"
        )
        return {
            "findings_total": len(self.findings),
            "records_total": len(self.records),
            "blocked_total": sum(1 for f in self.findings if f.get("action") == "block"),
            "proposed_blocks_total": proposed_blocks,
            "confirmed_enforced_total": confirmed_enforced,
            "enforcement_active": False,
            "mode": "seeded_demo" if self.seeded else "live_telemetry",
            "severity_breakdown": dict(sev),
            "type_breakdown": dict(types),
            "inventory_breakdown": dict(inv_status),
            "pii_redactions_total": sum(self.redaction_totals.values()),
            "pii_categories": dict(self.redaction_totals),
        }

    def load_seed_dir(self, directory: Path | None = None) -> None:
        target = directory or _DEFAULT_SEED_DIR
        findings_file = target / "sample_findings.jsonl"
        inventory_file = target / "sample_inventory.json"
        if inventory_file.exists():
            self.seeded = True
            for item in json.loads(inventory_file.read_text(encoding="utf-8")):
                key = f"{item['method']} {item['endpoint']}"
                self.inventory[key] = item
                self.inventory.move_to_end(key)
                while len(self.inventory) > MAX_INVENTORY_ENTRIES:
                    self.inventory.popitem(last=False)
        if findings_file.exists():
            self.seeded = True
            for line in findings_file.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line:
                    item = json.loads(line)
                    if isinstance(item, dict):
                        item.setdefault("source_module", "demo_seed")
                        item.setdefault("mode", "seed")
                    self.ingest_finding(item)

    @staticmethod
    def _classify_from_finding(finding: dict[str, Any]) -> str:
        ftype = finding.get("type", "").upper()
        if ftype == "SHADOW_API":
            return "shadow"
        if ftype == "ZOMBIE_API":
            return "zombie"
        return "documented"

    def _get_or_create_inventory_entry(
        self, key: str, initial: dict[str, Any]
    ) -> dict[str, Any]:
        entry = self.inventory.get(key)
        if entry is not None:
            self.inventory.move_to_end(key)
            return entry
        if len(self.inventory) >= MAX_INVENTORY_ENTRIES:
            self.inventory.popitem(last=False)
        entry = dict(initial)
        self.inventory[key] = entry
        return entry

    @staticmethod
    def _normalize_path(path: str) -> str:
        base = path.split("?", 1)[0]
        segments = []
        for seg in base.split("/"):
            if seg.isdigit():
                segments.append("{id}")
            elif len(seg) >= 32 and "-" in seg:
                segments.append("{uuid}")
            else:
                segments.append(seg)
        return "/".join(segments) or "/"


def create_app(seed: bool = True) -> FastAPI:
    if not _HAS_FASTAPI:
        raise RuntimeError(
            "FastAPI and Pydantic are required to start the masking HTTP/WebSocket server "
            "(install via `pip install -r requirements.txt`)."
        )
    app = FastAPI(title="API-Sentinel Masking & Telemetry API", version="1.0.0")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolve_cors_origins(),
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type"],
    )
    store = TelemetryStore()
    if seed:
        store.load_seed_dir()
    app.state.store = store

    async def _broadcast(event: dict[str, Any]) -> None:
        dead: list[WebSocket] = []
        for ws in list(store.clients):
            try:
                await ws.send_json(event)
            except Exception:
                dead.append(ws)
        for ws in dead:
            if ws in store.clients:
                store.clients.remove(ws)

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "mode": "seeded_demo" if store.seeded else "live_telemetry",
            "seeded": store.seeded,
            "enforcement_active": False,
            "findings_count": len(store.findings),
            "records_count": len(store.records),
            "inventory_count": len(store.inventory),
            "redactions_total": sum(store.redaction_totals.values()),
            "ws_clients": len(store.clients),
        }

    @app.get("/api/findings")
    def list_findings(
        owasp: str | None = None,
        severity: str | None = None,
        action: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        try:
            items, total = store.query_findings(
                owasp=owasp,
                severity=severity,
                action=action,
                limit=limit,
                offset=offset,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "findings": items,
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    @app.post("/api/ingest/finding")
    async def ingest_finding(finding: FindingIn) -> dict[str, Any]:
        masked = store.ingest_finding(finding.model_dump())
        await _broadcast({"event": "finding", "data": masked})
        return {"status": "masked_and_stored", "finding": masked}

    @app.post("/api/ingest/record")
    async def ingest_record(record: RecordIn) -> dict[str, Any]:
        masked = store.ingest_record(record.model_dump())
        summary = sanitize_record_summary(masked)
        await _broadcast({"event": "record", "data": summary})
        return {"status": "masked_and_stored", "record": summary}

    @app.get("/api/records")
    def list_records(limit: int = 50, offset: int = 0) -> dict[str, Any]:
        try:
            items, total = store.list_safe_records(limit=limit, offset=offset)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "records": items,
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    @app.get("/api/inventory")
    def list_inventory(limit: int = 200) -> dict[str, Any]:
        try:
            bounded, _ = validate_pagination(limit, 0, max_limit=MAX_PAGE_LIMIT)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        items = sorted(store.inventory.values(), key=lambda x: x.get("hits", 0), reverse=True)
        return {"endpoints": items[:bounded], "total": len(items)}

    @app.get("/api/owasp")
    def owasp_summary() -> dict[str, Any]:
        by_cat: dict[str, list[dict[str, Any]]] = {c["id"]: [] for c in OWASP_CATALOG}
        for f in store.findings:
            cat = str(f.get("owasp", "")).upper()
            if cat in by_cat:
                by_cat[cat].append(f)
        summary = []
        for cat in OWASP_CATALOG:
            matches = by_cat[cat["id"]]
            sev_counts = Counter(m.get("severity", "low") for m in matches)
            summary.append(
                {
                    **cat,
                    "count": len(matches),
                    "blocked": sum(1 for m in matches if m.get("action") == "block"),
                    "severities": dict(sev_counts),
                    "endpoints": sorted({m.get("endpoint", "") for m in matches}),
                }
            )
        return {"categories": summary}

    @app.get("/api/stats")
    def stats() -> dict[str, Any]:
        return store.get_stats()

    @app.post("/api/mask/preview")
    def mask_preview(body: MaskPreviewIn) -> dict[str, Any]:
        try:
            encoded_len = len(json.dumps(body.payload, default=str).encode("utf-8"))
        except Exception:
            encoded_len = 0
        if encoded_len > MAX_PREVIEW_BYTES:
            raise HTTPException(status_code=413, detail="Preview payload exceeds 64KB limit")
        return store.masker.mask_any(body.payload).to_dict()

    async def _handle_telemetry_ws(websocket: WebSocket) -> None:
        if len(store.clients) >= MAX_WS_CLIENTS:
            await websocket.close(code=1013)
            return
        await websocket.accept()
        store.clients.append(websocket)
        try:
            records_snapshot, _ = store.list_safe_records(limit=50, offset=0)
            await websocket.send_json(
                {
                    "event": "snapshot",
                    "data": store.findings[:100],
                    "records": records_snapshot,
                    "stats": store.get_stats(),
                }
            )
            while True:
                msg = await websocket.receive_text()
                if msg.strip().lower() == "ping":
                    await websocket.send_json({"event": "pong", "ts": time.time()})
        except WebSocketDisconnect:
            pass
        finally:
            if websocket in store.clients:
                store.clients.remove(websocket)

    @app.websocket("/ws/findings")
    async def ws_findings(websocket: WebSocket) -> None:
        await _handle_telemetry_ws(websocket)

    @app.websocket("/ws/telemetry")
    async def ws_telemetry(websocket: WebSocket) -> None:
        await _handle_telemetry_ws(websocket)

    return app


app = create_app() if _HAS_FASTAPI else None
