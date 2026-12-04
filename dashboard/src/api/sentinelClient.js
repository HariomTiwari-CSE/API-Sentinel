/**
 * API-Sentinel telemetry REST + WebSocket client.
 * Zero external runtime dependencies so pure normalization and reconnect logic
 * can run under Node's built-in test runner as well as Vite/React.
 */

export const CONNECTION_STATES = Object.freeze({
  CONNECTED: "connected",
  RECONNECTING: "reconnecting",
  DISCONNECTED: "disconnected",
  DEMO: "demo",
});

export const DEFAULT_WS_PATH = "/ws/findings";
export const MAX_RECONNECT_DELAY_MS = 15000;

/**
 * Resolve REST base URL and WebSocket URL from Vite/env config and browser location.
 */
export function resolveApiConfig(env = undefined, locationObj = undefined) {
  const resolvedEnv =
    env ?? (typeof import.meta !== "undefined" && import.meta.env ? import.meta.env : {});
  const resolvedLoc =
    locationObj ?? (typeof globalThis !== "undefined" ? globalThis.location : undefined);

  const rawBase = typeof resolvedEnv.VITE_API_BASE_URL === "string" ? resolvedEnv.VITE_API_BASE_URL : "";
  const apiBase = rawBase.trim().replace(/\/+$/, "");

  const explicitWs = typeof resolvedEnv.VITE_WS_URL === "string" ? resolvedEnv.VITE_WS_URL.trim() : "";
  let wsUrl = explicitWs;

  if (!wsUrl) {
    if (apiBase.startsWith("https://") || apiBase.startsWith("http://")) {
      wsUrl = `${apiBase.replace(/^http/i, "ws")}${DEFAULT_WS_PATH}`;
    } else if (resolvedLoc && resolvedLoc.host) {
      const proto = resolvedLoc.protocol === "https:" ? "wss:" : "ws:";
      wsUrl = `${proto}//${resolvedLoc.host}${DEFAULT_WS_PATH}`;
    } else {
      wsUrl = `ws://localhost:8000${DEFAULT_WS_PATH}`;
    }
  }

  return { apiBase, wsUrl };
}

/**
 * Bounded exponential backoff delay in milliseconds (1s, 2s, 4s, 8s, capped at 15s).
 */
export function computeReconnectDelayMs(
  attempt,
  { baseMs = 1000, maxMs = MAX_RECONNECT_DELAY_MS } = {}
) {
  const safeAttempt = Math.min(Math.max(0, Number(attempt) || 0), 10);
  return Math.min(maxMs, baseMs * 2 ** safeAttempt);
}

/**
 * Format user-visible connection pill label honestly distinguishing live vs demo telemetry.
 */
export function formatConnectionLabel(connectionState, health = null) {
  switch (connectionState) {
    case CONNECTION_STATES.CONNECTED:
      if (health && health.seeded) {
        return "Connected (API Seed Store)";
      }
      return "Connected (Live API)";
    case CONNECTION_STATES.RECONNECTING:
      return "Reconnecting...";
    case CONNECTION_STATES.DISCONNECTED:
      return "Disconnected";
    case CONNECTION_STATES.DEMO:
    default:
      return "Offline Demo (Seed Data)";
  }
}

/**
 * Normalize a finding object so missing fields and enforcement status stay consistent.
 */
export function normalizeFinding(raw) {
  const item = raw && typeof raw === "object" ? raw : {};
  const action = String(item.action || "alert").toLowerCase();
  const evidence =
    item.evidence && typeof item.evidence === "object" && !Array.isArray(item.evidence)
      ? item.evidence
      : {};

  let enforcementStatus = String(item.enforcement_status || "").toLowerCase();
  const confirmedKernel =
    enforcementStatus === "kernel_enforced" && evidence.enforcement_active === true;

  if (confirmedKernel) {
    enforcementStatus = "kernel_enforced";
  } else if (action === "block") {
    enforcementStatus = "proposed_decision_only";
  } else {
    enforcementStatus = "alert_only";
  }

  return {
    ...item,
    type: String(item.type || "UNKNOWN"),
    owasp: String(item.owasp || "API1"),
    user: String(item.user || "anonymous"),
    src_ip: String(item.src_ip || ""),
    endpoint: String(item.endpoint || ""),
    severity: String(item.severity || "medium").toLowerCase(),
    action,
    reason: String(item.reason || ""),
    ts: Number.isFinite(Number(item.ts)) ? Number(item.ts) : 0,
    source_module: String(item.source_module || evidence.source_module || "unknown"),
    mode: String(item.mode || "unknown"),
    enforcement_status: enforcementStatus,
    pii_masked: Boolean(item.pii_masked),
    redacted_fields: Number(item.redacted_fields) || 0,
    evidence,
  };
}

/**
 * Return human-readable enforcement wording that never claims userspace decisions are kernel XDP.
 */
export function describeEnforcement(finding) {
  const status = finding?.enforcement_status;
  if (status === "kernel_enforced") {
    return "Kernel XDP Enforced";
  }
  if (status === "proposed_decision_only" || String(finding?.action || "").toLowerCase() === "block") {
    return "Proposed Block (Dry-Run)";
  }
  return "Alert Only";
}

/**
 * Normalize a masked HTTP record summary; strips any raw bodies on the client as defense-in-depth.
 */
export function normalizeRecordSummary(raw) {
  const rec = raw && typeof raw === "object" ? raw : {};
  const cleanPath = String(rec.path || "/").split("?", 1)[0];
  return {
    ts: Number.isFinite(Number(rec.ts)) ? Number(rec.ts) : 0,
    user: String(rec.user || "anonymous"),
    method: String(rec.method || "GET"),
    path: cleanPath,
    status: Number(rec.status) || 0,
    latency_ms: Number(rec.latency_ms) || 0,
    src_ip: String(rec.src_ip || ""),
    role: String(rec.role || "user"),
    has_req_body: Boolean(rec.has_req_body || rec.req_body != null),
    has_resp_body: Boolean(rec.has_resp_body || rec.resp_body != null),
    bodies_redacted: true,
  };
}

export function findingDedupKey(finding) {
  const norm = normalizeFinding(finding);
  const tsRounded = Number(norm.ts).toFixed(3);
  return `${norm.type}|${norm.owasp}|${norm.endpoint}|${norm.user}|${norm.source_module}|${tsRounded}`;
}

export function mergeFindings(existing, incoming, maxItems = 500) {
  const listA = Array.isArray(incoming) ? incoming.map(normalizeFinding) : [];
  const listB = Array.isArray(existing) ? existing.map(normalizeFinding) : [];
  const seen = new Set();
  const merged = [];

  for (const item of [...listA, ...listB]) {
    const key = findingDedupKey(item);
    if (seen.has(key)) continue;
    seen.add(key);
    merged.push(item);
    if (merged.length >= maxItems) break;
  }
  return merged;
}

export function mergeRecords(existing, incoming, maxItems = 200) {
  const listA = Array.isArray(incoming) ? incoming.map(normalizeRecordSummary) : [];
  const listB = Array.isArray(existing) ? existing.map(normalizeRecordSummary) : [];
  const seen = new Set();
  const merged = [];

  for (const item of [...listA, ...listB]) {
    const key = `${Number(item.ts).toFixed(3)}|${item.method}|${item.path}|${item.user}|${item.status}`;
    if (seen.has(key)) continue;
    seen.add(key);
    merged.push(item);
    if (merged.length >= maxItems) break;
  }
  return merged;
}

export function parseTelemetryWsMessage(rawData) {
  let parsed = rawData;
  if (typeof rawData === "string") {
    try {
      parsed = JSON.parse(rawData);
    } catch {
      return null;
    }
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return null;
  }

  const event = String(parsed.event || "");
  if (event === "snapshot") {
    return {
      event: "snapshot",
      findings: Array.isArray(parsed.data) ? parsed.data.map(normalizeFinding) : [],
      records: Array.isArray(parsed.records) ? parsed.records.map(normalizeRecordSummary) : [],
      stats: parsed.stats && typeof parsed.stats === "object" ? parsed.stats : null,
    };
  }
  if (event === "finding" && parsed.data && typeof parsed.data === "object") {
    return {
      event: "finding",
      finding: normalizeFinding(parsed.data),
    };
  }
  if (event === "record" && parsed.data && typeof parsed.data === "object") {
    return {
      event: "record",
      record: normalizeRecordSummary(parsed.data),
    };
  }
  if (event === "pong") {
    return { event: "pong", ts: Number(parsed.ts) || Date.now() / 1000 };
  }
  return null;
}

async function fetchJson(url, { fetchImpl = globalThis.fetch, method = "GET", body = undefined, timeoutMs = 4500 } = {}) {
  if (typeof fetchImpl !== "function") {
    throw new Error("Fetch API is unavailable in this environment");
  }
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  try {
    const res = await fetchImpl(url, {
      method,
      headers: body !== undefined ? { "Content-Type": "application/json" } : undefined,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: controller ? controller.signal : undefined,
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} from ${url}`);
    }
    return await res.json();
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Fetch initial telemetry snapshot across `/health`, `/api/findings`, `/api/inventory`, `/api/records`, `/api/stats`.
 */
export async function loadDashboardTelemetry({ apiBase = "", fetchImpl = globalThis.fetch } = {}) {
  const base = apiBase.replace(/\/+$/, "");
  const [health, findingsPayload, inventoryPayload, recordsPayload, stats] = await Promise.all([
    fetchJson(`${base}/health`, { fetchImpl }),
    fetchJson(`${base}/api/findings?limit=200`, { fetchImpl }),
    fetchJson(`${base}/api/inventory?limit=200`, { fetchImpl }),
    fetchJson(`${base}/api/records?limit=50`, { fetchImpl }).catch(() => ({ records: [] })),
    fetchJson(`${base}/api/stats`, { fetchImpl }).catch(() => null),
  ]);

  if (!health || health.status !== "ok") {
    throw new Error("Unexpected /health payload from API-Sentinel backend");
  }
  if (!findingsPayload || !Array.isArray(findingsPayload.findings)) {
    throw new Error("Invalid /api/findings payload");
  }
  if (!inventoryPayload || !Array.isArray(inventoryPayload.endpoints)) {
    throw new Error("Invalid /api/inventory payload");
  }

  return {
    health,
    findings: findingsPayload.findings.map(normalizeFinding),
    inventory: inventoryPayload.endpoints,
    records: Array.isArray(recordsPayload?.records)
      ? recordsPayload.records.map(normalizeRecordSummary)
      : [],
    stats: stats && typeof stats === "object" ? stats : null,
  };
}

export async function postFindingToApi(finding, { apiBase = "", fetchImpl = globalThis.fetch } = {}) {
  const base = apiBase.replace(/\/+$/, "");
  const data = await fetchJson(`${base}/api/ingest/finding`, {
    fetchImpl,
    method: "POST",
    body: finding,
  });
  return data?.finding ? normalizeFinding(data.finding) : null;
}

export async function requestMaskPreview(payload, { apiBase = "", fetchImpl = globalThis.fetch } = {}) {
  const base = apiBase.replace(/\/+$/, "");
  const out = await fetchJson(`${base}/api/mask/preview`, {
    fetchImpl,
    method: "POST",
    body: { payload },
  });
  return {
    masked: JSON.stringify(out?.data ?? {}, null, 2),
    redactions: Number(out?.redactions) || 0,
  };
}

/**
 * Create a self-reconnecting WebSocket client with bounded exponential backoff.
 */
export function createTelemetrySocket({
  wsUrl,
  WebSocketImpl = globalThis.WebSocket,
  onStateChange = () => {},
  onEvent = () => {},
  maxRetries = 8,
  baseDelayMs = 1000,
  maxDelayMs = MAX_RECONNECT_DELAY_MS,
  setTimeoutFn = globalThis.setTimeout,
  clearTimeoutFn = globalThis.clearTimeout,
} = {}) {
  let closedByCaller = false;
  let attempt = 0;
  let socket = null;
  let reconnectTimer = null;

  function clearTimer() {
    if (reconnectTimer !== null) {
      clearTimeoutFn(reconnectTimer);
      reconnectTimer = null;
    }
  }

  function connect() {
    if (closedByCaller || typeof WebSocketImpl !== "function") {
      onStateChange(CONNECTION_STATES.DISCONNECTED);
      return;
    }

    try {
      socket = new WebSocketImpl(wsUrl);
    } catch {
      scheduleReconnect();
      return;
    }

    socket.onopen = () => {
      attempt = 0;
      onStateChange(CONNECTION_STATES.CONNECTED);
    };

    socket.onmessage = (evt) => {
      const parsed = parseTelemetryWsMessage(evt?.data);
      if (parsed) {
        onEvent(parsed);
      }
    };

    socket.onerror = () => {
      // Let onclose drive state transition and reconnect backoff.
    };

    socket.onclose = () => {
      if (closedByCaller) return;
      scheduleReconnect();
    };
  }

  function scheduleReconnect() {
    if (closedByCaller) return;
    if (attempt >= maxRetries) {
      onStateChange(CONNECTION_STATES.DISCONNECTED);
      return;
    }
    onStateChange(CONNECTION_STATES.RECONNECTING);
    const delay = computeReconnectDelayMs(attempt, { baseMs: baseDelayMs, maxMs: maxDelayMs });
    attempt += 1;
    clearTimer();
    reconnectTimer = setTimeoutFn(() => {
      connect();
    }, delay);
  }

  connect();

  return {
    close() {
      closedByCaller = true;
      clearTimer();
      if (socket && typeof socket.close === "function") {
        try {
          socket.close();
        } catch {
          // Ignore close errors during teardown
        }
      }
    },
    reconnectNow() {
      if (closedByCaller) return;
      clearTimer();
      attempt = 0;
      if (socket && typeof socket.close === "function") {
        try {
          socket.onclose = null;
          socket.close();
        } catch {
          // Ignore close errors during manual reconnect
        }
      }
      onStateChange(CONNECTION_STATES.RECONNECTING);
      connect();
    },
  };
}
