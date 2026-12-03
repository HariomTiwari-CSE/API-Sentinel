import assert from "node:assert/strict";
import test from "node:test";

import {
  CONNECTION_STATES,
  computeReconnectDelayMs,
  createTelemetrySocket,
  describeEnforcement,
  formatConnectionLabel,
  loadDashboardTelemetry,
  mergeFindings,
  mergeRecords,
  normalizeFinding,
  parseTelemetryWsMessage,
  resolveApiConfig,
} from "../src/api/sentinelClient.js";

test("resolveApiConfig respects Vite proxy default and explicit env URLs", () => {
  const defaultCfg = resolveApiConfig({}, { protocol: "http:", host: "localhost:5173" });
  assert.equal(defaultCfg.apiBase, "");
  assert.equal(defaultCfg.wsUrl, "ws://localhost:5173/ws/findings");

  const customCfg = resolveApiConfig({ VITE_API_BASE_URL: "https://soc.example.local/" }, undefined);
  assert.equal(customCfg.apiBase, "https://soc.example.local");
  assert.equal(customCfg.wsUrl, "wss://soc.example.local/ws/findings");

  const overrideWs = resolveApiConfig({
    VITE_API_BASE_URL: "http://127.0.0.1:8000",
    VITE_WS_URL: "ws://127.0.0.1:9000/ws/telemetry",
  });
  assert.equal(overrideWs.wsUrl, "ws://127.0.0.1:9000/ws/telemetry");
});

test("computeReconnectDelayMs applies bounded exponential backoff", () => {
  assert.equal(computeReconnectDelayMs(0), 1000);
  assert.equal(computeReconnectDelayMs(1), 2000);
  assert.equal(computeReconnectDelayMs(2), 4000);
  assert.equal(computeReconnectDelayMs(3), 8000);
  assert.equal(computeReconnectDelayMs(4), 15000);
  assert.equal(computeReconnectDelayMs(20), 15000);
});

test("formatConnectionLabel keeps demo and live telemetry labels distinct", () => {
  assert.equal(formatConnectionLabel(CONNECTION_STATES.DEMO), "Offline Demo (Seed Data)");
  assert.equal(
    formatConnectionLabel(CONNECTION_STATES.CONNECTED, { seeded: false }),
    "Connected (Live API)"
  );
  assert.equal(
    formatConnectionLabel(CONNECTION_STATES.CONNECTED, { seeded: true }),
    "Connected (API Seed Store)"
  );
  assert.equal(formatConnectionLabel(CONNECTION_STATES.RECONNECTING), "Reconnecting...");
  assert.equal(formatConnectionLabel(CONNECTION_STATES.DISCONNECTED), "Disconnected");
});

test("normalizeFinding and describeEnforcement distinguish proposed blocks from kernel XDP", () => {
  const dryRunBlock = normalizeFinding({
    type: "BOLA",
    owasp: "API1",
    endpoint: "GET /orders/1002",
    action: "block",
    enforcement_status: "kernel_enforced", // spoofed without evidence.enforcement_active === true
    evidence: { enforcement_active: false, source_module: "detector" },
  });
  assert.equal(dryRunBlock.enforcement_status, "proposed_decision_only");
  assert.equal(describeEnforcement(dryRunBlock), "Proposed Block (Dry-Run)");

  const realKernelBlock = normalizeFinding({
    type: "RATE_LIMIT_ABUSE",
    owasp: "API4",
    endpoint: "POST /login",
    action: "block",
    enforcement_status: "kernel_enforced",
    evidence: { enforcement_active: true, source_module: "xdp_enforcer" },
  });
  assert.equal(realKernelBlock.enforcement_status, "kernel_enforced");
  assert.equal(describeEnforcement(realKernelBlock), "Kernel XDP Enforced");
});

test("mergeFindings deduplicates matching findings and mergeRecords strips bodies", () => {
  const f1 = {
    type: "BOLA",
    owasp: "API1",
    endpoint: "GET /orders/1009",
    user: "a***@crapi.local",
    source_module: "detector",
    ts: 1731312000.125,
    action: "block",
  };
  const deduped = mergeFindings([f1], [f1]);
  assert.equal(deduped.length, 1);

  const records = mergeRecords(
    [],
    [
      {
        ts: 1731312001.5,
        method: "POST",
        path: "/login?token=leakSecret",
        status: 200,
        user: "u***@corp.io",
        req_body: { password: "should_not_appear" },
        resp_body: { jwt: "should_not_appear" },
      },
    ]
  );
  assert.equal(records.length, 1);
  assert.equal(records[0].path, "/login");
  assert.equal("req_body" in records[0], false);
  assert.equal("resp_body" in records[0], false);
  assert.equal(records[0].bodies_redacted, true);
});

test("parseTelemetryWsMessage handles snapshots, live events, and invalid frames safely", () => {
  assert.equal(parseTelemetryWsMessage("not-json{"), null);
  assert.equal(parseTelemetryWsMessage("[]"), null);

  const snap = parseTelemetryWsMessage(
    JSON.stringify({
      event: "snapshot",
      data: [{ type: "BFLA", owasp: "API5", endpoint: "DELETE /admin", action: "alert", ts: 10 }],
      records: [{ method: "GET", path: "/health", status: 200, ts: 11 }],
    })
  );
  assert.equal(snap.event, "snapshot");
  assert.equal(snap.findings.length, 1);
  assert.equal(snap.records.length, 1);

  const ping = parseTelemetryWsMessage(JSON.stringify({ event: "pong", ts: 123 }));
  assert.equal(ping.event, "pong");
});

test("loadDashboardTelemetry preserves empty backend store and throws on unreachable API", async () => {
  const mockFetchOk = async (url) => ({
    ok: true,
    status: 200,
    async json() {
      if (url.includes("/health")) return { status: "ok", seeded: false, records_count: 0 };
      if (url.includes("/api/findings")) return { findings: [], total: 0 };
      if (url.includes("/api/inventory")) return { endpoints: [], total: 0 };
      if (url.includes("/api/records")) return { records: [], total: 0 };
      if (url.includes("/api/stats")) return { findings_total: 0, pii_redactions_total: 0 };
      throw new Error(`Unexpected url ${url}`);
    },
  });

  const data = await loadDashboardTelemetry({ apiBase: "", fetchImpl: mockFetchOk });
  assert.equal(data.health.status, "ok");
  assert.deepEqual(data.findings, []);
  assert.deepEqual(data.inventory, []);
  assert.deepEqual(data.records, []);

  await assert.rejects(
    () =>
      loadDashboardTelemetry({
        apiBase: "",
        fetchImpl: async () => ({ ok: false, status: 503, async json() { return {}; } }),
      }),
    /HTTP 503/
  );
});

test("createTelemetrySocket transitions through reconnect states and stops cleanly on close", () => {
  const states = [];
  const events = [];
  const scheduled = [];
  const instances = [];

  class FakeWebSocket {
    constructor(url) {
      this.url = url;
      this.closed = false;
      instances.push(this);
    }
    close() {
      this.closed = true;
    }
  }

  const client = createTelemetrySocket({
    wsUrl: "ws://localhost:8000/ws/findings",
    WebSocketImpl: FakeWebSocket,
    onStateChange: (s) => states.push(s),
    onEvent: (e) => events.push(e),
    maxRetries: 2,
    setTimeoutFn: (fn, delay) => {
      scheduled.push({ fn, delay });
      return scheduled.length;
    },
    clearTimeoutFn: () => {},
  });

  instances[0].onopen();
  instances[0].onmessage({
    data: JSON.stringify({
      event: "finding",
      data: { type: "SHADOW_API", owasp: "API9", endpoint: "GET /v1/legacy", ts: 42 },
    }),
  });
  assert.equal(events.length, 1);
  assert.equal(events[0].finding.type, "SHADOW_API");

  // Trigger unexpected disconnect -> retry 1 (1000ms) -> retry 2 (2000ms) -> disconnected
  instances[0].onclose();
  assert.equal(scheduled[0].delay, 1000);
  scheduled[0].fn();
  instances[1].onclose();
  assert.equal(scheduled[1].delay, 2000);
  scheduled[1].fn();
  instances[2].onclose();

  assert.deepEqual(states, [
    CONNECTION_STATES.CONNECTED,
    CONNECTION_STATES.RECONNECTING,
    CONNECTION_STATES.RECONNECTING,
    CONNECTION_STATES.DISCONNECTED,
  ]);
  client.close();
});
