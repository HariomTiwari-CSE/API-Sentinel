import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  EyeOff,
  Flame,
  Gauge,
  Layers,
  Lock,
  Play,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import {
  OWASP_TOP_10,
  SEED_FINDINGS,
  SEED_INVENTORY,
  SEED_LATENCY,
} from "./data/seedData";
import {
  CONNECTION_STATES,
  createTelemetrySocket,
  describeEnforcement,
  formatConnectionLabel,
  loadDashboardTelemetry,
  mergeFindings,
  mergeRecords,
  normalizeFinding,
  postFindingToApi,
  requestMaskPreview,
  resolveApiConfig,
} from "./api/sentinelClient";
import {
  AttackTypeChartCard,
  EndpointTrafficChartCard,
  SeverityDonutCard,
} from "./components/AnalyticsCharts";

function clientMaskPreview(input) {
  let redactions = 0;
  const text = typeof input === "string" ? input : JSON.stringify(input, null, 2);
  let masked = text
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b/g, () => {
      redactions += 1;
      return "[REDACTED_JWT]";
    })
    .replace(/\b\d{3}-\d{2}-\d{4}\b/g, () => {
      redactions += 1;
      return "***-**-****";
    })
    .replace(/\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g, (_, l, d) => {
      redactions += 1;
      return `${l[0] || "*"}***@${d}`;
    })
    .replace(/\b(?:\d[ -]*?){13,19}\b/g, (raw) => {
      const digits = raw.replace(/\D/g, "");
      if (digits.length >= 13 && digits.length <= 19) {
        redactions += 1;
        return `****-****-****-${digits.slice(-4)}`;
      }
      return raw;
    })
    .replace(/"(password|secret|token|api_key|ssn)"\s*:\s*"[^"]*"/gi, (_, k) => {
      redactions += 1;
      return `"${k}": "[REDACTED_SECRET]"`;
    });
  return { masked, redactions };
}

function formatTime(ts) {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export default function App() {
  const APP_VERSION = "1.0.0";
  const apiConfig = useMemo(() => resolveApiConfig(), []);
  const wsClientRef = useRef(null);
  const hasLoadedLiveRef = useRef(false);

  const [tab, setTab] = useState("overview");
  const [findings, setFindings] = useState([]);
  const [inventory, setInventory] = useState([]);
  const [records, setRecords] = useState([]);
  const [backendHealth, setBackendHealth] = useState(null);
  const [backendStats, setBackendStats] = useState(null);
  const [connectionState, setConnectionState] = useState(CONNECTION_STATES.RECONNECTING);
  const [loading, setLoading] = useState(true);
  const [errorNotice, setErrorNotice] = useState("");
  const [selectedFinding, setSelectedFinding] = useState(null);

  const [search, setSearch] = useState("");
  const [sevFilter, setSevFilter] = useState("all");
  const [owaspFilter, setOwaspFilter] = useState("all");
  const [actionFilter, setActionFilter] = useState("all");
  const [invFilter, setInvFilter] = useState("all");

  const [maskInput, setMaskInput] = useState(
    JSON.stringify(
      {
        user: "victim@crapi.local",
        password: "super-secret-password",
        token: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyXzEwMiJ9.sig123456",
        credit_card: "4111-1111-1111-1111",
        ssn: "123-45-6789",
      },
      null,
      2
    )
  );
  const [maskOutput, setMaskOutput] = useState(() => clientMaskPreview(maskInput));

  function stopSocket() {
    if (wsClientRef.current) {
      wsClientRef.current.close();
      wsClientRef.current = null;
    }
  }

  function enterDemoMode(notice) {
    stopSocket();
    hasLoadedLiveRef.current = false;
    setBackendHealth(null);
    setBackendStats(null);
    setFindings(
      SEED_FINDINGS.map((item) =>
        normalizeFinding({
          ...item,
          source_module: "demo_seed",
          mode: "offline_demo",
        })
      )
    );
    setInventory(SEED_INVENTORY);
    setRecords([]);
    setConnectionState(CONNECTION_STATES.DEMO);
    setErrorNotice(
      notice || "Backend API unreachable — displaying static offline crAPI seed telemetry (not live traffic)."
    );
  }

  function connectSocket() {
    stopSocket();
    wsClientRef.current = createTelemetrySocket({
      wsUrl: apiConfig.wsUrl,
      onStateChange: (nextState) => {
        setConnectionState(nextState);
        if (nextState === CONNECTION_STATES.RECONNECTING) {
          setErrorNotice("WebSocket stream interrupted — attempting automatic reconnect...");
        } else if (nextState === CONNECTION_STATES.DISCONNECTED) {
          setErrorNotice("WebSocket stream disconnected. Click Sync to reconnect to the backend API.");
        } else if (nextState === CONNECTION_STATES.CONNECTED) {
          setErrorNotice("");
        }
      },
      onEvent: (evt) => {
        if (evt.event === "snapshot") {
          setFindings((prev) => mergeFindings(prev, evt.findings));
          if (evt.records?.length) {
            setRecords((prev) => mergeRecords(prev, evt.records));
          }
          if (evt.stats) {
            setBackendStats(evt.stats);
          }
        } else if (evt.event === "finding") {
          setFindings((prev) => mergeFindings(prev, [evt.finding]));
        } else if (evt.event === "record") {
          setRecords((prev) => mergeRecords(prev, [evt.record]));
        }
      },
    });
  }

  async function refreshFromBackend() {
    setLoading(true);
    setConnectionState(CONNECTION_STATES.RECONNECTING);
    try {
      const data = await loadDashboardTelemetry({ apiBase: apiConfig.apiBase });
      hasLoadedLiveRef.current = true;
      setBackendHealth(data.health);
      setBackendStats(data.stats);
      setFindings(data.findings);
      setInventory(data.inventory);
      setRecords(data.records);
      setErrorNotice("");
      setConnectionState(CONNECTION_STATES.CONNECTED);
      connectSocket();
    } catch {
      if (!hasLoadedLiveRef.current) {
        enterDemoMode(
          "Live Masking/Telemetry API unavailable — displaying offline crAPI seed data (not live telemetry)."
        );
      } else {
        setConnectionState(CONNECTION_STATES.DISCONNECTED);
        setErrorNotice("Backend sync failed — retaining last received telemetry snapshot while disconnected.");
      }
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    refreshFromBackend();
    return () => {
      stopSocket();
    };
  }, []);

  async function simulateAttack() {
    const sample = {
      type: "BOLA",
      owasp: "API1",
      user: "attacker@crapi.local",
      src_ip: "10.0.0.99",
      endpoint: "GET /workshop/api/shop/orders/1009",
      severity: "critical",
      action: "block",
      source_module: "dashboard_sim",
      enforcement_status: "proposed_decision_only",
      mode: connectionState === CONNECTION_STATES.CONNECTED ? "simulation" : "offline_demo",
      reason: "Simulated BOLA probe on crAPI order 1009 (proposed block decision; dry-run)",
      ts: Date.now() / 1000,
      evidence: {
        email: "victim@crapi.local",
        credit_card: "4111-1111-1111-1111",
        token: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyXzEwOSJ9.demo999",
      },
    };

    if (connectionState === CONNECTION_STATES.CONNECTED) {
      try {
        const stored = await postFindingToApi(sample, { apiBase: apiConfig.apiBase });
        if (stored) {
          setFindings((prev) => mergeFindings(prev, [stored]));
          return;
        }
      } catch {
        // Fall through to local masked preview if ingest endpoint fails mid-request
      }
    }

    const maskedLocal = normalizeFinding({
      ...sample,
      user: "a***@crapi.local",
      pii_masked: true,
      redacted_fields: 3,
      evidence: {
        email: "v***@crapi.local",
        credit_card: "****-****-****-1111",
        token: "[REDACTED_JWT]",
      },
    });
    setFindings((prev) => mergeFindings(prev, [maskedLocal]));
  }

  async function runMaskTest() {
    if (connectionState === CONNECTION_STATES.CONNECTED) {
      try {
        const parsed = JSON.parse(maskInput);
        const out = await requestMaskPreview(parsed, { apiBase: apiConfig.apiBase });
        setMaskOutput(out);
        return;
      } catch {
        // Fall through to client preview
      }
    }
    setMaskOutput(clientMaskPreview(maskInput));
  }

  const metrics = useMemo(() => {
    const proposedBlocks = findings.filter(
      (f) => f.action === "block" && f.enforcement_status !== "kernel_enforced"
    ).length;
    const confirmedEnforced = findings.filter(
      (f) => f.enforcement_status === "kernel_enforced"
    ).length;
    const critical = findings.filter((f) => f.severity === "critical").length;
    const shadowOrZombie = inventory.filter(
      (e) => e.status === "shadow" || e.status === "zombie"
    ).length;
    const redactedFromFindings = findings.reduce(
      (acc, f) => acc + (Number(f.redacted_fields) || 0),
      0
    );
    const redactedTotal =
      connectionState === CONNECTION_STATES.CONNECTED &&
      Number.isFinite(Number(backendStats?.pii_redactions_total))
        ? Math.max(Number(backendStats.pii_redactions_total), redactedFromFindings)
        : redactedFromFindings;
    return {
      totalFindings: findings.length,
      proposedBlocks,
      confirmedEnforced,
      critical,
      endpoints: inventory.length,
      shadowOrZombie,
      redactedTotal,
    };
  }, [findings, inventory, backendStats, connectionState]);

  const filteredFindings = useMemo(() => {
    const q = search.trim().toLowerCase();
    return findings.filter((f) => {
      if (sevFilter !== "all" && f.severity !== sevFilter) return false;
      if (owaspFilter !== "all" && f.owasp !== owaspFilter) return false;
      if (actionFilter !== "all" && f.action !== actionFilter) return false;
      if (!q) return true;
      return (
        (f.endpoint || "").toLowerCase().includes(q) ||
        (f.user || "").toLowerCase().includes(q) ||
        (f.reason || "").toLowerCase().includes(q) ||
        (f.type || "").toLowerCase().includes(q)
      );
    });
  }, [findings, search, sevFilter, owaspFilter, actionFilter]);

  const filteredInventory = useMemo(() => {
    if (invFilter === "all") return inventory;
    return inventory.filter((e) => e.status === invFilter);
  }, [inventory, invFilter]);

  const owaspCounts = useMemo(() => {
    const counts = {};
    for (const f of findings) {
      counts[f.owasp] = (counts[f.owasp] || 0) + 1;
    }
    return counts;
  }, [findings]);

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-icon">
            <Shield size={20} />
          </div>
          <div>
            <h1>API-Sentinel</h1>
            <p>Runtime API security dashboard &middot; v{APP_VERSION}</p>
          </div>
        </div>

        <nav className="nav-tabs" aria-label="Dashboard sections">
          {[
            { id: "overview", label: "Overview", icon: Activity },
            { id: "alerts", label: "Live Alerts", icon: ShieldAlert },
            { id: "inventory", label: "Endpoint Inventory", icon: Layers },
            { id: "owasp", label: "OWASP Top 10", icon: Flame },
            { id: "privacy", label: "PII Masking & SLA", icon: Lock },
          ].map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              className={`tab-btn ${tab === id ? "active" : ""}`}
              aria-current={tab === id ? "page" : undefined}
              onClick={() => setTab(id)}
            >
              <Icon size={15} />
              {label}
            </button>
          ))}
        </nav>

        <div className="topbar-actions">
          <span className="status-pill" aria-live="polite">
            <span
              className={`dot ${
                connectionState === CONNECTION_STATES.CONNECTED
                  ? "live"
                  : connectionState === CONNECTION_STATES.RECONNECTING
                    ? "reconnecting"
                    : connectionState === CONNECTION_STATES.DISCONNECTED
                      ? "disconnected"
                      : "demo"
              }`}
            />
            {formatConnectionLabel(connectionState, backendHealth)}
          </span>
          <button
            className="btn"
            onClick={refreshFromBackend}
            title="Sync with masking/server.py REST & WebSocket API"
          >
            <RefreshCw size={14} />
            {loading ? "Syncing..." : "Sync"}
          </button>
          {connectionState !== CONNECTION_STATES.DEMO && (
            <button
              className="btn"
              onClick={() => enterDemoMode("Switched to offline crAPI demo seed dataset (not live telemetry).")}
              title="Switch to static offline crAPI seed telemetry"
            >
              Demo Seed
            </button>
          )}
          <button className="btn btn-primary btn-liquid" onClick={simulateAttack}>
            <Play size={14} />
            Simulate Attack
          </button>
        </div>
      </header>

      <main className="main-content">
        {(errorNotice ||
          (connectionState === CONNECTION_STATES.CONNECTED && findings.length === 0)) && (
          <div
            className={`notice-banner ${
              connectionState === CONNECTION_STATES.DISCONNECTED
                ? "error"
                : connectionState === CONNECTION_STATES.RECONNECTING ||
                    connectionState === CONNECTION_STATES.DEMO
                  ? "warning"
                  : ""
            }`}
          >
            <span>
              {errorNotice ||
                "Connected to Live Masking API — telemetry store currently has 0 findings. Run backend replay/demo or Simulate Attack to stream alerts."}
            </span>
            {connectionState !== CONNECTION_STATES.CONNECTED && (
              <button className="btn btn-liquid" onClick={refreshFromBackend}>
                Retry Live API
              </button>
            )}
          </div>
        )}

        <section className="dashboard-hero" aria-labelledby="dashboard-hero-title">
          <div className="hero-copy">
            <div className="hero-eyebrow">
              <span className="hero-eyebrow-mark" aria-hidden="true" />
              API SECURITY OPERATIONS
              <span className="hero-eyebrow-divider" aria-hidden="true" />
              LIVE API TELEMETRY
            </div>
            <h2 id="dashboard-hero-title" className="hero-title">
              Runtime threats,
              <br />
              <span>clearly in view.</span>
            </h2>
            <p className="hero-description">
              Monitor risky requests, exposed endpoints, and protected data from one operational view.
            </p>
            <div className="hero-highlights">
              <span><ShieldCheck size={14} /> Threat monitoring</span>
              <span><EyeOff size={14} /> Privacy-safe telemetry</span>
            </div>
          </div>

          <div className="hero-seal" aria-hidden="true">
            <div className="seal-core">
              <Shield size={34} strokeWidth={1.5} />
              <span>APIS</span>
            </div>
            <span className="seal-caption seal-caption-top">VIGILANTIA</span>
            <span className="seal-caption seal-caption-bottom">EST. MMXXVI</span>
          </div>

          <aside className="hero-brief" aria-label="Current telemetry mode">
            <div className="hero-brief-heading">
              <span className="hero-brief-label">CURRENT MODE</span>
              <span className={`badge ${connectionState === CONNECTION_STATES.CONNECTED ? "sev-low" : "owasp-pill"}`}>
                {connectionState === CONNECTION_STATES.CONNECTED
                  ? "LIVE"
                  : connectionState === CONNECTION_STATES.DEMO
                    ? "DEMO"
                    : connectionState === CONNECTION_STATES.DISCONNECTED
                      ? "OFFLINE"
                      : "SYNCING"}
              </span>
            </div>
            <strong className="hero-brief-title">
              {connectionState === CONNECTION_STATES.CONNECTED
                ? "Telemetry online"
                : connectionState === CONNECTION_STATES.DEMO
                  ? "Offline demo"
                  : connectionState === CONNECTION_STATES.DISCONNECTED
                    ? "Gateway disconnected"
                    : "Connecting to API"}
            </strong>
            <p className="hero-brief-copy">
              {connectionState === CONNECTION_STATES.CONNECTED
                ? "Backend telemetry is streaming into the dashboard."
                : connectionState === CONNECTION_STATES.DEMO
                  ? "Sample crAPI signals keep the security view ready."
                  : connectionState === CONNECTION_STATES.DISCONNECTED
                    ? "The last received snapshot remains visible while the gateway is unavailable."
                    : "Waiting for the gateway health check and telemetry."}
            </p>
            <div className="hero-brief-stat">
              <span>Observed endpoints</span>
              <strong>{metrics.endpoints}</strong>
            </div>
          </aside>
        </section>

        <section className="kpi-grid">
          <div className="card kpi-card">
            <div className="kpi-header">
              <span>Active Findings</span>
              <span className="kpi-icon">
                <ShieldAlert size={15} color="#a42c37" />
              </span>
            </div>
            <div className="kpi-value">{metrics.totalFindings}</div>
            <div className="kpi-sub">
              {metrics.critical} critical alerts · {records.length} HTTP records
            </div>
          </div>

          <div className="card kpi-card">
            <div className="kpi-header">
              <span>Block Decisions</span>
              <span className="kpi-icon">
                <ShieldCheck size={15} color="#a9561c" />
              </span>
            </div>
            <div className="kpi-value">
              {metrics.proposedBlocks + metrics.confirmedEnforced}
            </div>
            <div className="kpi-sub">
              {metrics.confirmedEnforced > 0
                ? `${metrics.confirmedEnforced} kernel enforced · ${metrics.proposedBlocks} proposed`
                : `${metrics.proposedBlocks} proposed (dry-run; 0 kernel XDP)`}
            </div>
          </div>

          <div className="card kpi-card">
            <div className="kpi-header">
              <span>API Attack Surface</span>
              <span className="kpi-icon">
                <Layers size={15} color="#286b83" />
              </span>
            </div>
            <div className="kpi-value">{metrics.endpoints}</div>
            <div className="kpi-sub">{metrics.shadowOrZombie} Shadow / Zombie endpoints</div>
          </div>

          <div className="card kpi-card">
            <div className="kpi-header">
              <span>PII Fields Masked</span>
              <span className="kpi-icon">
                <EyeOff size={15} color="#675093" />
              </span>
            </div>
            <div className="kpi-value">{metrics.redactedTotal}</div>
            <div className="kpi-sub">Emails, JWTs, cards &amp; SSNs stripped</div>
          </div>

          <div className="card kpi-card">
            <div className="kpi-header">
              <span>Masking Benchmark (p95)</span>
              <span className="kpi-icon">
                <Gauge size={15} color="#366f45" />
              </span>
            </div>
            <div className="kpi-value">{SEED_LATENCY.masking_overhead_ms.p95} ms</div>
            <div className="kpi-sub">
              Offline crAPI benchmark (&lt; {SEED_LATENCY.sla_ms} ms SLA target)
            </div>
          </div>
        </section>

        {tab === "overview" && (
          <>
            <section className="pipeline-strip" aria-label="Pipeline telemetry stages">
              <div className="stage-chip">
                <span
                  className={`dot ${
                    connectionState === CONNECTION_STATES.CONNECTED ? "live" : "demo"
                  }`}
                />
                <div>
                  <div className="stage-chip-label">Telemetry Source</div>
                  <div className="stage-chip-value">
                    {connectionState === CONNECTION_STATES.CONNECTED
                      ? backendHealth?.seeded
                        ? "FastAPI Seed Store"
                        : "Live Telemetry Stream"
                      : "Offline crAPI Seed"}
                  </div>
                </div>
              </div>
              <div className="stage-chip">
                <span className="dot demo" />
                <div>
                  <div className="stage-chip-label">Analysis Engines</div>
                  <div className="stage-chip-value">Detector · Discovery · RateLimit</div>
                </div>
              </div>
              <div className="stage-chip">
                <span className="dot live" />
                <div>
                  <div className="stage-chip-label">PII Scrubber</div>
                  <div className="stage-chip-value">
                    Active ({metrics.redactedTotal} redacted · Bodies Omitted)
                  </div>
                </div>
              </div>
              <div className="stage-chip">
                <span
                  className={`dot ${metrics.confirmedEnforced > 0 ? "live" : "reconnecting"}`}
                />
                <div>
                  <div className="stage-chip-label">Enforcement Layer</div>
                  <div className="stage-chip-value">
                    {metrics.confirmedEnforced > 0
                      ? `Kernel XDP (${metrics.confirmedEnforced})`
                      : "Userspace Dry-Run (0 Kernel XDP)"}
                  </div>
                </div>
              </div>
            </section>

            <div className="grid-2-even">
              <SeverityDonutCard
                findings={findings}
                proposedBlocks={metrics.proposedBlocks}
                confirmedEnforced={metrics.confirmedEnforced}
              />
              <AttackTypeChartCard findings={findings} />
            </div>

            <div className="grid-2-even">
              <EndpointTrafficChartCard inventory={inventory} />

              <div className="card">
                <h2 className="section-title">
                  <span>OWASP API Top 10 Distribution</span>
                  <span className="badge owasp-pill">2023 / 2026</span>
                </h2>
                {["API1", "API5", "API9", "API4"].map((cat) => {
                  const count = owaspCounts[cat] || 0;
                  const pct = Math.min(100, Math.round((count / Math.max(1, findings.length)) * 100));
                  const info = OWASP_TOP_10.find((o) => o.id === cat);
                  return (
                    <div className="bar-row" key={cat}>
                      <div className="bar-label">{cat}</div>
                      <div className="bar-track" title={info?.name}>
                        <div className="bar-fill" style={{ width: `${pct}%` }} />
                      </div>
                      <div className="bar-count">{count}</div>
                    </div>
                  );
                })}
                <p className="kpi-sub" style={{ marginTop: "0.75rem" }}>
                  Target testbed: <strong>crAPI</strong> (Identity, Workshop, Community &amp; Legacy v1 APIs).
                </p>
              </div>
            </div>

            <div className="card">
              <h2 className="section-title">
                <span>Shadow &amp; Zombie Surface Snapshot</span>
                <span className="badge status-shadow">{metrics.shadowOrZombie} Unmanaged</span>
              </h2>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Endpoint</th>
                      <th>Status</th>
                      <th>OWASP</th>
                    </tr>
                  </thead>
                  <tbody>
                    {inventory.length === 0 ? (
                      <tr>
                        <td colSpan={3} className="empty-cell">
                          No endpoints observed yet.
                        </td>
                      </tr>
                    ) : (
                      inventory.slice(0, 5).map((ep, idx) => (
                        <tr key={idx}>
                          <td>
                            <code>{ep.method} {ep.endpoint}</code>
                          </td>
                          <td>
                            <span className={`badge status-${ep.status}`}>{ep.status}</span>
                          </td>
                          <td>
                            {ep.owasp_tags?.length ? (
                              ep.owasp_tags.map((tag) => (
                                <span key={tag} className="badge owasp-pill" style={{ marginRight: 4 }}>
                                  {tag}
                                </span>
                              ))
                            ) : (
                              <span className="kpi-sub">Clean</span>
                            )}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="card">
              <h2 className="section-title">
                <span>Recent Masked Security Findings</span>
                <button className="btn" onClick={() => setTab("alerts")}>
                  View All
                </button>
              </h2>
              <FindingsTable rows={findings.slice(0, 5)} onSelect={setSelectedFinding} />
            </div>

            <div className="card">
              <h2 className="section-title">
                <span>Recent Masked HTTP Telemetry (`/api/records`)</span>
                <span className="kpi-sub">
                  Raw request/response bodies omitted ({records.length} stored)
                </span>
              </h2>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Method</th>
                      <th>Normalized Path</th>
                      <th>Status</th>
                      <th>Latency</th>
                      <th>User (Masked)</th>
                      <th>Payloads</th>
                    </tr>
                  </thead>
                  <tbody>
                    {records.length === 0 ? (
                      <tr>
                        <td colSpan={7} className="empty-cell">
                          {connectionState === CONNECTION_STATES.DEMO
                            ? "Offline demo mode uses seed findings only. Connect to the live backend API to inspect ingested /api/records."
                            : "No HTTP telemetry records ingested yet."}
                        </td>
                      </tr>
                    ) : (
                      records.slice(0, 6).map((rec, idx) => (
                        <tr key={idx}>
                          <td>{formatTime(rec.ts)}</td>
                          <td><code>{rec.method}</code></td>
                          <td><code>{rec.path}</code></td>
                          <td>{rec.status}</td>
                          <td>{rec.latency_ms} ms</td>
                          <td>{rec.user}</td>
                          <td>
                            <span className="badge sev-low">
                              {rec.has_req_body || rec.has_resp_body
                                ? "Bodies Redacted"
                                : "Headers Only"}
                            </span>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        )}

        {tab === "alerts" && (
          <div className="card">
            <h2 className="section-title">
              <span>Live Threat Findings (PII Redacted)</span>
              <span className="kpi-sub">{filteredFindings.length} matching alerts</span>
            </h2>

            <div className="filters-bar">
              <input
                className="input"
                placeholder="Search endpoint, user, reason, or attack type..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
              <select className="select" value={sevFilter} onChange={(e) => setSevFilter(e.target.value)}>
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
              <select className="select" value={owaspFilter} onChange={(e) => setOwaspFilter(e.target.value)}>
                <option value="all">All OWASP</option>
                {OWASP_TOP_10.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.id}
                  </option>
                ))}
              </select>
              <select className="select" value={actionFilter} onChange={(e) => setActionFilter(e.target.value)}>
                <option value="all">All Verdicts</option>
                <option value="block">Block</option>
                <option value="alert">Alert</option>
              </select>
            </div>

            <FindingsTable rows={filteredFindings} onSelect={setSelectedFinding} />
          </div>
        )}

        {tab === "inventory" && (
          <div className="card">
            <h2 className="section-title">
              <span>Observed API Endpoint Inventory</span>
              <div style={{ display: "flex", gap: "0.4rem" }}>
                {["all", "documented", "shadow", "zombie"].map((st) => (
                  <button
                    key={st}
                    className={`tab-btn ${invFilter === st ? "active" : ""}`}
                    onClick={() => setInvFilter(st)}
                  >
                    {st.toUpperCase()}
                  </button>
                ))}
              </div>
            </h2>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Method</th>
                    <th>Normalized Endpoint</th>
                    <th>Classification</th>
                    <th>Hits</th>
                    <th>Avg Latency</th>
                    <th>OWASP Risk</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredInventory.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="empty-cell">
                        No observed endpoints match the current filter.
                      </td>
                    </tr>
                  ) : (
                    filteredInventory.map((ep, idx) => (
                      <tr key={idx}>
                        <td><code>{ep.method}</code></td>
                        <td><code>{ep.endpoint}</code></td>
                        <td>
                          <span className={`badge status-${ep.status}`}>{ep.status}</span>
                        </td>
                        <td>{ep.hits}</td>
                        <td>{ep.avg_latency_ms} ms</td>
                        <td>
                          {ep.owasp_tags?.length ? (
                            ep.owasp_tags.map((t) => (
                              <span key={t} className="badge owasp-pill" style={{ marginRight: 4 }}>
                                {t}
                              </span>
                            ))
                          ) : (
                            <span className="kpi-sub">None detected</span>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === "owasp" && (
          <div className="owasp-grid">
            {OWASP_TOP_10.map((item) => {
              const count = owaspCounts[item.id] || 0;
              return (
                <div key={item.id} className={`owasp-card ${count > 0 ? "hit" : ""}`}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <span className="badge owasp-pill">{item.code}</span>
                    <span className={`badge ${count > 0 ? "sev-critical" : "sev-low"}`}>
                      {count > 0 ? `${count} Active` : "0 Alerts"}
                    </span>
                  </div>
                  <strong>{item.name}</strong>
                  <p className="kpi-sub" style={{ margin: 0 }}>{item.description}</p>
                  <div className="kpi-sub" style={{ borderTop: "1px solid var(--border)", paddingTop: "0.45rem" }}>
                    <strong>Mitigation:</strong> {item.remediation}
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {tab === "privacy" && (
          <div className="grid-2">
            <div className="card">
              <h2 className="section-title">
                <span>Interactive PII Masking Sandbox (`masking/`)</span>
                <span className="badge sev-low">{maskOutput.redactions} Redactions</span>
              </h2>
              <p className="kpi-sub" style={{ marginTop: 0 }}>
                All findings and captured payloads pass through <code>PIIMasker</code> before reaching this dashboard.
              </p>
              <textarea
                className="textarea"
                value={maskInput}
                onChange={(e) => setMaskInput(e.target.value)}
              />
              <div style={{ margin: "0.75rem 0" }}>
                <button className="btn btn-primary btn-liquid" onClick={runMaskTest}>
                  <EyeOff size={14} />
                  Run PII Masker
                </button>
              </div>
              <pre className="json-box">{maskOutput.masked}</pre>
            </div>

            <div className="card">
              <h2 className="section-title">
                <span>Testbed Latency Audit (`&lt; 5 ms` SLA)</span>
                <span className="badge sev-low">SLA PASSED</span>
              </h2>
              <p className="kpi-sub" style={{ marginTop: 0 }}>
                Measured over {SEED_LATENCY.iterations} crAPI requests comparing baseline vs. masking pipeline overhead.
              </p>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Metric</th>
                      <th>Baseline crAPI</th>
                      <th>Masking Overhead</th>
                    </tr>
                  </thead>
                  <tbody>
                    {["mean", "p50", "p95", "p99"].map((stat) => (
                      <tr key={stat}>
                        <td><strong>{stat.toUpperCase()}</strong></td>
                        <td>{SEED_LATENCY.baseline_ms[stat]} ms</td>
                        <td style={{ color: "#366f45" }}>{SEED_LATENCY.masking_overhead_ms[stat]} ms</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="card" style={{ marginTop: "1rem", background: "var(--surface-2)" }}>
                <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
                  <AlertTriangle size={16} color="#366f45" />
                  <strong>Zero Raw PII Stored</strong>
                </div>
                <p className="kpi-sub" style={{ margin: "0.35rem 0 0" }}>
                  Luhn-verified credit cards, SSNs, JWT bearer tokens, passwords, and emails are stripped in memory prior to WebSocket broadcast.
                </p>
              </div>
            </div>
          </div>
        )}
      </main>

      {selectedFinding && (
        <div className="drawer-backdrop" onClick={() => setSelectedFinding(null)}>
          <aside className="drawer" onClick={(e) => e.stopPropagation()}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <div style={{ display: "flex", gap: "0.45rem", alignItems: "center" }}>
                <span className={`badge sev-${selectedFinding.severity}`}>{selectedFinding.severity}</span>
                <span className="badge owasp-pill">{selectedFinding.owasp}</span>
                <span className={`badge action-${selectedFinding.action}`}>{selectedFinding.action}</span>
              </div>
              <button className="btn" onClick={() => setSelectedFinding(null)}>
                <X size={15} />
              </button>
            </div>
            <h2 style={{ margin: 0, fontSize: "1.05rem" }}>
              {selectedFinding.type}: <code>{selectedFinding.endpoint}</code>
            </h2>
            <p className="kpi-sub" style={{ margin: 0 }}>{selectedFinding.reason}</p>
            <div className="kpi-sub">
              <strong>Caller:</strong> {selectedFinding.user} &nbsp;|&nbsp;{" "}
              <strong>Source IP:</strong> {selectedFinding.src_ip || "—"} &nbsp;|&nbsp;{" "}
              <strong>Time:</strong> {formatTime(selectedFinding.ts)}
            </div>
            <div className="kpi-sub">
              <strong>Module:</strong> {selectedFinding.source_module || "unknown"} &nbsp;|&nbsp;{" "}
              <strong>Enforcement:</strong> {describeEnforcement(selectedFinding)} &nbsp;|&nbsp;{" "}
              <strong>Mode:</strong> {selectedFinding.mode || "unknown"}
            </div>
            <div>
              <div className="kpi-sub" style={{ marginBottom: "0.4rem" }}>
                Masked Evidence Payload ({selectedFinding.redacted_fields || 0} fields redacted)
              </div>
              <pre className="json-box">{JSON.stringify(selectedFinding.evidence, null, 2)}</pre>
            </div>
          </aside>
        </div>
      )}
    </div>
  );
}

function FindingsTable({ rows, onSelect }) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Time</th>
            <th>Module</th>
            <th>Type</th>
            <th>OWASP</th>
            <th>Severity</th>
            <th>Endpoint</th>
            <th>User (Masked)</th>
            <th>Verdict</th>
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 ? (
            <tr>
              <td colSpan={8} className="empty-cell">
                No findings match the current filter or telemetry store is empty.
              </td>
            </tr>
          ) : (
            rows.map((f, idx) => (
              <tr key={`${f.ts || idx}-${f.endpoint}-${idx}`} className="clickable" onClick={() => onSelect(f)}>
                <td>{formatTime(f.ts)}</td>
                <td><span className="badge owasp-pill">{f.source_module || "unknown"}</span></td>
                <td><strong>{f.type}</strong></td>
                <td><span className="badge owasp-pill">{f.owasp}</span></td>
                <td><span className={`badge sev-${f.severity}`}>{f.severity}</span></td>
                <td><code>{f.endpoint}</code></td>
                <td>{f.user}</td>
                <td>
                  <div className="verdict-stack">
                    <span className={`badge action-${f.action}`}>{f.action}</span>
                    <span className="verdict-sub">{describeEnforcement(f)}</span>
                  </div>
                </td>
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  );
}
