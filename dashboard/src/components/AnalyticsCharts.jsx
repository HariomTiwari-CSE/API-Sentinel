import React, { useMemo, useState } from "react";
import {
  buildAttackTypeSeries,
  buildEndpointTrafficSeries,
  buildSeverityBreakdown,
} from "../api/analytics";

export function SeverityDonutCard({ findings, proposedBlocks, confirmedEnforced }) {
  const [hoveredKey, setHoveredKey] = useState(null);
  const radius = 62;
  const breakdown = useMemo(() => buildSeverityBreakdown(findings, radius), [findings]);

  const activeSeg = useMemo(
    () => breakdown.segments.find((s) => s.key === hoveredKey) || null,
    [breakdown.segments, hoveredKey]
  );

  const alertOnly = Math.max(0, breakdown.total - proposedBlocks - confirmedEnforced);

  return (
    <div className="card chart-card">
      <h2 className="section-title">
        <span>Alert Severity Breakdown</span>
        <span className="badge owasp-pill">{breakdown.total} Total</span>
      </h2>

      {breakdown.total === 0 ? (
        <div className="chart-empty">No alerts yet. Click Simulate Attack or Sync to view chart.</div>
      ) : (
        <div className="donut-layout">
          <div className="donut-wrap">
            <svg
              viewBox="0 0 164 164"
              className="donut-svg"
              role="img"
              aria-label="Alert severity distribution donut chart"
            >
              <circle
                cx="82"
                cy="82"
                r={radius}
                fill="none"
                stroke="rgba(118, 86, 45, 0.14)"
                strokeWidth="18"
              />
              <g transform="rotate(-90 82 82)">
                {breakdown.segments.map((seg) => {
                  if (seg.count === 0) return null;
                  const isHovered = hoveredKey === seg.key;
                  const isDimmed = hoveredKey !== null && !isHovered;
                  return (
                    <circle
                      key={seg.key}
                      cx="82"
                      cy="82"
                      r={radius}
                      fill="none"
                      stroke={seg.color}
                      strokeWidth={isHovered ? "21" : "18"}
                      strokeDasharray={seg.dashArray}
                      strokeDashoffset={seg.dashOffset}
                      strokeLinecap="butt"
                      opacity={isDimmed ? 0.36 : 1}
                      style={{ cursor: "pointer", transition: "all 0.2s ease" }}
                      onMouseEnter={() => setHoveredKey(seg.key)}
                      onMouseLeave={() => setHoveredKey(null)}
                    >
                      <title>{`${seg.label}: ${seg.count} (${seg.pct}%)`}</title>
                    </circle>
                  );
                })}
              </g>
            </svg>
            <div className="donut-center">
              <strong>{activeSeg ? activeSeg.count : breakdown.total}</strong>
              <span>
                {activeSeg ? `${activeSeg.pct}% ${activeSeg.label}` : "Total Alerts"}
              </span>
            </div>
          </div>

          <div className="donut-legend">
            {breakdown.segments.map((seg) => (
              <div
                key={seg.key}
                className={`legend-row ${hoveredKey === seg.key ? "active" : ""}`}
                onMouseEnter={() => setHoveredKey(seg.key)}
                onMouseLeave={() => setHoveredKey(null)}
              >
                <div className="legend-left">
                  <span className="legend-dot" style={{ backgroundColor: seg.color }} />
                  <span className="legend-name">{seg.label}</span>
                </div>
                <div className="legend-track">
                  <div
                    className="legend-fill"
                    style={{ width: `${seg.pct}%`, backgroundColor: seg.color }}
                  />
                </div>
                <div className="legend-value">
                  <strong>{seg.count}</strong>
                  <span>{seg.pct}%</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="chart-footer-pills">
        <span className="badge action-block">
          {proposedBlocks} Proposed Block
        </span>
        <span className="badge action-alert">
          {alertOnly} Alert Only
        </span>
        {confirmedEnforced > 0 && (
          <span className="badge sev-low">{confirmedEnforced} Kernel XDP</span>
        )}
      </div>
    </div>
  );
}

export function AttackTypeChartCard({ findings }) {
  const [hoveredKey, setHoveredKey] = useState(null);
  const series = useMemo(() => buildAttackTypeSeries(findings, 6), [findings]);
  const activeItem = series.find((s) => s.key === hoveredKey) || null;

  const chartW = 460;
  const chartH = 210;
  const padL = 32;
  const padR = 12;
  const padT = 24;
  const padB = 42;
  const plotW = chartW - padL - padR;
  const plotH = chartH - padT - padB;
  const maxCount = Math.max(1, ...series.map((s) => s.count));

  return (
    <div className="card chart-card">
      <h2 className="section-title">
        <span>Attack Types Detected</span>
        <span className="badge owasp-pill">
          {activeItem ? `${activeItem.label}: ${activeItem.count} (${activeItem.pct}%)` : `${series.length} Categories`}
        </span>
      </h2>

      {series.length === 0 ? (
        <div className="chart-empty">No attack patterns recorded yet.</div>
      ) : (
        <div className="bar-chart-wrap">
          <svg
            viewBox={`0 0 ${chartW} ${chartH}`}
            className="column-chart-svg"
            role="img"
            aria-label="Attack types vertical bar chart"
          >
            {[0, 0.5, 1].map((frac) => {
              const y = padT + plotH * (1 - frac);
              const val = Math.round(maxCount * frac);
              return (
                <g key={frac}>
                  <line
                    x1={padL}
                    x2={chartW - padR}
                    y1={y}
                    y2={y}
                    stroke="rgba(118, 86, 45, 0.16)"
                    strokeDasharray={frac === 0 ? undefined : "4 4"}
                  />
                  <text
                    x={padL - 7}
                    y={y + 4}
                    textAnchor="end"
                    fontSize="10"
                    fill="#655035"
                  >
                    {val}
                  </text>
                </g>
              );
            })}

            {series.map((item, idx) => {
              const slotW = plotW / series.length;
              const barW = Math.min(44, slotW * 0.56);
              const barX = padL + idx * slotW + (slotW - barW) / 2;
              const barH = Math.max(4, item.heightRatio * plotH);
              const barY = padT + plotH - barH;
              const isHovered = hoveredKey === item.key;
              const isDimmed = hoveredKey !== null && !isHovered;

              return (
                <g
                  key={item.key}
                  style={{ cursor: "pointer", transition: "opacity 0.2s ease" }}
                  opacity={isDimmed ? 0.45 : 1}
                  onMouseEnter={() => setHoveredKey(item.key)}
                  onMouseLeave={() => setHoveredKey(null)}
                >
                  <rect
                    x={barX}
                    y={barY}
                    width={barW}
                    height={barH}
                    rx="6"
                    ry="6"
                    fill={item.color}
                  />
                  <text
                    x={barX + barW / 2}
                    y={barY - 6}
                    textAnchor="middle"
                    fontSize="11"
                    fontWeight="700"
                    fill="#2e2113"
                  >
                    {item.count}
                  </text>
                  <text
                    x={barX + barW / 2}
                    y={padT + plotH + 17}
                    textAnchor="middle"
                    fontSize="10.5"
                    fontWeight="600"
                    fill="#463520"
                  >
                    {item.label}
                  </text>
                  <text
                    x={barX + barW / 2}
                    y={padT + plotH + 31}
                    textAnchor="middle"
                    fontSize="9.5"
                    fill="#655035"
                  >
                    {item.pct}%
                  </text>
                  <title>{`${item.label}: ${item.count} alert(s), ${item.blocked} block proposals`}</title>
                </g>
              );
            })}
          </svg>
        </div>
      )}
    </div>
  );
}

export function EndpointTrafficChartCard({ inventory }) {
  const [metricView, setMetricView] = useState("both");
  const rows = useMemo(() => buildEndpointTrafficSeries(inventory, 6), [inventory]);

  return (
    <div className="card chart-card">
      <h2 className="section-title">
        <span>Top Endpoints: Traffic &amp; Latency</span>
        <div className="chart-toggle-group" role="group" aria-label="Chart metric view">
          {[
            { id: "both", label: "Both" },
            { id: "hits", label: "Hits" },
            { id: "latency", label: "Latency" },
          ].map((opt) => (
            <button
              key={opt.id}
              type="button"
              className={`chart-toggle-btn ${metricView === opt.id ? "active" : ""}`}
              onClick={() => setMetricView(opt.id)}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </h2>

      {rows.length === 0 ? (
        <div className="chart-empty">No endpoint traffic observed yet.</div>
      ) : (
        <div className="ep-chart-list">
          {rows.map((ep) => (
            <div className="ep-chart-row" key={ep.id} title={`${ep.method} ${ep.endpoint}`}>
              <div className="ep-chart-meta">
                <div className="ep-chart-route">
                  <span className={`badge status-${ep.status}`}>{ep.status}</span>
                  <code>{ep.method} {ep.shortPath}</code>
                </div>
                <div className="ep-chart-nums">
                  {metricView !== "latency" && <span>{ep.hits} hits</span>}
                  {metricView === "both" && <span aria-hidden="true">&middot;</span>}
                  {metricView !== "hits" && <span>{ep.avgLatencyMs} ms</span>}
                </div>
              </div>

              <div className="ep-bars-stack">
                {metricView !== "latency" && (
                  <div className="ep-bar-track">
                    <div
                      className="ep-bar-fill ep-bar-hits"
                      style={{ width: `${Math.max(4, ep.hitsPct)}%` }}
                    />
                  </div>
                )}
                {metricView !== "hits" && (
                  <div className="ep-bar-track ep-bar-track-sm">
                    <div
                      className="ep-bar-fill ep-bar-latency"
                      style={{ width: `${Math.max(4, ep.latencyPct)}%` }}
                    />
                  </div>
                )}
              </div>
            </div>
          ))}

          <div className="chart-footer-pills" style={{ marginTop: "0.35rem" }}>
            {metricView !== "latency" && (
              <span className="chart-key">
                <span className="legend-dot ep-dot-hits" /> Request Hits
              </span>
            )}
            {metricView !== "hits" && (
              <span className="chart-key">
                <span className="legend-dot ep-dot-latency" /> Avg Latency (ms)
              </span>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
