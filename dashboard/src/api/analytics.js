/**
 * Pure data-shaping helpers for API-Sentinel dashboard SVG charts.
 * Kept dependency-free so Node's built-in test runner can verify chart math.
 */

export const SEVERITY_META = Object.freeze([
  { key: "critical", label: "Critical", color: "#9c2530", soft: "rgba(156, 37, 48, 0.14)" },
  { key: "high", label: "High", color: "#a9561c", soft: "rgba(169, 86, 28, 0.15)" },
  { key: "medium", label: "Medium", color: "#b68635", soft: "rgba(182, 134, 53, 0.18)" },
  { key: "low", label: "Low", color: "#2f653e", soft: "rgba(47, 101, 62, 0.15)" },
]);

const ATTACK_LABELS = Object.freeze({
  BOLA: "BOLA",
  BFLA: "BFLA",
  SHADOW_API: "Shadow API",
  ZOMBIE_API: "Zombie API",
  RATE_LIMIT: "Rate Limit",
  RATE_LIMIT_ABUSE: "Rate Limit",
  BOT_ABUSE: "Bot Abuse",
});

const ATTACK_COLORS = Object.freeze({
  BOLA: "#9c2530",
  BFLA: "#a9561c",
  SHADOW_API: "#5f4788",
  ZOMBIE_API: "#7b5ea7",
  RATE_LIMIT: "#286b83",
  RATE_LIMIT_ABUSE: "#286b83",
  BOT_ABUSE: "#b68635",
});

/**
 * Compute severity breakdown counts, percentages, and SVG donut stroke offsets.
 */
export function buildSeverityBreakdown(findings, radius = 62) {
  const list = Array.isArray(findings) ? findings : [];
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };

  for (const item of list) {
    const sev = String(item?.severity || "low").toLowerCase();
    if (sev in counts) {
      counts[sev] += 1;
    } else {
      counts.low += 1;
    }
  }

  const total = list.length;
  const circumference = 2 * Math.PI * radius;
  let offsetAcc = 0;

  const segments = SEVERITY_META.map((meta) => {
    const count = counts[meta.key];
    const pct = total > 0 ? Math.round((count / total) * 100) : 0;
    const rawLen = total > 0 ? (count / total) * circumference : 0;
    const dashLen = count > 0 && total > count ? Math.max(2, rawLen - 2.5) : rawLen;
    const dashOffset = -offsetAcc;
    offsetAcc += rawLen;

    return {
      ...meta,
      count,
      pct,
      dashArray: `${dashLen.toFixed(2)} ${Math.max(0, circumference - dashLen).toFixed(2)}`,
      dashOffset: dashOffset.toFixed(2),
    };
  });

  return { total, circumference, segments };
}

/**
 * Group findings by attack type for the vertical bar chart.
 */
export function buildAttackTypeSeries(findings, maxBars = 6) {
  const list = Array.isArray(findings) ? findings : [];
  const buckets = new Map();

  for (const item of list) {
    const rawType = String(item?.type || "UNKNOWN").toUpperCase();
    const label = ATTACK_LABELS[rawType] || rawType.replace(/_/g, " ");
    const prev = buckets.get(rawType) || {
      key: rawType,
      label,
      count: 0,
      color: ATTACK_COLORS[rawType] || "#7a4c1d",
      blocked: 0,
    };
    prev.count += 1;
    if (String(item?.action || "").toLowerCase() === "block") {
      prev.blocked += 1;
    }
    buckets.set(rawType, prev);
  }

  const sorted = Array.from(buckets.values())
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label))
    .slice(0, maxBars);

  const total = list.length;
  const maxCount = Math.max(1, ...sorted.map((s) => s.count));

  return sorted.map((item) => ({
    ...item,
    pct: total > 0 ? Math.round((item.count / total) * 100) : 0,
    heightRatio: item.count / maxCount,
  }));
}

/**
 * Rank top endpoints by hits and compute normalized bar widths for hits and latency.
 */
export function buildEndpointTrafficSeries(inventory, limit = 6) {
  const list = Array.isArray(inventory) ? inventory : [];
  const top = [...list]
    .sort((a, b) => (Number(b?.hits) || 0) - (Number(a?.hits) || 0))
    .slice(0, limit);

  const maxHits = Math.max(1, ...top.map((e) => Number(e?.hits) || 0));
  const maxLatency = Math.max(0.1, ...top.map((e) => Number(e?.avg_latency_ms) || 0));

  return top.map((ep) => {
    const hits = Number(ep?.hits) || 0;
    const latency = Number(ep?.avg_latency_ms) || 0;
    const status = String(ep?.status || "documented").toLowerCase();
    const method = String(ep?.method || "GET").toUpperCase();
    const endpoint = String(ep?.endpoint || "/");
    return {
      id: `${method} ${endpoint}`,
      method,
      endpoint,
      shortPath: endpoint.length > 34 ? `...${endpoint.slice(-31)}` : endpoint,
      status,
      hits,
      avgLatencyMs: Number(latency.toFixed(2)),
      hitsPct: Math.round((hits / maxHits) * 100),
      latencyPct: Math.round((latency / maxLatency) * 100),
      owaspTags: Array.isArray(ep?.owasp_tags) ? ep.owasp_tags : [],
    };
  });
}
