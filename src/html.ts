import type { AuditSummary } from "./audit.js";

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function renderAuditHtml(summary: AuditSummary, title = "mcpproxy Security & Latency Audit"): string {
  const toolRows =
    summary.toolBreakdown.length === 0
      ? `<tr><td colspan="4" style="color:#94a3b8;">No tool calls recorded.</td></tr>`
      : summary.toolBreakdown
          .map(
            (t) =>
              `<tr><td><code>${escapeHtml(t.toolName)}</code></td><td>${t.calls}</td><td>${t.blocked}</td><td>${t.avgLatencyMs} ms</td></tr>`
          )
          .join("");

  const blockedRows =
    summary.blockedEntries.length === 0
      ? `<p class="ok">Zero blocked or rate-limited events.</p>`
      : `<table>
          <thead><tr><th>Rule</th><th>Tool / Method</th><th>Reason</th><th>Timestamp</th></tr></thead>
          <tbody>
            ${summary.blockedEntries
              .map(
                (b) =>
                  `<tr>
                    <td><span class="badge">${escapeHtml(b.rule ?? "POLICY")}</span></td>
                    <td><code>${escapeHtml(b.toolName ?? b.method)}</code></td>
                    <td>${escapeHtml(b.reason ?? "Blocked by policy")}</td>
                    <td><code>${escapeHtml(b.timestamp)}</code></td>
                  </tr>`
              )
              .join("")}
          </tbody>
        </table>`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>${escapeHtml(title)}</title>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0b1020; color: #e2e8f0; line-height: 1.5; }
  .wrap { max-width: 980px; margin: 0 auto; padding: 32px 20px 64px; }
  h1 { margin: 0 0 6px; font-size: 24px; color: #f8fafc; }
  .sub { color: #94a3b8; font-size: 13px; margin-bottom: 24px; }
  .card { background: #111827; border: 1px solid #1f2937; border-radius: 14px; padding: 20px; margin-bottom: 20px; }
  h2 { margin: 0 0 14px; font-size: 16px; color: #f1f5f9; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }
  .metric { background: #0f172a; border: 1px solid #1e293b; border-radius: 10px; padding: 14px; }
  .label { font-size: 12px; color: #94a3b8; }
  .value { font-size: 22px; font-weight: 700; color: #f8fafc; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #1f2937; vertical-align: top; }
  th { color: #94a3b8; background: #0f172a; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; background: #1e293b; padding: 2px 6px; border-radius: 5px; color: #93c5fd; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; background: rgba(239,68,68,.18); color: #fca5a5; border: 1px solid rgba(239,68,68,.4); }
  .ok { color: #86efac; }
</style>
</head>
<body>
<div class="wrap">
  <h1>${escapeHtml(title)}</h1>
  <div class="sub">Generated offline by @farryq/mcpproxy</div>
  <section class="card">
    <h2>Overview</h2>
    <div class="grid">
      <div class="metric"><div class="label">Total RPCs</div><div class="value">${summary.totalRequests}</div></div>
      <div class="metric"><div class="label">Tool Calls</div><div class="value">${summary.toolCalls}</div></div>
      <div class="metric"><div class="label">Blocked / Limited</div><div class="value">${summary.blockedCalls}</div></div>
      <div class="metric"><div class="label">Redacted Secrets</div><div class="value">${summary.totalRedactedSecrets}</div></div>
      <div class="metric"><div class="label">P50 / P95 Latency</div><div class="value">${summary.p50LatencyMs} / ${summary.p95LatencyMs} ms</div></div>
    </div>
  </section>
  <section class="card">
    <h2>Tool Breakdown</h2>
    <table>
      <thead><tr><th>Tool</th><th>Calls</th><th>Blocked</th><th>Avg Latency</th></tr></thead>
      <tbody>${toolRows}</tbody>
    </table>
  </section>
  <section class="card">
    <h2>Blocked &amp; Rate-Limited Events (${summary.blockedEntries.length})</h2>
    ${blockedRows}
  </section>
</div>
</body>
</html>`;
}
