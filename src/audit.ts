import fs from "node:fs";

export interface AuditEntry {
  timestamp: string;
  id: string | number | null;
  method: string;
  toolName?: string;
  status: "ok" | "error" | "blocked";
  latencyMs: number;
  requestBytes: number;
  responseBytes: number;
  rule?: string;
  reason?: string;
  redactedSecrets?: number;
}

export interface AuditSummary {
  totalRequests: number;
  toolCalls: number;
  blockedCalls: number;
  errorCalls: number;
  totalRedactedSecrets: number;
  p50LatencyMs: number;
  p95LatencyMs: number;
  maxLatencyMs: number;
  toolBreakdown: Array<{ toolName: string; calls: number; blocked: number; avgLatencyMs: number }>;
  blockedEntries: AuditEntry[];
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

export function loadAuditLog(filePath: string): AuditEntry[] {
  const raw = fs.readFileSync(filePath, "utf8").trim();
  if (!raw) return [];
  return raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => JSON.parse(l) as AuditEntry);
}

export function summarizeAuditLog(entries: AuditEntry[]): AuditSummary {
  const latencies = entries.map((e) => e.latencyMs).sort((a, b) => a - b);
  const byTool = new Map<string, { calls: number; blocked: number; latencySum: number }>();

  let toolCalls = 0;
  let blockedCalls = 0;
  let errorCalls = 0;
  let totalRedactedSecrets = 0;
  const blockedEntries: AuditEntry[] = [];

  for (const e of entries) {
    totalRedactedSecrets += e.redactedSecrets ?? 0;
    if (e.status === "blocked") {
      blockedCalls++;
      blockedEntries.push(e);
    } else if (e.status === "error") {
      errorCalls++;
    }
    if (e.method === "tools/call" && e.toolName) {
      toolCalls++;
      const cur = byTool.get(e.toolName) ?? { calls: 0, blocked: 0, latencySum: 0 };
      cur.calls++;
      if (e.status === "blocked") cur.blocked++;
      cur.latencySum += e.latencyMs;
      byTool.set(e.toolName, cur);
    }
  }

  const toolBreakdown = [...byTool.entries()]
    .map(([toolName, stat]) => ({
      toolName,
      calls: stat.calls,
      blocked: stat.blocked,
      avgLatencyMs: Number((stat.latencySum / stat.calls).toFixed(1)),
    }))
    .sort((a, b) => b.calls - a.calls);

  return {
    totalRequests: entries.length,
    toolCalls,
    blockedCalls,
    errorCalls,
    totalRedactedSecrets,
    p50LatencyMs: percentile(latencies, 50),
    p95LatencyMs: percentile(latencies, 95),
    maxLatencyMs: latencies.length > 0 ? latencies[latencies.length - 1] : 0,
    toolBreakdown,
    blockedEntries,
  };
}

export function renderAuditSummary(summary: AuditSummary): string {
  const lines = [
    `mcpproxy inspect — ${summary.totalRequests} RPC(s) | ${summary.toolCalls} tool call(s) | ${summary.blockedCalls} blocked | ${summary.totalRedactedSecrets} secret(s) redacted | ${summary.errorCalls} error(s)`,
    `  Latency: P50=${summary.p50LatencyMs}ms · P95=${summary.p95LatencyMs}ms · Max=${summary.maxLatencyMs}ms`,
  ];

  if (summary.toolBreakdown.length > 0) {
    lines.push("", "  Tool Breakdown:");
    for (const t of summary.toolBreakdown) {
      lines.push(`    - ${t.toolName}: ${t.calls} call(s), ${t.blocked} blocked, avg ${t.avgLatencyMs}ms`);
    }
  }

  if (summary.blockedEntries.length > 0) {
    lines.push("", "  Blocked Events:");
    for (const b of summary.blockedEntries) {
      lines.push(`    [BLOCKED] ${b.rule ?? "POLICY"} (${b.toolName ?? b.method}) — ${b.reason ?? "Blocked by policy"}`);
    }
  }

  return lines.join("\n");
}

export function renderAuditMarkdown(summary: AuditSummary): string {
  const lines = [
    `### 🧱 mcpproxy Security & Latency Report`,
    "",
    `| Metric | Value |`,
    `| :--- | ---: |`,
    `| **Total RPCs** | ${summary.totalRequests} |`,
    `| **Tool Calls** | ${summary.toolCalls} |`,
    `| **Blocked** | ${summary.blockedCalls} |`,
    `| **Secrets Redacted** | ${summary.totalRedactedSecrets} |`,
    `| **Latency P50 / P95 / Max** | ${summary.p50LatencyMs} / ${summary.p95LatencyMs} / ${summary.maxLatencyMs}ms |`,
  ];
  if (summary.toolBreakdown.length > 0) {
    lines.push("", "| Tool | Calls | Blocked | Avg Latency |", "| :--- | ---: | ---: | ---: |");
    for (const t of summary.toolBreakdown) {
      lines.push(`| \`${t.toolName}\` | ${t.calls} | ${t.blocked} | ${t.avgLatencyMs}ms |`);
    }
  }
  return lines.join("\n");
}
