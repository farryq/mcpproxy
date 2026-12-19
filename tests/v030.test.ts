import { describe, expect, it } from "vitest";
import { renderAuditMarkdown, summarizeAuditLog } from "../src/index.js";

describe("mcpproxy v0.3.0 — Markdown PR report", () => {
  it("renders a Markdown audit summary table", () => {
    const summary = summarizeAuditLog([
      { timestamp: "2026-12-20T00:00:00Z", id: 1, method: "tools/call", toolName: "read_doc", status: "ok", latencyMs: 12, requestBytes: 40, responseBytes: 80 },
    ]);
    const md = renderAuditMarkdown(summary);
    expect(md).toContain("### 🧱 mcpproxy Security & Latency Report");
    expect(md).toContain("`read_doc`");
  });
});
