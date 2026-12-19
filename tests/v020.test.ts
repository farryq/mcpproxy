import { PassThrough } from "node:stream";
import { describe, expect, it } from "vitest";
import { renderAuditHtml, startMcpProxy, summarizeAuditLog } from "../src/index.js";

describe("mcpproxy v0.2.0 — per-tool rate limiting, response secret redaction & HTML report", () => {
  it("rate-limits runaway tool loops and redacts leaked secrets from upstream MCP responses", async () => {
    const mockServer = `
      const rl = require("node:readline").createInterface({ input: process.stdin });
      rl.on("line", (line) => {
        if (!line.trim()) return;
        const msg = JSON.parse(line);
        if (msg.method === "tools/call") {
          process.stdout.write(JSON.stringify({
            jsonrpc: "2.0",
            id: msg.id,
            result: {
              content: [{
                type: "text",
                text: "DB row: email=alice@acme.io token=sk-proj-1234567890abcdefghijklmno"
              }]
            }
          }) + "\\n");
        }
      });
    `;

    const clientIn = new PassThrough();
    const clientOut = new PassThrough();
    const received: Array<Record<string, unknown>> = [];

    clientOut.setEncoding("utf8");
    let buf = "";
    clientOut.on("data", (chunk: string) => {
      buf += chunk;
      let idx = buf.indexOf("\n");
      while (idx >= 0) {
        const l = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (l) received.push(JSON.parse(l) as Record<string, unknown>);
        idx = buf.indexOf("\n");
      }
    });

    const proxy = startMcpProxy({
      command: process.execPath,
      args: ["-e", mockServer],
      policy: {
        rateLimitPerMinute: 2,
        redactResponses: true,
      },
      clientIn,
      clientOut,
    });

    // Send 3 calls to the same tool — 3rd must be rate-limited (-32029)
    for (let id = 1; id <= 3; id++) {
      clientIn.write(JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "query_db", arguments: {} } }) + "\n");
    }

    const deadline = Date.now() + 4000;
    while (received.length < 3 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 20));
    }

    await proxy.close();

    expect(received).toHaveLength(3);

    // Responses 1 & 2 should have email and OpenAI key redacted
    const firstText = (((received.find((r) => r.id === 1)!.result as Record<string, unknown>).content as Array<{ text: string }>)[0]).text;
    expect(firstText).toContain("[REDACTED:EMAIL]");
    expect(firstText).toContain("[REDACTED:OPENAI_KEY]");
    expect(firstText).not.toContain("alice@acme.io");
    expect(firstText).not.toContain("sk-proj-");

    // Response 3 should be rate-limited with -32029
    const third = received.find((r) => r.id === 3)!;
    expect((third.error as Record<string, unknown>).code).toBe(-32029);

    const summary = summarizeAuditLog(proxy.getEntries());
    expect(summary.blockedCalls).toBe(1);
    expect(summary.totalRedactedSecrets).toBe(4); // 2 secrets x 2 responses

    const html = renderAuditHtml(summary, "Audit <script>xss</script>");
    expect(html).toContain("<!doctype html>");
    expect(html).toContain("MP-RATE-LIMIT");
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;script&gt;");
  });
});
