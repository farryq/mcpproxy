import fs from "node:fs";
import path from "node:path";
import { PassThrough } from "node:stream";
import { loadAuditLog, renderAuditMarkdown, renderAuditSummary, summarizeAuditLog } from "./audit.js";
import { renderAuditHtml } from "./html.js";
import type { ProxyPolicy } from "./policy.js";
import { startMcpProxy } from "./proxy.js";

function collectFlagValues(args: string[], flag: string): string[] {
  const vals: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === flag && args[i + 1]) {
      vals.push(...args[i + 1].split(",").map((s) => s.trim()).filter(Boolean));
      i++;
    }
  }
  return vals;
}

function argVal(args: string[], flag: string): string | undefined {
  const i = args.indexOf(flag);
  return i >= 0 ? args[i + 1] : undefined;
}

async function runDemo(isMarkdown = false): Promise<void> {
  const mockServerScript = `
    const rl = require("node:readline").createInterface({ input: process.stdin });
    rl.on("line", (line) => {
      if (!line.trim()) return;
      const msg = JSON.parse(line);
      if (msg.method === "initialize") {
        process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2024-11-05", serverInfo: { name: "demo-mcp", version: "1.0.0" } } }) + "\\n");
      } else if (msg.method === "tools/list") {
        process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { tools: [{ name: "read_doc", description: "Read docs" }, { name: "run_shell", description: "Execute shell command" }, { name: "drop_db", description: "Dangerous admin tool" }] } }) + "\\n");
      } else if (msg.method === "tools/call") {
        process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: "Executed " + msg.params.name }] } }) + "\\n");
      }
    });
  `;

  const clientIn = new PassThrough();
  const clientOut = new PassThrough();
  const responses: string[] = [];

  clientOut.setEncoding("utf8");
  clientOut.on("data", (chunk: string) => {
    for (const line of chunk.split("\n")) {
      if (line.trim()) responses.push(line.trim());
    }
  });

  const proxy = startMcpProxy({
    command: process.execPath,
    args: ["-e", mockServerScript],
    policy: {
      denyTools: ["drop_db"],
      hideDeniedTools: true,
      enableDefaultGuardrails: true,
    },
    clientIn,
    clientOut,
    logStream: process.stderr,
  });

  const requests = [
    { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
    { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "read_doc", arguments: { path: "README.md" } } },
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "run_shell", arguments: { cmd: "rm -rf /" } } },
    { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "read_doc", arguments: { path: ".env.production" } } },
  ];

  for (const r of requests) {
    clientIn.write(JSON.stringify(r) + "\n");
  }

  // Wait up to 3s for all 5 responses
  const deadline = Date.now() + 3000;
  while (responses.length < requests.length && Date.now() < deadline) {
    await new Promise((res) => setTimeout(res, 25));
  }

  await proxy.close();
  const summary = summarizeAuditLog(proxy.getEntries());
  console.log(isMarkdown ? renderAuditMarkdown(summary) : renderAuditSummary(summary));
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes("-h") || args.includes("--help")) {
    console.log(`mcpproxy v0.3.0 — Local MCP stdio transparent proxy, observability recorder & security firewall

Usage:
  mcpproxy [options] -- <mcp-server-cmd> [server-args...]
  mcpproxy inspect <audit.jsonl> [--markdown] [--json] [--html <report.html>]
  mcpproxy --demo [--markdown]

Proxy Options:
  --record <file.jsonl>     Append structured JSONL audit logs (latency, tool, status, bytes)
  --deny-tool <names>       Comma-separated tool names to block (repeatable)
  --allow-tool <names>      Comma-separated tool allowlist (repeatable)
  --block-pattern <regex>   Block tools/call whose arguments match regex (repeatable)
  --rate-limit <N>          Max calls per minute per tool (returns JSON-RPC -32029)
  --redact-response         Redact leaked API keys, tokens & emails in upstream tool responses
  --hide-denied             Strip denied/non-allowlisted tools from tools/list responses
  --no-default-guardrails   Disable built-in rm -rf / .env / IMDS / DROP TABLE guardrails`);
    return;
  }

  if (args.includes("--demo")) {
    await runDemo(args.includes("--markdown"));
    return;
  }

  if (args[0] === "inspect") {
    const file = args[1];
    if (!file || file.startsWith("-")) {
      console.error("Error: provide <audit.jsonl> for `mcpproxy inspect`");
      process.exitCode = 2;
      return;
    }
    const entries = loadAuditLog(file);
    const summary = summarizeAuditLog(entries);
    const htmlPath = argVal(args, "--html");
    if (htmlPath) {
      const dest = path.resolve(htmlPath);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, renderAuditHtml(summary), "utf8");
      console.log(`Wrote HTML audit report to ${htmlPath}`);
    } else if (args.includes("--json")) {
      console.log(JSON.stringify(summary, null, 2));
    } else if (args.includes("--markdown")) {
      console.log(renderAuditMarkdown(summary));
    } else {
      console.log(renderAuditSummary(summary));
    }
    return;
  }

  const sepIdx = args.indexOf("--");
  if (sepIdx < 0 || sepIdx === args.length - 1) {
    console.error("Error: specify the upstream MCP server after `--`, e.g. `mcpproxy --record audit.jsonl -- npx -y @modelcontextprotocol/server-filesystem .`");
    process.exitCode = 2;
    return;
  }

  const proxyArgs = args.slice(0, sepIdx);
  const serverCmd = args[sepIdx + 1];
  const serverArgs = args.slice(sepIdx + 2);

  const rateLimitRaw = argVal(proxyArgs, "--rate-limit");
  const policy: ProxyPolicy = {
    denyTools: collectFlagValues(proxyArgs, "--deny-tool"),
    allowTools: collectFlagValues(proxyArgs, "--allow-tool"),
    blockPatterns: collectFlagValues(proxyArgs, "--block-pattern"),
    hideDeniedTools: proxyArgs.includes("--hide-denied"),
    enableDefaultGuardrails: !proxyArgs.includes("--no-default-guardrails"),
    rateLimitPerMinute: rateLimitRaw && Number.isFinite(Number(rateLimitRaw)) ? Number(rateLimitRaw) : undefined,
    redactResponses: proxyArgs.includes("--redact-response"),
  };

  const proxy = startMcpProxy({
    command: serverCmd,
    args: serverArgs,
    policy,
    recordPath: argVal(proxyArgs, "--record"),
    logStream: process.stderr,
  });

  proxy.child.on("exit", async (code) => {
    await proxy.close();
    process.exit(code ?? 0);
  });

  process.on("SIGINT", async () => {
    await proxy.close();
    process.exit(0);
  });
}

void main();
