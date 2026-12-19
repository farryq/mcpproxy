import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import type { Readable, Writable } from "node:stream";
import type { AuditEntry } from "./audit.js";
import { evaluateToolCall, type ProxyPolicy } from "./policy.js";
import { redactValue } from "./redact.js";

export interface ProxyOptions {
  command: string;
  args?: string[];
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  policy?: ProxyPolicy;
  recordPath?: string;
  clientIn?: Readable;
  clientOut?: Writable;
  logStream?: Writable;
  onAudit?: (entry: AuditEntry) => void;
}

export interface RunningProxy {
  child: ChildProcess;
  close: () => Promise<void>;
  getEntries: () => AuditEntry[];
}

interface PendingRpc {
  method: string;
  toolName?: string;
  startedAt: number;
  requestBytes: number;
}

interface JsonRpcMessage {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
  result?: Record<string, unknown>;
  error?: { code: number; message: string; data?: unknown };
}

function attachLineReader(stream: Readable, onLine: (line: string) => void): void {
  let buffer = "";
  stream.setEncoding("utf8");
  stream.on("data", (chunk: string) => {
    buffer += chunk;
    let idx = buffer.indexOf("\n");
    while (idx >= 0) {
      const line = buffer.slice(0, idx).replace(/\r$/, "");
      buffer = buffer.slice(idx + 1);
      if (line.trim()) onLine(line);
      idx = buffer.indexOf("\n");
    }
  });
  stream.on("end", () => {
    if (buffer.trim()) onLine(buffer.trim());
  });
}

export function startMcpProxy(options: ProxyOptions): RunningProxy {
  const clientIn = options.clientIn ?? process.stdin;
  const clientOut = options.clientOut ?? process.stdout;
  const logStream = options.logStream;
  const policy = options.policy ?? {};

  let recordStream: fs.WriteStream | null = null;
  if (options.recordPath) {
    const dest = path.resolve(options.recordPath);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    recordStream = fs.createWriteStream(dest, { flags: "a", encoding: "utf8" });
  }

  const entries: AuditEntry[] = [];
  const pending = new Map<string, PendingRpc>();
  const toolCallTimestamps = new Map<string, number[]>();

  const emitAudit = (entry: AuditEntry) => {
    entries.push(entry);
    if (recordStream) {
      recordStream.write(JSON.stringify(entry) + "\n");
    }
    if (logStream) {
      const tag = entry.status === "blocked" ? "BLOCKED" : entry.status === "error" ? "ERROR" : "OK";
      const target = entry.toolName ? `${entry.method}:${entry.toolName}` : entry.method;
      logStream.write(`[mcpproxy] [${tag}] ${target} (${entry.latencyMs}ms)${entry.reason ? ` — ${entry.reason}` : ""}\n`);
    }
    options.onAudit?.(entry);
  };

  const child = spawn(options.command, options.args ?? [], {
    cwd: options.cwd,
    env: options.env ?? process.env,
    stdio: ["pipe", "pipe", "pipe"],
  });

  if (child.stderr && logStream) {
    child.stderr.pipe(logStream, { end: false });
  }

  // Client -> Proxy -> Upstream MCP Server
  attachLineReader(clientIn, (line) => {
    let msg: JsonRpcMessage;
    try {
      msg = JSON.parse(line) as JsonRpcMessage;
    } catch {
      child.stdin?.write(line + "\n");
      return;
    }

    const method = typeof msg.method === "string" ? msg.method : "";
    const reqBytes = Buffer.byteLength(line, "utf8");

    if (method === "tools/call") {
      const params = msg.params ?? {};
      const toolName = String(params.name ?? "unknown");

      // Sliding-window per-tool rate limit check
      if (policy.rateLimitPerMinute && policy.rateLimitPerMinute > 0) {
        const now = Date.now();
        const windowStart = now - 60_000;
        const recent = (toolCallTimestamps.get(toolName) ?? []).filter((ts) => ts > windowStart);
        if (recent.length >= policy.rateLimitPerMinute) {
          const reason = `Rate limit exceeded for "${toolName}" (${policy.rateLimitPerMinute} calls/min).`;
          const errorResp = {
            jsonrpc: "2.0",
            id: msg.id ?? null,
            error: {
              code: -32029,
              message: `[mcpproxy rate-limit MP-RATE-LIMIT] ${reason}`,
              data: { rule: "MP-RATE-LIMIT", toolName, limitPerMinute: policy.rateLimitPerMinute },
            },
          };
          const outLine = JSON.stringify(errorResp);
          clientOut.write(outLine + "\n");
          emitAudit({
            timestamp: new Date().toISOString(),
            id: msg.id ?? null,
            method,
            toolName,
            status: "blocked",
            latencyMs: 0,
            requestBytes: reqBytes,
            responseBytes: Buffer.byteLength(outLine, "utf8"),
            rule: "MP-RATE-LIMIT",
            reason,
          });
          return;
        }
        recent.push(now);
        toolCallTimestamps.set(toolName, recent);
      }

      const decision = evaluateToolCall(toolName, params.arguments, policy);
      if (!decision.allowed) {
        const errorResp = {
          jsonrpc: "2.0",
          id: msg.id ?? null,
          error: {
            code: -32003,
            message: `[mcpproxy firewall ${decision.rule}] ${decision.reason}`,
            data: { rule: decision.rule, toolName },
          },
        };
        const outLine = JSON.stringify(errorResp);
        clientOut.write(outLine + "\n");
        emitAudit({
          timestamp: new Date().toISOString(),
          id: msg.id ?? null,
          method,
          toolName,
          status: "blocked",
          latencyMs: 0,
          requestBytes: reqBytes,
          responseBytes: Buffer.byteLength(outLine, "utf8"),
          rule: decision.rule,
          reason: decision.reason,
        });
        return;
      }
    }

    if (msg.id !== undefined && msg.id !== null && method) {
      const toolName = method === "tools/call" && msg.params ? String(msg.params.name ?? "") : undefined;
      pending.set(String(msg.id), {
        method,
        toolName,
        startedAt: Date.now(),
        requestBytes: reqBytes,
      });
    }

    child.stdin?.write(line + "\n");
  });

  // Upstream MCP Server -> Proxy -> Client
  if (child.stdout) {
    attachLineReader(child.stdout, (line) => {
      let msg: JsonRpcMessage;
      try {
        msg = JSON.parse(line) as JsonRpcMessage;
      } catch {
        clientOut.write(line + "\n");
        return;
      }

      const key = msg.id !== undefined && msg.id !== null ? String(msg.id) : null;
      const req = key ? pending.get(key) : undefined;
      if (key && req) {
        pending.delete(key);

        // Optionally strip denied / non-allowlisted tools from tools/list
        if (
          req.method === "tools/list" &&
          policy.hideDeniedTools &&
          msg.result &&
          Array.isArray(msg.result.tools)
        ) {
          const denySet = new Set(policy.denyTools ?? []);
          const allowSet = policy.allowTools && policy.allowTools.length > 0 ? new Set(policy.allowTools) : null;
          msg.result.tools = msg.result.tools.filter((t: unknown) => {
            if (typeof t !== "object" || t === null) return true;
            const name = String((t as Record<string, unknown>).name ?? "");
            if (denySet.has(name)) return false;
            if (allowSet && !allowSet.has(name)) return false;
            return true;
          });
          line = JSON.stringify(msg);
        }

        let redactedSecrets = 0;
        if (policy.redactResponses && req.method === "tools/call" && msg.result) {
          const red = redactValue(msg.result);
          if (red.redactedCount > 0) {
            msg.result = red.value as Record<string, unknown>;
            redactedSecrets = red.redactedCount;
            line = JSON.stringify(msg);
          }
        }

        const latencyMs = Math.max(0, Date.now() - req.startedAt);
        emitAudit({
          timestamp: new Date().toISOString(),
          id: msg.id ?? null,
          method: req.method,
          toolName: req.toolName,
          status: msg.error ? "error" : "ok",
          latencyMs,
          requestBytes: req.requestBytes,
          responseBytes: Buffer.byteLength(line, "utf8"),
          ...(redactedSecrets > 0 ? { redactedSecrets } : {}),
          ...(msg.error ? { reason: msg.error.message } : {}),
        });
      }

      clientOut.write(line + "\n");
    });
  }

  const close = async (): Promise<void> => {
    if (recordStream) {
      await new Promise<void>((resolve) => recordStream!.end(resolve));
      recordStream = null;
    }
    if (!child.killed) {
      child.kill("SIGTERM");
    }
  };

  return {
    child,
    close,
    getEntries: () => [...entries],
  };
}
