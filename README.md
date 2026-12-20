# mcpproxy

[![npm version](https://img.shields.io/npm/v/@farryq/mcpproxy.svg)](https://www.npmjs.com/package/@farryq/mcpproxy)
[![CI](https://github.com/farryq/mcpproxy/actions/workflows/ci.yml/badge.svg)](https://github.com/farryq/mcpproxy/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-dependency local **MCP stdio transparent proxy, JSON-RPC observability recorder & security firewall** — wrap any MCP server in Claude Code, Cursor, or Windsurf to log every `tools/call` with latency, block destructive arguments (`rm -rf`, `.env`, IMDS SSRF, `DROP TABLE`), and hide denied tools before they ever execute.

## Quick Start

```bash
# Wrap any stdio MCP server with JSONL audit logging, rate limits, secret redaction & guardrails
npx @farryq/mcpproxy --record mcp-audit.jsonl --rate-limit 30 --redact-response --hide-denied --deny-tool delete_file -- npx -y @modelcontextprotocol/server-filesystem .

# Inspect recorded JSONL audit logs or generate a dark-mode HTML dashboard
npx @farryq/mcpproxy inspect mcp-audit.jsonl --html mcp-audit.html

# Run live self-contained demo (spawns an inline stdio MCP server & tests live blocking)
npx @farryq/mcpproxy --demo
```

## Drop-In `mcp.json` Usage

Wrap an existing MCP server entry by prepending `npx -y @farryq/mcpproxy ... --`:

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "npx",
      "args": [
        "-y", "@farryq/mcpproxy",
        "--record", "./mcp-audit.jsonl",
        "--hide-denied",
        "--deny-tool", "delete_file,write_file",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "."
      ]
    }
  }
}
```

## Built-In Firewall Guardrails

| Rule | What It Intercepts (JSON-RPC `-32003`) |
| --- | --- |
| `MP-001-DESTRUCTIVE-RM` | Recursive forced shell deletion (`rm -rf`) |
| `MP-002-SENSITIVE-SECRET-PATH` | Reads/writes targeting `.env*`, `id_rsa`, `id_ed25519`, `.aws/credentials`, `.npmrc` |
| `MP-003-CLOUD-IMDS-SSRF` | Cloud metadata SSRF endpoints (`169.254.169.254`, `metadata.google.internal`) |
| `MP-004-DESTRUCTIVE-SQL` | Destructive SQL DDL (`DROP TABLE`, `DROP DATABASE`, `TRUNCATE TABLE`) |
| `MP-005-PIPE-TO-SHELL` | Remote script pipe-to-shell (`curl ... \| bash`) |
| `--deny-tool` / `--allow-tool` | Explicit tool denylist or strict allowlist (+ `--hide-denied` to scrub `tools/list`) |
| `--block-pattern` | Custom case-insensitive regex rules against serialized tool arguments |

## GitHub Actions

```yaml
- uses: farryq/mcpproxy@v0.4.0
  with:
    log-file: mcp-audit.jsonl
    markdown-summary: "true"
```

## License

MIT © farryq
