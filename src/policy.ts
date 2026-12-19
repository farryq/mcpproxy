export interface ProxyPolicy {
  allowTools?: string[];
  denyTools?: string[];
  blockPatterns?: string[];
  enableDefaultGuardrails?: boolean;
  hideDeniedTools?: boolean;
  rateLimitPerMinute?: number;
  redactResponses?: boolean;
}

export interface PolicyDecision {
  allowed: boolean;
  rule?: string;
  reason?: string;
}

interface BuiltinRule {
  id: string;
  regex: RegExp;
  reason: string;
}

const DEFAULT_GUARDRAILS: BuiltinRule[] = [
  {
    id: "MP-001-DESTRUCTIVE-RM",
    regex: /\brm\s+-[a-zA-Z]*r[a-zA-Z]*f\b|\brm\s+-[a-zA-Z]*f[a-zA-Z]*r\b/i,
    reason: "Blocked destructive recursive deletion command (`rm -rf`).",
  },
  {
    id: "MP-002-SENSITIVE-SECRET-PATH",
    regex: /(?:^|[\/\s"'`])(?:\.env(?:\.[a-z0-9_-]+)?|id_rsa|id_ed25519|\.aws\/credentials|\.npmrc)(?:$|[\/\s"'`])/i,
    reason: "Blocked access to sensitive credential or secret file path.",
  },
  {
    id: "MP-003-CLOUD-IMDS-SSRF",
    regex: /169\.254\.169\.254|metadata\.google\.internal/i,
    reason: "Blocked cloud instance metadata (IMDS) SSRF endpoint.",
  },
  {
    id: "MP-004-DESTRUCTIVE-SQL",
    regex: /\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE)\b/i,
    reason: "Blocked destructive SQL DDL statement (DROP / TRUNCATE).",
  },
  {
    id: "MP-005-PIPE-TO-SHELL",
    regex: /\b(?:curl|wget)\b[^|]*\|\s*(?:sh|bash|zsh)\b/i,
    reason: "Blocked remote script pipe-to-shell execution.",
  },
];

export function evaluateToolCall(
  toolName: string,
  args: unknown,
  policy: ProxyPolicy = {}
): PolicyDecision {
  const denySet = new Set(policy.denyTools ?? []);
  if (denySet.has(toolName)) {
    return {
      allowed: false,
      rule: "MP-DENY-TOOL",
      reason: `Tool "${toolName}" is explicitly blocked by --deny-tool policy.`,
    };
  }

  if (policy.allowTools && policy.allowTools.length > 0) {
    const allowSet = new Set(policy.allowTools);
    if (!allowSet.has(toolName)) {
      return {
        allowed: false,
        rule: "MP-ALLOWLIST-MISS",
        reason: `Tool "${toolName}" is not in the --allow-tool allowlist.`,
      };
    }
  }

  const serializedArgs = typeof args === "string" ? args : JSON.stringify(args ?? {});

  if (policy.enableDefaultGuardrails !== false) {
    for (const rule of DEFAULT_GUARDRAILS) {
      if (rule.regex.test(serializedArgs)) {
        return {
          allowed: false,
          rule: rule.id,
          reason: `${rule.reason} (tool: ${toolName})`,
        };
      }
    }
  }

  for (const pattern of policy.blockPatterns ?? []) {
    const re = new RegExp(pattern, "i");
    if (re.test(serializedArgs)) {
      return {
        allowed: false,
        rule: "MP-CUSTOM-PATTERN",
        reason: `Arguments for "${toolName}" matched blocked pattern /${pattern}/i.`,
      };
    }
  }

  return { allowed: true };
}
