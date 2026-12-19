export interface RedactionResult {
  text: string;
  redactedCount: number;
  matchedRules: string[];
}

interface SecretPattern {
  id: string;
  regex: RegExp;
  replacement: string;
}

const SECRET_PATTERNS: SecretPattern[] = [
  { id: "OPENAI_KEY", regex: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g, replacement: "[REDACTED:OPENAI_KEY]" },
  { id: "ANTHROPIC_KEY", regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g, replacement: "[REDACTED:ANTHROPIC_KEY]" },
  { id: "GITHUB_TOKEN", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, replacement: "[REDACTED:GITHUB_TOKEN]" },
  { id: "AWS_ACCESS_KEY", regex: /\bAKIA[0-9A-Z]{16}\b/g, replacement: "[REDACTED:AWS_ACCESS_KEY]" },
  { id: "NPM_TOKEN", regex: /\bnpm_[A-Za-z0-9]{20,}\b/g, replacement: "[REDACTED:NPM_TOKEN]" },
  { id: "BEARER_TOKEN", regex: /\bBearer\s+[A-Za-z0-9._~+/=-]{20,}\b/gi, replacement: "Bearer [REDACTED:TOKEN]" },
  { id: "PRIVATE_KEY", regex: /-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+ PRIVATE KEY-----/g, replacement: "[REDACTED:PRIVATE_KEY]" },
  { id: "EMAIL", regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, replacement: "[REDACTED:EMAIL]" },
];

export function redactText(input: string): RedactionResult {
  let text = input;
  let redactedCount = 0;
  const matched = new Set<string>();

  for (const p of SECRET_PATTERNS) {
    p.regex.lastIndex = 0;
    text = text.replace(p.regex, () => {
      redactedCount++;
      matched.add(p.id);
      return p.replacement;
    });
  }

  return { text, redactedCount, matchedRules: [...matched] };
}

export function redactValue(value: unknown): { value: unknown; redactedCount: number; matchedRules: string[] } {
  let total = 0;
  const rules = new Set<string>();

  function walk(v: unknown): unknown {
    if (typeof v === "string") {
      const res = redactText(v);
      total += res.redactedCount;
      for (const r of res.matchedRules) rules.add(r);
      return res.text;
    }
    if (Array.isArray(v)) {
      return v.map(walk);
    }
    if (typeof v === "object" && v !== null) {
      const out: Record<string, unknown> = {};
      for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
        out[k] = walk(val);
      }
      return out;
    }
    return v;
  }

  return { value: walk(value), redactedCount: total, matchedRules: [...rules] };
}
