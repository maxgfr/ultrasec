// Zero-dep secret/PII detection + redaction for raw log text. Self-contained on
// purpose (no imports from tools/ — that half targets source-code scanners with
// a different trust model) so it can be reused unmodified by a later
// static-hygiene task. This task uses `redact()` for evidence sanitization only;
// turning a hit into its own leak Finding is a follow-up.

export interface SecretPattern {
  kind: string;
  re: RegExp;
}

// Every pattern carries the `g` flag: `String.replace` resets a global regex's
// `lastIndex` to 0 before it runs (per spec), so sharing these RegExp objects
// across many `redact()` calls is safe — no cross-call state leaks.
export const SECRET_PATTERNS: SecretPattern[] = [
  { kind: "aws-access-key", re: /AKIA[0-9A-Z]{16}/g },
  // To the end marker, or to the end of the line when the log cut it off.
  { kind: "private-key", re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY-----|[^"]*)/g },
  { kind: "jwt", re: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}/g },
  { kind: "query-secret", re: /[?&](?:password|passwd|pwd|secret|api[_-]?key|token|access[_-]?token)=[^&\s"]+/gi },
  // A header as text: the scheme goes with the credential, whatever it is.
  {
    kind: "auth-header",
    re: /\b(?:Proxy-)?Authorization:\s*(?!(?:failed|failure|denied|granted|required|missing|invalid|expired|error|success|none|null|ok)\b)(?:[A-Za-z][\w-]*\s+)?[^\s"',;]+/gi,
  },
  { kind: "auth-header", re: /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi },
  { kind: "cookie", re: /\b(?:Set-)?Cookie:\s*[^\s"][^"\r\n]*/gi },
  { kind: "url-credentials", re: /\b[a-z][a-z0-9+.-]{0,30}:\/\/[^\s:@/"]*:[^\s@/"]+@/gi },
  { kind: "slack-token", re: /xox[baprs]-[0-9A-Za-z-]{10,}/g },
  { kind: "google-api-key", re: /AIza[0-9A-Za-z_-]{35}/g },
  { kind: "github-token", re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})/g },
  { kind: "stripe-key", re: /\b[sr]k_(?:live|test)_[A-Za-z0-9]{10,}/g },
];

// ── A field whose NAME says it holds a secret ───────────────────────────────
// Structured logs carry credentials with no recognisable shape at all:
// `{"password":"hunter2"}`, `password=hunter2`. The name is the only signal, so
// the value goes, whatever it looks like. Reached after the shapes above, which
// name the kind better.
const SECRET_NAME =
  "[\\w.-]*(?:(?:passw(?:or)?d|passphrase|secret|credential)s?|(?:api|access|private|secret|signing|encryption)[_-]?key)|(?:[\\w.-]*[_.-])?pwd|(?:[\\w.-]*[_.-])?pass|[\\w.-]*token|[\\w.-]*(?:authorization|cookies?)|(?:[\\w.-]*[_.-])?session[_-]?id|x-auth[\\w-]*";

/** What a JSON value can be besides a string. A line cut at the length cap may leave any of them open. */
const JSON_OTHER = String.raw`\[[^\]]*(?:\]|$)|\{[^}]*(?:\}|$)|[^\s,}\]"'\\]+`;
/** `"name": value`. */
const JSON_FIELD = new RegExp(String.raw`(["'])(${SECRET_NAME})\1(\s*:\s*)("(?:[^"\\]|\\.)*(?:"|\\?$)|'[^']*(?:'|$)|${JSON_OTHER})`, "gi");
/** The same inside a JSON string: `{"body":"{\"name\":\"value\"}"}`. */
const ESCAPED_JSON_FIELD = new RegExp(String.raw`(\\+")(${SECRET_NAME})\1(\s*:\s*)(\\+".*?(?:\\+"|$)|${JSON_OTHER})`, "gi");
/** `name=value` (logfmt, form bodies, key-value messages). */
const ASSIGNED_FIELD = new RegExp(`(?<![\\w.-])(${SECRET_NAME})(\\s?=\\s?)("[^"]*(?:"|$)|'[^']*(?:'|$)|[^\\s"'&;,)}\\]]+)`, "gi");
/** `name: value` in a message. Prose uses the same punctuation, so the value has to be one word that is not an outcome. */
const NAMED_IN_TEXT = new RegExp(`(?<![\\w.-])(${SECRET_NAME})(\\s?:\\s?)("[^"]+(?:"|$)|'[^']+(?:'|$)|[^\\s"'&;,)}\\]{[]+)`, "gi");

/** Every name above has one of these in it. Most lines have none, and need no look at their fields. */
const MAY_NAME_A_SECRET = /pass|pwd|secret|credential|key|token|authorization|cookie|session|x-auth/i;

/** Words that follow a credential's name without being one: nothing to mask, nothing leaked. */
const NOT_A_SECRET =
  /^["'\\]*(?:|null|nil|none|undefined|true|false|yes|no|empty|unset|missing|required|optional|expired|invalid|valid|incorrect|wrong|rejected|refused|denied|failed|failure|error|accepted|ok|changed|updated|reset|created|deleted|revoked|not|is|for|from|n\/a|-|\*+|x{3,}|\[?(?:redacted|masked|filtered|hidden|removed)\]?)["'\\]*$/i;

function isNotSecret(name: string, value: string): boolean {
  // `PWD=/home/me` is the working directory of a sudo or process line.
  if (/^pwd$/i.test(name) && /^["'\\]*(?:~|\/[\w.-]*(?:\/|["'\\]*$))/.test(value)) return true;
  // Already masked, here or by the application.
  return NOT_A_SECRET.test(value) || value.includes("‹REDACTED:") || /^["'\\]*[*•…]/.test(value);
}

/** The kind reported for a named field, so a cookie is not announced as a password. */
function fieldKind(name: string): string {
  if (/authorization|x-auth/i.test(name)) return "auth-header";
  if (/cookie|session/i.test(name)) return "cookie";
  if (/token/i.test(name)) return "token";
  return /pass|pwd/i.test(name) ? "password" : "secret";
}

export const PII_PATTERNS: SecretPattern[] = [
  { kind: "email", re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g },
  // Credit-card CANDIDATE — gated by luhn() below (reject non-Luhn) so a plain
  // 13-16 digit run (an order id, a phone number) isn't flagged as a card.
  { kind: "credit-card", re: /\b(?:\d[ -]?){13,16}\b/g },
];

/** Luhn checksum over a digit string (non-digits already stripped by the caller). */
export function luhn(digits: string): boolean {
  const clean = digits.replace(/\D/g, "");
  if (clean.length < 13 || clean.length > 19) return false;
  let sum = 0;
  let double = false;
  for (let i = clean.length - 1; i >= 0; i--) {
    let n = Number(clean[i]);
    if (double) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    double = !double;
  }
  return sum % 10 === 0;
}

export interface RedactResult {
  redacted: string;
  hits: { kind: string }[];
}

// Cap on embedded raw/redacted evidence text kept in a finding's message —
// shared between the log analyzer (`analyze.ts`) and the static
// logging-hygiene pass (`hygiene.ts`) so a single line's evidence text has
// one truncation policy across the whole logs/ subsystem, not two that can
// drift apart.
export const EVIDENCE_MAX = 200;

/** Truncate `s` to `EVIDENCE_MAX` characters for embedding in a finding's
 *  message — never returns a longer string, no-ops on shorter ones. */
export function truncateEvidence(s: string): string {
  return s.length > EVIDENCE_MAX ? s.slice(0, EVIDENCE_MAX) : s;
}

/**
 * Replace every secret/PII match with `‹REDACTED:<kind>›`. Idempotent (running
 * it again on its own output finds nothing new — the placeholder text matches
 * none of the patterns) and never returns the matched value anywhere, including
 * in `hits` (kind only).
 *
 * `source: true` is for a line of CODE: only the shapes and PII count, since
 * `log({ password: pwd })` names a variable where a log line has the value.
 */
export function redact(line: string, opts: { source?: boolean } = {}): RedactResult {
  const hits: { kind: string }[] = [];
  let redacted = line;

  for (const p of SECRET_PATTERNS) {
    redacted = redacted.replace(p.re, () => {
      hits.push({ kind: p.kind });
      return `‹REDACTED:${p.kind}›`;
    });
  }
  const mask = (match: string, before: string, name: string, value: string, quote = ""): string => {
    const kind = fieldKind(name);
    // `max_token=100` counts something; `password=1234` does not.
    if (isNotSecret(name, value) || (kind !== "password" && /^\d{1,5}$/.test(value))) return match;
    hits.push({ kind });
    return `${before}${quote}‹REDACTED:${kind}›${quote}`;
  };
  const maskJson = (m: string, q: string, name: string, sep: string, value: string): string => mask(m, `${q}${name}${q}${sep}`, name, value, q);
  const maskPlain = (m: string, name: string, sep: string, value: string): string => mask(m, `${name}${sep}`, name, value);
  if (!opts.source && MAY_NAME_A_SECRET.test(redacted)) {
    redacted = redacted
      .replace(JSON_FIELD, maskJson)
      .replace(ESCAPED_JSON_FIELD, maskJson)
      .replace(ASSIGNED_FIELD, maskPlain)
      .replace(NAMED_IN_TEXT, maskPlain);
  }
  for (const p of PII_PATTERNS) {
    if (p.kind === "email" && !redacted.includes("@")) continue;
    if (p.kind === "credit-card") {
      redacted = redacted.replace(p.re, (m) => {
        if (!luhn(m)) return m; // not a valid card number — leave it alone
        hits.push({ kind: p.kind });
        return `‹REDACTED:${p.kind}›`;
      });
      continue;
    }
    redacted = redacted.replace(p.re, () => {
      hits.push({ kind: p.kind });
      return `‹REDACTED:${p.kind}›`;
    });
  }

  return { redacted, hits };
}
