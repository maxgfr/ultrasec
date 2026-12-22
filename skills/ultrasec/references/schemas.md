# Files you read and files you write

A worklist is JSON, one row per line. Empty answer fields are left out: add them. Fill the file in
place or write a new one. `--apply` takes a file, a comma list, a directory, or `-` for stdin. From a
directory each stage reads only its own names, sorted: `*verdict*.json`, `*triage*.json`,
`*guard*.json`, `*throttle*.json`, `*assumption*.json`, `*investigat*.json` or `*discover*.json`,
`*revalidat*.json`, `*variant*.json`, `*council*.json` or `*decision*.json`.

A row with a missing `id` or an unknown value is refused and listed, the others apply, and `--strict`
exits 1. No usable row, or no id known to the run: exit 2, nothing applied. Every `file` and `line`
is checked; `line` is 1-based, `0` is the whole file.

| field | values |
|---|---|
| `severity` | `critical` · `high` · `medium` · `low` · `info` |
| `confidence` | `high` · `medium` · `low` |
| `category` | `taint` · `sast` · `dep` · `secret` · `config` · `authz` · `crypto` · `logs` · `privacy` · `other` |
| `status` | `open` · `confirmed` · `needs-human` · `dismissed` |

`category` says how a finding was surfaced. A class name (`xss`, `ssrf`, `idor`, `dos`…) is accepted
and folded onto the list, with a notice. Business logic, races and feature abuse are `other`.

## verify: `verdicts.json`

```json
[ { "id": "7e51071c4783", "verdict": "supported",
    "note": "req.query.id concatenated at service.js:5, reaches conn.query() unparameterized.",
    "exploitPath": "GET /user?id=1%20OR%201=1 · unauthenticated → returns every row of `users`" },
  { "id": "8104ef108b3e", "verdict": "refuted", "brocard": "outside-usage",
    "note": "FP-9: scratch/ is gitignored developer debris, in no shipped artifact." } ]
```

`verdict`: `supported` · `partial` · `unsupported` · `refuted`. Optional: `note`, `exploitPath` (on
supported), `brocard` (on refuted), `severity` (on supported, lower only). Effects and grounds:
[adjudication.md](adjudication.md). In the worklist, `claim` is a summary (`dossier` has the rest),
`proposed` a noise class the engine suggests, never a verdict, and `priorVerdict` an earlier ruling.

## triage: `TRIAGE.json`

```json
[ { "id": "409b0c792964", "verdict": "keep" }, { "id": "8104ef108b3e", "verdict": "noise" } ]
```

## guards: `GUARDS.json`, `THROTTLE.json`

```json
[ { "id": "2767aa999f18", "verdict": "unguarded",
    "note": "No session check, no middleware; POST writes to storage with a public ACL." } ]
```

Auth: `guarded` · `unguarded` · `intentionally-public` · `not-a-handler`. Throttle: `throttled` ·
`unthrottled` · `not-abusable` · `not-a-handler`. `unguarded` files a cited `authz` finding
(CWE-306); `unthrottled` files CWE-307 and CWE-204 on a handler that authenticates (`loginShape`),
CWE-770 elsewhere. `scope` says how far the search went: `symbol`, `approx` (up to the next symbol),
`file`. The matrix is rebuilt from the code, so a stale row is refused.

## investigate: `INVESTIGATE.json`

```json
[ { "title": "IDOR: any authenticated user can read another user's invoice",
    "category": "authz", "severity": "high", "cwe": "CWE-639",
    "message": "GET /invoice/:id loads by id with no ownership check; session user is never compared to invoice.ownerId.",
    "file": "src/invoice.js", "line": 42,
    "path": [ { "file": "src/routes.js", "line": 88, "why": "route: requireAuth only, no ownership guard" },
              { "file": "src/invoice.js", "line": 42, "why": "findById(req.params.id) returns any user's row" } ] } ]
```

An accepted row becomes an `open` finding of tool `ultrasec-ai`, to be decided with `verify`. To answer
weakness-class hunts too, send an object:

```json
{ "discoveries": [ { "…": "a Discovery as above", "hunt": "hunt:csv-formula-injection:koa" } ],
  "idioms": [ { "hunt": "hunt:csv-formula-injection:koa", "class": "csv-formula-injection",
                "framework": "koa", "kind": "unsafe", "pattern": "ctx.body = rows.join(\"\\n\")",
                "regex": "optional, must compile", "file": "src/export.js", "line": 12, "note": "why" } ],
  "hunted": [ "hunt:csv-formula-injection:koa" ] }
```

`kind` is `unsafe` or `guard`. Idioms go to `.work/PACK-SUGGESTIONS.json` as proposals for a
maintainer, never applied.

## assumptions: `ASSUMPTIONS.json`

An array of:

```json
{ "at": "src/orders.js:42",
  "guarantees": [
    { "claim": "returns only orders whose tenantId matches the session", "file": "src/orders.js", "line": 47 }
  ],
  "assumptions": [
    { "claim": "the caller has already checked the user owns :orderId", "enforcedAt": "nothing-found" },
    { "claim": "`id` is a positive integer", "enforcedAt": "src/routes.js:31" }
  ],
  "calls": [
    { "callee": "db.findOrder", "expectedBehavior": "no implicit tenant scoping — the filter must be passed" }
  ],
  "openQuestions": ["is `req.session.tenantId` set for API-token requests, or only for cookie sessions?"] }
```

`at` is `<file>:<line>` of a listed symbol, or the file when it lists none.

## revalidate: `REVALIDATE.json`

```json
[ { "id": "7e51071c4783", "verdict": "fixed", "fixedIn": "9f8e7d6",
    "note": "conn.query(sql) replaced by conn.query(text, params) in 9f8e7d6; the concatenation at service.js:5 is gone." } ]
```

`verdict`: `still-valid` · `fixed` · `false-positive` · `uncertain`. Never quote the line of a secret
in `note`.

## variants: `VARIANTS.json`

Fill each seed of `VARIANTS.todo.json`: `rootCause`, `patterns[]` (`{pattern, matched, note}`, failed
ones included), `variants[]` (rows shaped as for investigate), `regressionRule` (Semgrep YAML).

## narrative: `NARRATIVE.json`

```json
{
  "executiveSummary": "Two confirmed injection flaws in a public API: untrusted query values reach a raw SQL statement and a shell command across files, both exploitable unauthenticated.",
  "positivePatterns": "Session handling is solid — tokens are rotated on privilege change and cookies carry HttpOnly/Secure/SameSite=Lax. Every write path outside these two goes through the parameterizing query builder.",
  "remediations": [
    { "id": "7e51071c4783", "fix": "Bind the id: conn.query('SELECT * FROM users WHERE id = ?', [id]).",
      "patch": "- const sql = \"SELECT * FROM users WHERE id = \" + id;\n+ return runQuery(\"SELECT * FROM users WHERE id = ?\", [id]);",
      "owner": "@platform", "effort": "S" }
  ],
  "attackChains": [
    { "title": "Unauthenticated read of any user record", "findingIds": ["7e51071c4783"],
      "narrative": "No auth on /user, so the SQLi is reachable pre-authentication; the same DB user has read access to every table." }
  ],
  "rootCauses": [
    { "cause": "String-built queries and commands in the data layer", "findingIds": ["7e51071c4783", "22fb96504e71"],
      "note": "Both flow from handlers that pass raw request values into a helper that concatenates." }
  ],
  "hardeningNotes": [
    "Add a CSP to the report route — defense in depth; the current JSON content type already blocks the reflected-XSS variants."
  ]
}
```

`effort`: `S` (an hour), `M` (a day), `L` (a design change), or leave it out.

## `findings.json`

```json
{
  "id": "7e51071c4783",
  "category": "taint",
  "cwe": "CWE-89",
  "title": "SQL injection: untrusted input reaches query()",
  "severity": "high",
  "confidence": "low",
  "source": { "file": "src/routes.js", "line": 12, "kind": "http" },
  "sink":   { "file": "src/db.js", "line": 7, "symbol": "runQuery", "kind": "sql" },
  "path": [
    { "file": "src/routes.js", "line": 12, "why": "untrusted input (http): req.query" },
    { "file": "src/routes.js", "line": 13, "why": "calls lookupUser()" },
    { "file": "src/service.js", "line": 6, "symbol": "lookupUser", "why": "calls runQuery()" },
    { "file": "src/db.js", "line": 7, "symbol": "runQuery", "why": "sql sink: query()" }
  ],
  "message": "Cross-file candidate: http input at src/routes.js:12 may reach the sql sink query() at src/db.js:7 through 3 hop(s).",
  "tool": "ultrasec",
  "sources": ["ultrasec", "semgrep"],
  "references": ["https://cwe.mitre.org/data/definitions/89.html"],
  "risk": 48,
  "verdict": "supported",
  "exploitPath": "GET /user?id=1%20OR%201=1 · unauthenticated → returns every row of `users`",
  "status": "confirmed"
}
```

Other fields: `sources[]` (every tool that reported it) · `locations[]` (each instance of a merged
advisory) · `cve`, `pkg`, `version`, `epss`, `kev`, `risk` · `verified` (a secret confirmed live: an
incident, not a finding) · `reachability` (`runtime` · `toolchain` · `unproven`: evidence, not a
verdict) · `versionSource` (`declared-range`: the version is the floor of a range, not an install) ·
`noise` (a class it was demoted under, never dismissed) · `atCommit` (found in git history) ·
`fixedIn` · `demonstratedSeverity` · `provenance` (with `--blame`) · `priorAnalysis`.

On a taint candidate, `sourceScope` is `symbol` (same function), `module` (file level) or `file`
(another function of the same file: co-location only). `dataflow` is `linked`, `unlinked` (the value
is not mentioned again) or absent (undecidable, which is not "no").

## `manifest.json`

| field | meaning |
|---|---|
| `extraction.ast` | `false`: regex extraction, far fewer cross-file flows |
| `truncation` | above 0: a cap was hit |
| `toolStatus[]` | `ran`, `empty` (completed, nothing found), `skipped`, `failed` with a `note`. `degraded` says what a completed scanner did not cover. Only `ran` and `empty` count as checked |
| `scannerPolicy` | outcome of `--require-tools` |
| `scopes[]` | every scope or diff that fed this run |
| `frameworks[]`, `weaknessClasses[]` | the class by framework matrix; `not-covered` or `degraded` cells become `investigate` hunts |
| `resolutionGaps[]` | file types whose imports were not followed |
| `downgraded[]` | findings lowered to info by class (encrypted files, test-only paths, vendored files…), with counts |
| `passes` | which optional passes ran; absent means unknown |

`map --out` writes `attack-surface.json` (`suggestedTargets[]`, `covered` once scanned).

## council

`COUNCIL.todo.json` holds `candidates[]` (claims grouped by location; `corroboration` is a reading
order, `flags` what to doubt first), `corroborations[]` (already in the run) and `contested[]` (from
the devil's advocate: reopen those with `verify`, they are never applied). You write:

```json
[ { "id": "C-3b9e1f0a2c", "decision": "accept",
    "reason": "Reproduced: GET /invoice/2 as user 1 returns user 2's invoice." },
  { "id": "C-0d4e8a7b11", "decision": "reject",
    "reason": "MASK_9f3a… is the orchestrator's own masking placeholder, not the deployed value." } ]
```

`reject` needs a reason. `accept` may override `title`, `category`, `severity`, `cwe`, `message`,
`file`, `line`.

### Council reviewer config

`--reviewer-config <file.json>`, or `$XDG_CONFIG_HOME/ultrasec/council.json` (default
`~/.config/ultrasec/council.json`). Never a file from the audited repo: an entry names a command to
run. An unknown key, placeholder or bad regex exits 2.

```json
{ "reviewers": {
    "my-agent": {
      "bin": "my-agent",
      "args": ["review", "--read-only", "--cwd", "{dir}", ["--model", "{model}"],
               "--prompt-file", "{briefPath}", "--output-last-message", "{outFile}"],
      "events": "none",
      "readOnly": "--read-only: the CLI's sandbox refuses writes",
      "env": { "MY_AGENT_THEME": "plain" },
      "quotaPatterns": ["daily allowance used"],
      "creditPatterns": ["wallet empty"] },
    "my-gateway": {
      "extends": "kilo",
      "modelPrefix": "gateway/" } },
  "placeholderPatterns": ["@@[A-Z0-9]{6,}@@"] }
```

- `args` must pass the brief. An element or group whose placeholder has no value is dropped.
  Placeholders: `{message}` (points at the brief), `{brief}`, `{briefPath}`, `{dir}` (the snapshot),
  `{model}`, `{title}`, `{maxTurns}`, `{session}`, `{outFile}`.
- `resumeArgs`: argv to resume `{session}` for one closing turn.
- `events`: `jsonl-steps` · `jsonl` · `text` (stdout is the report) · `none` (read `{outFile}`).
  `finalTextFrom`: `events-text` · `stdout` · `file`.
- `sessionIdPath`, `usagePaths`, `eventPaths`: dotted paths into an event.
- `readOnly`: required, how this CLI is kept from writing.
- `env`, `envPassthrough`: each weakens the emptied environment. Never put a credential in `env`.
- `quotaPatterns`, `creditPatterns`, `transientPatterns` (regexes), `modelPrefix`, `extends` (a preset).
