# What the engine lists by itself

**Taint, across files:** request, CLI, env, stdin, DOM, message and model-output sources to sinks for
SQL and NoSQL (CWE-89, 943), commands (78) and arguments (88), code (94), templates (1336), paths and
includes (22, 98), SSRF (918), XXE (611), LDAP and XPath (90, 643), XSS and DOM XSS (79), headers (93),
prototype pollution (1321), deserialization (502), weak crypto (327, 328), redirects (601), C buffers
(120), prompts (1427), regex and algorithm cost (1333, 407), reflection (470), mass assignment (915),
CSV formulas (1236), sessions and cookies (501, 614), error leaks (209). Without a traced source, most
appear only with `scan --sinks`.

**On one line, always:** CORS, cookies, security headers, TLS checks off, debug modes, CSRF guard
switched off; JWT, OAuth and SAML mistakes, weak or hardcoded secrets, password hashing; GitHub
Actions and agent workflows; Kubernetes, IAM, Docker and compose exposure; credentials in URIs; and
seven weakness classes per framework (non-constant-time secret compare, CSV cells, first
`X-Forwarded-For` hop, unbounded public queries, missing headers, chunked session logout, truthy env
flags).

About 15 languages, deepest for JavaScript and TypeScript, Python, PHP, Java, Go and Ruby. Notebooks
are scanned as Python and cited at the raw line; `eval` in a notebook is worth a look first.

## Reading a candidate

- It means a source and a sink connect in the graph. A recognised sanitizer lowers confidence and is
  noted, never dismisses. A query or response whose interpreted text is a constant is not listed.
- `unresolved-receiver`: the engine could not tell which `exec` or `run` it is, so it says medium.
- `argv` (CWE-88): an argument array stops shell injection, not an option such as `--upload-pack=` or
  `-oProxyCommand=`. Ask whether the value can start with `-`.
- `algodos`: only a maximum length helps. A type schema does not.
- `llm` works both ways: untrusted text into a prompt, and model output into a command, a query or a
  file.
- The severity is the usual one for the class. Rate it for this app.

## What it cannot list

Anything that is an absence or a rule of the business: ownership and role checks, state machines,
prices, races, session life, `postMessage` without an origin check, file-upload rules, reset flows,
GraphQL field access. [hunting.md](hunting.md) says how to look, `guards` and `coverage` show where
nobody did.

Measured on OWASP Benchmark v1.2 (engine 1.44), the engine alone finds 88 to 100 % of the planted cases per class, and flags
most of the safe twins too: that is what the reading step is for.
