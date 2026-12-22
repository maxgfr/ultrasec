# Logs, live sites, binaries, MCP

## `logs`: what happened in these log files

```bash
ultrasec logs ./var/log --out .ultrasec-logs
```

Reads nginx or Apache access logs, JSON lines, syslog and auth logs, or plain text. Folders are read one
level deep. It writes its own run (use `dossier`, `verify`, `check` and `render` on it) and
`LOGSTATS.json` (top IPs and paths, statuses, auth failures). Secrets in the evidence are masked.

- A hit is a candidate: your own scanner or a test looks the same. Look at who else that IP is in
  `LOGSTATS.json`.
- A probe or traversal that got a 404 is noise unless one IP tries many. **One that got a 2xx worked:**
  find out what was disclosed.
- `brute-force`: 20 failed logins from one IP in `--window` (60 s), or in 500 lines when the format has
  no usable time. A slow or spread attack stays under it: compare with `authFailures`.
- `credential-compromise` (success after such a burst) and a succeeded probe on a sensitive file are
  never dismissed on a guess. The first may be the real user mistyping.
- `request-burst` counts every line with an IP, so it often doubles a `brute-force`: one incident.
- `log-secret-*`: a live credential on disk. Tell the user to rotate it and clean the log.
- Caps: 200k, 2M or 10M lines by `--budget`, 50 findings per family, 100,000 IPs. Read `truncation`.
- Tell the story per IP in line order, each step cited `[file:line]`.
- `--sigma` writes detection rules for a SIEM. They are generic, not proof of anything in these logs.

## `probe`: headers, cookies and TLS of a live site

```bash
ultrasec probe https://app.example.com --i-own-this
```

Only a host the user named and confirms they may test; `--i-own-this` records their confirmation, not
your guess. Private and local addresses need `--allow-private`. It reads one host, sends no
credentials, does not crawl. `--graphql` sends one introspection query, `--deep` tries a few well-known
paths. Results go to `PROBE.json` and `PROBE.md`, never into the audit: find the cause in the code and
file that.

## `route`: a target that is not source code

`route <file or URL>` names the method and tools for an APK, IPA, native binary, firmware image, packet
capture, browser extension or JAR. It runs nothing. Once unpacked or decompiled, the source tree can be
given to `scan`.

## `import`

`import findings.json --run <run>` adds another AI scanner's export (deepsec format) as open candidates.
Its reasoning is shown as a signal, never a verdict. Exit 1 when nothing could be read.

## `mcp`

`mcp` serves the audit to a client without skills. Read-only unless `--allow-write`, which adds `scan`
and `clean`. HTTP needs `--transport http`, and `--allow-remote` to listen beyond this machine.
