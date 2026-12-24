# Commands: what `--help` does not say

`ultrasec <command> --help` prints one command's flags. `--json`, `--quiet`, `--report <file>` and
`--no-journal` work everywhere. A flag the command does not take exits 2 before
anything runs (`clean` takes `--run`, not `--out`).

## The run folder

| where | what |
|---|---|
| `<run>/` | `REPORT.md` or `.html`, `findings.json`, `manifest.json`, `CONTEXT.md`, `NARRATIVE.json`, `DOSSIER.md` (one line per candidate, capped at 200), the `*.todo.json` worklists, `council/` |
| `<run>/.work/` | `graph.json`, `cache/`, `orchestration/`, `PACK-SUGGESTIONS.json`, `JOURNAL.md` (every command run here, its headline result and exit code) |

`clean` keeps `REPORT.*`, `findings.json`, `manifest.json`, `CONTEXT.md` and `NARRATIVE.json`; copy out
`IMPLEMENT.md`, `ultrasec-variants.yaml` or an SBOM first. `audit` cleans too, without `--keep-work`. A
file ultrasec did not write is never removed. The run folder cannot be the audited repo itself, nor
a folder holding files of that kind that are not a run's (exit 2): give it its own.

## Scanning

- **Again on the same folder:** `--merge` keeps verdicts and findings outside the new scope (`audit`
  merges by default, `--fresh` starts over). `--resume` reuses unchanged extraction and, for scanners
  whose output depends only on the files, their last result (marked `cached`).
- **A part of the repo:** `--scope`, `--include`, `--exclude`. External scanners are off in a scoped or
  `--diff` scan unless you pass `--tools auto`. `--diff <ref>` adds the files that depend on the change,
  two hops deep.
- **Scanners:** `--tools a,b` picks them; `--require-tools a,b` makes the scan exit 1 (and the report a
  DRAFT) if one did not complete. `--offline` makes no network request: no feeds, no grammar
  download, and no scanner that needs one (`semgrep` and `opengrep` included). `--docker` runs them from images.
- **Secrets:** gitleaks reads the files a commit would contain, not the history. A deleted credential
  is found only with `--secrets-history`; without it `toolStatus` says so.
- **More recall:** `--sinks` lists dangerous calls with no traced source. `--log-hygiene` adds logging
  checks. **Less noise:** `--no-env-sources`, `--strict-scope`, `--gitignore`. Test files are not
  entry points without `--include-tests`.
- **Skipped always:** `.git`, `node_modules`, `vendor`, `dist`, `build`, `target`, `.next`, `.venv` and
  similar (`--include-vendored` brings them back), files above 1.5 MB (the source files among
  them are named in the output and the report). Results that external scanners
  report there are pruned and counted.
- **Budgets** (`--budget`): `quick` depth 3, 200 candidates; `standard` 6, 1000; `thorough` 8, 5000. A
  scanner is killed after 300 s; four run at once (`--tool-concurrency`).

## Reading

- `paths` lists chains only. A dangerous call with no traced source is in `DOSSIER.md`, not here, and
  `paths --kind X` says how many it left out. `--severity high` hides critical: use `--min-severity`.
- `--surface`: `code` (what the user wrote), `supply` (secrets, CI, IaC), `deps` (advisories).
  `verify`, `revalidate` and `orchestrate` default to `code+supply`.
- `dossier` prints the whole function at both ends, the callers, the route, and the auth, rate-limit and
  sanitizer markers nearby. "None found" means no known pattern, not proof. Ids may be shortened.

## Gates

- `check` fails on a citation that does not resolve. `--semantic` also fails on an undecided high or
  critical candidate outside dependencies, or a `CONTEXT.md` sentence the code contradicts. It reports,
  without failing: dismissals with no ground, confirmed findings with no exploit path, needs-human with
  no missing fact, open advisories, failed scanners. It writes nothing.
- A report is a DRAFT for the same undecided candidates, an unresolved citation, or an incomplete
  `--require-tools`. `render` still exits 0; `--strict` exits 1.
- Priorities: confirmed critical P0; confirmed high P1, P0 if known exploited or a live secret; medium
  P2; the rest P3. A needs-human high or critical is P1.

## Environment

| variable | effect |
|---|---|
| `ULTRASEC_CACHE_DIR` | feed cache (default `~/.cache/ultrasec`, 24 h) |
| `ULTRASEC_MD=1` | also write each worklist as Markdown, like `--md` |
| `ULTRASEC_PACKAGE_CHECKER_PINNED=1` | use the bundled package-checker, not the latest |
| `CODEINDEX_GRAMMARS_DIR`, `CODEINDEX_GRAMMARS_URL` | grammar cache folder, or a mirror |
| `CODEINDEX_NO_GRAMMARS_PULL=1` | no download: the scan uses regex extraction |
