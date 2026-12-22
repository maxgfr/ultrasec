# Stages

Each stage emits a worklist (`<STAGE>.todo.json`), you fill it, `--apply` folds it back. All are
optional except deciding the code candidates. Shapes: [schemas.md](schemas.md).

## context

`context` writes `CONTEXT.scaffold.json` (frameworks, entry points, auth middleware, sanitizers) and
prints an outline. It is pattern matching: a list of where to look. `entryPoints` is capped, the CLI
prints how many of how many. You write `<run>/CONTEXT.md`, two screens at most:

- what the app is, who uses it, a comparable known application to calibrate severity against;
- who is trusted with what, and how identity and authorization are enforced (name the file). When the
  intended model is not written anywhere, infer it and say so;
- bypass modes: debug flags, seed accounts, support backdoors;
- where data goes after the main store (caches, search index, exports, logs): each copy needs the
  same authorization;
- what the framework already escapes or parameterizes, with its raw escape hatches;
- deployment facts the source cannot show (proxy, network policy), as open questions.

Per trust boundary, name the threats you will hunt and those the owner accepted (STRIDE; LINDDUN when
the app holds personal data).

Lines the engine reads: `Exposure: internet-facing|internal|build-time` and
`Criticality: crown-jewel|standard|peripheral` feed the risk score. `Auth markers: name, a.b`
and `Throttle markers: name` teach `guards` the project's own helpers.

`check` compares sentences such as "no `dangerouslySetInnerHTML`" with the code, and `--semantic`
fails while they disagree. On a real audit one such sentence was wrong eight times and hid a whole
class.

## assumptions

Before hunting: per unit, what it guarantees (with the line that does) and what it relies on without
a check. A guarantee without a line is an assumption. Write `enforcedAt: "nothing-found"` when you
looked and found no enforcement. No severity at this point. `--apply` writes `ASSUMPTIONS.md` and
hands the leads to the next `investigate`.

## triage

A glance at low, medium and info candidates, no code: `noise` or `keep`. `noise` on a high or critical
one is ignored. If deciding needs the code, keep it.

## guards

One row per handler that reads request data with no auth marker in scope. A marker is a candidate, not
proof: check that it covers authorization, on this branch, before the object is loaded. A missing
marker is not proof either: middleware or a proxy may guard it. `--lens throttle` does the same for
rate limits and flags the handlers that authenticate. No marker anywhere in the tree is **one** fact
about the architecture, not one finding per handler.

## investigate

`investigate` splits the attack surface into regions and takes back your `Discovery[]`. Citations are
checked first, a bad one is rejected. A discovery on a known finding's location joins its `sources`.
Rank regions yourself: what holds credentials or money, what is exposed without login.

`--lens` asks a different question of the same regions. Use one because the boundary exists in the
code: `access-control` (or `idor`) · `authn` · `crypto` · `privacy` · `browser` · `messaging` · `dos` ·
`lifecycle` · `ai` · `native` · `local-ipc` · `release` · `cloud` · `sharp-edges`. Method:
[hunting.md](hunting.md), and [supply-chain.md](supply-chain.md) for `release`.

Items whose region is `hunt:<class>:<framework>` are weakness classes no rule covers for that
framework. Answer with discoveries, the `idioms` you recognised (unsafe calls and guards), and the id
in `hunted` even when nothing was found.

## verify

The worklist holds open candidates, dependency advisories excluded (`--surface all` adds them).
Findings already ruled `needs-human` are withheld until `--all`. Applying a different verdict to a
decided finding is reported, and fails under `--strict` without `--re-verdict`.

## revalidate

After `verify --apply` (before it, the list is empty): git facts for each confirmed or needs-human
finding. `fixed` means the bug is gone, not that the line changed: a moved line, a reformat or a fix on
one route out of two is `still-valid`. In a shallow clone or without `--blame` provenance the facts are
missing, which is not evidence of a fix. A `false-positive` on high or critical goes to a human.

A verdict carried from an earlier run is not a fresh look: say so. Changed code reopens the finding.

## variants

For each confirmed finding, look for the same root cause elsewhere. State why it happened, not what:
"every helper in `db/` concatenates, because the wrapper takes no parameters". Write a pattern that
hits the known case first (zero hits means you misread the bug), then widen one element at a time and
stop when over half the hits are wrong. Keep the failed patterns in `patterns[]`. A `regressionRule`
(Semgrep) goes to `ultrasec-variants.yaml`. Neighbours the engine lists are places to look.

## coverage

What was and was not examined, against a standard (`--standard`) and per weakness class. Prints
counts; `--full` the matrix. It is in the report already. V1 (threat model) is never lit by a finding:
answer it in the narrative.

## narrative and render

`NARRATIVE.json` feeds the report: `executiveSummary`, `remediations` (`fix`, `patch`, `effort` S/M/L),
`attackChains`, `rootCauses`, `positivePatterns`, `hardeningNotes`. Sections citing an id that is
unknown or not confirmed are dropped without a word in the report, so check the ids. The gate does not
check that a fix matches its problem: you do.

Low problems often combine: read the low and undecided pile together before writing, and report a
chain at the severity of its outcome. A missing second layer behind a working one is a hardening note,
not a finding.

`render` writes one report. A DRAFT exits 0 and carries a banner (`--strict` exits 1).

## implement

`implement --md` writes `IMPLEMENT.md`, a fix plan grouped by root cause, one line per vulnerable
package. It changes no status. A fix is done when the recorded `exploitPath` no longer works, tested
with that same payload. Traps worth stating in a fix: identifiers and `ORDER BY` cannot be bound; an
argv array does not stop an argument that starts with `-` (add `--`); check a path after resolving
symlinks; validate the resolved IP and each redirect, not the URL text; fix every route to the same
state change.
