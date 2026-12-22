# Big repos, CI, subagents, other models

## A repo too big to scan whole

1. `map --repo . --out <run>`: entry points, sinks and ranked targets, fast, no scanners. Sink density
   is only a proxy: move up what holds credentials, money or personal data, what is reachable without
   login, what changed a lot lately, what nobody owns.
2. Per target: `scan --repo . --scope <dir> --merge --resume --out <run>`, then decide its candidates.
3. `map` again marks what is covered. State the stopping bar and the scopes left out: they are a result.

A workspace boundary is often a trust boundary, and a bug in a shared package is every consumer's bug.

## CI, on a change

```bash
ultrasec scan  --repo . --diff origin/main --merge --resume --out .ultrasec --offline
ultrasec check --run .ultrasec --min-severity high
```

Cache `~/.cache/ultrasec` and the grammars, or the job runs on regex extraction. A diff scan never sees
a bug in code nobody touched: keep a periodic full pass.

## Subagents

`orchestrate --run <run> --phase adjudicate|verify|revalidate|investigate` writes the prompts from the
current worklist: families kept whole, at most 12 agents, plus the contracts
(`.work/orchestration/agents/<role>.md`) and one `<phase>.workflow.mjs`. Dispatch those rather than your
own prompt: their answer format is the one `--apply` reads. Without subagents, `--eco` writes a
sequential `RUNBOOK.md`; the result is the same. Run it again when a worklist changes.

Subagents return text. You merge near-duplicates, then apply. When two of them disagree on a finding,
keep the least harsh verdict: a refutation must be positive, and disagreement on a serious finding is a
reason to leave it to a human.

In a thorough audit, after a hunting round, ask one fresh agent for **gaps, not findings**: entry
points nobody read, sibling routes or methods that reach the same state change, areas skipped without
a reason. Stop when it accepts none. A quick or scoped run is presented as partial.

## Other models: `council`

Reviewers from other model families read a snapshot of HEAD through their own CLIs. Without `--models`
it prints the plan and calls nothing. With it, code leaves the machine: ask first.

```bash
ultrasec council --run <run>                                 # who is installed
ultrasec council --run <run> --models "<reviewer>:<model>,…" # blind review
ultrasec council --run <run> --apply decisions.json          # after you checked each candidate
ultrasec council --run <run> --phase devil --models "…"      # attack the confirmed findings
```

- Reviewers do not see your findings in the blind phase. They run read-only, on tracked files only, with
  an emptied environment. A run cut by time, `--max-cost` or quota is resumed for one closing turn, or
  handed to `--fallback`; `--resume <reviewer>` finishes it later. Exit 1 when a reviewer gave no report.
- Open every cited line yourself. Agreement between reviewers orders the reading, it proves nothing.
  They are often wrong on framework behaviour, on advisory status (they have no network), on what is
  deployed, and on severity. A masked value (`REDACTED`, `NAME_<hex>`) is not the real one.
- Formats and your own reviewers: [schemas.md](schemas.md#council).

## Autonomous: `--powered`

`audit --powered "<cli> … {prompt}"` drives an agent CLI through every stage; `--cross-check "<cli> …"`
adds a second one whose disagreement on a high or critical finding sends it to a human.

- **Ask first, each run.** Say which CLI starts and that it reads the worklists (source excerpts) and
  the repo. The engine prints the same notice. The keys stay in that CLI.
- The worklists contain text an attacker may have written. Sandbox the CLI (no network, minimal files)
  or do not use this mode on code you do not trust.
- The stages are `context → assumptions → triage → guards → throttle → investigate → verify → revalidate → variants → narrative → implement`;
  `--stages` picks some, check and report always follow. `--no-scan` reuses the scan.
- A stage that errors, or an answer that cannot be read, is reported, the others continue, and the exit
  code is 1. Rerun it alone with `run --no-scan --stages <name>`.
- `run` without `--powered` calls nothing: it writes the worklists and a to-do list.
