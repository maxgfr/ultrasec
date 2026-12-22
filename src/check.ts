import { existsSync, openSync, readSync, closeSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import type { Dossier } from "./store.js";
import { SEVERITIES, type CodeLoc, type Finding, type Severity } from "./types.js";
import { byStr, hasStageNote } from "./util.js";
import { lineCountAtCommit } from "./git.js";
import { contradictedClaims, extractNegativeClaims, loadContextDoc, type ContradictedClaim } from "./context.js";
import { surfaceOf, unadjudicatedCode } from "./surface.js";

// The exit gate. Grounding (default): every cited [file:line] must resolve in the
// repo — a hallucinated or stale location fails the audit (the same
// anti-hallucination contract as ultraindex/ultrasearch `check`). Semantic
// (--semantic): also require the audit to be adjudicated by the SAME predicate
// `render` uses for its DRAFT banner (`unadjudicatedCode`: no HIGH/CRITICAL
// candidate outside the dependency surface left open) and every `confirmed`
// finding to still resolve. Open dependency advisories are reported, never
// blocking: the report ranks them per package, and ruling ~280 of them one by
// one to get a green gate is the cost this alignment removes.

export interface Dangling {
  id: string;
  file: string;
  line: number;
  reason: string;
}

export interface CheckResult {
  ok: boolean;
  dangling: Dangling[];
  open: number;
  confirmed: number;
  dismissed: number;
  needsHuman: number;
  gated: number; // findings considered after --min-severity
  /** Dependency advisories still `open` — information, never a failure. */
  openAdvisories: number;
  /** High/critical dismissals that name no ground for the refutation (see BROCARDS). */
  unarguedDismissals: string[];
  /** Confirmed findings with no attacker scenario (`exploitPath`). Reported, never a failure. */
  unscenarioedConfirmations: string[];
  /** needs-human findings whose verdict names no unresolved fact (no note). Reported, never a failure. */
  unexplainedNeedsHuman: string[];
  /** Citations resolved against a HISTORICAL commit rather than HEAD — a secret
   *  in a file that has since been deleted. Reported, never a failure. */
  historical: number;
  /** Negations in CONTEXT.md that the tree disagrees with. Always reported;
   *  only `--semantic` fails on them. Empty when there is no run dir, no
   *  CONTEXT.md, or nothing to disagree about. */
  contradictions: ContradictedClaim[];
  messages: string[];
}

// A location is "external" if it resolves outside the repo (an absolute path
// from a dependency scanner, or a `../` escape). Such refs aren't graded for
// grounding — and crucially we never READ them (path-traversal guard). Exported
// so `investigate` can reject AI-invented citations BEFORE folding them in, with
// the EXACT same resolution as the grounding gate (no drift between the two).
export function insideRepo(repo: string, file: string): boolean {
  const base = resolve(repo);
  const abs = resolve(base, file);
  return abs === base || abs.startsWith(base + sep);
}

// Fixed-size binary chunk used to stream-count newlines — bounds memory to
// O(chunk) regardless of file size, unlike `readFileSync(file, "utf8")` which
// materializes the WHOLE decoded file as one JS string and throws past
// Node's max string length (~512MB-1GB). A `logs --budget thorough` run can
// produce a 10M-line file well past that ceiling.
const LINE_COUNT_CHUNK_BYTES = 1 << 20; // 1 MiB

/**
 * Count `\n` bytes across a whole open file descriptor via fixed-size binary
 * reads, never decoding or holding more than one chunk in memory at a time.
 * `\n` (0x0A) can never appear as part of a multi-byte UTF-8 sequence — every
 * continuation/lead byte is >= 0x80 — so scanning raw bytes for it is exactly
 * equivalent to counting `\n` in the decoded string, for any valid UTF-8
 * content. `chunkBytes` is overridable (default `LINE_COUNT_CHUNK_BYTES`) so
 * tests can force a tiny chunk size and prove counting is correct regardless
 * of where a `\n` (or a run of them) falls relative to a chunk boundary.
 * Exported for direct unit testing without a multi-GB fixture.
 */
export function countNewlines(fd: number, chunkBytes: number = LINE_COUNT_CHUNK_BYTES): number {
  const buf = Buffer.alloc(chunkBytes);
  let newlines = 0;
  for (;;) {
    const n = readSync(fd, buf, 0, chunkBytes, null);
    if (n === 0) break;
    for (let i = 0; i < n; i++) if (buf[i] === 0x0a) newlines++;
  }
  return newlines;
}

export type LineCountOutcome =
  | { status: "ok"; lines: number }
  | { status: "missing" } // outside the repo, or doesn't exist
  | { status: "unreadable"; error: string }; // exists but couldn't be read (huge file, a directory, permissions…)

/**
 * `lineCountDetailed` mirrors `"".split(/\r?\n/).length`'s semantics — N
 * newlines means N+1 "lines" (an unterminated trailing partial line still
 * counts as one more line, same as `String.split`; an empty file has 0
 * newlines and counts as 1 "line", matching `"".split(/\r?\n/).length === 1`)
 * — WITHOUT ever materializing the file as one JS string. Distinguishes a
 * missing citation from an unreadable one (a real file the process simply
 * couldn't read) — the two used to collapse into the same misleading "file
 * not found" note.
 */
export function lineCountDetailed(repo: string, file: string): LineCountOutcome {
  if (!insideRepo(repo, file)) return { status: "missing" };
  const abs = join(repo, file);
  if (!existsSync(abs)) return { status: "missing" };
  let fd: number;
  try {
    fd = openSync(abs, "r");
  } catch (e) {
    return { status: "unreadable", error: (e as Error).message };
  }
  try {
    return { status: "ok", lines: countNewlines(fd) + 1 };
  } catch (e) {
    return { status: "unreadable", error: (e as Error).message };
  } finally {
    closeSync(fd);
  }
}

/** Back-compat convenience wrapper — `null` on ANY failure (missing OR
 *  unreadable), same contract callers relied on before this file streamed
 *  its counting. Prefer `lineCountDetailed` where the caller should tell the
 *  two apart (see `check()` below). */
export function lineCount(repo: string, file: string): number | null {
  const outcome = lineCountDetailed(repo, file);
  return outcome.status === "ok" ? outcome.lines : null;
}

function locsOf(f: Finding): CodeLoc[] {
  const locs: CodeLoc[] = [];
  if (f.source) locs.push(f.source);
  if (f.sink) locs.push(f.sink);
  for (const p of f.path ?? []) locs.push(p);
  // Per-instance dep locations are citations too — grade them the same way.
  // A missing line means a whole-file citation (normalized to line 0 below).
  for (const e of f.locations ?? []) locs.push({ file: e.file, line: e.line ?? 0 });
  return locs;
}

export interface CheckOptions {
  repo?: string;
  semantic?: boolean;
  minSeverity?: Severity;
  /** The run dir, so the gate can read the agent-authored `CONTEXT.md` and
   *  confront its NEGATIONS with the tree. Omitted ⇒ that section is skipped and
   *  the output is byte-identical to a run without it. */
  run?: string;
}

function atLeast(sev: Severity, floor: Severity): boolean {
  return SEVERITIES.indexOf(sev) <= SEVERITIES.indexOf(floor); // 0=critical … 4=info
}

export function check(dossier: Dossier, opts: CheckOptions = {}): CheckResult {
  const repo = opts.repo ?? dossier.manifest.repo;
  const floor = opts.minSeverity;
  const findings = floor ? dossier.findings.filter((f) => atLeast(f.severity, floor)) : dossier.findings;

  const dangling: Dangling[] = [];
  const lineCache = new Map<string, LineCountOutcome>();
  const linesOf = (file: string): LineCountOutcome => {
    if (!lineCache.has(file)) lineCache.set(file, lineCountDetailed(repo, file));
    return lineCache.get(file)!;
  };

  let historical = 0;
  for (const f of findings) {
    // Dismissed findings need not resolve (the code may have been the false lead).
    if (f.status === "dismissed") continue;
    // A confirmation that cites nothing had no citation to dangle, so it passed.
    // A package finding is identified by name and version: several scanners give no file.
    if (f.status === "confirmed" && f.category !== "dep" && !locsOf(f).length)
      dangling.push({ id: f.id, file: "(none)", line: 0, reason: "confirmed without citing any [file:line]" });
    for (const loc of locsOf(f)) {
      // External references (absolute dependency paths, etc.) aren't repo
      // citations — don't grade or read them.
      if (!insideRepo(repo, loc.file)) continue;
      // A finding from a scan of git HISTORY cites a file AT A COMMIT, which
      // need not exist at HEAD. gitleaks reads every commit — that is the
      // coverage that catches a credential added and later deleted, and it made
      // the gate fail on any repo that ever deleted a file: 20 dangling
      // citations on the first real audit, not one of them invented.
      //
      // Not skipped — resolved against the tree it actually belongs to. That is
      // a STRONGER check than HEAD, because a fabricated path fails there too.
      if (f.atCommit) {
        const at = lineCountAtCommit(repo, f.atCommit, loc.file);
        if (at === null)
          dangling.push({ id: f.id, file: loc.file, line: loc.line, reason: `file not found at ${f.atCommit.slice(0, 8)} (the commit the scanner cited)` });
        else if (loc.line !== 0 && (loc.line < 1 || loc.line > at))
          dangling.push({ id: f.id, file: loc.file, line: loc.line, reason: `line out of range at ${f.atCommit.slice(0, 8)} (file had ${at} lines)` });
        else historical++;
        continue;
      }
      const lc = linesOf(loc.file);
      if (lc.status === "missing") dangling.push({ id: f.id, file: loc.file, line: loc.line, reason: "file not found" });
      // Distinct from "not found": the citation resolves to a real path the
      // process couldn't read (huge past Node's string limit, a directory,
      // permissions…) — reporting it as "not found" would send someone
      // looking for a file that's actually right there.
      else if (lc.status === "unreadable") dangling.push({ id: f.id, file: loc.file, line: loc.line, reason: `file unreadable (${lc.error})` });
      // Line 0 = an explicit whole-file citation (IaC/config checks like checkov
      // normalize to it) — the file must exist, but there is no line to range-check.
      else if (loc.line === 0) continue;
      else if (loc.line < 1 || loc.line > lc.lines)
        dangling.push({ id: f.id, file: loc.file, line: loc.line, reason: `line out of range (file has ${lc.lines} lines)` });
    }
  }

  const open = findings.filter((f) => f.status === "open").length;
  const confirmed = findings.filter((f) => f.status === "confirmed").length;
  const dismissed = findings.filter((f) => f.status === "dismissed").length;
  const needsHuman = findings.filter((f) => f.status === "needs-human").length;
  // What blocks the semantic gate is what makes `render` print a DRAFT banner:
  // a HIGH/CRITICAL candidate in code you wrote or committed that nobody read.
  // Plus, fail-closed: a finding is "adjudicated" only in a recognized status.
  // A MISSING status or a foreign/unknown value (version skew, a tampered/
  // corrupted dossier) carries no real verdict and must trip the gate whatever
  // its surface — keying only off `=== "open"` would wave it through (fail-open).
  const KNOWN = new Set<string>(["open", "confirmed", "dismissed", "needs-human"]);
  const unadjudicated = unadjudicatedCode(findings).length + findings.filter((f) => !KNOWN.has(f.status as string)).length;
  const openAdvisories = findings.filter((f) => f.status === "open" && surfaceOf(f) === "deps").length;
  const openBelow = findings.filter((f) => f.status === "open" && surfaceOf(f) !== "deps").length - unadjudicatedCode(findings).length;
  // High/critical findings dropped without naming the ground for the refutation.
  const unargued = findings
    .filter((f) => f.status === "dismissed" && (f.severity === "critical" || f.severity === "high") && !f.brocard)
    .map((f) => f.id)
    .sort(byStr);
  // The other two halves of a verdict that can be reviewed: a confirmation says
  // who does what to whom, a needs-human says which fact is still missing.
  const unscenarioed = findings
    .filter((f) => f.status === "confirmed" && !f.exploitPath?.trim())
    .map((f) => f.id)
    .sort(byStr);
  const unexplained = findings
    .filter((f) => f.status === "needs-human" && !hasStageNote(f.message ?? ""))
    .map((f) => f.id)
    .sort(byStr);

  const messages: string[] = [];
  let ok = true;
  if (dossier.manifest.scannerPolicy && !dossier.manifest.scannerPolicy.complete) {
    ok = false;
    messages.push(`Required scanners incomplete: ${dossier.manifest.scannerPolicy.incomplete.join(", ")} — re-run scan with the required tools available.`);
  }

  if (dangling.length) {
    ok = false;
    messages.push(`${dangling.length} dangling citation(s) — a cited [file:line] does not resolve (hallucinated or stale).`);
  }
  // The gate grades the findings there are; it says nothing about the ones a dead
  // scanner never produced. Reported, never failing: `--require-tools` is the gate.
  const deadScanners = (dossier.manifest.toolStatus ?? []).filter((s) => s.status === "failed").map((s) => s.name);
  if (deadScanners.length) messages.push(`${deadScanners.length} scanner(s) failed (${deadScanners.join(", ")}) — their coverage is missing, not clean.`);
  // Never silent: a citation graded against a different tree is a fact the reader
  // needs, or "grounding OK" quietly means something narrower than it says.
  if (historical > 0)
    messages.push(
      `${historical} citation(s) resolved against the commit that introduced them, not HEAD — history-scanned secrets in files since deleted. Still graded, just against the right tree.`,
    );
  if (opts.semantic) {
    if (unadjudicated > 0) {
      ok = false;
      messages.push(`${unadjudicated} candidate(s) still unadjudicated — run \`ultrasec verify\` and \`--apply\` verdicts before the gate can pass.`);
    }
    // Reported, not failing — the same reading `render` gives them.
    if (openAdvisories > 0) messages.push(`${openAdvisories} dependency advisory(ies) open — ranked per package in the report (info, not failing).`);
    if (openBelow > 0) messages.push(`${openBelow} medium/low/info candidate(s) open in code or config (info, not failing).`);
    if (needsHuman > 0) messages.push(`${needsHuman} finding(s) flagged needs-human — review required (not auto-failing).`);
    // "Only dismiss what you can positively refute" never said what a refutation
    // may consist of. A brocard names the ground, which makes the dismissal
    // something a reviewer can disagree with. REPORTED, never auto-failing: the
    // gate's job is grounding and adjudication, and turning an unargued dismissal
    // into a hard failure would push adjudicators to pick a ground to get green.
    if (unargued.length > 0)
      messages.push(
        `${unargued.length} high/critical dismissal(s) name no ground (${unargued.slice(0, 5).join(", ")}${unargued.length > 5 ? ", …" : ""}) — set the verdict's \`brocard\` field so the refutation can be reviewed. A prose \`note\` is not read as a ground, however carefully argued: references/adjudication.md.`,
      );
    // Same contract, same reason to report rather than fail.
    if (unscenarioed.length > 0)
      messages.push(
        `${unscenarioed.length} confirmed finding(s) carry no attacker scenario (${unscenarioed.slice(0, 5).join(", ")}${unscenarioed.length > 5 ? ", …" : ""}) — set the verdict's \`exploitPath\` (who · what they send · what they get).`,
      );
    if (unexplained.length > 0)
      messages.push(
        `${unexplained.length} needs-human finding(s) name no missing fact (${unexplained.slice(0, 5).join(", ")}${unexplained.length > 5 ? ", …" : ""}) — the verdict's \`note\` says what a human must establish, and how to check it safely.`,
      );
  }
  // CONTEXT.md's negations, confronted with the tree. Presence-gated: no run
  // dir, no CONTEXT.md, or no negation naming an identifier ⇒ nothing is added
  // and the output is byte-identical to before this existed.
  //
  // ALWAYS reported, and only `--semantic` fails on it. The gate's business is
  // whether the audit's own claims hold, and this is one of them — but a
  // negation can be contradicted for a good reason ("no `eval` in production
  // code", with an `eval` in a test fixture), and reconciling it is one edit to
  // one sentence. Blocking the default gate on prose would be the wrong trade;
  // letting the sentence stand unchallenged is how a family goes unexamined.
  const claims = opts.run ? contradicted(repo, opts.run) : [];
  // Under `--semantic` this is a failure and belongs in the message list, which
  // is what explains a failure. Without it the contradictions are still
  // reported — through `contradictions`, which every renderer reads — but a
  // green gate must not carry a "✓" in front of a challenge to its own premise.
  if (claims.length && opts.semantic) {
    ok = false;
    messages.push(
      `${claims.length} negation(s) in CONTEXT.md contradicted by the code — reconcile the sentence or the finding before trusting it as background.`,
    );
  }

  if (ok)
    messages.push(`grounding OK${opts.semantic ? " · audit adjudicated" : ""} — ${confirmed} confirmed, ${dismissed} dismissed, ${needsHuman} needs-human.`);

  return {
    ok,
    dangling,
    open,
    confirmed,
    dismissed,
    needsHuman,
    gated: findings.length,
    openAdvisories,
    unarguedDismissals: unargued,
    unscenarioedConfirmations: unscenarioed,
    unexplainedNeedsHuman: unexplained,
    historical,
    contradictions: claims,
    messages,
  };
}

function contradicted(repo: string, run: string): ContradictedClaim[] {
  const doc = loadContextDoc(run);
  if (!doc) return [];
  try {
    return contradictedClaims(repo, extractNegativeClaims(doc));
  } catch {
    // A tree this process cannot walk is not a reason to fail a citation gate.
    return [];
  }
}
