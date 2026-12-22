import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

// Where each artifact of a run directory lives — the one place that decides it.
//
// ── Why there is a `.work/` folder ─────────────────────────────────────────
//
// A mid-size monorepo audit (1,245 candidates) left more than thirty files and
// two sub-folders at the top of its run directory: a 2.7 MB `graph.json`, the
// scan cache, the orchestration scripts, the journal, the pack suggestions and
// every worklist twice over. The deliverable was one file among them, and the
// agent driving the audit opened several of the others "to get oriented" —
// paying for megabytes nobody needed to read.
//
// So the run keeps at its top only what a person or an agent is meant to open
// (findings.json, manifest.json, CONTEXT.md, NARRATIVE.json, the worklists while
// an audit is in progress, and the report), and everything the engine keeps for
// ITSELF goes under `.work/`. A dot-folder, so a directory listing — the first
// thing an agent does — does not even show it.
//
// ── Migration ──────────────────────────────────────────────────────────────
//
// Runs written before this layout keep `graph.json`, `cache/`, `JOURNAL.md`,
// `PACK-SUGGESTIONS.json` and `orchestration/` at the top. Writers always use
// the new place; readers go through `readPath`, which falls back to the old one
// when the new one is absent, so an existing run keeps loading without a
// migration step and the next write moves nothing it did not have to.

/** The internal-state folder under a run directory. */
export const WORK_DIR = ".work";

/** Absolute path of the internal-state folder of `run`. */
export function workDir(run: string): string {
  return join(run, WORK_DIR);
}

/** Where an internal artifact is WRITTEN: always under `.work/`. */
export function workPath(run: string, ...parts: string[]): string {
  return join(run, WORK_DIR, ...parts);
}

/**
 * Where an internal artifact is READ from: `.work/<parts>` when present, else
 * the pre-`.work` top-level location when THAT is present (an older run), else
 * the new location — so a "not found" error names where it should have been.
 */
export function readPath(run: string, ...parts: string[]): string {
  const current = workPath(run, ...parts);
  if (existsSync(current)) return current;
  const legacy = join(run, ...parts);
  return existsSync(legacy) ? legacy : current;
}

/**
 * What a finished run keeps at its top level after `clean` (and after `audit`
 * without `--keep-work`): the report, the dossier it was rendered from, and the
 * two documents a human or an agent authored. Everything else is regenerable.
 */
export const KEPT_FILES: readonly string[] = ["REPORT.md", "REPORT.html", "findings.json", "manifest.json", "CONTEXT.md", "NARRATIVE.json"];

/**
 * What an older run kept at its top level and `clean` still keeps: its
 * JOURNAL.md, the record of what the audit covered. Its SUMMARY.md and
 * index.html are NOT kept any more — `render` already removes them as the stale
 * half of the previous three-file report, and `clean` keeping what `render`
 * deletes left a run with two reports that disagreed.
 */
export const LEGACY_DELIVERABLES: readonly string[] = ["JOURNAL.md"];

// ── Which entries are ours ─────────────────────────────────────────────────
//
// `clean` (and `audit`, which cleans after itself) used to delete every entry
// that was not a deliverable. Pointed at a source tree — `audit --out .`, or
// `clean --run <repo>` — that removed `.git`, `src/` and the rest. So a delete
// is now decided by what ultrasec WRITES, and an entry nobody here wrote stays.

const STAGES = "ASSUMPTIONS|CONTEXT|COUNCIL|COVERAGE|GUARDS|IMPLEMENT|INVESTIGATE|LOGSTATS|NARRATIVE|PROBE|REVALIDATE|ROUTE|THROTTLE|TRIAGE|VARIANTS|VERIFY";

/** Names no other tool uses: finding one is what makes a directory a run. */
const DISTINCT: readonly RegExp[] = [
  new RegExp(`^(${STAGES})\\.(todo|scaffold|leads)(\\.[\\w-]+)*\\.(json|md)$`),
  /^\.work$/,
  /^DOSSIER\.md$/,
  /^PACK-SUGGESTIONS\.json$/,
  /^attack-surface\.json$/,
  /^ultrasec-(variants|logs\.sigma)\.ya?ml$/,
];

/** Names ultrasec writes that another project could use too. */
const SHARED: readonly RegExp[] = [
  new RegExp(`^(${STAGES})\\.(json|md)$`),
  /^(MAP|SUMMARY)\.md$/,
  /^index\.html$/,
  /^(graph|dossier)\.json$/,
  /^(cache|council|orchestration)$/,
  // The answer files an adjudicating agent leaves next to the worklists.
  /^[\w.-]*(verdict|discover|revalidat|triage|guard|throttle|assumption|variant)[\w.-]*\.json$/i,
];

const KEPT = new Set([...KEPT_FILES, ...LEGACY_DELIVERABLES]);

export interface RunEntries {
  /** Written by ultrasec, or left by an agent answering one of its worklists. */
  ours: string[];
  /** Everything else. When there is any, the names other projects share count as foreign too. */
  foreign: string[];
  /** Something only an ultrasec run holds is present. */
  isRun: boolean;
}

/** Sort the top-level entries of `dir` into what ultrasec wrote and what it did not. */
export function runEntries(dir: string): RunEntries {
  const names = readdirSync(dir).sort();
  const distinct = names.filter((n) => DISTINCT.some((re) => re.test(n)));
  const shared = names.filter((n) => !distinct.includes(n) && (KEPT.has(n) || SHARED.some((re) => re.test(n))));
  const other = names.filter((n) => !distinct.includes(n) && !shared.includes(n) && n !== ".DS_Store");
  // `CONTEXT.md` or `REPORT.md` alone can be a run; a lone `index.html` or `cache/` is anybody's folder.
  const ownName = shared.some((n) => /^[A-Z]+\.(json|md|html)$/.test(n));
  const isRun = distinct.length > 0 || isDossier(join(dir, "findings.json")) || names.length === 0 || (other.length === 0 && ownName);
  if (!other.length) return { ours: names, foreign: [], isRun };
  // Next to files ultrasec did not write, `index.html` or `cache/` is more
  // likely theirs than ours, and only one of the two mistakes can be undone.
  return { ours: distinct, foreign: names.filter((n) => !distinct.includes(n)), isRun };
}

function isDossier(path: string): boolean {
  try {
    const d = JSON.parse(readFileSync(path, "utf8")) as { schemaVersion?: unknown; findings?: unknown };
    return d.schemaVersion !== undefined && Array.isArray(d.findings);
  } catch {
    return false;
  }
}

/** Why `out` cannot hold a run of `repo`, or undefined when it can. */
export function outDirProblem(repo: string, out: string): string | undefined {
  if (repo !== out) return undefined;
  return `the run directory is the audited repository itself (${out}) — its files would mix with yours. Use a sub-folder: --out ${join(out, ".ultrasec")}`;
}
