import { closeSync, existsSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, readSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";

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
// that was not a deliverable, then every entry whose NAME ultrasec also uses.
// Both lost files that were somebody else's: `.git` and `src/` with the first,
// a site's `index.html` or a hand-written `SUMMARY.md` with the second. A name
// proves nothing, so a folder is a run only when the CONTENT of something in it
// says so: the marker a scan leaves, or an artifact every released version
// wrote in a shape no other tool uses (the manifest above all, which `clean`
// keeps, so an older run and a cleaned one are both recognised).

const STAGES = "ASSUMPTIONS|CONTEXT|COUNCIL|COVERAGE|GUARDS|IMPLEMENT|INVESTIGATE|LOGSTATS|NARRATIVE|PROBE|REVALIDATE|ROUTE|THROTTLE|TRIAGE|VARIANTS|VERIFY";

/** Names no other tool uses: ours in any folder that is proven to be a run. */
const DISTINCT: readonly RegExp[] = [
  new RegExp(`^(${STAGES})\\.(todo|scaffold|leads)(\\.[\\w-]+)*\\.(json|md)$`),
  /^PACK-SUGGESTIONS\.json$/,
  /^attack-surface\.json$/,
  /^ultrasec-(variants|logs\.sigma)\.ya?ml$/,
];

/** Names ultrasec writes that another project could use too. */
const SHARED: readonly RegExp[] = [
  new RegExp(`^(${STAGES})\\.(json|md)$`),
  /^dossier\.json$/,
  /^(cache|council|orchestration)$/,
  // The answer files an adjudicating agent leaves next to the worklists.
  /^[\w.-]*(verdict|discover|revalidat|triage|guard|throttle|assumption|variant)[\w.-]*\.json$/i,
];

const KEPT = new Set([...KEPT_FILES, ...LEGACY_DELIVERABLES]);

/** Written by a person or an agent before or during an audit, never by a scan. */
const AUTHORED = new Set(["CONTEXT.md", "NARRATIVE.json"]);

/** The marker a scan leaves in `.work/` as soon as it starts, so an interrupted one is recognised too. */
export const RUN_MARKER = "run.json";

/** Everything the engine puts in `.work/`. */
const WORK_ENTRIES = new Set([RUN_MARKER, "graph.json", "cache", "JOURNAL.md", "PACK-SUGGESTIONS.json", "orchestration", ".DS_Store"]);

/** Where a file of the run is written before it takes its name; a killed process can leave one. */
export const tempPath = (run: string, path: string): string => workPath(run, `${basename(path)}.${process.pid}.tmp`);
const isWorkEntry = (name: string): boolean => WORK_ENTRIES.has(name) || /^[\w.]+\.\d+\.tmp$/.test(name);

/** The engine keeps JSON alone in `cache/` (at the top level before `.work/` existed), under names that change with its version. */
const isCacheEntry = (name: string): boolean => name.endsWith(".json") || name === ".DS_Store";

/**
 * What `dir/entry` holds that ultrasec did not write, for the two folders it
 * fills with files of known names: `.work/` and `cache/`. Paths from `dir`.
 */
export function strangersIn(dir: string, entry: string): string[] {
  const known = entry === WORK_DIR ? isWorkEntry : entry === "cache" ? isCacheEntry : undefined;
  const path = join(dir, entry);
  if (!known || !lstatSync(path).isDirectory()) return [];
  return readdirSync(path)
    .sort()
    .flatMap((n) => (known(n) ? strangersIn(path, n) : [n]))
    .map((n) => join(entry, n));
}

type Json = Record<string, unknown>;

function readJson(path: string): Json | undefined {
  try {
    const v: unknown = JSON.parse(readFileSync(path, "utf8"));
    return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Json) : undefined;
  } catch {
    return undefined;
  }
}

/** The first bytes of a file, "" when it cannot be read. */
function head(path: string, bytes = 4096): string {
  let fd: number | undefined;
  try {
    fd = openSync(path, "r");
    const buf = Buffer.alloc(bytes);
    return buf.subarray(0, readSync(fd, buf, 0, bytes, 0)).toString("utf8");
  } catch {
    return "";
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

const isManifest = (v: Json | undefined): boolean =>
  !!v && typeof v.version === "string" && typeof v.schemaVersion === "number" && typeof v.repo === "string" && Array.isArray(v.toolsRun) && !!v.counts;
const isGraph = (v: Json | undefined): boolean => !!v && Array.isArray(v.files) && Array.isArray(v.edges) && typeof v.symbolDefs === "object";

/** `.work/` holds the engine's own state: the marker, the graph or the journal, and nothing it does not know. */
function isWorkDir(dir: string): boolean {
  let names: string[];
  try {
    names = readdirSync(dir);
  } catch {
    return false;
  }
  if (!names.every(isWorkEntry)) return false;
  return isMarked(dir) || head(join(dir, "JOURNAL.md")).startsWith("# ultrasec ") || isGraph(readJson(join(dir, "graph.json")));
}

const isMarked = (work: string): boolean => readJson(join(work, RUN_MARKER))?.tool === "ultrasec";

/**
 * Artifacts recognised by what they contain. An entry with one of these names
 * and other content is somebody else's, in a run or not.
 */
const BY_CONTENT: Readonly<Record<string, (path: string) => boolean>> = {
  "manifest.json": (p) => isManifest(readJson(p)),
  "graph.json": (p) => isGraph(readJson(p)),
  "DOSSIER.md": (p) => head(p).startsWith("# ultrasec audit dossier"),
  "MAP.md": (p) => head(p).startsWith("# ultrasec attack-surface map"),
  "SUMMARY.md": (p) => head(p).startsWith("# Security audit — summary\n") && head(p).includes("ultrasec"),
  "index.html": (p) => head(p).includes("<title>ultrasec — security audit</title>"),
};

/** The same, for names that stay ours in a proven run whatever they contain. */
const PROOF: Readonly<Record<string, (path: string) => boolean>> = {
  "attack-surface.json": (p) => ["totals", "entryPoints", "suggestedTargets"].every((k) => k in (readJson(p) ?? {})),
  "CONTEXT.scaffold.json": (p) => ["frameworks", "entryPoints", "authMiddleware", "sanitizers"].every((k) => k in (readJson(p) ?? {})),
  "PROBE.json": (p) => ["target", "requestsMade", "findings"].every((k) => k in (readJson(p) ?? {})),
  "PROBE.md": (p) => head(p).startsWith("# ultrasec "),
  "ROUTE.md": (p) => head(p).startsWith("# ultrasec "),
};

/** The content of `dir/name` shows that ultrasec wrote it. */
export function isOurs(dir: string, name: string): boolean {
  const path = join(dir, name);
  if (name === WORK_DIR) return isWorkDir(path);
  return (BY_CONTENT[name] ?? PROOF[name])?.(path) ?? false;
}

export interface RunEntries {
  /** Written by ultrasec, or left by an agent answering one of its worklists. */
  ours: string[];
  /** Everything else. When there is any, the names other projects share count as foreign too. */
  foreign: string[];
  /** The content of something here proves that ultrasec wrote it. */
  isRun: boolean;
  /** …and it vouches for the whole folder: a dossier or a scan's marker, not a lone map, probe or journal. */
  isDossier: boolean;
}

/** Sort the top-level entries of `dir` into what ultrasec wrote and what it did not. */
export function runEntries(dir: string): RunEntries {
  const names = readdirSync(dir).sort();
  const proven = new Set(names.filter((n) => isOurs(dir, n)));
  if (!proven.size) return { ours: [], foreign: names, isRun: false, isDossier: false };
  const marked = isMarked(workDir(dir));
  const isDossier = marked || ["manifest.json", "DOSSIER.md", "graph.json"].some((n) => proven.has(n)) || isGraph(readJson(workPath(dir, "graph.json")));
  const matches = (n: string, set: readonly RegExp[]) => !(n in BY_CONTENT) && set.some((re) => re.test(n));
  const ours = new Set(
    names.filter(
      (n) =>
        proven.has(n) ||
        matches(n, DISTINCT) ||
        (isDossier && ((KEPT.has(n) && !(n in BY_CONTENT)) || n === WORK_DIR)) ||
        (n === SBOM_FILE && (marked || readJson(join(dir, "manifest.json"))?.sbom === SBOM_FILE)),
    ),
  );
  const shared = names.filter((n) => !ours.has(n) && isDossier && matches(n, SHARED));
  const other = names.filter((n) => !ours.has(n) && !shared.includes(n) && n !== ".DS_Store");
  // Next to files ultrasec did not write, `cache/` or `council/` is more likely
  // theirs than ours, and only one of the two mistakes can be undone.
  if (!other.length) return { ours: names, foreign: [], isRun: true, isDossier };
  return { ours: names.filter((n) => ours.has(n)), foreign: names.filter((n) => !ours.has(n)), isRun: true, isDossier };
}

/** The SBOM a scan writes when syft is installed. */
export const SBOM_FILE = "sbom.cdx.json";

/** The path with every symlink resolved, for one that may not exist yet. */
export function canonicalPath(path: string): string {
  try {
    return realpathSync.native(path);
  } catch {
    const parent = dirname(path);
    return parent === path ? path : join(canonicalPath(parent), basename(path));
  }
}

/** Why `names` cannot be written under `out`, or undefined when they can. */
export function overwriteProblem(out: string, names: readonly string[]): string | undefined {
  if (!existsSync(out)) return undefined;
  if (!statSync(out).isDirectory()) return `${out} is a file, not a folder`;
  return taken(
    out,
    names.filter((n) => existsSync(join(out, n)) && !isOurs(out, n)),
  );
}

function taken(out: string, names: string[]): string | undefined {
  if (!names.length) return undefined;
  return `${out} already holds ${names.slice(0, 5).join(", ")}${names.length > 5 ? ", …" : ""}, which ultrasec did not write and would replace or remove. Nothing was written — use an empty folder: --out ${join(out, ".ultrasec")}`;
}

/**
 * Why `out` cannot hold a run of `repo`, or undefined when it can: it is the
 * repository itself (however the path is spelled), or it holds files that are
 * not a run's and that a run would replace, or that `clean` would later take
 * for its own.
 */
export function outDirProblem(repo: string, out: string): string | undefined {
  if (canonicalPath(repo) === canonicalPath(out))
    return `the run directory is the audited repository itself (${out}) — its files would mix with yours. Use a sub-folder: --out ${join(out, ".ultrasec")}`;
  if (!existsSync(out)) return undefined;
  if (!statSync(out).isDirectory()) return `${out} is a file, not a folder`;
  const { foreign, isDossier } = runEntries(out);
  if (isDossier) return undefined;
  const ownName = (n: string) => n === WORK_DIR || n === SBOM_FILE || n in BY_CONTENT || KEPT.has(n) || [...DISTINCT, ...SHARED].some((re) => re.test(n));
  return taken(
    out,
    foreign.filter((n) => ownName(n) && !AUTHORED.has(n)),
  );
}

/** Mark `out` as a run before the long part of a scan, so an interrupted one stays recognisable. */
export function markRun(out: string): void {
  if (isMarked(workDir(out))) return;
  mkdirSync(workDir(out), { recursive: true });
  writeFileSync(workPath(out, RUN_MARKER), `${JSON.stringify({ tool: "ultrasec" })}\n`);
}
