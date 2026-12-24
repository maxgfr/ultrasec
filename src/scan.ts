import { resolve, join } from "node:path";
import { langForFile, type Sym, type Imp, type Call } from "./lang.js";
import { byStr } from "./util.js";
import type { CacheEntry } from "./cache.js";
import { scanNotebooks, type NotebookStats } from "./notebooks.js";
import {
  scanRepo as engineScanRepo,
  allGrammarKeys,
  grammarReady,
  resolveGrammarsTier,
  type FileRecord,
  type RepoScan as EngineRepoScan,
  type ScanOptions as EngineScanOptions,
} from "./vendor/codeindex-engine.mjs";

/** ultrasec's dossier output dir name — mirrors the `--out`/`--run` default used
 *  across every src/commands/*.ts (e.g. `ultrasec scan --out .ultrasec`). The old
 *  src/walk.ts hardcoded this literal into its DEFAULT_IGNORE_DIRS (unconditionally,
 *  by name — not by whatever `--out` a caller actually passed); the adapter mirrors
 *  that same unconditional exclusion below via the engine's `out` self-index guard. */
const DOSSIER_DIRNAME = ".ultrasec";

export interface FileScan {
  rel: string;
  lang: string;
  symbols: Sym[];
  imports: Imp[];
  calls: Call[];
}

export interface RepoScan {
  repo: string;
  files: FileScan[];
  /** True when the walk hit `--max-files`; some files were not scanned. */
  truncated?: boolean;
  /** Source files left out because they are over the size cap. */
  oversized?: string[];
  /** Number of files the walk enumerated (pre language-filter). */
  walkedFiles?: number;
  /** The raw engine scan (richer symbols/refs/calls + doc text). NOT serialized —
   *  a downstream input (e.g. the raw caller-index); never persisted to the dossier. */
  engine?: EngineRepoScan;
  /** What the notebook pass found and what it could not read. Recorded because a
   *  repo with no notebooks and a repo whose notebooks could not be written to a
   *  temp dir must never produce the same silence. */
  notebooks?: NotebookStats;
}

export interface ScanOptions {
  maxBytes?: number;
  /** Limit the walk to these subdir/glob roots. */
  scope?: string[];
  include?: string[];
  exclude?: string[];
  maxFiles?: number;
  gitignore?: boolean;
}

/** Map ultrasec's scan options onto the engine's. Several mappings are load-bearing:
 *  - `scope: string[]` → engine `include` globs. Each entry must match BOTH the exact
 *    path (a lone file — the `--diff` `src/db.js` case) AND everything beneath it (a
 *    directory), mirroring ultrasec's former `rel === s || rel.startsWith(s + "/")`.
 *    The engine's own single-string `scope` sugar only covers the directory case.
 *  - `gitignore` is coerced to a strict boolean: ultrasec's gitignore is opt-in
 *    (default OFF), but the engine treats `!== false` as ON — passing `undefined`
 *    through would silently start honouring .gitignore.
 *  - `maxBytes` defaults to ultrasec's pre-adoption cap, not the engine's own. The old
 *    src/walk.ts fell back to MAX_FILE_BYTES = 1_500_000 when the caller passed none;
 *    the engine's bare default is 1_048_576 (1MB). Passing `opts.maxBytes` through
 *    unmodified would silently shrink the scanned file-set on any real repo carrying
 *    a 1-1.5MB source file (invisible on the golden corpus, which has none) — recall
 *    doctrine: never let an adoption swap narrow what used to be scanned.
 *  - `out` is always the repo's own dossier dir (self-index guard), mirroring the old
 *    walk's unconditional `.ultrasec` entry in DEFAULT_IGNORE_DIRS — see DOSSIER_DIRNAME.
 *
 *  Ignore-dir divergence (accepted, not worked around): the engine's own IGNORE_DIRS
 *  (hardcoded engine-side, not configurable through ScanOptions) additionally skips
 *  .pnpm, bower_components, .svelte-kit, .turbo, .tox, .mypy_cache, .pytest_cache,
 *  .cache, tmp, Pods, DerivedData, .terraform, elm-stuff, .dart_tool — 14 dirs the old
 *  walk didn't know about. Adjudicated class A5: every one is a dependency/build/cache
 *  directory by convention, the same category as ultrasec's own pre-existing exclusions
 *  (node_modules, vendor, dist, build) — never a directory a security audit reasons
 *  about. Accepted as-is; not worth fighting the engine's pruning for. An upstream
 *  engine issue will propose an ignore-override for recall-sensitive consumers like
 *  this one. See the fix commit body for the full adjudication. */
function toEngineOptions(repo: string, opts: ScanOptions): EngineScanOptions {
  const scopeGlobs = (opts.scope ?? []).flatMap((s) => {
    const t = s.replace(/\/+$/, "");
    return [t, `${t}/**`];
  });
  const include = [...(opts.include ?? []), ...scopeGlobs];
  // A glob that names a directory excludes what is in it, as `walk.ts` prunes it.
  const exclude = opts.exclude?.flatMap((s) => {
    const t = s.replace(/^\.\//, "").replace(/\/+$/, "");
    return t ? [t, `${t}/**`] : [];
  });
  return {
    include: include.length ? include : undefined,
    exclude,
    maxBytes: opts.maxBytes ?? 1_500_000,
    maxFiles: opts.maxFiles,
    gitignore: opts.gitignore === true,
    out: join(resolve(repo), DOSSIER_DIRNAME),
  };
}

/** Symbol kinds the engine treats as references (not definitions) when attributing
 *  a line to its enclosing symbol — mirrors the engine's `REFERENCE_KINDS` in
 *  src/callers.ts. Kept in sync so ultrasec's seed attribution below stays
 *  byte-identical to what `buildRawCallerIndex` records for the same site. */
const REFERENCE_KINDS: ReadonlySet<string> = new Set(["reexport", "reexport-all", "default"]);

/** Symbol kinds that declare a CALLABLE the file owns. Deliberately an
 *  allow-list, and deliberately without `const`/`let`/`var`: the engine reports
 *  `const spawn = require("child_process").spawn` as a `const` symbol named
 *  `spawn`, and treating that as a local definition would silence a real
 *  command-injection sink. A `const` holding an arrow function is therefore
 *  missed by this gate — the safe direction to be wrong in. */
const CALLABLE_KINDS: ReadonlySet<string> = new Set(["function", "method", "def", "getter", "setter", "macro"]);

/**
 * The callables a file defines itself, for `findSinks`'s local-definition gate.
 *
 * A bare call to a name the file declares resolves to that declaration, whatever
 * the sink catalog thinks the name means: an application `run()` declared 68
 * lines above its own call site is not `subprocess.run`, and rating it CRITICAL
 * CWE-78 sends the adjudicator to the wrong question. Member calls are untouched
 * — `child_process.exec` is still `child_process.exec` in a file that happens to
 * define its own `exec`.
 */
export function localDefNames(symbols: Sym[]): Set<string> {
  const names = new Set<string>();
  for (const s of symbols) if (CALLABLE_KINDS.has(s.kind)) names.add(s.name);
  return names;
}

/**
 * The symbol enclosing `line` — the definition ultrasec attributes a call site or
 * a sink/source seed to. IDENTICAL to the engine's `enclosingAmong` (src/callers.ts,
 * the primitive behind `buildRawCallerIndex`): the innermost symbol whose extent
 * covers the line (bounded by `endLine` when the extractor knows it), falling back
 * to the nearest preceding definition when no extent is known; reference-kind
 * symbols (re-exports, default markers) are skipped. Sharing ONE helper across the
 * graph's caller index (engine-computed hops) and the taint/sink seeds keeps the
 * BFS visited key `${file}#${symbol ?? line}` in a single attribution namespace —
 * otherwise seeds attributed nearest-preceding and hops attributed endLine-aware
 * would collide/diverge on the same line.
 */
export function enclosingSymbolName(symbols: Sym[], line: number): string | undefined {
  return innermostSymbol(symbols, line)?.name;
}

/** The symbol itself: two classes of one file may each have a method of the same name. */
export function innermostSymbol(symbols: Sym[], line: number): Sym | undefined {
  let best: Sym | undefined;
  for (const s of symbols) {
    if (REFERENCE_KINDS.has(s.kind)) continue;
    if (s.line > line) continue;
    if (s.endLine !== undefined && line > s.endLine) continue;
    // Innermost wins: a later-opening symbol, or on a same-line tie the one with
    // the tighter extent (smaller/equal endLine).
    if (!best || s.line > best.line || (s.line === best.line && (s.endLine ?? Infinity) <= (best.endLine ?? Infinity))) {
      best = s;
    }
  }
  return best;
}

/** Adapt one engine `FileRecord` to ultrasec's `FileScan`, or drop it when its
 *  extension isn't one ultrasec reasons about. `lang` is the ultrasec id (the
 *  catalogs gate on it), NOT the engine's `lang`. */
export function recordToFileScan(f: FileRecord): FileScan | undefined {
  const spec = langForFile(f.rel);
  if (!spec) return undefined;
  return {
    rel: f.rel,
    lang: spec.id,
    symbols: f.symbols.map((s) => ({ name: s.name, kind: s.kind, line: s.line, endLine: s.endLine, exported: s.exported })),
    imports: f.refs.filter((r) => r.kind === "import").map((r) => ({ spec: r.spec })),
    // codeindex marks a receiver that is there but has no name (`a().b()`,
    // `x[0].run()`) with "?" (its UNNAMED_RECEIVER, 2.31.19 on). For the sink
    // rules that is no KNOWN receiver: one that lists receivers must not skip it.
    calls: (f.calls ?? []).map((c) => ({ callee: c.name, receiver: c.receiver === "?" ? undefined : c.receiver, line: c.line })),
  };
}

function adapt(repo: string, engine: EngineRepoScan): RepoScan {
  const files: FileScan[] = [];
  for (const f of engine.files) {
    // A `.ipynb` record carries no extraction — the engine walked it as
    // `kind: "other"` and read no symbols out of JSON. Its FileScan comes from
    // the notebook pass below instead, so taking it here too would put two
    // entries under one `rel` and double every finding in it.
    if (f.ext.toLowerCase() === ".ipynb") continue;
    const fs = recordToFileScan(f);
    if (fs) files.push(fs);
  }

  // Notebooks. The engine's walk already enumerated them, so this costs no
  // second walk and inherits every --scope/--exclude/--gitignore decision the
  // walk already made.
  //
  // Their code is extracted into line-aligned Python shadows and folded in here
  // rather than in a pass of its own, so that a notebook is an ordinary scanned
  // file to everything downstream: the taint walk, the orphan-sink layer, the
  // graph, coverage. `rel` is swapped back to the NOTEBOOK's path after the
  // mapping, so every citation resolves in the file a reader will open.
  const notebookRels = engine.files.filter((f) => f.ext.toLowerCase() === ".ipynb").map((f) => f.rel);
  const notebooks = scanNotebooks(repo, notebookRels);
  for (const rec of notebooks.records) {
    const fs = recordToFileScan(rec); // the shadow's `.py` rel is what makes this Python
    const rel = notebooks.origin.get(rec.rel);
    if (fs && rel) files.push({ ...fs, rel });
  }

  files.sort((a, b) => byStr(a.rel, b.rel));
  // NOTE semantic shift vs. pre-adoption: this used to be ultrasec's own walk.ts's
  // enumerated-file count (its own ignore-dirs, its own byte cap). It's now the
  // engine's own walked-file count (pre ultrasec's language filter, like before) —
  // same intent, but produced by a different walk with its own filter surface (see
  // the ignore-dir/byte-cap notes on toEngineOptions above). No reader exists today;
  // flagged so a future one doesn't assume byte-identical semantics with pre-adoption.
  const oversized = (engine.oversized ?? []).map((f) => f.rel).filter((rel) => langForFile(rel) || rel.toLowerCase().endsWith(".ipynb"));
  return {
    repo,
    files,
    truncated: engine.capped,
    ...(oversized.length ? { oversized: oversized.sort(byStr) } : {}),
    walkedFiles: engine.files.length,
    engine,
    notebooks: notebooks.stats,
  };
}

/** Walk the repo and extract symbols/imports/calls from every recognized file. */
export function scanRepo(repo: string, opts: ScanOptions = {}): RepoScan {
  return adapt(repo, engineScanRepo(repo, toEngineOptions(repo, opts)));
}

/**
 * Like `scanRepo`, but reuses `cache` for files whose content is unchanged (the
 * engine skips re-extracting them) and upserts the cache in place. Deterministic:
 * a cache hit yields the identical `FileScan` a fresh scan would produce. Never
 * prunes entries — so it composes with `--scope`/`--diff` (a scoped pass touches a
 * subset but must not evict other scopes' cached work).
 */
export function scanRepoCached(repo: string, opts: ScanOptions, cache: Map<string, CacheEntry>): RepoScan {
  const engine = engineScanRepo(repo, { ...toEngineOptions(repo, opts), cache });
  for (const f of engine.files) cache.set(f.rel, { hash: f.hash, record: f });
  return adapt(repo, engine);
}

/** Which extraction tier this process will actually use, for the manifest.
 *  `ast: false` is the regex fallback — a materially thinner scan (fewer symbols,
 *  regex-guessed call sites), so it goes in the dossier rather than staying an
 *  invisible property of the machine that happened to run it. Read AFTER the
 *  CLI's `warmGrammars`, since `grammarReady` only flips once a grammar loads. */
export function extractionTier(): { tier: "adjacent" | "env" | "cache" | "none"; ast: boolean } {
  return { tier: resolveGrammarsTier().tier, ast: allGrammarKeys().some((k) => grammarReady(k)) };
}
