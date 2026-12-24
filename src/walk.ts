import { readFileSync } from "node:fs";
import { dirname } from "node:path";
import { byStr } from "./util.js";
import {
  walk as engineWalk,
  isIgnored as engineIsIgnored,
  parseGitignore as engineParseGitignore,
  type IgnoreRule as EngineIgnoreRule,
} from "./vendor/codeindex-engine.mjs";

// Directories never worth scanning for a security audit (vendored code, build
// output, VCS internals). Kept conservative + deterministic.
const DEFAULT_IGNORE_DIRS = new Set([
  ".git",
  "node_modules",
  "vendor",
  "dist",
  "build",
  "out",
  "target",
  ".next",
  ".nuxt",
  "coverage",
  ".venv",
  "venv",
  "__pycache__",
  ".gradle",
  ".idea",
  ".vscode",
  ".ultrasec",
]);

const MAX_FILE_BYTES = 1_500_000; // skip huge/minified blobs

export interface WalkedFile {
  /** Repo-relative POSIX path. */
  rel: string;
  /** Absolute path. */
  abs: string;
  bytes: number;
  /** Last-modification time (ms since epoch) — with `bytes`, the cheap
   *  "did this tree change" digest a result cache keys on. */
  mtimeMs: number;
}

/**
 * One walk of the repository, shared by every pass of a run.
 *
 * `scan` used to walk the tree six times — once per always-on auditor and once
 * for the import resolver's manifest discovery — each walk re-`stat`ing every
 * file and each auditor re-reading the same sources. The tree does not change
 * between two passes of the same run, so the walk is done once and its
 * contents read once; the auditors take the snapshot as an optional argument
 * and fall back to their own walk when called on their own (tests, MCP tools).
 *
 * Deliberately NOT a module-level memo: the MCP server is long-lived and runs
 * scans in-process, and a cached walk would outlive the tree it describes.
 */
export interface RepoTree {
  files: readonly WalkedFile[];
  /** `readText`, memoized per absolute path for the life of the snapshot. */
  read(abs: string): string;
}

/** Walk `root` once and memoize file reads for the life of the returned tree. */
export function snapshotTree(root: string, opts: WalkOptions = {}): RepoTree {
  const files = walk(root, opts);
  const texts = new Map<string, string>();
  return {
    files,
    read(abs: string): string {
      let t = texts.get(abs);
      if (t === undefined) texts.set(abs, (t = readText(abs)));
      return t;
    },
  };
}

export interface WalkOptions {
  ignoreDirs?: Set<string>;
  maxBytes?: number;
  /** Limit the walk to these subdir/glob roots (the load-bearing scale knob — prunes
   *  out-of-scope directory trees during recursion so a huge repo is never fully walked). */
  scope?: string[];
  /** Keep only files whose repo-relative path matches one of these globs. */
  include?: string[];
  /** Drop files (and prune directory trees) whose path matches one of these globs. */
  exclude?: string[];
  /** Stop after this many files (sets `truncated`). Guards against unbounded walks. */
  maxFiles?: number;
  /** Also honour the repo-root `.gitignore` (opt-in; common patterns only). */
  gitignore?: boolean;
}

export interface WalkResult {
  files: WalkedFile[];
  /** True when `maxFiles` cut the walk short — some files were not enumerated. */
  truncated: boolean;
  /** Number of in-scope files pushed (== files.length; the visible total). */
  totalSeen: number;
}

// ── Zero-dependency glob matching ────────────────────────────────────────────
// Supports `*` (any run within a path segment), `**` (across segments), `?` (one
// non-slash char), and a trailing `/` (match the dir and everything under it).
// Anchored to the repo-relative POSIX path. `**/x` matches `x` at any depth
// (including the root), mirroring .gitignore / Semgrep conventions.
export function globToRe(pattern: string): RegExp {
  let p = pattern.replace(/^\.\//, "").replace(/\/+$/g, (m) => (m ? "/" : "")); // collapse trailing slashes to one
  let dirMatch = false;
  if (p.endsWith("/")) {
    dirMatch = true;
    p = p.slice(0, -1);
  }
  let re = "";
  let i = 0;
  while (i < p.length) {
    if (p.startsWith("**/", i)) {
      re += "(?:.*/)?";
      i += 3;
      continue;
    }
    if (p.startsWith("**", i)) {
      re += ".*";
      i += 2;
      continue;
    }
    const ch = p[i]!;
    if (ch === "*") {
      re += "[^/]*";
      i++;
    } else if (ch === "?") {
      re += "[^/]";
      i++;
    } else if (ch === "[") {
      // POSIX-style character class ([abc], [!a-z]) — translate, don't escape.
      let j = i + 1;
      const neg = p[j] === "!" || p[j] === "^";
      if (neg) j++;
      if (p[j] === "]") j++; // a ']' right after '[' (or '[!') is a literal member
      while (j < p.length && p[j] !== "]") {
        if (p[j] === "\\") j++; // honour an escaped char so an escaped ']' isn't the terminator
        j++;
      }
      if (j >= p.length) {
        re += "\\["; // no closing ']' → a literal '['
        i++;
      } else {
        // De-escape members, then escape only what a regex class needs (\ and ]).
        const cls = p
          .slice(neg ? i + 2 : i + 1, j)
          .replace(/\\(.)/g, "$1")
          .replace(/[\\\]]/g, "\\$&");
        re += neg ? `[^/${cls}]` : `[${cls}]`; // negated class still never matches '/'
        i = j + 1;
      }
    } else {
      re += ch.replace(/[.+^${}()|[\]\\]/g, "\\$&");
      i++;
    }
  }
  const body = dirMatch ? re + "(?:/.*)?" : re;
  // Total by construction: a malformed class (e.g. a reversed range [z-a]) must
  // never crash a scan — fall back to matching the pattern literally, like git
  // gracefully ignoring an invalid pattern.
  try {
    return new RegExp("^" + body + "$");
  } catch {
    return new RegExp("^" + pattern.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "$");
  }
}

/** How deep to look for nested `.gitignore` files. Generous — a monorepo keeps
 *  one per package — but bounded, so a pathological tree cannot stall a scan. */
const GITIGNORE_MAX_DEPTH = 8;

/** Options for `buildPruneMatcher` — the prune half of the walk options, which
 *  is all that is meaningful for a path the walker never produced. */
export interface PruneOptions {
  gitignore?: boolean;
  exclude?: string[];
  /** Audit the vendored/build trees too (`scan --include-vendored`). Off by
   *  default; on, `DEFAULT_IGNORE_DIRS` stops pruning scanner output. */
  includeVendored?: boolean;
}

/** `node_modules/…`, `x/.venv/…`, `targets/app/.next/…` — any path with an
 *  always-ignored directory anywhere in it. Built from `DEFAULT_IGNORE_DIRS` so
 *  the walker and the scanner filter can never disagree about what counts. */
function underIgnoredDir(rel: string): boolean {
  let at = 0;
  for (;;) {
    const next = rel.indexOf("/", at);
    if (next === -1) return false; // the last segment is the file itself
    if (DEFAULT_IGNORE_DIRS.has(rel.slice(at, next))) return true;
    at = next + 1;
  }
}

/**
 * One predicate for "the walk would have pruned this path", reusable by anything
 * that produces repo-relative paths of its own — above all the external
 * scanners, which get the raw repo bind-mounted and have never seen `--gitignore`.
 *
 * Built from the shared `walk`, `parseGitignore` and `isIgnored` primitives: the engine honours nested
 * `.gitignore` files as does `walkWithMeta`. A
 * filter that disagreed with the walker about what is ignored would replace one
 * inconsistency with a subtler one.
 *
 * `DEFAULT_IGNORE_DIRS` ALWAYS applies, with or without `--gitignore`.
 *
 * That set is not "what git ignores" — it is "what is not this repo's source",
 * and the walker has always skipped it unconditionally. The scanner filter did
 * not, so the two halves of one scan disagreed: the taint pass never looked
 * inside `node_modules/` or `.venv/`, while bandit, semgrep and gitleaks
 * reported freely from both. On the first large audit that was 561 of 1366
 * findings — 41 % of the whole run — of which 559 were refuted; bandit produced
 * 519 findings and 518 of them were inside a vendored tree. `--gitignore` did
 * not help, because `.next/` is not in that repo's `.gitignore` at all.
 *
 * `--include-vendored` turns it off, for the real case of auditing a vendored
 * blob on purpose.
 *
 * Returns `undefined` only when nothing at all would be pruned, so callers can
 * skip the work entirely.
 */
export function buildPruneMatcher(root: string, opts: PruneOptions): ((rel: string) => boolean) | undefined {
  const excludeRes = opts.exclude?.length ? opts.exclude.map(globToRe) : undefined;
  const vendored = !opts.includeVendored;
  const rules: EngineIgnoreRule[] = [];
  if (opts.gitignore) {
    const files = engineWalk(root, {
      ignoreDirs: [...DEFAULT_IGNORE_DIRS],
      gitignore: false,
      includeOversize: true,
      includeMinified: true,
      filter: ({ rel, directory }) => (directory ? rel.split("/").length <= GITIGNORE_MAX_DEPTH : rel.split("/").at(-1) === ".gitignore"),
    }).files.sort((a, b) => a.rel.split("/").length - b.rel.split("/").length || byStr(a.rel, b.rel));
    for (const file of files) {
      const baseRel = file.rel.includes("/") ? file.rel.slice(0, file.rel.lastIndexOf("/")) : "";
      try {
        rules.push(...engineParseGitignore(readFileSync(file.abs, "utf8"), baseRel));
      } catch {
        /* unreadable .gitignore — the rest still applies */
      }
    }
  }
  if (!excludeRes && !rules.length && !vendored) return undefined;
  return (rel: string): boolean => {
    if (vendored && underIgnoredDir(rel)) return true;
    if (excludeRes?.some((re) => re.test(rel))) return true;
    if (!rules.length && !excludeRes) return false;
    // git ignores everything UNDER an ignored directory, and `--exclude legacy`
    // leaves out what is in it; but both match the directory, not the files in
    // it. The walker gets this for free
    // by testing each directory as it descends and never entering an ignored
    // one; a path-only matcher has to walk the ancestors itself. Ancestors are
    // tested first because git will not let a negation re-include a file whose
    // parent directory is excluded.
    let at = -1;
    while ((at = rel.indexOf("/", at + 1)) !== -1) {
      const dir = rel.slice(0, at);
      if (excludeRes?.some((re) => re.test(dir)) || (rules.length && engineIsIgnored(rules, dir, true))) return true;
    }
    return rules.length > 0 && engineIsIgnored(rules, rel, false);
  };
}

/**
 * Expand brace alternation — `a/{x,y}.ts` → `["a/x.ts", "a/y.ts"]` — into the
 * plain globs `globToRe` understands. Nested braces expand recursively; an
 * unbalanced brace is left alone and matched literally, as before.
 *
 * Deliberately NOT folded into `globToRe`: `--include`/`--exclude` have shipped
 * with `{}` as literal characters, and quietly changing what a user's existing
 * pattern matches is not this function's job. Callers that want alternation opt
 * in by expanding first.
 */
export function expandBraces(pattern: string): string[] {
  const open = pattern.indexOf("{");
  if (open === -1) return [pattern];
  let depth = 0;
  let close = -1;
  for (let i = open; i < pattern.length; i++) {
    if (pattern[i] === "{") depth++;
    else if (pattern[i] === "}" && --depth === 0) {
      close = i;
      break;
    }
  }
  if (close === -1) return [pattern]; // unbalanced — literal, as before
  const head = pattern.slice(0, open);
  const tail = pattern.slice(close + 1);
  const parts: string[] = [];
  let level = 0;
  let start = open + 1;
  for (let i = open + 1; i < close; i++) {
    const ch = pattern[i];
    if (ch === "{") level++;
    else if (ch === "}") level--;
    else if (ch === "," && level === 0) {
      parts.push(pattern.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(pattern.slice(start, close));
  return parts.flatMap((alt) => expandBraces(head + alt + tail));
}

interface ScopeEntry {
  /** Plain dir/file prefix (no wildcards), e.g. "src/api" — used for dir pruning. */
  base: string;
  /** Compiled matcher when the scope contains a wildcard, else undefined. */
  re?: RegExp;
  raw: string;
}

/** Literal directory prefix of a glob (everything before the first wildcard, cut to
 *  the last slash) — the deepest directory guaranteed to be on the path. */
function literalBase(s: string): string {
  const clean = s.replace(/^\.\//, "").replace(/\/+$/, "");
  const wi = clean.search(/[*?]/);
  if (wi === -1) return clean;
  const lit = clean.slice(0, wi);
  const slash = lit.lastIndexOf("/");
  return slash === -1 ? "" : lit.slice(0, slash);
}

function toScopeEntries(scopes: string[]): ScopeEntry[] {
  return scopes.map((raw) => {
    const clean = raw.replace(/^\.\//, "").replace(/\/+$/, "");
    const hasWild = /[*?]/.test(clean);
    return { raw: clean, base: literalBase(clean), re: hasWild ? globToRe(clean) : undefined };
  });
}

/** Can a directory possibly contain something in scope? (Permissive — file-level
 *  matching is the precise filter; this only prunes clearly-unrelated trees.) */
function dirInScope(relDir: string, scopes: ScopeEntry[]): boolean {
  if (relDir === "") return true; // repo root
  for (const sc of scopes) {
    const base = sc.base;
    if (base === "") return true; // e.g. "**/*.js" — cannot prune by directory
    if (relDir === base) return true;
    if (relDir.startsWith(base + "/")) return true; // already inside the scope
    if (base.startsWith(relDir + "/")) return true; // on the way down to the scope
  }
  return false;
}

function fileInScope(rel: string, scopes: ScopeEntry[]): boolean {
  for (const sc of scopes) {
    if (sc.re) {
      if (sc.re.test(rel)) return true;
    } else if (rel === sc.raw || rel.startsWith(sc.raw + "/")) {
      return true;
    }
  }
  return false;
}

/** Recursively list files under `root`, skipping ignored dirs. Deterministic. */
export function walk(root: string, opts: WalkOptions = {}): WalkedFile[] {
  return walkWithMeta(root, opts).files;
}

/** How deep below the repo root a manifest is still considered part of it. Two
 *  levels covers the shapes that actually occur (`web/`, `packages/api/`) without
 *  wandering into vendored trees. */
const MANIFEST_MAX_DEPTH = 3;

/**
 * Every directory under `root` (root included) holding one of `names`, nearest
 * first, then alphabetically — the discovery the package-manager audits need.
 *
 * Checking only the repo root, as they used to, silently skips every monorepo:
 * on a repo with `web/pnpm-lock.yaml` and `api/poetry.lock`, `pnpm audit` was
 * reported as "no pnpm-lock.yaml" while the vendored package-checker — which
 * does walk the tree — found both and reported 49 advisories. A coverage hole
 * that reads as a clean result is worse than a loud failure.
 *
 * Bounded and dependency-aware: `DEFAULT_IGNORE_DIRS` keeps it out of
 * node_modules and friends, so a nested dependency's own lockfile is never
 * mistaken for a workspace.
 */
export function findManifestDirs(root: string, names: readonly string[], maxDepth = MANIFEST_MAX_DEPTH): string[] {
  const files = engineWalk(root, {
    ignoreDirs: [...DEFAULT_IGNORE_DIRS],
    gitignore: false,
    includeBinary: true,
    includeLockfiles: true,
    includeOversize: true,
    includeMinified: true,
    filter: ({ rel, directory }) => {
      const parts = rel.split("/");
      return directory ? parts.length <= maxDepth && !parts.at(-1)!.startsWith(".") : names.includes(parts.at(-1)!);
    },
  }).files;
  const found = new Map<string, number>();
  for (const file of files) found.set(dirname(file.abs), file.rel.split("/").length - 1);
  return [...found].sort(([a, da], [b, db]) => da - db || byStr(a, b)).map(([dir]) => dir);
}

/** As `walk`, but also reports whether `maxFiles` truncated the result. */
export function walkWithMeta(root: string, opts: WalkOptions = {}): WalkResult {
  const scopes = opts.scope?.length ? toScopeEntries(opts.scope) : undefined;
  const include = opts.include?.length ? opts.include.map(globToRe) : undefined;
  const exclude = opts.exclude?.length ? opts.exclude.map(globToRe) : undefined;
  const result = engineWalk(root, {
    ignoreDirs: [...(opts.ignoreDirs ?? DEFAULT_IGNORE_DIRS)],
    maxFileBytes: opts.maxBytes ?? MAX_FILE_BYTES,
    maxFiles: opts.maxFiles,
    gitignore: opts.gitignore === true,
    includeBinary: true,
    includeLockfiles: true,
    includeMinified: true,
    // A symlinked file is audited under its own path, like git tracks it.
    includeFileSymlinks: true,
    filter: ({ rel, directory }) => {
      if (exclude?.some((re) => re.test(rel))) return false;
      if (directory) return !scopes || dirInScope(rel, scopes);
      return (!scopes || fileInScope(rel, scopes)) && (!include || include.some((re) => re.test(rel)));
    },
  });
  const files = result.files.map(({ rel, abs, size, mtimeMs }) => ({ rel, abs, bytes: size, mtimeMs })).sort((a, b) => byStr(a.rel, b.rel));
  return { files, truncated: result.capped, totalSeen: files.length };
}

export function readText(abs: string): string {
  try {
    return readFileSync(abs, "utf8");
  } catch {
    return "";
  }
}
