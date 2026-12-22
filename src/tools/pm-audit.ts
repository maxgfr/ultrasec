import { existsSync } from "node:fs";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import type { Finding } from "../types.js";
import type { RunContext, ToolAdapter } from "./run.js";
import { makeToolFinding, normalizeSeverity, firstCwe, cvesIn, parseJsonStream } from "./normalize.js";
import { detect } from "./registry.js";
import { completeReport, hasKey, packageManagerError, yarnReport } from "./report-check.js";
import { findManifestDirs } from "../walk.js";

const NPM_LOCKFILES = ["package-lock.json", "npm-shrinkwrap.json"] as const;
const PNPM_LOCKFILES = ["pnpm-lock.yaml"] as const;
const YARN_LOCKFILES = ["yarn.lock"] as const;

// Native package-manager registry audits (npm/pnpm/yarn) — the vulnerability
// data every JS project already has a client for, no extra scanner install.
// All three query the registry on every run (network: true, skipped under
// --offline) and all exit non-zero when they find something (the runner
// already recovers stdout on non-zero exit — see src/tools/run.ts `exec`).
//
// Monorepos: the lockfile is often NOT at the repo root (web/pnpm-lock.yaml,
// packages/*/package-lock.json). Gating on the root alone reported "no
// pnpm-lock.yaml" — indistinguishable from a repo with no JS at all — while the
// vendored package-checker, which walks the tree, found the same lockfiles and
// reported 49 advisories. Both `applicable` and `workspaces` now use the shared
// `findManifestDirs` walk, so the audits run where the manifests actually are.

/** Extract a GHSA slug ("GHSA-xxxx-xxxx-xxxx") out of an advisory URL, if any. */
function ghsaFromUrl(url: unknown): string | undefined {
  const m = /GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}/i.exec(String(url ?? ""));
  return m ? m[0].toUpperCase() : undefined;
}

function parseJson(raw: string): any {
  try {
    return JSON.parse(raw || "{}");
  } catch {
    return null;
  }
}

// ── npm 6 / pnpm shared advisory shape ──────────────────────────────────────
// `{advisories: {"<id>": {module_name, findings: [{version}], severity, title,
// url, cves?, cwe?, github_advisory_id?}}}`. pnpm's own audit emits this exact
// legacy shape regardless of the pnpm version installed. Also reused by the
// yarn-classic dialect below, one advisory object at a time.

function npmV6AdvisoryFinding(tool: string, id: string, a: any, lockfile: string): Finding {
  const pkg = a?.module_name;
  const version = (a?.findings ?? [])[0]?.version;
  const ghsa = (a?.github_advisory_id ? String(a.github_advisory_id).toUpperCase() : undefined) || ghsaFromUrl(a?.url);
  const cves = [...(Array.isArray(a?.cves) ? a.cves : []), ...cvesIn(a?.title, a?.url)];
  const aliases = [ghsa, ...cves].filter(Boolean) as string[];
  // Prefer a cross-referenceable id (GHSA/CVE) as the `ident` — npm's own
  // internal numeric advisory id (module-private, no other tool ever reports
  // it) would otherwise leak into `aliases` via makeToolFinding as pure noise.
  const ident = ghsa || cves[0] || String(a?.id ?? id);
  return makeToolFinding({
    tool,
    category: "dep",
    ident,
    title: a?.title || `${pkg}: advisory ${id}`,
    severity: normalizeSeverity(a?.severity, "medium"),
    message: `${pkg}${version ? `@${version}` : ""}: ${a?.title || id}`,
    file: lockfile,
    cwe: firstCwe(a?.cwe),
    references: [a?.url].filter(Boolean),
    pkg,
    version,
    aliases,
  });
}

/** npm 6 AND pnpm shape. `tool` names the producing adapter (npm-audit vs
 *  pnpm-audit) so `sources`/`tool` on the resulting findings stay accurate. */
export function parseNpmV6Advisories(data: any, lockfile: string, tool: string): Finding[] {
  const advisories = data?.advisories;
  if (!advisories || typeof advisories !== "object") return [];
  const out: Finding[] = [];
  for (const id of Object.keys(advisories)) {
    const a = advisories[id];
    if (!a) continue;
    out.push(npmV6AdvisoryFinding(tool, id, a, lockfile));
  }
  return out;
}

// ── npm 7+ shape ─────────────────────────────────────────────────────────────
// `{auditReportVersion: 2, vulnerabilities: {"<name>": {severity, via: [...]}}}`.
// Each `via` entry is either a nested advisory object OR a bare string naming a
// transitive dependency that carries the vuln further up the tree — those
// string pointers are NOT a distinct advisory and must be skipped, or the same
// advisory would be double-counted once per hop.

/** npm 7+ (`auditReportVersion: 2`) shape. Always attributed to npm-audit —
 *  only npmAudit dispatches to this shape. */
export function parseNpmV7(data: any, lockfile: string): Finding[] {
  const vulns = data?.vulnerabilities;
  if (!vulns || typeof vulns !== "object") return [];
  const out: Finding[] = [];
  for (const name of Object.keys(vulns)) {
    const v = vulns[name];
    if (!v) continue;
    for (const via of Array.isArray(v.via) ? v.via : []) {
      // String entries are transitive pointers, not advisory objects — skip.
      if (!via || typeof via !== "object") continue;
      const pkg = via.name || name;
      const ghsa = ghsaFromUrl(via.url);
      const cves = cvesIn(via.title, via.url);
      const aliases = [ghsa, ...cves].filter(Boolean) as string[];
      const ident = ghsa || cves[0] || String(via.source ?? `${pkg}:${via.title ?? ""}`);
      out.push(
        makeToolFinding({
          tool: "npm-audit",
          category: "dep",
          ident,
          title: via.title || `${pkg} advisory`,
          // via.severity is the specific advisory's label; fall back to the
          // parent vulnerabilities[name].severity when the via entry omits it.
          severity: normalizeSeverity(via.severity ?? v.severity, "medium"),
          // No reliably-present installed version in this shape — the range
          // the advisory applies to carries the same signal in the message.
          message: `${pkg}${via.range ? `@${via.range}` : ""}: ${via.title || ident}`,
          file: lockfile,
          cwe: firstCwe(via.cwe),
          references: [via.url].filter(Boolean),
          pkg,
          aliases,
        }),
      );
    }
  }
  return out;
}

/** Resolve which npm lockfile is present in the audited directory (package-lock.json
 *  is preferred; npm-shrinkwrap.json is the legacy alternative). */
function npmLockfileName(dir: string): string {
  if (!existsSync(join(dir, "package-lock.json")) && existsSync(join(dir, "npm-shrinkwrap.json"))) return "npm-shrinkwrap.json";
  return "package-lock.json";
}

/**
 * Repo-relative path of the lockfile this invocation audited.
 *
 * The prefix has to be applied HERE, not to the finished findings: `makeToolFinding`
 * derives the finding id from this path, so a later re-anchor would leave every
 * workspace's copy of an advisory sharing one id, and every citation pointing at a
 * root-level lockfile that may not exist.
 */
function lockfileIn(ctx: RunContext | undefined, name: string): string {
  const ws = ctx?.workspace;
  return ws ? `${ws}/${name}` : name;
}

/** Absolute directory being audited (the workspace, or the repo root). */
function auditedDir(repo: string, ctx?: RunContext): string {
  return ctx?.workspace ? join(repo, ctx.workspace) : repo;
}

export const npmAudit: ToolAdapter = {
  name: "npm-audit",
  category: "dep",
  network: true,
  command: () => (detect("npm").installed ? ["npm"] : null),
  applicable: (repo) => (findManifestDirs(repo, NPM_LOCKFILES).length ? null : "no package-lock.json (checked the root and its subdirectories)"),
  workspaces: (repo) => findManifestDirs(repo, NPM_LOCKFILES),
  argv: () => ["audit", "--json"],
  // Exit 1 is "vulnerabilities found" — or a refused audit, which `packageManagerError` names.
  report: (raw, exit) => completeReport(raw, exit, [1], hasKey("auditReportVersion", "advisories", "vulnerabilities"), packageManagerError),
  parse(raw, repo, ctx): Finding[] {
    const data = parseJson(raw);
    if (!data || typeof data !== "object") return [];
    const lockfile = lockfileIn(ctx, npmLockfileName(auditedDir(repo, ctx)));
    if (data.auditReportVersion === 2) return parseNpmV7(data, lockfile);
    if (data.advisories) return parseNpmV6Advisories(data, lockfile, "npm-audit");
    return [];
  },
};

export const pnpmAudit: ToolAdapter = {
  name: "pnpm-audit",
  category: "dep",
  network: true,
  command: () => (detect("pnpm").installed ? ["pnpm"] : null),
  applicable: (repo) => (findManifestDirs(repo, PNPM_LOCKFILES).length ? null : "no pnpm-lock.yaml (checked the root and its subdirectories)"),
  workspaces: (repo) => findManifestDirs(repo, PNPM_LOCKFILES),
  argv: () => ["audit", "--json"],
  report: (raw, exit) => completeReport(raw, exit, [1], hasKey("advisories"), packageManagerError),
  parse(raw, _repo, ctx): Finding[] {
    const data = parseJson(raw);
    if (!data || typeof data !== "object") return [];
    // pnpm's registry audit emits the same legacy shape as npm 6, regardless
    // of the pnpm version installed.
    return parseNpmV6Advisories(data, lockfileIn(ctx, "pnpm-lock.yaml"), "pnpm-audit");
  },
};

// ── yarn: classic (v1) vs berry (v2+) — different binary AND different output
// dialect, both gated behind one real-version probe ───────────────────────────

let yarnMajorCache: number | null | undefined; // undefined = not probed yet this process

/** `yarn --version` → major version, or null when yarn is absent / the probe
 *  fails / the output doesn't parse. Never throws. Memoized: probed once per
 *  process so command()/argv() (both called per run) always agree. */
function yarnMajor(): number | null {
  if (yarnMajorCache !== undefined) return yarnMajorCache;
  try {
    const out = execFileSync("yarn", ["--version"], { stdio: ["ignore", "pipe", "ignore"], timeout: 5000 })
      .toString()
      .trim();
    const major = Number.parseInt(out.split(".")[0] ?? "", 10);
    yarnMajorCache = Number.isFinite(major) ? major : null;
  } catch {
    yarnMajorCache = null;
  }
  return yarnMajorCache;
}

function yarnBerryFinding(entry: any, lockfile: string): Finding | null {
  const pkg = entry?.value;
  if (typeof pkg !== "string" || !pkg) return null;
  const c = entry?.children ?? {};
  const ghsa = ghsaFromUrl(c.URL);
  const cves = cvesIn(c.Issue, c.URL);
  const aliases = [ghsa, ...cves].filter(Boolean) as string[];
  const treeVersions = c["Tree Versions"];
  const version = Array.isArray(treeVersions) ? treeVersions[0] : undefined;
  const ident = String(c.ID ?? ghsa ?? cves[0] ?? pkg);
  const vulnerable = c["Vulnerable Versions"];
  return makeToolFinding({
    tool: "yarn-audit",
    category: "dep",
    ident,
    title: c.Issue || `${pkg} advisory`,
    severity: normalizeSeverity(c.Severity, "medium"),
    message: `${pkg}${version ? `@${version}` : ""}: ${c.Issue || ident}` + (vulnerable ? ` (vulnerable: ${vulnerable})` : ""),
    file: lockfile,
    references: [c.URL].filter(Boolean),
    pkg,
    version,
    aliases,
  });
}

export const yarnAudit: ToolAdapter = {
  name: "yarn-audit",
  category: "dep",
  network: true,
  streaming: true,
  applicable: (repo) => (findManifestDirs(repo, YARN_LOCKFILES).length ? null : "no yarn.lock (checked the root and its subdirectories)"),
  workspaces: (repo) => findManifestDirs(repo, YARN_LOCKFILES),
  command: () => {
    const major = yarnMajor();
    if (major === null) return null;
    return major >= 2 ? ["yarn", "npm"] : ["yarn"];
  },
  argv: () => {
    const major = yarnMajor();
    return major !== null && major >= 2 ? ["audit", "--json", "--recursive"] : ["audit", "--json"];
  },
  report: (raw, exit) => yarnReport(raw, exit, (yarnMajor() ?? 1) >= 2),
  parse(raw, _repo, ctx): Finding[] {
    try {
      const lockfile = lockfileIn(ctx, "yarn.lock");
      const lines = raw ? (parseJsonStream(raw) as any[]) : [];
      const out: Finding[] = [];
      for (const m of lines) {
        if (!m || typeof m !== "object") continue;
        // classic: {type: "auditAdvisory", data: {advisory: {...npm-v6 shape}}}
        if (m.type === "auditAdvisory" && m.data?.advisory) {
          const a = m.data.advisory;
          out.push(npmV6AdvisoryFinding("yarn-audit", String(a.id ?? ""), a, lockfile));
          continue;
        }
        // berry: {value: "<pkg>", children: {ID, Issue, URL, Severity, ...}}
        if (typeof m.value === "string" && m.children && typeof m.children === "object") {
          const f = yarnBerryFinding(m, lockfile);
          if (f) out.push(f);
        }
        // Anything else (auditSummary, info lines, …) is skipped silently.
      }
      return out;
    } catch {
      return [];
    }
  },
};
