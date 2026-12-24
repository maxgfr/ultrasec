import type { Finding } from "../types.js";
import type { ToolAdapter } from "./run.js";
import { makeToolFinding, firstCwe, cvesIn } from "./normalize.js";
import { deriveSeverity } from "./cvss.js";
import { compareVersions } from "../deps.js";
import { exitProblem, hasKey, jsonReport } from "./report-check.js";

/**
 * The lowest fixed version above the installed one. An advisory lists one fix per
 * maintained branch, sometimes for several packages, and commits for git ranges.
 */
function fixedAfter(vuln: any, name: string, version: string | undefined): string | undefined {
  const all: any[] = vuln.affected ?? [];
  const own = all.filter((a) => a.package?.name === name);
  const fixes: string[] = (own.length ? own : all)
    .flatMap((a) => (a.ranges ?? []).filter((r: any) => r.type !== "GIT").flatMap((r: any) => (r.events ?? []).map((e: any) => e.fixed)))
    .filter(Boolean)
    .map(String)
    .filter((f) => !version || compareVersions(f, version) > 0);
  return fixes.length ? fixes.reduce((a, b) => (compareVersions(a, b) <= 0 ? a : b)) : undefined;
}

// osv-scanner → dependency vulnerabilities (lockfile-driven). Deeply nested:
// results[].packages[].vulnerabilities[]. Severity is not a label — derive it
// from groups[].max_severity (CVSS score string) or database_specific.severity.
export const osvScanner: ToolAdapter = {
  name: "osv-scanner",
  category: "dep",
  dockerImage: "ghcr.io/google/osv-scanner:latest",
  // v2 CLI: `scan source` walks a directory for lockfiles/manifests. JSON → stdout.
  // It queries osv.dev unless told to use the database downloaded earlier; with
  // neither, it says so and fails.
  argv: (target, ctx) => ["scan", "source", ...(ctx?.offline ? ["--offline"] : []), "--recursive", "--format", "json", target],
  nothingToScan: {
    pattern: /No package sources found/,
    note: "no lockfile or manifest osv-scanner reads (checked the root and its subdirectories)",
  },
  // Exit 1 is "vulnerabilities found"; 127 is a scan that broke after writing JSON.
  report(raw, exit) {
    const failed = exitProblem(exit, [1]);
    return failed ? { failed } : jsonReport(raw, hasKey("results"));
  },
  parse(raw): Finding[] {
    const data = JSON.parse(raw || "{}") as any;
    const out: Finding[] = [];
    for (const res of data.results ?? []) {
      const src: string = res.source?.path ?? "";
      for (const pkg of res.packages ?? []) {
        const name = pkg.package?.name;
        const version = pkg.package?.version;
        const groupSev = new Map<string, string>();
        for (const g of pkg.groups ?? []) for (const id of g.ids ?? []) groupSev.set(id, g.max_severity);
        for (const v of pkg.vulnerabilities ?? []) {
          const db = v.database_specific ?? {};
          const sevStr: string = groupSev.get(v.id) || db.severity || "";
          const fixed = fixedAfter(v, name, version);
          const refs = (v.references ?? []).map((r: any) => r.url).filter(Boolean);
          out.push(
            makeToolFinding({
              tool: "osv-scanner",
              category: "dep",
              ident: v.id,
              title: v.summary || v.id,
              severity: deriveSeverity(sevStr, "medium"),
              message: `${name}@${version}: ${v.summary || v.id}` + (fixed ? ` (fixed in ${fixed})` : ""),
              file: src,
              cwe: firstCwe(db.cwe_ids),
              references: refs,
              pkg: name,
              version,
              ...(fixed ? { fixedVersion: fixed } : {}),
              // v.id is usually a GHSA; v.aliases carries the CVE — the join key.
              aliases: [...(v.aliases ?? []), ...cvesIn(refs)],
            }),
          );
        }
      }
    }
    return out;
  },
};
