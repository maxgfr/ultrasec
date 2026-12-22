import { findManifestDirs } from "../walk.js";

const CARGO_LOCKFILES = ["Cargo.lock"] as const;
import type { Finding } from "../types.js";
import type { ToolAdapter } from "./run.js";
import { makeToolFinding } from "./normalize.js";
import { deriveSeverity } from "./cvss.js";
import { completeReport, hasKey } from "./report-check.js";

// cargo-audit → RustSec advisories for Cargo.lock. Runs in the repo cwd. No
// severity label (derive from advisory.cvss vector, often null) and no CWE.
// Informational warnings (unmaintained/unsound/yanked/notice) become low findings.
export const cargoAudit: ToolAdapter = {
  name: "cargo-audit",
  category: "dep",
  // Gate on Cargo.lock (same pattern as pip-audit's requirements.txt gate):
  // without it, cargo-audit exits non-zero on every non-Rust repo and used to
  // surface as noisy "run failed" instead of a clean, expected skip.
  applicable: (repo) => (findManifestDirs(repo, CARGO_LOCKFILES).length ? null : "no Cargo.lock (checked the root and its subdirectories)"),
  workspaces: (repo) => findManifestDirs(repo, CARGO_LOCKFILES),
  argv: (_target, ctx) => ["audit", ...(ctx?.offline ? ["--no-fetch"] : []), "--format", "json"],
  // Exit 1 is "vulnerabilities found".
  report: (raw, exit) => completeReport(raw, exit, [1], hasKey("vulnerabilities")),
  parse(raw, _repo, ctx): Finding[] {
    // Prefix here, not after the fact: makeToolFinding derives the finding id from
    // this path, so a later re-anchor would collide two workspaces onto one id.
    const lockfile = ctx?.workspace ? `${ctx.workspace}/Cargo.lock` : "Cargo.lock";
    const data = JSON.parse(raw || "{}") as any;
    const out: Finding[] = [];

    for (const item of data.vulnerabilities?.list ?? []) {
      const adv = item.advisory ?? {};
      const pkg = item.package ?? {};
      const patched = (item.versions?.patched ?? []).join(", ");
      out.push(
        makeToolFinding({
          tool: "cargo-audit",
          category: "dep",
          ident: adv.id,
          title: adv.title || adv.id,
          severity: deriveSeverity(adv.cvss, "high"),
          message: `${pkg.name}@${pkg.version}: ${adv.title || adv.id}` + (patched ? ` (patched: ${patched})` : ""),
          file: lockfile,
          references: [adv.url, ...(adv.aliases ?? [])].filter(Boolean),
          pkg: pkg.name,
          version: pkg.version,
          aliases: adv.aliases ?? [], // RUSTSEC id is the ident; aliases carry the CVE
        }),
      );
    }

    const warnings = data.warnings ?? {};
    for (const kind of Object.keys(warnings)) {
      for (const w of warnings[kind] ?? []) {
        const adv = w.advisory ?? {};
        const pkg = w.package ?? {};
        out.push(
          makeToolFinding({
            tool: "cargo-audit",
            category: "dep",
            ident: adv.id || `${kind}:${pkg.name}`,
            title: adv.title || `${pkg.name} is ${kind}`,
            severity: "low",
            confidence: "low",
            message: `${pkg.name}@${pkg.version}: ${kind}${adv.title ? ` — ${adv.title}` : ""}`,
            file: lockfile,
            references: adv.url ? [adv.url] : [],
          }),
        );
      }
    }
    return out;
  },
};
