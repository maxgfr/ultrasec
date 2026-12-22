import type { Finding } from "../types.js";
import type { ToolAdapter } from "./run.js";
import { makeToolFinding, parseJsonStream, cvesIn } from "./normalize.js";
import { exitProblem } from "./report-check.js";

// govulncheck → reachability-aware Go vulnerabilities. Output is a STREAM of
// concatenated JSON objects, each holding one of {config,progress,osv,finding}.
// Correlate finding.osv → the matching osv.id; trace[0] is the vulnerable call
// site (innermost frame). No severity/CWE — default reachable findings to high.
export const govulncheck: ToolAdapter = {
  name: "govulncheck",
  category: "dep",
  streaming: true,
  network: true, // reads vuln.go.dev on every run
  argv: () => ["-json", "./..."],
  // `-json` exits 0 with or without findings. It prints its config line BEFORE
  // loading the packages, so a module that does not build still leaves output.
  report(raw, exit) {
    const failed = exitProblem(exit);
    if (failed) return { failed };
    return parseJsonStream(raw).some((m: any) => m?.config) ? {} : { failed: "no govulncheck report on stdout" };
  },
  parse(raw): Finding[] {
    const msgs = parseJsonStream(raw) as any[];
    const osvById = new Map<string, any>();
    for (const m of msgs) if (m?.osv?.id) osvById.set(m.osv.id, m.osv);

    const out: Finding[] = [];
    const seen = new Set<string>();
    for (const m of msgs) {
      const f = m?.finding;
      if (!f?.osv) continue;
      const osv = osvById.get(f.osv) ?? {};
      const top = (f.trace ?? [])[0] ?? {};
      // De-dup per (advisory, call-site) — the same OSV can be reachable via
      // several distinct sites, each a finding worth its own location.
      const key = `${f.osv}:${top.position?.filename ?? ""}:${top.position?.line ?? ""}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const reachable = Boolean(top.function && top.position);
      const refs = (osv.references ?? []).map((r: any) => r.url).filter(Boolean);
      const mod = osv.affected?.[0]?.package?.name;
      out.push(
        makeToolFinding({
          tool: "govulncheck",
          category: "dep",
          ident: f.osv,
          title: osv.summary || f.osv,
          severity: reachable ? "high" : "medium",
          confidence: reachable ? "high" : "low",
          message:
            `${osv.summary || f.osv}` +
            (f.fixed_version ? ` (fixed in ${f.fixed_version})` : "") +
            (reachable ? ` — reachable via ${top.package}.${top.function}` : " — imported, reachability not proven"),
          file: top.position?.filename,
          line: top.position?.line,
          references: refs,
          pkg: mod || top.package,
          // GO-id is the ident; osv.aliases carries the CVE/GHSA — the join key.
          aliases: [...(osv.aliases ?? []), ...cvesIn(refs, osv.summary)],
        }),
      );
    }
    return out;
  },
};
