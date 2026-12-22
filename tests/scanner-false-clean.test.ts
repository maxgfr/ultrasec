import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runAdapter, toolStatus, type ToolAdapter } from "../src/tools/run.js";
import { bandit } from "../src/tools/bandit.js";
import { cargoAudit } from "../src/tools/cargo-audit.js";
import { checkov } from "../src/tools/checkov.js";
import { cppcheck } from "../src/tools/cppcheck.js";
import { gitleaks } from "../src/tools/gitleaks.js";
import { govulncheck } from "../src/tools/govulncheck.js";
import { grype } from "../src/tools/grype.js";
import { guarddog } from "../src/tools/guarddog.js";
import { hadolint } from "../src/tools/hadolint.js";
import { kingfisher } from "../src/tools/kingfisher.js";
import { osvScanner } from "../src/tools/osv.js";
import { exportPath, packageChecker } from "../src/tools/package-checker.js";
import { pipAudit } from "../src/tools/pip-audit.js";
import { npmAudit, pnpmAudit } from "../src/tools/pm-audit.js";
import { yarnReport } from "../src/tools/report-check.js";
import { semgrep } from "../src/tools/semgrep.js";
import { trivy } from "../src/tools/trivy.js";
import { trufflehog } from "../src/tools/trufflehog.js";
import { check } from "../src/check.js";
import { runScan } from "../src/commands/scan.js";
import { renderAuditReport } from "../src/render/audit-report.js";
import type { Dossier } from "../src/store.js";
import type { Manifest } from "../src/types.js";
import { parseArgs } from "../src/util.js";

// A scanner that failed must never read as "nothing found". Each case below is
// output a real tool prints on its way down; every one of them used to be
// recorded as `empty`, i.e. a scanner that looked and saw nothing.

let repo: string;
beforeEach(() => {
  repo = mkdtempSync(join(tmpdir(), "ultrasec-false-clean-"));
});
afterEach(() => rmSync(repo, { recursive: true, force: true }));

/** The adapter's own parsing and report check, over a process that prints `out`/`err` and exits `code`. */
function printing(adapter: ToolAdapter, out: string, code = 0, err = ""): ToolAdapter {
  return {
    ...adapter,
    applicable: undefined,
    enumerate: undefined,
    stage: undefined,
    workspaces: undefined,
    workspaceArgv: undefined,
    network: false,
    command: () => [process.execPath],
    argv: () => ["-e", `process.stdout.write(${JSON.stringify(out)}); process.stderr.write(${JSON.stringify(err)}); process.exitCode = ${code}`],
  };
}
const status = async (a: ToolAdapter) => toolStatus([await runAdapter(a, repo)])[0]!;

const NPM_DOWN = JSON.stringify({ message: "request failed", error: { code: "ECONNREFUSED", summary: "connect ECONNREFUSED 127.0.0.1:9", detail: "" } });
const SEMGREP_DOWN = JSON.stringify({
  version: "1.140.0",
  results: [],
  errors: [{ code: 7, level: "error", type: "SemgrepError", message: "Failed to download configuration" }],
  paths: { scanned: [] },
});
const GOVULN_CONFIG = JSON.stringify({ config: { protocol_version: "v1.0.0", scanner_name: "govulncheck" } });

describe("a scanner that died after printing something is FAILED, not empty", () => {
  it.each<[string, ToolAdapter, string, number, string, RegExp]>([
    ["npm audit, registry down", npmAudit, NPM_DOWN, 1, "", /ECONNREFUSED/],
    ["pnpm audit, registry error", pnpmAudit, JSON.stringify({ error: { code: "ERR_PNPM_AUDIT_BAD_RESPONSE", message: "responded with 503" } }), 1, "", /503/],
    ["semgrep, rules not downloaded", semgrep, SEMGREP_DOWN, 7, "", /Failed to download configuration/],
    ["govulncheck, module does not build", govulncheck, GOVULN_CONFIG, 1, "govulncheck: loading packages: no go.mod\n", /loading packages/],
    ["pip-audit, traceback on stdout", pipAudit, "Traceback (most recent call last)", 1, "", /not a JSON report/],
    ["grype, output cut", grype, '{"matches": [', 0, "", /not a JSON report/],
    ["kingfisher, not SARIF", kingfisher, "error: unknown flag --format", 2, "", /not a JSON report/],
    ["osv-scanner, broke after its JSON", osvScanner, '{"results":[]}', 127, "failed to query osv.dev", /osv\.dev/],
    ["trivy, silent exit 0", trivy, "", 0, "", /no report/],
    ["gitleaks, error with an empty list", gitleaks, "[]", 1, "failed to scan directory", /failed to scan/],
    ["bandit, usage error", bandit, "{}", 2, "", /exit 2/],
    ["checkov, an unrelated object", checkov, '{"message":"unauthorized"}', 0, "", /not a report/],
    ["hadolint, an error object", hadolint, '{"error":"boom"}', 1, "", /not a report/],
    ["cargo-audit, no vulnerabilities key", cargoAudit, "{}", 1, "", /not a report/],
    ["trufflehog, non-zero exit", trufflehog, '{"level":"error","msg":"x"}\n', 1, "scan failed", /scan failed/],
    ["cppcheck, bad arguments", cppcheck, "", 1, "cppcheck: error: unrecognized command line option\n", /unrecognized/],
    ["guarddog, crash", guarddog, "", 1, "Command verify is not supported\n", /not supported/],
  ])("%s", async (_name, adapter, out, code, err, why) => {
    const s = await status(printing(adapter, out, code, err));
    expect(s.status).toBe("failed");
    expect(s.note).toMatch(why);
  });

  it("still reads a complete report with nothing in it as empty", async () => {
    const ok: [ToolAdapter, string, number][] = [
      [npmAudit, '{"auditReportVersion":2,"vulnerabilities":{},"metadata":{}}', 0],
      [pnpmAudit, '{"actions":[],"advisories":{},"metadata":{}}', 0],
      [semgrep, '{"results":[],"errors":[],"paths":{"scanned":["a.js"]}}', 0],
      [govulncheck, GOVULN_CONFIG, 0],
      [pipAudit, '{"dependencies":[],"fixes":[]}', 0],
      [grype, '{"matches":[]}', 0],
      [kingfisher, '{"version":"2.1.0","runs":[]}', 0],
      [osvScanner, '{"results":[]}', 0],
      [trivy, '{"SchemaVersion":2,"ArtifactName":"."}', 0],
      [gitleaks, "[]", 0],
      [gitleaks, "null", 0],
      [bandit, '{"errors":[],"results":[]}', 0],
      [checkov, '{"passed":0,"failed":0,"skipped":0,"parsing_errors":0,"resource_count":0}', 0],
      [hadolint, "[]", 0],
      [cargoAudit, '{"vulnerabilities":{"found":false,"count":0,"list":[]},"warnings":{}}', 0],
      [trufflehog, "", 0],
      [cppcheck, "", 0],
      [guarddog, "[]", 0],
    ];
    for (const [adapter, out, code] of ok) expect((await status(printing(adapter, out, code))).status, adapter.name).toBe("empty");
  });

  it("yarn: an error line, or classic output without its summary, is a failure", () => {
    const ok = { code: 0, stderr: "" };
    expect(yarnReport('{"type":"error","data":"An unexpected error occurred: getaddrinfo ENOTFOUND"}', { code: 1, stderr: "" }, false).failed).toMatch(
      /ENOTFOUND/,
    );
    expect(yarnReport('{"type":"info","data":"x"}', ok, false).failed).toMatch(/summary/);
    expect(yarnReport('{"type":"auditSummary","data":{"vulnerabilities":{}}}', ok, false)).toEqual({});
    expect(yarnReport("", ok, true)).toEqual({});
    expect(yarnReport("", { code: 1, stderr: "registry down" }, true).failed).toMatch(/registry down/);
  });

  it("package-checker: no report, or one that loaded no feed, is a failure", async () => {
    mkdirSync(join(exportPath(), ".."), { recursive: true });
    rmSync(exportPath(), { force: true });
    expect((await status(printing(packageChecker, "❌ Error", 2))).status).toBe("failed");
    const reasons = { vulnerabilities: [], incomplete: true, incomplete_reasons: ["no vulnerability data source could be loaded"] };
    writeFileSync(exportPath(), JSON.stringify({ ...reasons, sources: [{ status: "missing" }] }));
    expect(await status(printing(packageChecker, "scan finished", 3))).toMatchObject({
      status: "failed",
      note: expect.stringMatching(/no vulnerability data source/),
    });
    writeFileSync(exportPath(), JSON.stringify({ ...reasons, incomplete_reasons: ["1 project file(s) could not be read"], sources: [{ status: "loaded" }] }));
    expect(await status(printing(packageChecker, "scan finished", 3))).toMatchObject({ status: "empty", degraded: expect.stringMatching(/could not be read/) });
  });
});

describe("a scan over less than the whole repo says so", () => {
  it("counts the files semgrep, bandit and checkov gave up on", async () => {
    const warn = { level: "warn", type: "Timeout", path: "a.js", message: "Timeout when running rule x on a.js" };
    expect((await status(printing(semgrep, JSON.stringify({ results: [], errors: [warn] })))).degraded).toMatch(/1 file/);
    const err = { filename: "a.py", reason: "syntax error while parsing AST from file" };
    expect((await status(printing(bandit, JSON.stringify({ results: [], errors: [err] })))).degraded).toMatch(/a\.py/);
    const block = { check_type: "terraform", results: { failed_checks: [], parsing_errors: ["/main.tf"] } };
    expect((await status(printing(checkov, JSON.stringify(block)))).degraded).toMatch(/main\.tf/);
  });

  const perWorkspace = (script: string): ToolAdapter => {
    for (const d of ["good", "bad"]) mkdirSync(join(repo, d));
    return { ...printing(npmAudit, ""), argv: () => ["-e", script], workspaces: () => [join(repo, "good"), join(repo, "bad")] };
  };
  const CLEAN = '{"auditReportVersion":2,"vulnerabilities":{}}';

  it("names the workspace that was not audited when another one was", async () => {
    const s = await status(perWorkspace(`process.stdout.write(process.cwd().endsWith("bad") ? ${JSON.stringify(NPM_DOWN)} : ${JSON.stringify(CLEAN)})`));
    expect(s.status).toBe("empty");
    expect(s.degraded).toMatch(/1 of 2 workspace\(s\) NOT audited — bad: .*ECONNREFUSED/);
  });

  it("is FAILED, not skipped, when every workspace failed", async () => {
    const s = await status(perWorkspace(`process.stdout.write(${JSON.stringify(NPM_DOWN)})`));
    expect(s.status).toBe("failed");
  });
});

describe("guarddog verify", () => {
  // https://github.com/DataDog/guarddog — scanner.py returns
  // {dependency, version, result: {issues, errors, results}} per package, and
  // analyzer.py lists every rule, with null or {} for the ones that did not match.
  const row = (results: object, errors = {}) => ({ dependency: "reqeusts", version: "1.0.0", result: { issues: 1, errors, results } });

  it("reads the nested result, and only the rules that matched", () => {
    const fs = guarddog.parse(JSON.stringify([row({ typosquatting: "similar to requests", "exec-base64": {}, "empty-information": null })]), repo);
    expect(fs.map((f) => f.title)).toEqual(["Malicious-package heuristic: typosquatting — reqeusts"]);
    expect(fs[0]!.version).toBe("1.0.0");
  });

  it("says when a package could not be checked", async () => {
    const s = await status(printing(guarddog, JSON.stringify([row({}, { "download-package": "404" })])));
    expect(s.degraded).toMatch(/reqeusts: 404/);
  });

  it("names the ecosystems it did not check: one run covers one", async () => {
    writeFileSync(join(repo, "package.json"), "{}");
    expect((await status(printing(guarddog, "[]"))).degraded).toBeUndefined();
    writeFileSync(join(repo, "requirements.txt"), "requests\n");
    expect(await status(printing(guarddog, "[]"))).toMatchObject({ status: "empty", degraded: "only npm packages were checked, not pypi" });
  });
});

describe("what the reader sees", () => {
  type Status = NonNullable<Manifest["toolStatus"]>[number];
  const dossier = (toolStatus: Status[]): Dossier => ({
    manifest: {
      version: "9.9.9",
      schemaVersion: 11,
      repo: "/repo",
      generatedNote: "",
      languages: [],
      toolsRun: toolStatus.filter((s) => s.status === "ran" || s.status === "empty").map((s) => s.name),
      toolStatus,
      counts: { findings: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } },
    },
    findings: [],
    graph: { files: [], edges: [], symbolDefs: {} },
  });
  const section = (md: string, title: string) => md.split(/^## /m).find((s) => /^\d+\. /.test(s) && (s.split("\n")[0] ?? "").includes(title)) ?? "";

  it("a failed dependency scanner turns the empty section into 'not checked' and the status into a warning", () => {
    const md = renderAuditReport(dossier([{ name: "trivy", status: "failed", note: "run failed: DB error" }]), { grounding: { ok: true, dangling: 0 } });
    expect(md).toMatch(/\*\*Status:\*\* ⚠️ .*trivy.*not checked/);
    expect(md).not.toContain("_No live dependency advisory._");
    expect(section(md, "Dependencies")).toMatch(/\*\*Not checked\*\*.*trivy failed/);
  });

  it("keeps 'none' when a scanner of that kind completed", () => {
    const md = renderAuditReport(dossier([{ name: "trivy", status: "empty", findings: 0 }]), { grounding: { ok: true, dangling: 0 } });
    expect(md).toContain("**Status:** ✅");
    expect(md).toContain("_No live dependency advisory._");
  });

  it("names what was missed when a scanner of that kind completed and another did not", () => {
    const deps = (st: Status[]) => section(renderAuditReport(dossier(st), { grounding: { ok: true, dangling: 0 } }), "Dependencies");
    expect(deps([{ name: "npm-audit", status: "empty", findings: 0, degraded: "1 of 2 workspace(s) NOT audited — api: ECONNREFUSED" }])).toMatch(
      /Partly checked:\*\* npm-audit: 1 of 2 workspace\(s\) NOT audited/,
    );
    expect(
      deps([
        { name: "trivy", status: "empty", findings: 0 },
        { name: "pip-audit", status: "failed" },
      ]),
    ).toMatch(/Partly checked:\*\* pip-audit failed/);
  });

  it("does not read a narrower scanner, or an earlier merged pass, as the kind being checked", () => {
    const deps = (d: Dossier) => section(renderAuditReport(d, { grounding: { ok: true, dangling: 0 } }), "Dependencies");
    expect(deps(dossier([{ name: "guarddog", status: "empty", findings: 0 }]))).toMatch(/\*\*Not checked\*\*.*only guarddog ran/);
    const merged = dossier([{ name: "trivy", status: "failed" }]);
    merged.manifest.toolsRun = ["trivy"]; // completed in the pass this one was merged into
    expect(deps(merged)).toMatch(/\*\*Not checked\*\*.*trivy failed/);
  });

  it("check names the dead scanner without failing the citation gate", () => {
    const r = check(dossier([{ name: "gitleaks", status: "failed" }]), { repo });
    expect(r.ok).toBe(true);
    expect(r.messages.join("\n")).toMatch(/gitleaks.*missing, not clean/);
  });

  it("rejects a misspelled --tools name instead of running no scanner at all", async () => {
    const code = await runScan(parseArgs(["scan", "--repo", repo, "--out", join(repo, "run"), "--tools", "semgerp"]));
    expect(code).toBe(2);
  });
});
