import { describe, it, expect } from "vitest";
import { readFileSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { trivy } from "../src/tools/trivy.js";
import { gitleaks } from "../src/tools/gitleaks.js";
import { osvScanner } from "../src/tools/osv.js";
import { semgrep, opengrep } from "../src/tools/semgrep.js";
import { cargoAudit } from "../src/tools/cargo-audit.js";
import { govulncheck } from "../src/tools/govulncheck.js";
import { cvssBaseScore, scoreToSeverity, deriveSeverity } from "../src/tools/cvss.js";
import { parseJsonStream } from "../src/tools/normalize.js";

const fix = (name: string) => readFileSync(join(import.meta.dirname, "fixtures", "tool-output", name), "utf8");

describe("trivy adapter", () => {
  const f = trivy.parse(fix("trivy.json"), "/repo");
  it("produces a dep, a secret, and a config finding", () => {
    expect(f.map((x) => x.category).sort()).toEqual(["config", "dep", "secret"]);
  });
  it("maps the CVE with CWE, severity and fix info", () => {
    const dep = f.find((x) => x.category === "dep")!;
    expect(dep.severity).toBe("high");
    expect(dep.cwe).toBe("CWE-78");
    expect(dep.message).toContain("4.17.21");
    expect(dep.tool).toBe("trivy");
  });
  it("attaches the Result.Target as the secret/config location", () => {
    const secret = f.find((x) => x.category === "secret")!;
    expect(secret.severity).toBe("critical");
    expect(secret.sink).toEqual({ file: "app/config.py", line: 12 });
    const cfg = f.find((x) => x.category === "config")!;
    expect(cfg.sink).toEqual({ file: "Dockerfile", line: 1 });
  });
  it("tolerates missing Results", () => {
    expect(trivy.parse("{}", "/repo")).toEqual([]);
    expect(trivy.parse("", "/repo")).toEqual([]);
  });
});

describe("gitleaks adapter", () => {
  const f = gitleaks.parse(fix("gitleaks.json"), "/repo");
  it("maps a secret with a fixed high severity and CWE-798", () => {
    expect(f).toHaveLength(1);
    expect(f[0]!.category).toBe("secret");
    expect(f[0]!.severity).toBe("high");
    expect(f[0]!.cwe).toBe("CWE-798");
    expect(f[0]!.sink).toEqual({ file: "README.md", line: 70 });
  });
  it("tolerates an empty array", () => {
    expect(gitleaks.parse("[]", "/repo")).toEqual([]);
  });
});

/** The one finding of a single vulnerability, as osv-scanner reports it. */
const osvOne = (pkg: { name: string; version: string }, vuln: object, group: object) =>
  osvScanner.parse(
    JSON.stringify({ results: [{ source: { path: "/repo/package-lock.json" }, packages: [{ package: pkg, vulnerabilities: [vuln], groups: [group] }] }] }),
    "/repo",
  )[0]!;

describe("osv-scanner adapter", () => {
  const f = osvScanner.parse(fix("osv-scanner.json"), "/repo");
  it("derives severity from groups.max_severity and pulls cwe + fix", () => {
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe("high"); // 7.2 → high
    expect(f[0]!.cwe).toBe("CWE-77");
    expect(f[0]!.message).toContain("4.17.21");
    expect(f[0]!.references).toContain("https://nvd.nist.gov/vuln/detail/CVE-2021-23337");
  });
  it("falls back to the advisory's own severity when the group has no score", () => {
    const f = osvOne({ name: "p", version: "1.0.0" }, { id: "GHSA-x", database_specific: { severity: "CRITICAL" } }, { ids: ["GHSA-x"], max_severity: "" });
    expect(f.severity).toBe("critical");
  });
  it("names the fix that follows the installed version", () => {
    const range = (fixed: string, type = "SEMVER") => ({ type, events: [{ introduced: "0" }, { fixed }] });
    const vuln = {
      id: "GHSA-x",
      affected: [
        { package: { name: "p" }, ranges: [range("6367c36acbbd4c8a", "GIT"), range("5.7.2")] },
        { package: { name: "p" }, ranges: [range("7.5.2")] },
        { package: { name: "p" }, ranges: [range("8.0.1")] },
        { package: { name: "p-esm" }, ranges: [range("7.4.0")] },
      ],
    };
    const at = (version: string) => osvOne({ name: "p", version }, vuln, { ids: ["GHSA-x"], max_severity: "7.5" });
    expect(at("7.3.0").fixedVersion).toBe("7.5.2");
    expect(at("5.0.0").fixedVersion).toBe("5.7.2");
    expect(at("9.0.0").fixedVersion).toBeUndefined();
    expect(at("9.0.0").message).not.toContain("fixed in");
  });
});

describe("semgrep / opengrep adapters", () => {
  it("maps ERROR→high, sets file/line and parses CWE from metadata", () => {
    const f = semgrep.parse(fix("semgrep.json"), "/repo");
    expect(f).toHaveLength(1);
    expect(f[0]!.category).toBe("sast");
    expect(f[0]!.severity).toBe("high");
    expect(f[0]!.cwe).toBe("CWE-78");
    expect(f[0]!.sink).toEqual({ file: "src/app.py", line: 42 });
  });
  it("opengrep shares the schema", () => {
    const f = opengrep.parse(fix("semgrep.json"), "/repo");
    expect(f[0]!.tool).toBe("opengrep");
    expect(f[0]!.severity).toBe("high");
  });
});

describe("cargo-audit adapter", () => {
  const f = cargoAudit.parse(fix("cargo-audit.json"), "/repo");
  it("emits the vulnerability with CVSS-derived severity + an unmaintained warning", () => {
    const vuln = f.find((x) => x.title.includes("segfault"))!;
    expect(vuln.severity).toBe("medium"); // CVSS:3.1/.../A:H → ~6.2
    expect(vuln.message).toContain("0.2.23");
    const warn = f.find((x) => x.title.includes("Unmaintained"))!;
    expect(warn.severity).toBe("low");
  });

  // MINOR 8: gate on Cargo.lock (pip-audit's requirements.txt pattern) so a
  // non-Rust repo gets a clean skip instead of a noisy "run failed".
  it("applicable(): null (run) when Cargo.lock exists, a skip note otherwise", () => {
    const withLock = mkdtempSync(join(tmpdir(), "ultrasec-cargo-audit-"));
    writeFileSync(join(withLock, "Cargo.lock"), "# This file is automatically @generated by Cargo.\nversion = 3\n");
    expect(cargoAudit.applicable!(withLock)).toBeNull();

    const withoutLock = mkdtempSync(join(tmpdir(), "ultrasec-cargo-audit-"));
    expect(cargoAudit.applicable!(withoutLock)).toMatch(/^no Cargo\.lock \(checked the root and its subdirectories\)$/);
  });
});

describe("govulncheck adapter", () => {
  const f = govulncheck.parse(fix("govulncheck.txt"), "/repo");
  it("correlates finding↔osv, marks reachable high, and locates the call site", () => {
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe("high");
    expect(f[0]!.confidence).toBe("high");
    expect(f[0]!.sink).toEqual({ file: "/home/user/proj/main.go", line: 27 });
    expect(f[0]!.message).toContain("v1.20.5");
  });
});

describe("cvss helpers", () => {
  it("computes a v3.1 base score and buckets it", () => {
    expect(cvssBaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toBe(9.8);
    expect(scoreToSeverity(9.8)).toBe("critical");
    expect(deriveSeverity("HIGH")).toBe("high");
    expect(deriveSeverity("7.2")).toBe("high");
    expect(deriveSeverity(null)).toBe("medium");
  });
});

describe("parseJsonStream", () => {
  it("splits concatenated JSON objects", () => {
    const msgs = parseJsonStream('{"a":1}\n{"b":{"c":2}}  {"d":[1,2]}');
    expect(msgs).toHaveLength(3);
  });
  it("skips malformed fragments", () => {
    expect(parseJsonStream('{bad} {"ok":1}').length).toBe(1);
  });
});
