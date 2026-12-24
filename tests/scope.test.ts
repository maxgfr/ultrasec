import { describe, it, expect } from "vitest";
import { existsSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runScan } from "../src/commands/scan.js";
import { scanRepo } from "../src/scan.js";
import { parseArgs } from "../src/util.js";
import { buildPruneMatcher, walk } from "../src/walk.js";

const FIXTURE = join(import.meta.dirname, "fixtures", "vuln-express");

describe("scanRepo scoping", () => {
  it("scope limits the scan to a subdirectory", () => {
    const scan = scanRepo(FIXTURE, { scope: ["src"] });
    expect(scan.files.length).toBeGreaterThan(0);
    expect(scan.files.every((f) => f.rel.startsWith("src/"))).toBe(true);
  });

  it("an exact file path as scope matches just that file (the --diff mechanism)", () => {
    const scan = scanRepo(FIXTURE, { scope: ["src/db.js"] });
    expect(scan.files.map((f) => f.rel)).toEqual(["src/db.js"]);
  });

  it("exclude drops matching files", () => {
    const scan = scanRepo(FIXTURE, { exclude: ["**/report.js"] });
    const rels = scan.files.map((f) => f.rel);
    expect(rels).not.toContain("src/report.js");
    expect(rels).toContain("src/db.js");
  });

  // One pattern, three readers: the scan, the auditors' walk and the scanner
  // output filter. A directory's name excludes what is in it in all of them.
  it.each(["src", "src/", "./src", "./src/", "src/**", "**/src"])("--exclude %s leaves the whole directory out, everywhere", (pattern) => {
    const kept = (rels: string[]) => rels.filter((r) => r.startsWith("src/"));
    expect(kept(scanRepo(FIXTURE, { exclude: [pattern] }).files.map((f) => f.rel))).toEqual([]);
    expect(kept(walk(FIXTURE, { exclude: [pattern] }).map((f) => f.rel))).toEqual([]);
    const prune = buildPruneMatcher(FIXTURE, { exclude: [pattern] })!;
    expect(prune("src/db.js")).toBe(true);
    expect(prune("src/deep/er/db.js")).toBe(true);
    expect(prune("srcs/db.js")).toBe(false);
  });

  it("max-files truncation is reported on the scan", () => {
    const scan = scanRepo(FIXTURE, { maxFiles: 1 });
    expect(scan.truncated).toBe(true);
    expect(scan.files.length).toBeLessThanOrEqual(1);
  });
});

describe("a scope that matches nothing", () => {
  it.each([
    ["--scope", "scr"],
    ["--include", "**/*.zig"],
  ])("%s %s is an error, not a clean scan", async (flag, value) => {
    const out = join(mkdtempSync(join(tmpdir(), "ultrasec-scope-")), "run");
    const code = await runScan(parseArgs(["scan", "--repo", FIXTURE, "--out", out, "--offline", "--quiet", "--no-tools", flag, value]));
    expect(code).toBe(2);
    expect(existsSync(join(out, "findings.json"))).toBe(false);
  });
});
