import { describe, it, expect } from "vitest";
import { mkdtempSync, mkdirSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { cleanRunDir, runClean, dockerImages } from "../src/commands/clean.js";
import { runScan } from "../src/commands/scan.js";
import { runAudit } from "../src/commands/audit.js";
import { runRun } from "../src/commands/run.js";
import { parseArgs } from "../src/util.js";
import { ADAPTERS } from "../src/tools/index.js";

// What a finished run keeps: the report, the dossier it renders from, and the
// two authored documents. An older run's SUMMARY.md / index.html are NOT kept:
// `render` removes them as the stale half of the previous report, and `clean`
// is aligned on it (`render` re-renders the one report from the dossier).
const DELIVERABLES = ["REPORT.md", "REPORT.html", "findings.json", "manifest.json", "CONTEXT.md", "NARRATIVE.json"];
const INTERMEDIATES = ["DOSSIER.md", "VERIFY.todo.json", "VERIFY.md", "CONTEXT.scaffold.json", "graph.json", ".work", "SUMMARY.md", "index.html"];

// `clean` decides by content, so the artifacts a project could also have by name
// carry what every released version wrote in them.
const CONTENT: Record<string, string> = {
  "manifest.json": JSON.stringify({ version: "1.143.0", schemaVersion: 9, repo: "/r", languages: [], toolsRun: [], counts: {} }),
  "graph.json": JSON.stringify({ files: [], edges: [], symbolDefs: {} }),
  "DOSSIER.md": "# ultrasec audit dossier\n",
  "MAP.md": "# ultrasec attack-surface map\n",
  "SUMMARY.md": "# Security audit — summary\n\nultrasec\n",
  "index.html": "<!doctype html><title>ultrasec — security audit</title>",
};
const content = (f: string): string => CONTENT[f] ?? (f.endsWith(".json") ? "{}" : "x");

// A fully-rendered run: deliverables + intermediate scan artifacts + the `.work/` state dir.
function makeRun(files: string[] = [...DELIVERABLES, ...INTERMEDIATES]): string {
  const dir = mkdtempSync(join(tmpdir(), "ultrasec-clean-"));
  const run = join(dir, ".ultrasec");
  mkdirSync(run, { recursive: true });
  for (const f of files) {
    if (f === ".work") {
      mkdirSync(join(run, ".work", "cache"), { recursive: true });
      writeFileSync(join(run, ".work", "graph.json"), content("graph.json"));
    } else writeFileSync(join(run, f), content(f));
  }
  return run;
}
const has = (run: string, f: string) => existsSync(join(run, f));

describe("clean — output removal", () => {
  // Eval P1.5: `clean` used to rmSync the WHOLE run dir, silently destroying the
  // rendered REPORT/SUMMARY/index.html a user just produced. Default now preserves
  // the deliverables and removes only the intermediate scan artifacts.
  it("preserves the rendered deliverables and removes the intermediates by default", () => {
    const run = makeRun();
    runClean(parseArgs(["clean", "--run", run]));
    expect(existsSync(run)).toBe(true);
    for (const d of DELIVERABLES) expect(has(run, d), `${d} kept`).toBe(true);
    for (const i of INTERMEDIATES) expect(has(run, i), `${i} removed`).toBe(false);
  });

  it("keeps what somebody else put in .work/ or cache/, and names it", () => {
    const run = makeRun();
    writeFileSync(join(run, ".work", "cache", "scan-cache.json"), "{}");
    writeFileSync(join(run, ".work", "cache", "timings.json"), "{}");
    writeFileSync(join(run, ".work", "cache", "mine.txt"), "x");
    mkdirSync(join(run, ".work", "notes"));
    writeFileSync(join(run, ".work", "notes", "a.md"), "x");
    mkdirSync(join(run, "cache"));
    writeFileSync(join(run, "cache", "tools-cache.json"), "{}");
    writeFileSync(join(run, "cache", "also-mine.txt"), "x");
    expect(runClean(parseArgs(["clean", "--run", run, "--all"]))).toBe(2);
    expect(has(run, "findings.json")).toBe(true);
    const { kept } = cleanRunDir(run);
    for (const f of [".work/cache/mine.txt", ".work/notes/a.md", "cache/also-mine.txt"]) expect(has(run, f), f).toBe(true);
    for (const f of [".work/graph.json", ".work/cache/scan-cache.json", ".work/cache/timings.json", "cache/tools-cache.json"])
      expect(has(run, f), f).toBe(false);
    expect(kept).toContain(`not ultrasec's  ${join(run, ".work/cache/mine.txt")}`);
  });

  it("--all removes the entire run dir including deliverables", () => {
    const run = makeRun();
    runClean(parseArgs(["clean", "--run", run, "--all"]));
    expect(existsSync(run)).toBe(false);
  });

  it("prunes the dir when there are no deliverables to keep", () => {
    const run = makeRun(INTERMEDIATES); // never scanned to a dossier, never rendered
    runClean(parseArgs(["clean", "--run", run]));
    expect(existsSync(run)).toBe(false);
  });

  it("--dry-run removes nothing", () => {
    const run = makeRun();
    runClean(parseArgs(["clean", "--run", run, "--dry-run"]));
    for (const f of [...DELIVERABLES, ...INTERMEDIATES]) expect(has(run, f)).toBe(true);
  });

  it("a --run with no folder is refused, not read as the default one", () => {
    const run = makeRun();
    const cwd = process.cwd();
    process.chdir(join(run, ".."));
    try {
      for (const argv of [
        ["clean", "--run", "--all"],
        ["clean", "--run=", "--all"],
      ])
        expect(runClean(parseArgs(argv)), argv.join(" ")).toBe(2);
    } finally {
      process.chdir(cwd);
    }
    for (const f of [...DELIVERABLES, ...INTERMEDIATES]) expect(has(run, f)).toBe(true);
  });

  it("a switch with a value it does not know is refused: nothing is removed", () => {
    const run = makeRun();
    for (const flag of ["--dry-run=1", "--dry-run=yes", "--keep-output=1"]) expect(runClean(parseArgs(["clean", "--run", run, "--all", flag])), flag).toBe(2);
    expect(runClean(parseArgs(["clean", "--run", run, "--all", "--dry-run=true"]))).toBe(0);
    for (const f of [...DELIVERABLES, ...INTERMEDIATES]) expect(has(run, f)).toBe(true);
  });

  it("--keep-output leaves the whole dossier untouched", () => {
    const run = makeRun();
    runClean(parseArgs(["clean", "--run", run, "--keep-output"]));
    for (const f of [...DELIVERABLES, ...INTERMEDIATES]) expect(has(run, f)).toBe(true);
  });
});

// `clean --run <repo>` and `audit --out .` deleted the user's own files: every
// entry that was not a deliverable went, `.git` and `src/` included.
describe("clean — removes only what ultrasec wrote", () => {
  function sourceTree(extra: string[] = []): string {
    const dir = mkdtempSync(join(tmpdir(), "ultrasec-clean-src-"));
    for (const d of [".git", "src", "cache"]) mkdirSync(join(dir, d));
    for (const f of ["package.json", "manifest.json", "index.html", "README.md", "src/a.ts"]) writeFileSync(join(dir, f), "{}");
    for (const f of extra) writeFileSync(join(dir, f), content(f));
    return dir;
  }
  const TREE = [".git", "src/a.ts", "cache", "package.json", "manifest.json", "index.html", "README.md"];

  for (const flags of [[], ["--all"]]) {
    it(`refuses a directory that is not a run (${flags.join(" ") || "default"})`, () => {
      const dir = sourceTree();
      expect(runClean(parseArgs(["clean", "--run", dir, ...flags]))).toBe(2);
      for (const f of TREE) expect(has(dir, f), f).toBe(true);
    });
  }

  it("refuses a folder that only holds names any project uses", () => {
    const dir = mkdtempSync(join(tmpdir(), "ultrasec-clean-site-"));
    writeFileSync(join(dir, "index.html"), "<h1>mine</h1>");
    mkdirSync(join(dir, "cache"));
    for (const flags of [[], ["--all"]]) expect(runClean(parseArgs(["clean", "--run", dir, ...flags]))).toBe(2);
    expect(has(dir, "index.html")).toBe(true);
  });

  it("keeps files it did not write when a run was written over a source tree", () => {
    const dir = sourceTree(["DOSSIER.md", "VERIFY.todo.json"]);
    expect(runClean(parseArgs(["clean", "--run", dir]))).toBe(0);
    for (const f of TREE) expect(has(dir, f), f).toBe(true);
    for (const f of ["DOSSIER.md", "VERIFY.todo.json"]) expect(has(dir, f), f).toBe(false);
    writeFileSync(join(dir, "VERIFY.todo.json"), "[]");
    expect(runClean(parseArgs(["clean", "--run", dir, "--all"]))).toBe(2);
    expect(has(dir, "src/a.ts")).toBe(true);
  });

  it("removes every artifact the stages write, and the verdict files answering them", () => {
    const written = [
      "TRIAGE.todo.json",
      "INVESTIGATE.todo.json",
      "GUARDS.md",
      "THROTTLE.todo.json",
      "ASSUMPTIONS.leads.json",
      "VERIFY.todo.2.json",
      "COVERAGE.md",
      "IMPLEMENT.md",
      "MAP.md",
      "attack-surface.json",
      "ultrasec-variants.yaml",
      "ultrasec-logs.sigma.yml",
      "PROBE.json",
      "verdicts.json",
      "council",
    ]; // prettier-ignore
    const run = makeRun([...DELIVERABLES, ".work", ...written]);
    expect(runClean(parseArgs(["clean", "--run", run]))).toBe(0);
    for (const f of written) expect(has(run, f), f).toBe(false);
  });

  it("scan, audit and run refuse the repository itself as the run directory", async () => {
    const dir = sourceTree();
    for (const [cmd, fn] of [
      ["scan", runScan],
      ["audit", runAudit],
      ["run", runRun],
    ] as const)
      expect(await fn(parseArgs([cmd, "--repo", dir, "--out", dir, "--tools", "none"])), cmd).toBe(2);
    for (const f of TREE) expect(has(dir, f), f).toBe(true);
  });
});

describe("clean — docker artifacts list", () => {
  it("targets every pinned scanner image plus the toolbox image", () => {
    const imgs = dockerImages();
    expect(imgs).toContain("ultrasec-toolbox");
    for (const a of ADAPTERS) if (a.dockerImage) expect(imgs).toContain(a.dockerImage);
    // de-duplicated
    expect(new Set(imgs).size).toBe(imgs.length);
  });
});
