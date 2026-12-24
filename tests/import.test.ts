import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, writeFileSync, rmSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runImport } from "../src/commands/import.js";
import { runRender } from "../src/commands/render.js";
import { parseArgs } from "../src/util.js";

const sample = JSON.stringify([
  {
    title: "SQLi",
    description: "CWE-89",
    severity: "HIGH",
    labels: [],
    metadata: { filePath: "src/db.ts", lineNumbers: [3], vulnSlug: "sql-injection", confidence: "high", owners: {} },
  },
]);

describe("runImport (deepsec → dossier)", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "ultrasec-import-"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("ingests a deepsec export into a fresh run dossier (offline)", async () => {
    const file = join(dir, "deepsec.json");
    writeFileSync(file, sample);
    const run = join(dir, ".ultrasec");
    const code = await runImport(parseArgs(["import", file, "--run", run, "--offline"]));
    expect(code).toBe(0);
    expect(existsSync(join(run, "findings.json"))).toBe(true);
    const findings = JSON.parse(readFileSync(join(run, "findings.json"), "utf8"));
    expect(findings).toHaveLength(1);
    expect(findings[0].tool).toBe("deepsec");
    expect(findings[0].category).toBe("sast");
    expect(findings[0].sink).toEqual({ file: "src/db.ts", line: 3 });
    expect(findings[0].status).toBe("open");
    const manifest = JSON.parse(readFileSync(join(run, "manifest.json"), "utf8"));
    expect(manifest.toolsRun).toContain("deepsec");
  });

  it("removes only a graph.json that ultrasec wrote", async () => {
    const file = join(dir, "deepsec.json");
    writeFileSync(file, sample);
    const run = join(dir, ".ultrasec");
    const again = () => runImport(parseArgs(["import", file, "--run", run, "--offline"]));
    expect(await again()).toBe(0);
    writeFileSync(join(run, "graph.json"), '{"data":"my chart"}');
    expect(await again()).toBe(0);
    expect(readFileSync(join(run, "graph.json"), "utf8")).toBe('{"data":"my chart"}');
    // The copy an older run left there still goes.
    writeFileSync(join(run, "graph.json"), '{"files":[],"edges":[],"symbolDefs":{}}');
    expect(await again()).toBe(0);
    expect(existsSync(join(run, "graph.json"))).toBe(false);
  });

  it("keeps what the run recorded of its scanners", async () => {
    const file = join(dir, "deepsec.json");
    writeFileSync(file, sample);
    const run = join(dir, ".ultrasec");
    const again = () => runImport(parseArgs(["import", file, "--run", run, "--offline"]));
    await again();
    const at = join(run, "manifest.json");
    const recorded = {
      scannerPolicy: { required: ["gitleaks"], complete: false, incomplete: ["gitleaks"] },
      toolStatus: [{ name: "gitleaks", status: "failed" }],
      extraction: { tier: "none", ast: false },
    };
    writeFileSync(at, JSON.stringify({ ...JSON.parse(readFileSync(at, "utf8")), ...recorded }));
    await again();
    expect(JSON.parse(readFileSync(at, "utf8"))).toMatchObject(recorded);
    expect(runRender(parseArgs(["render", "--run", run, "--strict"]))).toBe(1);
  });

  it("keeps the decision on a finding that comes back under another slug and severity", async () => {
    const entry = (vulnSlug: string, severity: string) => ({ title: "Raw query", severity, metadata: { filePath: "src/db.ts", lineNumbers: [3], vulnSlug } });
    const file = join(dir, "deepsec.json");
    const run = join(dir, ".ultrasec");
    const again = async (...entries: object[]) => {
      writeFileSync(file, JSON.stringify(entries));
      expect(await runImport(parseArgs(["import", file, "--run", run, "--offline"]))).toBe(0);
      return JSON.parse(readFileSync(join(run, "findings.json"), "utf8"));
    };
    const [first] = await again(entry("raw-query", "LOW"));
    writeFileSync(join(run, "findings.json"), JSON.stringify([{ ...first, status: "dismissed", verdict: "refuted", exploitPath: "constant input" }]));
    const after = await again(entry("sql-concat", "HIGH"));
    expect(after).toHaveLength(1);
    expect(after[0]).toMatchObject({ id: first.id, status: "dismissed", verdict: "refuted", exploitPath: "constant input", severity: "high" });
  });

  it("returns non-zero when the file has no parseable findings", async () => {
    const file = join(dir, "empty.json");
    writeFileSync(file, "[]");
    const code = await runImport(parseArgs(["import", file, "--run", join(dir, ".ultrasec"), "--offline"]));
    expect(code).toBe(1);
  });

  it("returns non-zero when the file is missing", async () => {
    const code = await runImport(parseArgs(["import", join(dir, "nope.json"), "--run", join(dir, ".ultrasec")]));
    expect(code).toBe(2);
  });
});
