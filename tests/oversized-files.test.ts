import { afterAll, describe, expect, it } from "vitest";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runMap } from "../src/commands/map.js";
import { runScan } from "../src/commands/scan.js";
import { renderAuditReport } from "../src/render/audit-report.js";
import { loadDossier, mergeDossier } from "../src/store.js";
import { parseArgs } from "../src/util.js";

describe("source files over the size cap", () => {
  const repo = mkdtempSync(join(tmpdir(), "ultrasec-oversized-"));
  afterAll(() => rmSync(repo, { recursive: true, force: true }));

  it("are named in the manifest, the dossier and the report, and data files are not", async () => {
    writeFileSync(join(repo, "app.js"), "const x = 1;\n");
    writeFileSync(join(repo, "huge.js"), `eval(input);\n${"// filler\n".repeat(160_000)}`);
    writeFileSync(join(repo, "dump.csv"), "1,2,3\n".repeat(300_000));
    const out = join(repo, ".ultrasec");
    await runScan(parseArgs(["scan", "--repo", repo, "--out", out, "--tools", "none"]));
    const dossier = loadDossier(out);
    expect(dossier.manifest.truncation?.oversized).toEqual(["huge.js"]);
    expect(readFileSync(join(out, "DOSSIER.md"), "utf8")).toContain("**Not scanned:** 1 source file(s) above 1.5 MB: `huge.js`");
    expect(renderAuditReport(dossier)).toContain("not scanned: 1 source file(s) above 1.5 MB: `huge.js`");
    // `map` leaves them out too, and says so in both of its files.
    expect(await runMap(parseArgs(["map", "--repo", repo, "--out", out]))).toBe(0);
    expect(readFileSync(join(out, "MAP.md"), "utf8")).toContain("not mapped: 1 source file(s) above 1.5 MB: `huge.js`");
    expect(JSON.parse(readFileSync(join(out, "attack-surface.json"), "utf8")).totals.oversized).toEqual(["huge.js"]);
    // A scoped pass says nothing of the rest of the repo: what it left out stays named.
    const scoped = { ...dossier, manifest: { ...dossier.manifest, truncation: undefined, scopes: ["lib"] } };
    expect(mergeDossier(dossier, scoped).manifest.truncation?.oversized).toEqual(["huge.js"]);
  });
});
