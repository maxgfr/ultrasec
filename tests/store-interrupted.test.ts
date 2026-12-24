import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type * as Fs from "node:fs";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, chmodSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { emptyGraph, loadDossier, writeDossier, type Dossier } from "../src/store.js";
import { strangersIn, workPath } from "../src/runlayout.js";
import type { Finding } from "../src/types.js";

// findings.json holds every verdict of an audit. A write that stops half-way
// (a full disk, a killed process) must leave the dossier as it was.

const disk = vi.hoisted(() => ({ fullAt: "" }));
vi.mock("node:fs", async (original) => {
  const fs = await original<typeof Fs>();
  const writeFileSync = (path: string, data: string, ...rest: []): void => {
    if (disk.fullAt && String(path).includes(disk.fullAt)) {
      fs.writeFileSync(path, data.slice(0, data.length / 2));
      throw Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" });
    }
    fs.writeFileSync(path, data, ...rest);
  };
  return { ...fs, writeFileSync };
});

let run: string;
beforeEach(() => {
  run = mkdtempSync(join(tmpdir(), "ultrasec-interrupted-"));
});
afterEach(() => {
  disk.fullAt = "";
  rmSync(run, { recursive: true, force: true });
});

const row = (id: string, extra: Partial<Finding> = {}): Finding =>
  ({ id, category: "sast", title: `t-${id}`, severity: "high", confidence: "medium", message: "m", tool: "x", status: "open", ...extra }) as Finding;
const dossier = (findings: Finding[]): Dossier => ({
  manifest: {
    version: "0",
    schemaVersion: 7,
    repo: run,
    generatedNote: "",
    languages: [],
    toolsRun: [],
    counts: { findings: findings.length, bySeverity: { critical: 0, high: findings.length, medium: 0, low: 0, info: 0 } },
  },
  findings,
  graph: emptyGraph(),
});

describe("a dossier write that fails", () => {
  it.each(["manifest.json", "findings.json", "graph.json", "DOSSIER.md"])("on %s leaves the previous dossier whole", (name) => {
    writeDossier(run, dossier([row("a", { status: "confirmed", verdict: "supported" })]));
    const before = loadDossier(run);
    disk.fullAt = name;
    expect(() => writeDossier(run, dossier([row("a"), row("b")]))).toThrow(/ENOSPC/);
    disk.fullAt = "";
    expect(loadDossier(run)).toEqual(before);
    expect(readdirSync(join(run, ".work"))).toEqual(["graph.json"]);
  });

  it("knows a temporary file a killed process left as its own", () => {
    writeDossier(run, dossier([]));
    writeFileSync(workPath(run, "findings.json.123.tmp"), "[");
    expect(strangersIn(run, ".work")).toEqual([]);
  });

  it("keeps the mode of a file, and writes through a link", () => {
    writeDossier(run, dossier([]));
    chmodSync(join(run, "findings.json"), 0o600);
    const elsewhere = join(run, "elsewhere");
    mkdirSync(elsewhere);
    writeFileSync(join(elsewhere, "m.json"), "{}");
    rmSync(join(run, "manifest.json"));
    symlinkSync(join(elsewhere, "m.json"), join(run, "manifest.json"));
    writeDossier(run, dossier([row("a")]));
    expect(statSync(join(run, "findings.json")).mode & 0o777).toBe(0o600);
    expect(JSON.parse(readFileSync(join(elsewhere, "m.json"), "utf8")).counts.findings).toBe(1);
  });
});
