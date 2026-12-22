import { describe, it, expect } from "vitest";
import { mkdtempSync, readFileSync, readdirSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { COMMAND_HANDLERS, HELP } from "../src/cli.js";
import { commandHelp, knownFlags, unknownFlags } from "../src/help.js";
import { parseArgs } from "../src/util.js";
import { runScan } from "../src/commands/scan.js";
import { runVerify } from "../src/commands/verify.js";
import { runPaths } from "../src/commands/paths.js";
import { applyVerdicts, parseVerdicts } from "../src/verify.js";
import { loadDossier } from "../src/store.js";

const sources = (readdirSync("src", { recursive: true }) as string[]).filter((f) => f.endsWith(".ts")).map((f) => readFileSync(join("src", f), "utf8"));

describe("per-command help", () => {
  it("prints one command, with its own flags and nobody else's", () => {
    for (const cmd of [...Object.keys(COMMAND_HANDLERS), "mcp"]) {
      const out = commandHelp(HELP, cmd);
      expect(out, cmd).toBeDefined();
      expect(out!.length, cmd).toBeLessThan(2600);
    }
    expect(commandHelp(HELP, "verify")).toContain("--shards");
    expect(commandHelp(HELP, "verify")).not.toContain("--phase blind|devil");
    expect(commandHelp(HELP, "assumptions")).toContain("ASSUMPTIONS.md");
    expect(commandHelp(HELP, "nope")).toBeUndefined();
  });
});

describe("unknown flags", () => {
  it("names a mistyped flag and accepts every documented one", () => {
    expect(unknownFlags(HELP, parseArgs(["scan", "--repo", ".", "--exlude", "vendor"]).flags)).toEqual(["exlude"]);
    expect(unknownFlags(HELP, parseArgs(["scan", "-h", "--repo", ".", "--exclude", "vendor", "--json"]).flags)).toEqual([]);
  });

  it("knows every flag a handler reads", () => {
    const known = knownFlags(HELP);
    const read = new Set(sources.flatMap((s) => [...s.matchAll(/\b(?:flagStr|flagBool|numFlag|listFlag)\(\s*\w+,\s*"([a-z-]+)"/g)].map((m) => m[1]!)));
    expect(read.size).toBeGreaterThan(50);
    expect([...read].filter((f) => !known.has(f))).toEqual([]);
  });
});

describe("a bad value never reads as an empty result", () => {
  async function run(): Promise<string> {
    const repo = mkdtempSync(join(tmpdir(), "ultrasec-flags-"));
    writeFileSync(
      join(repo, "a.js"),
      'const cp = require("child_process");\nmodule.exports = (req, res) => { cp.exec("ls " + req.query.d); res.end("ok"); };\n',
    );
    const out = join(repo, ".ultrasec");
    expect(await runScan(parseArgs(["scan", "--repo", repo, "--out", out, "--tools", "none", "--offline"]))).toBe(0);
    return out;
  }

  it("verify refuses a shard that does not exist", async () => {
    const out = await run();
    const verify = (...a: string[]) => runVerify(parseArgs(["verify", "--run", out, ...a]));
    expect(verify("--shards", "3", "--shard", "9")).toBe(2);
    expect(existsSync(join(out, "VERIFY.todo.9.json"))).toBe(false);
    expect(verify("--shards", "abc")).toBe(2);
    expect(verify("--shard", "1")).toBe(2);
    expect(verify("--shards", "3", "--shard", "2")).toBe(0);
  });

  it("paths refuses a kind the catalog does not have", async () => {
    const out = await run();
    const paths = (k: string) => runPaths(parseArgs(["paths", "--run", out, "--kind", k]));
    expect(paths("zz")).toBe(2);
    expect(paths("sql")).toBe(0);
  });

  it("a refutation on an unknown ground is applied and reported", async () => {
    const d = loadDossier(await run());
    const id = d.findings[0]!.id;
    const rows = parseVerdicts(JSON.stringify([{ id, verdict: "refuted", note: "n", brocard: "unreachable-source" }])).rows;
    const res = applyVerdicts(d, rows);
    expect(res.dismissed).toBe(1);
    expect(res.unknownGround).toEqual([{ id, brocard: "unreachable-source" }]);
  });
});
