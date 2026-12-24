import { afterEach, describe, expect, it } from "vitest";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { scanRepo } from "../src/scan.js";
import { buildGraph } from "../src/graph.js";
import { enumerateTaint, type TaintOptions } from "../src/taint.js";
import type { Finding } from "../src/types.js";

// Which calls of a sink's wrapper the backwards walk looks at: every call of a
// caller, and the callers that live in the wrapper's own file.

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function commands(files: Record<string, string>, opts: TaintOptions = {}): Finding[] {
  const repo = mkdtempSync(join(tmpdir(), "ultrasec-callers-"));
  dirs.push(repo);
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true });
    writeFileSync(join(repo, rel), text);
  }
  const scan = scanRepo(repo);
  return enumerateTaint(scan, buildGraph(scan), opts).findings.filter((f) => f.sink?.kind === "command");
}

describe("a caller that calls the wrapper twice", () => {
  const shell = "import subprocess\n\n\ndef run(cmd):\n    return subprocess.call(cmd, shell=True)\n";

  it("closes on the source read between its first call and a later one", () => {
    const found = commands({
      "shell.py": shell,
      "view.py":
        'from flask import request\nfrom shell import run\n\n\ndef handler():\n    run("uptime")\n    name = request.args.get("name")\n    return run(name)\n',
    });
    expect(found).toHaveLength(1);
    expect(found[0]!.source).toMatchObject({ file: "view.py", line: 7 });
    expect(found[0]!.sourceScope).toBe("symbol");
    expect(found[0]!.path!.map((p) => `${p.file}:${p.line}`)).toEqual(["view.py:7", "view.py:8", "shell.py:5"]);
  });

  it("does not pair the later call with a source of another function", () => {
    const found = commands({
      "shell.py": shell,
      "view.py":
        'from flask import request\nfrom shell import run\n\n\ndef other():\n    return request.args.get("name")\n\n\ndef handler():\n    run("uptime")\n    return run("date")\n',
    });
    expect(found.map((f) => f.path![1]!.line)).toEqual([10]);
  });
});
