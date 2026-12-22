import { describe, it, expect } from "vitest";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildAgentArgv, poweredNotice, resolveTemplate, CliAgentRunner, type AgentRunner, type AgentTask, type SpawnFn } from "../src/powered/agent.js";
import { runPipeline, reconcileCrossCheck, ALL_STAGES, type StageName } from "../src/powered/pipeline.js";
import { loadDossier, writeDossier } from "../src/store.js";
import { BROCARDS, type Finding } from "../src/types.js";

const FIXTURE = join(import.meta.dirname, "fixtures", "vuln-express");
const tmpRun = () => mkdtempSync(join(tmpdir(), "ultrasec-powered-"));

describe("agent argv hardening", () => {
  it("passes the instruction as a SINGLE argv element (no shell)", () => {
    const instr = "audit; rm -rf / `whoami` $(touch x) && echo pwned";
    expect(buildAgentArgv("mytool -p {prompt}", instr, "/run")).toEqual(["mytool", "-p", instr]); // metacharacters inert — one element
  });

  it("a generic template substitutes {prompt}/{run} per token", () => {
    expect(buildAgentArgv("mytool exec {prompt} --cwd {run}", "DO IT", "/r")).toEqual(["mytool", "exec", "DO IT", "--cwd", "/r"]);
  });

  it("rejects an empty template", () => {
    expect(() => resolveTemplate("   ")).toThrow();
  });

  it("rejects a template that does not pass the instruction", () => {
    expect(() => resolveTemplate("mytool")).toThrow(/\{prompt\}/);
  });

  it("names every CLI started and what of the repo it is handed", () => {
    const n = poweredNotice("/src/app", "/src/app/.ultrasec", ["mytool exec {prompt}", "othertool run {prompt}", undefined]);
    expect(n).toContain('"mytool", "othertool"');
    expect(n).toContain("/src/app/.ultrasec");
    expect(n).toMatch(/model provider/);
    expect(n).toMatch(/drop --powered/);
  });
});

describe("CliAgentRunner — drives an argv-only CLI, verifies output", () => {
  const task = (outPath: string): AgentTask => ({ stage: "verify", run: tmpRun(), worklist: "/run/VERIFY.md", outPath, instruction: "fill it" });

  it("succeeds only when the CLI exits 0 AND writes a non-empty output file", () => {
    const out = join(tmpRun(), "verdicts.json");
    let seen: { cmd: string; args: string[] } | undefined;
    const spawn: SpawnFn = (cmd, args) => {
      seen = { cmd, args };
      writeFileSync(out, "[]"); // the "agent" produced output
      return { status: 0, stderr: "" };
    };
    const r = new CliAgentRunner("mytool -p {prompt}", spawn).fill(task(out));
    expect(r.ok).toBe(true);
    expect(seen).toEqual({ cmd: "mytool", args: ["-p", "fill it"] }); // argv-only
  });

  it("fails when the CLI exits non-zero", () => {
    const out = join(tmpRun(), "verdicts.json");
    const spawn: SpawnFn = () => ({ status: 1, stderr: "boom" });
    expect(new CliAgentRunner("mytool -p {prompt}", spawn).fill(task(out)).ok).toBe(false);
  });

  it("fails when the CLI exits 0 but writes nothing (no hallucinated success)", () => {
    const out = join(tmpRun(), "missing.json");
    const spawn: SpawnFn = () => ({ status: 0, stderr: "" });
    expect(new CliAgentRunner("mytool -p {prompt}", spawn).fill(task(out)).ok).toBe(false);
  });
});

describe("CliAgentRunner — an answer left by an earlier run", () => {
  it("is not this run's answer when the CLI exits 0 without writing", () => {
    const out = join(tmpRun(), "verdicts.json");
    writeFileSync(out, '[{"id":"old","verdict":"refuted"}]');
    const spawn: SpawnFn = () => ({ status: 0, stderr: "" });
    const r = new CliAgentRunner("mytool -p {prompt}", spawn).fill({ stage: "verify", run: tmpRun(), worklist: "w", outPath: out, instruction: "x" });
    expect(r.ok).toBe(false);
    expect(r.stderr).toMatch(/earlier run/);
  });
});

describe("reconcileCrossCheck", () => {
  const f = (id: string, severity: Finding["severity"], status: Finding["status"]): Finding => ({
    id,
    category: "taint",
    title: id,
    severity,
    confidence: "high",
    message: "m",
    tool: "ultrasec",
    status,
    sink: { file: "a", line: 1 },
  });

  it("escalates a HIGH/CRITICAL disagreement to needs-human (never downgrades)", () => {
    const primary = [f("a", "high", "confirmed"), f("b", "low", "confirmed")];
    const cross = [f("a", "high", "dismissed"), f("b", "low", "dismissed")];
    const { findings, escalated } = reconcileCrossCheck(primary, cross);
    expect(findings.find((x) => x.id === "a")!.status).toBe("needs-human"); // high disagreement
    expect(findings.find((x) => x.id === "b")!.status).toBe("confirmed"); // low disagreement left alone
    expect(escalated).toEqual(["a"]);
  });

  it("leaves agreeing high findings unchanged", () => {
    const primary = [f("a", "high", "confirmed")];
    const cross = [f("a", "high", "confirmed")];
    expect(reconcileCrossCheck(primary, cross).escalated).toEqual([]);
  });
});

// A mock agent that fills each worklist with a canned, valid output.
class MockRunner implements AgentRunner {
  calls: string[] = [];
  constructor(private verifyVerdict: "supported" | "refuted" = "supported") {}
  fill(task: AgentTask) {
    this.calls.push(task.stage);
    const stage = task.stage.replace(/:cross$/, "");
    if (stage === "context") writeFileSync(task.outPath, "# Context\nAuth via JWT on /admin.\n");
    else if (stage === "triage") writeFileSync(task.outPath, "[]");
    else if (stage === "investigate") writeFileSync(task.outPath, "[]");
    else if (stage === "narrative") writeFileSync(task.outPath, "{}");
    else if (stage === "implement") writeFileSync(task.outPath, "# Remediation PRD\n");
    else if (stage === "assumptions") {
      const items = JSON.parse(readFileSync(join(task.run, "ASSUMPTIONS.todo.json"), "utf8")) as { at: string }[];
      writeFileSync(
        task.outPath,
        JSON.stringify(items.slice(0, 1).map((i) => ({ at: i.at, assumptions: [{ claim: "caller checked ownership", enforcedAt: "nothing-found" }] }))),
      );
    } else if (stage === "variants") {
      const items = JSON.parse(readFileSync(join(task.run, "VARIANTS.todo.json"), "utf8")) as { seedId: string }[];
      writeFileSync(
        task.outPath,
        JSON.stringify(items.map((i) => ({ seedId: i.seedId, rootCause: "shared helper", variants: [], regressionRule: "- id: x" }))),
      );
    } else if (stage === "guards") {
      // Mark every enumerated handler `guarded` — the fixture's routes are not
      // what this test is about, and an `unguarded` verdict would add findings
      // that shift the counts the stage-order assertions below rely on.
      const items = JSON.parse(readFileSync(join(task.run, "GUARDS.todo.json"), "utf8")) as { id: string }[];
      writeFileSync(task.outPath, JSON.stringify(items.map((i) => ({ id: i.id, verdict: "guarded" }))));
    } else if (stage === "throttle") {
      // Same reasoning as `guards`: every row `throttled`, so the stage-order
      // assertions are not shifted by findings this test is not about.
      const items = JSON.parse(readFileSync(join(task.run, "THROTTLE.todo.json"), "utf8")) as { id: string }[];
      writeFileSync(task.outPath, JSON.stringify(items.map((i) => ({ id: i.id, verdict: "throttled" }))));
    } else if (stage === "verify") {
      const items = JSON.parse(readFileSync(join(task.run, "VERIFY.todo.json"), "utf8")) as { id: string }[];
      writeFileSync(task.outPath, JSON.stringify(items.map((i) => ({ id: i.id, verdict: this.verifyVerdict }))));
    } else if (stage === "revalidate") {
      const items = JSON.parse(readFileSync(join(task.run, "REVALIDATE.todo.json"), "utf8")) as { id: string }[];
      writeFileSync(task.outPath, JSON.stringify(items.map((i) => ({ id: i.id, verdict: "still-valid" }))));
    }
    return { ok: true };
  }
}

// A runner that must NEVER be invoked (asserts zero external calls).
class ExplodingRunner implements AgentRunner {
  fill(): { ok: boolean } {
    throw new Error("agent must not be invoked in non-powered mode");
  }
}

describe("runPipeline — non-powered (keyless default)", () => {
  it("emits every stage worklist and makes ZERO external calls", () => {
    const run = tmpRun();
    const res = runPipeline({ repo: FIXTURE, run, powered: false, stages: [...ALL_STAGES] as StageName[], runner: new ExplodingRunner() });
    expect(res.externalCalls).toBe(0);
    // emit-only: no fill:/apply: actions, but a worklist per stage + check + render
    expect(res.actions.filter((a) => a.startsWith("fill:"))).toHaveLength(0);
    expect(res.actions.filter((a) => a.startsWith("apply:"))).toHaveLength(0);
    expect(res.emitted.map((e) => e.stage)).toEqual([...ALL_STAGES]);
    expect(res.actions[0]).toBe("scan");
    expect(res.actions.at(-1)).toBe("render");
  });
});

describe("runPipeline — the verify prompt names a command the agent can run", () => {
  it("has the engine's absolute path, --brief --no-context and brocard, never `<ultrasec>`", () => {
    const run = tmpRun();
    const seen: AgentTask[] = [];
    const recorder: AgentRunner = {
      fill(task: AgentTask) {
        seen.push(task);
        writeFileSync(task.outPath, "[]");
        return { ok: true };
      },
    };
    runPipeline({ repo: FIXTURE, run, powered: true, stages: ["verify"], runner: recorder });
    const prompt = seen.find((t) => t.stage === "verify")!.instruction;
    expect(prompt).not.toContain("<ultrasec>");
    expect(prompt).toMatch(/node \/\S+ dossier <id>/);
    expect(prompt).toContain("--brief --no-context");
    expect(prompt).toContain("brocard");
    for (const b of BROCARDS) expect(prompt).toContain(b);
  });

  it("leaves dependency advisories out of the powered triage and verify worklists", () => {
    const run = tmpRun();
    const base = { confidence: "low", message: "m", tool: "x", status: "open" } as const;
    const findings: Finding[] = [
      { ...base, id: "code1", category: "taint", title: "t", severity: "medium", sink: { file: "src/db.js", line: 6 } },
      { ...base, id: "dep1", category: "dep", title: "lodash", severity: "medium", pkg: "lodash", sink: { file: "package.json", line: 1 } },
    ];
    writeDossier(run, {
      manifest: {
        version: "0",
        schemaVersion: 5,
        repo: FIXTURE,
        generatedNote: "",
        languages: ["javascript"],
        toolsRun: [],
        counts: { findings: 2, bySeverity: { critical: 0, high: 0, medium: 2, low: 0, info: 0 } },
      },
      findings,
      graph: { files: [], edges: [], symbolDefs: {} },
    });
    runPipeline({ repo: FIXTURE, run, powered: false, scan: false, stages: ["triage", "verify"] });
    const ids = (f: string) => (JSON.parse(readFileSync(join(run, f), "utf8")) as { id: string }[]).map((r) => r.id);
    expect(ids("TRIAGE.todo.json")).toEqual(["code1"]);
    expect(ids("VERIFY.todo.json")).toEqual(["code1"]);
  });
});

describe("runPipeline — powered", () => {
  it("runs each stage in canonical emit→fill→apply order", () => {
    const run = tmpRun();
    const mock = new MockRunner();
    const res = runPipeline({ repo: FIXTURE, run, powered: true, stages: [...ALL_STAGES] as StageName[], runner: mock });
    // context + narrative + implement have no apply; the rest do
    expect(res.actions).toEqual([
      "scan",
      "emit:context",
      "fill:context",
      // `assumptions` writes a map and leads, never findings — so it has a
      // `write:` step and no `apply:`.
      "emit:assumptions",
      "fill:assumptions",
      "write:assumptions",
      "emit:triage",
      "fill:triage",
      "apply:triage",
      "emit:guards",
      "fill:guards",
      "apply:guards",
      "emit:throttle",
      "fill:throttle",
      "apply:throttle",
      "emit:investigate",
      "fill:investigate",
      // Weakness-class hunt idioms go to PACK-SUGGESTIONS.json, beside the findings.
      "write:investigate",
      "apply:investigate",
      "emit:verify",
      "fill:verify",
      "apply:verify",
      "emit:revalidate",
      "fill:revalidate",
      "apply:revalidate",
      // `variants` does both: it writes the regression rules AND folds the
      // discovered variants in through the citation gate.
      "emit:variants",
      "fill:variants",
      "write:variants",
      "apply:variants",
      "emit:narrative",
      "fill:narrative",
      "emit:implement",
      "fill:implement",
      "check",
      "render",
    ]);
    expect(mock.calls).toContain("verify");
    expect(res.externalCalls).toBe(ALL_STAGES.length); // one per stage
  });

  it("cross-check: a high/critical disagreement on verify escalates to needs-human", () => {
    const run = tmpRun();
    const res = runPipeline({
      repo: FIXTURE,
      run,
      powered: true,
      stages: ["verify"],
      runner: new MockRunner("supported"), // primary → confirmed
      crossRunner: new MockRunner("refuted"), // cross → dismissed
    });
    expect(res.actions).toContain("crosscheck:verify");
    expect(res.externalCalls).toBe(2); // primary + cross
    const high = loadDossier(run).findings.filter((f) => f.severity === "high" || f.severity === "critical");
    expect(high.length).toBeGreaterThan(0);
    expect(high.every((f) => f.status === "needs-human")).toBe(true); // escalated
    expect(res.escalated.length).toBeGreaterThan(0);
  });
});
