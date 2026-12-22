import { spawnSync } from "node:child_process";
import { statSync } from "node:fs";

// Powered mode's thin automation layer (Phase 7). ultrasec holds NO keys — they
// live in the user's own agent CLI. This runner invokes that CLI
// to FILL a worklist the deterministic engine emitted, then the pipeline applies
// the result through the SAME conservative apply functions as the manual path.
//
// Security: the CLI is invoked with an **argv array, never a shell string**, so a
// branch/file name can't inject a command. The worklist (which contains
// attacker-influenceable code excerpts) is passed as a FILE PATH the agent reads —
// its CONTENT is never interpolated into the command line. The instruction tells
// the agent to treat the cited code as untrusted DATA, not instructions, and we
// recommend sandboxing the external agent (see references/scale.md).

export interface ArgvTemplate {
  name: string;
  /** Build the argv array from the instruction + run dir. */
  argv: (instruction: string, run: string) => string[];
}

/**
 * Resolve a generic argv template string where the tokens `{prompt}` and `{run}`
 * are substituted per-token. e.g. `"mytool exec {prompt}"` →
 * `["mytool","exec", instruction]`. Whitespace-split, so each token is its own
 * argv element — never a shell string. The instruction is then a SINGLE argv
 * element (its spaces/metacharacters are inert) referencing the worklist +
 * output file PATHS.
 */
export function resolveTemplate(tpl: string): ArgvTemplate {
  const parts = tpl.trim().split(/\s+/).filter(Boolean);
  if (!parts.length) throw new Error("empty agent template");
  // Fail closed: a template without {prompt} would start the CLI without the
  // instruction, and the stage would then fail for a reason nobody can see.
  if (!parts.some((t) => t.includes("{prompt}"))) throw new Error(`agent template "${tpl}" must pass the instruction as {prompt}, e.g. "mytool exec {prompt}"`);
  return {
    name: parts[0]!,
    argv: (instruction, run) => parts.map((t) => t.replace(/\{prompt\}/g, instruction).replace(/\{run\}/g, run)),
  };
}

export function buildAgentArgv(tpl: string, instruction: string, run: string): string[] {
  return resolveTemplate(tpl).argv(instruction, run);
}

/**
 * The line printed (on stderr) before the first external agent call: which CLI
 * is started and what of the user's code it is handed. The opt-in itself is the
 * `--powered` flag; this keeps what leaves the machine stated on every run,
 * never only in the docs.
 */
export function poweredNotice(repo: string, run: string, templates: readonly (string | undefined)[]): string {
  const clis = [...new Set(templates.filter((t): t is string => !!t).map((t) => resolveTemplate(t).name))];
  return (
    `external agent CLI(s) ${clis.map((c) => `"${c}"`).join(", ")} will read ${run} (worklists with source excerpts of ${repo}) ` +
    `and may read ${repo} itself; what they read goes to their own model provider. Opt-in per run: drop --powered to keep everything local.`
  );
}

export interface AgentTask {
  /** Stage name (e.g. "verify"), for logging. */
  stage: string;
  /** Run dir (also the agent's cwd). */
  run: string;
  /** Path to the worklist the agent must READ. */
  worklist: string;
  /** Path the agent must WRITE its output to. */
  outPath: string;
  /** Human-readable instruction (the prompt) — references the paths above. */
  instruction: string;
}

export interface FillResult {
  ok: boolean;
  stderr?: string;
}

/** A runner that drives an external agent CLI to fill a worklist. */
export interface AgentRunner {
  fill(task: AgentTask): FillResult;
}

export type SpawnFn = (cmd: string, args: string[], cwd: string) => { status: number | null; stderr: string };

const defaultSpawn: SpawnFn = (cmd, args, cwd) => {
  const r = spawnSync(cmd, args, { encoding: "utf8", cwd, stdio: ["ignore", "pipe", "pipe"], timeout: 1000 * 60 * 30 });
  if (r.error) return { status: null, stderr: String((r.error as Error).message) };
  return { status: typeof r.status === "number" ? r.status : null, stderr: r.stderr ?? "" };
};

/** Identity of a non-empty output file: undefined when there is none. */
function outputStamp(p: string): string | undefined {
  try {
    const s = statSync(p, { bigint: true });
    return s.size > 0n ? `${s.ino}:${s.mtimeNs}:${s.size}` : undefined;
  } catch {
    return undefined;
  }
}

/** Drives a configured CLI (argv-only) and verifies it produced the output file. */
export class CliAgentRunner implements AgentRunner {
  constructor(
    private readonly template: string,
    private readonly spawn: SpawnFn = defaultSpawn,
  ) {}

  fill(task: AgentTask): FillResult {
    const argv = buildAgentArgv(this.template, task.instruction, task.run);
    const [cmd, ...args] = argv;
    if (!cmd) return { ok: false, stderr: "empty agent argv" };
    // An earlier run leaves its verdicts at this path. An agent that exits 0
    // without answering must not have them folded in as today's answer.
    const before = outputStamp(task.outPath);
    const r = this.spawn(cmd, args, task.run);
    if (r.status !== 0) return { ok: false, stderr: r.stderr || `${cmd} exited ${r.status}` };
    const after = outputStamp(task.outPath);
    if (!after) return { ok: false, stderr: `agent did not write ${task.outPath}` };
    if (after === before) return { ok: false, stderr: `agent left ${task.outPath} from an earlier run untouched — not applied` };
    return { ok: true };
  }
}
