import { join } from "node:path";
import { readText, walk, type RepoTree } from "./walk.js";
import type { Finding } from "./types.js";
import { makeToolFinding } from "./tools/normalize.js";

// Auditing the CI workflows that hand a coding agent the keys.
//
// A workflow that invokes Claude Code Action / Gemini CLI / Codex / GitHub AI
// Inference turns the repository's own event data into a prompt. `github.event.*`
// is attacker-typed on any public repo — an issue title, a PR body, a comment —
// and a model cannot separate instructions from data. So the workflow is a taint
// path like any other, except that the sink is a prompt and the blast radius is
// whatever the job's token can reach.
//
// This is a LINE-ORIENTED scan, not a YAML parse: no dependency may enter the
// bundle, and the shapes below are all recognizable per line. That is a real
// limit — a prompt assembled across an anchor or a multi-document file will be
// missed — and it is why every finding here is a candidate the auditor reads,
// exactly like a taint candidate.

/** Actions that put a model in the loop. Substring-matched against `uses:`. */
const AI_ACTIONS = [
  "anthropics/claude-code-action",
  "anthropics/claude-code-base-action",
  "google-github-actions/run-gemini-cli",
  "google-gemini/gemini-cli-action",
  "openai/codex-action",
  "actions/ai-inference",
  "github/ai-inference",
];

/** Fields whose value becomes model input. */
const PROMPT_KEY = /^\s*(?:-\s+)?(?:direct_)?(?:prompt|prompt_file|instructions|user_prompt|query|input|system_prompt|message)\s*:/i;

/** Attacker-typed context on any repo that accepts outside contributions. */
const UNTRUSTED_CTX =
  /\$\{\{\s*(?:github\.event\.[a-z_.]*(?:title|body|name|label|ref|login|message|comment)|github\.head_ref|github\.event\.issue|github\.event\.comment|github\.event\.pull_request|inputs\.)/i;

/**
 * Context a stranger writes as FREE TEXT, for vector M. Narrower than
 * `UNTRUSTED_CTX`: a number, a SHA or a login cannot hold a quote or a `$(`, and
 * `inputs.*` needs write access to set. The list is GitHub's own ("untrusted
 * input" in its security hardening guide).
 */
const SCRIPT_INJECTABLE =
  /github\.head_ref\b|github\.event\.(?:issue|pull_request|discussion|comment|review|review_comment)\.(?:title|body)\b|github\.event\.pull_request\.head\.(?:ref|label|repo\.default_branch)\b|github\.event\.(?:head_commit|commits(?:\[\d+\]|\.\*)|workflow_run\.head_commit)\.(?:message|author\.(?:name|email))\b|github\.event\.workflow_run\.head_branch\b|github\.event\.pages(?:\[\d+\]|\.\*)\.page_name\b/;
/** Calls that turn the text into true or false: nothing of it reaches the script. */
const BOOLEAN_CALL = /\b(?:contains|startsWith|endsWith)\([^()]*\)/g;

function injectsIntoScript(text: string): boolean {
  return [...text.matchAll(/\$\{\{(.*?)\}\}/g)].some((m) => SCRIPT_INJECTABLE.test(m[1]!.replace(BOOLEAN_CALL, "")));
}

/** Keys whose value is executed: a shell step, or `actions/github-script`. */
const SCRIPT_KEY = /^\s*(?:-\s+)?(?:run|script)\s*:/;

/** Sandbox opt-outs that hand the model the whole machine. */
const DANGEROUS_MODE =
  /danger-full-access|--yolo|--dangerously-skip-permissions|dangerously_skip|permission[_-]mode\s*:\s*['"]?(?:bypassPermissions|acceptEdits)|Bash\(\s*\*\s*\)|allowed_tools\s*:\s*['"]?\s*\*/i;

/** "Anyone may drive this action." */
const WILDCARD_ALLOWLIST = /(?:allowed_non_write_users|allow[_-]users|allowed_bots)\s*:\s*['"]?\*/i;

const WORKFLOW = /^\.github\/workflows\/[^/]+\.ya?ml$/;

export interface ActionsVector {
  id: string;
  title: string;
  severity: "critical" | "high" | "medium";
  note: string;
}

/** The shapes, kept as data so the reference doc and the engine cannot drift. */
export const VECTORS: Record<string, ActionsVector> = {
  A: {
    id: "A",
    title: "Untrusted event data reaches the prompt through an `env:` block",
    severity: "critical",
    note: "The prompt field looks clean — no `${{ }}` in it at all — because the attacker-controlled value is bound to an environment variable first and interpolated by the shell. This is the shape surface review misses, and the reason it is worth auditing workflows mechanically.",
  },
  B: {
    id: "B",
    title: "Untrusted event data interpolated directly into the prompt",
    severity: "critical",
    note: "`${{ github.event.* }}` inside a prompt field. Whoever opens the issue or PR writes part of the model's instructions.",
  },
  C: {
    id: "C",
    title: "The prompt tells the agent to fetch the event data itself",
    severity: "high",
    note: "`gh issue view` / `gh api` inside a prompt reaches the same attacker-controlled text one indirection later, and no expression scanner will see it.",
  },
  D: {
    id: "D",
    title: "`pull_request_target` combined with a checkout of the PR head",
    severity: "critical",
    note: "`pull_request_target` runs with the base repo's secrets and write token; checking out the PR head then executes a fork's code with them. Long-standing, still common.",
  },
  G: {
    id: "G",
    title: "Model output is executed",
    severity: "critical",
    note: "`eval`/`exec`/backticks over an AI step's output. Prompt injection becomes code execution in the runner with whatever the job token holds.",
  },
  H: {
    id: "H",
    title: "Agent sandbox disabled",
    severity: "high",
    note: "`danger-full-access`, `--yolo`, `Bash(*)` or a wildcard tool allow-list removes the boundary that makes an injected instruction survivable.",
  },
  I: {
    id: "I",
    title: "Wildcard user allow-list",
    severity: "high",
    note: "Any account — including a first-time contributor — can trigger the agent.",
  },
  // J and K are not agent-specific — they apply to every workflow in the tree
  // — and they are the two shapes that turn an injected instruction, or a
  // compromised upstream action, into something the job token can act on.
  J: {
    id: "J",
    title: "Action not pinned to a commit SHA",
    severity: "medium",
    note: "`uses: owner/repo@v1` resolves a MOVABLE tag: whoever controls that repository (or compromises it — tj-actions/changed-files, 2025) can replace what runs in this job, with this job's token and secrets. Pin to a full 40-hex commit SHA and let Dependabot/Renovate bump it.",
  },
  K: {
    id: "K",
    title: "Job token permissions not restricted",
    severity: "high",
    note: "No `permissions:` block, or `permissions: write-all`: the GITHUB_TOKEN carries whatever the repository default grants — historically write to contents, packages and pull requests. Every step, including an injected instruction or a compromised action, gets it. Declare the minimum (`permissions: contents: read`) at the workflow level and widen per job only where a write is needed.",
  },
  L: {
    id: "L",
    title: "`pull_request` job hands secrets to the PR's code without an environment",
    severity: "medium",
    note: "`pull_request` withholds secrets from forks only. On a branch of the same repository the job receives them and runs the branch's code — install scripts, build, tests — so any collaborator, or a dependency their branch adds, can read and exfiltrate them. Move the secret-bearing steps to a job with an `environment:` whose protection rules require a reviewer, or to a trigger that does not run unreviewed code.",
  },
  M: {
    id: "M",
    title: "Untrusted event data expanded inside a script",
    severity: "high",
    note: '`${{ }}` is replaced BEFORE the shell (or `github-script`) reads the script, so quotes around it protect nothing: a title or a branch name holding `$(…)` runs in the job. Critical when an outsider can fire the trigger and the job has a write token or a secret (`issues`, `issue_comment`, `pull_request_target`, `workflow_run`); low on a fork\'s `pull_request`, which gets neither. Pass the value through `env:` and use `"$NAME"` (`process.env.NAME` in github-script).',
  },
};

interface Line {
  n: number;
  text: string;
}

function lines(content: string): Line[] {
  return content.split(/\r?\n/).map((text, i) => ({ n: i + 1, text }));
}

/** Env keys in this file bound to attacker-typed context: `NAME: ${{ github.event.… }}`. */
function taintedEnvKeys(ls: Line[]): Map<string, number> {
  const out = new Map<string, number>();
  for (const l of ls) {
    const m = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.+)$/.exec(l.text);
    if (m && UNTRUSTED_CTX.test(m[2]!)) out.set(m[1]!, l.n);
  }
  return out;
}

/**
 * Step ids of AI actions, so vector G can tell whose output is being executed.
 *
 * Resolved per STEP rather than line by line: `id:` normally comes *after*
 * `uses:`, so a forward-only scan that remembers the last id seen finds nothing
 * on the ordering everybody actually writes — and, worse, can carry an id across
 * a step boundary and attribute it to the wrong action.
 */
function aiStepIds(ls: Line[]): Set<string> {
  const ids = new Set<string>();
  let start = -1;
  let dashIndent = -1;

  const flush = (end: number): void => {
    if (start < 0) return;
    const step = ls.slice(start, end);
    const usesAi = step.some((l) => /^\s*-?\s*uses\s*:/.test(l.text) && AI_ACTIONS.some((a) => l.text.includes(a)));
    if (!usesAi) return;
    for (const l of step) {
      const m = /^\s*(?:-\s+)?id\s*:\s*['"]?([\w-]+)/.exec(l.text);
      if (m) ids.add(m[1]!);
    }
  };

  for (let i = 0; i < ls.length; i++) {
    const m = /^(\s*)-\s/.exec(ls[i]!.text);
    if (!m) continue;
    const indent = m[1]!.length;
    // A dash at the same or shallower indentation ends the current step; a deeper
    // one is a nested list inside it.
    if (start >= 0 && indent <= dashIndent) {
      flush(i);
      start = -1;
    }
    if (start < 0) {
      start = i;
      dashIndent = indent;
    }
  }
  flush(ls.length);
  return ids;
}

/**
 * A key's OWN value: the rest of its line, plus — when it opens a block scalar
 * (`|`, `>`) — the following lines indented deeper than the key.
 *
 * Bounding this matters more than it looks. A fixed lookahead window spills into
 * the next step, so one workflow with two prompts reports each finding twice and
 * attributes evidence to the wrong line. The key of `- run: |` sits after the
 * dash: measured from the dash, the block would swallow the step's `env:`.
 */
function valueLines(ls: Line[], start: number): Line[] {
  const key = ls[start]!;
  const indent = /^\s*(?:-\s+)*/.exec(key.text)![0].length;
  const out = [key];
  if (/[|>][-+\d]*\s*(?:#.*)?$/.test(key.text)) {
    for (let i = start + 1; i < ls.length; i++) {
      const t = ls[i]!.text;
      if (t.trim() !== "" && t.length - t.trimStart().length <= indent) break;
      out.push(ls[i]!);
    }
  }
  return out;
}

/** The CWE each vector files under: prompt injection for the agent vectors,
 *  untrusted-component inclusion for the unpinned action, excess privilege for
 *  the token, code injection for the script. */
const VECTOR_CWE: Record<string, string> = { J: "CWE-829", K: "CWE-250", L: "CWE-668", M: "CWE-94" };

function hit(rel: string, line: number, v: ActionsVector, evidence: string): Finding {
  return makeToolFinding({
    tool: "ultrasec",
    category: "config",
    ident: `agentic-ci:${v.id}:${rel}:${line}`,
    title: `Agentic CI — vector ${v.id}: ${v.title}`,
    severity: v.severity,
    message: `${v.note}\n\nEvidence: \`${evidence.trim().slice(0, 160)}\``,
    file: rel,
    line,
    cwe: VECTOR_CWE[v.id] ?? "CWE-1427",
  });
}

/** `uses: owner/repo[/path]@ref` — the ref, or undefined for a local (`./`) or
 *  `docker://` action, which have no tag to pin. */
const USES_LINE = /^\s*(?:-\s+)?uses\s*:\s*['"]?([^\s'"#]+)/;
const FULL_SHA = /^[0-9a-f]{40}$/i;

function unpinnedRef(usesValue: string): boolean {
  if (usesValue.startsWith("./") || usesValue.startsWith("docker://")) return false;
  const at = usesValue.lastIndexOf("@");
  if (at === -1) return true; // no ref at all: the default branch
  return !FULL_SHA.test(usesValue.slice(at + 1));
}

// ── L: secrets handed to a pull_request job that runs the PR's code ────────
// `pull_request` withholds secrets from FORK pull requests, which is why it is
// called the safe trigger. A branch of the same repository gets them all, and
// the job then runs that branch's code — install scripts, build, tests — so any
// collaborator, or a dependency their branch adds, can read them. An
// `environment:` is the one place GitHub lets a reviewer gate that.

/** `on:` lists `pull_request` (not `pull_request_target`). */
function triggersOnPullRequest(ls: Line[]): boolean {
  const start = ls.findIndex((l) => /^(?:on|"on"|'on')\s*:/.test(l.text));
  if (start < 0) return false;
  const head = ls[start]!.text;
  if (/\bpull_request\b(?!_target)/.test(head)) return true;
  for (let i = start + 1; i < ls.length; i++) {
    const t = ls[i]!.text;
    if (/^\S/.test(t)) break;
    if (/^\s*-?\s*pull_request\s*(?::|$)/.test(t)) return true;
  }
  return false;
}

/** A secret other than the job token, which every job gets anyway. */
const NON_TOKEN_SECRET = /\$\{\{\s*secrets\.(?!GITHUB_TOKEN\b)[A-Za-z_][\w]*\s*\}\}/;
/** Steps that execute the checked-out code (or a dependency's install script). */
const RUNS_CODE = /^\s*(?:-\s+)?run\s*:/;
/** A job condition that keeps it off pull_request events. */
const SKIPS_PULL_REQUEST = /github\.event_name\s*!=\s*['"]pull_request['"]|github\.event_name\s*==\s*['"](?!pull_request['"])\w+['"]/;

function scanPullRequestSecrets(rel: string, ls: Line[], out: Finding[]): void {
  if (!triggersOnPullRequest(ls)) return;
  const jobsAt = ls.findIndex((l) => /^jobs\s*:/.test(l.text));
  if (jobsAt < 0) return;
  // Workflow-level env reaches every job.
  const topSecret = ls.slice(0, jobsAt).find((l) => NON_TOKEN_SECRET.test(l.text));
  let jobIndent = -1;
  const jobs: Line[][] = [];
  for (let i = jobsAt + 1; i < ls.length; i++) {
    const t = ls[i]!.text;
    if (/^\S/.test(t)) break;
    if (!t.trim() || /^\s*#/.test(t)) {
      jobs[jobs.length - 1]?.push(ls[i]!);
      continue;
    }
    const indent = t.length - t.trimStart().length;
    if (jobIndent === -1) jobIndent = indent;
    if (indent === jobIndent) jobs.push([ls[i]!]);
    else jobs[jobs.length - 1]?.push(ls[i]!);
  }
  for (const job of jobs) {
    const keyIndent = jobIndent + 2;
    const atKey = (re: RegExp) => job.find((l) => l.text.length - l.text.trimStart().length === keyIndent && re.test(l.text));
    if (atKey(/^\s*environment\s*:/)) continue;
    const cond = atKey(/^\s*if\s*:/);
    if (cond && SKIPS_PULL_REQUEST.test(cond.text)) continue;
    if (!job.some((l) => RUNS_CODE.test(l.text))) continue;
    const secret = job.find((l) => NON_TOKEN_SECRET.test(l.text)) ?? topSecret;
    if (secret) out.push(hit(rel, secret.n, VECTORS.L!, secret.text));
  }
}

/**
 * Audit every workflow that invokes a coding agent. Returns candidates: a
 * workflow on a repo that never accepts outside contributions is a different
 * risk from the same workflow on a public one, and only the auditor knows which
 * this is.
 */
export function auditAgenticWorkflows(repo: string, prune?: (rel: string) => boolean, tree?: RepoTree): Finding[] {
  const findings: Finding[] = [];
  const read = tree?.read ?? readText;
  const files = (tree?.files ?? walk(repo)).map((f) => f.rel).filter((rel) => WORKFLOW.test(rel) && !prune?.(rel));

  for (const rel of files) {
    const content = read(join(repo, rel));
    if (!content) continue;
    const usesAi = AI_ACTIONS.some((a) => content.includes(a));
    const ls = lines(content);

    // D and I are dangerous regardless of whether a model is in the loop.
    const prTarget = ls.find((l) => /^\s*(?:-\s+)?pull_request_target\s*:?/.test(l.text));
    if (prTarget) {
      const headCheckout = ls.find((l) => /^\s*ref\s*:.*(?:github\.event\.pull_request\.head|github\.head_ref)/.test(l.text));
      if (headCheckout) findings.push(hit(rel, headCheckout.n, VECTORS.D!, headCheckout.text));
    }
    for (const l of ls) if (WILDCARD_ALLOWLIST.test(l.text)) findings.push(hit(rel, l.n, VECTORS.I!, l.text));

    // J: every third-party action must be pinned to a commit. K: the token's
    // permissions must be declared, and not as write-all. Both hold for every
    // workflow, model in the loop or not.
    for (const l of ls) {
      const m = USES_LINE.exec(l.text);
      if (m && unpinnedRef(m[1]!)) findings.push(hit(rel, l.n, VECTORS.J!, l.text));
    }
    const permissionLines = ls.filter((l) => /^\s*permissions\s*:/.test(l.text));
    if (!permissionLines.length) {
      const onLine = ls.find((l) => /^on\s*:/.test(l.text)) ?? ls[0];
      if (onLine) findings.push(hit(rel, onLine.n, VECTORS.K!, `${onLine.text}   (no permissions: block anywhere in the workflow)`));
    } else {
      for (const l of permissionLines) if (/^\s*permissions\s*:\s*write-all\b/.test(l.text)) findings.push(hit(rel, l.n, VECTORS.K!, l.text));
    }
    scanPullRequestSecrets(rel, ls, findings);
    // M: one finding per script, at the first line that expands the text.
    ls.forEach((l, i) => {
      if (!SCRIPT_KEY.test(l.text)) return;
      const at = valueLines(ls, i).find((v) => injectsIntoScript(v.text));
      if (at) findings.push(hit(rel, at.n, VECTORS.M!, at.text));
    });

    if (!usesAi) continue;

    const envKeys = taintedEnvKeys(ls);
    const aiIds = aiStepIds(ls);

    for (const l of ls) {
      if (DANGEROUS_MODE.test(l.text)) findings.push(hit(rel, l.n, VECTORS.H!, l.text));

      // Model output reaching a shell.
      if (/\b(?:eval|exec)\b|\$\(/.test(l.text)) {
        const m = /steps\.([\w-]+)\.outputs/.exec(l.text);
        if (m && aiIds.has(m[1]!)) findings.push(hit(rel, l.n, VECTORS.G!, l.text));
      }

      if (!PROMPT_KEY.test(l.text)) continue;
      const block = valueLines(ls, ls.indexOf(l))
        .map((v) => v.text)
        .join("\n");

      if (UNTRUSTED_CTX.test(block)) findings.push(hit(rel, l.n, VECTORS.B!, l.text));
      else if (/\bgh\s+(?:issue|pr|api)\b/.test(block)) findings.push(hit(rel, l.n, VECTORS.C!, l.text));
      else {
        // Vector A: no expression in the prompt at all — the value arrived via env.
        for (const [key, envLine] of envKeys) {
          if (new RegExp(`\\$\\{?${key}\\b|env\\.${key}\\b`).test(block)) {
            findings.push(hit(rel, l.n, VECTORS.A!, `${l.text}   (${key} bound at line ${envLine})`));
            break;
          }
        }
      }
    }
  }
  return findings;
}
