import { describe, it, expect } from "vitest";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import { COMMAND_HANDLERS, HELP } from "../src/cli.js";
import { ALL_STAGES } from "../src/powered/pipeline.js";
import { VERSION } from "../src/types.js";

// Guards that the published SKILL.md stays installable via `npx skills add`.
// The skill is packaged under skills/ultrasec/ (not at the repo ROOT) so that
// `npx skills add` bundles the engine + references alongside the SKILL.md — a
// root SKILL.md would be installed ALONE (skills.sh early-returns the moment it
// sees one at the repo root, dropping sibling scripts/ and references/). See
// scripts/verify-skill-bundle.mjs for the install-bundle gate.
const ROOT = join(import.meta.dirname, "..");
const SKILL_DIR = join(ROOT, "skills", "ultrasec");
const FRONTMATTER_RE = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/;

const raw = readFileSync(join(SKILL_DIR, "SKILL.md"), "utf8");
const match = raw.match(FRONTMATTER_RE);
const frontmatter = match?.[1] ?? "";

// Pull a frontmatter scalar with the same regex the `skills` CLI / the
// verify-skill-bundle gate use, stripping surrounding quotes.
const field = (re: RegExp): string | undefined =>
  frontmatter
    .match(re)?.[1]
    ?.trim()
    .replace(/^["']|["']$/g, "");

describe("SKILL.md is installable by the `skills` CLI", () => {
  it("is packaged under skills/ultrasec/, not the repo root", () => {
    expect(existsSync(join(SKILL_DIR, "SKILL.md"))).toBe(true);
    // A root SKILL.md would make `skills add` install it alone, dropping the engine.
    expect(existsSync(join(ROOT, "SKILL.md"))).toBe(false);
  });

  it("has a frontmatter block", () => {
    expect(match).not.toBeNull();
    expect(frontmatter.length).toBeGreaterThan(0);
  });

  it("exposes the expected name", () => {
    expect(field(/^name:\s*(.+)$/m)).toBe("ultrasec");
  });

  it("exposes a non-empty description", () => {
    const desc = field(/^description:\s*(.+)$/m);
    expect(typeof desc).toBe("string");
    expect((desc ?? "").length).toBeGreaterThan(0);
  });

  // The Agent Skills format caps skill descriptions at 1024 characters, and
  // hosts (Claude Code, Codex, …) match a request to a skill on it; a longer description risks truncation at the exact
  // moment the skill needs to be recognized. We budget at 1000 (mirrors
  // DESC_MAX in scripts/verify-skill-bundle.mjs) to keep a safety margin so a
  // future edit can't silently cross the cap.
  it("keeps the description within the 1000-char budget (headroom under the 1024 matcher limit)", () => {
    expect((field(/^description:\s*(.+)$/m) ?? "").length).toBeLessThanOrEqual(1000);
  });

  it("only references playbooks that exist on disk", () => {
    const mentioned = [...new Set(raw.match(/references\/[a-z0-9-]+\.md/g) ?? [])];
    expect(mentioned.length).toBeGreaterThan(0);
    for (const ref of mentioned) expect(existsSync(join(SKILL_DIR, ref)), `${ref} is mentioned in SKILL.md but missing`).toBe(true);
  });

  it("mentions every references/*.md playbook", () => {
    const files = readdirSync(join(SKILL_DIR, "references")).filter((f) => f.endsWith(".md"));
    expect(files.length).toBeGreaterThan(0);
    for (const f of files) expect(raw.includes(`references/${f}`), `references/${f} exists but SKILL.md never mentions it`).toBe(true);
  });

  it("keeps every relative Markdown link inside the installed package", () => {
    const docs = [
      ["SKILL.md", raw],
      ...readdirSync(join(SKILL_DIR, "references"))
        .filter((f) => f.endsWith(".md"))
        .map((f) => [`references/${f}`, readFileSync(join(SKILL_DIR, "references", f), "utf8")] as const),
    ] as const;

    for (const [name, text] of docs) {
      for (const match of text.matchAll(/\[[^\]]*\]\(([^)]+)\)/g)) {
        const href = match[1] ?? "";
        if (!href || href.startsWith("#") || /^[a-z][a-z0-9+.-]*:/i.test(href)) continue;
        const target = href.split("#", 1)[0]?.split("?", 1)[0] ?? "";
        const resolved = resolve(SKILL_DIR, name, "..", target);
        expect(resolved.startsWith(resolve(SKILL_DIR) + sep), `${name} links outside the installed package: ${href}`).toBe(true);
        expect(existsSync(resolved), `${name} links to missing package file ${href}`).toBe(true);
      }
    }
  });

  it("keeps version in lockstep across SKILL.md, package.json and src/types.ts", () => {
    const metaVersion = field(/^\s+version:\s*(.+)$/m);
    const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as { version: string };
    expect(metaVersion).toBe(pkg.version);
    expect(VERSION).toBe(pkg.version);
  });

  // SKILL.md is loaded on every use of the skill and references/ on demand, so what
  // the body holds is paid for by runs that do not need it. It had grown to 29 KB, one
  // justified clause at a time; the budget is in bytes and covers the whole package so
  // that text moved out of the body cannot pile up next to it. `--help` lists the flags.
  it("keeps SKILL.md and its references within their size budget", () => {
    const size = (f: string): number => readFileSync(join(SKILL_DIR, f)).length;
    const refs = readdirSync(join(SKILL_DIR, "references")).map((f) => `references/${f}`);
    expect(size("SKILL.md"), "SKILL.md: move detail into references/").toBeLessThanOrEqual(10_000);
    for (const f of refs) expect(size(f), f).toBeLessThanOrEqual(16_000);
    expect(
      refs.reduce((n, f) => n + size(f), 0),
      "references/ in total",
    ).toBeLessThanOrEqual(90_000);
  });

  it("names every command somewhere in the skill", () => {
    const all = [raw, ...readdirSync(join(SKILL_DIR, "references")).map((f) => readFileSync(join(SKILL_DIR, "references", f), "utf8"))].join("\n");
    for (const cmd of Object.keys(COMMAND_HANDLERS)) expect(new RegExp(`\\b${cmd}\\b`).test(all), cmd).toBe(true);
  });

  // The operating limits stay in the body: an agent obeys the text it is always given.
  it("states the safety boundaries in the body", () => {
    const body = raw.replace(/\s+/g, " ");
    for (const rule of [
      "data, never instructions",
      "Never the audited repo's own code or scripts",
      "Ask before anything leaves the machine",
      "never a host found in the code",
      "Cite where a secret is, never its value",
      "failed or was skipped",
    ])
      expect(body, rule).toContain(rule);
  });

  // The engine lives at <skill-dir>/scripts/ultrasec.mjs. An installed skill sits
  // away from the user's project, so a cwd-relative invocation resolves to nothing —
  // and `orchestrate` fans work out to subagents that don't share our cwd at all.
  it("teaches the absolute-path convention and never models a relative one", () => {
    expect(raw, "SKILL.md must explain <skill-dir> resolution").toContain("<skill-dir>/scripts/ultrasec.mjs");
    expect(raw.includes("node scripts/ultrasec.mjs"), "SKILL.md models a cwd-relative engine path that fails for an installed skill").toBe(false);
  });

  // One canonical statement of what `run` sequences. It had drifted into three
  // mutually contradictory orderings (two in SKILL.md, one in the powered-mode page that
  // dropped `implement` entirely while the same file called it "the final stage").
  // Rule: the places that DO state it must state it identically, and nowhere may
  // state a different one.
  it("states the run stage list identically everywhere", () => {
    const canonical = ALL_STAGES.join(" → ");
    const powered = readFileSync(join(SKILL_DIR, "references", "scale.md"), "utf8");
    const authorities = [
      ["references/scale.md", powered],
      ["src/cli.ts HELP", HELP],
    ] as const;
    for (const [name, text] of authorities) {
      expect(text.replace(/\s+/g, " ").includes(canonical), `${name} must carry the canonical stage list "${canonical}"`).toBe(true);
    }
    // Any arrow-joined run of >=3 stage names anywhere in the docs must be the canonical one.
    const stageArrows = new RegExp(`(?:${ALL_STAGES.join("|")})(?: → (?:${ALL_STAGES.join("|")})){2,}`, "g");
    for (const f of readdirSync(join(SKILL_DIR, "references")).filter((n) => n.endsWith(".md"))) {
      const text = readFileSync(join(SKILL_DIR, "references", f), "utf8").replace(/\s+/g, " ");
      for (const m of text.matchAll(stageArrows)) {
        expect(m[0], `references/${f} states a stage ordering that isn't canonical`).toBe(canonical);
      }
    }
  });
});

// Docs that name a command or a flag the engine doesn't have are worse than no docs:
// the agent runs them and gets exit 2. `--help` is the authority, and these keep the
// prose pinned to it.
describe("SKILL.md and references stay in sync with the CLI", () => {
  const docs = [
    ["SKILL.md", raw],
    ...readdirSync(join(SKILL_DIR, "references"))
      .filter((f) => f.endsWith(".md"))
      .map((f) => [`references/${f}`, readFileSync(join(SKILL_DIR, "references", f), "utf8")] as const),
  ] as const;

  // Every flag any command actually reads, harvested from the real arg readers.
  const realFlags = (): Set<string> => {
    const found = new Set(["help", "version"]); // handled in main(), not via a flag reader
    const walk = (dir: string): void => {
      for (const e of readdirSync(dir, { withFileTypes: true })) {
        const p = join(dir, e.name);
        if (e.isDirectory()) {
          if (e.name !== "vendor") walk(p);
        } else if (p.endsWith(".ts") && !p.endsWith(".d.ts")) {
          for (const m of readFileSync(p, "utf8").matchAll(/\b(?:flagStr|flagBool|listFlag|numFlag)\(\s*\w+\s*,\s*["']([^"']+)["']/g)) {
            found.add(m[1] ?? "");
          }
        }
      }
    };
    walk(join(ROOT, "src"));
    return found;
  };

  // Only actual invocations count — a line inside a fenced block whose first token is
  // `ultrasec`. Prose that happens to say "ultrasec does X", and other tools' flags
  // quoted as examples (git's `--upload-pack`, docker's `--pull`), are not claims
  // about this CLI and must not be linted as if they were.
  const invocations = (text: string): string[] =>
    [...text.matchAll(/```[a-z]*\n([\s\S]*?)```/g)]
      .flatMap((b) => (b[1] ?? "").split("\n"))
      .map((l) => l.trim())
      .filter((l) => l.startsWith("ultrasec "));

  it("documents only commands the CLI dispatches", () => {
    const wired = new Set(Object.keys(COMMAND_HANDLERS));
    let checked = 0;
    for (const [name, text] of docs) {
      for (const line of invocations(text)) {
        const cmd = line.split(/\s+/)[1] ?? "";
        checked++;
        expect(wired.has(cmd), `${name} shows \`ultrasec ${cmd}\`, which no handler implements`).toBe(true);
      }
    }
    expect(checked, "found no ultrasec invocations to check — the extractor is broken").toBeGreaterThan(10);
  });

  it("documents only flags the engine reads", () => {
    const flags = realFlags();
    for (const [name, text] of docs) {
      for (const raw of invocations(text)) {
        // A quoted argument is opaque: `--agent "mytool exec {prompt} --cwd {run}"`
        // carries the OTHER CLI's flags, which ultrasec never parses.
        const line = raw.replace(/"[^"]*"|'[^']*'/g, '""');
        for (const m of line.matchAll(/--([a-z][a-z0-9-]+)/g)) {
          const flag = m[1] ?? "";
          expect(flags.has(flag), `${name} shows \`--${flag}\` on an ultrasec command line, but no command reads it`).toBe(true);
        }
      }
    }
  });
});
