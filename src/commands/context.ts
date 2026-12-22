import { mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { flagStr, flagBool, listFlag, numFlag, println, eprintln, isScannableDir, type ParsedArgs } from "../util.js";
import { scanRepo } from "../scan.js";
import { buildAttackSurface } from "../map.js";
import { buildContextScaffold, renderContextScaffoldMd, CONTEXT_OUTLINE } from "../context.js";
import { wantsMdTwin } from "../stage.js";
import { overwriteProblem } from "../runlayout.js";

// `ultrasec context --repo <dir> [--out .ultrasec] [--scope <glob>] [--json]`
// The project-context primer: emit a deterministic scaffold (CONTEXT.scaffold.json)
// + a brief (CONTEXT.todo.md). The agent then authors CONTEXT.md, which ultrasec
// injects into the dossier + verify worklist for every later stage. No `--apply`:
// CONTEXT.md is the agent's free-form prose, additive evidence only.
export function runContext(args: ParsedArgs): number {
  const repo = resolve(flagStr(args, "repo") ?? ".");
  const out = resolve(flagStr(args, "out") ?? ".ultrasec");

  if (!isScannableDir(repo)) {
    eprintln(`ultrasec context: --repo '${repo}' is not a directory.`);
    return 2;
  }

  const outProblem = overwriteProblem(out, ["CONTEXT.scaffold.json"]);
  if (outProblem) {
    eprintln(`ultrasec context: ${outProblem}`);
    return 2;
  }

  const scanOpts = {
    scope: listFlag(args, "scope"),
    include: listFlag(args, "include"),
    exclude: listFlag(args, "exclude"),
    maxFiles: numFlag(args, "max-files"),
    gitignore: flagBool(args, "gitignore"),
  };

  let scaffold: ReturnType<typeof buildContextScaffold>;
  let totalSources = 0;
  try {
    const scan = scanRepo(repo, scanOpts);
    const surface = buildAttackSurface(scan);
    totalSources = surface.totals.sources;
    scaffold = buildContextScaffold(repo, scan, surface);
  } catch (e) {
    eprintln(`ultrasec context: ${(e as Error).message}`);
    return 2;
  }
  // The scaffold list is CAPPED and one-line-per-file. Printing its length alone
  // presented a bounded brief as the whole surface — which is how a repo with 19
  // API routes could read as having three.
  const shown = scaffold.entryPoints.length;
  const entryNote = shown < totalSources ? `${shown} file(s) shown of ${totalSources} site(s)` : `${shown}`;

  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, "CONTEXT.scaffold.json"), JSON.stringify(scaffold, null, 2));
  // The human brief is opt-in, like every worklist twin (see stage.ts): the
  // scaffold JSON is the input, and the outline is printed below.
  const wroteMd = wantsMdTwin(args);
  if (wroteMd) writeFileSync(join(out, "CONTEXT.todo.md"), renderContextScaffoldMd(repo, out, scaffold));

  if (flagBool(args, "json")) {
    println(JSON.stringify(scaffold, null, 2));
    return 0;
  }
  println(`ultrasec context → ${out}`);
  println(`  ${join(out, "CONTEXT.scaffold.json")}${wroteMd ? `  ·  ${join(out, "CONTEXT.todo.md")}` : ""}`);
  println(
    `  frameworks: ${scaffold.frameworks.join(", ") || "—"}  ·  entry points: ${entryNote}  ·  auth sites: ${scaffold.authMiddleware.length}  ·  sanitizers: ${scaffold.sanitizers.length}`,
  );
  println(`  next: author ${join(out, "CONTEXT.md")} from the scaffold, covering:`);
  CONTEXT_OUTLINE.forEach((line, i) => println(`    ${i + 1}. ${line}`));
  println(`  then run \`scan\`/\`verify\` — it's injected into every dossier.`);
  return 0;
}
