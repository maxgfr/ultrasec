import { resolve } from "node:path";
import { flagStr, flagBool, listCapped, println, eprintln, type ParsedArgs, repoProblem } from "../util.js";
import { loadDossier } from "../store.js";
import { emitWorklist, readApply, persistFindings, stageFiles, wantsMdTwin, worklistNote } from "../stage.js";
import { surfaceDropped } from "../apply-parse.js";
import { loadContextDoc } from "../context.js";
import { ADJUDICATION_SURFACE, parseSurfaceFlag, SURFACE_FILTERS } from "../surface.js";
import { buildRevalidateWorklist, renderRevalidateMd, applyRevalidations, parseRevalidations, revalFactsFromWorklist } from "../revalidate.js";

// `ultrasec revalidate --run <dir> [--repo <dir>]`              → emit git-fact worklist
// `ultrasec revalidate --apply <file|dir|a,b,c> --run <dir>`    → fold verdicts back in
// Scope: findings the pipeline already promoted (confirmed / needs-human). The
// git-history false-positive cut — deepsec's "revalidate" pass, ultrasec-style.
export function runRevalidate(args: ParsedArgs): number {
  const run = resolve(flagStr(args, "run") ?? ".ultrasec");
  let dossier: ReturnType<typeof loadDossier>;
  try {
    dossier = loadDossier(run);
  } catch (e) {
    eprintln(`ultrasec revalidate: ${(e as Error).message}`);
    return 2;
  }
  const repo = resolve(flagStr(args, "repo") ?? dossier.manifest.repo);
  const problem = repoProblem(repo);
  if (problem) {
    eprintln(`ultrasec revalidate: ${problem}`);
    return 2;
  }

  const applyPath = flagStr(args, "apply");
  if (applyPath) {
    let parsed: ReturnType<typeof parseRevalidations>;
    try {
      parsed = readApply(applyPath, /revalidat.*\.json$/i, parseRevalidations);
    } catch (e) {
      eprintln(`ultrasec revalidate: cannot read revalidations at ${(e as Error).message}`);
      return 2;
    }
    const strict = flagBool(args, "strict");
    // Recompute git facts from CURRENT repo state so the drift guard + inferred
    // fixing commits reflect HEAD, not whatever was emitted earlier.
    const facts = revalFactsFromWorklist(buildRevalidateWorklist(dossier, repo, { surface: "all", ids: new Set(parsed.rows.map((r) => r.id)) }));
    const res = applyRevalidations(dossier, parsed.rows, facts);
    // Fail closed on an entirely stale fragment: every verdict targeting an id
    // outside the revalidation scope means the false-positive cut never engaged.
    if (res.applied === 0 && res.ignored.length > 0) {
      eprintln(
        `ultrasec revalidate --apply: all ${res.ignored.length} verdict(s) target unknown ids (${listCapped("", res.ignored)}) — stale fragment? Re-emit the worklist (\`revalidate --run ${run}\`) and re-adjudicate; nothing was folded.`,
      );
      return 2;
    }
    persistFindings(run, dossier, res.findings);

    if (flagBool(args, "json")) {
      println(
        JSON.stringify(
          {
            applied: res.applied,
            stillValid: res.stillValid,
            fixed: res.fixed,
            dismissed: res.dismissed,
            needsHuman: res.needsHuman,
            flagged: res.flagged,
            ignored: res.ignored,
            dropped: parsed.dropped,
          },
          null,
          2,
        ),
      );
      return strict && parsed.dropped.length > 0 ? 1 : 0;
    }
    println(`ultrasec revalidate --apply → updated ${run}/findings.json`);
    println(
      `  applied ${res.applied} verdict(s): ${res.stillValid} still-valid · ${res.fixed} fixed · ${res.dismissed} dismissed · ${res.needsHuman} needs-human`,
    );
    if (res.ignored.length) println(`  ${listCapped(`${res.ignored.length} verdict(s) ignored (unknown id)`, res.ignored)}`);
    // One line per REASON with its ids — the reasons are a short fixed set.
    const byReason = new Map<string, string[]>();
    for (const fl of res.flagged) byReason.set(fl.reason, [...(byReason.get(fl.reason) ?? []), fl.id]);
    for (const [reason, ids] of byReason) println(`  ⚠️  ${listCapped(reason, ids)}`);
    return surfaceDropped(parsed.dropped, strict, println);
  }

  // Emit mode. `--surface` narrows the worklist only (default `code+supply`).
  const surfaceFlag = flagStr(args, "surface");
  const surface = parseSurfaceFlag(surfaceFlag, ADJUDICATION_SURFACE);
  if (surface === null) {
    eprintln(`ultrasec revalidate: unknown --surface "${surfaceFlag}" — expected one of: ${SURFACE_FILTERS.join(", ")}.`);
    return 2;
  }
  const items = buildRevalidateWorklist(dossier, repo, { surface });
  const files = stageFiles("REVALIDATE");
  const wroteMd = wantsMdTwin(args);
  const todoPath = emitWorklist(run, files, items, () => renderRevalidateMd(items, loadContextDoc(run)), { md: wroteMd });

  // The worklist is on disk; `--json` says where and how much.
  if (flagBool(args, "json")) {
    println(JSON.stringify({ todo: todoPath, items: items.length, counts: { surface } }));
    return 0;
  }
  println(`ultrasec revalidate → ${todoPath} (${items.length} item${items.length === 1 ? "" : "s"})`);
  println(worklistNote(files, wroteMd));
  if (!items.length) {
    println(`  no confirmed/needs-human findings to revalidate — run \`verify --apply\` first.`);
  } else {
    println(`  decide still-valid/fixed/false-positive/uncertain per finding, save REVALIDATE.json, then:`);
    println(`  ultrasec revalidate --apply REVALIDATE.json --run ${run}`);
  }
  return 0;
}
