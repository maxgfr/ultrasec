import { resolve } from "node:path";
import { flagStr, flagBool, println, eprintln, type ParsedArgs, linesCapped, listCapped, repoProblem } from "../util.js";
import { loadDossier, writeDossier } from "../store.js";
import { scanRepo } from "../scan.js";
import {
  buildGuardMatrix,
  contextMarkers,
  guardDiscovery,
  guardTotals,
  hasMarker,
  parseGuardVerdicts,
  renderGuardsMd,
  GUARD_LENSES,
  LENSES,
  NOT_A_HANDLER,
  type GuardInput,
  type GuardLens,
  type GuardRow,
} from "../guards.js";
import { ingestDiscoveries } from "../investigate.js";
import { detectedIds } from "../classes/markers.js";
import { loadContextDoc } from "../context.js";
import { emitWorklist, stageFiles, readApply, persistFindings, wantsMdTwin, worklistNote } from "../stage.js";
import { surfaceDropped, type ParseResult } from "../apply-parse.js";

// `ultrasec guards --run <dir> [--repo <dir>]`      → GUARDS.todo.json (+ GUARDS.md with --md)
// `ultrasec guards --apply GUARDS.json --run <dir>` → fold the verdicts in
// `ultrasec guards --lens throttle …`               → THROTTLE.todo.json (+ THROTTLE.md with --md)
//
// The stage that asks the questions a taint pass cannot: which request handlers
// has nobody put an authorization check in front of, and which has nobody put a
// rate limit in front of? See `src/guards.ts` for why this exists and what a row
// does and does not claim.

/** Every `--marker` value, repeated or comma-separated. */
function markerFlags(args: ParsedArgs): string[] {
  const v = args.flags.marker;
  const values = (Array.isArray(v) ? v : [v]).filter((x): x is string => typeof x === "string");
  return values
    .flatMap((x) => x.split(","))
    .map((x) => x.trim())
    .filter(Boolean);
}

const isLens = (s: string): s is GuardLens => (GUARD_LENSES as readonly string[]).includes(s);

export function runGuards(args: ParsedArgs): number {
  const run = resolve(flagStr(args, "run") ?? ".ultrasec");
  const strict = flagBool(args, "strict");

  // An unrecognized lens is an ERROR, never a silent fall-back to `auth` —
  // asking for `--lens throtle` and quietly auditing authorization instead is
  // how a whole class goes unexamined without anyone noticing. Same failure
  // mode `--budget` fails closed on.
  const lensName = flagStr(args, "lens");
  if (lensName !== undefined && !isLens(lensName)) {
    eprintln(`ultrasec guards: unknown --lens '${lensName}' (expected ${GUARD_LENSES.join("|")}).`);
    return 2;
  }
  const lens: GuardLens = lensName && isLens(lensName) ? lensName : "auth";
  const spec = LENSES[lens];
  const [present, absent, waived] = spec.verdicts;
  const label = lens === "auth" ? "guard" : "rate limit";

  let dossier: ReturnType<typeof loadDossier>;
  try {
    dossier = loadDossier(run);
  } catch (e) {
    eprintln(`ultrasec guards: ${(e as Error).message}`);
    return 2;
  }
  const repo = resolve(flagStr(args, "repo") ?? dossier.manifest.repo);
  const problem = repoProblem(repo);
  if (problem) {
    eprintln(`ultrasec guards: ${problem}`);
    return 2;
  }
  // The project's own guard helpers: declared once in CONTEXT.md (`Auth markers:`
  // / `Throttle markers:`) so every run inherits them, or ad hoc with --marker.
  const markers = [...new Set([...contextMarkers(loadContextDoc(run), lens), ...markerFlags(args)])];
  // Test files are left out unless the scan kept them (`scan --include-tests`).
  // The stack the scan detected: its packs add the guard names only it uses.
  const matrixOpts = { includeTests: dossier.manifest.passes?.includeTests === true, detected: detectedIds(dossier.manifest.frameworks) };

  const applyPath = flagStr(args, "apply");
  if (applyPath) {
    let parsed: ParseResult<GuardInput>;
    try {
      parsed = readApply(applyPath, lens === "auth" ? /guard.*\.json$/i : /throttle.*\.json$/i, (raw) => parseGuardVerdicts(raw, lens));
    } catch (e) {
      eprintln(`ultrasec guards --apply: ${(e as Error).message}`);
      return 2;
    }

    // Re-derive the matrix rather than trusting the worklist on disk: a verdict
    // must name a handler that exists in the CODE, so a stale or hand-edited
    // GUARDS.json cannot introduce a finding whose citation nobody checked.
    const byId = new Map(buildGuardMatrix(scanRepo(repo), lens, markers, matrixOpts).map((r) => [r.id, r]));
    const unknown: string[] = [];
    const discoveries = [];
    let confirmedPresent = 0;
    let waivedRows = 0;
    let notHandlers = 0;
    for (const row of parsed.rows) {
      const at = byId.get(row.id);
      if (!at) {
        unknown.push(row.id);
        continue;
      }
      if (row.verdict === present) confirmedPresent++;
      else if (row.verdict === waived) waivedRows++;
      else if (row.verdict === NOT_A_HANDLER) notHandlers++;
      else discoveries.push(guardDiscovery(at, row.note, lens));
    }

    const res = ingestDiscoveries(dossier, discoveries, repo, { context: loadContextDoc(run) });
    persistFindings(run, dossier, res.findings);

    if (flagBool(args, "json")) {
      println(
        JSON.stringify({
          filed: res.ingested,
          folded: res.folded,
          [present]: confirmedPresent,
          [waived]: waivedRows,
          [NOT_A_HANDLER]: notHandlers,
          rejected: res.rejected.map((r) => ({ file: r.discovery.file, line: r.discovery.line, reason: r.reason })),
          unknown,
          dropped: parsed.dropped,
        }),
      );
      return strict && (unknown.length || res.rejected.length || parsed.dropped.length) ? 1 : 0;
    }
    println(`ultrasec guards --apply → ${run}`);
    println(
      `  ${res.ingested} ${absent} handler(s) filed as findings · ${res.folded} folded into existing · ${confirmedPresent} confirmed ${present} · ${waivedRows} ${waived}${notHandlers ? ` · ${notHandlers} ${NOT_A_HANDLER} (dropped)` : ""}`,
    );
    for (const line of linesCapped(res.rejected.map((r) => `  ✗ rejected ${r.discovery.file}:${r.discovery.line} — ${r.reason}`))) eprintln(line);
    if (unknown.length)
      eprintln(
        `  ✗ ${listCapped(`dropped ${unknown.length} row(s) naming no handler in the current matrix (re-run \`ultrasec guards${lens === "auth" ? "" : " --lens " + lens}\` and refill)`, unknown)}`,
      );
    const code = surfaceDropped(parsed.dropped, strict, eprintln);
    if (strict && (unknown.length || res.rejected.length)) return 1;
    return code;
  }

  const scan = scanRepo(repo);
  const rows: GuardRow[] = buildGuardMatrix(scan, lens, markers, matrixOpts);
  const elsewhere = hasMarker(scan, lens, markers, matrixOpts);
  const files = stageFiles(spec.stem);
  const wroteMd = wantsMdTwin(args);
  const todoPath = emitWorklist(run, files, rows, () => renderGuardsMd(rows, loadContextDoc(run), lens, elsewhere), { md: wroteMd });
  const t = guardTotals(rows, elsewhere);

  // Record the pass, so `coverage` can stop calling CWE-306/862 (auth) and
  // CWE-407/770 (throttle) "not enumerated". Written on EMIT rather than on
  // apply: the enumeration is what the coverage claim is about, and an
  // unadjudicated row is reported as the open question it is.
  writeDossier(run, { ...dossier, manifest: { ...dossier.manifest, passes: { ...dossier.manifest.passes, [spec.pass]: true } } });

  if (flagBool(args, "json")) {
    println(JSON.stringify({ todo: todoPath, items: rows.length, counts: t }));
    return 0;
  }

  println(`ultrasec guards${lens === "auth" ? "" : ` --lens ${lens}`} → ${run}`);
  println(
    `  ${t.handlers} handler(s) reading request data · ${t.unguarded} with no visible ${label}${t.fileScoped ? ` · ${t.fileScoped} file-scoped (weaker evidence)` : ""}`,
  );
  if (markers.length) println(`  project markers: ${markers.join(", ")}`);
  if (t.noMarkerAnywhere && lens === "throttle") {
    println(`  ⚠️  NO throttling marker anywhere in the tree — that is one architectural fact, not ${t.handlers} findings.`);
    println(`      Decide once in CONTEXT.md: nothing bounds request volume, or the limit lives outside the repo (ingress/CDN/gateway)?`);
  } else if (t.noMarkerAnywhere) {
    println(`  ⚠️  NO auth marker anywhere in the tree — that is one architectural fact, not ${t.handlers} findings.`);
    println(`      Decide once in CONTEXT.md: public by design, or authenticated outside the repo (gateway/ingress/proxy)?`);
  }
  if (lens === "throttle" && t.unguardedLoginShaped) {
    println(`  ⚠️  ${t.unguardedLoginShaped} of them look like AUTH endpoints — there the absence is credential stuffing (CWE-307)`);
    println(`      and, if a failed login distinguishes an unknown account from a wrong password, enumeration (CWE-204).`);
  }
  if (!t.handlers) {
    println(`  no HTTP/WS handler found — if the app has routes, check \`manifest.extraction\` and the scan's --scope.`);
  }
  println(`  worklist: ${todoPath}`);
  println(worklistNote(files, wroteMd));
  println(
    `  next: read each row's handler, set a verdict per row (${present}|${absent}|${waived}|${NOT_A_HANDLER}), then \`ultrasec guards${lens === "auth" ? "" : ` --lens ${lens}`} --apply ${spec.stem}.json --run ${run}\``,
  );
  return 0;
}
