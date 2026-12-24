import type { Dossier } from "./store.js";
import { BROCARDS, SEVERITIES, VERDICTS, type Brocard, type Finding, type NoiseClass, type Severity, type Status, type Verdict } from "./types.js";
import { severityRank } from "./rank.js";
import { byStr, engineProse, hasStageBlock, withStageNote } from "./util.js";
import { redactSecrets } from "./redact.js";
import { proposalOf, renderProposalSummary } from "./noise.js";
import { parseIdVerdictRows, type ParseResult } from "./apply-parse.js";
import { ADJUDICATION_SURFACE, inSurface, surfaceOf, type SurfaceFilter } from "./surface.js";

// The adversarial verification gate. The engine emits a claim↔evidence worklist;
// the AI (skeptic subagents) adjudicates each finding by reading the dossier's
// real code, then `--apply` folds the verdicts back in. The policy is
// deliberately CONSERVATIVE: aggressive auto-suppression discards real bugs
// (research shows ~22%), so a high/critical finding is only dismissed on an
// explicit `refuted`; anything merely `unsupported`/uncertain becomes
// `needs-human` rather than disappearing.

export interface VerifyItem {
  id: string;
  severity: string;
  cwe?: string;
  title: string;
  category: string;
  /** What must hold for this to be a real, exploitable issue: the first
   *  sentence of the engine's own prose and its evidence (`claimOf`), without
   *  the stage notes an earlier pass appended. Absent on a dependency
   *  advisory, whose message is the advisory text the report already carries. */
  claim?: string;
  /** Files the adjudicator should open. */
  files: string[];
  /** Filled by the adjudicator. */
  verdict: Verdict | null;
  note: string;
  /**
   * Filled by the adjudicator on a `refuted` verdict — the named ground.
   *
   * Present as an explicit `null` because its ABSENCE was the defect: the
   * vocabulary was described in the Markdown brief while the JSON an adjudicator
   * actually fills had no slot for it, so grounds were written into `note` and
   * `check --semantic` then reported every one of them as unargued. On the first
   * real audit that was 96 dismissals and zero brocards.
   */
  brocard: Brocard | null;
  exploitPath?: string;
  /** The noise-by-construction class the engine proposes; its ground and why
   *  are the class's own (schemas.md). A suggestion to accept or refuse — never
   *  a filled-in verdict. */
  proposed?: NoiseClass;
  /** What the engine saw about whether the value actually ARRIVES at the sink —
   *  scope tier, def-use verdict, and (for an assignment sink) whether anything
   *  tracked appears in the assigned value. Evidence, never a verdict. */
  reachability?: string;
  /** Upstream-agent signal (e.g. deepsec revalidation verdict) — a HINT shown to
   *  the adjudicator, never auto-applied. Absent unless `priorAnalysis` exists. */
  priorSignal?: string;
  /** Set only on a RE-OPENED item (`--all`): the verdict an earlier pass already
   *  recorded before escalating it to needs-human. Its presence is what tells the
   *  adjudicator this row is not new work. */
  priorVerdict?: Verdict;
}

export interface VerdictInput {
  id: string;
  verdict: Verdict;
  note?: string;
  exploitPath?: string;
  /** Named ground for a refutation (see BROCARDS). Ignored on other verdicts. */
  brocard?: Brocard;
  /** A ground that is not one of `BROCARDS`, kept so the fold can name it. */
  unknownBrocard?: string;
  /** The impact the adjudicator actually demonstrated, on a `supported` verdict.
   *  It can only LOWER the engine's severity — see `applyVerdicts`. */
  severity?: Severity;
}

/**
 * A `needs-human` finding that ALREADY carries a verdict was adjudicated by an
 * earlier pass — someone read it and escalated it deliberately. One that does
 * not was escalated by some other stage and has never been ruled on.
 *
 * That distinction is the whole of the delta: it is the only "already
 * adjudicated" marker the dossier holds (there is no timestamp and no verdict
 * history), and it is enough.
 */
function reOpened(f: Finding): boolean {
  return f.status === "needs-human" && f.verdict !== undefined;
}

/** Findings still needing adjudication (open or previously needs-human), within
 *  the surface the worklist covers. */
function pending(findings: Finding[], surface: SurfaceFilter): Finding[] {
  return findings.filter((f) => (f.status === "open" || f.status === "needs-human") && inSurface(f, surface));
}

export interface WorklistOptions {
  /**
   * Re-emit findings an earlier pass already adjudicated as `needs-human`.
   *
   * Off by default, and that default is a behaviour change with a body count.
   * The worklist used to re-emit every non-terminal finding unconditionally, so
   * a batch meant to cover 11 new discoveries arrived holding 171 rows; filling
   * it in flipped 160 already-argued advisories to `supported` in one apply.
   * Re-visiting an escalation is legitimate — it is why the re-emission exists —
   * but it has to be asked for.
   */
  all?: boolean;
  /**
   * Which surface to emit. Default `code+supply`: a dependency advisory is
   * decided from the report's per-package table, not by reading a dossier, and
   * it no longer blocks `check --semantic`. `all` restores the old scope.
   */
  surface?: SurfaceFilter;
}

/** How the worklist was composed, for the header and the CLI summary. */
export interface WorklistCounts {
  fresh: number;
  reOpened: number;
  /** Re-opened items withheld because `--all` was not passed. */
  withheld: number;
}

export function worklistCounts(dossier: Dossier, opts: WorklistOptions = {}): WorklistCounts {
  const p = pending(dossier.findings, opts.surface ?? ADJUDICATION_SURFACE);
  const re = p.filter(reOpened).length;
  return { fresh: p.length - re, reOpened: opts.all ? re : 0, withheld: opts.all ? 0 : re };
}

/**
 * One line of reachability evidence for a worklist item, so a fan-out
 * adjudicator sees it without opening the dossier. Absent when the engine has
 * nothing to say, which keeps the emitted JSON identical for those items.
 */
function reachabilityLine(f: Finding): string | undefined {
  const bits: string[] = [];
  if (f.sourceScope) bits.push(`scope ${f.sourceScope}${f.sourceScope === "file" ? " (co-location only)" : ""}`);
  if (f.dataflow) bits.push(`def-use ${f.dataflow}`);
  const assigned = f.flow?.assigned;
  if (assigned) {
    const uses = (f.flow?.tainted ?? []).some((n) => new RegExp(`\\b${n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`).test(assigned));
    // The walk is per-file: on a cross-file path "no tracked binding" is the
    // expected reading of a REAL flow, not a signal against it.
    const crossFile = new Set((f.path ?? []).map((p) => p.file)).size > 1;
    bits.push(
      `assigned value ${uses ? "USES a tracked binding" : crossFile ? "is a parameter (cross-file — walk cannot follow)" : "uses NO tracked binding, same file"}`,
    );
  }
  return bits.length ? bits.join(" · ") : undefined;
}

/** The longest a claim's statement (or its evidence) runs in a worklist row. */
export const CLAIM_CAP = 240;

function cap(text: string): string {
  return text.length > CLAIM_CAP ? `${text.slice(0, CLAIM_CAP - 1)}…` : text;
}

/**
 * What a worklist row says the finding claims: the FIRST SENTENCE of the
 * engine's own prose (stage notes dropped), then its `Evidence:` line, each
 * capped at CLAIM_CAP.
 *
 * The rest of an engine message is the class's explanation and advice — the
 * same paragraph on every member of a rule: 133 unpinned-action rows on one
 * monorepo carried the same 330 characters each, and every taint row ends on
 * the same "Heuristic — verify…" sentence. The row is an index for
 * adjudication; `dossier <id>` prints the whole message under "What to decide".
 */
export function claimOf(message: string): string {
  const [body = "", ...evidence] = engineProse(message).split(/\n\n(?=Evidence:)/);
  const flat = body.replace(/\s+/g, " ").trim();
  const first = /^(.+?[.!?])(?:\s|$)/.exec(flat)?.[1] ?? flat;
  const ev = evidence.join(" ").replace(/\s+/g, " ").trim();
  return ev ? `${cap(first)} ${cap(ev)}` : cap(first);
}

/** One finding as a verify item — the row the worklist holds and the line a
 *  fan-out prompt carries. */
export function verifyItemOf(f: Finding): VerifyItem {
  const files = new Set<string>();
  for (const p of f.path ?? []) files.add(`${p.file}:${p.line}`);
  if (f.sink) files.add(`${f.sink.file}:${f.sink.line}`);
  if (f.source) files.add(`${f.source.file}:${f.source.line}`);
  const item: VerifyItem = {
    id: f.id,
    severity: f.severity,
    cwe: f.cwe,
    title: f.title,
    category: f.category,
    ...(surfaceOf(f) === "deps" ? {} : { claim: claimOf(f.message) }),
    files: [...files],
    verdict: null,
    note: "",
    brocard: null,
  };
  if (f.noise) item.proposed = f.noise;
  const reach = reachabilityLine(f);
  if (reach) item.reachability = reach;
  const pa = f.priorAnalysis;
  if (pa?.revalidationVerdict) item.priorSignal = `${pa.tool} revalidation: ${pa.revalidationVerdict}`;
  if (reOpened(f)) item.priorVerdict = f.verdict;
  return item;
}

export function buildWorklist(dossier: Dossier, opts: WorklistOptions = {}): VerifyItem[] {
  return pending(dossier.findings, opts.surface ?? ADJUDICATION_SURFACE)
    .filter((f) => opts.all || !reOpened(f))
    .slice()
    .sort((a, b) => byStr(a.id, b.id))
    .map(verifyItemOf);
}

/** Round-robin slice `i` of `n` over the stable worklist order (balanced shards). */
export function shard<T>(items: T[], n: number, i: number): T[] {
  return items.filter((_, idx) => idx % n === i);
}

export function renderWorklistMd(items: VerifyItem[], context?: string, counts?: WorklistCounts): string {
  const L: string[] = [];
  L.push(`# ultrasec verification worklist (${items.length})`);
  L.push("");
  // Say what this batch IS. A worklist that silently mixes new candidates with
  // findings someone already argued over reads as pure delta, and gets filled in
  // as one — which is how 160 adjudicated advisories were re-verdicted at once.
  if (counts && (counts.reOpened || counts.withheld)) {
    if (counts.withheld)
      L.push(`**${counts.fresh} new** · ${counts.withheld} already adjudicated as needs-human and NOT shown — pass \`--all\` to re-open them.`);
    else L.push(`**${counts.fresh} new** · ${counts.reOpened} re-opened (already adjudicated once; each carries its \`priorVerdict\`).`);
    L.push("");
  }
  L.push(`For each item: open the cited code (\`ultrasec dossier <id>\`), decide whether`);
  L.push(`the flow is **real and exploitable**, and set a verdict:`);
  L.push(`\`supported\` · \`partial\` · \`unsupported\` · \`refuted\` (+ a short note, and an`);
  L.push(`\`exploitPath\` when supported). Save as verdicts.json (array of`);
  L.push(`{id, verdict, note, exploitPath, brocard}) and run \`ultrasec verify --apply verdicts.json\`.`);
  L.push(`A \`partial\`/\`unsupported\` note names the fact still missing; an optional \`severity\``);
  L.push(`on \`supported\` lowers the rating to the impact you demonstrated, never raises it.`);
  L.push("");
  L.push(`> Be skeptical, but do NOT dismiss a high/critical finding unless you can`);
  L.push(`> positively **refute** it. Uncertain ⇒ leave it for a human.`);
  L.push("");
  L.push(`On \`refuted\`, name the ground in the item's \`brocard\` field — one of:`);
  L.push(BROCARDS.map((b) => `\`${b}\``).join(" · "));
  L.push("");
  L.push(`A prose \`note\` is not a ground: \`check --semantic\` reads \`brocard\`, and a`);
  L.push(`carefully-argued note in the wrong field still reports as an unargued dismissal.`);
  L.push(`Not proving something is not disproving it: a refutation you cannot name a ground for`);
  L.push(`is \`unsupported\`. See references/adjudication.md.`);
  L.push("");
  // Project context (presence-gated): the agent-authored CONTEXT.md frames every
  // judgment below. Absent CONTEXT.md ⇒ omitted (output byte-identical to today).
  if (context) {
    L.push(`## Project context`);
    L.push(`_From \`CONTEXT.md\` — the project's trust model; background, never a verdict._`);
    L.push("");
    L.push(context);
    L.push("");
  }
  L.push(...renderProposalSummary(items.map((it) => ({ id: it.id, proposed: it.proposed ? proposalOf(it.proposed) : undefined }))));
  for (const it of items) {
    L.push(`## ${it.id} — [${it.severity}] ${it.title}`);
    if (it.cwe) L.push(`- ${it.cwe} · ${it.category}`);
    L.push(`- files: ${it.files.map((f) => `\`${f}\``).join(", ")}`);
    if (it.claim) L.push(`- claim: ${it.claim}`);
    if (it.reachability) L.push(`- reachability (engine evidence, not a verdict): ${it.reachability}`);
    if (it.priorSignal) L.push(`- signal (not a verdict — adjudicate yourself): ${it.priorSignal}`);
    if (it.proposed) {
      const p = proposalOf(it.proposed);
      L.push(`- proposed ground \`${p.ground}\` (${p.class}) — ${p.why}. Accept it or refuse it; it is not a verdict.`);
    }
    if (it.priorVerdict) L.push(`- **re-opened** — an earlier pass ruled \`${it.priorVerdict}\` and escalated it. Not new work.`);
    L.push("");
  }
  return L.join("\n") + "\n";
}

export interface ApplyResult {
  findings: Finding[];
  applied: number;
  confirmed: number;
  dismissed: number;
  needsHuman: number;
  /** Conservative overrides: unsupported/partial high-severity kept for a human. */
  keptForHuman: { id: string; verdict: Verdict; severity: string }[];
  /** Stale verdicts: ids that resolve to no finding (sorted) — reported, never silently dropped. */
  ignored: string[];
  /**
   * Verdicts that CHANGED a finding an earlier pass had already ruled on.
   *
   * Re-applying the same verdict is a no-op and stays quiet; this is only the
   * rows that moved someone's existing judgement. Surfaced so a batch can never
   * re-decide 160 findings without saying so, and gated behind `--re-verdict`
   * under `--strict`.
   */
  reVerdicted: { id: string; from: Verdict | undefined; to: Verdict; wasStatus: Status }[];
  /** `supported` rows that carried no `exploitPath` (sorted): confirmed with no
   *  attacker scenario. Reported always, failing under `--strict`. */
  noScenario: string[];
  /** Confirmed findings whose severity the verdict lowered to the demonstrated impact. */
  lowered: { id: string; from: Severity; to: Severity }[];
  /** Refutations whose `brocard` is not a known ground; the verdict folded, the ground did not. */
  unknownGround: { id: string; brocard: string }[];
}

/** Critical/high — the tier the conservative policy refuses to auto-dismiss on
 *  anything short of an explicit refutation. Exported so every adjudicating stage
 *  (triage, revalidate, powered cross-check) shares the EXACT same boundary. */
export function isHigh(sev: string): boolean {
  return sev === "critical" || sev === "high";
}

/** Map a verdict onto a finding status under the conservative policy. Exported so
 *  every stage that adjudicates findings reuses the single source of truth. */
export function nextStatus(verdict: Verdict, severity: string): Status {
  switch (verdict) {
    case "supported":
      return "confirmed";
    case "refuted":
      return "dismissed"; // an explicit contradiction — safe to drop
    case "unsupported":
      return isHigh(severity) ? "needs-human" : "dismissed";
    case "partial":
      return "needs-human";
    default:
      return "needs-human"; // unknown verdict: never silently drop
  }
}

export function applyVerdicts(dossier: Dossier, verdicts: VerdictInput[]): ApplyResult {
  const byId = new Map<string, VerdictInput>();
  for (const v of verdicts) byId.set(v.id, v); // last-wins on dupes
  const known = new Set(dossier.findings.map((f) => f.id));
  const ignored = [...byId.keys()].filter((id) => !known.has(id)).sort(byStr);

  let confirmed = 0,
    dismissed = 0,
    needsHuman = 0,
    applied = 0;
  const keptForHuman: ApplyResult["keptForHuman"] = [];
  const reVerdicted: ApplyResult["reVerdicted"] = [];
  const noScenario: string[] = [];
  const lowered: ApplyResult["lowered"] = [];
  const unknownGround: ApplyResult["unknownGround"] = [];

  const findings = dossier.findings.map((f) => {
    const v = byId.get(f.id);
    if (!v) return f;
    applied++;
    // Already ruled on, and this row rules differently. `status !== "open"` is
    // the marker; an unchanged verdict is left quiet so a re-apply of the same
    // file reports nothing.
    if (f.status !== "open" && f.verdict !== v.verdict) reVerdicted.push({ id: f.id, from: f.verdict, to: v.verdict, wasStatus: f.status });
    // The same verdict again says nothing new: a finding `revalidate` has moved
    // since (fixed, no longer sure) stays where that later stage put it.
    const replayed = f.status !== "open" && f.verdict === v.verdict && hasStageBlock(f.message, "Revalidation");
    const status = replayed ? f.status : nextStatus(v.verdict, f.severity);
    if (v.verdict === "unsupported" && isHigh(f.severity)) keptForHuman.push({ id: f.id, verdict: v.verdict, severity: f.severity });
    if (status === "confirmed") confirmed++;
    else if (status === "dismissed") dismissed++;
    else needsHuman++;
    const next: Finding = {
      ...f,
      status,
      verdict: v.verdict,
      confidence: v.verdict === "supported" ? "high" : v.verdict === "partial" ? "medium" : f.confidence,
    };
    // Authored prose, rendered like the note — and as likely to quote the line.
    if (v.exploitPath) next.exploitPath = redactSecrets(v.exploitPath);
    // Only meaningful on a refutation: it names the ground the dismissal stands on.
    if (v.brocard && v.verdict === "refuted") next.brocard = v.brocard;
    if (v.unknownBrocard && v.verdict === "refuted") unknownGround.push({ id: f.id, brocard: v.unknownBrocard });
    if (v.verdict === "supported" && !v.exploitPath?.trim() && !f.exploitPath) noScenario.push(f.id);
    // Severity never exceeds the impact demonstrated. A verdict may LOWER it on a
    // confirmation, never raise it, and never touch a needs-human: `isHigh` is
    // what keeps an uncertain high finding in front of a human, and a verifier
    // that could not confirm it has no demonstrated impact to cap it at.
    if (v.severity && v.verdict === "supported" && severityRank(v.severity) > severityRank(f.severity)) {
      lowered.push({ id: f.id, from: f.severity, to: v.severity });
      next.severity = v.severity;
      next.demonstratedSeverity = v.severity;
    }
    // Another verdict: the ground and the argument of the old one go with it.
    const changed = f.verdict !== v.verdict;
    if (changed && !(v.brocard && v.verdict === "refuted")) delete next.brocard;
    if (v.note || (changed && hasStageBlock(f.message, "Verdict"))) next.message = withStageNote(f.message, "Verdict", v.verdict, v.note);
    return next;
  });

  reVerdicted.sort((a, b) => byStr(a.id, b.id));
  noScenario.sort(byStr);
  lowered.sort((a, b) => byStr(a.id, b.id));
  return { findings, applied, confirmed, dismissed, needsHuman, keptForHuman, ignored, reVerdicted, noScenario, lowered, unknownGround };
}

/**
 * Parse a verdicts file body: a JSON array or {verdicts:[...]} (the shape the
 * orchestrate-emitted contracts return). FAIL-CLOSED: an unrecognized container
 * shape, or rows that all get dropped, throws instead of yielding 0 rows — a
 * fold that silently applies nothing is exactly the bug the gate exists to stop.
 */
export function parseVerdicts(raw: string): ParseResult<VerdictInput> {
  return parseIdVerdictRows(raw, {
    wrapperKeys: ["verdicts"],
    label: "verdicts",
    verdicts: VERDICTS,
    text: ["note", "exploitPath"],
    build: (v, verdict) => ({
      id: v.id as string,
      verdict: verdict as Verdict,
      note: v.note as string | undefined,
      exploitPath: v.exploitPath as string | undefined,
      // An unrecognized name does not cost the fold, but it is reported: dropped
      // in silence, the ground looked recorded until `check` said otherwise.
      brocard: (BROCARDS as readonly string[]).includes(v.brocard as string) ? (v.brocard as Brocard) : undefined,
      unknownBrocard: typeof v.brocard === "string" && v.brocard && !(BROCARDS as readonly string[]).includes(v.brocard) ? v.brocard : undefined,
      // Same leniency: an unknown severity is dropped, leaving the engine's.
      severity: (SEVERITIES as readonly string[]).includes(v.severity as string) ? (v.severity as Severity) : undefined,
    }),
  });
}
