import { parseJsonStream } from "./normalize.js";
import { clipInline } from "../vendor/codeindex-engine.mjs";

// Did the scanner produce a REPORT, or just some output?
//
// A non-zero exit is not a failure on its own: most scanners exit non-zero when
// they find something. So the runner used to trust any output at all, and a tool
// that died while printing JSON — `npm audit` with the registry down, semgrep
// unable to download its rules, govulncheck on a module that does not build —
// parsed to zero findings and was recorded as "empty": a scanner that never
// looked, reported as one that found nothing.
//
// Each adapter now says what a complete report of its own looks like. `failed`
// marks the run failed (valid findings are kept); `degraded` leaves it a success
// and names what it did not cover.

export interface ReportVerdict {
  failed?: string;
  degraded?: string;
}

/** What the runner knows about the process besides its report. */
export interface ExitInfo {
  /** Exit code, or Node's string code when the output was cut (maxBuffer). */
  code: number | string;
  stderr: string;
}

type Json = Record<string, unknown>;
const isObject = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);
const clip200 = (s: string): string => clipInline(s, 200);
const lastLine = (s: string): string =>
  clip200(
    s
      .split(/\r?\n/)
      .filter((l) => l.trim())
      .pop() ?? "",
  );

function parse(raw: string): { value?: unknown; error?: ReportVerdict } {
  if (!raw.trim()) return { error: { failed: "no report on stdout" } };
  try {
    return { value: JSON.parse(raw) };
  } catch {
    return { error: { failed: `the output is not a JSON report: ${clip200(raw)}` } };
  }
}

/** The tool exited with a code it never uses to say "I found something". */
export function exitProblem(exit: ExitInfo, findingsCodes: readonly number[] = []): string | undefined {
  if (exit.code === 0 || findingsCodes.includes(exit.code as number)) return undefined;
  const why = lastLine(exit.stderr);
  return `exit ${exit.code}${why ? ` — ${why}` : ""}`;
}

/** A JSON report recognised by `isReport`; `errorOf` explains one that is not. */
export function jsonReport(raw: string, isReport: (v: unknown) => boolean, errorOf?: (v: unknown) => string | undefined): ReportVerdict {
  const { value, error } = parse(raw);
  if (error) return error;
  const why = errorOf?.(value);
  if (why) return { failed: clip200(why) };
  return isReport(value) ? {} : { failed: `not a report this scanner writes: ${clip200(raw)}` };
}

/**
 * A whole report AND an exit code the tool uses for a finished scan. A process
 * killed or crashed after flushing valid JSON — a wrapper that exits 127, an
 * out-of-memory kill — has not finished, whatever it printed first.
 */
export function completeReport(
  raw: string,
  exit: ExitInfo,
  findingsCodes: readonly number[],
  isReport: (v: unknown) => boolean,
  errorOf?: (v: unknown) => string | undefined,
): ReportVerdict {
  const base = jsonReport(raw, isReport, errorOf);
  if (base.failed) return base;
  const failed = exitProblem(exit, findingsCodes);
  return failed ? { failed } : {};
}

export const hasKey =
  (...keys: string[]) =>
  (v: unknown): boolean =>
    isObject(v) && keys.some((k) => k in v);

/** npm, pnpm and yarn-berry all report a refused audit as `{error: {code, summary|message}}`. */
export function packageManagerError(v: unknown): string | undefined {
  if (!isObject(v) || !v.error) return undefined;
  if (!isObject(v.error)) return String(v.error);
  const { code, summary, message, detail } = v.error;
  return [code, summary || message || detail].filter(Boolean).map(String).join(": ") || String(v.message || "the audit returned an error");
}

/** Count of `n` things, "" when there are none. */
export const notAnalysed = (n: number, what: string, sample?: string): string | undefined =>
  n > 0 ? `${n} ${what}${sample ? ` (${clip200(sample)})` : ""}` : undefined;

/** semgrep/opengrep: `errors[]` carries both fatal errors and files it gave up on. */
export function semgrepReport(raw: string, exit: ExitInfo): ReportVerdict {
  const base = jsonReport(raw, (v) => isObject(v) && Array.isArray(v.results));
  if (base.failed) return base;
  const data = JSON.parse(raw) as { errors?: { level?: string; message?: string; path?: string }[] };
  const errors = (data.errors ?? []).filter(Boolean);
  // Exit 1 is `--error` with findings; everything above is a fatal of its own.
  const exited = exitProblem(exit, [1]);
  if (exited) {
    const fatal = errors.find((e) => e.level === "error") ?? errors[0];
    return { failed: `${exited.split(" — ")[0]} — ${clip200(fatal?.message ?? lastLine(exit.stderr))}` };
  }
  const files = new Set(errors.map((e) => e.path ?? e.message ?? ""));
  const degraded = notAnalysed(files.size, "file(s) or rule(s) not fully analysed", errors[0]?.message);
  return degraded ? { degraded } : {};
}

/** yarn: classic streams typed lines and always ends on `auditSummary`; berry prints only findings. */
export function yarnReport(raw: string, exit: ExitInfo, berry: boolean): ReportVerdict {
  const lines = parseJsonStream(raw).filter(isObject);
  const failure = lines.find((l) => l.type === "error" || l.error);
  if (failure) return { failed: clip200(packageManagerError(failure) ?? String(failure.data ?? "yarn reported an error")) };
  if (berry) {
    const exited = exitProblem(exit, lines.some((l) => typeof l.value === "string") ? [1] : []);
    return exited ? { failed: exited } : {};
  }
  // Classic exits with a bit mask of the severities found: 1 to 31.
  const exited = typeof exit.code === "number" && exit.code >= 0 && exit.code <= 31 ? undefined : exitProblem(exit);
  if (exited) return { failed: exited };
  return lines.some((l) => l.type === "auditSummary") ? {} : { failed: "yarn audit ended without a summary" };
}
