import { BOOLEAN_FLAGS } from "./util.js";

// Reads the one help text two more ways: the section of a single command, and
// the set of flags it documents. Derived rather than written twice, so neither
// can disagree with what `--help` prints.

/** Flags every command takes. */
const EVERYWHERE = ["help", "version", "quiet", "report", "no-journal", "json"];

/** Commands with no `--json` form: they print one document, or serve a protocol. */
const NO_JSON = new Set(["render", "dossier", "orchestrate", "mcp"]);

/** Stages whose worklist has a human twin (`--md`, documented once under GLOBAL). */
const MD_STAGES = new Set(["context", "triage", "verify", "investigate", "revalidate", "assumptions", "guards", "variants", "narrative", "implement"]);

/** Flags a command's entry names while describing ANOTHER command. */
const OF_ANOTHER: Readonly<Record<string, readonly string[]>> = { narrative: ["narrative"], orchestrate: ["apply"] };

/** Accepted without being listed: `render --draft` is a no-op kept for old scripts, `audit --run` an alias of `--out`. */
const UNLISTED: Readonly<Record<string, readonly string[]>> = { render: ["draft"], audit: ["run"] };

/** The lines of `cmd`'s COMMANDS entry: from its 2-space-indented name to the next one. */
function commandSection(help: string, cmd: string): string[] | undefined {
  const lines = (help.split("\nCOMMANDS\n")[1]?.split("\nGLOBAL\n")[0] ?? "").split("\n");
  const start = lines.findIndex((l) => new RegExp(`^ {2}${cmd}( |$)`).test(l));
  if (start < 0) return undefined;
  const length = lines.slice(start + 1).findIndex((l) => /^ {2}[a-z]/.test(l));
  return lines.slice(start, length < 0 ? undefined : start + 1 + length);
}

/** The help of one command. */
export function commandHelp(help: string, cmd: string): string | undefined {
  const section = commandSection(help, cmd);
  if (!section) return undefined;
  return [
    `ultrasec ${cmd} [options]`,
    "",
    ...section,
    "",
    `Also: ${NO_JSON.has(cmd) ? "" : "--json · "}--quiet · --report <file> · --no-journal. \`ultrasec --help\` lists every command, the global flags and the exit codes.`,
  ].join("\n");
}

const flagsIn = (text: string): string[] => [...text.matchAll(/--([a-z][a-z-]*)/g)].map((m) => m[1]!);

/** Every flag the CLI knows, from any command. */
export function knownFlags(help: string): Set<string> {
  return new Set([...flagsIn(help), ...BOOLEAN_FLAGS]);
}

/** The flags `cmd` acts on, or undefined for a command the help does not have. */
export function supportedFlags(help: string, cmd: string): Set<string> | undefined {
  const section = commandSection(help, cmd);
  if (!section) return undefined;
  const flags = new Set([...flagsIn(section.join("\n")), ...EVERYWHERE, ...(UNLISTED[cmd] ?? []), ...(MD_STAGES.has(cmd) ? ["md"] : [])]);
  for (const f of OF_ANOTHER[cmd] ?? []) flags.delete(f);
  if (NO_JSON.has(cmd)) flags.delete("json");
  // `audit` hands every flag it does not consume to `scan`.
  if (cmd === "audit") for (const f of supportedFlags(help, "scan")!) flags.add(f);
  return flags;
}

/**
 * Why `cmd` cannot run with these flags, or undefined. A flag of another command
 * used to be ignored: `clean --all --out other` deleted the DEFAULT run, and
 * `audit --dry-run` audited for real. Asked before anything is read or written.
 */
export function unsupportedFlags(help: string, cmd: string, flags: Record<string, unknown>): string | undefined {
  const supported = supportedFlags(help, cmd);
  const wrong = supported ? Object.keys(flags).filter((f) => f.length > 1 && !supported.has(f)) : [];
  if (!supported || !wrong.length) return undefined;
  const instead =
    wrong.includes("out") && supported.has("run")
      ? " Its run directory is --run."
      : wrong.includes("run") && supported.has("out")
        ? " Its run directory is --out."
        : "";
  return `${cmd} does not take ${wrong.map((f) => `--${f}`).join(", ")}.${instead} Nothing was run — see \`ultrasec ${cmd} --help\`.`;
}

/**
 * Flags passed that no command reads. A mistyped `--exlude vendor` used to be
 * ignored: the scan ran, with a coverage nobody asked for, and exited 0.
 */
export function unknownFlags(help: string, flags: Record<string, unknown>): string[] {
  const known = knownFlags(help);
  return Object.keys(flags).filter((f) => !known.has(f) && !(f.length === 1 && "hv".includes(f)));
}
