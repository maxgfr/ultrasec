import { BOOLEAN_FLAGS } from "./util.js";

// Reads the one help text two more ways: the section of a single command, and
// the set of flags it documents. Derived rather than written twice, so neither
// can disagree with what `--help` prints.

/** Flags some handler reads that the help text does not name (aliases, tuning). */
const UNLISTED_FLAGS: readonly string[] = ["tool-concurrency"];

/** The COMMANDS entry of `cmd`: from its 2-space-indented name to the next one. */
export function commandHelp(help: string, cmd: string): string | undefined {
  const lines = (help.split("\nCOMMANDS\n")[1]?.split("\nGLOBAL\n")[0] ?? "").split("\n");
  const start = lines.findIndex((l) => new RegExp(`^ {2}${cmd}( |$)`).test(l));
  if (start < 0) return undefined;
  const length = lines.slice(start + 1).findIndex((l) => /^ {2}[a-z]/.test(l));
  const section = lines.slice(start, length < 0 ? undefined : start + 1 + length);
  return [
    `ultrasec ${cmd} [options]`,
    "",
    ...section,
    "",
    "Also: --json · --quiet · --report <file> · --no-journal. `ultrasec --help` lists every command, the global flags and the exit codes.",
  ].join("\n");
}

/** Every flag the CLI knows, from any command. */
export function knownFlags(help: string): Set<string> {
  return new Set([...[...help.matchAll(/--([a-z][a-z-]*)/g)].map((m) => m[1]!), ...BOOLEAN_FLAGS, ...UNLISTED_FLAGS]);
}

/**
 * Flags passed that no command reads. A mistyped `--exlude vendor` used to be
 * ignored: the scan ran, with a coverage nobody asked for, and exited 0.
 */
export function unknownFlags(help: string, flags: Record<string, unknown>): string[] {
  const known = knownFlags(help);
  return Object.keys(flags).filter((f) => !known.has(f) && !(f.length === 1 && "hv".includes(f)));
}
