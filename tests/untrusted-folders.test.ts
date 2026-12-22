import { spawn } from "node:child_process";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { HELP } from "../src/cli.js";
import { commandHelp } from "../src/help.js";
import { redact } from "../src/logs/secrets.js";
import { ADAPTERS } from "../src/tools/index.js";
import { parseSarif } from "../src/tools/sarif.js";

// Black-box tests: what the committed bundle does to a folder, a log or a
// network it was handed. They run the bundle because several of these mistakes
// lived between the command line and the command — a flag ignored, a journal
// written after a refusal — where calling a handler directly does not go.

const BUNDLE = resolve("scripts/ultrasec.mjs");
const VULNERABLE = 'const cp = require("child_process");\nmodule.exports = (req, res) => { cp.exec("ls " + req.query.d); res.end("ok"); };\n';
const SCAN = ["--tools", "none", "--offline"];

interface Result {
  code: number | null;
  out: string;
  err: string;
}

/** Run the bundle in `cwd`, with a HOME of its own and no grammar download. */
function cli(cwd: string, args: string[], env: Record<string, string | undefined> = {}): Promise<Result> {
  return new Promise((done) => {
    const p = spawn(process.execPath, [BUNDLE, ...args], {
      cwd,
      env: { ...process.env, HOME: join(cwd, ".home"), XDG_CACHE_HOME: join(cwd, ".home", "cache"), CODEINDEX_NO_GRAMMARS_PULL: "1", ...env },
    });
    let out = "";
    let err = "";
    p.stdout.on("data", (d) => (out += d));
    p.stderr.on("data", (d) => (err += d));
    p.on("close", (code) => done({ code, out, err }));
  });
}

/** A temporary folder holding `files`; a repository to scan is `app/`. */
function sandbox(files: Record<string, string> = {}): string {
  const dir = mkdtempSync(join(tmpdir(), "ultrasec-folders-"));
  for (const [name, text] of Object.entries({ "app/a.js": VULNERABLE, ...files })) {
    mkdirSync(dirname(join(dir, name)), { recursive: true });
    writeFileSync(join(dir, name), text);
  }
  return dir;
}

/** Every file under `dir` with its content, so "untouched" means byte for byte. */
function snapshot(dir: string): Record<string, string> {
  const all = (readdirSync(dir, { recursive: true, withFileTypes: true }) as { name: string; parentPath: string; isFile(): boolean }[]).filter((e) =>
    e.isFile(),
  );
  return Object.fromEntries(all.map((e) => [join(e.parentPath, e.name), readFileSync(join(e.parentPath, e.name), "utf8")]));
}

const MANIFEST = { version: "1.0.0", schemaVersion: 1, repo: "/r", createdAt: "2026-01-01", languages: [], toolsRun: [], counts: {} };

describe("clean deletes only what ultrasec provably wrote", () => {
  it.each([
    ["names any project uses", { "SUMMARY.md": "mine", "cache/data": "x" }],
    ["a stage name with somebody else's text", { "CONTEXT.md": "mine", "COVERAGE.md": "mine", "dossier.json": "{}" }],
    ["a web app's manifest", { "manifest.json": '{"name":"pwa"}', "index.html": "<h1>mine</h1>" }],
    ["a .work folder of another tool", { ".work/notes.txt": "mine" }],
    ["a graph of another tool", { "graph.json": '{"nodes":[],"edges":[]}', "cache/data": "x" }],
  ])("refuses a folder with %s", async (_what, files) => {
    const dir = sandbox(Object.fromEntries(Object.entries(files).map(([k, v]) => [`theirs/${k}`, v])));
    const before = snapshot(dir);
    for (const extra of [[], ["--all"], ["--dry-run"]]) expect((await cli(dir, ["clean", "--run", "theirs", ...extra])).code, extra.join()).toBe(2);
    expect(snapshot(dir)).toEqual(before);
  });

  it.each([
    [
      "v1, everything at the top",
      ["graph.json", "cache/x.json", "JOURNAL.md", "DOSSIER.md", "SUMMARY.md", "index.html", "VERIFY.todo.json", "orchestration/p.js"],
    ],
    ["the current layout", [".work/graph.json", ".work/cache/x.json", ".work/JOURNAL.md", "DOSSIER.md", "VERIFY.todo.json"]],
  ])("still cleans a run of an earlier version: %s", async (_what, names) => {
    const text: Record<string, string> = {
      "graph.json": '{"files":[],"edges":[],"symbolDefs":{}}',
      "JOURNAL.md": "# ultrasec journal\n",
      "DOSSIER.md": "# ultrasec audit dossier\n",
      "SUMMARY.md": "# Security audit — summary\n\n_ultrasec_\n",
      "index.html": "<!doctype html><title>ultrasec — security audit</title>",
    };
    const files = Object.fromEntries(names.map((n) => [`run/${n}`, text[n.replace(".work/", "")] ?? "{}"]));
    const dir = sandbox({ ...files, "run/manifest.json": JSON.stringify(MANIFEST), "run/findings.json": "[]", "run/REPORT.md": "kept" });
    expect((await cli(dir, ["clean", "--run", "run"])).code).toBe(0);
    expect(readdirSync(join(dir, "run")).filter((n) => n !== "JOURNAL.md")).toEqual(["REPORT.md", "findings.json", "manifest.json"]);
    // The manifest it keeps is what still proves the run to a later `--all`.
    expect((await cli(dir, ["clean", "--run", "run", "--all"])).code).toBe(0);
    expect(existsSync(join(dir, "run"))).toBe(false);
  });

  it("keeps a file that shares a name with an artifact inside a real run", async () => {
    const dir = sandbox({
      "run/manifest.json": JSON.stringify(MANIFEST),
      "run/findings.json": "[]",
      "run/index.html": "<h1>mine</h1>",
      "run/SUMMARY.md": "mine",
    });
    await cli(dir, ["clean", "--run", "run"]);
    expect(readFileSync(join(dir, "run/index.html"), "utf8")).toBe("<h1>mine</h1>");
    expect(readFileSync(join(dir, "run/SUMMARY.md"), "utf8")).toBe("mine");
  });
});

describe("a flag the command does not take stops it before it acts", () => {
  it("clean --out does not delete the default run", async () => {
    const dir = sandbox();
    for (const out of [".ultrasec", "other"]) expect((await cli(dir, ["scan", "--repo", "app", "--out", out, ...SCAN])).code).toBe(0);
    const before = snapshot(dir);
    const r = await cli(dir, ["clean", "--all", "--out", "other"]);
    expect(r.code).toBe(2);
    expect(r.err).toContain("--run");
    expect(snapshot(dir)).toEqual(before);
  });

  // One flag of another command each: a preview, a destination, a format.
  it.each([
    ["audit", ["--repo", "app", "--dry-run"]],
    ["scan", ["--repo", "app", "--dry-run"]],
    ["run", ["--repo", "app", "--dry-run"]],
    ["map", ["--repo", "app", "--dry-run"]],
    ["context", ["--repo", "app", "--dry-run"]],
    ["logs", ["app/a.js", "--dry-run"]],
    ["import", ["x.sarif", "--dry-run"]],
    ["check", ["--run", ".ultrasec", "--out", "x"]],
    ["render", ["--run", ".ultrasec", "--out", "x"]],
    ["render", ["--run", ".ultrasec", "--json"]],
    ["dossier", ["--run", ".ultrasec", "--json"]],
    ["verify", ["--run", ".ultrasec", "--out", "x"]],
    ["triage", ["--run", ".ultrasec", "--dry-run"]],
  ])("%s %j", async (cmd, args) => {
    const dir = sandbox({ ".ultrasec/manifest.json": JSON.stringify(MANIFEST), ".ultrasec/findings.json": "[]" });
    const before = snapshot(dir);
    const r = await cli(dir, [cmd, ...args, ...(["audit", "scan", "run"].includes(cmd) ? SCAN : [])]);
    expect(r.code).toBe(2);
    expect(r.err).toContain(`${cmd} does not take`);
    expect(snapshot(dir)).toEqual(before);
  });

  // The refusal is derived from the help, so a flag missing there would be
  // refused although the handler reads it.
  it("documents under each command every flag its handler reads", () => {
    const missing: string[] = [];
    for (const f of readdirSync("src/commands").filter((n) => n.endsWith(".ts"))) {
      const help = commandHelp(HELP, f.slice(0, -3));
      if (!help) continue;
      for (const m of readFileSync(join("src/commands", f), "utf8").matchAll(/\b(?:flagStr|flagBool|numFlag|listFlag)\(\s*args,\s*"([a-z-]+)"/g))
        if (!["md", "json", "quiet", "report", "no-journal", "draft"].includes(m[1]!) && !new RegExp(`--${m[1]}(?![a-z-])`).test(help))
          missing.push(`${f}: --${m[1]}`);
    }
    // `render --draft` is a no-op and `audit --run` an alias: accepted, not listed.
    expect(missing.filter((m) => m !== "audit.ts: --run")).toEqual([]);
  });
});

describe("a run directory that holds somebody else's files", () => {
  const SITE = { "site/index.html": "<h1>mine</h1>" };

  it.each([
    ["scan", ["--repo", "app", ...SCAN]],
    ["audit", ["--repo", "app", ...SCAN]],
    ["run", ["--repo", "app"]],
    ["import", ["x.sarif"]],
    ["logs", ["app.log"]],
  ])("%s refuses it and writes nothing", async (cmd, args) => {
    const dir = sandbox({ ...SITE, "x.sarif": '{"runs":[]}', "app.log": "password=x\n" });
    const before = snapshot(dir);
    const r = await cli(dir, [cmd, ...args, cmd === "import" ? "--run" : "--out", "site"]);
    expect(r.code).toBe(2);
    expect(r.err).toContain("index.html");
    expect(snapshot(dir)).toEqual(before);
  });

  it.each([
    ["map", "MAP.md"],
    ["context", "CONTEXT.md"],
  ])("%s does not replace a hand-written %s", async (cmd, name) => {
    const dir = sandbox({ [`site/${name}`]: "mine" });
    await cli(dir, [cmd, "--repo", "app", "--out", "site", "--offline"]);
    expect(readFileSync(join(dir, "site", name), "utf8")).toBe("mine");
  });

  it.each(["scan", "audit", "run"])("%s sees the repository through a symbolic link", async (cmd) => {
    const dir = sandbox({ "app/manifest.json": '{"name":"pwa"}' });
    symlinkSync("app", join(dir, "link"));
    const before = snapshot(join(dir, "app"));
    const r = await cli(dir, [cmd, "--repo", "app", "--out", "link", ...(cmd === "run" ? [] : SCAN)]);
    expect(r.code).toBe(2);
    expect(r.err).toContain("repository itself");
    expect(snapshot(join(dir, "app"))).toEqual(before);
  });

  it("scans again over a run that was interrupted before its first artifact", async () => {
    const dir = sandbox({ "run/.work/run.json": '{"tool":"ultrasec"}', "run/.work/cache/x.json": "{}" });
    expect((await cli(dir, ["scan", "--repo", "app", "--out", "run", ...SCAN])).code).toBe(0);
    expect((await cli(dir, ["clean", "--run", "run", "--all"])).code).toBe(0);
    expect(existsSync(join(dir, "run"))).toBe(false);
  });
});

describe("--merge over a run that cannot be read", () => {
  it.each([
    [".work/graph.json", "{oops"],
    ["findings.json", "{oops"],
    ["manifest.json", "{oops"],
  ])("keeps the findings when %s is damaged", async (name, damage) => {
    const dir = sandbox({ "empty/README.md": "x" });
    expect((await cli(dir, ["scan", "--repo", "app", "--out", "run", ...SCAN])).code).toBe(0);
    writeFileSync(join(dir, "run", name), damage);
    // The journal records the refusal; everything else stays.
    const kept = () => Object.entries(snapshot(join(dir, "run"))).filter(([path]) => !path.endsWith("JOURNAL.md"));
    const before = kept();
    const r = await cli(dir, ["scan", "--repo", "empty", "--out", "run", "--merge", ...SCAN]);
    expect(r.code).toBe(2);
    expect(r.err).toContain("cannot merge");
    expect(kept()).toEqual(before);
  });
});

describe("secrets in what is quoted", () => {
  // Every value to mask contains SENTINEL; nothing else does.
  const LINES = [
    '{"path":"/?token=x","authorization":"Bearer SENTINEL","password":"SENTINEL"}',
    '{"path":"/?token=x","body":"{\\"client_secret\\":\\"SENTINEL\\"}","headers":{"cookie":"sid=SENTINEL; b=SENTINEL","x-api-key":"SENTINEL"}}',
    '{"path":"/?token=x","password":["SENTINEL","SENTINEL"],"db":"postgres://app:SENTINEL@db/x","passphrase":"a \\"quoted\\" SENTINEL"}',
    "GET /?token=x level=info password=SENTINEL db_pwd='SENTINEL SENTINEL' access_token=SENTINEL",
    "GET /?token=x Authorization: Token SENTINEL",
    "GET /?token=x Cookie: a=SENTINEL; b=SENTINEL",
    `GET /?token=x ${"-----BEGIN RSA PRIVATE"} KEY-----\\nSENTINEL\\n-----END RSA PRIVATE KEY-----`,
  ];

  it.each(LINES)("logs: %s", async (line) => {
    const dir = sandbox({ "app.log": `${line}\n` });
    expect((await cli(dir, ["logs", "app.log", "--out", "run"])).code).toBe(0);
    const written = Object.values(snapshot(join(dir, "run"))).join("\n");
    expect(written).toContain("REDACTED:");
    expect(written).not.toContain("SENTINEL");
  });

  it("logs rates a password it knows by its name as high as one it knows by its shape", async () => {
    const dir = sandbox({ "app.log": "level=info password=hunter2-hunter2\n" });
    await cli(dir, ["logs", "app.log", "--out", "run"]);
    expect(JSON.parse(readFileSync(join(dir, "run/findings.json"), "utf8"))).toMatchObject([{ severity: "high" }]);
  });

  it("keeps what only looks like one", () => {
    const line = '{"prompt_tokens":12345678,"token_type":"Bearer","pwd":"/home/app","msg":"token: expired"} PWD=/srv authorization: failed';
    expect(redact(line)).toEqual({ redacted: line, hits: [] });
  });

  it("a scanner's message does not carry the credential it matched", () => {
    const token = `ghp_${"a1B2c3D4e5F6g7H8i9J0"}k1L2m3N4o5P6`;
    const sarif = (text: string) =>
      JSON.stringify({
        runs: [
          { results: [{ ruleId: "r", message: { text }, locations: [{ physicalLocation: { artifactLocation: { uri: "a.js" }, region: { startLine: 1 } } }] }] },
        ],
      });
    expect(parseSarif(sarif(`Found ${token} here`), { tool: "opengrep", category: "sast" })[0]!.message).not.toContain(token);
    const bare = "Zx81Zx82Zx83Zx84Zx85";
    expect(parseSarif(sarif(`Found ${bare} here`), { tool: "kingfisher", category: "secret" })[0]!.message).not.toContain(bare);
  });
});

describe("a repository that is not there", () => {
  it.each([
    ["run", ["--repo", "missing", "--out", "run"]],
    ["scan", ["--repo", "missing", "--out", "run", ...SCAN]],
    ["graph", ["a.js", "--repo", "missing"]],
    ["map", ["--repo", "missing", "--out", "run"]],
    ["context", ["--repo", "missing", "--out", "run"]],
  ])("%s exits 2 and writes nothing", async (cmd, args) => {
    const dir = sandbox();
    const before = snapshot(dir);
    expect((await cli(dir, [cmd, ...args])).code).toBe(2);
    expect(snapshot(dir)).toEqual(before);
    expect(existsSync(join(dir, "run"))).toBe(false);
  });

  it.each(["check", "assumptions", "investigate", "revalidate", "guards", "variants"])("%s of a run whose repository moved exits 2", async (cmd) => {
    const dir = sandbox();
    expect((await cli(dir, ["scan", "--repo", "app", "--out", "run", ...SCAN])).code).toBe(0);
    const manifest = join(dir, "run/manifest.json");
    writeFileSync(manifest, JSON.stringify({ ...JSON.parse(readFileSync(manifest, "utf8")), repo: join(dir, "missing") }));
    const r = await cli(dir, [cmd, "--run", "run", ...(cmd === "check" ? ["--semantic"] : [])]);
    expect(r.code).toBe(2);
    expect(r.err).toContain("missing");
    const [finding] = JSON.parse(readFileSync(join(dir, "run/findings.json"), "utf8")) as { id: string }[];
    const packet = await cli(dir, ["dossier", finding!.id, "--run", "run"]);
    expect(packet.code).toBe(2);
    expect(packet.err).toContain("missing");
  });
});

describe("a scanner that crashed after printing valid JSON", () => {
  // An empty but complete report of each tool, as it prints it.
  const REPORTS: Record<string, string> = {
    "npm-audit": '{"auditReportVersion":2,"vulnerabilities":{}}',
    "pnpm-audit": '{"advisories":{}}',
    "yarn-audit": '{"type":"auditSummary","data":{"vulnerabilities":{}}}',
    "pip-audit": '{"dependencies":[]}',
    "cargo-audit": '{"vulnerabilities":{"list":[]}}',
    hadolint: "[]",
    checkov: '{"results":{"failed_checks":[]}}',
    kingfisher: '{"runs":[]}',
    gosec: '{"Issues":[]}',
    gitleaks: "[]",
    semgrep: '{"results":[]}',
    opengrep: '{"results":[]}',
    trufflehog: "",
    bandit: '{"results":[]}',
  };

  it.each(Object.keys(REPORTS))("%s: exit 127 is a failure, exit 0 is not", (name) => {
    const { report } = ADAPTERS.find((a) => a.name === name)!;
    expect(report!(REPORTS[name]!, { code: 0, stderr: "" }).failed).toBeUndefined();
    expect(report!(REPORTS[name]!, { code: 127, stderr: "crashed" }).failed).toContain("127");
  });

  it.each([
    ["npm-audit", "npm", "package-lock.json", REPORTS["npm-audit"]!],
    ["yarn-audit", "yarn", "yarn.lock", '{"type":"auditAdvisory","data":{"advisory":{"id":1,"module_name":"x","severity":"high","title":"t"}}}'],
  ])("%s fails --require-tools", async (tool, bin, lockfile, report) => {
    const dir = sandbox({
      [`app/${lockfile}`]: "{}",
      [`bin/${bin}`]: `#!/bin/sh\n[ "$1" = --version ] && { echo 1.22.0; exit 0; }\necho '${report}'\nexit 127\n`,
    });
    chmodSync(join(dir, "bin", bin), 0o755);
    const r = await cli(dir, ["scan", "--repo", "app", "--out", "run", "--tools", tool, "--require-tools", tool, "--no-enrich"], {
      PATH: `${join(dir, "bin")}:${process.env.PATH}`,
    });
    expect(r.code).toBe(1);
  });
});

describe("--offline asks nothing of the network", () => {
  const asked: string[] = [];
  const server = createServer((req, res) => {
    asked.push(req.url ?? "");
    res.statusCode = 404;
    res.end();
  });
  afterAll(() => new Promise((done) => server.close(done)));

  it.each([
    ["scan", ["--out", "run", "--tools", "none"]],
    ["audit", ["--out", "run", "--tools", "none"]],
    ["map", ["--out", "run"]],
    ["context", ["--out", "run"]],
    ["graph", ["a.js"]],
  ])("%s does not fetch the grammars", async (cmd, args) => {
    if (!server.listening) await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
    asked.length = 0;
    const env = { CODEINDEX_NO_GRAMMARS_PULL: undefined, CODEINDEX_GRAMMARS_URL: `http://127.0.0.1:${(server.address() as AddressInfo).port}/grammars` };
    const dir = sandbox();
    expect((await cli(dir, [cmd, ...args, "--repo", "app", "--offline"], env)).code).toBe(0);
    expect(asked).toEqual([]);
  });

  it("the scanners that need it are skipped, the others told to stay local", () => {
    for (const name of ["semgrep", "opengrep", "govulncheck", "npm-audit", "trufflehog"])
      expect(ADAPTERS.find((a) => a.name === name)!.network, name).toBe(true);
    const argv = (name: string) => ADAPTERS.find((a) => a.name === name)!.argv("/r", { offline: true } as never);
    expect(argv("osv-scanner")).toContain("--offline");
    expect(argv("cargo-audit")).toContain("--no-fetch");
    expect(argv("checkov")).toContain("--skip-download");
    expect(argv("kingfisher")).toContain("--no-update-check");
  });
});
