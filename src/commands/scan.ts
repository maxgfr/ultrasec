import { resolve, join, relative } from "node:path";
import { existsSync } from "node:fs";
import { flagStr, flagBool, listFlag, numFlag, own, println, eprintln, byStr, isScannableDir, type ParsedArgs } from "../util.js";
import { scanRepo, scanRepoCached, extractionTier } from "../scan.js";
import { buildGraph, reverseDependents } from "../graph.js";
import type { ResolutionGap } from "../resolve.js";
import { enumerateTaint } from "../taint.js";
import { enumerateSinkCandidates } from "../sinks.js";
import { SOURCELESS_SINK_KINDS } from "../catalog.js";
import { enumerateSensitiveLogCandidates } from "../logs/hygiene.js";
import { auditAgenticWorkflows } from "../actions.js";
import { auditWebConfig } from "../webconfig.js";
import { auditAuthTokens } from "../authtokens.js";
import { auditWeaknessClasses } from "../classes/engine.js";
import { detectFrameworks, inferUnknownFrameworks, webFrameworks } from "../frameworks.js";
import { classCoverage, matrixStack, needsHunt } from "../classes/coverage.js";
import { auditCloud } from "../cloud.js";
import { buildPruneMatcher, snapshotTree } from "../walk.js";
import { createFileFacts } from "../facts.js";
import { auditSecrets } from "../secrets.js";
import { demoteNoise } from "../noise.js";
import { changedFiles } from "../git.js";
import { addProvenance } from "../provenance.js";
import { loadScanCache, saveScanCache, loadToolsCache, saveToolsCache, saveTimings, stageTimer, treeDigest } from "../cache.js";
import { orchestrate, toolStatus, DEFAULT_TOOL_CONCURRENCY } from "../tools/run.js";
import { resetDetectCache } from "../tools/registry.js";
import { headCommit } from "../git.js";
import { correlate } from "../tools/correlate.js";
import { enrichFindings } from "../tools/scoring.js";
import { generateSbom } from "../tools/sbom.js";
import { ADAPTERS } from "../tools/index.js";
import { writeDossier, loadDossier, mergeDossier, countBySeverity, oversizedNote, type Dossier } from "../store.js";
import { VERSION, SCHEMA_VERSION, type Finding, type Manifest } from "../types.js";
import { loadContextDoc } from "../context.js";
import { classifyDependencyReachability } from "../reachability.js";
import { markRun, outDirProblem, readPath } from "../runlayout.js";

// Budget presets scale call-graph depth × candidate breadth. `standard` reproduces
// the historical defaults (6 hops / 1000 candidates).
/** What a reader should check before accepting each de-prioritization. Keyed by
 *  `NoiseClass`; an unknown reason falls back to the finding's own message. */
const DOWNGRADE_ADVICE: Record<string, string> = {
  "encrypted-at-rest": "ciphertext by design; the key, not the blob, is the thing to check",
  "test-only-path": "every cited location is a test path — confirm no fixture or test route ships",
  "vendored-artifact": "a vendored or minified build artifact — fix upstream, not here",
  "pattern-declaration": "the cited line declares the pattern rather than performing it — confirm it is not also applied",
  "resource-identifier": "a document/resource id, not a credential — confirm the document's sharing setting",
};

const BUDGETS: Record<string, { maxDepth: number; maxCandidates: number }> = {
  quick: { maxDepth: 3, maxCandidates: 200 },
  standard: { maxDepth: 6, maxCandidates: 1000 },
  thorough: { maxDepth: 8, maxCandidates: 5000 },
};

const REVDEP_DEPTH = 2; // how far to expand changed files to their callers for --diff

// `ultrasec scan --repo <dir> [--out .ultrasec] [--json]`
// The mechanical pass: scan → build link-graph → enumerate cross-file taint
// candidates → run external scanners (correlated across tools) → enrich CVEs
// with EPSS/KEV risk → write the audit dossier. Scales to huge repos via
// --scope/--include/--exclude/--max-files and incrementally via --diff/--merge.
export async function runScan(args: ParsedArgs): Promise<number> {
  const repo = resolve(flagStr(args, "repo") ?? ".");
  const out = resolve(flagStr(args, "out") ?? ".ultrasec");
  // Tool presence is memoized per process; a long-lived MCP server must
  // re-probe per scan so a tool installed since the last one is picked up.
  resetDetectCache();

  // A path that doesn't exist must NEVER read as a clean audit — a typo'd --repo
  // used to walk zero files and exit 0 with "0 findings", the most dangerous
  // possible silent failure for a security tool.
  if (!isScannableDir(repo)) {
    eprintln(`ultrasec: --repo '${repo}' is not a directory. Aborting — an unscannable path must not report a clean audit.`);
    return 2;
  }
  const outProblem = outDirProblem(repo, out);
  if (outProblem) {
    eprintln(`ultrasec: ${outProblem}`);
    return 2;
  }

  // A required tool is an execution obligation, including in scoped scans —
  // additive to `auto` on a full scan, the selection on a scoped/diff one.
  // Validate the complete policy before doing work; typos must not select zero tools.
  const rawRequired = args.flags["require-tools"];
  const requiredValues = rawRequired === undefined ? [] : Array.isArray(rawRequired) ? rawRequired : [rawRequired];
  const required = [...new Set(requiredValues.flatMap((v) => (typeof v === "string" ? v.split(",").map((s) => s.trim()) : [""])))].sort();
  const toolsFlag = flagStr(args, "tools");
  const selected = toolsFlag && toolsFlag !== "auto" && toolsFlag !== "none" ? toolsFlag.split(",").map((s) => s.trim()) : undefined;
  // Name the offending value: "needs known names" alone sends the user diffing the
  // list by hand to find which of nine scanners ultrasec does not run.
  const known = (name: string) => ADAPTERS.some((a) => a.name === name);
  const unknownRequired = required.filter((name) => !known(name));
  const unknownSelected = selected?.filter((name) => !known(name)) ?? [];
  const policyProblem =
    unknownRequired.length > 0
      ? `unknown scanner name(s) in --require-tools: ${unknownRequired.map((n) => `'${n}'`).join(", ")}`
      : unknownSelected.length > 0
        ? `unknown scanner name(s) in --tools: ${unknownSelected.map((n) => `'${n}'`).join(", ")}`
        : required.length > 0 && (flagBool(args, "no-tools") || toolsFlag === "none")
          ? "--require-tools conflicts with --no-tools / --tools none"
          : required.length > 0 && selected && required.some((name) => !selected.includes(name))
            ? `--require-tools names scanner(s) missing from --tools: ${required.filter((n) => !selected.includes(n)).join(", ")}`
            : undefined;
  if (policyProblem) {
    eprintln(`ultrasec: ${policyProblem}. Use \`ultrasec tools\` to list names.`);
    return 2;
  }

  // Read the run to merge into BEFORE scanning. An unreadable one used to be
  // noticed at the end and replaced by a fresh dossier: every finding and every
  // verdict in it was lost, with exit 0.
  let prev: Dossier | undefined;
  if (flagBool(args, "merge") && existsSync(join(out, "findings.json"))) {
    try {
      prev = loadDossier(out);
      mergeDossier(prev, prev); // the fields a merge reads are there
    } catch (e) {
      eprintln(
        `ultrasec: cannot merge into the run at ${out} (${e instanceof Error ? e.message : String(e)}). Nothing was written — repair that file, or start over without --merge (\`audit --fresh\`), which replaces its findings and verdicts.`,
      );
      return 2;
    }
  }

  // Scope knobs (large-repo focus): prune the walk so a huge tree is never fully read.
  const scope = listFlag(args, "scope");
  const include = listFlag(args, "include");
  const exclude = listFlag(args, "exclude");
  const maxFiles = numFlag(args, "max-files");
  const gitignore = flagBool(args, "gitignore");

  // Budget knobs: rank-then-cap taint candidates; explicit flags override the preset.
  // own() guards against a `--budget constructor`-style prototype-member name. An
  // unrecognized name is an ERROR, not a silent fall-back to `standard` — asking for
  // `--budget thorogh` and quietly getting a narrower scan is how coverage is lost
  // without anyone noticing (`logs --budget` has always failed closed this way).
  const budgetName = flagStr(args, "budget");
  if (budgetName !== undefined && !own(BUDGETS, budgetName)) {
    eprintln(`ultrasec: unknown --budget '${budgetName}' (expected ${Object.keys(BUDGETS).join("|")}).`);
    return 2;
  }
  const preset = own(BUDGETS, budgetName ?? "standard") ?? BUDGETS.standard!;
  const maxDepth = numFlag(args, "max-depth") ?? preset.maxDepth;
  const explicitMaxCandidates = numFlag(args, "max-candidates");
  const maxCandidates = explicitMaxCandidates ?? preset.maxCandidates;

  // Incremental: --diff/--since <ref> scans only files changed since the ref plus
  // their reverse-dependents (the call sites that reach them), folding into --merge.
  const diffRef = flagStr(args, "diff") ?? flagStr(args, "since");
  let effectiveScope = scope;
  let diffNote: string | undefined;
  if (diffRef) {
    const changedRaw = changedFiles(repo, diffRef);
    if (changedRaw === null) {
      eprintln(`ultrasec: --diff/--since needs a git work tree and a resolvable ref (got '${diffRef}'). Aborting — no silent full scan.`);
      return 2;
    }
    // Drop the audit's own output DIRECTORY from the changed set (it shows up as
    // untracked when --out lives inside the repo) so a diff scan never re-scans its
    // own dossier. We only filter by the out-dir PREFIX — never by artifact names,
    // which could collide with real source files. When --out is the repo root we
    // can't prefix-filter, but the dossier files are non-source and are skipped by
    // language detection anyway, so leaving them in the changed set is harmless.
    const relOut = relative(repo, out);
    const changed = relOut && relOut !== "." && !relOut.startsWith("..") ? changedRaw.filter((f) => f !== relOut && !f.startsWith(relOut + "/")) : changedRaw;
    let targets = changed;
    if (existsSync(readPath(out, "graph.json"))) {
      try {
        targets = reverseDependents(loadDossier(out).graph, changed, REVDEP_DEPTH);
        // Blast radius: how much else depends on what moved. Risk follows this,
        // not diff size — Heartbleed was two lines. A small change under a large
        // fan-in is the shape that deserves the careful read, and saying so here
        // is the difference between a number and a decision.
        const downstream = targets.length - changed.length;
        const wide = downstream >= 50;
        diffNote =
          `--diff ${diffRef}: ${changed.length} changed → ${targets.length} file(s) incl. reverse-deps ` +
          `(blast radius ${downstream}${wide ? " — WIDE: review removed validation/authz here first, whatever the diff size" : ""})`;
      } catch {
        diffNote = `--diff ${diffRef}: ${changed.length} changed file(s) (prior dossier unreadable; reverse-deps skipped)`;
      }
    } else {
      diffNote = `--diff ${diffRef}: ${changed.length} changed file(s) — run a full scan first to include reverse-dependents`;
    }
    if (targets.length === 0 && required.length === 0) {
      println(`ultrasec scan: no changed files since ${diffRef} — nothing to do.`);
      return 0;
    }
    // Exact file paths used as scope entries match those files precisely while still
    // pruning unrelated directory trees during the walk.
    effectiveScope = [...(scope ?? []), ...targets];
  }

  // Live progress. A thorough scan is minutes of silence today — one adapter can
  // spend twenty of them walking git history — and the only way to tell "running"
  // from "hung" was `docker ps`. It goes to STDERR, so stdout (including
  // `--json`) stays byte-identical for anything parsing this command, and it goes
  // through `eprintln` rather than `process.stderr` directly so the MCP server's
  // capture and `--report`'s tee keep working.
  const quiet = flagBool(args, "quiet");
  const step = (msg: string): void => {
    if (!quiet) eprintln(`ultrasec · ${msg}`);
  };
  const secs = (ms: number): string => (ms >= 1000 ? ` in ${Math.round(ms / 1000)}s` : "");

  // Per-stage wall-clock, for `cache/timings.json` and the progress stream. It
  // lives OUTSIDE the dossier: `manifest.json` is byte-compared between runs and
  // stdout must be identical with or without `--quiet`, so a duration can go on
  // stderr and into the cache dir, and nowhere else.
  const timer = stageTimer();
  const stage = (name: string, msg: string): void => {
    const closed = timer.mark(name);
    if (closed && closed.ms >= 1000) step(`${closed.name} done${secs(closed.ms)}`);
    step(msg);
  };

  // `--dossier full` restores the per-candidate packets in DOSSIER.md; the
  // default is the compact ranked index (see `DOSSIER_INDEX_CAP`). An unknown
  // value is an error, like `--budget`: a typo must not silently pick a mode.
  const dossierMode = flagStr(args, "dossier");
  if (dossierMode !== undefined && dossierMode !== "full" && dossierMode !== "index") {
    eprintln(`ultrasec: unknown --dossier '${dossierMode}' (expected index|full).`);
    return 2;
  }

  markRun(out);
  const scanOpts = { scope: effectiveScope, include, exclude, maxFiles, gitignore };
  const resume = flagBool(args, "resume");
  const cache = resume ? loadScanCache(out) : undefined;
  stage("walk", `walking ${repo}${cache ? " (resuming from cache)" : ""}…`);
  const scan = cache ? scanRepoCached(repo, scanOpts, cache) : scanRepo(repo, scanOpts);
  // Same rule as a --repo that does not exist: a mistyped folder must not read as
  // a clean one.
  if (!diffRef && (scope?.length || include?.length) && scan.walkedFiles === 0) {
    eprintln(
      `ultrasec: no file matches ${[...(scope ?? []).map((s) => `--scope '${s}'`), ...(include ?? []).map((s) => `--include '${s}'`)].join(", ")}. Aborting — a scan of nothing must not report a clean audit.`,
    );
    return 2;
  }
  // ONE walk of the tree for every pass below that is not the engine's own scan:
  // the resolver's manifest discovery and the five always-on auditors. Each of
  // them used to walk (and re-read) the whole repo on its own — six walks per
  // run, on a tree that does not change between them. Unscoped on purpose, as
  // those passes always were (a root tsconfig must configure alias resolution
  // even for a scoped scan; a workflow file is never inside `--scope src/`).
  const tree = snapshotTree(repo);
  // And ONE set of per-file facts (content, lines, sink hits) for the three
  // passes that match calls against the sink catalog.
  const facts = createFileFacts(scan);
  stage("graph", `${scan.files.length} file(s) scanned · building the link-graph…`);
  const resolutionGaps: ResolutionGap[] = [];
  const graph = buildGraph(scan, { tree: tree.files, resolutionGaps });
  // Logging hygiene (opt-in `--log-hygiene`, CWE-117 + CWE-532): unions LOG_SINKS
  // into the taint sink catalog for this run only — default false keeps the
  // sink-matching step (and therefore every golden/snapshot) byte-identical.
  const logHygieneOn = flagBool(args, "log-hygiene");
  // `--no-env-sources`: drop flows rooted in process.env / os.getenv. Opt-in, so
  // the default candidate set is unchanged (see TaintOptions.excludeEnvSources).
  const excludeEnvSources = flagBool(args, "no-env-sources");
  // `--strict-scope`: drop candidates whose source sits in a DIFFERENT function
  // of the same file. Opt-in for the same reason as above — co-location is weak
  // evidence, not zero evidence (a value can travel through module state).
  const strictScope = flagBool(args, "strict-scope");
  stage("taint", `enumerating source→sink taint paths…`);
  const taint = enumerateTaint(scan, graph, {
    maxDepth,
    maxCandidates,
    includeLogSinks: logHygieneOn,
    excludeEnvSources,
    strictScope,
    includeTests: flagBool(args, "include-tests"),
    facts,
  });
  const taintFindings = taint.findings;
  step(`${taintFindings.length} taint candidate(s)`);

  // Orphan-sink recall (opt-in `--sinks`): dangerous sinks the source-gated taint
  // BFS can't connect to a source still warrant a look. Emitted as low-confidence
  // `sast` candidates, de-duped against the taint findings, capped + reported.
  // Without `--sinks` the pass still runs, narrowed to the `sourceless` kinds:
  // classes with no untrusted source to trace, which source-gating did not leave
  // "unproven" but hid outright. CWE-407 was the one that showed it — the audit
  // finding it was written for, an unbounded `fuzz.extract` on a search query,
  // was invisible to the documented scan command and appeared only under a flag
  // the docs use nowhere. One hit on that repo, zero on the other: the class
  // pays for itself, and the full recall pass stays opt-in.
  const sinksOn = flagBool(args, "sinks");
  timer.mark("sinks");
  const sinkCand = enumerateSinkCandidates(scan, taintFindings, {
    maxCandidates,
    facts,
    ...(sinksOn ? {} : { onlyKinds: SOURCELESS_SINK_KINDS }),
  });

  // Sensitive-logging line-content pass (opt-in `--log-hygiene`, CWE-532): every
  // LOG_SINKS call site whose line names a sensitive identifier or contains a
  // literal secret. Capped independently (logging noise floods fast) + reported.
  // Mirrors the EXPLICIT --max-candidates flag (same value taint/--sinks receive)
  // so "Raise --max-candidates" is true here too; absent that flag it keeps its own
  // tighter default (40, see src/logs/hygiene.ts) rather than inheriting the
  // budget-preset value (200/1000/5000), which would silently change today's cap.
  timer.mark("hygiene");
  const hygieneCand = logHygieneOn
    ? enumerateSensitiveLogCandidates(scan, { maxCandidates: explicitMaxCandidates, facts })
    : { findings: [] as Finding[], truncated: 0, total: 0 };

  // ONE prune predicate for the whole run. `--gitignore` used to reach only the
  // engine's own walk: the always-on auditors below call `walk(repo)` with no
  // options at all, and the external scanners get the raw repo bind-mounted, so
  // a scan that pruned 1.1 GB of vendored data from its taint graph still
  // shipped 51 findings out of it. Built from the engine's own gitignore
  // primitives so it honours nested `.gitignore` files exactly as the walk does.
  //
  // It also applies `DEFAULT_IGNORE_DIRS` unconditionally, because the walk
  // always has: a scanner reporting from `node_modules/` or `.venv/` is
  // reporting on code this audit's own taint pass never read.
  // `--include-vendored` is the way to mean it.
  const includeVendored = flagBool(args, "include-vendored");
  const prune = buildPruneMatcher(repo, { gitignore, exclude, includeVendored });

  stage("auditors", `agentic-CI, config, auth, cloud and credential detectors…`);
  // Agentic CI: workflows that hand a coding agent the repo's own event data.
  // Always on — it reads only `.github/workflows/*.yml`, costs nothing when there
  // are none, and a repo that ships one of these has a live injection path that
  // no dependency scanner and no taint walk will report.
  const agenticFindings = auditAgenticWorkflows(repo, prune, tree);

  // API/web misconfiguration (CORS, cookie flags, security headers, TLS
  // verification disabled, debug mode, GraphQL introspection). Always on for the
  // same reason as the agentic-CI pass: it reads the source already walked, costs
  // nothing when the shapes are absent, and reports a live class no taint walk or
  // dependency scanner will. Every finding is grounded [file:line], category `config`.
  const webConfigFindings = auditWebConfig(repo, prune, tree);

  // Authentication-token weaknesses (JWT alg/none, key confusion, decode-without-
  // verify, unenforced expiry, hardcoded/weak secrets; OAuth implicit flow, loose
  // redirect_uri, missing state/PKCE; SAML signature off; weak password hashing).
  // Always on, grounded [file:line], category crypto/authz.
  const authTokenFindings = auditAuthTokens(repo, prune, tree);

  // Weakness classes (src/classes): timing-unsafe secret comparison, CSV
  // formula injection, first-hop X-Forwarded-For, unbounded public exports,
  // absent security headers, session chunks left on logout, env booleans
  // parsed by truthiness — each defined once, its idioms per ecosystem and
  // framework kept as data in packs. Always on, grounded [file:line].
  // Frameworks and versions per package, read from the dependency manifests:
  // they gate the framework-specific idioms and say which packs ran inside the
  // version range they were validated against.
  // A package whose code declares routes but whose framework the stack table
  // does not know still gets a column — hunted class by class, not skipped.
  const stack = detectFrameworks(repo, prune, tree);
  const classAudit = auditWeaknessClasses(repo, prune, tree, webFrameworks(stack));
  const frameworks = matrixStack(stack, inferUnknownFrameworks(repo, stack, prune, tree));
  const classCells = classCoverage(frameworks);

  // Cloud / K8s / IaC misconfiguration (privileged containers, host namespaces,
  // wildcard IAM, public principals/storage, open ingress, instance-metadata
  // endpoints). Zero-dependency baseline that fires without checkov and folds
  // into it via the correlator when present. Grounded [file:line], category config.
  const cloudFindings = auditCloud(repo, prune, tree);

  // Credentials embedded in connection strings (`scheme://user:secret@host`),
  // including — especially — the ones whose NEIGHBOURING components are
  // templated. `postgresql://$(user):<literal>@$(host)/db` reads as
  // configuration rather than as a credential, which is how it survives review
  // and why entropy/format heuristics skip it; gitleaks and trufflehog both
  // missed exactly that on a public repo. Always on, grounded [file:line].
  const credentialFindings = auditSecrets(repo, prune, tree);

  // External tools: `--tools none`/`--no-tools` skips; `--tools a,b` selects; absent =
  // auto. A SCOPED/diff pass skips them by default (don't re-run Trivy on a drill-down);
  // pass `--tools auto` to force them.
  const scopedScan = !!((effectiveScope && effectiveScope.length) || include?.length || exclude?.length || diffRef);
  const toolsAutoSkipped = scopedScan && toolsFlag === undefined && !flagBool(args, "no-tools") && required.length === 0;
  const skipTools = flagBool(args, "no-tools") || toolsFlag === "none" || toolsAutoSkipped;
  // `--require-tools` is an execution OBLIGATION on top of `auto` for a full
  // scan: it used to select only the named scanners, so requiring gitleaks
  // silently dropped semgrep, trivy and the rest of the belt. On a scoped or
  // `--diff` pass, where tools are skipped by default, it stays the selection.
  const which = selected ?? (toolsFlag === undefined && required.length && scopedScan ? required : undefined);
  const useDocker = flagBool(args, "docker");
  const offline = flagBool(args, "offline");
  // Produce the CycloneDX SBOM (when `syft` is installed) before running the
  // adapters that can consume it faster than re-walking the tree themselves
  // (grype's `sbom:` mode, package-checker's `--source`) — skipped right along
  // with the adapters when tools aren't going to run this pass.
  timer.mark("sbom");
  const sbomResult = skipTools ? undefined : generateSbom(repo, out, offline);
  timer.mark("tools");
  if (skipTools) step(`external scanners skipped`);
  // `--resume` also replays the external scanners whose output is a pure
  // function of the tree (see `ToolAdapter.cacheable`): keyed on the walk
  // digest, HEAD and the prune flags, so an unchanged checkout skips the
  // five-minute tools and a changed one re-runs them.
  const toolsCache = resume && !skipTools ? loadToolsCache(out) : undefined;
  const toolConcurrency = numFlag(args, "tool-concurrency") ?? DEFAULT_TOOL_CONCURRENCY;
  const tool = skipTools
    ? { findings: [] as Finding[], toolsRun: [] as string[], results: [] }
    : await orchestrate(ADAPTERS, repo, {
        which,
        useDocker,
        offline,
        sbom: sbomResult?.path,
        pruned: prune,
        concurrency: toolConcurrency,
        ...(flagBool(args, "secrets-history") ? { history: true } : {}),
        ...(toolsCache
          ? {
              cache: {
                entries: toolsCache,
                treeDigest: treeDigest(tree.files),
                head: headCommit(repo) ?? undefined,
                salt: JSON.stringify({ gitignore, exclude: exclude ?? [], includeVendored }),
              },
            }
          : {}),
        // Adapters run in a small pool (`--tool-concurrency`, default 4), so
        // this is a running commentary, not a bar. Naming the tool that is
        // currently blocking is the whole point: when a scan sits silent for
        // twenty minutes, the last lines printed are what tell you it is
        // trufflehog walking git history rather than a hang.
        onProgress: (e) => {
          const at = `[${e.index}/${e.total}] ${e.tool}`;
          if (!e.result) return step(`${at} …`);
          const mark = !e.result.ran ? "↷" : e.result.ok ? "✓" : "✗";
          step(`${at} ${mark} ${e.result.note}${secs(e.ms ?? 0)}`);
        },
      });

  // Merge taint candidates, orphan-sink candidates, logging-hygiene candidates,
  // and tool findings (ids are disjoint by construction), then correlate the
  // WHOLE set: orchestrate only correlates tool findings among themselves, so
  // without this second (idempotent) pass a scanner finding sitting exactly on a
  // taint/orphan-sink/hygiene node would ship as a duplicate instead of
  // corroborating the candidate.
  timer.mark("correlate");
  const merged = correlate([
    ...taintFindings,
    ...sinkCand.findings,
    ...hygieneCand.findings,
    ...agenticFindings,
    ...webConfigFindings,
    ...authTokenFindings,
    ...classAudit.findings,
    ...cloudFindings,
    ...credentialFindings,
    ...tool.findings,
  ]);

  stage("noise", `correlated ${merged.length} finding(s) · de-noising and ranking…`);

  // Noise by construction: the match is REAL, but the code it sits in cannot
  // carry the risk described. Ciphertext in a ciphertext-by-design file
  // (SealedSecrets, SOPS, age…), a taint path whose every node is in the test
  // harness, an entropy hit inside a vendored tool bundle. Measured on a real
  // Next.js monorepo: 46 of 62 taint candidates never left `__tests__`/`*.e2e`.
  //
  // De-prioritized, never dropped, and never auto-adjudicated — the counts land
  // in the manifest below so a suppressed class is still something the run can
  // account for by name.
  const includeTests = flagBool(args, "include-tests");
  const { findings: deNoised, downgraded: noiseDowngrades } = demoteNoise(merged, repo, { includeTests });

  // Which dependency advisories are about code that ships, and which about the
  // toolchain that builds it. Must run BEFORE enrichment: `reachability` damps
  // the composite risk, and a score computed without it would rank a build-only
  // CVE beside a runtime one — which is what put four toolchain advisories in
  // the top severity tier of the first large audit.
  timer.mark("reachability");
  const { findings: reachabilityMarked, toolchain: toolchainCount, sources: reachabilitySources } = classifyDependencyReachability(deNoised, repo);

  // Enrich CVE-bearing findings with EPSS/KEV and compute a risk score on every
  // finding. Network-tolerant (cached feeds); `--no-enrich`/`--offline` skips it.
  const enrich = !(flagBool(args, "no-enrich") || offline);
  timer.mark("enrich");
  const { findings: enriched, note: riskNote } = await enrichFindings(reachabilityMarked, { enabled: enrich, context: loadContextDoc(out) });
  timer.mark("provenance");

  // Provenance (opt-in `--blame`/`--provenance`): deterministic git-blame author/
  // date + CODEOWNERS owner per finding — a triage signal, never a suppression
  // rule. Offline-tolerant: no git / no CODEOWNERS ⇒ findings pass through as-is.
  const blameOn = flagBool(args, "blame") || flagBool(args, "provenance");
  const findings = blameOn ? addProvenance(enriched, repo, { blame: true }) : enriched;

  const languages = [...new Set(scan.files.map((f) => f.lang))].sort();
  // Never hide a capped run as a full one: record candidate + file-walk truncation.
  // Candidate truncation folds the taint, orphan-sink, and logging-hygiene caps together.
  const truncatedCount = taint.truncated + sinkCand.truncated + hygieneCand.truncated;
  const totalCandidates = taint.total + sinkCand.total + hygieneCand.total;
  const truncation =
    truncatedCount > 0 || scan.truncated || scan.oversized
      ? {
          candidates: truncatedCount,
          total: totalCandidates,
          ...(scan.truncated ? { files: true as const } : {}),
          ...(scan.oversized ? { oversized: scan.oversized } : {}),
        }
      : undefined;
  const recordedScopes = [...(scope ?? []), ...(diffRef ? [`diff:${diffRef}`] : [])].sort(byStr);
  const perToolStatus = tool.results.length ? toolStatus(tool.results) : undefined;
  const incomplete = required.filter(
    (name) =>
      !perToolStatus?.some(
        (s) =>
          s.name === name &&
          (s.status === "ran" || s.status === "empty") &&
          (!s.workspaceCoverage || s.workspaceCoverage.completed === s.workspaceCoverage.total),
      ),
  );
  const scannerPolicy = required.length ? { required, complete: incomplete.length === 0, incomplete } : undefined;
  const exitCode = incomplete.length ? 1 : 0;
  const manifest: Manifest = {
    version: VERSION,
    schemaVersion: SCHEMA_VERSION,
    repo,
    generatedNote: "Taint candidates are deterministic; external-tool results depend on installed scanners.",
    languages,
    toolsRun: tool.toolsRun,
    ...(perToolStatus ? { toolStatus: perToolStatus } : {}),
    ...(scannerPolicy ? { scannerPolicy } : {}),
    counts: { findings: findings.length, bySeverity: countBySeverity(findings) },
    extraction: extractionTier(),
    // Which opt-in passes ran, so a later stage can distinguish "the flag was
    // never passed" from "the flag was passed and the pass found nothing".
    passes: { sinks: sinksOn, logHygiene: logHygieneOn, blame: blameOn, includeTests },
    ...(noiseDowngrades.length ? { downgraded: noiseDowngrades } : {}),
    // Notebooks, recorded only when the tree HAS some. A repo with none is
    // silent; a repo whose notebooks could not be read says so, because those
    // two produce the same empty findings list and mean opposite things.
    ...(scan.notebooks && scan.notebooks.found ? { notebooks: scan.notebooks } : {}),
    // What the reachability pass could actually see. A damped score has to be
    // accountable: without this, "toolchain: 0" reads the same whether there
    // were no build-only advisories or no lockfile to tell.
    ...(reachabilitySources.length ? { reachability: { toolchain: toolchainCount, sources: reachabilitySources } } : {}),
    ...(truncation ? { truncation } : {}),
    ...(recordedScopes.length ? { scopes: recordedScopes } : {}),
    ...(sbomResult?.path ? { sbom: "sbom.cdx.json" } : {}),
    ...(resolutionGaps.length ? { resolutionGaps } : {}),
    ...(frameworks.length ? { frameworks } : {}),
    ...(classCells.length ? { weaknessClasses: classCells } : {}),
    ...(dossierMode === "full" ? { dossier: "full" as const } : {}),
  };

  const nextDossier: Dossier = { manifest, findings, graph };
  let final = nextDossier;
  let mergedNote = "";
  if (prev) {
    final = mergeDossier(prev, nextDossier, { partial: !!include?.length });
    mergedNote = ` · merged into ${prev.findings.length} prior finding(s)`;
    // Re-classify the WHOLE merged set, not just this pass's findings.
    //
    // `demoteNoise` above ran before the prior dossier was folded back in, so
    // a merged run shipped two generations of rules side by side: findings
    // scanned today classified by today's rules, findings carried over
    // classified by whatever was in force when they were first seen. On a
    // real run that left 7 semgrep CWE-798 hits on `*.sealed-secret.yaml` at
    // HIGH while 34 gitleaks hits on the same files sat at info — the report
    // then listed the seven among the candidates nobody had read.
    //
    // Noise classification is a pure function of (finding, repo), so running
    // it again over the final set is the right shape; `demoteNoise` skips
    // anything already carrying `noise`, which makes it idempotent and keeps
    // the manifest's tally a count of the whole dossier.
    const reNoised = demoteNoise(final.findings, repo, { includeTests });
    final = {
      ...final,
      findings: reNoised.findings,
      manifest: {
        ...final.manifest,
        counts: { findings: reNoised.findings.length, bySeverity: countBySeverity(reNoised.findings) },
        ...(reNoised.downgraded.length ? { downgraded: reNoised.downgraded } : {}),
      },
    };
  }
  stage("write", `writing the dossier to ${out}…`);
  writeDossier(out, final);
  if (cache) saveScanCache(out, cache);
  if (toolsCache) saveToolsCache(out, toolsCache);
  saveTimings(out, timer.finish());

  const fm = final.manifest;
  const fc = fm.counts.bySeverity;
  if (flagBool(args, "json")) {
    const kev = final.findings.filter((f) => f.kev).length;
    println(
      JSON.stringify(
        {
          out,
          counts: fm.counts,
          languages: fm.languages,
          files: scan.files.length,
          toolsRun: fm.toolsRun,
          toolStatus: fm.toolStatus,
          scannerPolicy: fm.scannerPolicy,
          kev,
          risk: riskNote,
          truncation,
          scopes: fm.scopes,
          sbom: fm.sbom,
          diff: diffNote,
          // Counted whenever the pass produced anything, not only under --sinks:
          // the sourceless classes it now emits by default are findings like any other,
          // and a count that appears only behind a flag is a silent one.
          sinks: sinkCand.findings.length || undefined,
          logHygiene: logHygieneOn ? hygieneCand.findings.length : undefined,
          downgraded: fm.downgraded,
          merged: mergedNote.trim() || undefined,
        },
        null,
        2,
      ),
    );
    return exitCode;
  }

  println(`ultrasec scan → ${out}${mergedNote}`);
  if (scannerPolicy)
    println(
      `  required scanners: ${scannerPolicy.complete ? "complete" : `INCOMPLETE — ${incomplete.join(", ")}`} (this pass only; not a clean-security verdict)`,
    );
  println(`  files scanned: ${scan.files.length}  ·  languages: ${languages.join(", ") || "—"}`);
  if (scan.notebooks?.found) {
    const nb = scan.notebooks;
    println(
      `  notebooks: ${nb.scanned}/${nb.found} .ipynb extracted as python` +
        `${nb.checkpoints ? ` · ${nb.checkpoints} checkpoint copy(ies) skipped` : ""}` +
        `${nb.unaligned ? ` · ${nb.unaligned} source line(s) could not be aligned and are NOT cited` : ""}`,
    );
    if (nb.note) println(`  ⚠️  ${nb.note}`);
  }
  for (const g of fm.resolutionGaps ?? [])
    println(
      `  ⚠️  import resolution degraded: ${g.files} \`${g.ext}\` file(s) left out of the resolve context (${g.reason}) — imports into them are not followed`,
    );
  const stackLine = (list: NonNullable<typeof fm.frameworks>): string =>
    list.map((f) => `${f.title}${f.version ? ` ${f.version}` : ""}${f.dir ? ` (${f.dir})` : ""}`).join(", ");
  const webCols = (fm.frameworks ?? []).filter((f) => f.kind !== "library");
  const libs = (fm.frameworks ?? []).filter((f) => f.kind === "library");
  if (webCols.length) println(`  frameworks: ${stackLine(webCols)}`);
  if (libs.length) println(`  libraries: ${stackLine(libs)}`);
  if (fm.weaknessClasses?.length) {
    const cells = fm.weaknessClasses;
    const hunt = cells.filter(needsHunt).length;
    println(
      `  weakness classes: ${cells.filter((c) => c.state === "deterministic" && !c.degraded).length} class × framework cell(s) matched by a pack · ${cells.filter((c) => c.state === "not-applicable").length} n/a · ${hunt} degraded or uncovered${hunt ? " — `investigate` hunts them" : ""}`,
    );
  }
  if (diffNote) println(`  ${diffNote}`);
  if (toolsAutoSkipped) {
    println(`  external scanners skipped in scoped mode — pass \`--tools auto\` to run them.`);
  } else if (!skipTools) {
    println(`  external tools run: ${tool.toolsRun.join(", ") || "none"}  (\`ultrasec tools\` to see/install more)`);
  }
  // On stdout, next to the list of what ran: a scanner that died is a hole in the
  // result, and the manifest alone is a place nobody has to look.
  for (const s of perToolStatus ?? []) {
    if (s.status === "failed") println(`  ⚠️  ${s.name} FAILED — not a clean result, its coverage is missing: ${s.note ?? "no output"}`);
    else if (s.degraded) println(`  ⚠️  ${s.name} only partly covered the repo: ${s.degraded}`);
  }
  if (sbomResult) println(`  sbom: ${sbomResult.note}`);
  println(
    `  candidate findings: ${fm.counts.findings}  (crit ${fc.critical} · high ${fc.high} · med ${fc.medium} · low ${fc.low})  ·  ${taintFindings.length} taint${sinkCand.findings.length ? ` + ${sinkCand.findings.length} sink` : ""}${logHygieneOn ? ` + ${hygieneCand.findings.length} log-hygiene` : ""} + ${tool.findings.length} tool this pass`,
  );
  println(`  ${riskNote}`);
  if (fm.reachability) {
    const { toolchain, sources } = fm.reachability;
    println(
      `  reachability: ${toolchain} dependency advisory(ies) marked build-only (from ${sources.join(", ")})` +
        `${sources.includes("package-lock.json") || sources.includes("npm-shrinkwrap.json") ? "" : " — direct devDependencies only; a transitive dev-only package stays unmarked"}`,
    );
  }
  // One line per suppressed class, each naming what to check before believing
  // it — a demotion the reader cannot interrogate is a silent filter.
  for (const d of fm.downgraded ?? []) {
    println(`  ${d.count} finding(s) de-prioritized — ${d.reason}: ${DOWNGRADE_ADVICE[d.reason] ?? "see the finding's message for what was checked"}`);
  }
  if (truncation?.candidates) {
    println(
      `  ⚠️  showing top ${truncation.total - truncation.candidates} of ${truncation.total} candidates — ${truncation.candidates} not shown. Raise --max-candidates or narrow --scope.`,
    );
  }
  if (truncation?.files) {
    println(`  ⚠️  file walk hit --max-files (${maxFiles}) — some files were NOT scanned. Raise --max-files or narrow --scope.`);
  }
  if (truncation?.oversized) println(`  ⚠️  NOT scanned: ${oversizedNote(truncation.oversized)}.`);
  if (!fm.counts.findings) {
    println(`  no taint candidates — still review the DOSSIER and run external tools (\`ultrasec tools\`).`);
  } else {
    println(`  next: read ${out}/DOSSIER.md, then \`ultrasec dossier <id> --run ${out}\` to adjudicate.`);
  }
  return exitCode;
}
