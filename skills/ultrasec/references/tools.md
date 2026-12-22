# External scanners

None is required. `ultrasec tools` lists them, what is installed and how to install the rest. Most
useful first: **trivy** (dependencies, secrets, IaC), **gitleaks**, then the one for the stack
(`govulncheck`, `cargo-audit`, `pip-audit`), then `opengrep` or `semgrep`.

## A scanner that did not finish is not a clean result

The engine checks that each scanner produced a complete report, not just an exit code. In
`manifest.toolStatus`:

- `ran` and `empty`: completed. `empty` means nothing found in what it covers.
- `degraded` on either: completed with a gap (files not parsed, history not scanned, some workspaces
  not audited). Name the gap.
- `failed`: its surface was not checked, even if it printed some findings. Typical causes: no network,
  database download refused, rate limit, timeout at 300 s. Read `note`, fix, rescan with
  `--tools <name> --merge`.
- `skipped`: not installed, or turned off by `--offline` or a scoped scan.

The report says "Not checked" for a kind of problem no scanner completed on.

## What each is for, beyond the obvious

- `trufflehog` tells whether a secret still works (`verified`). It contacts the service.
- `guarddog` looks for hostile packages, which have no advisory. Heuristic: low confidence.
- `govulncheck` knows whether the vulnerable Go function is reached. Weigh it above a lockfile match.
- `package-checker` needs no install: 12 ecosystems, needs the network for its feeds.
- `npm-audit`, `pnpm-audit`, `yarn-audit` read every workspace lockfile and need the network.
- `cppcheck` is the real analysis for C and C++: the engine's own `buffer` rule is only a hint.
- `syft`, when installed, writes `sbom.cdx.json` and speeds up grype and package-checker.

## Usual noise

- Secret scanners on encrypted files (SealedSecret, SOPS, Ansible Vault, age, git-crypt): lowered to
  info by the engine. The real question is whether the decryption key is committed too.
- The opposite: `postgresql://$(user):hunter2@$(host)/db` hides a literal password in a template. The
  engine catches it; check the value is literal before reporting.
- The same advisory from several tools is one finding with several `sources`: more confidence that it
  is present, nothing about whether it matters here.

`risk` weighs severity (60%) and EPSS (40%); a known-exploited one (KEV) starts at 95. With `--offline`
only severity is left: say so. No scanner covers authorization or business logic.
