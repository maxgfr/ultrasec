# Deciding what is real

For each candidate: is the source controlled by an attacker, does the value reach the sink through
every hop, does a guard on **this** path cover **this** sink, and can the arriving value do harm? Four
yes answers oblige you to write the exploit path. If you cannot, you have not answered the fourth.

## Verdict to status

| verdict | low, medium, info | high, critical |
|---|---|---|
| `supported` (with `exploitPath`) | confirmed | confirmed |
| `refuted` (with `brocard`) | dismissed | dismissed |
| `unsupported` | dismissed | **needs-human** |
| `partial` | **needs-human** | **needs-human** |

A `needs-human` note names the exact missing fact and how its owner can check it ("is `/internal`
reachable from the public load balancer?"). A proxy, a CDN or a cloud setting absent from the repo is
neither present nor absent: it is that missing fact. Something more reading would settle is not
blocked yet.

`supported` may carry a lower `severity` than the engine's. It can never raise one.

## Grounds for `refuted`

`brocard` is the only field read as the ground; a reason in `note` alone is listed as unargued. An
unknown name is not recorded (`verify --apply` says so).

| `brocard` | holds when | does not hold when |
|---|---|---|
| `no-threat-model` | no attacker, input or gain can be named | the threat model is just not written: rebuild it |
| `exploit-from-the-heavens` | the attack needs what it would give (root, admin, write access to the source) | it only needs a normal login |
| `outside-usage` | you traced the callers and none passes attacker data | you found no caller: dynamic dispatch, DI and routing are invisible to the graph, so `unsupported` |
| `standard-behavior` | you can cite the specification | the code promised something stricter |
| `documented-behavior` | the documentation states the security consequence | it excuses a dangerous default |
| `cure-worse-than-disease` | the fix does more harm and the issue is marginal | it is a real finding: confirm it with an accepted risk |
| `report-not-dispositive` | the only evidence is a score or a rule name | you have not read the code |

## Shapes that are usually false

- **Source not hostile:** env or argv set by the operator; a header or id coerced by the framework.
- **Value is not the argument:** `res.send(readDoc(doc))` sends the file, not `doc`. Then ask whether
  the attacker controls what comes back: here the file read may be the real bug.
- **Not a sink here:** a constant argument, a bound query, `exec` of a RegExp.
- **Same name, other symbol:** the graph resolves by name; check the import.
- **Not shipped:** tests, examples, ignored scratch. Say which artifact you audited, and rescan with
  `--exclude` or `--gitignore`.
- **Already prevented** by a layer you can cite: a hardening note.

## Guards that look sufficient and are not

- An ORM does not bind identifiers: table and column names, `ORDER BY`, `LIMIT`, built `IN (…)`.
- `parseInt` helps only if the parsed value is the one used.
- `basename` alone misses absolute and drive-relative paths; `join` cleans, it does not confine.
- HTML escaping does nothing in a `<script>`, an unquoted attribute or an `href`.
- A type schema without a maximum length does not stop slow algorithms.
- Authentication is not authorization: a logged-in user is an attacker in most models.
- A house wrapper around a sanitizer: the answer is in the library. Read it in `node_modules`, or
  `scan --include-vendored --scope node_modules/<pkg> --sinks`. Hooks whose return value replaces the
  library's own check are the classic bypass. If you cannot read it: `needs-human`.

A comment that says "validated upstream" or "safe" is a claim: find the check or it does not count.

## Severity

Likelihood times shown impact, never the worst case of the class.

- **critical:** without login, code execution, full data access or admin takeover.
- **high:** code execution or data theft with a login, stored XSS for all users, a role or tenant
  boundary fully defeated, one anonymous request that stops a shared service.
- **medium:** needs specific conditions or a victim's help, or a control weakened, not defeated.
- **low:** non-secret disclosure, denial of service needing sustained load.
- **info:** confirmed, useful only inside a chain.

The same pattern changes level with context: `md5` for passwords is high, for a cache key it is
nothing; an open redirect is high on an OAuth `redirect_uri`, low on a marketing link; a missing
CSRF token means nothing on a bearer-token API. Name the boundary crossed before choosing.

`risk` (0 to 100: severity, EPSS, KEV) orders dependency work. It does not rate a bug in this app.

On a diff, a removed check matters more than the size of the change.

## Citing

- `line` is 1-based; `0` means the whole file (config findings). Get lines from `dossier`, `graph` or
  `rg -n`.
- For a **missing** check, cite the line where it should be (the load of the object) and add a path
  step at the route registration showing the guards that do apply.
- In a path, `why` says what makes the value flow ("concatenated into the SQL"), not "calls f()".
- For generated or vendored code, cite the generator or the dependency declaration.
- `exploitPath`: the literal trigger, the precondition, what comes back. Not run? Say "not executed,
  reasoned from the code".

`priorAnalysis` and several `sources` are signals for reading order, never a verdict.

Grounds adapted from William Woodruff's "Brocards for vulnerability triage". Parts adapted from
Cloudflare's [security-audit skill](https://github.com/cloudflare/security-audit-skill) (MIT).
