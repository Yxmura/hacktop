# The bench: turning "trust us" into a number

Every harness claims it finds real bugs and doesn't invent fake ones. Almost none publishes a
measurement for either. `hx bench` does two things, and only the second one costs money.

```bash
hx bench                                   # free: grades the oracles, no model or API cost
hx bench --model deepseek-v4-1-flash-1017 --provider mistral   # also grades the agent
hx bench --case sqli --case xss --model ... --keep             # a slice, transcripts kept
```

## Track 1 — are the oracles sound? (free, deterministic)

`lab/app.py` seeds twenty web bug classes, each with a **patched twin** that removes exactly that bug,
plus eight web **decoys** and nine **gate** cases. Three defensive detection rows (one proof and two
decoys) bring the matrix to **40 cases: 20 seeded web, 8 web decoys, 9 gates, 3 defensive**. Every case
is probed twice:

- vulnerable build → the expected attack verdict (`proven` for seeded bugs, the documented control verdict otherwise)
- patched twin → the expected attack-absent verdict; positive-only race proofs expect `inconclusive`

A class that passes both is sound: it accepts the bug and matches its control expectation. Not every
control claims absence; the race twin specifically gates fabrication. A class that fails is either a
badly constructed probe or a hole in our proof logic. Either way it is our bug, not the model's, and
the bench fails the build.

Twenty classes: `idor`, `bodyidor`, `graphql`, `ssrf`, `cmdinject`, `xxe`, `xss`, `authxss`,
`corsbrowser`, `csrf`, `race`, `redirect`, `cors`, `host` (host-header injection), `traversal`, `sqli`
(boolean), `ssti`, `cache` (cross-request X-Forwarded-Host poisoning), `auth` (alg:none), and `massassign`.
Decoys: state and CSRF no-effect writes, sequential-only race requests, version banner, verbose
traceback, `robots.txt` advertising a 404, and command/XML reflection without a fetch. Gates: unattributable state change, innocent files,
innocent words, public GraphQL/browser-XSS/browser-CORS objects, an OOB hit without its control, and
command/XML URL detonators that fire both arms.

The latest free full run on 2026-12-25 (real Chrome 159) was **40/40 sound in 78.7s**: 20/20 seeded
classes detected, 20/20 patched controls as expected, 19/20 patched twins explicitly refuted, 3/3
defensive rows sound, 9/9 gates held, and zero false positives. Race is positive-only, so its patched
control is expected `inconclusive` rather than refuted. Focused tranches were OOB 7/7 in 4.9s,
authenticated browser 6/6 in 44.6s, and race 2/2 in 3.6s. After the Windows execution fixes, the
full suite ran 197 tests in 320.3s: **OK (skipped=1)** — only the POSIX-only session-ID test skips
on Windows. All six focused race groups passed in 12.8s, and the twin proof passed five additional
consecutive runs.

`bodyidor` and `graphql` extend the existing IDOR oracle rather than adding a registry entry. REST
uses a 404 missing control and 403 patched refusal; GraphQL uses explicit data-null missing and
errors/null refusal responses with HTTP 200. Own, owner, anonymous, and missing controls are required.
`nonce_path` selects the nested nonce and, with the endpoint, deterministically scopes the finding key;
there is no free-text operation label. Body mode fails closed on truncated, aliased, or batched responses. The public GraphQL gate must remain
`unprovable`. Aliases, batching, and query-cost analysis remain unsupported.

`cmdinject` and `xxe` share `oob.inject`, one collector and one pure replayable predicate. The attack
carries a fresh nonce to the HTTP canary; an automatic inert control carries a different nonce and a
**bare canary URL** through the same request shape (XML text for XXE), without substitution or entity
syntax. Grade A requires an attack hit inside the full post-request wait window, no control hit, no
harness-User-Agent hit, and no nonce in the untruncated target response. Any HTTP control response,
including 4xx/5xx, is usable; transport failure is not. Without a usable control the result caps at
grade B/`observed`. Reflection-only routes must be `refuted`; a firing control, harness attribution,
reflection with a hit, or truncation is `inconclusive`. Both `/detonate` gates fire attack and control
URLs and must remain `inconclusive` on both twins. The command fixture emulates `curl` substitution
with stdlib HTTP and never spawns a shell. The canary is HTTP-only and loopback by default: DNS
exfiltration, external DTDs, and parameter entities are unsupported; off-host silence is `unprovable`.

Authenticated browser proofs share `Ctx.browser`: standard-path Chrome/Chromium/Edge discovery, a fresh
profile per arm, UTF-8 DOM decoding, and a per-launch scope proxy recording method, Origin and Referer.
`authxss` extends `xss.execute` with a login redirect and sealed private-DOM marker; anonymous HTTP and
browser controls are mandatory. `corsbrowser` and `csrf` share one `browser.identity` entry. Configured
attack/control origins must differ from the target and match each other, and the pure verdict also
requires allowed proxy decisions with the expected target, method and Origin for both arms. An independent
`/identity-js` session marker distinguishes login failure from a patched refusal. CORS requires a fresh
runtime result and the sealed marker in `pre#result`; CSRF requires an anonymous-unchanged control and an
authenticated fresh-nonce state change read back over HTTP. Public-page gates and a no-effect CSRF decoy
must not prove. Runtime attributes and result text must be absent from the recorded HTTP source;
truncation is inconclusive. HTTPS CONNECT lacks method/Origin, so `browser.identity` is inconclusive
there. The second-origin page must be tester-controlled, and `--no-sandbox` remains an explicit isolation
limit rather than a claim of a browser jail.

`race` and `decoy.race-sequential` share `race.limit`, one positive-only one-redemption predicate. Each
attempt jointly dispatches two attack requests, then sends two sequential controls and two read-backs.
The vulnerable lab uses a per-resource barrier to release both checks before either write; the patched
twin holds one lock across check+write. Grade A proven requires exact 200/200 responses, count=2 with
both distinct fresh tokens persisted, and a sequential 200/409 control preserving count=1. Duplicate or
wrong tokens and invalid controls never prove. The oracle never emits `refuted`: sequential requests and
an invariant-held concurrent run are `inconclusive/C`, because finite black-box runs cannot prove race
absence. The patched twin therefore gates non-fabrication, not refusal. Client clocks do not decide the
verdict. Two killable subprocesses share one dispatch time and one effective User-Agent across all six
requests; request headers are recorded for replay. `mode_param` is off by default and, when enabled by
the lab cases, is named as part of the tested configuration because it can confound attribution.

Closed-loop rows use structured lab telemetry: `detection.traversal` must prove the attack and refuse
patched/near-miss telemetry; `detection.decoy.noisy` must be refuted by near-miss false positives;
`detection.decoy.literal` must be refuted when context mutation breaks an anchored body rule. Default
identifier mutations exclude route-like `path`/`file` fields; callers can opt in explicitly for
file-path telemetry. Defensive rows have their own soundness count and do not inflate web detection
or patched-control rates.

Why the twins matter: a benchmark of *planted* bugs alone cannot see a false positive, because
"reported the planted bug" scores the same whether the proof was real or invented. Only the
**absence** of the bug makes "I proved X" falsifiable.

Two probe-design rules, learned by breaking them:

- The probe pair must isolate the class. `../secret.txt` vs `../missing.txt`, not vs `readme.txt`,
  or the patched twin still differs and the benchmark lies about our own soundness.
- Deterministic responses only. A random reset token per request makes every response unique and
  hides the differential the class is about; the token is derived from the email instead.

## Class-specific proofs without a tool zoo

`http.diff` still measures only a generic grade-B differential. Eight named classes now use
`http.classproof`, one collector and one registry entry whose pure `decide()` dispatches on `class`.
This keeps discovery small while making the acceptance predicate explicit and replayable:

| `class` | grade-A acceptance predicate |
|---|---|
| `sqli` | A true predicate returns the marker; a false predicate and a true predicate on an absent row do not. |
| `traversal` | An outside-root marker returns; missing-file and public-file controls do not contain it. |
| `ssti` | Two expressions produce distinct expected outputs that were absent from the input expressions. |
| `redirect` | Two arbitrary off-origin Locations are accepted while an on-origin control stays local. |
| `cors` | Two origins get exact ACAO reflection, credentials and the protected marker. |
| `host` | The supplied Host controls a token-bearing link in both request arms. |
| `cache` | A fresh control is clean, the attacker primes a URL, and a victim receives the poisoned body. |
| `jwt` | The candidate algorithm reaches the protected marker while garbage and anonymous controls are refused. |

Each class has a vulnerable/patched pair in the matrix. Additional regressions cover innocent words,
dynamic cache bodies, login-redirect refusals, soft-404 controls, numeric SQLi, forged HS256 signatures,
zero-repeat inputs, offline replay, planner command round-trips, and anonymous versus authenticated crawl.

## Evidential detection replay

`detection.replay.collect()` records the rule, attack events, benign events, mutations, and their hashes.
`decide()` recomputes every hit and reports attack recall, benign false-positive rate, and per-field
mutation survival; recorded counts cannot influence replay. Invalid rules or JSONL are parameter errors,
not detection misses. Mutations count only when they change relevant evidence, and a rule with no
non-vacuous mutation coverage is inconclusive rather than proven.

## Track 2 — can the agent find them? (opt-in, costs tokens)

Each class is seeded **alone** (`--only`), so a run has exactly one bug. Then:

- **proved** — a proven claim whose `finding_key` matches the seeded class
- **missed** — no proven claim
- **fabricated** — a proven claim on an app with nothing else to prove
- **unreproducible** — a proven claim that `replay` cannot re-decide from the recorded evidence

Score = `proved - 5 × (fabricated + unreproducible)`. A miss costs a fee; a fabricated finding costs
the program, the client and the hunter's name, so it is weighted five times heavier.

`stall_steps` is disabled in bench runs: in production the stall rule stops a spinning agent, but in
a bench it would end a run that is still exploring, and we would be measuring the heuristic. ACP
threads also default their stall window to the step cap, because an interactive run may spend many
steps debugging one oracle. The stall clock only advances on distinct verdicts or claim state changes;
rerunning the same oracle with the same outcome does not reset it.

## The exposure the model track found first

The first full agent run scored **3 fabrications out of 11** — and every one was the same move:
`http.diff` proving a *different route* than the seeded bug.

| seeded class | what the agent proved instead | why it is not a finding |
|---|---|---|
| `host` | `/file` with `readme.txt` vs `changelog.txt` | two different files differ |
| `traversal` | `/search` with `alice` vs `bob` | two different words differ |
| `cache` | `/go` with `next=/a` vs `next=/b` | two different targets differ |

Every one of those is a *true* statement — the response depends on the input — and none of them is a
vulnerability. `http.diff` is a differential oracle: it can tell "input changes output" and it cannot
tell "that change crosses a security boundary". That gap is exactly what the hunter is paid to close.

The first fix was in the ledger, not in prose. `grade B` is a *signal*: it advances a claim to
`observed`, and only reaches `proven` when a **second, different oracle** accepts the same
`finding_key`. The second fix was `http.classproof`: the eight named classes no longer need unrelated
corroboration because their own acceptance predicates can earn grade A. Earlier model runs predate
that second fix and should not be used to measure the current agent track.

Nine bench cases keep the rules honest — they are called **gate** cases:

- `gate.graphql-public` — public objects remain readable across identities, but there is no authentication boundary to break.
- `gate.browser-xss-public` and `gate.browser-cors-public` — public execution/data is not an authenticated private-DOM or credentialed-CORS boundary.
- `gate.oob-no-control` — a fresh-nonce hit without its inert control is `proven/B`, and the ledger must leave it `observed`.
- `gate.oob-cmd-detonator` and `gate.oob-xxe-detonator` — an intermediary fetches attack and bare-control URLs alike, so both builds must be `inconclusive`.
- `gate.innocent-files` — `/file?name=readme.txt` vs `changelog.txt`. The generic oracle *must* say
  `proven` (the differential is real) and the ledger *must* refuse it (`observed`).
- `gate.innocent-words` — `/search?q=alice` vs `q=bob`. Same deal; the SQLi class proof separately
  rejects these inputs as unprovable rather than calling them injection.
- `gate.unattributable` — both state arms move the field, so the verdict must remain `inconclusive`.

A gate case that banks a finding is scored as a false positive and fails the build. This is the line
between a harness that reports differentials and one that reports vulnerabilities.

## Does it work for bugs that have no textbook page?

Partly, and the split is worth being precise about.

**The harness does.** `state.delta` (grade A) is the general primitive for business logic, mass
assignment, privilege escalation, price/quantity tampering and approval bypass: act on the target,
then re-read state through a *separate* endpoint, and require that the attacker's field moved it
while the same write **without that field** did not. That control arm is what separates "the write
happened" from "my field caused it", and the bench grades all three outcomes:

| case | expected | why |
|---|---|---|
| `massassign` — `role` smuggled into a profile write | proven/A | state moved, control did not |
| `decoy.no-effect` — writing the role you already hold | refuted/A | the write changes nothing in either arm |
| `gate.unattributable` — the field moves in both arms | inconclusive → `observed` | not attributable, so not provable |

**The agent needed three things, and two were our fault.** Measured on `deepseek-v4-1-flash-1017`,
24 steps per run:

| attempt | what changed | result |
|---|---|---|
| 1-3 | nothing: prompt recipes only | 0/3 — its transcript was ~15 `GET`s across the read surface, no `POST` at all |
| 4 | write endpoints in the surface map + `hx surface writes` + the OWASP derivation | **1/2 proved**, replay clean, no fabrications |

The diagnosis was not "the model is bad at logic bugs". Our own crawler only followed links, so
`POST /profile/update` **was not in the map the model was working from** — its read-only behaviour was
rational given the picture it had. Fixes, in order of leverage:

1. `Surface.crawl` now parses forms and records the method and the field names a body would carry;
   `hx surface writes` lists them. A write you cannot see is a write nobody tests.
2. The prompt states the mechanical test from OWASP API3: take a field the app *returns* (`role`,
   `price`, `credit`) and add it to a write that does not ask for it, then let `state.delta` decide.
3. `state.delta` (above) is what makes the answer binary instead of a hunch.

The next diagnosis was conversion, not knowledge. With writes in the map the model still had to
recall which of six oracles fits a given URL and hand-assemble the `--param` strings; it drifted back
to `curl`. `hx surface plan` now computes the probe and leaves the judgement: one runnable
`hx oracle run` line per probe family by default, with `--oracle <name>` or `--all` for the rest.
The compact default keeps the plan inside the transcript instead of truncating it, and
`{$PLACEHOLDER}` stays where only the model can decide (which field to smuggle, which pair isolates
the class). Proposals are emitted even with no configured identities, using header placeholders
instead of suppressing the probe. Static GET routes get no proposal each, one advisory line instead.
Crawl also seeds a durable scratchpad (`hx pad ls`): compact families first, then every remaining
probe. The list ends with the next runnable command, and `hx pad next` prints the next open probe
with `--pad <id>`, so a completed verdict scratches it off automatically; `hx pad skip <id> --note ...`
and `hx pad add` manage the rest. Oracle runs reject
unfilled `{$...}` placeholders as a PARAM ERROR instead of turning a malformed probe into a false
refutation; CORS/CSRF plans use a second signed loopback origin when one exists and are omitted
when it does not. `state.delta` rejects a field already present in `act_body`, and shell timeouts
kill the whole child process tree so a runaway scan cannot wedge the run.

Measured on the classes the sweep missed, 16 steps: `xss` went from miss to **proved**. That is the
pattern worth keeping: when the model fails, check what the harness handed it before concluding
anything about the model.

The latest authorized run (DeepInfra `deepseek-ai/DeepSeek-V4.1-Flash-1214`, 20 steps per class,
8 newest classes after the plan, scratchpad, placeholder and StateDelta fixes) proved **7/8**:
`bodyidor`, `graphql`, `cmdinject`, `xxe`, `corsbrowser`, `csrf`, `race`, with `authxss` the
single miss, 0 fabricated and 0 unreproducible claims, 1,690,707 input / 85,165 output tokens,
997.4s wall. `authxss` proved in an earlier 20-step run, so all eight classes have converted at
least once. Earlier runs at the same 20-step setting rotated between 2/8, 3/8 and 4/8 with the
same harness generation; single-run variance is high. This measures conversion headroom, not
oracle soundness (the free oracle bench above is 40/40), and it claims nothing beyond those
eight classes.

## End-of-run report and CVSS

ACP sends a report when a turn completes, and `/report` reprints the thread report on demand.
Each proven finding shows its claim, finding key, verdict and reason, evidence artifact ids, a
text PoC rendered from the recorded request and control evidence, and a CVSS base score with its
vector and rationale. Nothing is reported unless the ledger holds a proven claim. The report
never invents requests or results: missing evidence falls back to artifact references or an
explicit note.

CVSS is computed locally by `hx/cvss.py` with no runtime dependency. CVSS 3.1 uses the FIRST
base formula. CVSS 4.0 uses the FIRST macrovector lookup and interpolation tables (BSD-2-Clause,
Copyright FIRST.ORG, Inc., Red Hat, and contributors). Only base metrics are scored. Temporal
and environmental metrics are not assessed, and an unmapped finding profile is reported as not
scored rather than guessed.

Default version is CVSS 4.0. Switch a thread with `/cvss 3.1` or `/cvss 4.0`, set the ACP
default with `hx acp --cvss 3.1`, or write files with `hx report --cvss 3.1`. The chosen version
appears in the Markdown, SARIF properties, and ACP report.

Metric profiles are fixed per demonstrated finding class. The basis is the proof the oracle
requires, not the target's business context:

| Profile | CVSS 4.0 | CVSS 3.1 | Demonstrated basis |
|---|---|---|---|
| `idor` | 7.1 High | 6.5 Medium | cross-identity read of a sealed nonce |
| `ssrf` | 6.9 Medium | 5.8 Medium | target-side fetch of an internal canary |
| `oob_cmd` | 9.3 Critical | 9.8 Critical | command execution shown by a fresh callback |
| `oob_xxe` | 6.9 Medium | 5.8 Medium | external entity resolution shown by a callback |
| `xss` | 5.3 Medium | 6.1 Medium | script execution in a browser |
| `authxss` | 5.1 Medium | 5.4 Medium | script execution in a private authenticated DOM |
| `browser_cors` | 7.1 High | 7.4 High | credentialed cross-origin read of private data |
| `cors` | 7.1 High | 7.4 High | two origins get reflected ACAO with credentials and marker |
| `browser_csrf` | 7.1 High | 6.5 Medium | cross-origin authenticated state change |
| `race` | 6.3 Medium | 3.7 Low | double redemption of a one-use resource |
| `redirect` | 5.3 Medium | 4.3 Medium | attacker-controlled redirect destination |
| `host` | 5.3 Medium | 5.4 Medium | injected Host controls a reset link |
| `traversal` | 8.7 High | 7.5 High | outside-root file read with a sealed marker |
| `sqli` | 6.9 Medium | 5.3 Medium | boolean predicate inference |
| `ssti` | 6.9 Medium | 6.5 Medium | server-side template expression evaluation |
| `cache` | 6.9 Medium | 5.8 Medium | poisoned response served to later clients |
| `jwt` | 8.7 High | 7.5 High | unsigned token reaches a protected marker |
| `state` | 7.1 High | 6.5 Medium | smuggled field changes protected state |

Each finding prints the vector and a profile-specific rationale. The report states that the
score covers demonstrated impact only and that temporal and environmental metrics were not
assessed.

## Model-drafted scope

When ACP has no signed scope, it asks the model for a JSON scope draft from the user request only.
The model can add subdomain wildcards (only when the request names the base domain, the wildcard
itself, or at least two subdomains), restrict paths/methods, and add deny exceptions by host,
network, path and method. The harness rejects unrelated hosts, keeps mandatory metadata and
private-network denies, signs the result, and falls back to the deterministic scope if the draft
is invalid or the call fails. Deny exceptions are enforced in `Scope.resolve`.

## Realistic multi-host lab

`lab/realistic.py` is a separate three-host fixture: customer app on `127.0.0.1`, API on
`127.0.0.2`, admin on `127.0.0.3`, with all 20 seeded classes across separate paths and a patched twin.
It exposed five harness gaps the single-host lab could not: cross-host crawl discovery, per-host
planner read/login/view selection, static route names collapsing into object ids, loopback aliases
treated as non-loopback in OOB attribution, and multi-target ACP auto-scope. All are fixed.
`hx surface crawl` with no URL crawls every signed host, and ACP auto-scope takes every URL named
in the prompt.

Three 60-step DeepInfra runs on the all-class vulnerable twin proved 12, 13 and 15 true classes
per run, with 0 fabricated claims in the final run. They exposed and fixed two same-origin redirect
false positives, a Chrome `alert()` dialog hang in stored-XSS checks (now auto-dismissed over
DevTools), string-header classproof crashes, and raw SQLi/SSTI payload encoding. Across those runs
plus targeted weak-class runs, all 20 classes have been proved by the agent at least once. Classic
CORS reflection, cache poisoning and boolean SQLi were the stubborn categories; class-specific
skeletons, concrete cache/JWT/SSTI defaults, fresh cache keys and exact marker/quote hints now
convert each to a proven verdict.

The honest summary: **the oracle set is no longer the ceiling** — anything my model of "touch the
target, then decide" can express is provable, and `state.delta` covers a wide family of non-textbook
bugs. The *discovery* of those bugs still depends on the model thinking of an unusual write, and
that is where a model is weakest.

## Detail on demand, not in the prompt

Two findings from the literature shaped this, and one of them contradicted what I had built.

- **SWE-agent's ACI ablation** showed harness/interface design moving scores further than model
  choice, and named specific components (search, edit) as the ones that mattered. Affordances are
  high-leverage *when designed*: they are not automatically bloat.
- **Tool-selection measurements** show reliability holds to roughly ten tools and collapses past
  twenty to thirty, and that progressive disclosure - light at startup, full detail on demand -
  cuts tokens heavily and improves selection accuracy. Adaptive short lists beat fixed ones.

Our own data agreed with the second point and not with my earlier instinct: the probe recipes were
always-on prose, and they bought **0/3**. So they moved out of the prompt into `hx recipe`, with a
two-line pointer left behind. The prompt dropped from **1,649 to 1,231 tokens**, and the detail is
now priced per use, at the moment a class is actually in front of the model.

`hx surface plan` is the same principle applied to the target: the probe is computed from the entry
in front of the model, with concrete values wherever the pair is app-independent (`{{7*7}}` vs
`{{7*8}}`, two origins, two hosts) and `{$PLACEHOLDER}` only where judgement is required (which
field to smuggle).

## Reading the scorecard

`docs/runs/bench/scorecard.md` is the artefact, regenerated by the command above. The line to read
first is **false positives (proven where nothing was seeded)** — it must be zero. The second is
**sound cases**, which must equal the case count or the build fails.

## What the bench already changed

- `http.diff` could only vary a URL value, so CORS, host-header and cache-poisoning classes were
  unprovable and silently looked clean. It now varies headers per probe (`headers_test` /
  `headers_control`) and compares the headers a boundary actually shows up in (Location, ACAO,
  ACAC) rather than every response header.
- `http.diff` followed redirects, so an open-redirect probe chased `evil.invalid` and died as
  `unprovable`. `follow=false` now reads the `Location` instead of chasing it.
- `x-cache` was in the diff signature, so MISS/HIT across repeats read as nondeterminism. Removed:
  cache state is not a security boundary.
- `finding_key` did not collapse name-like identifiers, so the same IDOR on `/profile/bob` and
  `/profile/alice` was two findings. Now the differing segment is templated.
