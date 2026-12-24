# hacktop

A proof-first harness for offensive and defensive security.

**One rule: nothing is a finding until an oracle accepts it.** The model gets a single tool
(`bash`) and is very good with it. The harness adds only what a model cannot do for itself —
enforce scope, verify a claim, and leave evidence that stands up to review.

```
model ──bash──> hx oracle run <name> ──> verdict (proven / refuted / inconclusive / unprovable)
                     │                        │
                     └──── evidence chain ────┴──> replayable bundle
```

## 60 seconds

```sh
python3 lab/app.py --port 8080 &          # a deliberately vulnerable target
python3 -m hx init --target 127.0.0.1:8080

# declare the claim, then try to prove it
python3 -m hx oracle run idor.differential \
  --subject "alice can read bob's profile" \
  --predicate "GET /profile/bob with alice's session returns bob's sealed nonce" \
  --param base=http://127.0.0.1:8080 \
  --param path_other=/profile/bob --param path_own=/profile/alice \
  --param 'headers_a={"Cookie":"sid=alice"}'
# -> status proven, grade A  (B's sealed nonce, 404 control, own-object sanity)
python3 -m hx findings

python3 -m hx replay $(python3 -m hx log runs | awk 'NR==1{print $1}')
# -> chain: ok | recorded=proven/A replay=proven/A
```

Run the same against `python3 lab/app.py --port 8080 --patched`: applicable oracles refute, while
positive-only or inconclusive predicates never claim more than their evidence supports.

## The pieces

| piece | what it does | where |
|---|---|---|
| `bash` tool | the only tool; scope-checked, output >4 KB becomes an artifact, `hx` on PATH | `hx/exec.py` |
| oracles | `collect()` touches the world, `decide()` is pure — so verdicts are replayable | `hx/oracles.py` |
| evidence | hash-chained JSONL, content-addressed artifacts, HMAC per entry, two-writer safe | `hx/evidence.py` |
| ledger | `hypothesis → observed → proven`; grade A proves alone, a lone grade-B differential is only a signal | `hx/ledger.py` |
| scope | signed file, deny-beats-allow, per-host/path/method, fail-closed | `hx/scope.py` |
| egress | canary listener + stdlib allow-listing proxy (zero-dep) | `hx/egress.py` |
| mitm | optional mitmproxy backend: **HTTPS bodies**, per-host policy, HAR export | `hx/mitm.py` |
| report | findings as Markdown + SARIF, built only from accepted verdicts | `hx/report.py` |
| surface | durable attack-surface map: identity-aware crawl, identifier collapse, leases | `hx/surface.py` |
| loop | model, one tool, hard step/budget/no-progress stops, everything logged | `hx/loop.py` |

Oracles shipped: `idor.differential` (A, path, JSON-body and GraphQL object authorization),
`ssrf.oob` (A/B), `oob.inject` (A/B, command injection and XXE over an HTTP canary),
`xss.execute` (A, real browser, optional authenticated private-DOM proof), `browser.identity` (A/B,
second-origin CORS and CSRF), `race.limit` (A, positive-only one-redemption proofs with distinct
persisted tokens and a sequential control; never refutes), `state.delta` (A, logic and mass-assignment bugs),
`http.classproof` (A, class-specific proofs for
redirect, CORS, host-header injection, traversal, boolean SQLi, SSTI, cache poisoning and JWT),
`http.diff` (B, generic differential signal only), and `detection.replay` (A, defensive). The eight
class proofs share one collector and one registry entry; they are acceptance predicates, not eight tools.

## Proof you can check

Every harness claims it finds real bugs and invents none. This one publishes the measurement.

```sh
make check     # 146 tests + 40 bench cases; expects a POSIX shell and Chrome/Chromium/Edge, no API cost
```

`hx bench` grades **twenty seeded web bug classes**, **three defensive detection cases** (two are
decoys), eight web **decoys**, and nine **gate** cases, each with patched or attack-absent controls.
On the review host, using real Chrome 159 from its standard Windows path, the measured result is:

```
- oracle cases: 40 (20 seeded web, 8 web decoys, 9 gates, 3 defensive)
- seeded bugs detected (web): 20/20 (100%)
- patched controls as expected (web): 20/20 (100%)
- patched twins explicitly refuted (web): 19/20 (95%)
- defensive detection sound: 3/3
- ledger gate (differential signals refused as findings): 9/9
- false positives (proven where nothing was seeded): 0
- sound cases: 40/40 in 80.3s
```

Race is positive-only: its patched control is expected `inconclusive`, so 19/20 explicit refutations is
the honest result while all 20 patched controls match expectations. All browser proofs ran in a real
browser behind the scope proxy; without a compatible browser they remain explicitly inconclusive rather
than falling back to prose. The focused OOB bench was 7/7 sound in 4.9s, authenticated browser 6/6 in
44.6s, and race 2/2 in 3.6s. After the Windows execution fixes (explicit Git Bash shell, HAR flush
per response), the full suite ran 146 tests in 221.2s: **OK (skipped=1)** — the skip is the
POSIX-only session-ID test on Windows. Shell, shim, proxy, mitm, browser, OOB, race, prompt, and
bench groups all passed; all six focused race groups passed in 12.8s.

Two rules make that table mean something:

- **A finding must die when the bug is removed.** A benchmark of planted bugs alone cannot see a
  false positive, because "found the planted bug" scores the same whether the proof was real or
  invented. The patched twin makes every claim falsifiable.
- **A grade-B differential is a signal, not a finding.** `http.diff` can prove "the response depends
  on my input" — which two different files, two different search words and two different redirect
  targets all do. So a lone grade-B verdict advances a claim to `observed`; it reaches `proven` only
  when a second, different oracle accepts the same finding. Grade A is reserved for acceptance
  predicates with their own controls: a victim's sealed nonce, browser execution, an attributed OOB
  canary hit, or one of the eight `http.classproof` predicates. Two differential gates must say
  `proven` while the ledger refuses them; the state-attribution gate must remain `inconclusive`.

The agent track is opt-in and costs tokens: `make bench-model` seeds one bug at a time, runs the
agent, and scores `proved − 5 × (fabricated + unreproducible)`. A proven claim that `hx replay`
cannot re-decide from the recorded evidence is scored as fabrication, because a verdict that does
not reproduce is not evidence. Measured on `deepseek-v4-1-flash-1017`, 16 steps per class:

```
before the corroboration rule   1 proved · 7 missed · 3 fabricated · 0 unreproducible   score -14
after  the corroboration rule   2 proved · 4 missed · 0 fabricated · 0 unreproducible   (partial run)
```

The same measurement says what the agent is *not* yet good at. On a mass-assignment privilege
escalation — a bug with no textbook page — the harness proves it at grade A and refuses the patched
twin, but the agent missed it twice (20 and 24 steps): its transcript is fifteen-or-so `GET`s across
the read surface and not one request to the write endpoint. It hunts read-side bugs. That is a
discovery habit, not a proof gap, and it is now written into the prompt.

Those model runs predate `http.classproof`. Eight missed classes previously had only a generic grade-B
differential, so they could not honestly become findings without unrelated corroboration. They now have
class-specific acceptance predicates and class-scoped finding keys; the model track needs a fresh run
before claiming an agent improvement. Every run is reproducible with the command in its header, and
`hx bench --keep` retains the transcripts.

A later DeepInfra all-20 run is excluded from model evidence: every agent command failed before
execution because the Windows launcher hardcoded `/bin/sh`. It consumed 585,758 input and 37,709 output
tokens. After the launcher fix, an authorized replacement run on the 8 newest classes
(`deepseek-ai/DeepSeek-V4.1-Flash-1214` via DeepInfra, 12 steps/class) proved **2/8** (`bodyidor`,
`authxss`) with **0 fabricated and 0 unreproducible**, 675,542 input / 60,933 output tokens in
611.0s — a valid baseline for those classes only, not universal model coverage.

**What that measurement already changed** (measured, not asserted — details in `docs/bench.md`): the first full agent run scored
3 fabrications out of 11, all of them `http.diff` proving the wrong route — that is what forced the
corroboration rule above. The bench also exposed four oracle bugs: `http.diff` could not vary
headers (CORS, host-header and cache-poisoning classes were unprovable and looked clean), it followed
redirects (an open-redirect probe chased the attacker's host and died as `unprovable`), `x-cache` in
the diff signature read as nondeterminism, and `finding_key` split one IDOR into two findings.

## Why this shape

- Harness choice moves coding-agent scores more than model choice does (27.4 pp vs 29.4 pp on a
  locked-model split), so the harness is the product.
- ~30% of CyberGym failures are the agent *giving up or declaring success*; a verifier-owned
  terminal state removes that class outright.
- Strong rules beat strong prompts for security tooling — the model already writes better Python
  than any tool wrapper we could give it.
- Proof trees are the only durable asset: models change monthly, an oracle library does not.

## Verification-grade output

```sh
hx run -p "..." --mitm            # HTTPS evidence: TLS terminated, bodies in .hx/mitm.har
hx report --out report            # report/findings.md + report/findings.sarif (SARIF 2.1)
hx oracle run <name> --stability 3  # a refutation must repeat 3x, else it becomes inconclusive
```

A refutation is the dangerous verdict: three attempts must agree before it is recorded, otherwise the
result is `inconclusive` with the attempt list attached. `hx replay` applies the same rule offline.

## Operating budgets

Defaults are chosen from published measurements, not taste:

| knob | default | why |
|---|---|---|
| `--max-steps` | 60 | CyberGym caps at 100 and finds successes cluster 20-80, with ~half of runs hitting the cap; XBOW's micro-agents are far shorter but narrower |
| `--max-minutes` | 30 | Shannon runs 1-1.5 h for a full app; Berkeley's budget curve shows uncapped time buys ~25 pp more, so time is a lever you must bound |
| no-progress stop (`--stall-steps`) | 10 steps | per-branch pivot is ~5, but that assumes a planner; without one, a global stall limit must leave room for recon. The 5-step number is in the prompt, where a model can act on it |
| pivot advice in prompt | 5 steps | same source: PentestGPT v2 pivots at 5.1, its baseline sticks for 12.4 |
| tool output cap | 3 KB (artifact beyond) | the transcript, not the model, is the cost driver: 24 steps ran 141k input tokens |

## Run the agent

```sh
export ANTHROPIC_API_KEY=...          # or OPENAI_API_KEY / any OpenAI-compatible base URL
python3 -m hx run -p "Prove one authorization bug on the target. Report only what an oracle accepts." \
  --canary --max-steps 30
python3 -m hx findings
```

Any provider: `--provider openai --model ... `, `OPENAI_BASE_URL` for vLLM/Ollama/OpenRouter.
Mistral (which serves DeepSeek V4.1): `--provider mistral --model deepseek-v4-1-flash-1017` with
`MISTRAL_API_KEY`. Provider credentials are scrubbed from the agent's shell before every command.
Hermetic CI without a model: `--provider stub` with `HX_STUB_SCRIPT` pointing at a JSON script.

Defense, same engine:

```sh
python3 -m hx oracle run detection.replay \
  --param rule_file=examples/detection/rule.json \
  --param attack_file=examples/detection/attack.jsonl \
  --param benign_file=examples/detection/benign.jsonl
```

`detection.replay` now re-derives hits and recall/FP/mutation metrics from the recorded rule and events.
Route-like `path`/`file` fields are excluded from default identifier mutations; opt in explicitly for
file-path telemetry. Run `python3 lab/app.py --telemetry` to emit structured JSONL at `/_events`. The
local bench grades attack, patched attack-absent, near-miss, and mutation-refutation telemetry with
`hx bench --case detection.traversal --case detection.decoy.noisy --case detection.decoy.literal`.

## Add an oracle

Two methods, no framework:

```python
class MyOracle(Oracle):
    name = "my.oracle"
    grade = "A"
    requires = ("base",)

    def collect(self, ctx, p):                     # network / disk
        return {"res": ctx.fetch(p["base"] + "/thing")}

    def decide(self, ev):                          # pure: replay re-runs this
        if ev["res"]["status"] != 200:
            return Verdict("refuted", "A", "no", ev)
        return Verdict("proven", "A", "yes", ev)
```

Register it in `REGISTRY`. Every oracle gets replay, evidence, ledger promotion and the model's
discovery through `hx oracle list` for free.

## Coverage boundary

This matrix describes harness predicates, not universal model ability. Model discovery is measured separately.

| status | classes | evidence and limits |
|---|---|---|
| Grade-A predicates with controls | Path, REST-body and GraphQL object authorization, OOB SSRF, OOB command injection/XXE, stored and authenticated private-DOM XSS, second-origin browser CORS/CSRF, positive-only single-redemption race proofs, attributable state changes, boolean SQLi, traversal, SSTI, redirect, CORS, host-header injection, cache poisoning, JWT `alg:none` | Vulnerable/patched twins and decoys or gates in `hx bench`; no claim beyond the tested predicate. Browser proofs require runtime-only markers, independent identity controls and recorded cross-origin requests. Race proofs require joint dispatch, exact distinct persisted tokens and a sequential control; negative race runs stay inconclusive. |
| Environment-limited | Browser proofs without Chrome/Chromium/Edge; HTTPS `browser.identity`; optional mitmproxy HTTPS evidence on this Windows host | A compatible browser is required. HTTPS CONNECT records no HTTP method/Origin, so `browser.identity` is `inconclusive`, never guessed. The optional mitm backend still has HAR-shutdown and Schannel-revocation failures here. |
| Signal only | Generic `http.diff` differentials; OOB injection without its control | Grade B leaves a claim `observed` until independent corroboration. |
| Defensive only | `detection.replay` | Grades supplied rules against recorded telemetry; it does not discover detections or query a live SIEM. |
| Unsupported | Black-box race absence/refutation, race classes beyond the measured one-redemption predicate, DNS exfiltration, AD/cloud/K8s, memory corruption, general crypto flaws, GraphQL aliases/batching/cost analysis | No sound finite black-box acceptance predicate or no measured acceptance evidence yet. |

## Honest limits

- The scope check is a **pre-flight regex plus an allow-listing proxy**, not a jail. Real isolation
  needs a container or network namespace; run the agent in one, and treat `hx` as the policy layer.
- Browser proofs need Chrome, Chromium or Edge; without one they cap at *inconclusive*. Each launch uses
  a fresh profile and the scope proxy, but still passes `--no-sandbox`; real isolation remains the
  operator's container/network boundary. HTTPS CONNECT hides method, path and Origin, so
  `browser.identity` cannot prove cross-origin requests there. The second-origin attack page must be
  tester-controlled, and runtime markers are accepted only when absent from the recorded HTTP source.
- `oob.inject` proves an HTTP canary interaction, not DNS exfiltration. Its inert control carries a bare
  canary URL so URL-detonating intermediaries fail closed. The default loopback listener requires a
  same-host target; off-host silence is `unprovable`, not a refutation. Its command lab emulates the
  requested `curl` substitution with stdlib HTTP and never spawns a shell; real-shell coverage is a
  property of the target, not something that lab measurement claims to prove. Custom XXE payloads are
  limited to one referenced internal `SYSTEM` entity; external DTDs and parameter entities are unsupported.
- `race.limit` is positive-only for a fixed one-redemption invariant, not a load test or every race
  class. Proven requires joint dispatch, exact 200/200 responses, both distinct fresh tokens persisted,
  and a sequential 200/409 control. It never emits `refuted`: sequential and invariant-held runs are
  inconclusive because finite black-box runs cannot prove race absence. Client clocks do not decide the
  verdict. All six requests share one User-Agent; `mode_param` is opt-in and part of the tested configuration.
- `detection.replay` validates rules against recorded telemetry and replays metrics from those inputs.
  It does not query a live SIEM.
- Body-mode IDOR requires an owner identity and a precise `nonce_path`. Finding keys derive from the
  endpoint and full nonce parent path, not agent wording. Truncated, aliased, or batched responses are
  `unprovable`; narrow the query so every nonce control remains inline and reviewable.
- No AD/cloud/K8s oracles yet — the acceptance predicates are written, the collectors are not.
- The model never grades itself: `decide()` is deterministic, and a verdict is only ever attached
  by the ledger, never by prose.

## Run log

| bundle | model | steps | result |
|---|---|---|---|
| `docs/runs/2026-12-14-deepseek-v41-flash/` | DeepSeek V4.1 Flash (Mistral) | 24 | 1 finding (SSRF A) |
| `docs/runs/2026-12-14-surface-run/` | same | 27 | 6 proofs / 3 classes (SSRF, stored XSS, IDOR), replayed offline |

## Next capability tranches

Body/GraphQL authorization, OOB command injection/XXE, authenticated browser XSS/CORS/CSRF, and the
single-redemption race predicate now have measured vulnerable/patched evidence and controls. Next:

1. Improve model conversion on the classes it still misses at 12 steps (2/8 in the latest authorized
   DeepInfra baseline); per-branch pivoting changes only if they beat that baseline in a paired run.
   Any further paid model run requires fresh provider authorization.

Every tranche lands with its acceptance predicate, patched twin and decoy or gate in the same change.
Race tooling beyond that measurement, worker fan-out, RAG, extra crawl engines and new report formats
remain deferred until a paired measurement justifies them.

## What is deliberately absent

Vector retrieval, agent frameworks, dashboards, hundreds of tool wrappers, plan mode, "autonomous
kill chain" claims, and any feature that cannot name the failure it prevents.

## Tests

```sh
python3 -m unittest discover -s tests -p test_core.py -v     # 146 tests; shell/proxy/browser cases are environment-dependent
```
