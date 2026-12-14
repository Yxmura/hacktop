# hacktop

A proof-first harness for offensive and defensive security.

**One rule: nothing is a finding until an oracle accepts it.** The model gets a single tool
(`bash`) and is very good with it. The harness adds only what a model cannot do for itself —
enforce scope, verify a claim, and leave evidence that stands up to review.

```
model ──bash──> hx oracle run <name> ──> verdict (proven / refuted / unprovable)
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

Run the same against `python3 lab/app.py --port 8080 --patched` and every oracle refutes.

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
| surface | durable attack-surface map: crawl (katana + stdlib spider), identifier collapse, leases | `hx/surface.py` |
| loop | model, one tool, hard step/budget/no-progress stops, everything logged | `hx/loop.py` |

Oracles shipped: `idor.differential` (A), `ssrf.oob` (A/B), `xss.execute` (A, real browser),
`state.delta` (A, the general primitive for logic and mass-assignment bugs), `http.diff` (B),
`detection.replay` (A, defensive).

## Proof you can check

Every harness claims it finds real bugs and invents none. This one publishes the measurement.

```sh
make check     # 87 tests + the bench below, ~60s, no model, no network, no cost
```

`hx bench` seeds **twelve bug classes** in `lab/app.py`, each with a **patched twin** that removes
exactly that bug, four **decoys** that look broken and aren't, and three **gate** cases:

```
- oracle cases: 19 (12 seeded, 4 decoys, 3 gates)
- seeded bugs detected: 12/12 (100%)
- patched twins refused: 12/12 (100%)
- ledger gate (differential signals refused as findings): 3/3
- false positives (proven where nothing was seeded): 0
- sound cases: 19/19 in 9s
```

Two rules make that table mean something:

- **A finding must die when the bug is removed.** A benchmark of planted bugs alone cannot see a
  false positive, because "found the planted bug" scores the same whether the proof was real or
  invented. The patched twin makes every claim falsifiable.
- **A grade-B differential is a signal, not a finding.** `http.diff` can prove "the response depends
  on my input" — which two different files, two different search words and two different redirect
  targets all do. So a lone grade-B verdict advances a claim to `observed`; it reaches `proven` only
  when a second, different oracle accepts the same finding. Grade A (a sealed nonce from the
  victim's object, or code executed in a real browser) still proves on its own. The two gate cases
  exist to keep that rule honest: the oracle *must* say `proven` there and the ledger *must* refuse.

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

The classes it misses are the honest gap: a 16-step budget is enough for the grade-A oracles
(IDOR, SSRF, stored XSS) and not for most differential classes. Every run is reproducible with the
command in its header, and `hx bench --keep` retains the transcripts.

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

## Honest limits

- The scope check is a **pre-flight regex plus an allow-listing proxy**, not a jail. Real isolation
  needs a container or network namespace; run the agent in one, and treat `hx` as the policy layer.
- `xss.execute` needs `chromium` for grade A; without it the verdict caps at *inconclusive*, never
  "proven on reflection".
- `detection.replay` validates rule logic against labelled telemetry. It does not query a live SIEM.
- No AD/cloud/K8s oracles yet — the acceptance predicates are written, the collectors are not.
- The model never grades itself: `decide()` is deterministic, and a verdict is only ever attached
  by the ledger, never by prose.

## Run log

| bundle | model | steps | result |
|---|---|---|---|
| `docs/runs/2026-12-14-deepseek-v41-flash/` | DeepSeek V4.1 Flash (Mistral) | 24 | 1 finding (SSRF A) |
| `docs/runs/2026-12-14-surface-run/` | same | 27 | 6 proofs / 3 classes (SSRF, stored XSS, IDOR), replayed offline |

## Not built yet

From `docs/improvements-research.md` and `docs/gaps-research.md`, in priority order: stable refutations
(k=3, else `inconclusive`), mitmproxy swap for HTTPS evidence (replaces `hx/egress.py`), Camoufox behind
the browser seam, interactsh for non-HTTP OOB, SARIF/`hx report`, identity login recipes.
Worker fan-out is deferred until a paired comparison justifies it.

## What is deliberately absent

Vector retrieval, agent frameworks, dashboards, hundreds of tool wrappers, plan mode, "autonomous
kill chain" claims, and any feature that cannot name the failure it prevents.

## Tests

```sh
python3 -m unittest tests.test_core -v     # 55 tests; browser+mitm tests skip if unavailable
```
