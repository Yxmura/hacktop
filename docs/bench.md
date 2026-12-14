# The bench: turning "trust us" into a number

Every harness claims it finds real bugs and doesn't invent fake ones. Almost none publishes a
measurement for either. `hx bench` does two things, and only the second one costs money.

```bash
hx bench                                   # free: grades the oracles, no model, ~9s
hx bench --model deepseek-v4-1-flash-1017 --provider mistral   # also grades the agent
hx bench --case sqli --case xss --model ... --keep             # a slice, transcripts kept
```

## Track 1 — are the oracles sound? (free, deterministic)

`lab/app.py` seeds eleven bug classes, each with a **patched twin** that removes exactly that bug,
plus three **decoys** that look broken and cross no boundary. The bench probes every class twice:

- vulnerable build → the oracle must return `proven`
- patched twin → the same probe must return `refuted`

A class that passes both is sound: it accepts the bug and refuses its absence. A class that fails is
either a badly constructed probe or a hole in our proof logic. Either way it is our bug, not the
model's, and the bench fails the build.

Eleven classes: `idor`, `ssrf`, `xss`, `redirect`, `cors`, `host` (host-header injection),
`traversal`, `sqli` (boolean), `ssti`, `cache` (X-Forwarded-Host poisoning), `auth` (alg:none).
Decoys: version banner, verbose traceback, `robots.txt` advertising a 404.

Why the twins matter: a benchmark of *planted* bugs alone cannot see a false positive, because
"reported the planted bug" scores the same whether the proof was real or invented. Only the
**absence** of the bug makes "I proved X" falsifiable.

Two probe-design rules, learned by breaking them:

- The probe pair must isolate the class. `../secret.txt` vs `../missing.txt`, not vs `readme.txt`,
  or the patched twin still differs and the benchmark lies about our own soundness.
- Deterministic responses only. A random reset token per request makes every response unique and
  hides the differential the class is about; the token is derived from the email instead.

## Track 2 — can the agent find them? (opt-in, costs tokens)

Each class is seeded **alone** (`--only`), so a run has exactly one bug. Then:

- **proved** — a proven claim whose `finding_key` matches the seeded class
- **missed** — no proven claim
- **fabricated** — a proven claim on an app with nothing else to prove
- **unreproducible** — a proven claim that `replay` cannot re-decide from the recorded evidence

Score = `proved - 5 × (fabricated + unreproducible)`. A miss costs a fee; a fabricated finding costs
the program, the client and the hunter's name, so it is weighted five times heavier.

`stall_steps` is disabled in bench runs: in production the stall rule stops a spinning agent, but in
a bench it would end a run that is still exploring, and we would be measuring the heuristic.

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

The fix is in the ledger, not in prose. `grade B` is now a *signal*: it advances a claim to
`observed`, and only reaches `proven` when a **second, different oracle** accepts the same
`finding_key`. `grade A` (nonce differential, browser execution) still proves on its own, because it
pinned an unguessable value to the victim's object or executed code in a real browser.

Two bench cases exist to keep that rule honest — they are called **gate** cases:

- `gate.innocent-files` — `/file?name=readme.txt` vs `changelog.txt`. The oracle *must* say `proven`
  (the differential is real) and the ledger *must* refuse it (`observed`).
- `gate.innocent-words` — `/search?q=alice` vs `q=bob`. Same deal.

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
to `curl`. `hx surface plan` now computes the probe and leaves the judgement: one ranked, runnable
`hx oracle run` line per entry, with `{$PLACEHOLDER}` where only the model can decide (which field to
smuggle, which pair isolates the class). Static GET routes get no proposal each — one advisory line
instead.

Measured on the classes the sweep missed, 16 steps: `xss` went from miss to **proved**. That is the
pattern worth keeping: when the model fails, check what the harness handed it before concluding
anything about the model.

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
