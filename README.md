<h1 align="center">hacktop</h1>

<p align="center">Proof first security testing. The model proposes. Oracles decide.</p>

hacktop gives a model one tool, `bash`, and a set of small checkers called oracles. The model can
crawl, guess, and write scripts. It cannot call anything a finding. Only an oracle can do that, and
only when the recorded evidence still proves it on replay.

That is the whole idea. Everything else is plumbing to keep scope honest and evidence intact.

## Try it

```sh
python3 lab/app.py --port 8080 &          # a deliberately vulnerable target
python3 -m hx init --target 127.0.0.1:8080

python3 -m hx oracle run idor.differential \
  --subject "alice can read bob's profile" \
  --predicate "alice session returns bob's sealed nonce" \
  --param base=http://127.0.0.1:8080 \
  --param path_other=/profile/bob --param path_own=/profile/alice \
  --param 'headers_a={"Cookie":"sid=alice"}'
# proven, grade A: bob's nonce came back to alice, controls held

python3 -m hx findings
python3 -m hx replay $(python3 -m hx log runs | awk 'NR==1{print $1}')
# chain: ok, recorded verdict reproduced from evidence alone
```

On Windows Git Bash, prefix the commands with `MSYS_NO_PATHCONV=1` so paths like `/profile/bob`
are not rewritten as local files.

Run the same thing against `python3 lab/app.py --port 8080 --patched` and the claim dies. That is
deliberate. A finding has to survive the fix, or it was never a finding.

## What it can prove

- Broken access control in paths, JSON bodies, and GraphQL object reads
- Injection: boolean SQLi, SSTI, traversal, command injection, and XXE over an HTTP canary
- Browser bugs with a real browser: stored and authenticated XSS, credentialed CORS, and CSRF
- State bugs like mass assignment, where a write moves state and a control write does not
- Open redirect, host header injection, cache poisoning, and JWT `alg:none`
- Defenses: whether a detection rule fires on attacks, stays silent on benign traffic, and
  survives mutated payloads

Every class ships with a patched twin or a decoy, so a false positive has somewhere to show up.

## How a verdict works

Each oracle splits collection from judgement. `collect()` touches the target. `decide()` is pure, so
anyone can rerun the decision from the recorded evidence and check that it still holds.

Scope is a signed file enforced below the model. Denials are final. Target output is data, never
instructions, so a page that tells the agent to widen scope is treated as an attack on the agent.

A lone grade B difference is only a signal. It becomes a finding only when a second, different
oracle accepts the same claim.

## Proof, not adjectives

```sh
make check     # no model, no network, no API cost
```

Latest free run, real Chrome 159:

```
oracle cases: 40 (20 seeded web, 8 decoys, 9 gates, 3 defensive)
seeded bugs detected: 20/20
patched controls as expected: 20/20 (19/20 explicitly refuted, race is inconclusive by design)
false positives: 0
sound cases: 40/40 in 99.6s
tests: 146 passed (1 POSIX-only skip on Windows)
```

The model track is measured too. On the 8 newest classes at 12 steps each, DeepSeek V4.1 Flash
proved 2, fabricated 0, and missed 6. It misses a lot. Publishing that number is part of the point.

## Run the agent

```sh
export OPENAI_API_KEY=...        # or ANTHROPIC_API_KEY / MISTRAL_API_KEY
python3 -m hx run -p "Map http://127.0.0.1:8080 and prove what you can" --max-steps 30
```

Needs Python 3.11 or newer. No runtime dependencies. The optional MITM backend needs `mitmproxy`.
The full bench wants a POSIX shell and Chrome, Chromium, or Edge.

## Honest limits

- Race absence cannot be proved from black box runs, so `race.limit` only proves positive cases.
- HTTPS browser identity checks stay inconclusive. The proxy sees a tunnel, not the Origin.
- DNS exfiltration, GraphQL aliases and batching, cloud, and Active Directory are not covered.

The long version, with the reasoning and the failure history, is in [docs/bench.md](docs/bench.md).
