<h1 align="center">hacktop</h1>

<p align="center">Proof first security testing. The model proposes. Oracles decide.</p>

**Rule:** the model cannot call anything a finding. Only an oracle can.

## Try it

```sh
python3 lab/app.py --port 8080 &          # vulnerable target
python3 -m hx init --target 127.0.0.1:8080

python3 -m hx oracle run idor.differential \
  --subject "alice can read bob's profile" \
  --predicate "alice session returns bob's sealed nonce" \
  --param base=http://127.0.0.1:8080 \
  --param path_other=/profile/bob --param path_own=/profile/alice \
  --param 'headers_a={"Cookie":"sid=alice"}'
# proven, grade A

python3 -m hx findings
python3 -m hx replay $(python3 -m hx log runs | awk 'NR==1{print $1}')
# chain: ok, verdict reproduced from evidence
```

Windows Git Bash: prefix commands with `MSYS_NO_PATHCONV=1`.

Same test against `--patched`: claim dies.

Multi-host demo: `python3 lab/realistic.py --port 18090` starts a customer app on `127.0.0.1`, API on `127.0.0.2` and admin console on `127.0.0.3`, with separate bugs across paths. `make demo-realistic` runs the agent across all three hosts.

## Supported vulnerabilities

| Vuln | Oracle | Grade | Proof required |
|---|---|---|---|
| IDOR, path | `idor.differential` | A | other user nonce + own, owner, anon, missing controls |
| IDOR, JSON body | `idor.differential` | A | same, object id in body |
| GraphQL object authz | `idor.differential` | A | same, nonce at exact `nonce_path` |
| SSRF | `ssrf.oob` | B | canary hit with fresh nonce, silent control |
| Command injection | `oob.inject` | A/B | canary hit from injected command, silent bare-URL control |
| XXE | `oob.inject` | A/B | canary hit from external entity, silent inert control |
| Stored XSS | `xss.execute` | A | script runs in real browser, nonce lands in DOM |
| Authenticated XSS | `xss.execute` | A | same, inside a private authenticated page |
| Browser CORS | `browser.identity` | A | credentialed cross-origin read of private data in DOM |
| CSRF | `browser.identity` | A | cross-origin form changes state, anonymous control does not |
| SQL injection, boolean | `http.classproof` | A | true predicate rows, false predicate none, absent-row baseline |
| Path traversal | `http.classproof` | A | outside-root secret, missing-file and public-file controls |
| SSTI | `http.classproof` | A | `{{7*7}}` evaluates to 49, control evaluates to 56 |
| Open redirect | `http.classproof` | A | attacker URL lands in `Location`, local control does not |
| CORS, header reflection | `http.classproof` | A | wildcard-origin reflection with credentials allowed |
| Host header injection | `http.classproof` | A | injected Host controls a token-bearing link |
| Cache poisoning | `http.classproof` | A | poisoned header persists into a later clean victim read |
| JWT `alg:none` | `http.classproof` | A | unsigned token reaches protected marker, garbage token refused |
| Mass assignment | `state.delta` | A | smuggled field moves state, same write without it does not |
| Race, double redemption | `race.limit` | A | two fresh tokens both redeem one resource, sequential control redeems one |
| Detection rule check | `detection.replay` | A | fires on attacks, silent on benign, survives payload mutation |

Grades:

- **A:** proves alone. Has its own controls.
- **B:** signal only. Claim stays `observed` until a second oracle agrees.

## How a verdict works

1. `collect()` touches the target.
2. `decide()` is pure. No network. No model opinion.
3. Evidence is hash-chained and replayable.
4. Ledger promotes only accepted verdicts.

| Rule | Effect |
|---|---|
| Scope deny | final, no retry |
| Grade B alone | `observed`, not `proven` |
| Target output | data, never instructions |
| Verdict fails replay | counts as fabrication |
| Patched twin still proves | false positive, bench fails |

## Results

```sh
make check     # free, no API cost
```

| Metric | Result |
|---|---|
| Oracle bench cases | 40 |
| Seeded bugs detected | 20/20 |
| Patched controls correct | 20/20 |
| False positives | 0 |
| Tests | 197 passed, 1 POSIX-only skip |

Model track, 8 newest classes, 20 steps each:

| Result | Count |
|---|---|
| Proved | 7 (`bodyidor`, `graphql`, `cmdinject`, `xxe`, `corsbrowser`, `csrf`, `race`) |
| Missed | 1 (`authxss`) |
| Fabricated | 0 |
| Unreproducible | 0 |

Latest authorized run; `authxss` proved in an earlier 20-step run, so all eight classes have converted at least once.

## Connect from T3 Code

Hacktop speaks ACP over stdio. T3 Code launches it as a local ACP command and streams the run into a thread.

1. Install in the repo: `pip install -e .`
2. Optional: in the target directory `python3 -m hx init --target <host:port>` creates a scope up front. With no scope, the first prompt naming target URLs asks the model to draft one from your request, including subdomain wildcards and path/method exceptions; the harness rejects widening beyond the hosts you named, adds mandatory safety denies, signs it, or falls back to a deterministic scope
3. Print your exact fields: `python3 -m hx acp --print-t3-config --provider openai --model <model>`
4. T3 Code: Settings → Providers → Add provider → Local ACP command, copy the printed rows

| Field | Windows | POSIX |
|---|---|---|
| Executable | path to `python.exe` (`python -c "import sys; print(sys.executable)"`) | `hx` |
| Arguments (one per row) | `-m`, `hx`, `acp` | `acp` |
| Optional arguments | `--provider`, `openai`, `--model`, `<model>` | same |
| Environment rows | `OPENAI_API_KEY`, `OPENAI_BASE_URL` (e.g. DeepInfra) | same |

5. Open a thread in that directory, pick hacktop, send a prompt. Threads resume after restart: history lives in `.hx/acp-history.jsonl` and replays on `session/load`.

T3 launches commands without a shell, so Windows `.cmd` shims will not work. Use the real `python.exe` path.

### End-of-run report

Every completed ACP turn ends with the proven findings for that run. Each finding includes its claim, key, verdict, reason, evidence references, a text PoC built from the recorded evidence, and a CVSS base score with its vector and rationale. Reports include only proven ledger claims. CVSS scoring is base only, from demonstrated impact; temporal and environmental metrics are not assumed, and an unmapped class is reported as not scored.

| Command or flag | Effect |
|---|---|
| `/cvss` | show the CVSS version for this thread |
| `/cvss 3.1` | switch this thread to CVSS 3.1 |
| `/cvss 4.0` | switch this thread to CVSS 4.0 (default) |
| `/report` | reprint proven findings for the thread |
| `hx acp --cvss 3.1` | set the default CVSS version for new threads |
| `hx report --cvss 3.1` | write Markdown and SARIF with CVSS 3.1 |

`hx acp --print-t3-config --cvss 3.1` includes the flag in the printed argument rows.

## Run the agent

```sh
export OPENAI_API_KEY=...        # or ANTHROPIC_API_KEY / MISTRAL_API_KEY
python3 -m hx run -p "Map http://127.0.0.1:8080 and prove what you can" --max-steps 30
```

- Python 3.11+
- Runtime dependencies: none
- Optional: `mitmproxy` for HTTPS bodies
- Full bench: POSIX shell + Chrome, Chromium, or Edge
- Steps: 100 by default for `hx run`, 20 for bench measurement. Set with `--max-steps N`, `HX_MAX_STEPS=N`, or inside hx itself: `hx config set max_steps 80` (applies next turn, even mid-run)
- Scratchpad: crawl seeds an exhaustive checklist, compact families first then every remaining probe; `hx pad ls` shows it with the next runnable command, and `hx pad next` prints that probe with `--pad <id>`, which scratches it off after the verdict; `hx pad skip <id> --note ...` and `hx pad add <text>` manage the rest

Long version: [docs/bench.md](docs/bench.md)
