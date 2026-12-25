"""hx CLI. The model drives everything through this, from bash."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys

from . import oracles
from .config import configured_steps, load as load_config, set_value, unset_value
from .egress import Canary, EgressProxy
from .evidence import Evidence, export_bundle, list_runs, run_dir, verify_chain
from .exec import install_shim
from .ledger import Ledger
from .loop import claims_table, run_agent
from .mitm import MitmProxy, available as mitm_available
from .provider import build
from .scope import Scope, ScopeError, default_scope_doc
from .surface import Surface
from .util import alg_none_jwt

EXIT = {"proven": 0, "refuted": 3, "unprovable": 4, "inconclusive": 5}


def _root(args) -> str:
    return getattr(args, "root", None) or os.environ.get("HX_ROOT") or ".hx"


def _max_steps(args, default: int) -> int:
    """Step cap resolution: --max-steps flag, then $HX_MAX_STEPS, then `hx config`, then default."""
    if getattr(args, "max_steps", None):
        return args.max_steps
    try:
        env = int(os.environ.get("HX_MAX_STEPS") or 0)
    except ValueError:
        env = 0
    if env:
        return env
    root = getattr(args, "root", None) or os.environ.get("HX_ROOT") or ".hx"
    return configured_steps(root) or default


def _scope(args) -> Scope:
    return Scope.load(os.path.join(_root(args), "scope.json"))


def _evidence(args, create: bool = True) -> Evidence:
    rid = os.environ.get("HX_RUN")
    if not rid and not create:
        runs = list_runs(_root(args))
        if not runs:
            raise SystemExit("no runs yet")
        rid = runs[0]["run"]
    return Evidence(_root(args), run_id=rid)


def _ledger(args) -> Ledger:
    return Ledger(os.path.join(_root(args), "ledger.jsonl"))


PLACEHOLDER = re.compile(r"\{\$[A-Za-z0-9_]+\}")


def _placeholders(value) -> set[str]:
    if isinstance(value, dict):
        out: set[str] = set()
        for item in value.values():
            out |= _placeholders(item)
        return out
    if isinstance(value, (list, tuple)):
        out = set()
        for item in value:
            out |= _placeholders(item)
        return out
    if isinstance(value, str):
        return set(PLACEHOLDER.findall(value))
    return set()


def _second_origins(scope) -> dict[tuple[str, int | None], str]:
    """Pick another signed target on the same port so CORS/CSRF attack URLs need no placeholder."""
    by_port: dict[int | None, list[tuple[str, str]]] = {}
    for target in scope.doc.get("targets") or []:
        port = target.get("port")
        scheme = "https" if port == 443 else "http"
        by_port.setdefault(port, []).append((target.get("host") or "", scheme))
    out: dict[tuple[str, int | None], str] = {}
    for port, rows in by_port.items():
        if len(rows) < 2:
            continue
        for host, scheme in rows:
            other = next((row for row in rows if row[0] != host), None)
            if not other:
                continue
            suffix = "" if port in (None, 80, 443) else f":{port}"
            out[(host, port)] = f"{other[1]}://{other[0]}{suffix}"
    return out


def _params(pairs: list[str] | None, json_file: str | None) -> dict:
    out: dict = {}
    for pair in pairs or []:
        key, _, value = pair.partition("=")
        if not key:
            continue
        try:
            out[key] = json.loads(value)
        except json.JSONDecodeError:
            out[key] = value
    if json_file and json_file not in ("/dev/null", "NUL", "nul"):
        with open(json_file) as f:
            loaded = json.load(f)
        if not isinstance(loaded, dict):
            raise ValueError("--json-file must contain one JSON object")
        out.update(loaded)
    return out


def cmd_init(args) -> int:
    root = _root(args)
    os.makedirs(root, exist_ok=True)
    install_shim(root)
    path = os.path.join(root, "scope.json")
    if os.path.exists(path) and not args.force:
        print(f"{path} exists; --force to replace")
    else:
        target = args.target or ["127.0.0.1:8080"]
        targets = []
        for t in target:
            host, _, port = t.partition(":")
            targets.append({"host": host, "port": int(port) if port else None, "paths": ["/*"], "methods": ["*"]})
        doc = default_scope_doc()
        doc["targets"] = targets
        scope = Scope(doc, path)
        scope.save(path)
        print(f"wrote {path} (signed)")
    print(f"add {os.path.abspath(os.path.join(root, 'bin'))} to PATH, or use `hx` (this binary)")
    return 0


def cmd_scope(args) -> int:
    try:
        scope = _scope(args)
    except ScopeError as e:
        print(f"SCOPE ERROR: {e}", file=sys.stderr)
        return 2
    print(json.dumps({"engagement": scope.engagement, "targets": scope.doc.get("targets"),
                      "deny": scope.doc.get("deny"), "identities": list(scope.identities),
                      "signature": "verified"}, indent=2))
    return 0


CLASSPROOF_REQUIRED = {
    "sqli": ("value", "benign", "baseline", "marker"),
    "traversal": ("value", "benign", "baseline", "marker"),
    "ssti": ("value", "benign", "expect", "benign_expect"),
    "redirect": ("value", "benign", "baseline"),
    "cors": ("marker", "headers_test", "headers_control"),
    "host": ("marker", "headers_test", "headers_control"),
    "cache": ("marker", "headers_test"),
    "jwt": ("marker", "headers_test", "headers_control"),
}
CLASSPROOF_DEFAULTS = {
    "sqli": {
        "value": "{$TRUE_PREDICATE}", "benign": "{$FALSE_PREDICATE}",
        "baseline": "{$ABSENT_ROW_PREDICATE}", "marker": "{$MARKER}",
    },
    "traversal": {
        "value": "../{$SECRET_FILE}", "benign": "../{$MISSING_FILE}",
        "baseline": "{$PUBLIC_FILE}", "marker": "{$MARKER}",
    },
    "ssti": {
        "value": "%7B%7B7*7%7D%7D", "benign": "%7B%7B7*8%7D%7D",
        "expect": "49", "benign_expect": "56",
    },
    "redirect": {"value": "https://hx.invalid/a", "benign": "/", "baseline": "https://hx.invalid/b"},
    "cors": {
        "marker": "{$MARKER}",
        "headers_test": {"Origin": "https://hx.invalid"},
        "headers_control": {"Origin": "https://other.invalid"},
    },
    "host": {
        "marker": "{$MARKER}",
        "headers_test": {"Host": "hx.invalid"},
        "headers_control": {"Host": "{$CONTROL_HOST}"},
    },
    "cache": {
        "marker": "hx.invalid",
        "headers_test": {"X-Forwarded-Host": "hx.invalid"},
        "headers_control": {},
    },
    "jwt": {
        "marker": "{$MARKER}", "expect_alg": "none",
        "headers_test": {"Authorization": "Bearer " + alg_none_jwt()},
        "headers_control": {"Authorization": "Bearer not-a-token"},
    },
}


def _param_skeleton(name: str, oracle, params: dict) -> str:
    parts = [f"hx oracle run {name}"]
    required = list(oracle.requires)
    defaults = {}
    if name == "http.classproof":
        cls = str(params.get("class") or "").lower()
        for key in CLASSPROOF_REQUIRED.get(cls, ()):
            if key not in required:
                required.append(key)
        defaults = CLASSPROOF_DEFAULTS.get(cls, {})

    def render(key: str, value) -> str:
        shown = json.dumps(value) if not isinstance(value, str) else value
        return f"--param {key}={shown}"

    for key in required:
        if key in params:
            parts.append(render(key, params[key]))
        elif key in defaults:
            parts.append(render(key, defaults[key]))
        else:
            placeholder = "{$" + key.upper() + "}"
            parts.append(f"--param {key}={placeholder}")
    for key, value in params.items():
        if key not in required:
            parts.append(render(key, value))
    out = " ".join(parts) + "   # fill placeholders; optional: " + ", ".join(oracle.optional)
    if name == "http.classproof":
        if not params.get("class"):
            out += "\n# class params: " + "; ".join(
                f"{cls} needs {','.join(keys)}" for cls, keys in CLASSPROOF_REQUIRED.items()
            )
        elif any("{$" in str(params.get(key, defaults.get(key, "")))
                 for key in CLASSPROOF_REQUIRED.get(str(params.get("class")).lower(), ())):
            out += "\n# defaults above are examples; fill every {$...} placeholder and run"
        if str(params.get("class") or "").lower() == "sqli":
            out += (
                "\n# example predicates: value=\"<row>' AND '1'='1'\" benign=\"<row>' AND '1'='2'\" "
                "baseline=\"<absent>' AND '1'='1'\" marker=<row>"
            )
    return out


def cmd_config(args) -> int:
    from .config import load as _load

    root = _root(args)
    if args.action == "show":
        print(json.dumps(_load(root), indent=2, sort_keys=True) or "{}")
        return 0
    if args.action == "unset":
        if args.key != "max_steps":
            print(f"unknown config key {args.key!r} (known: max_steps)", file=sys.stderr)
            return 2
        print(json.dumps(unset_value(root, "max_steps")))
        return 0
    if args.key != "max_steps":
        print(f"unknown config key {args.key!r} (known: max_steps)", file=sys.stderr)
        return 2
    try:
        value = int(args.value)
    except (TypeError, ValueError):
        print(f"max_steps must be an integer, got {args.value!r}", file=sys.stderr)
        return 2
    if not 1 <= value <= 100000:
        print("max_steps must be between 1 and 100000", file=sys.stderr)
        return 2
    print(json.dumps(set_value(root, "max_steps", value)))
    return 0


def cmd_oracle(args) -> int:
    if args.action == "list":
        print(json.dumps(oracles.catalogue(), indent=2))
        return 0
    if args.action == "show":
        try:
            oracle = oracles.get(args.name or "")
        except KeyError as e:
            print(e, file=sys.stderr)
            return 2
        entry = next(e for e in oracles.catalogue() if e["name"] == oracle.name)
        print(json.dumps(entry, indent=2))
        print(_param_skeleton(oracle.name, oracle, {}))
        return 0
    name = args.name
    try:
        oracle = oracles.get(name)
    except KeyError as e:
        print(e, file=sys.stderr)
        return 2
    try:
        params = _params(args.param, args.json_file)
    except (OSError, ValueError) as e:
        print(f"PARAM ERROR: bad --json-file {args.json_file!r}: {e}", file=sys.stderr)
        return 2
    unfilled = sorted(_placeholders(params))
    if unfilled:
        print(
            f"PARAM ERROR: unfilled placeholders {unfilled}; fill every {{$...}} before running\n"
            f"{_param_skeleton(name, oracle, params)}",
            file=sys.stderr,
        )
        return 2
    if getattr(args, "validate", False):
        missing = [k for k in oracle.requires if not params.get(k)]
        if missing:
            print(f"missing params {missing}\n{_param_skeleton(name, oracle, params)}", file=sys.stderr)
            return 2
        print("params ok (nothing executed; kind-specific checks still run at collect time)")
        return 0
    scope = _scope(args)
    evidence = _evidence(args)
    canary = None
    if name in ("ssrf.oob", "oob.inject") or args.canary:
        canary = Canary(port=args.canary_port).start()
    try:
        ctx = oracles.Ctx(scope, evidence, canary=canary, timeout=args.timeout)
        ev, verdict = oracle.run(ctx, params, stability=args.stability)
    except PermissionError as e:
        print(f"SCOPE DENIED: {e}", file=sys.stderr)
        return 6
    except ValueError as e:
        print(f"PARAM ERROR: {e}\n{_param_skeleton(name, oracle, params)}", file=sys.stderr)
        return 2
    finally:
        if canary:
            canary.stop()
    out = {"oracle": name, "run": evidence.run_id, **verdict.as_dict(), "params": params}
    print(json.dumps(out, indent=2, default=str))
    payload = {"oracle": name, **verdict.as_dict(), "run": evidence.run_id}
    if args.claim:
        claim = _ledger(args).attach(args.claim, payload)
        print(f"claim {claim['id']} -> {claim['status']}")
    if args.subject:
        ledger = _ledger(args)
        claim = ledger.assert_claim(args.subject, args.predicate or f"{name} verdict", run=evidence.run_id)
        claim = ledger.attach(claim["id"], payload)
        print(f"claim {claim['id']} -> {claim['status']}  ({args.subject})")
    if getattr(args, "pad", None):
        from .pad import Pad

        pad = Pad(os.path.join(_root(args), "pad.jsonl"))
        note = f"{verdict.status}/{verdict.grade}: {verdict.reason[:160]}"
        item = pad.update(args.pad, status="done", note=note)
        if item:
            print(f"pad {item['id']} -> done  ({verdict.status}/{verdict.grade})")
        else:
            print(f"pad {args.pad}: no such item", file=sys.stderr)
    return EXIT.get(verdict.status, 1)


def _surface(args) -> Surface:
    return Surface(os.path.join(_root(args), "surface.jsonl"))


def cmd_surface(args) -> int:
    surface = _surface(args)
    # argparse fills `url` first, so `hx surface claim <key>` arrives as url
    key = args.key or args.url or ""
    if args.action == "add":
        entry = surface.add(args.url, method=args.method, source="model", note=args.note or "",
                            identity=args.identity or "")
        print(json.dumps(entry.__dict__, indent=2) if entry else "could not add")
        return 0 if entry else 2
    if args.action == "crawl":
        try:
            scope = _scope(args)
            if args.url:
                result = surface.crawl(args.url, scope, depth=args.depth, limit=args.limit,
                                       identity=args.identity or "")
            else:
                bases = []
                for target in scope.targets:
                    if target.network or target.host in ("*", ""):
                        continue
                    port = target.port
                    scheme = "https" if port == 443 else "http"
                    suffix = "" if port in (None, 80, 443) else f":{port}"
                    bases.append(f"{scheme}://{target.host}{suffix}")
                if not bases:
                    print("no crawlable host targets in scope", file=sys.stderr)
                    return 2
                rows = []
                for base in dict.fromkeys(bases):
                    row = surface.crawl(base, scope, depth=args.depth, limit=args.limit,
                                        identity=args.identity or "")
                    row["base"] = base
                    rows.append(row)
                engines = sorted({part for row in rows for part in row["engine"].split("+") if part and part != "none"})
                result = {
                    "engine": "+".join(engines) or "none",
                    "seen": sum(row["seen"] for row in rows),
                    "new": sum(row["new"] for row in rows),
                    "forms": sum(row["forms"] for row in rows),
                    "out_of_scope": sum(row["out_of_scope"] for row in rows),
                    "identity": args.identity or "",
                    "targets": rows,
                }
        except ScopeError as e:
            print(f"IDENTITY ERROR: {e}", file=sys.stderr)
            return 2
        try:
            from .pad import Pad
            from .surface import plan as plan_probes

            identities = list((scope.doc.get("identities") or {}).keys())
            pad = Pad(os.path.join(_root(args), "pad.jsonl"))
            added, total = pad.seed(
                plan_probes(surface.all(), identities, _second_origins(scope)),
                compact=True, exhaustive=True,
            )
            result["scratchpad"] = f"{total} items ({added} new); run `hx pad next` and scratch items off"
        except Exception:  # noqa: BLE001 - a scratchpad failure must not hide the crawl result
            pass
        print(json.dumps(result, indent=2))
        return 0
    if args.action == "plan":
        from collections import Counter

        from .surface import compact_plan, plan, plan_commands

        rows = surface.all()
        if args.untested:
            rows = [e for e in rows if not e.tested]
        scope = _scope(args)
        identities = list((scope.doc.get("identities") or {}).keys())
        proposals = plan(rows, identities, _second_origins(scope))
        if getattr(args, "oracle", None):
            proposals = [p for p in proposals if p["oracle"] == args.oracle]
        counts = Counter(p["oracle"] for p in proposals if p["oracle"])
        summary = ", ".join(f"{name}={count}" for name, count in counts.most_common())
        print(f"# {len(rows)} entries, {len(identities)} identities; {len(proposals)} proposals: {summary or 'none'}")
        show = proposals
        compact = not getattr(args, "all", False) and not getattr(args, "oracle", None)
        if compact:
            show = compact_plan(proposals)
            print(f"# top {len(show)} probes (one per family); --oracle <name> or --all for the rest")
        print("# fill every {$PLACEHOLDER} and run")
        for line in plan_commands(show, short_subject=compact):
            print(line)
        return 0
    if args.action in ("ls", "writes"):
        rows = surface.all()
        if args.action == "writes" or args.writes:
            rows = [e for e in rows if e.method.upper() != "GET"]
        if args.untested:
            rows = [e for e in rows if not e.tested]
        for e in rows:
            flag = "tested" if e.tested else "UNTESTED"
            fields = f"  fields={','.join(e.params)}" if e.params else ""
            ids = f"  identities={','.join(e.identities)}" if e.identities else ""
            print(f"{e.method:6} {e.key:52} {flag:8} {e.source:11} {fields}{ids}")
        print(f"\n{len(rows)} entries")
        print("next: hx surface plan prints runnable probes; hx pad ls tracks open probes")
        return 0
    if args.action == "claim":
        if not surface.get(key):
            print("no such entry; run `hx surface ls`")
            return 2
        ok = surface.claim(key, ttl=args.ttl)
        print("claimed" if ok else "held by another worker (lease still live)")
        return 0 if ok else 1
    if args.action == "release":
        print("released" if surface.release(key) else "no such entry")
        return 0
    if args.action == "tested":
        print("marked" if surface.mark_tested(key) else "no such entry")
        return 0
    return 2


def cmd_claim(args) -> int:
    ledger = _ledger(args)
    if args.action == "add":
        claim = ledger.assert_claim(args.subject, args.predicate, by="agent", run=os.environ.get("HX_RUN"))
        print(json.dumps(claim, indent=2))
        return 0
    if args.action == "show":
        claim = ledger.get(args.id)
        if not claim:
            print("no such claim", file=sys.stderr)
            return 2
        print(json.dumps(claim, indent=2))
        return 0
    if args.action == "list":
        print(claims_table(ledger))
        return 0
    if args.action == "summary":
        print(json.dumps(ledger.summary(), indent=2))
        return 0
    return 2


def cmd_findings(args) -> int:
    ledger = _ledger(args)
    proven = [c for c in ledger.all() if c["status"] == "proven"]
    if args.raw:
        print(json.dumps(proven, indent=2))
        return 0 if proven else 1
    groups: dict[str, list[dict]] = {}
    for c in proven:
        last = c["verdicts"][-1] if c["verdicts"] else {}
        key = last.get("finding_key") or c["id"]
        groups.setdefault(key, []).append(c)
    for key, claims in groups.items():
        oracles_used = sorted({v["oracle"] for c in claims for v in c["verdicts"]})
        print(f"{key}")
        print(f"   claims={len(claims)}  oracles={','.join(oracles_used)}")
        print(f"   {claims[0]['subject'][:90]}")
    print(f"\n{len(groups)} distinct findings from {len(proven)} proven claims")
    return 0 if groups else 1


def cmd_log(args) -> int:
    if args.action == "verify":
        root = _root(args)
        run = args.run or os.environ.get("HX_RUN")
        path = os.path.join(run_dir(root, run), "events.jsonl") if run else None
        if not path or not os.path.exists(path):
            print("no such run", file=sys.stderr)
            return 2
        ok, msg = verify_chain(path)
        print(("OK " if ok else "FAILED ") + msg)
        return 0 if ok else 1
    if args.action == "runs":
        for r in list_runs(_root(args)):
            print(f"{r['run']}  events={r['events']:<5} ok={r['ok']}  {r['started']}  {r['end'] and r['end'].get('stop_reason')}")
        return 0
    return 2


def cmd_replay(args) -> int:
    """Decide again from the recorded evidence. No model, no network, no target."""
    from . import bench

    root = _root(args)
    path = os.path.join(run_dir(root, args.run), "events.jsonl")
    if not os.path.exists(path):
        print("no such run", file=sys.stderr)
        return 2
    ok, msg = verify_chain(path)
    print(f"chain: {'ok' if ok else 'BROKEN: ' + msg}")
    if not ok:
        return 1
    outcome = bench.replay_verdicts(root, args.run)
    print(f"{outcome['total']} verdicts replayed, {outcome['mismatches']} mismatch(es), {outcome['missing']} without evidence")
    if args.export:
        export_bundle(root, args.run, args.export)
        print(f"bundle exported to {args.export}")
    return 0 if outcome["ok"] else 1


def cmd_artifact(args) -> int:
    evidence = _evidence(args, create=False)
    if args.action == "ls":
        d = evidence.art_dir
        for name in sorted(os.listdir(d)):
            if name.endswith(".json"):
                continue
            meta_path = os.path.join(d, name + ".json")
            meta = {}
            if os.path.exists(meta_path):
                with open(meta_path) as f:
                    meta = json.load(f)
            print(f"{name}  {meta.get('kind', '?'):<24} {meta.get('bytes', '?')} bytes")
        return 0
    print(evidence.artifact_text(args.id))
    return 0


def cmd_canary(args) -> int:
    c = Canary(port=args.port).start()
    print(f"canary on {c.url()} — hit log prints here, ctrl-c to stop")
    try:
        seen = 0
        import time

        while True:
            time.sleep(0.5)
            while seen < len(c.hits):
                h = c.hits[seen]
                print(json.dumps({"path": h["path"], "method": h["method"], "ua": h["headers"].get("user-agent")}))
                seen += 1
    except KeyboardInterrupt:
        c.stop()
        return 0


def cmd_acp(args) -> int:
    from . import cvss
    from .acp import print_t3_config, serve

    try:
        cvss_version = cvss.normalize_version(args.cvss)
    except ValueError as e:
        print(f"acp: {e}", file=sys.stderr)
        return 2
    if getattr(args, "print_t3_config", False):
        print_t3_config(args.provider or "", args.model or "", cvss_version)
        return 0
    return serve(provider_name=args.provider, model=args.model or "",
                 max_steps=args.max_steps, max_minutes=args.max_minutes,
                 stall_steps=args.stall_steps, cvss_version=cvss_version)


def cmd_run(args) -> int:
    scope = _scope(args)
    evidence = _evidence(args)
    ledger = _ledger(args)
    provider = build(args.provider, args.model)
    canary = Canary().start() if args.canary else None
    proxy = EgressProxy(scope).start() if args.egress_proxy else None
    mitm = None
    env_extra: dict = {}
    if proxy:
        env_extra = {**proxy.env()}   # the shell must actually use the proxy we promised it
        print(f"egress proxy: {proxy.env()['HTTP_PROXY']} (scope-enforced)", file=sys.stderr)
    if args.mitm:
        if not mitm_available():
            print("mitmdump not found: install mitmproxy for HTTPS evidence", file=sys.stderr)
            return 2
        mitm = MitmProxy(scope, root=_root(args)).start()
        env_extra = {**mitm.env(), "SSL_CERT_FILE": os.path.join(_root(args), "mitm-conf", "mitmproxy-ca-cert.pem"),
                     "SSL_CERT_DIR": ""}
    try:
        result = run_agent(
            args.prompt,
            scope=scope,
            evidence=evidence,
            ledger=ledger,
            provider=provider,
            model=args.model or "",
            pack=args.pack,
            max_steps=_max_steps(args, 100),
            max_usd=args.max_usd,
            max_minutes=args.max_minutes,
            stall_steps=args.stall_steps,
            env_extra=env_extra,
            cwd=args.cwd,
            canary=canary,
            timeout=args.timeout,
            surface=_surface(args),
            on_step=(lambda step, resp: print(f"[{step}] {resp.text[:200]!r} calls={len(resp.tool_calls)}", file=sys.stderr)),
        )
    finally:
        if canary:
            canary.stop()
        if proxy:
            proxy.stop()
        if mitm:
            mitm.stop()
            print(f"HAR: {mitm.har_path}", file=sys.stderr)
    print(json.dumps(result, indent=2, default=str))
    return 0


def cmd_report(args) -> int:
    from . import report as report_mod

    try:
        out = report_mod.write(_root(args), args.out, args.run, cvss_version=args.cvss)
    except ValueError as e:
        print(f"report: {e}", file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2))
    return 0


def cmd_bundle(args) -> int:
    print(export_bundle(_root(args), args.run, args.dest))
    return 0


def cmd_recipe(args) -> int:
    from .recipes import render

    print(render(args.name))
    return 0


def cmd_pad(args) -> int:
    from .pad import Pad, render, render_next

    pad = Pad(os.path.join(_root(args), "pad.jsonl"))
    action = args.action or "ls"
    if action == "ls":
        print(render(pad.all()))
        return 0
    if action == "next":
        print(render_next(pad.next_open()))
        return 0
    if action == "seed":
        from .surface import plan

        scope = _scope(args)
        identities = list((scope.doc.get("identities") or {}).keys())
        added, total = pad.seed(
            plan(_surface(args).all(), identities, _second_origins(scope)),
            compact=True, exhaustive=args.all,
        )
        print(f"seeded {added} new item(s); {total} total")
        print(render(pad.all()))
        return 0
    if action == "add":
        text = " ".join([args.item or ""] + list(args.text or [])).strip()
        if not text:
            print("usage: hx pad add <text>", file=sys.stderr)
            return 2
        item = pad.add(text)
        print(f"{item['id']} open  {item['text']}")
        return 0
    item_id = args.item
    if not item_id:
        print(f"usage: hx pad {action} <id>", file=sys.stderr)
        return 2
    if action == "note":
        note = " ".join(args.text or []).strip()
        item = pad.update(item_id, note=note)
    else:
        status = {"done": "done", "skip": "skipped", "reopen": "open"}[action]
        item = pad.update(item_id, status=status, note=args.note or None)
    if not item:
        print(f"no such item {item_id!r}; run `hx pad ls`", file=sys.stderr)
        return 2
    note = f"  -- {item['note']}" if item.get("note") else ""
    print(f"{item['id']} {item['status']}  {item['text']}{note}")
    return 0


def cmd_bench(args) -> int:
    """Free by default: grades the oracles. `--model` adds the agent track, which costs tokens."""
    from . import bench

    try:
        result = bench.run(
            model=args.model,
            provider=args.provider,
            only=args.case,
            max_steps=_max_steps(args, 20),
            max_minutes=args.max_minutes,
            keep=args.keep,
            progress_json=args.json,
        )
    except ValueError as e:
        print(f"bench: {e}", file=sys.stderr)
        return 2
    card = result["oracle"]
    text = bench.markdown(card, result["model"])
    print(text)
    if args.json:
        with open(args.json, "w") as f:
            json.dump(result, f, indent=2, default=str)
    if args.markdown:
        with open(args.markdown, "w") as f:
            f.write(text)
    ok = card["rates"]["sound"] == 1.0 and card["counts"]["false_positive"] == 0
    if result["model"]:
        ok = ok and result["model"]["counts"]["fabricated"] == 0 and result["model"]["counts"]["unreproducible"] == 0
    return 0 if ok else 1


def cmd_doctor(args) -> int:
    root = _root(args)
    checks = []

    def check(name, ok, detail=""):
        checks.append((ok, name, detail))

    check("python", sys.version_info >= (3, 11), sys.version.split()[0])
    check("root dir", os.path.isdir(root), os.path.abspath(root))
    check("shim", os.path.exists(os.path.join(root, "bin", "hx")), "hx on PATH inside the loop")
    try:
        s = _scope(args)
        check("scope", True, f"signed, {len(s.targets)} target(s)")
    except ScopeError as e:
        check("scope", False, str(e))
    check("browser", bool(oracles.browser_executable()), "xss.execute falls back to markup grade B without it")
    from .acp import AcpServer  # noqa: F401 - import proves the ACP entry point loads

    cap = _max_steps(args, 100)
    check("acp", True, f"hx acp ready for T3 Code; step cap {cap} (flag > env > config > default)")
    check("provider", any(os.environ.get(k) for k in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "MISTRAL_API_KEY")),
          "a provider API key is set (name only, value never printed)")
    check("key", os.path.exists(os.path.join(root, "key")), "evidence signature key")
    check("proxy", True, "--egress-proxy for HTTP attribution; --mitm for HTTPS bodies + HAR")
    from .mitm import available as mitm_ok

    check("mitmproxy", bool(mitm_ok()), mitm_ok() or "pip install mitmproxy (optional: TLS evidence)")
    check("katana", bool(shutil.which("katana")), "optional crawl accelerator; stdlib spider always runs")
    for ok, name, detail in checks:
        print(f"{'ok  ' if ok else 'FAIL'}  {name:<10} {detail}")
    return 0 if all(c[0] for c in checks) else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hx", description="proof-first security harness")
    p.add_argument("--root", default=None)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="write a signed local scope")
    s.add_argument("--target", action="append")
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("config", help="persistent operator settings (max_steps)")
    s.add_argument("action", choices=["show", "set", "unset"])
    s.add_argument("key", nargs="?", help="max_steps")
    s.add_argument("value", nargs="?", help="integer 1..100000")
    s.set_defaults(func=cmd_config)

    s = sub.add_parser("scope", help="show the signed scope")
    s.add_argument("action", nargs="?", choices=["show"], default="show")
    s.set_defaults(func=cmd_scope)

    s = sub.add_parser("oracle", help="list or run oracles")
    s.add_argument("action", choices=["list", "show", "run"])
    s.add_argument("name", nargs="?")
    s.add_argument("--param", action="append")
    s.add_argument("--json-file")
    s.add_argument("--claim", help="attach the verdict to an existing claim")
    s.add_argument("--subject", help="assert and attach a claim in one step")
    s.add_argument("--predicate")
    s.add_argument("--canary", action="store_true")
    s.add_argument("--canary-port", type=int, default=0)
    s.add_argument("--timeout", type=float, default=10.0)
    s.add_argument("--validate", action="store_true", help="check required params and print a skeleton; executes nothing")
    s.add_argument("--stability", type=int, default=3, help="attempts required before believing a refutation")
    s.add_argument("--pad", help="scratchpad item id to mark done automatically after this verdict")
    s.set_defaults(func=cmd_oracle)

    s = sub.add_parser("surface", help="attack surface map")
    s.add_argument("action", choices=["add", "crawl", "ls", "writes", "plan", "claim", "release", "tested"])
    s.add_argument("url", nargs="?")
    s.add_argument("key", nargs="?")
    s.add_argument("--method", default="GET")
    s.add_argument("--note")
    s.add_argument("--identity", help="scope identity label used for crawl/add and recorded on entries")
    s.add_argument("--depth", type=int, default=2)
    s.add_argument("--limit", type=int, default=80)
    s.add_argument("--ttl", type=float, default=900.0)
    s.add_argument("--untested", action="store_true")
    s.add_argument("--oracle", help="with plan: only proposals for this oracle")
    s.add_argument("--all", action="store_true", help="with plan: print every proposal, not one per family")
    s.add_argument("--writes", action="store_true", help="only non-GET entries, with their fields")
    s.set_defaults(func=cmd_surface)

    s = sub.add_parser("pad", help="durable scratchpad checklist of probes to work through")
    s.add_argument("action", nargs="?", default="ls",
                   choices=["ls", "next", "seed", "add", "done", "skip", "reopen", "note"])
    s.add_argument("item", nargs="?")
    s.add_argument("text", nargs="*")
    s.add_argument("--note", default="")
    s.add_argument("--all", action="store_true", help="with seed: include every proposal, not one per family")
    s.set_defaults(func=cmd_pad)

    s = sub.add_parser("claim", help="claims ledger")
    s.add_argument("action", choices=["add", "list", "show", "summary"])
    s.add_argument("subject", nargs="?")
    s.add_argument("predicate", nargs="?")
    s.add_argument("--id")
    s.set_defaults(func=cmd_claim)

    s = sub.add_parser("findings", help="proven claims, grouped by finding")
    s.add_argument("--raw", action="store_true", help="one claim per line, ungrouped")
    s.set_defaults(func=cmd_findings)

    s = sub.add_parser("log", help="evidence log")
    s.add_argument("action", choices=["verify", "runs"])
    s.add_argument("--run")
    s.set_defaults(func=cmd_log)

    s = sub.add_parser("replay", help="re-decide a run from recorded evidence")
    s.add_argument("run")
    s.add_argument("--export")
    s.set_defaults(func=cmd_replay)

    s = sub.add_parser("artifact", help="artifact store")
    s.add_argument("action", choices=["ls", "cat"])
    s.add_argument("id", nargs="?")
    s.set_defaults(func=cmd_artifact)

    s = sub.add_parser("canary", help="run the out-of-band listener")
    s.add_argument("--port", type=int, default=0)
    s.set_defaults(func=cmd_canary)

    s = sub.add_parser("acp", help="serve as an ACP agent over stdio (for T3 Code and other ACP clients)")
    s.add_argument("--provider")
    s.add_argument("--model", default="")
    s.add_argument("--max-steps", type=int, default=None,
                   help="per-prompt step cap (default: $HX_MAX_STEPS, hx config, or 100)")
    s.add_argument("--max-minutes", type=float, default=30.0)
    s.add_argument("--stall-steps", type=int, default=None,
                   help="quiet steps before no_progress (default: same as the step cap; 0 disables)")
    s.add_argument("--cvss", default="4.0", help="CVSS base score version for end-of-thread reports: 4.0 (default) or 3.1")
    s.add_argument("--print-t3-config", action="store_true",
                   help="print the exact T3 Code Local ACP fields and exit")
    s.set_defaults(func=cmd_acp)

    s = sub.add_parser("run", help="run the agent")
    s.add_argument("-p", "--prompt", required=True)
    s.add_argument("--pack", default="offense", choices=["offense", "defense"])
    s.add_argument("--max-steps", type=int, default=None,
                   help="step cap (default: $HX_MAX_STEPS or 100)")
    s.add_argument("--max-minutes", type=float, default=30.0)
    s.add_argument("--stall-steps", type=int, default=10)
    s.add_argument("--max-usd", type=float, default=None)
    s.add_argument("--cwd", default=".")
    s.add_argument("--provider")
    s.add_argument("--model")
    s.add_argument("--timeout", type=float, default=120.0)
    s.add_argument("--canary", action="store_true")
    s.add_argument("--egress-proxy", action="store_true", help="stdlib allow-listing proxy (no TLS visibility)")
    s.add_argument("--mitm", action="store_true", help="mitmproxy: HTTPS evidence + HAR (needs mitmdump)")
    s.set_defaults(func=cmd_run)

    s = sub.add_parser("report", help="findings as Markdown + SARIF")
    s.add_argument("--out", default="report")
    s.add_argument("--run")
    s.add_argument("--cvss", default="4.0", help="CVSS base score version: 4.0 (default) or 3.1")
    s.set_defaults(func=cmd_report)

    s = sub.add_parser("bundle", help="export a verifiable evidence bundle")
    s.add_argument("run")
    s.add_argument("dest")
    s.set_defaults(func=cmd_bundle)

    s = sub.add_parser("recipe", help="probe pair for a bug class, on demand")
    s.add_argument("name", nargs="?", default="", help="filter, e.g. sqli / cors / state")
    s.set_defaults(func=cmd_recipe)

    s = sub.add_parser("bench", help="grade the oracles, and optionally the agent, on seeded classes")
    s.add_argument("--model", help="also run the agent per class (costs tokens)")
    s.add_argument("--provider")
    s.add_argument("--case", action="append", help="restrict to case name(s)")
    s.add_argument("--max-steps", type=int, default=None,
                   help="model-track step cap (default: $HX_MAX_STEPS or 20)")
    s.add_argument("--max-minutes", type=float, default=3.0)
    s.add_argument("--keep", action="store_true", help="keep per-case transcripts (model track)")
    s.add_argument("--json", help="write the scorecard JSON here")
    s.add_argument("--markdown", help="write the scorecard Markdown here")
    s.set_defaults(func=cmd_bench)

    s = sub.add_parser("doctor", help="environment checks")
    s.set_defaults(func=cmd_doctor)

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "oracle" and args.action == "run" and not args.name:
        print("usage: hx oracle run <name>", file=sys.stderr)
        return 2
    return args.func(args)
