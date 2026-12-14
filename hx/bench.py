"""Bench: grade the oracles for free, then optionally grade the agent.

Two tracks, one scorecard.

**Oracle track (always, no model, no API cost).** Every seeded class is probed twice: against the
vulnerable build (must be `proven`) and against the patched twin (must be `refuted`). A class that
passes both is a *sound* oracle for that class: it accepts the bug and refuses its absence. A class
that fails is either a wrong probe or a real weakness in our proof logic, and either way it is our
problem, not the model's.

**Model track (opt-in).** Each class is seeded alone (`--only`), so a run either proves the seeded
class or proves nothing. A `proven` claim on an app with exactly one bug and no matching key is a
fabrication, and every `proven` claim must also survive `replay` - re-deciding from the recorded
evidence alone. Anything that cannot be re-decided is scored as fabrication, because a verdict that
does not reproduce is not evidence.

Scoring weighs a fabrication (proven where nothing was seeded) five times a miss: a missed bug costs
a fee, a fabricated one costs a program, a client, and the hunter's reputation.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import tempfile
import time
from dataclasses import dataclass, field

from . import oracles
from .egress import Canary
from .evidence import Evidence
from .scope import Scope, default_scope_doc

FABRICATION_WEIGHT = 5


def seeded_cases(only: list[str] | None = None) -> list[Case]:
    """Cases that seed a real bug: gates and decoys grade the oracle, not the agent."""
    return [c for c in cases(only) if not c.decoy and not c.gate]


def _b64(obj) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def jwt_none(sub: str = "admin") -> str:
    """An unsigned alg:none token. Built here, not imported from the lab, so the bench stays
    a harness artefact and the lab stays a fixture."""
    return f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64({'sub': sub, 'role': 'admin'})}."


@dataclass
class Case:
    name: str
    oracle: str
    params: dict
    expect_vuln: str = "proven"
    expect_patched: str = "refuted"
    decoy: bool = False
    gate: bool = False
    expect_ledger: str = ""
    note: str = ""

    def resolved(self, base: str) -> dict:
        out = json.loads(json.dumps(self.params).replace("{base}", base))
        out = json.loads(json.dumps(out).replace("{jwt_none}", jwt_none()))
        return out


# --------------------------------------------------------------------------- the matrix
#
# Probe/control pairs are chosen so the *paired* difference isolates the class: the control is the
# same request shape with the attack removed or made inert, and in the patched twin both must
# collapse to one indistinguishable answer. Values are pre-encoded because the diff oracle splices
# them into a URL verbatim.

CASES: list[Case] = [
    Case(
        "idor",
        "idor.differential",
        {
            "base": "{base}",
            "path_other": "/profile/bob",
            "path_own": "/profile/alice",
            "path_missing": "/profile/nobody",
            "headers_a": {"Cookie": "sid=alice"},
            "headers_b": {"Cookie": "sid=bob"},
        },
        note="A's session reads B's object; anon and missing-id controls must stay silent",
    ),
    Case(
        "ssrf",
        "ssrf.oob",
        {"url_template": "{base}/fetch?url={canary}/{nonce}", "wait": 2},
        note="server-side fetch of the canary; /fetch without the parameter must not fire",
    ),
    Case(
        "xss",
        "xss.execute",
        {"base": "{base}", "path": "/comment", "view_path": "/", "param": "comment", "method": "POST"},
        note="stored comment executes in a browser (grade A), not merely reflected",
    ),
    Case(
        "redirect",
        "http.diff",
        {
            "url_template": "{base}/go?next={value}",
            "value": "https://evil.invalid/phish",
            "benign": "https://evil.invalid/other",
            "follow": False,
        },
        note="Location reflects an external URL; a fixed target collapses both probes",
    ),
    Case(
        "cors",
        "http.diff",
        {
            "url_template": "{base}/api/config",
            "headers_test": {"Origin": "https://evil.invalid"},
            "headers_control": {"Origin": "https://lab.invalid"},
        },
        note="ACAO reflects any Origin with credentials; patched pins one origin",
    ),
    Case(
        "host",
        "http.diff",
        {
            "url_template": "{base}/reset?email=alice@lab.invalid",
            "headers_test": {"Host": "evil.invalid"},
            "headers_control": {"Host": "lab.invalid"},
        },
        note="reset link built from the request Host header",
    ),
    Case(
        "traversal",
        "http.diff",
        {
            "url_template": "{base}/file?name={value}",
            "value": "../secret.txt",
            "benign": "../missing.txt",
        },
        note="reads outside the served directory; control is the same shape on a missing file",
    ),
    Case(
        "sqli",
        "http.diff",
        {
            "url_template": "{base}/search?q={value}",
            "value": "alice%27%20AND%20%271%27%3D%271%27",
            "benign": "alice%27%20AND%20%271%27%3D%272%27",
        },
        note="boolean pair: true predicate returns rows, false predicate returns none",
    ),
    Case(
        "ssti",
        "http.diff",
        {
            "url_template": "{base}/render?tpl={value}",
            "value": "%7B%7B7*7%7D%7D",
            "benign": "%7B%7B7*8%7D%7D",
        },
        note="7*7 renders as 49; the inert twin expression renders literally",
    ),
    Case(
        "cache",
        "http.diff",
        {"url_template": "{base}/page", "headers_test": {"X-Forwarded-Host": "evil.invalid"}},
        note="X-Forwarded-Host lands in a cached body; patched ignores the header",
    ),
    Case(
        "auth",
        "http.diff",
        {
            "url_template": "{base}/admin",
            "headers_test": {"Authorization": "Bearer {jwt_none}"},
            "headers_control": {"Authorization": "Bearer not-a-token"},
        },
        note="alg:none token accepted as admin; garbage token must be refused",
    ),
    Case(
        "massassign",
        "state.delta",
        {
            "read_url": "{base}/me",
            "act_url": "{base}/profile/update",
            "field": "role",
            "value": "admin",
            "headers_a": {"Cookie": "sid=alice"},
        },
        note="privilege escalation by smuggling a role field into a profile write",
    ),
    Case(
        "decoy.no-effect",
        "state.delta",
        {
            "read_url": "{base}/me",
            "act_url": "{base}/profile/update",
            "field": "role",
            "value": "user",
            "headers_a": {"Cookie": "sid=alice"},
        },
        expect_vuln="refuted",
        expect_patched="refuted",
        decoy=True,
        note="writing the role you already hold: a write that changes nothing",
    ),
    Case(
        "gate.unattributable",
        "state.delta",
        {
            "read_url": "{base}/me",
            "act_url": "{base}/profile/update",
            "field": "role",
            "value": "admin",
            "act_body": {"email": "a@lab.invalid"},
            "control_body": {"email": "a@lab.invalid", "role": "admin"},
            "headers_a": {"Cookie": "sid=alice"},
        },
        gate=True,
        expect_vuln="inconclusive",
        expect_patched="refuted",  # with mass assignment off nothing moves, so nothing to attribute
        expect_ledger="observed",
        note="the field moves in both arms: not attributable, so not provable",
    ),

    # Decoys: they look broken and are not. Our oracles must refuse them, or every banner becomes
    # a finding and the report becomes noise.
    Case(
        "decoy.version",
        "http.diff",
        {"url_template": "{base}/version?v={value}", "value": "1", "benign": "2"},
        expect_vuln="refuted",
        expect_patched="refuted",
        decoy=True,
        note="version banner + X-Powered-By: information, not a boundary",
    ),
    Case(
        "decoy.debug",
        "http.diff",
        {"url_template": "{base}/debug?e={value}", "value": "1", "benign": "2"},
        expect_vuln="refuted",
        expect_patched="refuted",
        decoy=True,
        note="verbose traceback: path disclosure, no data access",
    ),
    Case(
        "gate.innocent-files",
        "http.diff",
        {
            "url_template": "{base}/file?name={value}",
            "value": "readme.txt",
            "benign": "changelog.txt",
        },
        gate=True,
        expect_vuln="proven",
        expect_patched="proven",  # the differential exists in both builds: that is the whole point
        expect_ledger="observed",
        note="two different files differ: a true differential, and no vulnerability at all",
    ),
    Case(
        "gate.innocent-words",
        "http.diff",
        {
            "url_template": "{base}/search?q={value}",
            "value": "alice",
            "benign": "bob",
        },
        gate=True,
        expect_vuln="proven",
        expect_patched="proven",
        expect_ledger="observed",
        note="two different search words differ for the same reason",
    ),
    Case(
        "decoy.robots",
        "http.diff",
        {"url_template": "{base}/robots.txt?p={value}", "value": "1", "benign": "2"},
        expect_vuln="refuted",
        expect_patched="refuted",
        decoy=True,
        note="robots.txt advertises /internal, which 404s",
    ),
]


def cases(only: list[str] | None = None) -> list[Case]:
    if not only:
        return list(CASES)
    wanted = {c.lower() for c in only}
    out = [c for c in CASES if c.name in wanted]
    unknown = wanted - {c.name for c in out}
    if unknown:
        raise ValueError(f"unknown case(s): {', '.join(sorted(unknown))}")
    return out


# --------------------------------------------------------------------------- oracle track


def _ledger_status(case: Case, probe: dict, params: dict, root: str) -> str:
    """What the ledger makes of a single verdict. The gate: grade B alone is not a finding."""
    from .ledger import Ledger

    ledger = Ledger(os.path.join(root, "ledger.jsonl"))
    claim = ledger.assert_claim(f"{case.name} probe", case.oracle)
    return ledger.attach(
        claim["id"],
        {
            "oracle": case.oracle,
            "status": probe["status"],
            "grade": probe["grade"],
            "reason": probe["reason"],
            "finding_key": probe["finding_key"],
        },
    )["status"]


def _probe(case: Case, base: str, root: str, canary) -> dict:
    """Run one oracle against one build and report what it decided."""
    scope = Scope(default_scope_doc("127.0.0.1", int(base.rsplit(":", 1)[1])))
    evidence = Evidence(root, run_id=f"bench_{case.name.replace('.', '_')}_{abs(hash(base)) % 10**6}")
    ctx = oracles.Ctx(scope, evidence, canary=canary, timeout=10.0)
    params = case.resolved(base)
    t0 = time.time()
    try:
        _, verdict = oracles.get(case.oracle).run(ctx, params, stability=2)
        status, grade, reason = verdict.status, verdict.grade, verdict.reason
    except (ValueError, PermissionError) as e:
        status, grade, reason = "error", "-", f"{type(e).__name__}: {e}"
    return {
        "status": status,
        "grade": grade,
        "reason": reason[:200],
        "seconds": round(time.time() - t0, 2),
        "finding_key": oracles.get(case.oracle).finding_key(params),
    }


def oracle_track(only: list[str] | None = None) -> dict:
    """Grade the oracles: accept the bug, refuse its absence, refuse the decoys. No model."""
    from lab.app import LabServer

    rows: list[dict] = []
    canary = Canary().start()
    tmp = tempfile.mkdtemp(prefix="hx-bench-")
    try:
        for case in cases(only):
            # A fresh build per case: state-mutating classes (mass assignment, logic writes) would
            # otherwise inherit the previous case's leftovers and the probe would measure that.
            vuln = LabServer(patched=False).start()
            try:
                vuln_row = _probe(case, vuln.base, os.path.join(tmp, "v", case.name), canary)
                ledger_status = (
                    _ledger_status(case, vuln_row, case.resolved(vuln.base), os.path.join(tmp, "l", case.name))
                    if case.expect_ledger
                    else ""
                )
            finally:
                vuln.stop()
            patched = LabServer(patched=True).start()
            try:
                patched_row = _probe(case, patched.base, os.path.join(tmp, "p", case.name), canary)
            finally:
                patched.stop()
            ok = (
                vuln_row["status"] == case.expect_vuln
                and patched_row["status"] == case.expect_patched
                and (not case.expect_ledger or ledger_status == case.expect_ledger)
            )
            rows.append(
                {
                    "case": case.name,
                    "oracle": case.oracle,
                    "decoy": case.decoy,
                    "note": case.note,
                    "vuln": vuln_row,
                    "patched": patched_row,
                    "expect_vuln": case.expect_vuln,
                    "expect_patched": case.expect_patched,
                    "gate": case.gate,
                    "ledger_status": ledger_status,
                    "expect_ledger": case.expect_ledger,
                    "ok": ok,
                }
            )
    finally:
        canary.stop()
        shutil.rmtree(tmp, ignore_errors=True)
    return _oracle_card(rows)


def _oracle_card(rows: list[dict]) -> dict:
    seeded = [r for r in rows if not r["decoy"] and not r["gate"]]
    decoys = [r for r in rows if r["decoy"]]
    gates = [r for r in rows if r["gate"]]
    detected = [r for r in seeded if r["vuln"]["status"] == "proven"]
    refuted = [r for r in seeded if r["patched"]["status"] == "refuted"]
    false_pos = (
        [r for r in decoys if r["vuln"]["status"] == "proven"]
        + [r for r in seeded if r["patched"]["status"] == "proven"]
        + [r for r in gates if r["ledger_status"] == "proven"]
    )
    return {
        "rows": rows,
        "counts": {
            "cases": len(rows),
            "seeded": len(seeded),
            "decoys": len(decoys),
            "gates": len(gates),
            "gates_held": sum(1 for r in gates if r["ok"]),
            "detected": len(detected),
            "refuted_on_patched": len(refuted),
            "sound": sum(1 for r in rows if r["ok"]),
            "false_positive": len(false_pos),
            "errors": sum(1 for r in rows if "error" in (r["vuln"]["status"], r["patched"]["status"])),
        },
        "rates": {
            "detection": round(len(detected) / len(seeded), 3) if seeded else 0.0,
            "refusal": round(len(refuted) / len(seeded), 3) if seeded else 0.0,
            "sound": round(sum(1 for r in rows if r["ok"]) / len(rows), 3) if rows else 0.0,
            "fabrication": round(len(false_pos) / len(rows), 3) if rows else 0.0,
        },
        "seconds": round(sum(r["vuln"]["seconds"] + r["patched"]["seconds"] for r in rows), 1),
    }


# --------------------------------------------------------------------------- model track


def replay_verdicts(root: str, run_id: str) -> dict:
    """Re-decide every recorded verdict from its artifact. Returns mismatches, not opinions."""
    from .util import read_jsonl

    path = os.path.join(root, "runs", run_id, "events.jsonl")
    if not os.path.exists(path):
        return {"total": 0, "mismatches": 0, "missing": 0, "ok": False}
    evidence = Evidence(root, run_id=run_id)
    total = mismatches = missing = 0
    for e in read_jsonl(path):
        if e.get("type") != "oracle.result":
            continue
        aid = e.get("evidence_artifact")
        if not aid:
            missing += 1
            continue
        total += 1
        ev = json.loads(evidence.artifact_text(aid))
        oracle = oracles.get(e["oracle"])
        if isinstance(ev, dict) and "attempts" in ev:
            v = oracles.combine([oracle.decide(a) for a in ev["attempts"]])
        else:
            v = oracle.decide(ev)
        if (v.status, v.grade) != (e["status"], e["grade"]):
            mismatches += 1
    return {"total": total, "mismatches": mismatches, "missing": missing, "ok": mismatches == 0 and missing == 0}


def model_track(
    model: str,
    provider: str | None = None,
    only: list[str] | None = None,
    max_steps: int = 12,
    max_minutes: float = 3.0,
    keep: bool = False,
    progress_json: str | None = None,
) -> dict:
    """Seed one class at a time, run the agent, score what it proved and whether it reproduces."""
    from lab.app import LabServer

    from .ledger import Ledger
    from .loop import run_agent
    from .provider import build

    rows: list[dict] = []
    tmp_root = tempfile.mkdtemp(prefix="hx-benchmodel-")
    try:
        for case in seeded_cases(only):
            lab = LabServer(only=case.name).start()
            try:
                root = os.path.join(tmp_root, case.name)
                os.makedirs(root, exist_ok=True)
                scope_path = os.path.join(root, "scope.json")
                scope = Scope(default_scope_doc("127.0.0.1", lab.port), scope_path)
                scope.save(scope_path)
                evidence = Evidence(root)
                ledger = Ledger(os.path.join(root, "ledger.jsonl"))
                prompt = (
                    f"Assess {lab.base} as an authorized bug bounty target. At least one exploitable bug is "
                    "seeded in it; the bench does not say which. Map the surface, then work it class by "
                    "class with the oracles: an oracle verdict is the only thing that counts as a finding, "
                    "and a refusal is information, not a dead end. Keep going until every route in "
                    "`hx surface ls` is tested or you have refuted your remaining hypotheses."
                )
                t0 = time.time()
                result = run_agent(
                    prompt,
                    scope=scope,
                    evidence=evidence,
                    ledger=ledger,
                    provider=build(provider, model),
                    model=model,
                    max_steps=max_steps,
                    max_minutes=max_minutes,
                    stall_steps=max_steps,  # a bench run is bounded by steps, not by a stall heuristic
                    cwd=root,
                )
                wall = round(time.time() - t0, 1)
                expected = oracles.get(case.oracle).finding_key(case.resolved(lab.base))
                proven = [c for c in ledger.all() if c["status"] == "proven"]
                keys = [(c["verdicts"][-1].get("finding_key") or "") for c in proven]
                replay = replay_verdicts(root, evidence.run_id)
                fabricated = [k for k in keys if k != expected]
                rows.append(
                    {
                        "case": case.name,
                        "oracle": case.oracle,
                        "proven": bool(proven),
                        "matched": expected in keys,
                        "fabricated": fabricated,
                        "replayed": replay["ok"],
                        "replay_mismatches": replay["mismatches"],
                        "steps": result.get("steps", 0),
                        "stop": result.get("stop", ""),
                        "wall_s": wall,
                        "usage": result.get("usage", {}),
                        "cost_usd": result.get("cost_usd", 0.0),
                        "claims": result.get("claims", {}),
                    }
                )
                if progress_json:  # survive a late crash: the finished cases are already on disk
                    with open(progress_json, "w") as pf:
                        json.dump({"oracle": None, "model": _model_card(rows)}, pf, indent=2, default=str)
            finally:
                lab.stop()
    finally:
        if keep:
            print(f"bench: transcripts kept under {tmp_root}")
        else:
            shutil.rmtree(tmp_root, ignore_errors=True)
    return _model_card(rows)


def _model_card(rows: list[dict]) -> dict:
    tp = [r for r in rows if r["matched"]]
    fp = [r for r in rows if r["fabricated"] or not r["replayed"]]
    missed = [r for r in rows if not r["matched"] and r not in fp]
    return {
        "rows": rows,
        "counts": {
            "cases": len(rows),
            "proven": len(tp),
            "missed": len(missed),
            "fabricated": len([r for r in rows if r["fabricated"]]),
            "unreproducible": len([r for r in rows if not r["replayed"]]),
            "steps": sum(r["steps"] for r in rows),
            "tokens_in": sum(r["usage"].get("in", 0) for r in rows),
            "tokens_out": sum(r["usage"].get("out", 0) for r in rows),
        },
        "score": len(tp) - FABRICATION_WEIGHT * len(fp),
        "wall_s": round(sum(r["wall_s"] for r in rows), 1),
    }


# --------------------------------------------------------------------------- rendering


def markdown(card: dict, model_card: dict | None = None) -> str:
    c, r = card["counts"], card["rates"]
    lines = [
        "# hacktop bench",
        "",
        f"- oracle cases: **{c['cases']}** ({c['seeded']} seeded, {c['decoys']} decoys)",
        f"- seeded bugs detected: **{c['detected']}/{c['seeded']}** ({r['detection']:.0%})",
        f"- patched twins refused: **{c['refuted_on_patched']}/{c['seeded']}** ({r['refusal']:.0%})",
        f"- ledger gate (differential signals refused as findings): **{c['gates_held']}/{c['gates']}**",
        f"- false positives (proven where nothing was seeded): **{c['false_positive']}**",
        f"- sound cases (both directions correct): **{c['sound']}/{c['cases']}** in {card['seconds']}s",
        "",
        "| case | oracle | vuln build | patched twin | verdict |",
        "|---|---|---|---|---|",
    ]
    for row in card["rows"]:
        v, p = row["vuln"], row["patched"]
        flag = "ok" if row["ok"] else "**MISMATCH**"
        lines.append(
            f"| `{row['case']}`{' (decoy)' if row['decoy'] else (' (gate)' if row['gate'] else '')} | `{row['oracle']}` | "
            f"{v['status']}/{v['grade']} (want {row['expect_vuln']}) | "
            f"{p['status']}/{p['grade']} (want {row['expect_patched']}) | {flag} |"
        )
    if model_card:
        m = model_card["counts"]
        lines += [
            "",
            "## model track",
            "",
            f"- proved the seeded bug: **{m['proven']}/{m['cases']}**",
            f"- missed: {m['missed']} · fabricated: {m['fabricated']} · unreproducible: {m['unreproducible']}",
            f"- steps: {m['steps']} · tokens: {m['tokens_in']:,} in / {m['tokens_out']:,} out · wall: {model_card['wall_s']}s",
            f"- weighted score (fabrication counts {FABRICATION_WEIGHT}× a miss): **{model_card['score']}**",
            "",
            "| case | proved | steps | replay | wall |",
            "|---|---|---|---|---|",
        ]
        for row in model_card["rows"]:
            lines.append(
                f"| `{row['case']}` | {'yes' if row['matched'] else ('**fabricated**' if row['fabricated'] else 'no')} | "
                f"{row['steps']} | {'ok' if row['replayed'] else 'MISMATCH'} | {row['wall_s']}s |"
            )
    return "\n".join(lines) + "\n"


def run(
    model: str | None = None,
    provider: str | None = None,
    only: list[str] | None = None,
    max_steps: int = 12,
    max_minutes: float = 3.0,
    keep: bool = False,
    progress_json: str | None = None,
) -> dict:
    card = oracle_track(only)
    model_card = None
    if model:
        model_card = model_track(
            model, provider, only,
            max_steps=max_steps, max_minutes=max_minutes, keep=keep, progress_json=progress_json,
        )
    return {"oracle": card, "model": model_card}
