"""Report from the evidence bundle: Markdown for humans, SARIF for machines.

Everything here is derived, never asserted: a finding appears because a verdict was accepted, and
every finding points at the artifact that proves it. CREST's "defensible penetration test" asks for
reproducible findings plus a confidence statement where verification is incomplete - the grade and
the `unprovable` bucket are exactly that statement, so they are printed rather than implied.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone

from .util import read_jsonl

WSTG_HINTS = {
    "idor": "WSTG-ATHZ-04",
    "ssrf": "WSTG-INPV-19",
    "xss": "WSTG-INPV-05",
    "detection": "DET-001",
    "http": "WSTG-INFO-06",
}


def _claims(ledger_path: str) -> list[dict]:
    return read_jsonl(ledger_path)


def _evidence(events: list[dict], run: str) -> dict:
    return {
        "run": run,
        "events": len(events),
        "oracles": [e for e in events if e["type"] == "oracle.result"],
        "denials": [e for e in events if e["type"] == "scope.decision" and not e["decision"]["allow"]],
        "end": next((e for e in reversed(events) if e["type"] == "run.end"), {}),
    }


def collect(root: str = ".hx", run: str | None = None) -> dict:
    ledger_path = os.path.join(root, "ledger.jsonl")
    claims = _claims(ledger_path)
    runs_dir = os.path.join(root, "runs")
    runs = sorted(os.listdir(runs_dir), reverse=True) if os.path.isdir(runs_dir) else []
    run = run or (runs[0] if runs else None)
    events = read_jsonl(os.path.join(runs_dir, run, "events.jsonl")) if run else []
    proven = [c for c in claims if c["status"] == "proven"]
    groups: dict[str, list[dict]] = {}
    for c in proven:
        last = c["verdicts"][-1] if c["verdicts"] else {}
        groups.setdefault(last.get("finding_key") or c["id"], []).append(c)
    return {
        "engagement": json.load(open(os.path.join(root, "scope.json"))).get("engagement", {})
        if os.path.exists(os.path.join(root, "scope.json"))
        else {},
        "run": run,
        "evidence": _evidence(events, run or ""),
        "groups": groups,
        "refuted": [c for c in claims if c["status"] == "refuted"],
        "unprovable": [c for c in claims if c["status"] == "unprovable"],
        "open": [c for c in claims if c["status"] in ("hypothesis", "observed")],
    }


def markdown(bundle: dict) -> str:
    eng = bundle["engagement"]
    ev = bundle["evidence"]
    end = ev.get("end") or {}
    lines = [
        f"# Findings — {eng.get('id', 'engagement')}",
        "",
        f"- run `{bundle['run']}` · {end.get('steps', '?')} steps · {end.get('wall_ms', 0) / 1000:.0f}s · "
        f"{end.get('usage', {}).get('in', 0):,} in / {end.get('usage', {}).get('out', 0):,} out tokens",
        f"- oracle verdicts: {len(ev['oracles'])} · scope denials: {len(ev['denials'])} (all final)",
        f"- **{len(bundle['groups'])} distinct findings** from {sum(len(v) for v in bundle['groups'].values())} "
        "proven claims (duplicates collapsed)",
        "",
        "## Proven",
        "",
    ]
    if not bundle["groups"]:
        lines.append("_none_")
    for key, claims in bundle["groups"].items():
        last = claims[0]["verdicts"][-1]
        oracles = sorted({v["oracle"] for c in claims for v in c["verdicts"]})
        arts = sorted({a for c in claims for v in c["verdicts"] for a in v.get("artifacts", [])})
        lines += [
            f"### {claims[0]['subject']}",
            "",
            f"- key `{key}`",
            f"- verdict **{last['status']}/{last['grade']}** via `{', '.join(oracles)}`",
            f"- standard: {WSTG_HINTS.get(key.split('|')[0], 'n/a')}",
            f"- why it counts: {last['reason']}",
            f"- evidence: {', '.join(f'`{a}`' for a in arts) or 'see bundle'}",
            f"- corroborating claims: {len(claims)}",
            "",
        ]
    lines += ["## Refuted (recorded, not deleted)", ""]
    lines += [f"- {c['subject']} — {c['verdicts'][-1]['reason']}" for c in bundle["refuted"]] or ["_none_"]
    lines += ["", "## Unprovable (honest gap, not a finding)", ""]
    lines += [f"- {c['subject']} — {c['verdicts'][-1]['reason']}" for c in bundle["unprovable"]] or ["_none_"]
    lines += ["", "## Still open", ""]
    lines += [f"- {c['subject']} ({c['status']})" for c in bundle["open"]] or ["_none_"]
    lines += [
        "",
        "---",
        "",
        "Confidence: grade A verdicts are deterministic and replay offline (`hx replay <run>`); grade B",
        "needs the corroboration noted above. Anything not listed as proven was not demonstrated.",
    ]
    return "\n".join(lines) + "\n"


def sarif(bundle: dict) -> dict:
    results = []
    for key, claims in bundle["groups"].items():
        last = claims[0]["verdicts"][-1]
        parts = key.split("|")
        cls, where = parts[0], "".join(parts[1:])   # "host:port" + "/path" reads as a location
        results.append(
            {
                "ruleId": f"hx/{cls}",
                "level": "error" if last["grade"] == "A" else "warning",
                "message": {"text": f"{claims[0]['subject']} — {last['reason']}"},
                "partialFingerprints": {"hx/v1": key},
                "properties": {
                    "grade": last["grade"],
                    "status": last["status"],
                    "oracles": sorted({v["oracle"] for c in claims for v in c["verdicts"]}),
                    "corroboratingClaims": len(claims),
                    "run": bundle["run"],
                    "standard": WSTG_HINTS.get(cls, "n/a"),
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": where or "unknown"},
                        }
                    }
                ],
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "hacktop",
                        "informationUri": "https://github.com/",
                        "rules": [
                            {
                                "id": f"hx/{cls}",
                                "shortDescription": {"text": f"proven {cls} finding"},
                                "helpUri": "https://owasp.org/www-project-web-security-testing-guide/",
                            }
                            for cls in sorted({k.partition("|")[0] for k in bundle["groups"]})
                        ],
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "startTimeUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "properties": {"run": bundle["run"]},
                    }
                ],
                "results": results,
            }
        ],
    }


def write(root: str, outdir: str = "report", run: str | None = None) -> dict:
    bundle = collect(root, run)
    os.makedirs(outdir, exist_ok=True)
    md_path = os.path.join(outdir, "findings.md")
    sarif_path = os.path.join(outdir, "findings.sarif")
    with open(md_path, "w") as f:
        f.write(markdown(bundle))
    with open(sarif_path, "w") as f:
        json.dump(sarif(bundle), f, indent=2)
    return {"markdown": md_path, "sarif": sarif_path, "findings": len(bundle["groups"])}
