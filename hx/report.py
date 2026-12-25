"""Report from the evidence bundle: Markdown for humans, SARIF for machines.

Everything here is derived, never asserted: a finding appears because a verdict was accepted, and
every finding points at the artifact that proves it. CREST's "defensible penetration test" asks for
reproducible findings plus a confidence statement where verification is incomplete - the grade and
the `unprovable` bucket are exactly that statement, so they are printed rather than implied.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone

from . import cvss
from .util import read_jsonl

WSTG_HINTS = {
    "idor": "WSTG-ATHZ-04",
    "ssrf": "WSTG-INPV-19",
    "xss": "WSTG-INPV-01/02",
    "detection": "DET-001",
    "http": "WSTG-INFO-06",
    "oob_cmd": "WSTG-INPV-12",
    "oob_xxe": "WSTG-INPV-07",
    "browser_cors": "WSTG-CLNT-07",
    "browser_csrf": "WSTG-SESS-05",
    "authxss": "WSTG-INPV-02",
    "traversal": "WSTG-ATHZ-01",
    "sqli": "WSTG-INPV-05",
    "ssti": "WSTG-INPV-18",
    "redirect": "WSTG-CLNT-04",
    "host": "WSTG-INPV-17",
    "jwt": "WSTG-SESS-10",
    "race": "WSTG-BUSL-05",
}

CVSS_NOTE = "Base score from demonstrated impact only; temporal and environmental metrics are not assessed."

FINDING_CVSS = {
    "idor": {
        "4.0": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        "3.1": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "rationale": "Cross-identity read of a sealed nonce/private object is demonstrated. Confidentiality high; no write or availability impact assumed.",
    },
    "ssrf": {
        "4.0": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:L/SI:N/SA:N",
        "3.1": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N",
        "rationale": "Target-side fetch of an internal canary is demonstrated. Only limited subsequent-system confidentiality is assumed; data exfiltration is not assumed.",
    },
    "oob_cmd": {
        "4.0": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "3.1": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rationale": "Command execution is demonstrated by a fresh canary callback. High confidentiality, integrity and availability are the standard impact of arbitrary command execution.",
    },
    "oob_xxe": {
        "4.0": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:L/SI:N/SA:N",
        "3.1": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N",
        "rationale": "External entity resolution is demonstrated by a canary fetch. Only limited subsequent-system confidentiality is assumed; file disclosure is not assumed.",
    },
    "xss": {
        "4.0": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
        "3.1": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "rationale": "Script execution in a browser is demonstrated. Limited session confidentiality/integrity is assumed; availability impact is not assumed.",
    },
    "authxss": {
        "4.0": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
        "3.1": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
        "rationale": "Script execution in an authenticated private DOM is demonstrated. Requires a low-privileged authoring account; limited session impact assumed.",
    },
    "browser_cors": {
        "4.0": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        "3.1": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N",
        "rationale": "Credentialed cross-origin read of private data is demonstrated in a browser. Confidentiality high; no write or availability impact assumed.",
    },
    "cors": {
        "4.0": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        "3.1": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N",
        "rationale": "Two distinct origins received exact ACAO reflection with credentials and a protected marker. Confidentiality high for credentialed cross-origin reads; no write or availability impact assumed.",
    },
    "browser_csrf": {
        "4.0": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N",
        "3.1": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
        "rationale": "Authenticated cross-origin state change is demonstrated. Integrity high for the changed field; no confidentiality or availability impact assumed.",
    },
    "race": {
        "4.0": "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N",
        "3.1": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
        "rationale": "Double redemption of a one-use resource is demonstrated. Attack complexity high and business-logic integrity limited; no confidentiality or availability impact assumed.",
    },
    "redirect": {
        "4.0": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N",
        "3.1": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "rationale": "Attacker-controlled redirect destination is demonstrated. Limited integrity impact; no direct data impact assumed.",
    },
    "host": {
        "4.0": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
        "3.1": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "rationale": "Attacker Host controls a token-bearing reset link. Limited confidentiality/integrity; token capture requires victim interaction and is not assumed.",
    },
    "traversal": {
        "4.0": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        "3.1": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "rationale": "Outside-root file read is demonstrated with a sealed marker. Confidentiality high; no write or availability impact assumed.",
    },
    "sqli": {
        "4.0": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
        "3.1": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "rationale": "Boolean predicate inference is demonstrated. Confidentiality limited because bulk extraction is not demonstrated.",
    },
    "ssti": {
        "4.0": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
        "3.1": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "rationale": "Server-side template expression evaluation is demonstrated. Limited confidentiality/integrity; RCE and availability impact are not assumed.",
    },
    "cache": {
        "4.0": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:L/SA:N",
        "3.1": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N",
        "rationale": "Poisoned cached response is served to subsequent clients. Subsequent-system integrity limited; no confidentiality or availability impact assumed.",
    },
    "jwt": {
        "4.0": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        "3.1": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "rationale": "Unsigned alg=none JWT reached the protected endpoint and returned the sealed marker. Confidentiality high for protected data; no write or availability impact demonstrated.",
    },
    "state": {
        "4.0": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N",
        "3.1": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
        "rationale": "A smuggled field changed protected server-side state while the same write without it did not. Integrity high for the changed field; confidentiality and availability are not assumed.",
    },
}


def standard_for(profile: str, key: str) -> str:
    if profile in WSTG_HINTS:
        return WSTG_HINTS[profile]
    return WSTG_HINTS.get(key.split("|")[0], "n/a")


def finding_profile(claim: dict) -> str:
    verdict = claim.get("verdicts", [{}])[-1] if claim.get("verdicts") else {}
    key = verdict.get("finding_key") or ""
    cls = key.split("|")[0] if key else ""
    if cls == "oob":
        return "oob_xxe" if key.endswith("#xxe") else "oob_cmd"
    if cls == "browser":
        return "browser_csrf" if key.endswith("#csrf") else "browser_cors"
    if cls == "xss":
        ev = verdict.get("evidence") or {}
        return "authxss" if ev.get("login_url") else "xss"
    if cls in FINDING_CVSS:
        return cls
    oracle = verdict.get("oracle", "")
    return {
        "idor.differential": "idor", "ssrf.oob": "ssrf", "oob.inject": "oob_cmd",
        "xss.execute": "xss", "browser.identity": "browser_cors",
        "race.limit": "race", "state.delta": "state",
    }.get(oracle, "generic")


def cvss_for_claim(claim: dict, version: str = "4.0") -> dict:
    version = cvss.normalize_version(version)
    profile = finding_profile(claim)
    mapping = FINDING_CVSS.get(profile)
    if not mapping:
        return {
            "version": version, "vector": "", "score": None, "severity": "Not scored",
            "profile": profile,
            "rationale": "No CVSS mapping for this finding class; not scored rather than guessed.",
        }
    result = cvss.score(mapping[version])
    return {
        "version": version, "vector": result["vector"], "score": result["score"],
        "severity": result["severity"], "profile": profile, "rationale": mapping["rationale"],
    }


def _clean(value, limit: int = 220) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    return text if len(text) <= limit else text[: max(0, limit - 3)] + "..."


def _request_text(res, body_limit: int = 180) -> str:
    if not isinstance(res, dict):
        return ""
    lines = [f"{res.get('method', 'GET')} {res.get('url', '')}".strip()]
    for key, value in sorted((res.get("request_headers") or {}).items()):
        lines.append(f"{key}: {_clean(value, 140)}")
    status = res.get("status")
    if status is not None:
        lines.append(f"-> HTTP {status}")
    headers = res.get("headers") or {}
    for key in ("location", "access-control-allow-origin",
                "access-control-allow-credentials", "vary"):
        if headers.get(key):
            lines.append(f"{key.title()}: {_clean(headers[key], 180)}")
    body = res.get("body")
    if body:
        lines.append("Response: " + _clean(body, body_limit))
    return "\n".join(lines)


def _first(rows):
    return rows[0] if isinstance(rows, list) and rows else None


def poc_text(claim: dict) -> str:
    verdict = claim.get("verdicts", [{}])[-1] if claim.get("verdicts") else {}
    profile = finding_profile(claim)
    ev = verdict.get("evidence") or {}
    if not isinstance(ev, dict) or not ev:
        arts = verdict.get("artifacts") or []
        return ("Evidence artifacts: " + ", ".join(arts)) if arts else "No inline evidence recorded."
    parts: list[str] = []
    if profile == "idor":
        params = ev.get("params") or {}
        exchanges = ev.get("exchanges") or {}
        if params.get("body_other") is not None:
            parts.append("Attacker body: " + _clean(json.dumps(params["body_other"], sort_keys=True), 280))
        for label, key in (("Attacker identity on victim object", "a_other"),
                           ("Own-object control", "a_own"),
                           ("Missing-object control", "a_missing"),
                           ("Anonymous control", "a_anon"),
                           ("Owner control", "b_other")):
            if exchanges.get(key):
                parts.append(f"{label}:\n{_request_text(exchanges[key])}")
    elif profile in ("oob_cmd", "oob_xxe"):
        parts.append(f"Payload: {_clean(ev.get('payload'), 360)}")
        if ev.get("main"):
            parts.append("Request:\n" + _request_text(ev["main"]))
        if ev.get("control"):
            parts.append("Inert control:\n" + _request_text(ev["control"]))
        parts.append(f"Observed: {len(ev.get('hits') or [])} canary hit(s); "
                     f"control hits: {len(ev.get('control_hits') or [])}")
    elif profile == "ssrf":
        if ev.get("main"):
            parts.append("Request:\n" + _request_text(ev["main"]))
        if ev.get("control"):
            parts.append("Silent control:\n" + _request_text(ev["control"]))
        parts.append(f"Observed: {len(ev.get('hits') or [])} canary hit(s); "
                     f"control hits: {len(ev.get('control_hits') or [])}")
    elif profile in ("sqli", "traversal", "ssti", "redirect", "cors", "host", "cache", "jwt"):
        parts.append(f"Class: {ev.get('kind') or profile}")
        if ev.get("values"):
            parts.append("Inputs: " + _clean(json.dumps(ev["values"], sort_keys=True), 360))
        if _first(ev.get("test")):
            parts.append("Test arm:\n" + _request_text(_first(ev["test"])))
        if _first(ev.get("control")):
            parts.append("Control arm:\n" + _request_text(_first(ev["control"])))
        if _first(ev.get("baseline")):
            parts.append("Baseline arm:\n" + _request_text(_first(ev["baseline"])))
    elif profile in ("xss", "authxss"):
        parts.append(f"Payload: {_clean(ev.get('payload'), 260)}")
        if ev.get("submit"):
            parts.append("Submit:\n" + _request_text(ev["submit"]))
        if ev.get("page"):
            parts.append("Rendered page:\n" + _request_text(ev["page"]))
        if ev.get("dom"):
            parts.append(f"Runtime DOM: data-hx={ev.get('nonce')!r} set by script execution")
        if ev.get("login_url"):
            parts.append("Login URL: " + _clean(ev["login_url"], 240))
        if ev.get("anonymous_page"):
            parts.append("Anonymous control:\n" + _request_text(ev["anonymous_page"]))
    elif profile in ("browser_cors", "browser_csrf"):
        kind = ev.get("kind") or ("csrf" if profile == "browser_csrf" else "cors")
        parts.append(f"Kind: {kind}")
        for label, key in (("Target", "target_url"), ("Login URL", "login_url"),
                           ("Attack page", "attack_url")):
            if ev.get(key):
                parts.append(f"{label}: {_clean(ev[key], 260)}")
        if kind == "cors":
            parts.append(f"Runtime DOM: data-hx-result={ev.get('nonce')!r}; "
                         f"identity marker={ev.get('identity_marker')!r}")
            if ev.get("authenticated_http"):
                parts.append("Authenticated read:\n" + _request_text(ev["authenticated_http"]))
        else:
            before = _clean((ev.get("authenticated_http") or {}).get("body"), 180)
            after = _clean((ev.get("after") or {}).get("body"), 180)
            parts.append(f"State field: {ev.get('value_path')}; before: {before}; after: {after}")
            if ev.get("after"):
                parts.append("Post-write read:\n" + _request_text(ev["after"]))
        if ev.get("control_attack_http"):
            parts.append("Anonymous control page:\n" + _request_text(ev["control_attack_http"]))
    elif profile == "state":
        arm_a, arm_c = ev.get("a") or {}, ev.get("c") or {}
        parts.append(f"Smuggled field: {ev.get('field')}")
        if ev.get("body") is not None:
            parts.append("Attack body: " + _clean(json.dumps(ev["body"], sort_keys=True), 280))
        if arm_a.get("act"):
            parts.append("Attack write:\n" + _request_text(arm_a["act"]))
            parts.append(f"Read before: {_clean(json.dumps(arm_a.get('before')), 100)}; "
                         f"after: {_clean(json.dumps(arm_a.get('after')), 100)}")
        if arm_c.get("act"):
            parts.append("Control write (field omitted):\n" + _request_text(arm_c["act"]))
            parts.append(f"Control read before: {_clean(json.dumps(arm_c.get('before')), 100)}; "
                         f"after: {_clean(json.dumps(arm_c.get('after')), 100)}")
    elif profile == "race":
        attack, control = ev.get("attack") or {}, ev.get("control") or {}
        parts.append(f"Mode: {ev.get('mode')} (mode_param={ev.get('mode_param')})")
        for label, arm in (("Concurrent attack", attack), ("Sequential control", control)):
            if not arm:
                continue
            statuses = [r.get("status") for r in (arm.get("responses") or [])]
            parts.append(f"{label}: POST {arm.get('url')} x2 tokens={arm.get('tokens')} -> HTTP {statuses}")
            if arm.get("after"):
                parts.append("Read-back:\n" + _request_text(arm["after"]))
    else:
        parts.append("Evidence: " + _clean(json.dumps(ev, sort_keys=True), 700))
    text = "\n\n".join(parts) if parts else "See evidence artifacts."
    if len(text) > 1800:
        text = text[:1760] + "\n... [truncated; see evidence artifacts for the full trace]"
    return text


def _representative(claims: list[dict]) -> dict:
    return next(
        (c for c in claims if c.get("verdicts") and c["verdicts"][-1].get("grade") == "A"),
        claims[0],
    )


def _finding_lines(claims: list[dict], key: str, cvss_version: str, heading: str = "###") -> list[str]:
    representative = _representative(claims)
    last = representative["verdicts"][-1] if representative.get("verdicts") else {}
    oracles = sorted({v["oracle"] for c in claims for v in c.get("verdicts", [])})
    arts = sorted({a for c in claims for v in c.get("verdicts", []) for a in v.get("artifacts", [])})
    profile = finding_profile(representative)
    rating = cvss_for_claim(representative, cvss_version)
    lines = [
        f"{heading} {representative.get('subject', 'finding')}",
        "",
        f"- claim: `{representative.get('id', '?')}`",
        f"- key: `{key}`",
        f"- verdict: **{last.get('status', '?')}/{last.get('grade', '?')}** via `{', '.join(oracles)}`",
        f"- standard: {standard_for(profile, key)}",
        f"- why it counts: {last.get('reason', '')}",
        f"- evidence: {', '.join(f'`{a}`' for a in arts) or 'see bundle'}",
        f"- corroborating claims: {len(claims)}",
    ]
    if rating["score"] is None:
        lines.append(f"- CVSS {rating['version']}: not scored ({rating['rationale']})")
    else:
        lines.append(
            f"- CVSS {rating['version']}: **{rating['score']} {rating['severity']}** "
            f"(`{rating['vector']}`)"
        )
        lines.append(f"  - rationale: {rating['rationale']}")
        lines.append(f"  - {CVSS_NOTE}")
    lines += ["", "#### PoC (text)", "", "```text", poc_text(representative), "```", ""]
    return lines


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
    engagement = {}
    scope_path = os.path.join(root, "scope.json")
    if os.path.exists(scope_path):
        with open(scope_path) as f:
            engagement = json.load(f).get("engagement", {})
    return {
        "engagement": engagement,
        "run": run,
        "evidence": _evidence(events, run or ""),
        "groups": groups,
        "refuted": [c for c in claims if c["status"] == "refuted"],
        "unprovable": [c for c in claims if c["status"] == "unprovable"],
        "open": [c for c in claims if c["status"] in ("hypothesis", "observed")],
    }


def markdown(bundle: dict, cvss_version: str = "4.0") -> str:
    cvss_version = cvss.normalize_version(cvss_version)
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
        f"- CVSS: {cvss_version} base scores. {CVSS_NOTE}",
        "",
        "## Proven",
        "",
    ]
    if not bundle["groups"]:
        lines.append("_none_")
    for key, claims in bundle["groups"].items():
        lines += _finding_lines(claims, key, cvss_version)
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
        f"CVSS: {cvss_version} base score from demonstrated impact only; no temporal or environmental",
        "metrics were assumed.",
    ]
    return "\n".join(lines) + "\n"


def acp_report(root: str, run: str | None = None, cvss_version: str = "4.0") -> str:
    """Compact end-of-thread report: proven findings for this run, each with PoC and CVSS."""
    cvss_version = cvss.normalize_version(cvss_version)
    bundle = collect(root, run)
    groups = bundle["groups"]
    if run:
        def in_run(claim: dict) -> bool:
            return claim.get("run") == run or any(
                v.get("run") == run for v in claim.get("verdicts", [])
            )

        groups = {
            key: [c for c in claims if in_run(c)]
            for key, claims in groups.items()
        }
        groups = {key: claims for key, claims in groups.items() if claims}
    lines = [f"## Proven findings (CVSS {cvss_version})", ""]
    if not groups:
        lines.append("No proven findings in this run.")
    else:
        lines.append(f"{len(groups)} distinct finding(s). {CVSS_NOTE}")
        lines.append("")
        lines.append("| Score | Severity | Finding |")
        lines.append("|---|---|---|")
        for key, claims in groups.items():
            rep = _representative(claims)
            rating = cvss_for_claim(rep, cvss_version)
            score = "n/a" if rating["score"] is None else f"{rating['score']:.1f}"
            subject = str(rep.get("subject", "finding")).replace("|", "\\|")
            lines.append(f"| {score} | {rating['severity']} | {subject} |")
        lines.append("")
        for key, claims in groups.items():
            lines += _finding_lines(claims, key, cvss_version, heading="###")
    if run:
        lines += ["", f"Evidence replay: `hx replay {run}`"]
    return "\n".join(lines).strip() + "\n"


def sarif(bundle: dict, cvss_version: str = "4.0") -> dict:
    cvss_version = cvss.normalize_version(cvss_version)
    results = []
    for key, claims in bundle["groups"].items():
        representative = next(
            (c for c in claims if c.get("verdicts") and c["verdicts"][-1].get("grade") == "A"),
            claims[0],
        )
        last = representative["verdicts"][-1]
        profile = finding_profile(representative)
        rating = cvss_for_claim(representative, cvss_version)
        parts = key.split("|")
        cls, where = parts[0], "".join(parts[1:])   # "host:port" + "/path" reads as a location
        results.append(
            {
                "ruleId": f"hx/{cls}",
                "level": "error" if last["grade"] == "A" else "warning",
                "message": {"text": f"{representative['subject']} — {last['reason']}"},
                "partialFingerprints": {"hx/v1": key},
                "properties": {
                    "grade": last["grade"],
                    "status": last["status"],
                    "oracles": sorted({v["oracle"] for c in claims for v in c["verdicts"]}),
                    "corroboratingClaims": len(claims),
                    "run": bundle["run"],
                    "standard": standard_for(profile, key),
                    "cvssVersion": cvss_version,
                    "cvssVector": rating.get("vector", ""),
                    "cvssScore": rating.get("score"),
                    "cvssSeverity": rating.get("severity", ""),
                    "cvssRationale": rating.get("rationale", ""),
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


def write(root: str, outdir: str = "report", run: str | None = None, cvss_version: str = "4.0") -> dict:
    cvss_version = cvss.normalize_version(cvss_version)
    bundle = collect(root, run)
    os.makedirs(outdir, exist_ok=True)
    md_path = os.path.join(outdir, "findings.md")
    sarif_path = os.path.join(outdir, "findings.sarif")
    with open(md_path, "w") as f:
        f.write(markdown(bundle, cvss_version))
    with open(sarif_path, "w") as f:
        json.dump(sarif(bundle, cvss_version), f, indent=2)
    return {"markdown": md_path, "sarif": sarif_path, "findings": len(bundle["groups"]),
            "cvss": cvss_version}
