"""Oracles: the only thing that can turn a hypothesis into a finding.

Design rule: collect() touches the world, decide() is a pure function of what was collected.
That single split gives us three things for one cost - deterministic verdicts, offline replay
(decide on the recorded evidence), and a testable acceptance predicate.

Grades: A deterministic, B strong with controls, C corroborating only.
Status: proven | refuted | unprovable | inconclusive.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field

from .util import rand_hex, read_jsonl, truncate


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
        raw = e.read()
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
        return self.scope.identity_headers(label) if label else {}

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

    def canary_hits(self, since: float | None = None) -> list[dict]:
        if not self.canary:
            return []
        return [h for h in self.canary.hits if since is None or h["ts"] >= since]

    def resolve_identity(self, p: dict, which: str) -> dict | None:
        """Accept either an identity label or literal headers, so tests stay trivial."""
        label = p.get(f"identity_{which}")
        if label:
            return self.ident(label)
        raw = p.get(f"headers_{which}")
        if not raw:
            return None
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
        url = p["url_template"].replace("{nonce}", nonce).replace("{value}", str(p.get("value", nonce)))
        benign_url = p["url_template"].replace("{nonce}", nonce).replace("{value}", str(p.get("benign", "hx-benign-" + nonce)))
        repeats = int(p.get("repeats", 3))
        ident = ctx.resolve_identity(p, "a") or {}
        # Header-varying classes (CORS, host header, cache poisoning) need the probe to differ by
        # header rather than by URL value; without this they are unprovable and look clean.
        t_hdrs = {**ident, **{k: str(v).replace("{nonce}", nonce) for k, v in (p.get("headers_test") or {}).items()}}
        c_hdrs = {**ident, **{k: str(v).replace("{nonce}", nonce) for k, v in (p.get("headers_control") or {}).items()}}
        # Redirect-target classes must not be followed: the Location header is the evidence, and
        # chasing it turns a provable finding into a transport failure.
        follow = bool(p.get("follow", True))
        test = [ctx.fetch(url, p.get("method", "GET"), t_hdrs, p.get("body"), follow=follow) for _ in range(repeats)]
        ctrl = [ctx.fetch(benign_url, p.get("method", "GET"), c_hdrs, p.get("body"), follow=follow) for _ in range(repeats)]
        return {"nonce": nonce, "test_url": url, "benign_url": benign_url, "test": test, "control": ctrl}

    def decide(self, ev: dict) -> Verdict:
        test, ctrl = ev["test"], ev["control"]
        if any(r["status"] == 0 for r in test + ctrl):
            return Verdict("unprovable", "C", "transport failure; not evidence of anything", ev)
        t_sig = {_diff_sig(r) for r in test}
        c_sig = {_diff_sig(r) for r in ctrl}
        if len(t_sig) > 1 or len(c_sig) > 1:
            return Verdict("inconclusive", "C", "non-deterministic responses across repeats", ev)
        if t_sig == c_sig:
            return Verdict("refuted", "B", "test and benign inputs are indistinguishable", ev)
        return Verdict("proven", "B", "stable differential response; needs class-specific corroboration", ev)


# --------------------------------------------------------------------------- IDOR


class IdorDifferential(Oracle):
    name = "idor.differential"
    grade = "A"
    doc = "A's identity on B's object returns B's sealed nonce; missing id 404s; A's own object works."
    requires = ("base", "path_other")
    optional = ("path_own", "path_missing", "method", "nonce_field", "identity_a", "headers_a", "identity_b", "headers_b")

    def collect(self, ctx: Ctx, p: dict) -> dict:
        base = p["base"].rstrip("/")
        path_own = p.get("path_own")
        path_missing = p.get("path_missing") or p["path_other"].rstrip("/") + "-hxmissing" + rand_hex(3)
        method = p.get("method", "GET")
        a_other = ctx.fetch(base + p["path_other"], method, ctx.resolve_identity(p, "a"), follow=False)
        a_missing = ctx.fetch(base + path_missing, method, ctx.resolve_identity(p, "a"), follow=False)
        a_anon = ctx.fetch(base + p["path_other"], method, None, follow=False)
        ex = {"a_other": a_other, "a_missing": a_missing, "a_anon": a_anon}
        if path_own:
            ex["a_own"] = ctx.fetch(base + path_own, method, ctx.resolve_identity(p, "a"), follow=False)
        if p.get("identity_b") or p.get("headers_b"):
            ex["b_other"] = ctx.fetch(base + p["path_other"], method, ctx.resolve_identity(p, "b"), follow=False)
        return {"exchanges": ex, "params": {k: p.get(k) for k in ("base", "path_other", "path_own", "nonce_field")}}

    def decide(self, ev: dict) -> Verdict:
        ex = ev["exchanges"]
        field = ev["params"].get("nonce_field") or "nonce"
        a_other, a_missing = ex["a_other"], ex["a_missing"]
        if a_other["status"] == 0 or a_missing["status"] == 0:
            return Verdict("unprovable", "C", "target unreachable", ev)
        if a_missing["status"] != 404:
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
        a_anon = ex.get("a_anon")
        if a_anon and a_anon["status"] == 200 and _nonce_of(a_anon, field) == _nonce_of(a_other, field):
            return Verdict(
                "unprovable",
                "B",
                "anonymous request returns the same object: there is no authentication boundary here, "
                "so this is unauthenticated access, not broken object-level authorization",
                ev,
            )
        if not _has_nonce(a_other, field):
            return Verdict(
                "inconclusive",
                "C",
                f"200 returned but no nonce field {field!r}: shared/empty object, not cross-tenant read",
                ev,
            )
        if a_own and _nonce_of(a_own, field) and _nonce_of(a_other, field) == _nonce_of(a_own, field):
            return Verdict("refuted", "A", "same nonce for both identities: server ignores the identity", ev)
        return Verdict("proven", "A", "cross-identity object read with owner-sealed nonce and 404 control", ev)


def _body_json(res: dict):
    try:
        return json.loads(res.get("body", ""))
    except (json.JSONDecodeError, TypeError):
        return None


def _nonce_of(res: dict, field: str):
    obj = _body_json(res)
    if isinstance(obj, dict):
        return obj.get(field)
    m = re.search(rf'"{re.escape(field)}"\s*:\s*"([^"]+)"', res.get("body", ""))
    return m.group(1) if m else None


def _has_nonce(res: dict, field: str) -> bool:
    return bool(_nonce_of(res, field))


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


# --------------------------------------------------------------------------- XSS


PAYLOAD = "<script>document.documentElement.setAttribute('data-hx','{nonce}')</script>"


class XssExecute(Oracle):
    name = "xss.execute"
    grade = "A"
    doc = "Submit a marker payload, then prove execution in a real browser (nonce lands in the DOM), not reflection."
    requires = ("base", "path")
    optional = ("view_path", "param", "method", "payload", "browser", "identity_a", "headers_a")

    def collect(self, ctx: Ctx, p: dict) -> dict:
        if "{nonce}" not in p.get("payload", PAYLOAD):
            raise ValueError("payload must contain {nonce}; otherwise execution cannot be attributed")
        nonce = rand_hex(8)
        payload = p.get("payload", PAYLOAD).replace("{nonce}", nonce)
        base = p["base"].rstrip("/")
        action = base + p["path"]
        method = p.get("method", "POST").upper()
        field_name = p.get("param", "comment")
        ident = ctx.resolve_identity(p, "a")
        if method == "POST":
            body = urllib.parse.urlencode({field_name: payload})
            hdrs = {"Content-Type": "application/x-www-form-urlencoded", **(ident or {})}
            submit = ctx.fetch(action, "POST", hdrs, body, follow=True)
        else:
            q = urllib.parse.urlencode({field_name: payload})
            submit = ctx.fetch(action + ("&" if "?" in action else "?") + q, "GET", ident, follow=True)
        view = ctx.fetch(base + p.get("view_path", p["path"].split("?")[0]), "GET", ident, follow=True)
        dom, browser_error = _browser_dom(view["url"])
        return {"nonce": nonce, "payload": payload, "submit": submit, "page": view,
                "dom": dom, "browser_error": browser_error}

    def decide(self, ev: dict) -> Verdict:
        nonce = ev["nonce"]
        dom = ev.get("dom") or ""
        if dom and re.search(rf'data-hx\s*=\s*["\']?{re.escape(nonce)}', dom):
            return Verdict("proven", "A", "script executed in a browser: nonce written to the DOM at runtime", ev)
        page = ev["page"]
        body = page.get("body", "")
        if nonce not in body:
            return Verdict("refuted", "B", "payload not reflected in the rendered page", ev)
        ctx_window = _executable_context(body, nonce)
        if not ctx_window:
            return Verdict("refuted", "B", "nonce present but escaped or inert (no executable context)", ev)
        csp = page.get("headers", {}).get("content-security-policy", "")
        if "script-src" in csp and "unsafe-inline" not in csp and "nonce-" not in csp:
            return Verdict("unprovable", "C", f"injectable but CSP blocks inline execution: {csp[:120]}", ev)
        why = ev.get("browser_error") or "no browser confirmed execution"
        return Verdict(
            "inconclusive",
            "B",
            f"payload sits in an executable context but execution is unconfirmed ({why})",
            ev,
        )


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


def _browser_dom(url: str, timeout: float = 30.0) -> tuple[str | None, str]:
    """Headless dump after scripts run. No CDP client, no dependency: dump-dom is enough.

    A fresh --user-data-dir per invocation on purpose: a stale profile lock makes Chromium hang
    forever, which shows up as "no browser confirmed execution" and silently caps XSS at grade B.
    """
    exe = shutil.which("chromium") or shutil.which("chromium-browser") or shutil.which("google-chrome")
    if not exe:
        return None, "no chromium binary on PATH"
    profile = tempfile.mkdtemp(prefix="hx-chrome-")
    try:
        out = subprocess.run(
            [exe, "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
             "--no-first-run", "--no-default-browser-check", f"--user-data-dir={profile}",
             "--virtual-time-budget=4000", "--dump-dom", url],
            capture_output=True,
            timeout=timeout,
            text=True,
        )
        dom = out.stdout or ""
        if dom.strip():
            return dom, ""
        return None, (out.stderr or "empty dom").strip().splitlines()[-1][:300] if out.stderr else "empty dom"
    except subprocess.TimeoutExpired:
        return None, f"chromium timed out after {timeout}s"
    except OSError as e:
        return None, f"chromium failed to start: {e}"
    finally:
        shutil.rmtree(profile, ignore_errors=True)



# --------------------------------------------------------------------------- defense: detection replay


class DetectionReplay(Oracle):
    name = "detection.replay"
    grade = "A"
    doc = "A rule must fire on every labelled attack event, never on the benign window, and survive identifier mutation."
    requires = ("rule_file", "attack_file")
    optional = ("benign_file",)

    def collect(self, ctx: Ctx, p: dict) -> dict:
        with open(p["rule_file"]) as f:
            rule = json.load(f)
        attack = read_jsonl(p["attack_file"])
        benign = read_jsonl(p["benign_file"]) if p.get("benign_file") else []
        mutated = [_mutate(e) for e in attack]
        return {
            "rule": rule,
            "rule_sha": __import__("hashlib").sha256(json.dumps(rule, sort_keys=True).encode()).hexdigest()[:16],
            "counts": {"attack": len(attack), "benign": len(benign)},
            "attack_hits": len(_apply(rule, attack)),
            "benign_hits": len(_apply(rule, benign)),
            "mutated_hits": len(_apply(rule, mutated)),
            "sample_hits": _apply(rule, attack)[:3],
            "benign_window": bool(benign),
        }

    def decide(self, ev: dict) -> Verdict:
        n_attack = ev["counts"]["attack"]
        if n_attack == 0:
            return Verdict("unprovable", "C", "no labelled attack events supplied", ev)
        if ev["benign_hits"]:
            return Verdict("refuted", "A", f"fires on {ev['benign_hits']} benign events: noisy rule", ev)
        if ev["attack_hits"] < n_attack:
            return Verdict("refuted", "A", f"missed {n_attack - ev['attack_hits']} of {n_attack} labelled attack events", ev)
        if ev["mutated_hits"] < ev["attack_hits"]:
            return Verdict(
                "refuted",
                "A",
                f"keyed to literal identifiers: {ev['mutated_hits']}/{ev['attack_hits']} survive mutation",
                ev,
            )
        if not ev["benign_window"]:
            return Verdict(
                "inconclusive",
                "B",
                "fires on all attacks and survives mutation, but no benign window was supplied to prove silence",
                ev,
            )
        return Verdict("proven", "A", "complete on attacks, silent on the benign window, robust to identifier mutation", ev)


MUTABLE = ("hostname", "host", "computer", "user", "username", "image", "parentimage", "path", "file")


def _apply(rule: dict, events: list[dict]) -> list[dict]:
    logic = rule.get("logic", {})
    hits = []
    for e in events:
        ev = e.get("event", e)
        ok = True
        for field, pattern in logic.items():
            value = str(ev.get(field, ""))
            try:
                if not re.search(pattern, value, re.I):
                    ok = False
                    break
            except re.error:
                ok = False
                break
        if ok:
            hits.append(e)
    return hits


def _mutate(e: dict) -> dict:
    """Rename identifiers so a rule keyed to one host or user cannot pass."""
    out = json.loads(json.dumps(e))
    target = out.get("event", out)
    for k in list(target):
        if k.lower() in MUTABLE:
            target[k] = f"mutated-{k.lower()}"
    return out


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
        body = {**body, p["field"]: body.get(p["field"], p.get("value", "hx-admin"))}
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


REGISTRY: dict[str, Oracle] = {
    o.name: o
    for o in (
        IdorDifferential(),
        SsrfOob(),
        XssExecute(),
        HttpDiff(),
        StateDelta(),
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
