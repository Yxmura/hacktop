"""Durable attack surface: what exists, what was tested, who holds it.

This is the piece that fixes the biggest measured waste in our runs - an agent guessing route names
because nothing remembered that `/users` had already listed the users, or that `/profile/{id}` had
already been tried. The model still does discovery; the harness remembers it across steps, workers
and runs.

Backed by katana when installed (fast, JS-aware), otherwise a stdlib spider. Both go through scope.
"""

from __future__ import annotations

import html.parser
import json
import os
import re
import shutil
import subprocess
import time
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field

from .util import read_jsonl, utcnow

ID_SEGMENT = re.compile(
    r"^(?:\d+|0x[0-9a-f]+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"|[0-9a-f]{16,}|[A-Za-z0-9_-]*\d[A-Za-z0-9_-]{5,}|[^@\s]+@[^@\s]+\.[a-z]{2,})$",
    re.I,
)


def template_path(path: str) -> str:
    """Collapse identifier-looking segments so /profile/bob and /profile/carol are one row."""
    parts = []
    for seg in (path or "/").split("/"):
        parts.append("{id}" if seg and ID_SEGMENT.match(seg) else seg)
    return "/".join(parts) or "/"


@dataclass
class Entry:
    key: str
    scheme: str
    host: str
    port: int | None
    method: str
    template: str
    params: list[str] = field(default_factory=list)
    source: str = "model"
    first_seen: str = ""
    last_seen: str = ""
    tested: bool = False
    notes: str = ""
    lease_until: float = 0.0
    lease_by: str = ""


class Surface:
    def __init__(self, path: str = ".hx/surface.jsonl"):
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    # ---------- storage ----------

    def all(self) -> list[Entry]:
        return [Entry(**row) for row in read_jsonl(self.path)]

    def _rewrite(self, entries: list[Entry]) -> None:
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            for e in entries:
                f.write(json.dumps(asdict(e), sort_keys=True) + "\n")
        os.replace(tmp, self.path)

    def get(self, key: str) -> Entry | None:
        return next((e for e in self.all() if e.key == key), None)

    # ---------- write ----------

    def add(self, url: str, method: str = "GET", source: str = "model", note: str = "",
            fields: list[str] | None = None) -> Entry | None:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname or ""
        if not host:
            return None
        port = parts.port or (443 if parts.scheme == "https" else 80)
        template = template_path(parts.path or "/")
        params = sorted(set(urllib.parse.parse_qs(parts.query).keys()) | set(fields or []))
        key = f"{parts.scheme}://{host}:{port}{template}" + (f"?{','.join(params)}" if params else "")
        entries = self.all()
        now = utcnow()
        template, key = self._collapse_siblings(entries, template, parts, params, key)
        for e in entries:
            if e.key == key:
                e.last_seen = now
                if note:
                    e.notes = (e.notes + " " + note).strip()[:400]
                self._rewrite(entries)
                return e
        entry = Entry(
            key=key, scheme=parts.scheme or "http", host=host, port=port, method=method.upper(),
            template=template, params=params, source=source, first_seen=now, last_seen=now, notes=note[:400],
        )
        entries.append(entry)
        self._rewrite(entries)
        return entry

    def _collapse_siblings(self, entries: list[Entry], template: str, parts, params, key: str):
        """Two observed siblings under one parent mean the last segment is an identifier."""
        parent = template.rsplit("/", 1)[0]
        if template.endswith("{id}") or "/" not in template.strip("/"):
            return template, key
        for e in entries:
            other_parent = e.template.rsplit("/", 1)[0]
            if other_parent == parent and e.template != template:
                collapsed = parent + "/{id}"
                needle = f"{e.scheme}://{e.host}:{e.port}"
                for x in entries:  # rewrite the sibling we already stored
                    if x.template.startswith(parent + "/") and "/" not in x.template[len(parent) + 1:]:
                        x.template = collapsed
                        x.key = f"{needle}{collapsed}" + (f"?{','.join(x.params)}" if x.params else "")
                self._rewrite(entries)
                suffix = f"?{','.join(params)}" if params else ""
                return collapsed, f"{parts.scheme}://{parts.hostname}:{parts.port or (443 if parts.scheme == 'https' else 80)}{collapsed}{suffix}"
        return template, key

    def claim(self, key: str, ttl: float = 900.0, by: str = "agent") -> bool:
        entries = self.all()
        now = time.time()
        for e in entries:
            if e.key == key:
                if e.lease_until > now and e.lease_by != by:
                    return False
                e.lease_until, e.lease_by = now + ttl, by
                self._rewrite(entries)
                return True
        return False

    def release(self, key: str) -> bool:
        entries = self.all()
        for e in entries:
            if e.key == key:
                e.lease_until, e.lease_by = 0.0, ""
                self._rewrite(entries)
                return True
        return False

    def mark_tested(self, key: str) -> bool:
        entries = self.all()
        for e in entries:
            if e.key == key:
                e.tested = True
                e.lease_until, e.lease_by = 0.0, ""
                self._rewrite(entries)
                return True
        return False

    # ---------- discovery ----------

    def crawl(self, base_url: str, scope, depth: int = 2, limit: int = 80, timeout: float = 30.0) -> dict:
        # katana finds JS-rendered routes, the spider finds form actions: run both, merge.
        found: list[str] = []
        engines = []
        if shutil.which("katana"):
            found = self._katana(base_url, depth, limit, timeout)
            if found:
                engines.append("katana")
        spidered = self._spider(base_url, depth, limit, timeout)
        if spidered:
            engines.append("spider")
        urls = list(dict.fromkeys(found + [u for u, _ in spidered]))[: limit * 2]
        engine = "+".join(engines) or "none"
        added, denied = 0, 0
        for url in urls:
            decision = scope.resolve_url(url)
            if not decision.allow:
                denied += 1
                continue
            if self.add(url, source=f"crawl:{engine}"):
                added += 1
        # Writes are the half of an app a link crawler cannot see. Record the form's method and the
        # fields a body would carry, or the model will test a read surface and call the app solid.
        forms = 0
        for page_url, body in spidered:
            if not body:
                continue
            for form in parse_forms(body):
                action = urllib.parse.urljoin(page_url, form["action"] or page_url)
                if not scope.resolve_url(action).allow:
                    denied += 1
                    continue
                entry = self.add(action, method=form["method"], source=f"form:{form['method']}", fields=form["fields"])
                if entry:
                    forms += 1
        return {"engine": engine, "seen": len(urls), "new": added, "forms": forms, "out_of_scope": denied}

    def _katana(self, base_url: str, depth: int, limit: int, timeout: float) -> list[str]:
        cmd = ["katana", "-u", base_url, "-silent", "-d", str(depth), "-timeout", "5", "-c", "5"]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except (subprocess.TimeoutExpired, OSError):
            return []
        return [line.strip() for line in out.stdout.splitlines() if line.strip().startswith("http")]

    def _spider(self, base_url: str, depth: int, limit: int, timeout: float) -> list[tuple[str, str]]:
        origin = urllib.parse.urlsplit(base_url)
        seen: set[str] = set()
        queue = [(base_url, 0)]
        out: list[tuple[str, str]] = []
        while queue and len(out) < limit:
            url, level = queue.pop(0)
            if url in seen or level > depth:
                continue
            seen.add(url)
            out.append((url, ""))
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "hx-harness/0.1"})
                with urllib.request.urlopen(req, timeout=timeout / 4) as resp:
                    if "html" not in (resp.headers.get("content-type") or ""):
                        continue
                    body = resp.read(200_000).decode(errors="replace")
                    out[-1] = (url, body)
            except Exception:  # noqa: BLE001 - a dead link is not a crawl failure
                continue
            for link in parse_links(body):
                absolute = urllib.parse.urljoin(url, link)
                parts = urllib.parse.urlsplit(absolute)
                if parts.scheme in ("http", "https") and parts.hostname == origin.hostname:
                    queue.append((absolute, level + 1))
        return out



# --------------------------------------------------------------------------- probe planner
#
# A map is not a test. The measured failure mode was not ignorance of the oracles - it was
# conversion: the model had a URL, and had to recall which of six oracles fits and hand-assemble the
# --param strings. It drifted back to `curl` instead. So the harness computes the probe and leaves
# the judgement to the model: this table is deterministic, and every proposal is a runnable command.

REDIRECT_HINTS = ("next", "url", "redirect", "return", "to", "continue", "callback", "dest")
URL_HINTS = ("url", "uri", "target", "src", "source", "fetch", "load", "image", "webhook", "callback")
READ_HINTS = ("/me", "/account", "/profile", "/settings", "/user", "/whoami")

# Probe pairs that do not depend on the application. Anything app-specific (a word that exists in the
# search index, a file that exists) stays a placeholder - inventing those is the model's job.
CONCRETE = {
    "redirect": {"value": "https://hx.invalid/a", "benign": "https://hx.invalid/b", "follow": False},
    "cors": {"headers_test": {"Origin": "https://hx.invalid"}, "headers_control": {}},
    "host": {"headers_test": {"Host": "hx.invalid"}, "headers_control": None},
    "cache": {"headers_test": {"X-Forwarded-Host": "hx.invalid"}, "headers_control": {}},
    "ssti": {"value": "%7B%7B7*7%7D%7D", "benign": "%7B%7B7*8%7D%7D"},
}


def _url(e: "Entry") -> str:
    port = "" if not e.port or (e.scheme == "http" and e.port == 80) else f":{e.port}"
    return f"{e.scheme}://{e.host}{port}{e.template}"


def plan(entries: list["Entry"], identities: list[str] | None = None) -> list[dict]:
    """One runnable proposal per likely probe. Advisory: the model still decides and interprets."""
    identities = identities or []
    reads = [_url(e) for e in entries if any(h in e.template for h in READ_HINTS)]
    out: list[dict] = []
    static = 0
    for e in entries:
        url, method, fields = _url(e), e.method.upper(), list(e.params)
        first_id = identities[0] if identities else None
        second_id = identities[1] if len(identities) > 1 else None

        if method != "GET":  # write side: logic, mass assignment, stored injection
            if fields and reads:
                out.append({
                    "oracle": "state.delta",
                    "why": "a write that takes fields: try a field the read side returns and the write does not ask for",
                    "params": {
                        "read_url": reads[0] if reads else "{$READ_URL}",
                        "act_url": url,
                        "act_method": method,
                        "field": "{$FIELD}",  # role, price, credit, verified, is_admin
                        "act_body": {f: "{$VAL}" for f in fields},
                        "identity_a": first_id or "{$IDENTITY}",
                    },
                })
            if fields:
                out.append({
                    "oracle": "xss.execute",
                    "why": "if the write is rendered back, execution is provable; reflection is not",
                    "params": {"base": f"{e.scheme}://{e.host}{(':' + str(e.port)) if e.port else ''}",
                               "path": e.template, "method": method, "param": fields[0],
                               "view_path": reads[0].split(e.host, 1)[-1] if reads else "{$VIEW_PATH}",
                               "identity_a": first_id or "{$IDENTITY}"},
                })
            continue

        if "{id}" in e.template and first_id:
            out.append({
                "oracle": "idor.differential",
                "why": "parameterised object: swap the id between two real identities",
                "params": {"base": url.split(e.template)[0], "path_other": e.template,
                           "path_own": e.template, "identity_a": first_id, "identity_b": second_id or "{$IDENTITY_B}"},
            })
        if fields:
            low = " ".join(fields).lower()
            if any(h in low for h in URL_HINTS):
                out.append({
                    "oracle": "ssrf.oob",
                    "why": "a parameter that takes a URL: point it at the canary and require the control to stay silent",
                    "params": {"url_template": f"{url}?{fields[0]}={{canary}}/{{nonce}}", "wait": 3,
                               "identity_a": first_id or "{$IDENTITY}"},
                })
            kind = None
            if any(h in low for h in REDIRECT_HINTS):
                kind = "redirect"
            elif any(h in low for h in ("origin", "referer")):
                kind = "cors"
            elif "tpl" in low or "template" in low:
                kind = "ssti"
            for hint, concrete in CONCRETE.items():
                if hint in low:
                    kind = kind or hint
            concrete = CONCRETE.get(kind, {})
            params = {"url_template": f"{url}?{fields[0]}={{value}}", "identity_a": first_id or "{$IDENTITY}"}
            if "value" in concrete:
                params.update(value=concrete["value"], benign=concrete["benign"])
            else:
                params.update(value="{$PAYLOAD}", benign="{$BENIGN}")
            if concrete.get("follow") is False:
                params["follow"] = False
            hint = kind
            if kind in ("cors", "host", "cache"):
                params = {"url_template": url, "identity_a": first_id or "{$IDENTITY}"}
                params.update(CONCRETE[kind])
                if params.get("headers_control") is None:
                    params["headers_control"] = {"Host": f"{e.host}{':' + str(e.port) if e.port else ''}"}
            out.append({
                "oracle": "http.diff",
                "why": ("redirect-shaped parameter: compare Location, do not follow it" if hint
                        else "paired inputs: the pair must isolate the class, not just any two values"),
                "params": params,
            })
        else:
            static += 1
        # A static GET with no parameters earns no proposal: probing it can only vary a header, and
        # that is a hypothesis the model should form, not one the planner should spray.
    if static:
        out.append({
            "oracle": "",
            "why": f"{static} static GET routes with no parameters: probe them with the three header "
                   "pairs above (Origin, Host, X-Forwarded-Host) if the output looks host- or "
                   "origin-dependent",
            "params": {},
        })
    return out


def plan_commands(proposals: list[dict]) -> list[str]:
    """Render as copy-pasteable `hx oracle run` lines. Placeholders stay visible on purpose."""
    import shlex

    out = []
    for p in proposals:
        if not p["oracle"]:
            out.append("# " + p["why"])
            continue
        parts = [f"hx oracle run {p['oracle']}", f'--subject "{p["why"][:70]}"']
        for k, v in p["params"].items():
            val = json.dumps(v) if isinstance(v, dict) else str(v)
            parts.append(f"--param {shlex.quote(k + '=' + val)}")
        out.append(" ".join(parts))
    return out

class _Forms(html.parser.HTMLParser):
    """Collect forms: method, action and the field names a body would carry."""

    def __init__(self):
        super().__init__()
        self.forms: list[dict] = []
        self._open: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._open = {
                "method": (a.get("method") or "GET").upper(),
                "action": a.get("action") or "",
                "fields": [],
            }
            self.forms.append(self._open)
        elif tag in ("input", "textarea", "select") and self._open is not None:
            name = a.get("name")
            if name and a.get("type") != "submit":
                self._open["fields"].append(name)

    def handle_endtag(self, tag):
        if tag == "form":
            self._open = None


def parse_forms(body: str) -> list[dict]:
    parser = _Forms()
    try:
        parser.feed(body)
    except Exception:  # noqa: BLE001 - malformed markup is not a crawl failure
        pass
    return parser.forms


class _Links(html.parser.HTMLParser):
    """Collect hrefs, form actions and script srcs. Deliberately dumb."""

    def __init__(self):
        super().__init__()
        self.links: list[str] = []

    def handle_starttag(self, tag, attrs):
        wanted = {"a": "href", "form": "action", "script": "src", "link": "href", "iframe": "src"}
        attr = wanted.get(tag)
        for name, value in attrs:
            if name == attr and value and not value.startswith(("javascript:", "mailto:", "#")):
                self.links.append(value)

def parse_links(body: str) -> list[str]:
    parser = _Links()
    try:
        parser.feed(body)
    except Exception:  # noqa: BLE001 - malformed html is normal on the internet
        pass
    return parser.links
