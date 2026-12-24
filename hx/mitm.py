"""Optional mitmproxy backend: HTTPS visibility, per-host policy, HAR capture.

Our stdlib proxy in `egress.py` can allow-list CONNECT tunnels but cannot see inside them, which
means no evidence for any HTTPS target. mitmproxy terminates TLS, so the same policy now produces
recorded request/response bodies.

The addon is generated self-contained on purpose: mitmdump usually runs from a different interpreter
that cannot import this package, so the scope document is inlined and the matcher is duplicated here
(small, and tested against the same cases as `scope.resolve`).
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import time

ADDON = r'''
import ipaddress, json, os
from urllib.parse import urlsplit
from mitmproxy import http

SCOPE = json.loads(r"""__SCOPE__""")
DECISIONS = r"""__DECISIONS__"""
HAR = r"""__HAR__"""
METADATA = [ipaddress.ip_network("169.254.169.254/32"), ipaddress.ip_network("fd00:ec2::254/128")]


def _networks(entries):
    nets, hosts = [], []
    for e in entries:
        try:
            nets.append(ipaddress.ip_network(e, strict=False))
        except ValueError:
            hosts.append(e.lower())
    return nets, hosts


DENY_NETS, DENY_HOSTS = _networks(SCOPE.get("deny", []))
TARGETS = SCOPE.get("targets", [])


def _path_ok(pattern, path):
    if pattern in ("*", "/*", ""):
        return True
    return path.startswith(pattern[:-1]) if pattern.endswith("*") else path == pattern


def _match(host, port, path, method):
    host = (host or "").lower().strip("[]")
    try:
        ip = ipaddress.ip_address(host)
        for net in METADATA:
            if ip in net:
                return False, "deny:link-local-metadata(%s)" % net
        for net in DENY_NETS:
            if ip in net:
                return False, "deny:network(%s)" % net
    except ValueError:
        pass
    for h in DENY_HOSTS:
        if host == h or (h.startswith("*.") and host.endswith(h[1:])):
            return False, "deny:host(%s)" % h
    for i, t in enumerate(TARGETS):
        th = (t.get("host") or "").lower()
        if t.get("network"):
            try:
                if ipaddress.ip_address(host) not in ipaddress.ip_network(t["network"], strict=False):
                    continue
            except ValueError:
                continue
        elif th not in ("*", ""):
            if th.startswith("*."):
                if not (host == th[2:] or host.endswith(th[1:])):
                    continue
            elif host != th:
                continue
        if t.get("port") and int(t["port"]) != int(port):
            continue
        if not any(_path_ok(p, path) for p in (t.get("paths") or ["/*"])):
            continue
        methods = [m.upper() for m in (t.get("methods") or ["*"])]
        if "*" not in methods and method.upper() not in methods:
            continue
        return True, "targets[%d]" % i
    return False, "default-deny"


def _log(row):
    with open(DECISIONS, "a") as f:
        f.write(json.dumps(row) + "\n")


class Policy:
    def __init__(self):
        self.flows = []

    def request(self, flow):
        r = flow.request
        allow, rule = _match(r.host, r.port, r.path, r.method)
        _log({"allow": allow, "rule": rule, "target": "%s%s" % (r.pretty_host, r.path)})
        if not allow:
            flow.response = http.Response.make(
                403, ("hacktop egress: denied (%s)\n" % rule).encode(), {"content-type": "text/plain"}
            )

    def _write_har(self):
        with open(HAR, "w") as f:
            json.dump({"log": {"version": "1.2", "creator": {"name": "hacktop"}, "entries": self.flows}}, f)

    def response(self, flow):
        if len(self.flows) < 2000:
            r, s = flow.request, flow.response
            self.flows.append({
                "startedDateTime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(r.timestamp_start)),
                "request": {"method": r.method, "url": r.pretty_url,
                            "headers": [{"name": k, "value": v} for k, v in r.headers.items()],
                            "postData": {"text": r.get_text()[:4000]} if r.content else None},
                "response": {"status": s.status_code,
                             "headers": [{"name": k, "value": v} for k, v in s.headers.items()],
                             "content": {"size": len(s.content or b""), "text": s.get_text()[:4000]}},
            })
            # Flush per response: terminate() on Windows kills mitmdump without done().
            self._write_har()

    def done(self):
        self._write_har()


addons = [Policy()]
'''

ADDON = ADDON.replace("import ipaddress, json, os", "import ipaddress, json, os, time")


def available() -> str | None:
    return shutil.which("mitmdump")


class MitmProxy:
    """Launch mitmdump with a generated policy addon. Deny-by-default, HAR per run."""

    def __init__(self, scope, root: str = ".hx", port: int = 8080, binary: str | None = None):
        self.scope = scope
        self.root = root
        self.binary = binary or available()
        self.port = port
        self.har_path = os.path.join(root, "mitm.har")
        self.decisions_path = os.path.join(root, "mitm_decisions.jsonl")
        self.addon_path = os.path.join(root, "mitm_addon.py")
        self.proc: subprocess.Popen | None = None

    def _write_addon(self) -> None:
        os.makedirs(self.root, exist_ok=True)
        source = (
            ADDON.replace("__SCOPE__", json.dumps(self.scope.doc).replace('"""', '\\"\\"\\"'))
            .replace("__DECISIONS__", self.decisions_path)
            .replace("__HAR__", self.har_path)
        )
        with open(self.addon_path, "w") as f:
            f.write(source)

    def start(self, timeout: float = 20.0) -> "MitmProxy":
        if not self.binary:
            raise RuntimeError("mitmdump not found: install mitmproxy to get HTTPS evidence")
        self._write_addon()
        for stale in (self.decisions_path, self.har_path):
            if os.path.exists(stale):
                os.unlink(stale)
        self.proc = subprocess.Popen(
            [self.binary, "-s", self.addon_path, "-p", str(self.port), "-q",
             "--set", f"confdir={os.path.join(self.root, 'mitm-conf')}", "--set", "ssl_insecure=true"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError("mitmdump exited immediately (port busy or addon error)")
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.5).close()
                return self
            except OSError:
                time.sleep(0.2)
        raise RuntimeError("mitmdump did not start listening in time")

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def decisions(self) -> list[dict]:
        if not os.path.exists(self.decisions_path):
            return []
        out = []
        with open(self.decisions_path) as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        out.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
        return out

    def har(self) -> dict:
        if not os.path.exists(self.har_path):
            return {"log": {"entries": []}}
        with open(self.har_path) as f:
            return json.load(f)

    def env(self) -> dict:
        url = f"http://127.0.0.1:{self.port}"
        return {
            "HTTP_PROXY": url, "HTTPS_PROXY": url, "http_proxy": url, "https_proxy": url,
            "NO_PROXY": "", "no_proxy": "",
        }
