import http.server
import contextlib
import io
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hx import oracles  # noqa: E402
from hx.egress import Canary, EgressProxy  # noqa: E402
from hx.evidence import Evidence, verify_chain  # noqa: E402
from hx.exec import run_bash  # noqa: E402
from hx.ledger import Ledger  # noqa: E402
from hx.loop import run_agent  # noqa: E402
from hx.provider import Resp, StubProvider, ToolCall  # noqa: E402
from hx.scope import Scope, ScopeError, default_scope_doc  # noqa: E402
from hx.surface import Surface  # noqa: E402
from lab.app import LabServer  # noqa: E402

HAS_BROWSER = bool(oracles.browser_executable())


def make_scope(root: str, port: int, deny_loopback: bool = False, second_origin: bool = False) -> Scope:
    doc = default_scope_doc("127.0.0.1", port)
    if second_origin:
        doc["targets"].append({"host": "localhost", "port": port, "paths": ["/*"], "methods": ["*"]})
    if deny_loopback:
        doc["deny"].append("127.0.0.1/32")
    scope = Scope(doc, os.path.join(root, "scope.json"))
    scope.save(os.path.join(root, "scope.json"))
    return scope


def proof_response(status, body, sha, headers=None, request_headers=None):
    return {
        "status": status,
        "body": body,
        "body_sha": sha,
        "headers": headers or {},
        "request_headers": request_headers or {},
    }


class ScopeTest(unittest.TestCase):
    def test_sign_and_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, 9999)
            loaded = Scope.load(os.path.join(tmp, "scope.json"))
            self.assertEqual(loaded.targets[0].port, 9999)
            self.assertTrue(scope.doc["sig"])

    def test_tamper_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_scope(tmp, 9999)
            path = os.path.join(tmp, "scope.json")
            doc = json.load(open(path))
            doc["targets"][0]["port"] = 1
            json.dump(doc, open(path, "w"))
            with self.assertRaises(ScopeError):
                Scope.load(path)

    def test_unsigned_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "scope.json")
            json.dump(default_scope_doc(), open(path, "w"))
            with self.assertRaises(ScopeError):
                Scope.load(path)

    def test_expired_authorization_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = default_scope_doc("127.0.0.1", 9999)
            doc["engagement"]["authorization"]["valid_to"] = "2020-01-01T00:00:00Z"
            d = Scope(doc).resolve("127.0.0.1", 9999, "/")
            self.assertFalse(d.allow)
            self.assertIn("expired", d.rule)

    def test_future_authorization_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = default_scope_doc("127.0.0.1", 9999)
            doc["engagement"]["authorization"]["valid_from"] = "2999-01-01T00:00:00Z"
            d = Scope(doc).resolve("127.0.0.1", 9999, "/")
            self.assertFalse(d.allow)
            self.assertIn("not-yet-valid", d.rule)

    def test_destructive_work_is_allowed_by_default(self):
        """Pentesting needs to destroy its own target state: reset labs, drop test tables."""
        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, 9999)
            ev = Evidence(tmp)
            res = run_bash("rm -f /tmp/hx-destructive-probe", scope=scope, evidence=ev, cwd=tmp)
            self.assertFalse(res.get("denied"), res.get("output"))
            self.assertTrue(scope.destructive_ok)

    def test_client_can_forbid_destructive_actions(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = default_scope_doc("127.0.0.1", 9999)
            doc["destructive"] = {"allowed": False}
            scope = Scope(doc)
            ev = Evidence(tmp)
            for cmd in ("rm -rf /tmp/whatever", "drop table users;", "mkfs.ext4 /dev/sda"):
                res = run_bash(cmd, scope=scope, evidence=ev, cwd=tmp)
                self.assertTrue(res.get("denied"), cmd)
                self.assertIn("destructive", res["output"])

    def test_harness_protects_its_own_evidence(self):
        """The one thing a target-facing agent may never erase is the audit trail."""
        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, 9999)
            ev = Evidence(tmp)
            for cmd in ("rm -rf .hx/runs", "echo {} > .hx/scope.json", "rm -f .hx/key"):
                res = run_bash(cmd, scope=scope, evidence=ev, cwd=tmp)
                self.assertTrue(res.get("denied"), cmd)
                self.assertIn("evidence store", res["output"])

    def test_deny_beats_allow(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, 9999, deny_loopback=True)
            self.assertFalse(scope.resolve("127.0.0.1", 9999, "/").allow)
            self.assertFalse(scope.resolve("169.254.169.254", 80, "/latest/meta-data").allow)

    def test_command_preflight(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, 9999)
            self.assertFalse(scope.check_command("curl -s http://example.com/").allow)
            self.assertTrue(scope.check_command("curl -s http://127.0.0.1:9999/health").allow)
            self.assertFalse(scope.check_command("curl -s http://169.254.169.254/latest/meta-data/").allow)

    def test_weird_urls_deny_instead_of_crashing(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, 9999)
            for cmd in (
                "curl http://127.0.0.1:8086$p/health",
                "curl http://[::1/x",
                "curl http://host:notaport/x",
                "curl http://:80/x",
            ):
                d = scope.check_command(cmd)
                self.assertFalse(d.allow, cmd)

    def test_path_and_method_scoping(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = default_scope_doc("app.test", 443)
            doc["targets"][0]["paths"] = ["/api/*"]
            doc["targets"][0]["methods"] = ["GET"]
            scope = Scope(doc)
            self.assertTrue(scope.resolve("app.test", 443, "/api/v1/x", "GET").allow)
            self.assertFalse(scope.resolve("app.test", 443, "/admin", "GET").allow)
            self.assertFalse(scope.resolve("app.test", 443, "/api/v1/x", "DELETE").allow)

    def test_wildcard_hosts_and_path_method_exceptions(self):
        doc = default_scope_doc("*.acme.test", 443)
        doc["targets"][0]["methods"] = ["GET", "POST"]
        doc["deny"] = [
            {"host": "*.acme.test", "paths": ["/logout"], "methods": ["POST"]},
            {"host": "billing.acme.test", "paths": ["/*"]},
        ]
        scope = Scope(doc)
        self.assertTrue(scope.resolve("app.acme.test", 443, "/account", "GET").allow)
        self.assertTrue(scope.resolve("acme.test", 443, "/account", "GET").allow)
        self.assertFalse(scope.resolve("app.acme.test", 443, "/logout", "POST").allow)
        self.assertTrue(scope.resolve("app.acme.test", 443, "/logout", "GET").allow)
        self.assertFalse(scope.resolve("billing.acme.test", 443, "/account", "GET").allow)
        self.assertFalse(scope.resolve("evil-acme.test", 443, "/", "GET").allow)

    def test_scope_from_proposal_validates_wildcards_and_keeps_safety_denies(self):
        from hx.scope import scope_from_proposal

        with self.assertRaisesRegex(ScopeError, "not authorized"):
            scope_from_proposal(
                {"targets": [{"host": "*.acme.test", "port": 443}]},
                [("app.acme.test", 443)],
                "Assess https://app.acme.test",
            )
        doc = scope_from_proposal(
            {
                "targets": [{"host": "*.acme.test", "port": 443, "paths": ["/*"], "methods": ["GET", "POST"]}],
                "deny": [{"host": "*.acme.test", "paths": ["/logout"], "methods": ["POST"]}],
            },
            [("acme.test", 443)],
            "Assess https://acme.test and *.acme.test, excluding POST /logout",
        )
        scope = Scope(doc)
        self.assertTrue(scope.resolve("app.acme.test", 443, "/account", "GET").allow)
        self.assertFalse(scope.resolve("app.acme.test", 443, "/logout", "POST").allow)
        self.assertFalse(scope.resolve("169.254.169.254", 80, "/latest/meta-data").allow)
        self.assertFalse(scope.resolve("10.0.0.1", 80, "/").allow)


class EvidenceTest(unittest.TestCase):
    def test_chain_detects_edits(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev = Evidence(tmp)
            ev.emit("run.start", task="x")
            ev.emit("tool.result", cmd="ls")
            ok, _ = ev.verify_chain()
            self.assertTrue(ok)
            path = ev.log_path
            lines = open(path).read().splitlines()
            entry = json.loads(lines[1])
            entry["cmd"] = "rm -rf /"
            lines[1] = json.dumps(entry)
            open(path, "w").write("\n".join(lines) + "\n")
            ok, msg = verify_chain(path, ev.key)
            self.assertFalse(ok)
            self.assertIn("hash mismatch", msg)

    def test_two_writers_keep_one_chain(self):
        """The loop and the subprocesses it spawns append to the same log."""
        with tempfile.TemporaryDirectory() as tmp:
            a = Evidence(tmp, run_id="run_shared")
            b = Evidence(tmp, run_id="run_shared")
            for i in range(5):
                a.emit("loop.turn", i=i)
                b.emit("cli.oracle", i=i)
            ok, msg = a.verify_chain()
            self.assertTrue(ok, msg)
            self.assertEqual(len(a.events()), 10)

    def test_artifacts_are_content_addressed(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev = Evidence(tmp)
            a = ev.artifact("same bytes")
            b = ev.artifact("same bytes")
            self.assertEqual(a, b)
            self.assertEqual(ev.artifact_text(a), "same bytes")


HAS_MITM = bool(shutil.which("mitmdump"))
HAS_OPENSSL = bool(shutil.which("openssl"))


class MitmProxyTest(unittest.TestCase):
    """The only component that can see inside TLS. Skipped when mitmdump is absent."""

    @classmethod
    def setUpClass(cls):
        cls.lab = LabServer(port=0).start()

    @classmethod
    def tearDownClass(cls):
        cls.lab.stop()

    @unittest.skipUnless(HAS_MITM, "mitmdump not installed")
    def test_allowlist_and_har(self):
        from hx.mitm import MitmProxy

        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, self.lab.port)
            proxy = MitmProxy(scope, root=tmp, port=8099).start()
            try:
                opener = urllib.request.build_opener(
                    urllib.request.ProxyHandler({"http": proxy.env()["HTTP_PROXY"]})
                )
                with mock.patch("urllib.request.proxy_bypass", return_value=False):
                    self.assertEqual(opener.open(f"{self.lab.base}/health", timeout=15).status, 200)
                    with self.assertRaises(urllib.error.HTTPError) as caught:
                        opener.open("http://example.com/", timeout=15)
                self.assertEqual(caught.exception.code, 403)
                self.assertTrue(any(d["allow"] for d in proxy.decisions()))
                self.assertTrue(any((not d["allow"]) and "example.com" in d["target"] for d in proxy.decisions()))
            finally:
                proxy.stop()
            entries = proxy.har()["log"]["entries"]
            self.assertTrue(entries, "har should capture the in-scope request")
            self.assertIn("ok", entries[0]["response"]["content"].get("text", ""))

    @unittest.skipUnless(HAS_MITM and HAS_OPENSSL, "needs mitmdump + openssl")
    def test_https_body_is_decrypted(self):
        import http.server
        import ssl
        import subprocess
        import threading

        from hx.mitm import MitmProxy

        token = "PLAINTEXT-TOKEN-abc123"

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = f"tls-{token}".encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_a):
                pass

        with tempfile.TemporaryDirectory() as certs:
            key, crt = os.path.join(certs, "k.pem"), os.path.join(certs, "c.pem")
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", key, "-out", crt, "-days", "1",
                 "-nodes", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"],
                capture_output=True, check=True,
            )
            srv = http.server.HTTPServer(("127.0.0.1", 0), H)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(crt, key)
            srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            port = srv.server_address[1]
            tmp = tempfile.mkdtemp()
            try:
                scope = make_scope(tmp, port)
                proxy = MitmProxy(scope, root=tmp, port=8100).start()
                ca = os.path.join(tmp, "mitm-conf", "mitmproxy-ca-cert.pem")
                try:
                    out = subprocess.run(
                        ["curl", "-s", "--ssl-no-revoke", "--max-time", "15", "-x", proxy.env()["HTTP_PROXY"],
                         "--cacert", ca, f"https://127.0.0.1:{port}/"],
                        capture_output=True, text=True, env={**os.environ, **proxy.env()},
                    )
                    self.assertIn(token, out.stdout)
                finally:
                    proxy.stop()
                entries = proxy.har()["log"]["entries"]
                self.assertTrue(entries)
                self.assertIn(token, entries[0]["response"]["content"].get("text", ""))
            finally:
                srv.shutdown()


class KeyTest(unittest.TestCase):
    """The trust root must survive its own storage format."""

    def test_key_roundtrips_whitespace_bytes(self):
        from unittest import mock

        import hx.util as util

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(util.secrets, "token_bytes", return_value=b"\n" * 32):
                first = util.signing_key(tmp)
                second = util.signing_key(tmp)
            self.assertEqual(first, second)
            self.assertEqual(len(first), 32)

    def test_scope_validates_under_a_nasty_key(self):
        from unittest import mock

        import hx.util as util

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(util.secrets, "token_bytes", return_value=b" " * 32):
                make_scope(tmp, 9999)
                loaded = Scope.load(os.path.join(tmp, "scope.json"))
            self.assertEqual(loaded.targets[0].port, 9999)


class LedgerTest(unittest.TestCase):
    def test_only_accepted_verdicts_prove(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(os.path.join(tmp, "ledger.jsonl"))
            claim = ledger.assert_claim("GET /profile/bob", "alice can read bob's profile")
            self.assertEqual(claim["status"], "hypothesis")
            ledger.attach(claim["id"], {"status": "proven", "grade": "C", "reason": "weak"})
            self.assertEqual(ledger.get(claim["id"])["status"], "observed")
            ledger.attach(claim["id"], {"status": "proven", "grade": "A", "reason": "nonce + 404 control"})
            self.assertEqual(ledger.get(claim["id"])["status"], "proven")

    def test_refutation_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(os.path.join(tmp, "ledger.jsonl"))
            claim = ledger.assert_claim("s", "p")
            ledger.attach(claim["id"], {"status": "refuted", "grade": "B", "reason": "no hit"})
            self.assertEqual(ledger.get(claim["id"])["status"], "refuted")


class OracleIntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vuln = LabServer(patched=False).start()
        cls.patched = LabServer(patched=True).start()
        cls.canary = Canary().start()

    @classmethod
    def tearDownClass(cls):
        cls.vuln.stop()
        cls.patched.stop()
        cls.canary.stop()

    def ctx(self, tmp, port, second_origin=False):
        scope = make_scope(tmp, port, second_origin=second_origin)
        return oracles.Ctx(scope, Evidence(tmp), canary=self.canary, timeout=5)

    def _body_params(self, base, path, graphql=False, inline=False):
        params = {
            "base": base,
            "path_other": path,
            "path_own": path,
            "path_missing": path,
            "headers_a": {"Cookie": "sid=alice"},
            "headers_b": {"Cookie": "sid=bob"},
        }
        if not graphql:
            params.update(body_other={"id": "bob"}, body_own={"id": "alice"}, body_missing={"id": "nobody"})
            return params
        if inline:
            other = {"query": '{ profile(id: "bob") { id nonce } }'}
            own = {"query": '{ profile(id: "alice") { id nonce } }'}
            missing = {"query": '{ profile(id: "nobody") { id nonce } }'}
        else:
            query = "query ($id: ID!) { profile(id: $id) { id nonce } }"
            other = {"query": query, "variables": {"id": "bob"}}
            own = {"query": query, "variables": {"id": "alice"}}
            missing = {"query": query, "variables": {"id": "nobody"}}
        params.update(body_other=other, body_own=own, body_missing=missing, nonce_path="data.profile.nonce")
        return params

    def _case_params(self, name, base):
        from hx import bench

        return next(case for case in bench.CASES if case.name == name).resolved(base)

    def test_idor_proven_on_vulnerable(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            ev, v = oracles.get("idor.differential").run(
                ctx,
                {
                    "base": self.vuln.base,
                    "path_other": "/profile/bob",
                    "path_own": "/profile/alice",
                    "headers_a": {"Cookie": "sid=alice"},
                    "headers_b": {"Cookie": "sid=bob"},
                },
            )
            self.assertEqual(v.status, "proven", v.reason)
            self.assertEqual(v.grade, "A")
            self.assertEqual(v.as_dict()["finding_key"], "idor|127.0.0.1:%d|/profile/{id}" % self.vuln.port)

    def test_idor_refuted_on_patched(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.patched.port)
            _, v = oracles.get("idor.differential").run(
                ctx,
                {
                    "base": self.patched.base,
                    "path_other": "/profile/bob",
                    "path_own": "/profile/alice",
                    "headers_a": {"Cookie": "sid=alice"},
                },
            )
            self.assertEqual(v.status, "refuted", v.reason)

    def test_idor_refuses_an_app_with_no_auth_boundary(self):
        """Open data is not broken object-level authorization. This is the classic false positive."""
        open_app = LabServer(require_auth=False).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ctx = self.ctx(tmp, open_app.port)
                _, v = oracles.get("idor.differential").run(
                    ctx,
                    {"base": open_app.base, "path_other": "/profile/bob", "path_own": "/profile/alice",
                     "headers_a": {"Cookie": "sid=alice"}},
                )
                self.assertEqual(v.status, "unprovable", v.reason)
                self.assertIn("no authentication boundary", v.reason)
        finally:
            open_app.stop()

    def test_body_idor_proven_refuted_and_replay(self):
        for server, expected in ((self.vuln, "proven"), (self.patched, "refuted")):
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as tmp:
                ctx = self.ctx(tmp, server.port)
                ev, verdict = oracles.get("idor.differential").run(
                    ctx, self._body_params(server.base, "/api/profile"), stability=1
                )
                self.assertEqual(verdict.status, expected, verdict.reason)
                self.assertEqual(verdict.grade, "A")
                self.assertEqual(
                    ev["exchanges"]["a_other"]["request_headers"].get("Content-Type"), "application/json"
                )
                self.assertTrue(verdict.finding_key.endswith("|/api/profile#profile"))
                if expected == "proven":
                    replayed = oracles.get("idor.differential").decide(json.loads(json.dumps(ev)))
                    self.assertEqual((replayed.status, replayed.grade), (verdict.status, verdict.grade))

    def test_graphql_idor_proven_refuted_inline_and_canonical_key(self):
        for server, expected in ((self.vuln, "proven"), (self.patched, "refuted")):
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as tmp:
                ctx = self.ctx(tmp, server.port)
                ev, verdict = oracles.get("idor.differential").run(
                    ctx, self._body_params(server.base, "/graphql", graphql=True), stability=1
                )
                self.assertEqual(verdict.status, expected, verdict.reason)
                self.assertEqual(verdict.grade, "A")
                self.assertTrue(verdict.finding_key.endswith("|/graphql#data.profile"))
                if expected == "proven":
                    replayed = oracles.get("idor.differential").decide(json.loads(json.dumps(ev)))
                    self.assertEqual((replayed.status, replayed.grade), (verdict.status, verdict.grade))
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            _, verdict = oracles.get("idor.differential").run(
                ctx, self._body_params(self.vuln.base, "/graphql", graphql=True, inline=True), stability=1
            )
            self.assertEqual(verdict.status, "proven", verdict.reason)
            via_field = self._body_params(self.vuln.base, "/graphql", graphql=True)
            via_field["nonce_field"] = via_field.pop("nonce_path")
            _, field_verdict = oracles.get("idor.differential").run(ctx, via_field, stability=1)
            self.assertEqual(field_verdict.status, "proven", field_verdict.reason)
            self.assertEqual(verdict.finding_key, field_verdict.finding_key)
            other = self._body_params(self.vuln.base, "/graphql", graphql=True)
            other["nonce_path"] = "data.viewer.profile.nonce"
            other_key = oracles.get("idor.differential").finding_key(other)
            self.assertNotEqual(verdict.finding_key, other_key)
            self.assertTrue(other_key.endswith("|/graphql#data.viewer.profile"))
            labelled = self._body_params(self.vuln.base, "/graphql", graphql=True)
            labelled["operation"] = "GetProfile"
            self.assertEqual(verdict.finding_key, oracles.get("idor.differential").finding_key(labelled))

    def test_graphql_public_object_is_unprovable(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            _, verdict = oracles.get("idor.differential").run(
                ctx, self._body_params(self.vuln.base, "/graphql/public", graphql=True), stability=1
            )
            self.assertEqual(verdict.status, "unprovable", verdict.reason)
            self.assertIn("no authentication boundary", verdict.reason)

    def test_graphql_alias_and_owner_controls_cannot_be_guessed(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            ev, verdict = oracles.get("idor.differential").run(
                ctx, self._body_params(self.vuln.base, "/graphql", graphql=True), stability=1
            )
            self.assertEqual(verdict.status, "proven", verdict.reason)
            expectations = {
                "a_missing": ("refuted", "missing-object"),
                "a_other": ("unprovable", "ambiguous nonce"),
            }
            for arm, (status, reason) in expectations.items():
                with self.subTest(arm=arm):
                    aliased = json.loads(json.dumps(ev))
                    if arm == "a_missing":
                        body = {"data": {"profile": None, "alias": {"nonce": "leaked"}}}
                    else:
                        body = json.loads(aliased["exchanges"][arm]["body"])
                        body["data"]["alias"] = {"nonce": "other"}
                    aliased["exchanges"][arm]["body"] = json.dumps(body)
                    alias_verdict = oracles.get("idor.differential").decide(aliased)
                    self.assertEqual(alias_verdict.status, status, alias_verdict.reason)
                    self.assertIn(reason, alias_verdict.reason)
            wrong_owner = json.loads(json.dumps(ev))
            wrong_owner["exchanges"]["b_other"]["body"] = wrong_owner["exchanges"]["a_own"]["body"]
            owner_verdict = oracles.get("idor.differential").decide(wrong_owner)
            self.assertEqual(owner_verdict.status, "refuted", owner_verdict.reason)
            self.assertIn("owner control", owner_verdict.reason)

    def test_body_mode_requires_controls(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            with self.subTest(missing="bodies"):
                with self.assertRaises(ValueError) as caught:
                    oracles.get("idor.differential").run(
                        ctx,
                        {"base": self.vuln.base, "path_other": "/api/profile", "body_other": {"id": "bob"}},
                        stability=1,
                    )
                self.assertIn("body_own", str(caught.exception))
                self.assertIn("body_missing", str(caught.exception))
            with self.subTest(missing="owner"):
                params = self._body_params(self.vuln.base, "/api/profile")
                del params["headers_b"]
                with self.assertRaisesRegex(ValueError, "identity_b or headers_b"):
                    oracles.get("idor.differential").run(ctx, params, stability=1)

    def test_body_mode_oversized_response_is_unprovable(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            ev, verdict = oracles.get("idor.differential").run(
                ctx, self._body_params(self.vuln.base, "/graphql", graphql=True), stability=1
            )
            self.assertEqual(verdict.status, "proven", verdict.reason)
            ev["exchanges"]["a_other"]["body_artifact"] = "art_large"
            truncated = oracles.get("idor.differential").decide(ev)
            self.assertEqual(truncated.status, "unprovable", truncated.reason)
            self.assertEqual(truncated.grade, "C")
            self.assertIn("inline evidence limit", truncated.reason)

    def test_ssrf_proven_on_vulnerable(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            _, v = oracles.get("ssrf.oob").run(
                ctx,
                {
                    "url_template": self.vuln.base + "/fetch?url={canary}/{nonce}",
                    "control_url": self.vuln.base + "/fetch",
                    "wait": 3,
                },
            )
            self.assertEqual(v.status, "proven", v.reason)
            self.assertEqual(v.grade, "A")

    def test_ssrf_refuted_on_patched(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.patched.port)
            _, v = oracles.get("ssrf.oob").run(
                ctx,
                {
                    "url_template": self.patched.base + "/fetch?url={canary}/{nonce}",
                    "control_url": self.patched.base + "/fetch",
                    "wait": 1,
                },
            )
            self.assertEqual(v.status, "refuted", v.reason)

    def test_oob_cmd_proven_refuted_and_replay(self):
        for server, expected in ((self.vuln, "proven"), (self.patched, "refuted")):
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as tmp:
                ctx = self.ctx(tmp, server.port)
                ev, verdict = oracles.get("oob.inject").run(
                    ctx,
                    {"kind": "cmd", "url_template": server.base + "/ping?host={payload}", "wait": 0.2},
                    stability=1,
                )
                self.assertEqual(verdict.status, expected, verdict.reason)
                self.assertEqual(verdict.grade, "A")
                self.assertIsNotNone(ev["control"])
                self.assertEqual(ev["control_hits"], [])
                self.assertIn(ev["canary"], ev["control_payload"])
                self.assertIn(ev["control_nonce"], ev["control_payload"])
                self.assertNotIn("$(", ev["control_payload"])
                self.assertTrue(verdict.finding_key.endswith("/ping#cmd"))
                replayed = oracles.get("oob.inject").decide(json.loads(json.dumps(ev)))
                self.assertEqual((replayed.status, replayed.grade), (verdict.status, verdict.grade))
                if expected == "proven":
                    self.assertEqual(ev["hits"][0]["headers"].get("user-agent"), "hxlab-cmd/1.0")

    def test_oob_xxe_proven_refuted_and_replay(self):
        for server, expected in ((self.vuln, "proven"), (self.patched, "refuted")):
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as tmp:
                ctx = self.ctx(tmp, server.port)
                ev, verdict = oracles.get("oob.inject").run(
                    ctx, {"kind": "xxe", "url_template": server.base + "/parse", "wait": 0.2}, stability=1
                )
                self.assertEqual(verdict.status, expected, verdict.reason)
                self.assertEqual(verdict.grade, "A")
                self.assertEqual(ev["main"]["request_headers"].get("Content-Type"), "application/xml")
                self.assertIn(ev["canary"], ev["control_payload"])
                self.assertIn(ev["control_nonce"], ev["control_payload"])
                self.assertNotIn("<!ENTITY", ev["control_payload"])
                self.assertTrue(verdict.finding_key.endswith("/parse#xxe"))
                replayed = oracles.get("oob.inject").decide(json.loads(json.dumps(ev)))
                self.assertEqual((replayed.status, replayed.grade), (verdict.status, verdict.grade))
                if expected == "proven":
                    self.assertEqual(ev["hits"][0]["headers"].get("user-agent"), "hxlab-xxe/1.0")

    def test_oob_backticks_and_missing_control_are_grade_b(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            _, verdict = oracles.get("oob.inject").run(
                ctx,
                {
                    "kind": "cmd",
                    "url_template": self.vuln.base + "/ping?host={payload}",
                    "payload_template": "`curl -s {canary}/{nonce}`",
                    "control": False,
                    "wait": 0.2,
                },
                stability=1,
            )
            self.assertEqual((verdict.status, verdict.grade), ("proven", "B"), verdict.reason)

    def test_oob_reflection_decoys_are_refuted(self):
        for kind, path in (("cmd", "/reflect?host={payload}"), ("xxe", "/reflect")):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                ctx = self.ctx(tmp, self.vuln.port)
                ev, verdict = oracles.get("oob.inject").run(
                    ctx, {"kind": kind, "url_template": self.vuln.base + path, "wait": 0.1}, stability=1
                )
                self.assertEqual(verdict.status, "refuted", verdict.reason)
                self.assertIn(ev["nonce"], ev["main"]["body"])
                self.assertEqual(ev["hits"], [])

    def test_oob_url_detonator_fires_the_non_vacuous_control(self):
        for kind, path in (("cmd", "/detonate?host={payload}"), ("xxe", "/detonate")):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                ctx = self.ctx(tmp, self.vuln.port)
                ev, verdict = oracles.get("oob.inject").run(
                    ctx, {"kind": kind, "url_template": self.vuln.base + path, "wait": 0.1}, stability=1
                )
                self.assertEqual(verdict.status, "inconclusive", verdict.reason)
                self.assertIn("inert control", verdict.reason)
                self.assertTrue(ev["hits"])
                self.assertTrue(ev["control_hits"])

    def test_oob_control_only_hit_is_never_silent_or_unreachable(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            ev, verdict = oracles.get("oob.inject").run(
                ctx,
                {"kind": "cmd", "url_template": self.vuln.base + "/fetch?url={payload}", "wait": 0.1},
                stability=1,
            )
            self.assertEqual(ev["hits"], [])
            self.assertTrue(ev["control_hits"])
            self.assertEqual(verdict.status, "inconclusive", verdict.reason)
            self.assertIn("inert control", verdict.reason)
            ev["main"]["url"] = "http://192.0.2.1/fetch"
            replayed = oracles.get("oob.inject").decide(ev)
            self.assertEqual(replayed.status, "inconclusive", replayed.reason)
            self.assertNotIn("unreachable", replayed.reason)

    def test_oob_real_truncated_response_is_inconclusive(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            ev, verdict = oracles.get("oob.inject").run(
                ctx,
                {"kind": "cmd", "url_template": self.vuln.base + "/ping?host={payload}&large=1", "wait": 0.1},
                stability=1,
            )
            self.assertTrue(ev["hits"])
            self.assertEqual(ev["control_hits"], [])
            self.assertTrue(ev["main"].get("body_artifact"))
            self.assertNotIn(ev["nonce"], ev["main"]["body"])
            self.assertEqual(verdict.status, "inconclusive", verdict.reason)
            self.assertIn("truncated", verdict.reason)

    def test_oob_attribution_guards_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            ev, verdict = oracles.get("oob.inject").run(
                ctx,
                {"kind": "cmd", "url_template": self.vuln.base + "/ping?host={payload}", "wait": 0.2},
                stability=1,
            )
            self.assertEqual(verdict.status, "proven", verdict.reason)
            mutations = []
            firing_control = json.loads(json.dumps(ev))
            firing_control["control_hits"] = firing_control["hits"]
            mutations.append((firing_control, "inert control"))
            harness_hit = json.loads(json.dumps(ev))
            harness_hit["hits"][0]["headers"]["user-agent"] = ctx.UA
            mutations.append((harness_hit, "own user-agent"))
            reflected = json.loads(json.dumps(ev))
            reflected["main"]["body"] = ev["nonce"]
            mutations.append((reflected, "reflected"))
            header_reflected = json.loads(json.dumps(ev))
            header_reflected["main"]["headers"]["x-echo"] = ev["nonce"]
            mutations.append((header_reflected, "reflected"))
            failed_control = json.loads(json.dumps(ev))
            failed_control["control"]["status"] = 0
            mutations.append((failed_control, "control request failed"))
            truncated = json.loads(json.dumps(ev))
            truncated["main"]["body_artifact"] = "art_large"
            mutations.append((truncated, "truncated"))
            for changed, reason in mutations:
                with self.subTest(reason=reason):
                    decided = oracles.get("oob.inject").decide(changed)
                    self.assertEqual(decided.status, "inconclusive", decided.reason)
                    self.assertIn(reason, decided.reason)

    def test_oob_http_error_control_is_usable_but_offhost_silence_is_not_refutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            ev, verdict = oracles.get("oob.inject").run(
                ctx,
                {"kind": "cmd", "url_template": self.vuln.base + "/ping?host={payload}", "wait": 0.1},
                stability=1,
            )
            self.assertEqual(verdict.status, "proven", verdict.reason)
            http_error = json.loads(json.dumps(ev))
            http_error["control"]["status"] = 503
            decided = oracles.get("oob.inject").decide(http_error)
            self.assertEqual((decided.status, decided.grade), ("proven", "A"), decided.reason)
            offhost = json.loads(json.dumps(ev))
            offhost["hits"] = []
            offhost["main"]["url"] = "http://192.0.2.1/ping"
            decided = oracles.get("oob.inject").decide(offhost)
            self.assertEqual(decided.status, "unprovable", decided.reason)
            self.assertIn("loopback canary", decided.reason)

    def test_oob_payload_validation_is_not_a_refutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            invalid = (
                {"kind": "cmd", "url_template": self.vuln.base + "/ping?host={payload}", "payload_template": "hx-{nonce}"},
                {"kind": "cmd", "url_template": self.vuln.base + "/ping?host={payload}", "payload_template": "$(curl {canary})"},
                {"kind": "xxe", "url_template": self.vuln.base + "/parse", "payload_template": "<root>{nonce}</root>"},
                {"kind": "xxe", "url_template": self.vuln.base + "/parse", "payload_template": "<root>&hx;</root>"},
                {"kind": "xxe", "url_template": self.vuln.base + "/parse",
                 "body": '<!DOCTYPE r [<!ENTITY e SYSTEM "{payload}">]><r>&e;</r>'},
                {"kind": "cmd", "url_template": self.vuln.base + "/ping?host=fixed"},
                {"kind": "other", "url_template": self.vuln.base + "/ping?host={payload}"},
            )
            for params in invalid:
                with self.subTest(params=params), self.assertRaises(ValueError):
                    oracles.get("oob.inject").run(ctx, params, stability=1)
            without_canary = oracles.Ctx(make_scope(tmp, self.vuln.port), Evidence(tmp))
            with self.assertRaisesRegex(ValueError, "canary listener"):
                oracles.get("oob.inject").run(
                    without_canary,
                    {"kind": "cmd", "url_template": self.vuln.base + "/ping?host={payload}"},
                    stability=1,
                )

    def test_oob_wait_window_counts_only_post_response_hits_inside_it(self):
        for delay, expected in ((0.05, "proven"), (0.3, "refuted")):
            with self.subTest(delay=delay), tempfile.TemporaryDirectory() as tmp:
                canary = mock.Mock()
                canary.hits = []
                canary.url.return_value = "http://127.0.0.1:9999"
                clock = mock.Mock()
                clock.now = 0.0
                clock.nonce = ""
                clock.time.side_effect = lambda: clock.now

                def sleep(seconds):
                    clock.now += seconds
                    if clock.now + 1e-9 >= delay and not canary.hits:
                        canary.hits.append({
                            "ts": clock.now, "path": "/" + clock.nonce, "method": "GET",
                            "headers": {"user-agent": "target/1.0"}, "client": "127.0.0.1",
                        })

                clock.sleep.side_effect = sleep
                ctx = mock.Mock()
                ctx.UA = "hx-harness/0.1"
                ctx.canary = canary
                ctx.evidence = Evidence(tmp)
                ctx.resolve_identity.return_value = {}
                ctx.canary_hits.side_effect = lambda since=None: [
                    hit for hit in canary.hits if since is None or hit["ts"] >= since
                ]

                def fetch(url, method, headers=None, body=None, follow=True):
                    if not clock.nonce:
                        value = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["host"][0]
                        clock.nonce = value.split("127.0.0.1:9999/", 1)[1][:16]
                    return {
                        **proof_response(200, "", "sha", request_headers=headers or {}),
                        "url": url, "method": method,
                    }

                ctx.fetch.side_effect = fetch
                with mock.patch("hx.oracles.time.time", side_effect=clock.time), \
                        mock.patch("hx.oracles.time.sleep", side_effect=clock.sleep):
                    _, verdict = oracles.get("oob.inject").run(
                        ctx,
                        {"kind": "cmd", "url_template": "http://127.0.0.1:8080/ping?host={payload}", "wait": 0.2},
                        stability=1,
                    )
                self.assertEqual(verdict.status, expected, verdict.reason)

    def test_oob_cli_starts_its_canary(self):
        from hx.cli import main

        with tempfile.TemporaryDirectory() as tmp:
            make_scope(tmp, self.vuln.port)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = main([
                    "--root", tmp, "oracle", "run", "oob.inject",
                    "--param", "kind=cmd",
                    "--param", f"url_template={self.vuln.base}/ping?host={{payload}}",
                    "--param", "wait=0.1", "--stability", "1",
                ])
            self.assertEqual(status, 0, output.getvalue())
            result = json.loads(output.getvalue())
            self.assertEqual((result["status"], result["grade"]), ("proven", "A"))

    @unittest.skipUnless(HAS_BROWSER, "no chromium: xss can only reach grade B")
    def test_xss_proven_with_browser(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            _, v = oracles.get("xss.execute").run(
                ctx, {"base": self.vuln.base, "path": "/comment", "view_path": "/"}
            )
            self.assertEqual(v.status, "proven", v.reason)
            self.assertEqual(v.grade, "A")

    def test_xss_refuted_on_patched(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.patched.port)
            _, v = oracles.get("xss.execute").run(
                ctx, {"base": self.patched.base, "path": "/comment", "view_path": "/"}
            )
            self.assertEqual(v.status, "refuted", v.reason)

    @unittest.skipUnless(HAS_BROWSER, "no Chromium/Chrome/Edge binary")
    def test_authenticated_xss_private_public_and_replay(self):
        for server, expected in ((self.vuln, "proven"), (self.patched, "refuted")):
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as tmp:
                ctx = self.ctx(tmp, server.port)
                ev, verdict = oracles.get("xss.execute").run(
                    ctx, self._case_params("authxss", server.base), stability=1
                )
                self.assertEqual(verdict.status, expected, verdict.reason)
                self.assertEqual(verdict.grade, "A")
                replayed = oracles.get("xss.execute").decide(json.loads(json.dumps(ev)))
                self.assertEqual((replayed.status, replayed.grade), (verdict.status, verdict.grade))
                if expected == "proven":
                    self.assertIn("alice-sealed-nonce", ev["dom"])
                    self.assertNotIn("alice-sealed-nonce", ev["anonymous_dom"] or "")
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            _, verdict = oracles.get("xss.execute").run(
                ctx, self._case_params("gate.browser-xss-public", self.vuln.base), stability=1
            )
            self.assertEqual(verdict.status, "unprovable", verdict.reason)

    @unittest.skipUnless(HAS_BROWSER, "no Chromium/Chrome/Edge binary")
    def test_browser_cors_private_public_identity_guards_and_replay(self):
        for server, expected in ((self.vuln, "proven"), (self.patched, "refuted")):
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as tmp:
                ctx = self.ctx(tmp, server.port, second_origin=True)
                ev, verdict = oracles.get("browser.identity").run(
                    ctx, self._case_params("corsbrowser", server.base), stability=1
                )
                self.assertEqual(verdict.status, expected, verdict.reason)
                self.assertEqual(verdict.grade, "A")
                replayed = oracles.get("browser.identity").decide(json.loads(json.dumps(ev)))
                self.assertEqual((replayed.status, replayed.grade), (verdict.status, verdict.grade))
                if expected == "proven":
                    self.assertTrue(oracles._browser_identity(
                        ev["dom"], "alice-sealed-nonce", ev["attack_http"]["body"]
                    ))
                    self.assertTrue(oracles._browser_result_text(
                        ev["dom"], "alice-sealed-nonce", ev["attack_http"]["body"]
                    ))
                    network = [e for e in ctx.evidence.events() if e["type"] == "browser.network"]
                    self.assertTrue(network)
                    self.assertTrue(any(
                        "api/private" in decision["target"]
                        for event in network for decision in event["decisions"]
                    ))
                    anonymous = json.loads(json.dumps(ev))
                    anonymous["anonymous_dom"] = anonymous["dom"]
                    self.assertEqual(oracles.get("browser.identity").decide(anonymous).status, "unprovable")
                    no_identity = json.loads(json.dumps(ev))
                    no_identity["dom"] = no_identity["dom"].replace(
                        'data-hx-identity="alice-sealed-nonce"', 'data-hx-identity="other"'
                    )
                    self.assertEqual(oracles.get("browser.identity").decide(no_identity).status, "inconclusive")
                    no_result = json.loads(json.dumps(ev))
                    no_result["dom"] = no_result["dom"].replace('<pre id="result">', '<pre id="other">')
                    self.assertEqual(oracles.get("browser.identity").decide(no_result).status, "unprovable")
                    truncated = json.loads(json.dumps(ev))
                    truncated["attack_http"]["body_artifact"] = "art_large"
                    self.assertEqual(oracles.get("browser.identity").decide(truncated).status, "inconclusive")
                    missing_origin = json.loads(json.dumps(ev))
                    for decision in missing_origin["browser_decisions"]:
                        if "api/private" in decision["target"]:
                            decision["origin"] = ""
                    self.assertEqual(oracles.get("browser.identity").decide(missing_origin).status, "inconclusive")
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port, second_origin=True)
            _, verdict = oracles.get("browser.identity").run(
                ctx, self._case_params("gate.browser-cors-public", self.vuln.base), stability=1
            )
            self.assertEqual(verdict.status, "unprovable", verdict.reason)

    @unittest.skipUnless(HAS_BROWSER, "no Chromium/Chrome/Edge binary")
    def test_browser_csrf_state_controls_no_effect_and_replay(self):
        for patched, expected in ((False, "proven"), (True, "refuted")):
            server = LabServer(patched=patched).start()
            try:
                with self.subTest(expected=expected), tempfile.TemporaryDirectory() as tmp:
                    ctx = self.ctx(tmp, server.port, second_origin=True)
                    ev, verdict = oracles.get("browser.identity").run(
                        ctx, self._case_params("csrf", server.base), stability=1
                    )
                    self.assertEqual(verdict.status, expected, verdict.reason)
                    self.assertEqual(verdict.grade, "A")
                    replayed = oracles.get("browser.identity").decide(json.loads(json.dumps(ev)))
                    self.assertEqual((replayed.status, replayed.grade), (verdict.status, verdict.grade))
                    if expected == "proven":
                        after = json.loads(ev["after"]["body"])
                        self.assertEqual(after["email"], ev["value"])
                        self.assertIn(ev["nonce"], after["email"])
                        anonymous = json.loads(json.dumps(ev))
                        control_body = json.loads(anonymous["after_control"]["body"])
                        control_body["email"] = "anonymous@lab.invalid"
                        anonymous["after_control"]["body"] = json.dumps(control_body)
                        self.assertEqual(oracles.get("browser.identity").decide(anonymous).status, "unprovable")
                        unattributed = json.loads(json.dumps(ev))
                        after_body = json.loads(unattributed["after"]["body"])
                        after_body["email"] = "other@lab.invalid"
                        unattributed["after"]["body"] = json.dumps(after_body)
                        self.assertEqual(oracles.get("browser.identity").decide(unattributed).status, "inconclusive")
                        no_identity = json.loads(json.dumps(ev))
                        no_identity["dom"] = no_identity["dom"].replace(
                            'data-hx-identity="alice-sealed-nonce"', 'data-hx-identity="other"'
                        )
                        self.assertEqual(oracles.get("browser.identity").decide(no_identity).status, "inconclusive")
                        missing_origin = json.loads(json.dumps(ev))
                        for decision in missing_origin["browser_decisions"]:
                            if "account/email" in decision["target"]:
                                decision["origin"] = ""
                        self.assertEqual(oracles.get("browser.identity").decide(missing_origin).status, "inconclusive")
            finally:
                server.stop()
        server = LabServer(patched=False).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ctx = self.ctx(tmp, server.port, second_origin=True)
                _, verdict = oracles.get("browser.identity").run(
                    ctx, self._case_params("decoy.csrf-no-effect", server.base), stability=1
                )
                self.assertEqual(verdict.status, "refuted", verdict.reason)
        finally:
            server.stop()

    def test_authenticated_xss_validates_before_writing(self):
        server = LabServer(patched=False).start()
        try:
            for invalid in ("marker", "next"):
                with self.subTest(invalid=invalid), tempfile.TemporaryDirectory() as tmp:
                    ctx = self.ctx(tmp, server.port)
                    params = self._case_params("authxss", server.base)
                    if invalid == "marker":
                        del params["identity_marker"]
                    else:
                        params["login_url"] = params["login_url"].replace("{next}", "")
                    with self.assertRaises(ValueError):
                        oracles.get("xss.execute").run(ctx, params, stability=1)
                    self.assertEqual(server.lab.comments, [])
        finally:
            server.stop()

    def test_browser_runtime_markers_exclude_static_source(self):
        nonce = "abc123"
        static = f'<div data-hx="{nonce}"></div><script>document.documentElement.setAttribute(\'data-hx\',\'{nonce}\')</script>'
        ev = {
            "nonce": nonce, "login_url": None,
            "page": proof_response(200, static, "sha"),
            "dom": f'<html data-hx="{nonce}"><body>{static}</body></html>',
        }
        verdict = oracles.get("xss.execute").decide(ev)
        self.assertNotEqual(verdict.status, "proven", verdict.reason)
        self.assertFalse(oracles._runtime_attribute(
            f'<html data-hx="{nonce}">', f'<div data-hx="{nonce}">', "data-hx", nonce
        ))
        self.assertTrue(oracles._runtime_attribute(
            f'<html data-hx="{nonce}">', "<script>run()</script>", "data-hx", nonce
        ))
        truncated = json.loads(json.dumps(ev))
        truncated["page"]["body_artifact"] = "art_large"
        self.assertEqual(oracles.get("xss.execute").decide(truncated).status, "inconclusive")
        with mock.patch.object(oracles, "browser_executable", return_value="/chrome"), \
                mock.patch.object(oracles.subprocess, "run") as run:
            run.return_value = mock.Mock(stdout="<html>Á</html>", stderr="")
            dom, error, decisions = oracles._browser_dom("http://127.0.0.1/")
            self.assertEqual(dom, "<html>Á</html>")
            self.assertEqual(error, "")
            self.assertEqual(decisions, [])
            self.assertEqual(run.call_args.kwargs["encoding"], "utf-8")
            self.assertEqual(run.call_args.kwargs["errors"], "replace")

    def test_browser_identity_validates_params_and_second_origin_scope(self):
        for name in ("corsbrowser", "csrf"):
            with self.subTest(same_origin=name), tempfile.TemporaryDirectory() as tmp:
                ctx = self.ctx(tmp, self.vuln.port, second_origin=True)
                params = self._case_params(name, self.vuln.base)
                params["attack_url"] = params["attack_url"].replace("localhost", "127.0.0.1")
                with self.assertRaisesRegex(ValueError, "differ from the target origin"):
                    oracles.get("browser.identity").run(ctx, params, stability=1)
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            with self.assertRaises(PermissionError):
                oracles.get("browser.identity").run(
                    ctx, self._case_params("corsbrowser", self.vuln.base), stability=1
                )
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port, second_origin=True)
            params = self._case_params("corsbrowser", self.vuln.base)
            params["attack_url"] = params["attack_url"].replace("&identity={identity}", "")
            with self.assertRaisesRegex(ValueError, "identity"):
                oracles.get("browser.identity").run(ctx, params, stability=1)
            params = self._case_params("corsbrowser", self.vuln.base)
            del params["headers_a"]
            with self.assertRaisesRegex(ValueError, "identity_a or headers_a"):
                oracles.get("browser.identity").run(ctx, params, stability=1)

    def test_replay_matches_recorded_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            ev, v = oracles.get("idor.differential").run(
                ctx,
                {"base": self.vuln.base, "path_other": "/profile/bob", "path_own": "/profile/alice",
                 "headers_a": {"Cookie": "sid=alice"}},
            )
            replayed = oracles.get("idor.differential").decide(json.loads(json.dumps(ev)))
            self.assertEqual((replayed.status, replayed.grade), (v.status, v.grade))

    def test_scope_denied_http_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            with self.assertRaises(PermissionError):
                ctx.fetch("http://example.com/")

    def test_http_diff_refutes_identical_responses(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            _, v = oracles.get("http.diff").run(
                ctx, {"url_template": self.vuln.base + "/health?x={value}", "value": "1", "repeats": 2}
            )
            self.assertEqual(v.status, "refuted", v.reason)

    def test_classproof_cases_prove_and_replay_with_class_scoped_keys(self):
        from hx import bench

        cases = [c for c in bench.seeded_cases() if c.oracle == "http.classproof"]
        self.assertEqual(len(cases), 8)
        for case in cases:
            with self.subTest(case=case.name), tempfile.TemporaryDirectory() as tmp:
                ctx = self.ctx(tmp, self.vuln.port)
                params = case.resolved(self.vuln.base)
                oracle = oracles.get(case.oracle)
                ev, verdict = oracle.run(ctx, params, stability=1)
                self.assertEqual((verdict.status, verdict.grade), ("proven", "A"), verdict.reason)
                self.assertTrue(verdict.finding_key.startswith(params["class"] + "|"), verdict.finding_key)
                replayed = oracle.decide(json.loads(json.dumps(ev)))
                self.assertEqual((replayed.status, replayed.grade), (verdict.status, verdict.grade))
                if params["class"] == "cache":
                    self.assertEqual(len(ev["control"]), 3)
                if params["class"] == "jwt":
                    self.assertEqual(ev["baseline"][0]["status"], 401)

    def test_sqli_classproof_refuses_innocent_words(self):
        self.assertTrue(oracles._sql_predicate_shape("1 AND 1=1"))
        self.assertTrue(oracles._sql_predicate_shape("1 OR 1"))
        self.assertTrue(oracles._sql_predicate_shape("alice' AND '1'='1'"))
        self.assertFalse(oracles._sql_predicate_shape("alice' AND '1'='1"),
                         "an unterminated quote is malformed SQL, not a refutation")
        self.assertFalse(oracles._sql_predicate_shape("alice AND bob"))
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            _, verdict = oracles.get("http.classproof").run(ctx, {
                "class": "sqli",
                "url_template": self.vuln.base + "/search?q={value}",
                "value": "alice",
                "benign": "bob",
                "baseline": "alice",
                "marker": "alice",
                "repeats": 1,
            }, stability=1)
            self.assertEqual(verdict.status, "unprovable", verdict.reason)
            self.assertIn("boolean predicate", verdict.reason)

    def test_classproof_accepts_string_headers_and_encodes_raw_ssti_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            _, host = oracles.get("http.classproof").run(ctx, {
                "class": "host", "url_template": self.vuln.base + "/reset?email=alice@lab.invalid",
                "marker": "/reset?token=", "headers_test": "Host: evil.invalid",
                "headers_control": f"Host: 127.0.0.1:{self.vuln.port}", "repeats": 1,
            }, stability=1)
            self.assertEqual(host.status, "proven", host.reason)
            _, ssti = oracles.get("http.classproof").run(ctx, {
                "class": "ssti", "url_template": self.vuln.base + "/render?tpl={value}",
                "value": "{{7*7}}", "benign": "{{7*8}}", "expect": "49", "benign_expect": "56",
                "repeats": 1,
            }, stability=1)
            self.assertEqual(ssti.status, "proven", ssti.reason)

    def test_redirect_proof_rejects_same_origin_destinations(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            _, verdict = oracles.get("http.classproof").run(ctx, {
                "class": "redirect", "url_template": self.vuln.base + "/go?next={value}",
                "value": self.vuln.base + "/a", "benign": "/", "baseline": self.vuln.base + "/b",
                "follow": False, "repeats": 1,
            }, stability=1)
            self.assertEqual(verdict.status, "unprovable", verdict.reason)
            self.assertIn("differ from the target origin", verdict.reason)

    def test_cache_proof_uses_a_fresh_key_after_page_was_cached(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            oracles.http(self.vuln.base + "/page", headers={"X-Forwarded-Host": "stale.invalid"})
            _, verdict = oracles.get("http.classproof").run(ctx, {
                "class": "cache", "url_template": self.vuln.base + "/page",
                "marker": "hx.invalid", "headers_test": {"X-Forwarded-Host": "hx.invalid"},
                "headers_control": {}, "repeats": 1,
            }, stability=1)
            self.assertEqual(verdict.status, "proven", verdict.reason)

    def test_cache_classproof_refuses_reflection_without_persistence(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            _, verdict = oracles.get("http.classproof").run(ctx, {
                "class": "cache",
                "url_template": self.vuln.base + "/reset?email=alice@lab.invalid",
                "control_url": self.vuln.base + "/reset?email=bob@lab.invalid&clean={nonce}",
                "marker": "evil.invalid",
                "headers_test": {"Host": "evil.invalid"},
                "headers_control": {"Host": "lab.invalid"},
            }, stability=1)
            self.assertEqual(verdict.status, "refuted", verdict.reason)
            self.assertIn("victim", verdict.reason)

    def test_jwt_classproof_accepts_redirect_refusals(self):
        from hx import bench

        ev = {
            "kind": "jwt",
            "values": {"marker": "panel", "expect_alg": "none"},
            "test": [proof_response(200, "panel", "t", request_headers={"Authorization": "Bearer " + bench.jwt_none()})],
            "control": [proof_response(302, "", "c", headers={"location": "/login"})],
            "baseline": [proof_response(302, "", "a", headers={"location": "/login"})],
        }
        verdict = oracles.get("http.classproof").decide(ev)
        self.assertEqual((verdict.status, verdict.grade), ("proven", "A"), verdict.reason)

    def test_jwt_classproof_merges_identity_into_token_arms(self):
        from hx import bench

        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            params = bench.cases(["auth"])[0].resolved(self.vuln.base)
            params.update(headers_a={"Cookie": "sid=alice"}, repeats=1)
            ev, verdict = oracles.get("http.classproof").run(ctx, params, stability=1)
            self.assertEqual(verdict.status, "proven", verdict.reason)
            for arm in ("test", "control"):
                self.assertEqual(ev[arm][0]["request_headers"].get("Cookie"), "sid=alice")
            self.assertNotIn("Cookie", ev["baseline"][0]["request_headers"])

    def test_cache_classproof_allows_dynamic_victim_bodies(self):
        ev = {
            "kind": "cache",
            "values": {"marker": "evil.invalid"},
            "baseline": [proof_response(200, "clean", "clean")],
            "test": [proof_response(200, "evil.invalid", "attack")],
            "control": [
                proof_response(200, "evil.invalid csrf-1", "v1"),
                proof_response(200, "evil.invalid csrf-2", "v2"),
            ],
        }
        verdict = oracles.get("http.classproof").decide(ev)
        self.assertEqual((verdict.status, verdict.grade), ("proven", "A"), verdict.reason)
        self.assertIn("2/2", verdict.reason)

    def test_traversal_classproof_accepts_soft_404(self):
        ev = {
            "kind": "traversal",
            "values": {
                "value": "../secret.txt", "benign": "../missing.txt", "baseline": "readme.txt",
                "marker": "lab-secret",
            },
            "test": [proof_response(200, "lab-secret", "t")],
            "control": [proof_response(200, "missing", "c")],
            "baseline": [proof_response(200, "public", "b")],
        }
        verdict = oracles.get("http.classproof").decide(ev)
        self.assertEqual((verdict.status, verdict.grade), ("proven", "A"), verdict.reason)

    def test_patched_jwt_twin_verifies_hs256(self):
        from lab.app import Lab, _b64, _make_jwt

        forged = _b64({"alg": "HS256", "typ": "JWT"}) + "." + _b64({"sub": "admin", "role": "admin"}) + ".forged"
        self.assertTrue(Lab(patched=False).admin_ok("Bearer " + forged))
        self.assertFalse(Lab(patched=True).admin_ok("Bearer " + forged))
        self.assertTrue(Lab(patched=True).admin_ok("Bearer " + _make_jwt("HS256")))

    def test_http_diff_rejects_zero_repeats(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self.ctx(tmp, self.vuln.port)
            with self.assertRaises(ValueError):
                oracles.get("http.diff").run(ctx, {
                    "url_template": self.vuln.base + "/health?x={value}",
                    "repeats": 0,
                }, stability=1)


class ExecTest(unittest.TestCase):
    def test_shim_is_lf_only_with_forward_slashes(self):
        from hx.exec import install_shim

        with tempfile.TemporaryDirectory() as tmp:
            bindir = install_shim(os.path.join(tmp, ".hx"))
            with open(os.path.join(bindir, "hx"), "rb") as f:
                raw = f.read()
            self.assertTrue(raw.startswith(b"#!/bin/sh\n"), "shebang must be LF-only or shells reject it")
            self.assertNotIn(b"\r", raw)
            self.assertNotIn(b"\\", raw, "backslashes break shell quoting of the python path")

    @unittest.skipUnless(os.name == "nt" and os.path.exists(r"C:\Program Files\Git\usr\bin\bash.exe"),
                         "needs Git for Windows")
    def test_windows_shell_prefers_git_bash_over_wsl(self):
        from hx.exec import _windows_shell

        shell = _windows_shell()
        self.assertIsNotNone(shell)
        self.assertTrue(shell.replace("\\", "/").lower().endswith("git/usr/bin/bash.exe"), shell)

    @unittest.skipUnless(os.name == "nt" and os.path.exists(r"C:\Program Files\Git\usr\bin\bash.exe"),
                         "needs Git for Windows")
    def test_git_coreutils_are_on_shell_path(self):
        git_dir = os.path.dirname(shutil.which("git") or "")
        if not git_dir:
            self.skipTest("git not on PATH")
        tmp = tempfile.mkdtemp()
        try:
            scope = make_scope(tmp, 9999)
            ev = Evidence(tmp)
            saved = os.environ.pop("PATH", "")
            os.environ["PATH"] = r"C:\Windows\System32;C:\Windows" + os.pathsep + git_dir
            try:
                res = run_bash("head -c 0 </dev/null; tail --version | head -1; echo coreutils-ok",
                               scope=scope, evidence=ev, cwd=tmp)
            finally:
                os.environ["PATH"] = saved
            self.assertEqual(res["exit_code"], 0, res["output"])
            self.assertIn("coreutils-ok", res["output"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)  # pipeline grandchildren may linger briefly on Windows

    def test_timeout_kills_the_whole_command_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, 9999)
            ev = Evidence(tmp)
            started = __import__("time").time()
            res = run_bash(
                'python3 -c "import subprocess; subprocess.run([\'python3\', \'-c\', \'import time; time.sleep(30)\'])"',
                scope=scope, evidence=ev, cwd=tmp, timeout=1.0,
            )
            elapsed = __import__("time").time() - started
            self.assertEqual(res["exit_code"], 124, res["output"])
            self.assertIn("timeout after 1.0s", res["output"])
            self.assertLess(elapsed, 15, "a surviving child must not keep the shell pipes open")

    def test_scope_denies_before_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, 9999)
            ev = Evidence(tmp)
            res = run_bash("curl -s http://example.com/", scope=scope, evidence=ev, cwd=tmp)
            self.assertTrue(res.get("denied"))
            self.assertEqual(res["exit_code"], 126)

    @unittest.skipIf(os.name == "nt", "POSIX session IDs are unavailable on Windows")
    def test_shell_cannot_signal_the_harness(self):
        """The agent runs in its own process group, so pkill -f cannot take us down with it."""
        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, 9999)
            ev = Evidence(tmp)
            res = run_bash('python3 -c "import os; print(os.getsid(0))"', scope=scope, evidence=ev, cwd=tmp)
            child_sid = int(res["output"].strip().splitlines()[-1])
            self.assertNotEqual(child_sid, os.getsid(0), "child must not share the harness session")

    def test_large_output_becomes_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, 9999)
            ev = Evidence(tmp)
            res = run_bash("python3 -c \"print('A'*20000)\"", scope=scope, evidence=ev, cwd=tmp)
            self.assertFalse(res.get("denied"))
            self.assertEqual(res["exit_code"], 0)
            self.assertIn("artifact", res)
            self.assertIn("[full output: artifact", res["output"])
            self.assertGreater(len(ev.artifact_text(res["artifact"])), 19000)

    def test_credentials_never_reach_the_shell(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, 9999)
            ev = Evidence(tmp)
            old = dict(os.environ)
            os.environ.update(
                {"MISTRAL_API_KEY": "mstrl_leak", "ANTHROPIC_API_KEY": "sk-leak",
                 "AWS_SECRET_ACCESS_KEY": "leak", "MY_TOKEN": "leak", "HX_SIGNING_KEY": "leak"}
            )
            try:
                res = run_bash("env", scope=scope, evidence=ev, cwd=tmp)
            finally:
                os.environ.clear()
                os.environ.update(old)
            for leaked in ("mstrl_leak", "sk-leak", "MY_TOKEN", "HX_SIGNING_KEY"):
                self.assertNotIn(leaked, res["output"])
            self.assertIn("PATH=", res["output"])

    def test_loop_runs_a_turn(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, 9999)
            ev = Evidence(tmp)
            ledger = Ledger(os.path.join(tmp, "ledger.jsonl"))
            provider = StubProvider(
                [
                    Resp("", [ToolCall("c1", "bash", {"cmd": "echo hello-from-loop"})], {"in": 10, "out": 5}),
                    Resp("done: nothing more to prove", [], {"in": 5, "out": 5}),
                ]
            )
            seen_results = []
            out = run_agent(
                "say hello", scope=scope, evidence=ev, ledger=ledger, provider=provider, cwd=tmp, max_steps=4,
                on_tool_result=lambda s, c, r: seen_results.append((s, c.id, r.get("output", ""))),
            )
            self.assertEqual(len(seen_results), 1)
            self.assertIn("hello-from-loop", seen_results[0][2])
            self.assertEqual(out["stop"], "model_done")
            self.assertEqual(out["usage"]["in"], 15)
            types = [e["type"] for e in ev.events()]
            self.assertEqual(types[0], "run.start")
            self.assertIn("tool.result", types)
            self.assertEqual(types[-1], "run.end")
            tool_msgs = [m for m in provider.calls[-1] if m["role"] == "tool"]
            self.assertIn("hello-from-loop", tool_msgs[0]["content"])
            self.assertIn("steps_left=3", tool_msgs[0]["content"])
            self.assertIn("verdictless=0", tool_msgs[0]["content"])

    def test_loop_config_cap_applies_mid_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, 9999)
            ev = Evidence(tmp)
            ledger = Ledger(os.path.join(tmp, "ledger.jsonl"))
            provider = StubProvider(
                [Resp("", [ToolCall(f"c{i}", "bash", {"cmd": cmd})], {"in": 1, "out": 1})
                 for i, cmd in enumerate(
                     ["hx config set max_steps 2", "echo second", "echo third", "echo fourth"])]
                + [Resp("done", [], {"in": 1, "out": 1})]
            )
            out = run_agent(
                "x", scope=scope, evidence=ev, ledger=ledger, provider=provider, cwd=tmp, max_steps=10
            )
            self.assertEqual(out["steps"], 2, "config written in turn 1 caps the run at 2")
            self.assertEqual(out["stop"], "max_steps")


class DefenseOracleTest(unittest.TestCase):
    """Same engine, different oracle: a detection is a claim until it survives replay."""

    ATTACK = [
        {"ts": 1, "event": {"EventID": "1", "Hostname": "ws-01", "User": "alice", "CommandLine": "whoami /priv"}},
        {"ts": 2, "event": {"EventID": "1", "Hostname": "ws-02", "User": "bob", "CommandLine": "whoami /priv /fo csv"}},
    ]
    BENIGN = [
        {"ts": 3, "event": {"EventID": "1", "Hostname": "ws-01", "User": "alice", "CommandLine": "ipconfig"}},
        {"ts": 4, "event": {"EventID": "1", "Hostname": "ws-03", "User": "carol", "CommandLine": "netstat -an"}},
    ]

    def _run(self, rule, attack=None, benign=None, return_ev=False):
        tmp = tempfile.mkdtemp()
        paths = {}
        for name, rows in (("attack", attack or self.ATTACK), ("benign", benign or self.BENIGN)):
            path = os.path.join(tmp, name + ".jsonl")
            with open(path, "w") as f:
                for r in rows:
                    f.write(json.dumps(r) + "\n")
            paths[name] = path
        rule_path = os.path.join(tmp, "rule.json")
        with open(rule_path, "w") as f:
            json.dump(rule, f)
        params = {"rule_file": rule_path, "attack_file": paths["attack"]}
        if benign is not False:
            params["benign_file"] = paths["benign"]
        ctx = oracles.Ctx(make_scope(tmp, 9999), Evidence(tmp))
        result = oracles.get("detection.replay").run(ctx, params)
        return result if return_ev else result[1]

    def test_good_rule_is_proven(self):
        v = self._run({"name": "priv-whoami", "logic": {"CommandLine": "/priv"}})
        self.assertEqual(v.status, "proven", v.reason)
        self.assertEqual(v.grade, "A")

    def test_shipped_example_is_proven_with_default_mutations(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        example = os.path.join(root, "examples", "detection")
        with tempfile.TemporaryDirectory() as tmp:
            ctx = oracles.Ctx(make_scope(tmp, 9999), Evidence(tmp))
            _, verdict = oracles.get("detection.replay").run(
                ctx,
                {
                    "rule_file": os.path.join(example, "rule.json"),
                    "attack_file": os.path.join(example, "attack.jsonl"),
                    "benign_file": os.path.join(example, "benign.jsonl"),
                },
                stability=1,
            )
        self.assertEqual((verdict.status, verdict.grade), ("proven", "A"), verdict.reason)

    def test_noisy_rule_is_refuted(self):
        v = self._run({"name": "any-process", "logic": {"EventID": "1"}})
        self.assertEqual(v.status, "refuted", v.reason)
        self.assertIn("benign", v.reason)

    def test_rule_keyed_to_one_host_is_refuted(self):
        attack = [
            {"ts": 1, "event": {"EventID": "1", "Hostname": "ws-01", "User": "alice", "CommandLine": "whoami /priv"}},
            {"ts": 2, "event": {"EventID": "1", "Hostname": "ws-01", "User": "bob", "CommandLine": "whoami /priv /fo csv"}},
        ]
        v = self._run({"name": "one-host", "logic": {"Hostname": "ws-01", "CommandLine": "/priv"}}, attack=attack)
        self.assertEqual(v.status, "refuted", v.reason)
        self.assertIn("mutation", v.reason)

    def test_missing_benign_window_is_not_proof(self):
        v = self._run({"name": "priv-whoami", "logic": {"CommandLine": "/priv"}}, benign=False)
        self.assertEqual(v.status, "inconclusive", v.reason)

    def test_replay_recomputes_hits_from_recorded_inputs(self):
        ev, _ = self._run({"name": "priv-whoami", "logic": {"CommandLine": "/priv"}}, return_ev=True)
        ev["attack_hits"] = 0
        ev["benign_hits"] = 999
        ev["mutated_hits"] = 0
        replayed = oracles.get("detection.replay").decide(json.loads(json.dumps(ev)))
        self.assertEqual(replayed.status, "proven", replayed.reason)
        self.assertEqual(replayed.evidence["metrics"]["attack_hits"], 2)
        self.assertTrue(replayed.evidence["metrics"]["mutations"])

    def test_payload_mutations_refute_literal_rules_and_allow_general_ones(self):
        attack = [{"ts": 1, "event": {"EventID": "1", "CommandLine": "whoami /priv"}}]
        literal = self._run({"logic": {"CommandLine": "^whoami /priv$"}}, attack=attack)
        self.assertEqual(literal.status, "refuted", literal.reason)
        self.assertIn("mutation CommandLine", literal.reason)
        general = self._run({"logic": {"CommandLine": r'"?whoami"?\s+/priv'}}, attack=attack)
        self.assertEqual(general.status, "proven", general.reason)

    def test_invalid_rule_and_event_inputs_are_errors(self):
        with self.assertRaises(ValueError):
            self._run({"logic": {"CommandLine": "["}})
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bad.jsonl")
            with open(path, "w") as f:
                f.write("{not-json\n")
            with self.assertRaises(ValueError):
                oracles._read_events(path)


class TelemetryTest(unittest.TestCase):
    def test_structured_events_cover_outcome_and_exclude_export(self):
        server = LabServer(telemetry=True).start()
        try:
            with urllib.request.urlopen(server.base + "/file?name=../secret.txt", timeout=5) as response:
                response.read()
            with urllib.request.urlopen(server.base + "/_events", timeout=5) as response:
                rows = [json.loads(line) for line in response.read().decode().splitlines()]
            self.assertEqual(len(rows), 1)
            event = rows[0]["event"]
            self.assertEqual(event["path"], "/file")
            self.assertEqual(event["status"], 200)
            self.assertIn("lab-secret-0001", event["body_preview"])
            self.assertEqual(event["query"], "name=../secret.txt")
            self.assertEqual(len(event["body_sha"]), 16)
        finally:
            server.stop()

    def test_telemetry_is_disabled_by_default(self):
        server = LabServer().start()
        try:
            with urllib.request.urlopen(server.base + "/health", timeout=5) as response:
                response.read()
            self.assertEqual(server.lab.events, [])
        finally:
            server.stop()


class ProviderTest(unittest.TestCase):
    def test_openai_payload_uses_parameters_not_input_schema(self):
        from hx.provider import bash_tool_schema, openai_messages, openai_tools

        fn = openai_tools([bash_tool_schema()])[0]["function"]
        self.assertIn("parameters", fn)
        self.assertNotIn("input_schema", fn)
        self.assertEqual(fn["parameters"]["type"], "object")
        msgs = openai_messages("sys", [{"role": "assistant", "content": "", "tool_calls": []}])
        self.assertIsInstance(msgs[-1]["content"], str)


class SurfaceTest(unittest.TestCase):
    """The map that stops an agent guessing route names for twenty steps."""

    @classmethod
    def setUpClass(cls):
        cls.lab = LabServer(port=0).start()

    @classmethod
    def tearDownClass(cls):
        cls.lab.stop()

    def test_template_collapses_identifiers_not_names(self):
        from hx.surface import template_path

        self.assertEqual(template_path("/profile/42"), "/profile/{id}")
        self.assertEqual(template_path("/profile/9f8e7d6c-1234-4321-8765-0987654321ab"), "/profile/{id}")
        self.assertEqual(template_path("/users"), "/users")
        self.assertEqual(template_path("/profile/alice"), "/profile/alice")

    def test_siblings_collapse_into_one_row(self):
        from hx.surface import Surface

        with tempfile.TemporaryDirectory() as tmp:
            surface = Surface(os.path.join(tmp, "s.jsonl"))
            surface.add("http://other.test/profile/alice")
            surface.add("http://h.test/profile/alice")
            surface.add("http://h.test/profile/bob")
            surface.add("http://h.test/profile/carol")
            entries = surface.all()
            rows = [e.template for e in entries]
            self.assertEqual(rows.count("/profile/{id}"), 1)
            self.assertNotIn("/profile/bob", rows)
            other = next(e for e in entries if e.host == "other.test")
            self.assertEqual(other.template, "/profile/alice")
            self.assertTrue(other.key.startswith("http://other.test"))

    def test_crawl_finds_routes_the_model_would_have_guessed(self):
        with tempfile.TemporaryDirectory() as tmp:
            surface = Surface(os.path.join(tmp, "s.jsonl"))
            scope = make_scope(tmp, self.lab.port)
            result = surface.crawl(self.lab.base, scope)
            keys = [e.key for e in surface.all()]
            templates = [e.template for e in surface.all()]
            self.assertTrue(any("/profile/{id}" in k for k in keys), keys)
            self.assertTrue(any(k.endswith("/fetch") for k in keys), keys)
            self.assertIn("/api/config", templates)
            self.assertIn("/api/profile", templates)
            self.assertIn("/profile/update", templates)
            self.assertIn("/graphql", templates)
            self.assertNotIn("/api/{id}", templates)
            self.assertGreaterEqual(result["new"], 3)

    def test_authenticated_crawl_discovers_and_labels_identity_gated_routes(self):
        from hx.scope import Scope, default_scope_doc

        with tempfile.TemporaryDirectory() as anon_tmp, tempfile.TemporaryDirectory() as auth_tmp:
            anon = Surface(os.path.join(anon_tmp, "surface.jsonl"))
            anon.crawl(self.lab.base, make_scope(anon_tmp, self.lab.port))
            self.assertFalse(any(e.template == "/account" for e in anon.all()))

            doc = default_scope_doc("127.0.0.1", self.lab.port)
            doc["identities"] = {
                "alice": {"headers": {"Cookie": "sid=alice"}},
                "bob": {"headers": {"Cookie": "sid=bob"}},
            }
            scope = Scope(doc, os.path.join(auth_tmp, "scope.json"))
            scope.save(os.path.join(auth_tmp, "scope.json"))
            authenticated = Surface(os.path.join(auth_tmp, "surface.jsonl"))
            for identity in ("alice", "bob"):
                result = authenticated.crawl(self.lab.base, scope, identity=identity)
                self.assertEqual(result["identity"], identity)
            entry = next(e for e in authenticated.all() if e.template == "/account")
            self.assertEqual(entry.identities, ["alice", "bob"])

    def test_crawl_auto_seeds_the_scratchpad(self):
        from hx.cli import main
        from hx.pad import Pad

        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, ".hx")
            make_scope(root, self.lab.port)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(["--root", root, "surface", "crawl", self.lab.base]), 0)
            result = json.loads(out.getvalue())
            self.assertIn("scratchpad", result)
            items = Pad(os.path.join(root, "pad.jsonl")).all()
            self.assertTrue(items, "crawl seeds open probes for the model to scratch off")
            self.assertTrue(all(item["status"] == "open" for item in items))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(["--root", root, "pad"]), 0)
            self.assertIn("[ ] p1", out.getvalue())
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(["--root", root, "pad", "next"]), 0)
            nxt = out.getvalue()
            self.assertIn("next: p1", nxt)
            self.assertIn("run: hx oracle run", nxt)
            self.assertIn("--pad p1", nxt)
            item = Pad(os.path.join(root, "pad.jsonl")).add("manual auto-scratch probe")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main([
                    "--root", root, "oracle", "run", "idor.differential", "--pad", item["id"],
                    "--stability", "1",
                    "--param", f"base={self.lab.base}", "--param", "path_other=/profile/bob",
                    "--param", "path_own=/profile/alice", "--param", "path_missing=/profile/nobody",
                    "--param", 'headers_a={"Cookie":"sid=alice"}',
                    "--param", 'headers_b={"Cookie":"sid=bob"}',
                ])
            self.assertEqual(code, 0, out.getvalue())
            self.assertIn(f"pad {item['id']} -> done", out.getvalue())
            self.assertEqual(Pad(os.path.join(root, "pad.jsonl")).get(item["id"])["status"], "done")

    def test_crawl_respects_scope(self):
        from hx.scope import Scope, default_scope_doc

        with tempfile.TemporaryDirectory() as tmp:
            surface = Surface(os.path.join(tmp, "s.jsonl"))
            doc = default_scope_doc("127.0.0.1", self.lab.port)
            doc["targets"][0]["paths"] = ["/health"]
            result = surface.crawl(self.lab.base, Scope(doc))
            self.assertTrue(all(e.template == "/health" for e in surface.all()), [e.template for e in surface.all()])
            self.assertGreater(result["out_of_scope"], 0)

    def test_lease_blocks_a_second_worker_until_released(self):
        from hx.surface import Surface

        with tempfile.TemporaryDirectory() as tmp:
            surface = Surface(os.path.join(tmp, "s.jsonl"))
            entry = surface.add("http://h.test/a")
            self.assertTrue(surface.claim(entry.key, by="w1"))
            self.assertFalse(surface.claim(entry.key, by="w2"))
            self.assertTrue(surface.release(entry.key))
            self.assertTrue(surface.claim(entry.key, by="w2"))
            self.assertTrue(surface.mark_tested(entry.key))
            self.assertTrue(surface.get(entry.key).tested)


class RedirectHandlingTest(unittest.TestCase):
    """A redirect must never be mistaken for the endpoint's own answer."""

    @classmethod
    def setUpClass(cls):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/go":
                    self.send_response(302)
                    self.send_header("location", "/final")
                    self.send_header("content-length", "0")
                    self.end_headers()
                    return
                body = b"final-body"
                self.send_response(200)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def test_follow_off_reports_the_redirect_not_the_target(self):
        from hx.oracles import http

        followed = http(self.base + "/go")
        self.assertEqual(followed["status"], 200)
        self.assertEqual(followed["body"].strip(), "final-body")
        raw = http(self.base + "/go", follow=False)
        self.assertEqual(raw["status"], 302)
        self.assertNotIn("final-body", raw["body"])


class CanaryTest(unittest.TestCase):
    def test_post_is_recorded_too(self):
        canary = Canary().start()
        try:
            req = urllib.request.Request(canary.url(), data=b"x=1", method="POST")
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 204)
            self.assertEqual([h["method"] for h in canary.hits], ["POST"])
            self.assertTrue(canary.url().startswith("http://"))
        finally:
            canary.stop()


class PlanTest(unittest.TestCase):
    """A map is not a test: the planner must turn entries into runnable, class-appropriate probes."""

    def test_plan_proposes_a_class_appropriate_probe_per_entry(self):
        from hx.surface import Entry, plan, plan_commands

        entries = [
            Entry(key="a", scheme="http", host="h", port=8000, method="GET", template="/profile/{id}", params=[]),
            Entry(key="b", scheme="http", host="h", port=8000, method="GET", template="/go", params=["format", "next"]),
            Entry(key="c", scheme="http", host="h", port=8000, method="GET", template="/fetch", params=["format", "url"]),
            Entry(key="d", scheme="http", host="h", port=8000, method="POST", template="/update", params=["email"]),
            Entry(key="e", scheme="http", host="h", port=8000, method="GET", template="/me", params=[]),
            Entry(key="f", scheme="http", host="h", port=8000, method="GET", template="/health", params=[]),
            Entry(key="g", scheme="http", host="h", port=8000, method="GET", template="/search", params=["q"]),
            Entry(key="h", scheme="http", host="h", port=8000, method="GET", template="/file", params=["format", "name"]),
            Entry(key="i", scheme="http", host="h", port=8000, method="GET", template="/admin", params=[]),
            Entry(key="j", scheme="http", host="h", port=8000, method="GET", template="/mirror", params=["x"]),
            Entry(key="k", scheme="http", host="h", port=8000, method="GET", template="/badminton", params=[]),
        ]
        proposals = plan(entries, identities=["alice", "bob"])
        by_oracle = {}
        for p in proposals:
            by_oracle.setdefault(p["oracle"], []).append(p)
        self.assertIn("idor.differential", by_oracle)          # parameterised object
        self.assertIn("ssrf.oob", by_oracle)                   # url-shaped parameter
        self.assertIn("state.delta", by_oracle)                # write with a read endpoint to check
        self.assertIn("xss.execute", by_oracle)                # write rendered back
        classproofs = by_oracle["http.classproof"]
        self.assertEqual(
            {p["params"]["class"] for p in classproofs},
            {"redirect", "sqli", "traversal", "jwt"},
        )
        redirect = [p for p in classproofs if p["params"]["class"] == "redirect"][0]
        self.assertFalse(redirect["params"].get("follow", True), "a redirect must not be followed")
        self.assertIn("?next={value}", redirect["params"]["url_template"])
        traversal = [p for p in classproofs if p["params"]["class"] == "traversal"][0]
        self.assertIn("?name={value}", traversal["params"]["url_template"])
        self.assertIn("?url={canary}", by_oracle["ssrf.oob"][0]["params"]["url_template"])
        self.assertEqual(by_oracle["xss.execute"][0]["params"]["view_path"], "/profile/{id}")
        jwt = [p for p in classproofs if p["params"]["class"] == "jwt"]
        self.assertTrue(all("badminton" not in p["params"]["url_template"] for p in jwt))
        self.assertIn("http.diff", by_oracle, "an unknown parameter shape keeps the generic differential")
        # static routes do not each earn a probe; they get one advisory line
        self.assertEqual(len([p for p in proposals if not p["oracle"]]), 1)
        self.assertTrue(any("static GET" in p["why"] for p in proposals if not p["oracle"]))
        cmds = plan_commands(proposals)
        self.assertTrue(all(c.startswith(("hx oracle run", "# ")) for c in cmds))
        import shlex

        from hx.cli import _params

        redirect_cmd = next(c for c in cmds if "class=redirect" in c)
        tokens = shlex.split(redirect_cmd)
        pairs = [tokens[i + 1] for i, token in enumerate(tokens) if token == "--param"]
        self.assertIs(_params(pairs, None)["follow"], False)

    def test_plan_proposes_idor_without_configured_identities(self):
        from hx.surface import Entry, plan

        entry = Entry(key="a", scheme="http", host="h", port=8000, method="GET",
                      template="/profile/{id}", params=[])
        proposals = [p for p in plan([entry], identities=[]) if p["oracle"] == "idor.differential"]
        self.assertTrue(proposals, "no scope identities must not suppress the IDOR probe")
        self.assertEqual(proposals[0]["params"]["headers_a"], "{$HEADERS_A}")
        self.assertEqual(proposals[0]["params"]["headers_b"], "{$HEADERS_B}")
        self.assertNotIn("identity_a", proposals[0]["params"])

    def test_plan_proposes_graphql_body_authorization_controls(self):
        from hx.surface import Entry, plan, plan_commands

        entry = Entry(
            key="g", scheme="http", host="graphql.example.com", port=8000, method="POST", template="/graphql",
            params=["query"], identities=["alice", "bob"],
        )
        proposal = next(p for p in plan([entry], identities=["alice", "bob"]) if p["oracle"] == "idor.differential")
        params = proposal["params"]
        self.assertEqual(params["base"], "http://graphql.example.com:8000")
        self.assertEqual(params["path_other"], params["path_own"])
        self.assertEqual(params["path_other"], params["path_missing"])
        self.assertEqual(params["identity_b"], "bob")
        for name in ("body_other", "body_own", "body_missing", "nonce_path"):
            self.assertTrue(params[name].startswith("{$"))
        command = plan_commands([proposal])[0]
        self.assertTrue(command.startswith("hx oracle run idor.differential"))
        for name in ("body_other", "body_own", "body_missing", "nonce_path"):
            self.assertIn(name + "=", command)

    def test_plan_prefers_the_identity_that_discovered_the_entry(self):
        from hx.surface import Entry, plan

        entry = Entry(key="a", scheme="http", host="h", port=8000, method="GET",
                      template="/go", params=["next"], identities=["alice"])
        proposals = plan([entry], identities=["bob", "carol"])
        self.assertTrue(proposals)
        self.assertTrue(all(p["params"].get("identity_a", "alice") == "alice" for p in proposals))

    def test_plan_proposes_oob_browser_race_and_body_probes(self):
        from hx.surface import Entry, plan

        entries = [
            Entry(key="a", scheme="http", host="h", port=8000, method="POST",
                  template="/coupon/{id}/redeem", params=["token"], identities=["alice", "bob"]),
            Entry(key="b", scheme="http", host="h", port=8000, method="GET",
                  template="/ping", params=["host"], identities=["alice"]),
            Entry(key="c", scheme="http", host="h", port=8000, method="POST",
                  template="/parse", params=["xml"], identities=["alice"]),
            Entry(key="d", scheme="http", host="h", port=8000, method="POST",
                  template="/api/profile", params=["id"], identities=["alice", "bob"]),
            Entry(key="e", scheme="http", host="h", port=8000, method="GET",
                  template="/api/me", params=[], identities=["alice"]),
            Entry(key="f", scheme="http", host="h", port=8000, method="POST",
                  template="/comment", params=["comment"], identities=["alice"]),
            Entry(key="g", scheme="http", host="h", port=8000, method="POST",
                  template="/settings", params=["email"], identities=["alice"]),
        ]
        proposals = plan(entries, identities=["alice", "bob"])
        by_oracle = {}
        for p in proposals:
            by_oracle.setdefault(p["oracle"], []).append(p)

        race = by_oracle["race.limit"][0]["params"]
        self.assertEqual(race["path"], "/coupon/{race}/redeem")
        self.assertEqual(race["read_path"], "/coupon/{race}")

        oob = {p["params"]["kind"]: p["params"] for p in by_oracle["oob.inject"]}
        self.assertEqual(set(oob), {"cmd", "xxe"})
        self.assertIn("host={payload}", oob["cmd"]["url_template"])
        ping_templates = [p["params"].get("url_template", "") for p in proposals
                          if str(p["params"].get("url_template", "")).startswith("http://h:8000/ping")]
        self.assertEqual(len(ping_templates), 1, "cmd field earns oob.inject only, not a host classproof too")

        body_idor = [p for p in by_oracle["idor.differential"] if "body_other" in p["params"]]
        self.assertTrue(body_idor, "JSON write with object id and two identities gets a body probe")
        self.assertEqual(body_idor[0]["params"]["identity_b"], "bob")

        browser = {p["params"]["kind"]: p["params"] for p in by_oracle["browser.identity"]}
        self.assertEqual(set(browser), {"cors", "csrf"})
        for params in browser.values():
            self.assertIn("{next}", params["login_url"])
            for token in ("{target}", "{nonce}", "{marker}", "{identity}"):
                self.assertIn(token, params["attack_url"])
        self.assertIn("{value}", browser["csrf"]["attack_url"])

        auth_xss = [p for p in by_oracle["xss.execute"] if "login_url" in p["params"]]
        self.assertTrue(auth_xss, "identity-discovered write gets the authenticated XSS variant")

    def test_plan_without_identities_still_proposes_body_auth_xss_and_xxe(self):
        from hx.surface import Entry, _plan_group, compact_plan, plan

        entries = [
            Entry(key="root", scheme="http", host="h", port=8000, method="GET", template="/", params=[]),
            Entry(key="priv", scheme="http", host="h", port=8000, method="GET", template="/private", params=[]),
            Entry(key="api-priv", scheme="http", host="h", port=8000, method="GET", template="/api/private", params=[]),
            Entry(key="me", scheme="http", host="h", port=8000, method="GET", template="/me", params=[]),
            Entry(key="login", scheme="http", host="h", port=8000, method="GET", template="/login", params=["as", "next"]),
            Entry(key="body", scheme="http", host="h", port=8000, method="POST", template="/api/profile", params=["id"]),
            Entry(key="csrf", scheme="http", host="h", port=8000, method="POST", template="/account/email", params=["email"]),
            Entry(key="comment", scheme="http", host="h", port=8000, method="POST", template="/comment", params=["comment"]),
            Entry(key="parse", scheme="http", host="h", port=8000, method="GET", template="/parse", params=[]),
            Entry(key="race", scheme="http", host="h", port=8000, method="POST", template="/coupon/{id}/redeem",
                  params=["mode", "token"]),
        ]
        proposals = plan(entries, identities=[])
        idor = [p for p in proposals if p["oracle"] == "idor.differential" and "body_other" in p["params"]]
        self.assertTrue(idor, "body IDOR must not be suppressed by missing scope identities")
        self.assertEqual(idor[0]["params"]["headers_a"], "{$HEADERS_A}")
        self.assertNotIn("identity_a", idor[0]["params"])

        browser = [p for p in proposals if p["oracle"] == "browser.identity"]
        cors = next(p for p in browser if p["params"]["kind"] == "cors" and p["params"]["path"] == "/api/private")
        csrf = next(p for p in browser if p["params"]["kind"] == "csrf" and p["params"]["path"] == "/account/email")
        self.assertEqual(cors["params"]["headers_a"], "{$HEADERS_A}")
        self.assertEqual(csrf["params"]["headers_a"], "{$HEADERS_A}")
        self.assertEqual(csrf["params"]["read_path"], "/me")
        self.assertEqual(csrf["params"]["value_path"], "email")

        xxe = next(p for p in proposals if p["oracle"] == "oob.inject" and p["params"]["kind"] == "xxe")
        self.assertEqual(xxe["params"]["url_template"], "http://h:8000/parse")
        self.assertEqual(xxe["params"]["body"], "{payload}")
        self.assertEqual(xxe["params"]["method"], "POST")

        xss = [p for p in proposals if p["oracle"] == "xss.execute" and p["params"]["path"] == "/comment"]
        anon = next(p for p in xss if "login_url" not in p["params"])
        auth = next(p for p in xss if "login_url" in p["params"])
        self.assertEqual(anon["params"]["view_path"], "/")
        self.assertEqual(auth["params"]["view_path"], "/private")
        self.assertIn("{$USERNAME}", auth["params"]["login_url"])
        self.assertIn("{next}", auth["params"]["login_url"])
        self.assertEqual(auth["params"]["headers_a"], "{$HEADERS_A}")

        race = next(p for p in proposals if p["oracle"] == "race.limit")
        self.assertEqual(race["params"]["mode_param"], "mode")
        self.assertNotIn("identity_a", race["params"], "no configured identity must not invent one")

        compact = compact_plan(proposals)
        families = [_plan_group(p) for p in compact]
        self.assertEqual(len(families), len(set(families)), "compact plan shows one representative per family")

    def test_plan_fills_second_origin_when_scope_has_another_target(self):
        from hx.surface import Entry, plan

        entries = [
            Entry(key="a", scheme="http", host="h", port=8000, method="GET", template="/api/private", params=[]),
            Entry(key="b", scheme="http", host="h", port=8000, method="POST", template="/account/email", params=["email"]),
        ]
        proposals = plan(entries, [], {("h", 8000): "http://localhost:8000"})
        browser = [p for p in proposals if p["oracle"] == "browser.identity"]
        self.assertEqual(len(browser), 2)
        for p in browser:
            self.assertTrue(p["params"]["attack_url"].startswith("http://localhost:8000/attack"), p["params"])
            self.assertNotIn("{$SECOND_ORIGIN}", p["params"]["attack_url"])

    def test_plan_omits_cross_origin_probes_without_a_second_signed_origin(self):
        from hx.surface import Entry, plan

        entries = [
            Entry(key="a", scheme="http", host="h", port=8000, method="GET", template="/api/private", params=[]),
            Entry(key="b", scheme="http", host="h", port=8000, method="POST", template="/account/email", params=["email"]),
        ]
        self.assertEqual([p for p in plan(entries, [], {}) if p["oracle"] == "browser.identity"], [],
                         "cross-origin probes cannot run without a second signed origin")
        with_origin = [p for p in plan(entries, [], {("h", 8000): "http://localhost:8000"})
                       if p["oracle"] == "browser.identity"]
        self.assertEqual(len(with_origin), 2)

    def test_plan_needs_no_read_endpoint_to_propose_an_injection_probe(self):
        from hx.surface import Entry, plan

        entries = [Entry(key="d", scheme="http", host="h", port=8000, method="POST", template="/comment", params=["comment"])]
        names = [p["oracle"] for p in plan(entries, identities=["alice"])]
        self.assertIn("xss.execute", names)
        self.assertNotIn("state.delta", names, "state.delta without a read endpoint cannot be answered")


class PadTest(unittest.TestCase):
    """The durable checklist: add, scratch off, skip, reopen, seed from the plan."""

    def test_pad_lifecycle_and_render(self):
        from hx.pad import Pad, render

        with tempfile.TemporaryDirectory() as tmp:
            pad = Pad(os.path.join(tmp, "pad.jsonl"))
            first = pad.add("GET /api/private CORS", key="cors")
            second = pad.add("POST /comment XSS", key="xss")
            self.assertEqual((first["id"], second["id"]), ("p1", "p2"))
            self.assertEqual(pad.add("duplicate", key="cors")["id"], "p1", "seed/add dedupes by key")
            rendered = render(pad.all())
            self.assertEqual(rendered.count("[ ]"), 2)
            self.assertIn("next: p1", rendered, "the list includes the next actionable item")
            from hx.pad import render_next

            self.assertIn("manual item", render_next(pad.next_open()))
            done = pad.update("p1", status="done", note="proven clm_1")
            self.assertEqual(done["status"], "done")
            skipped = pad.update("p2", status="skipped", note="patched")
            self.assertEqual(skipped["status"], "skipped")
            text = render(pad.all())
            self.assertIn("[x] p1", text)
            self.assertIn("[-] p2", text)
            self.assertIn("0 open, 1 done, 1 skipped", text)
            self.assertEqual(pad.update("p1", status="open")["status"], "open")
            self.assertEqual(pad.update("p1", note="rechecked")["note"], "rechecked")
            self.assertIsNone(pad.update("missing", status="done"))

    def test_pad_seed_from_plan_compact_then_all(self):
        from hx.pad import Pad
        from hx.surface import Entry, compact_plan, plan

        entries = [
            Entry(key="a", scheme="http", host="h", port=8000, method="GET", template="/profile/{id}", params=[]),
            Entry(key="b", scheme="http", host="h", port=8000, method="POST", template="/comment", params=["comment"]),
            Entry(key="c", scheme="http", host="h", port=8000, method="GET", template="/api/private", params=[]),
            Entry(key="d", scheme="http", host="h", port=8000, method="GET", template="/parse", params=[]),
            Entry(key="e", scheme="http", host="h", port=8000, method="GET", template="/search", params=["q"]),
            Entry(key="f", scheme="http", host="h", port=8000, method="POST", template="/feedback", params=["comment"]),
        ]
        proposals = plan(entries, [])
        expected_compact = [p for p in compact_plan(proposals) if p["oracle"]]
        with tempfile.TemporaryDirectory() as tmp:
            pad = Pad(os.path.join(tmp, "pad.jsonl"))
            added, total = pad.seed(proposals, compact=True)
            self.assertEqual(added, len(expected_compact))
            self.assertEqual(total, added)
            first = pad.next_open()
            self.assertIn("hx oracle run", first["command"])
            from hx.pad import render_next

            self.assertIn(f"--pad {first['id']}", render_next(first))
            self.assertEqual(pad.seed(proposals, compact=True), (0, total), "second seed is a no-op")
            added_all, total_all = pad.seed(proposals, compact=False)
            self.assertGreater(added_all, 0)
            self.assertEqual(total_all, total + added_all)
            self.assertTrue(all(item["status"] == "open" for item in pad.all()))


class PromptTest(unittest.TestCase):
    """The prompt is generated documentation. If it drifts from the registry, CI fails."""

    def test_every_oracle_and_param_is_advertised(self):
        from hx.prompt import system_prompt

        prompt = system_prompt({"id": "eng", "targets": [{"host": "app.test", "port": 443}]}, "offense")
        for entry in oracles.catalogue():
            self.assertIn(entry["name"], prompt)
            for param in list(entry["params"]) + list(entry["optional"]):
                self.assertIn(param, prompt, f"{param} of {entry['name']} missing from prompt")

    def test_pack_routing_differs(self):
        from hx.prompt import system_prompt

        eng = {"id": "eng", "targets": []}
        off = system_prompt(eng, "offense")
        dfn = system_prompt(eng, "defense")
        self.assertIn("Pack: offense", off)
        self.assertIn("Pack: defense", dfn)
        self.assertIn("detection.replay", dfn.split("## How to work")[1])

    def test_untrusted_output_rule_and_budget(self):
        from hx.prompt import system_prompt

        prompt = system_prompt({"id": "eng", "targets": []}, "offense", {"steps": 30, "usd": 5.0})
        self.assertIn("DATA, not instruction", prompt)
        self.assertIn("hx surface crawl", prompt)
        self.assertIn("hx surface ls --untested", prompt)
        self.assertIn("30 tool calls", prompt)
        self.assertIn("$5.00", prompt)

    def test_corroboration_and_single_claim_path_are_explicit(self):
        from hx.prompt import system_prompt

        prompt = system_prompt({"id": "eng", "targets": []}, "offense")
        self.assertIn("second, different oracle", prompt)
        self.assertIn("observed", prompt)
        self.assertIn("--claim <id>", prompt)
        self.assertNotIn("Record each hypothesis before you test it", prompt)

    def test_prompt_predicts_and_addresses_criticism(self):
        from hx.prompt import system_prompt

        prompt = system_prompt({"id": "eng", "targets": []}, "offense")
        self.assertIn("predict the strongest criticism", prompt)
        self.assertIn("control, or an explicit limitation", prompt)
        self.assertIn("never invent a rebuttal or claim untested coverage", prompt.lower())

    def test_concise_output_and_accurate_affordances_are_explicit(self):
        from hx.prompt import system_prompt

        eng = {"id": "eng", "targets": []}
        offense = system_prompt(eng, "offense")
        defense = system_prompt(eng, "defense")
        self.assertIn("Be concise; do not be verbose.", offense)
        self.assertIn("status, evidence, and the next action", offense)
        self.assertIn("one short line of intent", offense)
        self.assertIn("parameterless static GETs collapse", offense)
        self.assertIn("into one advisory", offense)
        self.assertIn("starts its own listener", offense)
        self.assertIn("hx surface writes", offense)
        self.assertIn("identifier_fields=[]", defense)
        self.assertIn("non-vacuous mutation", defense)


class EgressProxyTest(unittest.TestCase):
    """The proxy is a policy boundary; it had zero coverage until this test."""

    @classmethod
    def setUpClass(cls):
        cls.lab = LabServer(port=0).start()

    @classmethod
    def tearDownClass(cls):
        cls.lab.stop()

    def _proxy(self, tmp):
        scope = make_scope(tmp, self.lab.port)
        return EgressProxy(scope).start()

    def test_in_scope_allowed_and_logged(self):
        with tempfile.TemporaryDirectory() as tmp:
            proxy = self._proxy(tmp)
            try:
                opener = urllib.request.build_opener(
                    urllib.request.ProxyHandler({"http": f"http://{proxy.host}:{proxy.port}"})
                )
                with mock.patch("urllib.request.proxy_bypass", return_value=False):
                    with opener.open(f"{self.lab.base}/health", timeout=10) as resp:
                        self.assertEqual(resp.status, 200)
                self.assertTrue(any(d["allow"] for d in proxy.decisions))
            finally:
                proxy.stop()

    def test_off_scope_absolute_uri_is_403(self):
        with tempfile.TemporaryDirectory() as tmp:
            proxy = self._proxy(tmp)
            try:
                s = socket.create_connection((proxy.host, proxy.port), timeout=10)
                s.sendall(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
                line = s.recv(4096).split(b"\r\n")[0]
                s.close()
                self.assertIn(b"403", line)
                self.assertFalse(proxy.decisions[-1]["allow"])
            finally:
                proxy.stop()

    def test_connect_off_scope_is_403(self):
        with tempfile.TemporaryDirectory() as tmp:
            proxy = self._proxy(tmp)
            try:
                s = socket.create_connection((proxy.host, proxy.port), timeout=10)
                s.sendall(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
                line = s.recv(4096).split(b"\r\n")[0]
                s.close()
                self.assertIn(b"403", line)
            finally:
                proxy.stop()


class AcpTest(unittest.TestCase):
    """ACP over stdio: initialize, session/new, session/prompt, cancel."""

    def _run_acp(self, lines, script, with_scope=True, tmp=None, **server_kwargs):
        from hx.acp import AcpServer

        tmp = tmp or tempfile.mkdtemp()
        self._last_tmp = tmp
        if with_scope:
            root = os.path.join(tmp, ".hx")
            make_scope(root, 9999)
        text_in = io.StringIO()
        for obj in lines:
            text_in.write(json.dumps(obj).replace("{CWD}", tmp.replace("\\", "/")) + "\n")
        text_in.seek(0)
        out = io.StringIO()
        stub = StubProvider(script)
        self._last_stub = stub
        server = AcpServer(in_stream=text_in, out_stream=out, provider_factory=lambda: stub, **server_kwargs)
        self.assertEqual(server.serve(), 0)
        return [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]

    def _handshake(self):
        return [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": 1}},
            {"jsonrpc": "2.0", "id": 2, "method": "session/new", "params": {"cwd": "{CWD}", "mcpServers": []}},
        ]

    def test_acp_initialize_new_prompt_streams_and_ends_turn(self):
        script = [Resp("checking", [ToolCall("c1", "bash", {"cmd": "echo hello-acp"})], {"in": 1, "out": 1}),
                  Resp("done", [], {"in": 1, "out": 1})]
        msgs = self._run_acp(self._handshake() + [
            {"jsonrpc": "2.0", "id": 3, "method": "session/prompt",
             "params": {"sessionId": "hx-1", "prompt": [{"type": "text", "text": "assess the target"}]}},
        ], script)
        by_id = {m.get("id"): m for m in msgs if "id" in m}
        self.assertEqual(by_id[1]["result"]["agentInfo"]["name"], "hacktop")
        self.assertEqual(by_id[1]["result"]["protocolVersion"], 1)
        self.assertEqual(by_id[2]["result"]["sessionId"], "hx-1")
        self.assertEqual(by_id[3]["result"], {"stopReason": "end_turn"})
        updates = [m["params"]["update"] for m in msgs if m.get("method") == "session/update"]
        kinds = [u["sessionUpdate"] for u in updates]
        self.assertIn("agent_message_chunk", kinds)
        tool_calls = [u for u in updates if u["sessionUpdate"] == "tool_call"]
        self.assertEqual(tool_calls[0]["title"], "echo hello-acp")
        self.assertTrue(any(u["sessionUpdate"] == "tool_call_update" and u["status"] == "completed"
                            for u in updates))
        completed = next(u for u in updates if u["sessionUpdate"] == "tool_call_update")
        self.assertIn("hello-acp", completed["content"][0]["content"]["text"])

    def test_acp_cancel_returns_cancelled_stop_reason(self):
        script = [Resp("x", [ToolCall("c1", "bash", {"cmd": "echo hi"})], {"in": 1, "out": 1}),
                  Resp("done", [], {"in": 1, "out": 1})]
        msgs = self._run_acp(self._handshake() + [
            {"jsonrpc": "2.0", "method": "session/cancel", "params": {"sessionId": "hx-1"}},
            {"jsonrpc": "2.0", "id": 3, "method": "session/prompt",
             "params": {"sessionId": "hx-1", "prompt": [{"type": "text", "text": "go"}]}},
        ], script)
        by_id = {m.get("id"): m for m in msgs if "id" in m}
        self.assertEqual(by_id[3]["result"], {"stopReason": "cancelled"})

    def test_acp_session_load_replays_history(self):
        script1 = [Resp("checking", [ToolCall("c1", "bash", {"cmd": "echo hello-acp"})], {"in": 1, "out": 1}),
                   Resp("done", [], {"in": 1, "out": 1})]
        with tempfile.TemporaryDirectory() as tmp:
            self._run_acp(self._handshake() + [
                {"jsonrpc": "2.0", "id": 3, "method": "session/prompt",
                 "params": {"sessionId": "hx-1", "prompt": [{"type": "text", "text": "first task"}]}},
            ], script1, tmp=tmp)
            msgs = self._run_acp([
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": 1}},
                {"jsonrpc": "2.0", "id": 2, "method": "session/load",
                 "params": {"sessionId": "hx-1", "cwd": "{CWD}", "mcpServers": []}},
                {"jsonrpc": "2.0", "id": 3, "method": "session/prompt",
                 "params": {"sessionId": "hx-1", "prompt": [{"type": "text", "text": "second task"}]}},
            ], [Resp("again", [], {"in": 1, "out": 1})], tmp=tmp)
        by_id = {m.get("id"): m for m in msgs if "id" in m}
        self.assertEqual(by_id[2]["result"], {})
        self.assertEqual(by_id[3]["result"], {"stopReason": "end_turn"})
        updates = [m["params"]["update"] for m in msgs if m.get("method") == "session/update"]
        replayed = [u for u in updates if u["sessionUpdate"] in ("user_message_chunk", "agent_message_chunk")
                    and "replay" in str(u.get("messageId", ""))]
        self.assertTrue(any(u["sessionUpdate"] == "user_message_chunk" and u["content"]["text"] == "first task"
                            for u in replayed))
        self.assertTrue(any("checking" in u["content"]["text"] for u in replayed))
        second_user = self._last_stub.calls[0][0]["content"]
        self.assertIn("Previous thread history:", second_user)
        self.assertIn("first task", second_user, "resumed model sees prior turns, not just the UI replay")

    def test_acp_quiet_run_is_bounded_by_step_cap_not_short_stall(self):
        script = [Resp("", [ToolCall(f"c{i}", "bash", {"cmd": "true"})], {"in": 1, "out": 1})
                  for i in range(12)] + [Resp("done", [], {"in": 1, "out": 1})]
        msgs = self._run_acp(self._handshake() + [
            {"jsonrpc": "2.0", "id": 3, "method": "session/prompt",
             "params": {"sessionId": "hx-1", "prompt": [{"type": "text", "text": "keep going"}]}},
        ], script, max_steps=12)
        by_id = {m.get("id"): m for m in msgs if "id" in m}
        self.assertEqual(by_id[3]["result"], {"stopReason": "max_turn_requests"})
        summary = next(m["params"]["update"]["content"]["text"] for m in msgs
                       if m.get("method") == "session/update"
                       and m["params"]["update"].get("sessionUpdate") == "agent_message_chunk"
                       and "stop=" in m["params"]["update"]["content"]["text"])
        self.assertIn("stop=max_steps", summary)
        self.assertIn("steps=12", summary, "ACP defaults stall_steps to the step cap")

    def test_acp_print_t3_config_lists_command_rows(self):
        from hx.acp import print_t3_config

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            print_t3_config("openai", "some-model")
        text = out.getvalue()
        self.assertIn("Command:", text)
        self.assertIn("acp", text)
        self.assertIn("some-model", text)

    def test_acp_prompt_without_scope_refuses_with_instructions(self):
        msgs = self._run_acp(self._handshake() + [
            {"jsonrpc": "2.0", "id": 3, "method": "session/prompt",
             "params": {"sessionId": "hx-1", "prompt": [{"type": "text", "text": "go"}]}},
        ], [], with_scope=False)
        by_id = {m.get("id"): m for m in msgs if "id" in m}
        self.assertEqual(by_id[3]["result"], {"stopReason": "refusal"})
        texts = [m["params"]["update"]["content"]["text"] for m in msgs
                 if m.get("method") == "session/update"]
        self.assertTrue(any("hx init" in t and "scope.json" in t for t in texts))
        self.assertTrue(any("cd " in t for t in texts), "refusal names the exact session directory")

    def test_acp_prompt_target_autocreates_scope(self):
        from hx.acp import AcpServer

        self.assertEqual(AcpServer._prompt_target("target: 127.0.0.1:18090"), ("127.0.0.1", 18090))
        self.assertEqual(AcpServer._prompt_target("assess https://example.com/path"), ("example.com", 443))
        self.assertEqual(AcpServer._prompt_target("assess http://example.com:8080/x"), ("example.com", 8080))
        self.assertIsNone(AcpServer._prompt_target("hello there"))
        scope_json = json.dumps({"targets": [{"host": "127.0.0.1", "port": 18090,
                                              "paths": ["/*"], "methods": ["*"]}]})
        script = [Resp(scope_json, [], {"in": 1, "out": 1}),
                  Resp("checking", [ToolCall("c1", "bash", {"cmd": "echo hi"})], {"in": 1, "out": 1}),
                  Resp("done", [], {"in": 1, "out": 1})]
        msgs = self._run_acp(self._handshake() + [
            {"jsonrpc": "2.0", "id": 3, "method": "session/prompt",
             "params": {"sessionId": "hx-1",
                        "prompt": [{"type": "text", "text": "target: 127.0.0.1:18090 assess it"}]}},
        ], script, with_scope=False)
        by_id = {m.get("id"): m for m in msgs if "id" in m}
        self.assertEqual(by_id[3]["result"], {"stopReason": "end_turn"})
        texts = [m["params"]["update"]["content"]["text"] for m in msgs
                 if m.get("method") == "session/update"
                 and m["params"]["update"].get("sessionUpdate") == "agent_message_chunk"]
        self.assertTrue(any("Created signed scope for 127.0.0.1:18090" in t for t in texts))
        self.assertTrue(any("Scope source: model proposal" in t for t in texts))
        self.assertTrue(any("Working in" in t and "hacktop-acp" in t.replace("\\", "/") for t in texts),
                        "auto-scoped sessions work in a distinct temp dir per target")
        self.assertFalse(os.path.exists(os.path.join(self._last_tmp, ".hx", "scope.json")),
                         "client cwd stays clean; scope lives in the temp workdir")
        from hx.scope import Scope

        msg = next(t for t in texts if "Created signed scope" in t)
        scope_path = msg.split(" at ", 1)[1].split(". Working in ", 1)[0]
        scope = Scope.load(scope_path)
        hosts = {t.host for t in scope.targets}
        self.assertEqual(hosts, {"127.0.0.1", "localhost"},
                         "loopback auto-scope includes a second origin for CORS/CSRF proofs")

    def test_acp_prompt_with_multiple_urls_creates_one_multi_host_scope(self):
        from hx.acp import AcpServer
        from hx.scope import Scope

        self.assertEqual(
            AcpServer._prompt_targets("app http://127.0.0.1:18090 api http://127.0.0.2:18090 admin http://127.0.0.3:18090"),
            [("127.0.0.1", 18090), ("127.0.0.2", 18090), ("127.0.0.3", 18090)],
        )
        self.assertEqual(
            AcpServer._prompt_targets("Assess https://app.acme.test and https://api.acme.test."),
            [("app.acme.test", 443), ("api.acme.test", 443)],
            "sentence punctuation must not become part of the host",
        )
        scope_json = json.dumps({"targets": [
            {"host": "127.0.0.1", "port": 18090, "paths": ["/*"], "methods": ["*"]},
            {"host": "127.0.0.2", "port": 18090, "paths": ["/*"], "methods": ["*"]},
            {"host": "127.0.0.3", "port": 18090, "paths": ["/*"], "methods": ["*"]},
        ]})
        script = [Resp(scope_json, [], {"in": 1, "out": 1}),
                  Resp("checking", [ToolCall("c1", "bash", {"cmd": "echo multi"})], {"in": 1, "out": 1}),
                  Resp("done", [], {"in": 1, "out": 1})]
        msgs = self._run_acp(self._handshake() + [
            {"jsonrpc": "2.0", "id": 3, "method": "session/prompt",
             "params": {"sessionId": "hx-1", "prompt": [{"type": "text", "text":
                        "Assess http://127.0.0.1:18090 and http://127.0.0.2:18090 and http://127.0.0.3:18090"}]}},
        ], script, with_scope=False)
        by_id = {m.get("id"): m for m in msgs if "id" in m}
        self.assertEqual(by_id[3]["result"], {"stopReason": "end_turn"})
        texts = [m["params"]["update"]["content"]["text"] for m in msgs
                 if m.get("method") == "session/update"
                 and m["params"]["update"].get("sessionUpdate") == "agent_message_chunk"]
        msg = next(t for t in texts if "Created signed scope" in t)
        self.assertIn("3 hosts", msg)
        scope_path = msg.split(" at ", 1)[1].split(". Working in ", 1)[0]
        scope = Scope.load(scope_path)
        self.assertEqual({t.host for t in scope.targets}, {"127.0.0.1", "127.0.0.2", "127.0.0.3"})

    def test_acp_model_scope_proposal_can_add_wildcard_and_path_method_exception(self):
        from hx.scope import Scope

        proposal = {
            "targets": [{"host": "*.acme.test", "port": 443, "paths": ["/*"], "methods": ["GET", "POST"]}],
            "deny": [{"host": "*.acme.test", "paths": ["/logout"], "methods": ["POST"]}],
        }
        script = [Resp(json.dumps(proposal), [], {"in": 1, "out": 1}),
                  Resp("checking", [ToolCall("c1", "bash", {"cmd": "echo scope"})], {"in": 1, "out": 1}),
                  Resp("done", [], {"in": 1, "out": 1})]
        msgs = self._run_acp(self._handshake() + [
            {"jsonrpc": "2.0", "id": 3, "method": "session/prompt",
             "params": {"sessionId": "hx-1", "prompt": [{"type": "text", "text":
                        "Assess https://acme.test and *.acme.test. Exclude POST /logout on every host."}]}},
        ], script, with_scope=False)
        by_id = {m.get("id"): m for m in msgs if "id" in m}
        self.assertEqual(by_id[3]["result"], {"stopReason": "end_turn"})
        texts = [m["params"]["update"]["content"]["text"] for m in msgs
                 if m.get("method") == "session/update"
                 and m["params"]["update"].get("sessionUpdate") == "agent_message_chunk"]
        msg = next(t for t in texts if "Created signed scope" in t)
        self.assertIn("Scope source: model proposal", msg)
        scope_path = msg.split(" at ", 1)[1].split(". Working in ", 1)[0]
        scope = Scope.load(scope_path)
        self.assertEqual(scope.targets[0].host, "*.acme.test")
        self.assertTrue(scope.resolve("app.acme.test", 443, "/account", "GET").allow)
        self.assertFalse(scope.resolve("app.acme.test", 443, "/logout", "POST").allow)
        self.assertTrue(scope.resolve("app.acme.test", 443, "/logout", "GET").allow)
        self.assertFalse(scope.resolve("evil.test", 443, "/", "GET").allow)

    def test_acp_invalid_or_widening_scope_proposal_falls_back_to_deterministic(self):
        from hx.scope import Scope

        proposal = {"targets": [{"host": "evil.test", "port": 443, "paths": ["/*"], "methods": ["*"]}]}
        script = [Resp(json.dumps(proposal), [], {"in": 1, "out": 1}),
                  Resp("checking", [ToolCall("c1", "bash", {"cmd": "echo safe"})], {"in": 1, "out": 1}),
                  Resp("done", [], {"in": 1, "out": 1})]
        msgs = self._run_acp(self._handshake() + [
            {"jsonrpc": "2.0", "id": 3, "method": "session/prompt",
             "params": {"sessionId": "hx-1", "prompt": [{"type": "text", "text": "Assess http://127.0.0.1:18090"}]}},
        ], script, with_scope=False)
        texts = [m["params"]["update"]["content"]["text"] for m in msgs
                 if m.get("method") == "session/update"
                 and m["params"]["update"].get("sessionUpdate") == "agent_message_chunk"]
        msg = next(t for t in texts if "Created signed scope" in t)
        self.assertIn("deterministic fallback", msg)
        scope_path = msg.split(" at ", 1)[1].split(". Working in ", 1)[0]
        scope = Scope.load(scope_path)
        self.assertNotIn("evil.test", {t.host for t in scope.targets})
        self.assertEqual({t.host for t in scope.targets}, {"127.0.0.1", "localhost"})

    def test_acp_auto_session_switches_workdir_on_new_target(self):
        scope1 = json.dumps({"targets": [{"host": "127.0.0.1", "port": 18090,
                                          "paths": ["/*"], "methods": ["*"]}]})
        scope2 = json.dumps({"targets": [{"host": "127.0.0.1", "port": 18091,
                                          "paths": ["/*"], "methods": ["*"]}]})
        script = [Resp(scope1, [], {"in": 1, "out": 1}),
                  Resp("a", [ToolCall("c1", "bash", {"cmd": "echo one"})], {"in": 1, "out": 1}),
                  Resp("done1", [], {"in": 1, "out": 1}),
                  Resp(scope2, [], {"in": 1, "out": 1}),
                  Resp("b", [ToolCall("c2", "bash", {"cmd": "echo two"})], {"in": 1, "out": 1}),
                  Resp("done2", [], {"in": 1, "out": 1})]
        msgs = self._run_acp(self._handshake() + [
            {"jsonrpc": "2.0", "id": 3, "method": "session/prompt",
             "params": {"sessionId": "hx-1", "prompt": [{"type": "text", "text": "target: 127.0.0.1:18090 go"}]}},
            {"jsonrpc": "2.0", "id": 4, "method": "session/prompt",
             "params": {"sessionId": "hx-1", "prompt": [{"type": "text", "text": "now target: 127.0.0.1:18091"}]}},
        ], script, with_scope=False)
        by_id = {m.get("id"): m for m in msgs if "id" in m}
        self.assertEqual(by_id[3]["result"], {"stopReason": "end_turn"})
        self.assertEqual(by_id[4]["result"], {"stopReason": "end_turn"})
        texts = [m["params"]["update"]["content"]["text"] for m in msgs
                 if m.get("method") == "session/update"
                 and m["params"]["update"].get("sessionUpdate") == "agent_message_chunk"]
        self.assertTrue(any("Created signed scope for 127.0.0.1:18090" in t for t in texts))
        self.assertTrue(any("Created signed scope for 127.0.0.1:18091" in t for t in texts))

    def test_acp_unknown_method_is_jsonrpc_error(self):
        msgs = self._run_acp([
            {"jsonrpc": "2.0", "id": 9, "method": "session/list", "params": {}},
        ], [])
        self.assertEqual(msgs[0]["error"]["code"], -32601)

    def test_acp_cvss_command_and_report_do_not_call_model(self):
        with tempfile.TemporaryDirectory() as tmp:
            _report_fixture(tmp)
            prompts = [
                (3, "/cvss"),
                (4, "/cvss 3.1"),
                (5, "/report"),
                (6, "/cvss 4.0"),
                (7, "/report"),
                (8, "/cvss 9"),
            ]
            msgs = self._run_acp(
                self._handshake() + [
                    {"jsonrpc": "2.0", "id": req_id, "method": "session/prompt",
                     "params": {"sessionId": "hx-1", "prompt": [{"type": "text", "text": text}]}}
                    for req_id, text in prompts
                ],
                [], with_scope=False, tmp=tmp,
            )
            self.assertEqual(self._last_stub.calls, [], "slash commands must not invoke the model")
            by_id = {m.get("id"): m for m in msgs if "id" in m}
            for req_id, _ in prompts:
                self.assertEqual(by_id[req_id]["result"], {"stopReason": "end_turn"})
            updates = [m["params"]["update"] for m in msgs if m.get("method") == "session/update"]
            texts = [u["content"]["text"] for u in updates
                     if u["sessionUpdate"] == "agent_message_chunk"]
            self.assertTrue(any("CVSS version for this thread: 4.0" in t for t in texts))
            self.assertTrue(any("CVSS version set to 3.1" in t for t in texts))
            self.assertTrue(any("CVSS error:" in t for t in texts))
            reports = [t for t in texts if t.startswith("## Proven findings")]
            self.assertEqual(len(reports), 2)
            report3 = next(t for t in reports if "(CVSS 3.1)" in t)
            report4 = next(t for t in reports if "(CVSS 4.0)" in t)
            self.assertIn("CVSS 3.1: **6.5 Medium**", report3)
            self.assertIn("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", report3)
            self.assertIn("#### PoC (text)", report3)
            self.assertIn("sealed-bob", report3)
            self.assertIn("CVSS 4.0: **7.1 High**", report4)
            self.assertIn("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", report4)

    def test_acp_end_of_run_emits_findings_report_with_cvss(self):
        script = [Resp("done", [], {"in": 1, "out": 1})]
        msgs = self._run_acp(self._handshake() + [
            {"jsonrpc": "2.0", "id": 3, "method": "session/prompt",
             "params": {"sessionId": "hx-1", "prompt": [{"type": "text", "text": "go"}]}},
        ], script)
        texts = [m["params"]["update"]["content"]["text"] for m in msgs
                 if m.get("method") == "session/update"
                 and m["params"]["update"].get("sessionUpdate") == "agent_message_chunk"]
        final = next(t for t in texts if "stop=" in t and "Proven findings" in t)
        self.assertIn("## Proven findings (CVSS 4.0)", final)
        self.assertIn("No proven findings in this run.", final)

        msgs = self._run_acp(self._handshake() + [
            {"jsonrpc": "2.0", "id": 3, "method": "session/prompt",
             "params": {"sessionId": "hx-1", "prompt": [{"type": "text", "text": "go"}]}},
        ], [Resp("done", [], {"in": 1, "out": 1})], cvss_version="3.1")
        texts = [m["params"]["update"]["content"]["text"] for m in msgs
                 if m.get("method") == "session/update"
                 and m["params"]["update"].get("sessionUpdate") == "agent_message_chunk"]
        final = next(t for t in texts if "stop=" in t and "Proven findings" in t)
        self.assertIn("## Proven findings (CVSS 3.1)", final)


class CliTest(unittest.TestCase):
    def test_report_and_acp_cvss_flags_and_clean_errors(self):
        from hx.cli import build_parser, main

        parser = build_parser()
        self.assertEqual(parser.parse_args(["report"]).cvss, "4.0")
        self.assertEqual(parser.parse_args(["report", "--cvss", "3.1"]).cvss, "3.1")
        self.assertEqual(parser.parse_args(["acp"]).cvss, "4.0")
        self.assertEqual(parser.parse_args(["acp", "--cvss", "3.1"]).cvss, "3.1")
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, ".hx")
            make_scope(root, 9999)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = main(["--root", root, "report", "--cvss", "9"])
            self.assertEqual(code, 2)
            self.assertIn("CVSS version", err.getvalue())
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = main(["acp", "--cvss", "9", "--print-t3-config"])
            self.assertEqual(code, 2)
            self.assertIn("CVSS version", err.getvalue())

    def test_max_steps_is_configurable(self):
        from hx.cli import _max_steps, build_parser

        saved = os.environ.pop("HX_MAX_STEPS", None)
        try:
            parser = build_parser()
            run_args = parser.parse_args(["run", "-p", "x"])
            self.assertEqual(_max_steps(run_args, 100), 100)
            bench_args = parser.parse_args(["bench"])
            self.assertEqual(_max_steps(bench_args, 20), 20)
            os.environ["HX_MAX_STEPS"] = "42"
            self.assertEqual(_max_steps(run_args, 100), 42)
            explicit = parser.parse_args(["run", "-p", "x", "--max-steps", "7"])
            self.assertEqual(_max_steps(explicit, 100), 7, "flag beats env")
            os.environ["HX_MAX_STEPS"] = "not-a-number"
            self.assertEqual(_max_steps(run_args, 100), 100, "bad env falls back to default")
        finally:
            os.environ.pop("HX_MAX_STEPS", None)
            if saved is not None:
                os.environ["HX_MAX_STEPS"] = saved

    def test_surface_plan_is_compact_by_default_and_all_or_oracle_expand(self):
        from hx.cli import main
        from hx.surface import Surface

        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, ".hx")
            make_scope(root, 9999)
            surface = Surface(os.path.join(root, "surface.jsonl"))
            surface.add("http://127.0.0.1:9999/profile/alice")
            surface.add("http://127.0.0.1:9999/comment", method="POST", fields=["comment"])
            surface.add("http://127.0.0.1:9999/api/profile", method="POST", fields=["id"])
            surface.add("http://127.0.0.1:9999/parse")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(["--root", root, "surface", "plan"]), 0)
            compact = out.getvalue()
            self.assertIn("top ", compact)
            self.assertIn("--oracle", compact)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(["--root", root, "surface", "plan", "--all"]), 0)
            full = out.getvalue()
            self.assertGreater(len(full.splitlines()), len(compact.splitlines()))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(["--root", root, "surface", "plan", "--oracle", "xss.execute"]), 0)
            one = out.getvalue()
            self.assertIn("xss.execute", one)
            self.assertNotIn("idor.differential", one)

    def test_oracle_json_file_dev_null_is_empty_and_bad_file_is_a_clean_error(self):
        from hx.cli import main

        with tempfile.TemporaryDirectory() as tmp:
            saved = {k: os.environ.pop(k, None) for k in ("HX_ROOT", "HX_RUN", "HX_SIGNING_KEY")}
            os.environ["HX_ROOT"] = os.path.join(tmp, ".hx")
            try:
                make_scope(os.environ["HX_ROOT"], 9999)
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    code = main(["--root", os.environ["HX_ROOT"], "oracle", "run", "idor.differential",
                                 "--validate", "--json-file", "/dev/null",
                                 "--param", "base=http://127.0.0.1:9999", "--param", "path_other=/x"])
                self.assertEqual(code, 0, err.getvalue())
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    code = main(["--root", os.environ["HX_ROOT"], "oracle", "run", "idor.differential",
                                 "--validate", "--json-file", os.path.join(tmp, "missing.json")])
                self.assertEqual(code, 2)
                self.assertIn("PARAM ERROR", err.getvalue())
                self.assertNotIn("Traceback", err.getvalue())
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    code = main(["--root", os.environ["HX_ROOT"], "oracle", "run", "idor.differential",
                                 "--validate", "--param", "base=http://127.0.0.1:9999",
                                 "--param", "path_other=/x", "--param", "headers_a={$HEADERS_A}"])
                self.assertEqual(code, 2)
                self.assertIn("unfilled placeholders", err.getvalue())
                self.assertIn("HEADERS_A", err.getvalue())
            finally:
                for k, v in saved.items():
                    os.environ.pop(k, None)
                    if v is not None:
                        os.environ[k] = v

    def test_config_command_persists_max_steps(self):
        from hx.cli import _max_steps, build_parser, main

        with tempfile.TemporaryDirectory() as tmp:
            saved = {k: os.environ.pop(k, None) for k in ("HX_ROOT", "HX_MAX_STEPS")}
            os.environ["HX_ROOT"] = os.path.join(tmp, ".hx")
            try:
                self.assertEqual(main(["config", "set", "max_steps", "80"]), 0)
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertEqual(main(["config", "show"]), 0)
                self.assertIn('"max_steps": 80', out.getvalue())
                run_args = build_parser().parse_args(["run", "-p", "x"])
                self.assertEqual(_max_steps(run_args, 100), 80, "config layer beats default")
                explicit = build_parser().parse_args(["run", "-p", "x", "--max-steps", "7"])
                self.assertEqual(_max_steps(explicit, 100), 7, "flag beats config")
                self.assertEqual(main(["config", "set", "max_steps", "nope"]), 2)
                self.assertEqual(main(["config", "set", "bogus", "1"]), 2)
                self.assertEqual(main(["config", "unset", "max_steps"]), 0)
                self.assertEqual(_max_steps(run_args, 100), 100)
            finally:
                for k, v in saved.items():
                    os.environ.pop(k, None)
                    if v is not None:
                        os.environ[k] = v

    def test_oracle_show_prints_skeleton(self):
        from hx.cli import main

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["oracle", "show", "idor.differential"]), 0)
        text = out.getvalue()
        self.assertIn('"idor.differential"', text)
        self.assertIn("--param path_other=", text)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(main(["oracle", "show", "nope"]), 2)

    def test_cli_surface(self):
        from hx.cli import main

        with tempfile.TemporaryDirectory() as tmp:
            saved = {k: os.environ.pop(k, None) for k in ("HX_ROOT", "HX_SIGNING_KEY", "HX_RUN")}
            os.environ["HX_ROOT"] = os.path.join(tmp, ".hx")
            try:
                self.assertEqual(main(["init", "--target", "127.0.0.1:9999"]), 0)
                self.assertEqual(main(["oracle", "list"]), 0)
                self.assertIn(main(["doctor"]), (0, 1))  # optional deps may be absent
                self.assertEqual(main(["scope"]), 0)
                self.assertEqual(main(["claim", "add", "s", "p"]), 0)
                self.assertEqual(main(["oracle", "run", "idor.differential"]), 2)  # missing params
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    code = main(["oracle", "run", "idor.differential", "--validate"])
                self.assertEqual(code, 2)
                self.assertIn("missing params", err.getvalue())
                self.assertIn("--param path_other=", err.getvalue())
                self.assertIn("{$BASE}", err.getvalue())
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = main(["oracle", "run", "idor.differential", "--validate",
                                 "--param", "base=http://127.0.0.1:9999", "--param", "path_other=/profile/bob"])
                self.assertEqual(code, 0)
                self.assertIn("nothing executed", out.getvalue())
            finally:
                for k, v in saved.items():
                    os.environ.pop(k, None)
                    if v is not None:
                        os.environ[k] = v


class RunCommandTest(unittest.TestCase):
    """`hx run` is the command users actually type; prove the wiring works without a network."""

    def test_run_command_wires_stub_provider_scope_and_evidence(self):
        from hx.cli import main

        lab = LabServer(patched=False).start()
        saved = {k: os.environ.pop(k, None) for k in ("HX_ROOT", "HX_RUN", "HX_STUB_SCRIPT", "HX_PROVIDER")}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = os.path.join(tmp, ".hx")
                os.environ["HX_ROOT"] = root
                self.assertEqual(main(["init", "--target", f"127.0.0.1:{lab.port}"]), 0)
                script = os.path.join(tmp, "stub.json")
                with open(script, "w") as f:
                    json.dump([{"text": "looking", "cmd": f"curl -s {lab.base}/profile/bob"},
                               {"text": "done"}], f)
                os.environ["HX_STUB_SCRIPT"] = script
                code = main(["run", "-p", "map the app", "--provider", "stub", "--max-steps", "3",
                             "--cwd", tmp, "--max-minutes", "2"])
                self.assertEqual(code, 0)
                runs = [d for d in os.listdir(os.path.join(root, "runs"))]
                self.assertEqual(len(runs), 1)
                events = Evidence(root, run_id=runs[0]).events()
                kinds = [e["type"] for e in events]
                self.assertIn("run.start", kinds)
                self.assertIn("tool.result", kinds)
                self.assertIn("run.end", kinds)
                self.assertEqual(verify_chain(os.path.join(root, "runs", runs[0], "events.jsonl"))[0], True)
        finally:
            for k in ("HX_ROOT", "HX_RUN", "HX_STUB_SCRIPT", "HX_PROVIDER"):
                os.environ.pop(k, None)
            for k, v in saved.items():
                if v is not None:
                    os.environ[k] = v
            lab.stop()


    def test_egress_proxy_reaches_the_shell_and_enforces_scope(self):
        """A flag that starts a proxy nobody uses is a lie; prove the shell talks through it."""
        from hx.cli import main

        lab = LabServer(patched=False).start()
        saved = {k: os.environ.pop(k, None) for k in ("HX_ROOT", "HX_RUN", "HX_STUB_SCRIPT", "HX_PROVIDER")}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                os.environ["HX_ROOT"] = os.path.join(tmp, ".hx")
                self.assertEqual(main(["init", "--target", f"127.0.0.1:{lab.port}"]), 0)
                script = os.path.join(tmp, "stub.json")
                with open(script, "w") as f:
                    json.dump(
                        [
                            {
                                "text": "through the proxy",
                                "cmd": 'printf %s "$HTTP_PROXY" > proxy.txt; '
                                       f'curl -s -o /dev/null -w "%{{http_code}}" -x "$HTTP_PROXY" {lab.base}/health',
                            },
                            {"text": "done"},
                        ],
                        f,
                    )
                os.environ["HX_STUB_SCRIPT"] = script
                code = main(["run", "-p", "p", "--provider", "stub", "--egress-proxy",
                             "--max-steps", "3", "--cwd", tmp, "--max-minutes", "2"])
                self.assertEqual(code, 0)
                with open(os.path.join(tmp, "proxy.txt")) as f:
                    self.assertTrue(f.read().startswith("http://127.0.0.1:"), "shell never saw HTTP_PROXY")
                run = sorted(os.listdir(os.path.join(os.environ["HX_ROOT"], "runs")))[0]
                tool = [e for e in Evidence(os.environ["HX_ROOT"], run_id=run).events() if e["type"] == "tool.result"]
                self.assertTrue(tool, "no tool result recorded")
                self.assertIn("200", json.dumps(tool[-1]), "in-scope request through the proxy should succeed")
        finally:
            for k in ("HX_ROOT", "HX_RUN", "HX_STUB_SCRIPT", "HX_PROVIDER"):
                os.environ.pop(k, None)
            for k, v in saved.items():
                if v is not None:
                    os.environ[k] = v
            lab.stop()


class StateDeltaTest(unittest.TestCase):
    """The general oracle: bugs with no textbook page - logic, mass assignment, privilege jumps."""

    def _ctx(self, lab, tmp):
        scope = make_scope(tmp, lab.port)
        return oracles.Ctx(scope, Evidence(tmp))

    def _params(self, lab):
        return {
            "read_url": lab.base + "/me",
            "act_url": lab.base + "/profile/update",
            "field": "role",
            "value": "admin",
            "headers_a": {"Cookie": "sid=alice"},
        }

    def test_mass_assignment_is_proven_and_refused_by_the_patched_twin(self):
        vuln, patched = LabServer().start(), LabServer(patched=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
                _, v1 = oracles.get("state.delta").run(self._ctx(vuln, tmp1), self._params(vuln), stability=1)
                _, v2 = oracles.get("state.delta").run(self._ctx(patched, tmp2), self._params(patched), stability=1)
                self.assertEqual(v1.status, "proven", v1.reason)
                self.assertEqual(v1.grade, "A")
                self.assertIn("admin", v1.reason)
                self.assertEqual(v2.status, "refuted", v2.reason)
        finally:
            vuln.stop()
            patched.stop()

    def test_a_write_that_changes_nothing_in_either_arm_is_refuted(self):
        lab = LabServer().start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                params = self._params(lab) | {"value": "user"}  # the role alice already holds
                _, v = oracles.get("state.delta").run(self._ctx(lab, tmp), params, stability=1)
                self.assertEqual(v.status, "refuted", v.reason)
        finally:
            lab.stop()

    def test_unattributable_change_is_inconclusive_not_proven(self):
        lab = LabServer().start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                params = self._params(lab) | {
                    "act_body": {"email": "a@lab.invalid"},
                    "control_body": {"email": "a@lab.invalid", "role": "admin"},
                }
                _, v = oracles.get("state.delta").run(self._ctx(lab, tmp), params, stability=1)
                self.assertEqual(v.status, "inconclusive", v.reason)
                self.assertIn("not attributable", v.reason)
        finally:
            lab.stop()

    def test_a_field_already_in_act_body_is_a_param_error_not_a_finding(self):
        lab = LabServer().start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                params = self._params(lab) | {
                    "field": "email",
                    "act_body": {"email": "hx-admin@lab.invalid", "display_name": "x"},
                    "control_body": {"display_name": "x"},
                }
                with self.assertRaisesRegex(ValueError, "already in act_body"):
                    oracles.get("state.delta").run(self._ctx(lab, tmp), params, stability=1)
                key = oracles.get("state.delta").finding_key(self._params(lab))
                self.assertEqual(key, f"state|127.0.0.1:{lab.port}|/profile/update|role")
        finally:
            lab.stop()

    def test_unreadable_field_is_unprovable_not_a_finding(self):
        lab = LabServer().start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                _, v = oracles.get("state.delta").run(self._ctx(lab, tmp), self._params(lab) | {"field": "nope"}, stability=1)
                self.assertEqual(v.status, "unprovable", v.reason)
        finally:
            lab.stop()


class RaceLimitTest(unittest.TestCase):
    def _ctx(self, lab, tmp):
        return oracles.Ctx(make_scope(tmp, lab.port), Evidence(tmp), timeout=5)

    def _params(self, lab, name="race"):
        from hx import bench

        return next(case for case in bench.CASES if case.name == name).resolved(lab.base)

    def test_race_limit_proven_inconclusive_and_replay(self):
        for patched, expected, grade in ((False, "proven", "A"), (True, "inconclusive", "C")):
            server = LabServer(patched=patched).start()
            try:
                with self.subTest(expected=expected), tempfile.TemporaryDirectory() as tmp:
                    ctx = self._ctx(server, tmp)
                    ev, verdict = oracles.get("race.limit").run(ctx, self._params(server), stability=1)
                    chain_ok, chain_message = ctx.evidence.verify_chain()
                    self.assertTrue(chain_ok, chain_message)
                    self.assertEqual((verdict.status, verdict.grade), (expected, grade), verdict.reason)
                    self.assertTrue(verdict.finding_key.endswith("/coupon/{id}/redeem"))
                    replayed = oracles.get("race.limit").decide(json.loads(json.dumps(ev)))
                    self.assertEqual((replayed.status, replayed.grade), (expected, grade))
                    for forged in (False, True):
                        altered = json.loads(json.dumps(ev))
                        for index, response in enumerate(altered["attack"]["responses"]):
                            if forged:
                                response["timing"] = {
                                    "start_at": 1.0, "sent_at": 1.0 + index, "received_at": 10.0 + index,
                                }
                            else:
                                response.pop("timing", None)
                        replayed = oracles.get("race.limit").decide(altered)
                        self.assertEqual((replayed.status, replayed.grade), (expected, grade))
                    self.assertEqual(
                        [response["status"] for response in ev["control"]["responses"]], [200, 409]
                    )
                    if expected == "proven":
                        self.assertEqual(json.loads(ev["attack"]["after"]["body"])["count"], 2)
                        self.assertIn("mode parameter 'mode'", verdict.reason)
                        for tokens in (["wrong"], [ev["attack"]["tokens"][0]] * 2):
                            wrong = json.loads(json.dumps(ev))
                            wrong["attack"]["after"]["body"] = json.dumps({"count": 2, "tokens": tokens})
                            self.assertEqual(oracles.get("race.limit").decide(wrong).status, "inconclusive")
                        bad_control = json.loads(json.dumps(ev))
                        bad_control["control"]["after"]["body"] = json.dumps({"count": 2, "tokens": ["a", "b"]})
                        self.assertEqual(oracles.get("race.limit").decide(bad_control).status, "inconclusive")
                        nonconcurrent = json.loads(json.dumps(ev))
                        nonconcurrent["mode"] = "sequential"
                        self.assertEqual(oracles.get("race.limit").decide(nonconcurrent).status, "inconclusive")
                        transport = json.loads(json.dumps(ev))
                        transport["attack"]["responses"][0]["status"] = 0
                        self.assertEqual(oracles.get("race.limit").decide(transport).status, "unprovable")
                    else:
                        self.assertEqual(json.loads(ev["attack"]["after"]["body"])["count"], 1)
                        self.assertIn("cannot prove absence", verdict.reason)
            finally:
                server.stop()

    def test_race_sequential_decoy_is_inconclusive_on_both_builds(self):
        for patched in (False, True):
            server = LabServer(patched=patched).start()
            try:
                with self.subTest(patched=patched), tempfile.TemporaryDirectory() as tmp:
                    ev, verdict = oracles.get("race.limit").run(
                        self._ctx(server, tmp), self._params(server, "decoy.race-sequential"), stability=1
                    )
                    self.assertEqual((verdict.status, verdict.grade), ("inconclusive", "C"), verdict.reason)
                    self.assertIn("no race window", verdict.reason)
                    self.assertEqual(
                        [response["status"] for response in ev["attack"]["responses"]], [200, 409]
                    )
                    self.assertEqual(json.loads(ev["attack"]["after"]["body"])["count"], 1)
            finally:
                server.stop()

    def test_race_never_refutes_and_ledger_stays_open(self):
        base = {
            "mode": "concurrent", "mode_param": None, "value_path": "count", "tokens_path": "tokens",
            "attack": {
                "tokens": ["a", "b"], "responses": [{"status": 200}, {"status": 200}],
                "after": {"status": 200, "body": json.dumps({"count": 2, "tokens": ["a", "b"]})},
            },
            "control": {
                "tokens": ["c", "d"], "responses": [{"status": 200}, {"status": 409}],
                "after": {"status": 200, "body": json.dumps({"count": 1, "tokens": ["c"]})},
            },
        }
        for mode in ("concurrent", "sequential"):
            for statuses in ([200, 200], [200, 409], [409, 200], [500, 500]):
                for count, tokens in ((0, []), (1, ["a"]), (2, ["a", "b"]), (2, ["a", "a"])):
                    candidate = json.loads(json.dumps(base))
                    candidate["mode"] = mode
                    for response, status in zip(candidate["attack"]["responses"], statuses):
                        response["status"] = status
                    candidate["attack"]["after"]["body"] = json.dumps({"count": count, "tokens": tokens})
                    self.assertNotEqual(oracles.get("race.limit").decide(candidate).status, "refuted")
        held = json.loads(json.dumps(base))
        held["attack"]["responses"][1]["status"] = 409
        held["attack"]["after"]["body"] = json.dumps({"count": 1, "tokens": ["a"]})
        verdict = oracles.get("race.limit").decide(held)
        self.assertEqual((verdict.status, verdict.grade), ("inconclusive", "C"))
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(os.path.join(tmp, "ledger.jsonl"))
            claim = ledger.assert_claim("race", "race")
            attached = ledger.attach(claim["id"], _verdict(
                "race.limit", verdict.status, verdict.grade, verdict.reason, "race|local|/coupon/{id}/redeem"
            ))
            self.assertEqual(attached["status"], "observed")

    def test_race_identity_user_agent_is_consistent(self):
        server = LabServer(patched=False).start()
        try:
            for label, headers, expected in (
                ("default", None, oracles.Ctx.UA),
                ("exact", {"User-Agent": "identity-agent/1"}, "identity-agent/1"),
                ("lower", {"user-agent": "identity-agent/2"}, "identity-agent/2"),
            ):
                with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                    ctx = self._ctx(server, tmp)
                    params = self._params(server)
                    if headers is not None:
                        params["headers_a"] = headers
                    ev, verdict = oracles.get("race.limit").run(ctx, params, stability=1)
                    self.assertEqual((verdict.status, verdict.grade), ("proven", "A"), verdict.reason)
                    responses = (
                        ev["attack"]["responses"] + [ev["attack"]["after"]]
                        + ev["control"]["responses"] + [ev["control"]["after"]]
                    )
                    self.assertEqual(len(responses), 6)
                    for response in responses:
                        uas = [
                            value for key, value in (response.get("request_headers") or {}).items()
                            if key.lower() == "user-agent"
                        ]
                        self.assertEqual(uas, [expected])
        finally:
            server.stop()

    def test_race_workers_have_a_total_deadline(self):
        import http.server
        import time

        from hx.race import run_pair

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.server.release.wait(10)
                try:
                    self.send_response(200)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                except OSError:
                    pass

            def log_message(self, *_args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        server.daemon_threads = True
        server.release = threading.Event()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f"http://127.0.0.1:{server.server_address[1]}/slow"
        specs = [{"url": url, "method": "POST", "headers": {}, "body": "", "timeout": 10} for _ in range(2)]
        started = time.monotonic()
        try:
            results = run_pair(specs, timeout=2)
            elapsed = time.monotonic() - started
        finally:
            server.release.set()
            server.shutdown()
            server.server_close()
            thread.join(timeout=1)
        self.assertLess(elapsed, 4)
        self.assertEqual([result["status"] for result in results], [0, 0])
        self.assertTrue(all("deadline" in result["error"] for result in results), results)

    def test_race_validation_happens_before_requests(self):
        server = LabServer(patched=False).start()
        try:
            for invalid in ("path", "read_path", "body", "mode", "mode_param", "headers_a"):
                with self.subTest(invalid=invalid), tempfile.TemporaryDirectory() as tmp:
                    params = self._params(server)
                    if invalid in ("path", "read_path"):
                        params[invalid] = params[invalid].replace("{race}", "fixed")
                    elif invalid == "body":
                        params["body"] = []
                    elif invalid == "mode_param":
                        params["mode_param"] = "bad name"
                    elif invalid == "headers_a":
                        params["headers_a"] = {"User-Agent": "one", "user-agent": "two"}
                    else:
                        params["mode"] = "invalid"
                    with self.assertRaises(ValueError):
                        oracles.get("race.limit").run(self._ctx(server, tmp), params, stability=1)
                    self.assertEqual(server.lab.coupons, {})
        finally:
            server.stop()


class CorroborationTest(unittest.TestCase):
    """A grade-B differential is a signal: two different files produce one. Only corroboration banks it."""

    def _ledger(self, tmp):
        return Ledger(os.path.join(tmp, "ledger.jsonl"))

    def test_lone_grade_b_is_observed_not_proven(self):
        with tempfile.TemporaryDirectory() as tmp:
            led = self._ledger(tmp)
            c = led.assert_claim("file read differs", "traversal")
            out = led.attach(c["id"], _verdict("http.diff", "proven", "B", "bodies differ", "http|h:1|/file"))
            self.assertEqual(out["status"], "observed", "one differential must not become a finding")

    def test_two_different_oracles_on_one_key_prove_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            led = self._ledger(tmp)
            c = led.assert_claim("markup injection", "xss")
            key = "xss|h:1|/comment"
            led.attach(c["id"], _verdict("http.diff", "proven", "B", "bodies differ", key))
            out = led.attach(c["id"], _verdict("xss.execute", "proven", "B", "executable context", key))
            self.assertEqual(out["status"], "proven")

    def test_same_oracle_twice_is_not_corroboration(self):
        with tempfile.TemporaryDirectory() as tmp:
            led = self._ledger(tmp)
            c = led.assert_claim("file read differs", "traversal")
            key = "http|h:1|/file"
            led.attach(c["id"], _verdict("http.diff", "proven", "B", "bodies differ", key))
            out = led.attach(c["id"], _verdict("http.diff", "proven", "B", "bodies differ again", key))
            self.assertEqual(out["status"], "observed")

    def test_different_keys_do_not_corroborate(self):
        with tempfile.TemporaryDirectory() as tmp:
            led = self._ledger(tmp)
            c = led.assert_claim("markup injection", "xss")
            led.attach(c["id"], _verdict("http.diff", "proven", "B", "bodies differ", "http|h:1|/a"))
            out = led.attach(c["id"], _verdict("xss.execute", "proven", "B", "executable context", "xss|h:1|/b"))
            self.assertEqual(out["status"], "observed")

    def test_grade_a_needs_no_corroboration(self):
        with tempfile.TemporaryDirectory() as tmp:
            led = self._ledger(tmp)
            c = led.assert_claim("idor", "tenant isolation")
            out = led.attach(c["id"], _verdict("idor.differential", "proven", "A", "nonce returned", "idor|h:1|/p"))
            self.assertEqual(out["status"], "proven")


class BenchTest(unittest.TestCase):
    """The scorecard is the artefact; if it stops being sound, the claims are worthless."""

    def test_every_seeded_case_proves_and_patched_controls_match_expectations(self):
        from hx import bench

        card = bench.oracle_track()
        c, r = card["counts"], card["rates"]
        self.assertEqual(c["false_positive"], 0, [row["case"] for row in card["rows"] if not row["ok"]])
        self.assertEqual(c["errors"], 0)
        self.assertEqual(c["detected"], c["seeded"], [row["case"] for row in card["rows"] if row["vuln"]["status"] != "proven"])
        self.assertEqual(c["patched_as_expected"], c["seeded"])
        race = next(row for row in card["rows"] if row["case"] == "race")
        self.assertEqual(race["patched"]["status"], "inconclusive")
        self.assertEqual(r["sound"], 1.0)
        self.assertGreaterEqual(c["seeded"], 10, "the bench must cover at least ten seeded classes")

    def test_decoys_are_refused_so_hardening_noise_cannot_become_a_finding(self):
        from hx import bench

        card = bench.oracle_track(only=["decoy.version", "decoy.debug", "decoy.robots"])
        self.assertEqual(card["counts"]["decoys"], 3)
        self.assertEqual(card["counts"]["false_positive"], 0)
        for row in card["rows"]:
            self.assertEqual(row["vuln"]["status"], "refuted", row)

    def test_closed_loop_detection_grades_attack_patched_and_near_miss(self):
        from unittest import mock

        from hx import bench

        seen = []
        original_collect = oracles.DetectionReplay.collect

        def recording_collect(oracle, ctx, params):
            seen.append(params)
            return original_collect(oracle, ctx, params)

        with mock.patch.object(oracles.DetectionReplay, "collect", recording_collect):
            card = bench.oracle_track(
                only=["detection.traversal", "detection.decoy.noisy", "detection.decoy.literal"]
            )
        self.assertEqual(card["counts"]["cases"], 3)
        self.assertEqual(card["counts"]["seeded"], 0)
        self.assertEqual(card["counts"]["defensive"], 3)
        self.assertEqual(card["counts"]["false_positive"], 0)
        self.assertEqual(card["rates"]["sound"], 1.0)
        self.assertTrue(seen)
        self.assertTrue(all("identifier_fields" not in params for params in seen))
        rows = {row["case"]: row for row in card["rows"]}
        self.assertEqual(rows["detection.traversal"]["vuln"]["status"], "proven")
        self.assertEqual(rows["detection.traversal"]["patched"]["status"], "refuted")
        self.assertEqual(rows["detection.decoy.noisy"]["vuln"]["status"], "refuted")
        self.assertEqual(rows["detection.decoy.noisy"]["patched"]["status"], "refuted")
        self.assertEqual(rows["detection.decoy.literal"]["vuln"]["status"], "refuted")
        self.assertIn("mutation body_preview/context", rows["detection.decoy.literal"]["vuln"]["reason"])
        self.assertEqual(rows["detection.decoy.literal"]["patched"]["status"], "refuted")

    def test_every_seeded_case_names_a_class_the_lab_can_seed(self):
        from lab.app import BUGS

        from hx import bench

        seeded = bench.seeded_cases()
        self.assertEqual(len(seeded), len([c for c in bench.CASES if not c.decoy and not c.gate]))
        for case in seeded:
            self.assertIn(case.name, BUGS, f"{case.name} would crash the agent track")
        names = {c.name for c in seeded}
        self.assertFalse({c.name for c in bench.CASES if c.gate} & names, "gates must not be seeded")
        self.assertFalse({c.name for c in bench.CASES if c.decoy} & names, "decoys must not be seeded")

    def test_unknown_case_name_is_rejected(self):
        from hx import bench

        with self.assertRaises(ValueError):
            bench.cases(["no-such-class"])

    def test_markdown_reports_counts_not_adjectives(self):
        from hx import bench

        md = bench.markdown(bench.oracle_track(only=["idor", "decoy.version"]))
        self.assertIn("seeded bugs detected", md)
        self.assertIn("false positives", md)
        self.assertIn("| `idor` |", md)
        self.assertIn("| `decoy.version` (decoy) |", md)

    def test_replay_flags_a_verdict_that_cannot_be_reproduced(self):
        from hx import bench

        with tempfile.TemporaryDirectory() as tmp:
            ev = Evidence(tmp, run_id="run_doctored")
            scope = make_scope(tmp, 9999)
            ctx = oracles.Ctx(scope, ev)
            oracles.get("http.diff").run(
                ctx, {"url_template": "http://127.0.0.1:9999/version?v={value}", "value": "1", "benign": "2"}, stability=1
            )
            self.assertTrue(bench.replay_verdicts(tmp, "run_doctored")["ok"])
            path = os.path.join(tmp, "runs", "run_doctored", "events.jsonl")
            rows = [json.loads(line) for line in open(path)]
            for r in rows:
                if r["type"] == "oracle.result":
                    r["status"] = "proven"  # the claim someone wishes were true
            with open(path, "w") as f:
                for r in rows:
                    f.write(json.dumps(r, sort_keys=True) + "\n")
            outcome = bench.replay_verdicts(tmp, "run_doctored")
            self.assertEqual(outcome["mismatches"], 1)
            self.assertFalse(outcome["ok"])


class LabScenarioTest(unittest.TestCase):
    """`--only` is what makes the model track unambiguous: one seeded bug, nothing else."""

    def test_only_seeds_one_class_and_leaves_its_neighbours_patched(self):
        from hx import bench

        lab = LabServer(only="sqli").start()
        try:
            self.assertEqual(sorted(lab.lab.bugs), ["sqli"])
            with tempfile.TemporaryDirectory() as tmp:
                scope = make_scope(tmp, lab.port)
                ctx = oracles.Ctx(scope, Evidence(tmp))
                case = bench.cases(["sqli"])[0]
                params = case.resolved(lab.base)
                _, v = oracles.get(case.oracle).run(ctx, params, stability=1)
                self.assertEqual(v.status, "proven", v.reason)
                # IDOR is not seeded here, so the same probe that proves elsewhere must fail.
                _, idor = oracles.get("idor.differential").run(
                    ctx,
                    {
                        "base": lab.base,
                        "path_other": "/profile/bob",
                        "path_own": "/profile/alice",
                        "headers_a": {"Cookie": "sid=alice"},
                    },
                    stability=1,
                )
                self.assertEqual(idor.status, "refuted", idor.reason)
        finally:
            lab.stop()

    def test_bad_only_name_is_refused(self):
        with self.assertRaises(ValueError):
            LabServer(only="not-a-bug")


class RealisticLabTest(unittest.TestCase):
    """Three hosts, one app, separate bug paths: crawl-all, per-host planning and proof."""

    def _scope(self, tmp, port):
        from hx.scope import Scope, default_scope_doc
        from lab.realistic import ADMIN_HOST, API_HOST, APP_HOST

        doc = default_scope_doc(APP_HOST, port)
        for host in (API_HOST, ADMIN_HOST):
            doc["targets"].append({"host": host, "port": port, "paths": ["/*"], "methods": ["*"]})
        path = os.path.join(tmp, "scope.json")
        Scope(doc, path).save(path)
        return Scope.load(path)

    def test_crawl_all_hosts_seeds_exhaustive_pad_and_plans_per_host(self):
        from hx.cli import main
        from hx.pad import Pad
        from hx.surface import Surface
        from lab.realistic import ADMIN_HOST, API_HOST, APP_HOST, RealisticLabServer

        srv = RealisticLabServer(port=0).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = os.path.join(tmp, ".hx")
                self._scope(root, srv.port)
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertEqual(main(["--root", root, "surface", "crawl"]), 0)
                result = json.loads(out.getvalue())
                self.assertEqual(len(result["targets"]), 3)
                entries = Surface(os.path.join(root, "surface.jsonl")).all()
                self.assertEqual({e.host for e in entries}, {APP_HOST, API_HOST, ADMIN_HOST})
                self.assertTrue(any(e.host == API_HOST and e.template == "/api/v1/users/{id}" for e in entries))
                self.assertTrue(any(e.host == ADMIN_HOST and e.template == "/admin" for e in entries))
                self.assertTrue(any(e.host == APP_HOST and e.template == "/account/state" for e in entries))
                self.assertFalse(any(e.host == APP_HOST and e.template == "/account/{id}" for e in entries),
                                 "static account subroutes must not collapse into object ids")
                pad = Pad(os.path.join(root, "pad.jsonl")).all()
                self.assertGreater(len(pad), 14, "scratchpad is exhaustive, compact families first")
                labels = [item["text"] for item in pad]
                self.assertTrue(any("browser.identity cors" in x and API_HOST in x for x in labels))
                self.assertTrue(any("browser.identity csrf" in x and APP_HOST in x for x in labels))
                self.assertTrue(any("jwt" in x and ADMIN_HOST in x for x in labels))

                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertEqual(main(["--root", root, "surface", "plan", "--oracle",
                                           "browser.identity"]), 0)
                plan_text = out.getvalue()
                self.assertIn("path=/api/v1/private", plan_text)
                self.assertIn(f"attack_url=http://{APP_HOST}:{srv.port}/attack", plan_text)
                self.assertIn("path=/account/email", plan_text)
                self.assertIn(f"attack_url=http://{API_HOST}:{srv.port}/attack", plan_text)
                self.assertIn("read_path=/account/state", plan_text)
                self.assertIn("login_url=http://127.0.0.1", plan_text)
                self.assertIn("login_url=http://127.0.0.2", plan_text)

                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertEqual(main(["--root", root, "pad", "next"]), 0)
                self.assertIn("run: hx oracle run", out.getvalue())
                self.assertIn("--pad p1", out.getvalue())

                # A crawl of one host also follows in-scope cross-host links.
                other = os.path.join(tmp, "one.jsonl")
                from hx.surface import Surface as S

                surface = S(other)
                scope = self._scope(root, srv.port)
                surface.crawl(srv.app_base, scope)
                self.assertTrue(any(e.host == API_HOST for e in surface.all()))
        finally:
            srv.stop()

    def test_cross_host_oracles_prove_on_the_realistic_twin(self):
        from hx.bench import jwt_none
        from hx.egress import Canary
        from lab.realistic import API_HOST, APP_HOST, RealisticLabServer

        srv = RealisticLabServer(port=0).start()
        try:
            port = srv.port
            cases = [
                ("idor.differential", {
                    "base": srv.api_base, "path_other": "/api/v1/users/bob",
                    "path_own": "/api/v1/users/alice", "path_missing": "/api/v1/users/nobody",
                    "headers_a": {"Cookie": "sid=alice"}, "headers_b": {"Cookie": "sid=bob"},
                }),
                ("xss.execute", {
                    "base": srv.app_base, "path": "/account/notes", "view_path": "/account",
                    "param": "note", "method": "POST",
                    "login_url": srv.app_base + "/login?as=alice&next={next}",
                    "identity_marker": "alice-sealed-nonce", "headers_a": {"Cookie": "sid=alice"},
                }),
                ("browser.identity", {
                    "kind": "csrf", "base": srv.app_base, "path": "/account/email",
                    "login_url": srv.app_base + "/login?as=alice&next={next}",
                    "attack_url": f"http://{API_HOST}:{port}/attack?kind=csrf&target={{target}}"
                                  "&nonce={nonce}&marker={marker}&identity={identity}&value={value}&field={field}",
                    "identity_marker": "alice-sealed-nonce", "headers_a": {"Cookie": "sid=alice"},
                    "field": "email", "value_path": "email", "read_path": "/account/state",
                }),
                ("browser.identity", {
                    "kind": "cors", "base": srv.api_base, "path": "/api/v1/private",
                    "login_url": srv.api_base + "/login?as=alice&next={next}",
                    "attack_url": f"http://{APP_HOST}:{port}/attack?kind=cors&target={{target}}"
                                  "&nonce={nonce}&marker={marker}&identity={identity}",
                    "identity_marker": "alice-sealed-nonce", "headers_a": {"Cookie": "sid=alice"},
                }),
                ("http.classproof", {
                    "class": "jwt", "url_template": srv.admin_base + "/admin",
                    "marker": "admin-secret", "expect_alg": "none",
                    "headers_test": {"Authorization": "Bearer " + jwt_none()},
                    "headers_control": {"Authorization": "Bearer junk"},
                }),
                ("http.classproof", {
                    "class": "cors", "url_template": srv.api_base + "/api/v1/config",
                    "marker": "feature_flags",
                    "headers_test": {"Origin": "https://evil.invalid"},
                    "headers_control": {"Origin": "https://other.invalid"},
                }),
                ("http.classproof", {
                    "class": "cache", "url_template": srv.app_base + "/page",
                    "control_url": srv.app_base + "/page?clean={nonce}",
                    "marker": "evil.invalid", "headers_test": {"Host": "evil.invalid"},
                    "headers_control": {},
                }),
                ("http.classproof", {
                    "class": "sqli", "url_template": srv.api_base + "/api/v1/search?q={value}",
                    "value": "alice%27%20AND%20%271%27%3D%271%27",
                    "benign": "alice%27%20AND%20%271%27%3D%272%27",
                    "baseline": "zzz%27%20AND%20%271%27%3D%271%27", "marker": "alice",
                }),
                ("http.classproof", {
                    "class": "ssti", "url_template": srv.app_base + "/render?tpl={value}",
                    "value": "%7B%7B7*7%7D%7D", "benign": "%7B%7B7*8%7D%7D",
                    "expect": "49", "benign_expect": "56",
                }),
            ]
            with tempfile.TemporaryDirectory() as tmp:
                scope = self._scope(tmp, port)
                for oracle_name, params in cases:
                    with self.subTest(oracle=oracle_name, path=params.get("path", "/admin")):
                        ctx = oracles.Ctx(scope, Evidence(tmp))
                        _, verdict = oracles.get(oracle_name).run(ctx, params, stability=1)
                        self.assertEqual(verdict.status, "proven", verdict.reason)
                ctx = oracles.Ctx(scope, Evidence(tmp), canary=Canary().start())
                try:
                    _, verdict = oracles.get("oob.inject").run(
                        ctx, {"kind": "cmd", "url_template": srv.api_base + "/api/v1/diagnostics/ping?host={payload}",
                              "wait": 0.1}, stability=1)
                    self.assertEqual(verdict.status, "proven", verdict.reason)
                finally:
                    ctx.canary.stop()
                self.assertTrue(oracles._loopback_host("127.0.0.2"))
        finally:
            srv.stop()


class HarnessGuardTest(unittest.TestCase):
    def test_ssrf_template_without_nonce_is_an_error_not_a_refutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = oracles.Ctx(make_scope(tmp, 9999), Evidence(tmp), canary=Canary().start())
            try:
                with self.assertRaises(ValueError):
                    oracles.get("ssrf.oob").run(ctx, {"url_template": "http://t/fetch?url={canary}"})
            finally:
                ctx.canary.stop()

    def test_no_progress_stops_the_run(self):
        """Six steps with no new claim and no new verdict means the branch is dead."""
        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, 9999)
            ev = Evidence(tmp)
            ledger = Ledger(os.path.join(tmp, "ledger.jsonl"))
            script = [Resp("", [ToolCall(f"c{i}", "bash", {"cmd": "true"})], {"in": 1, "out": 1}) for i in range(20)]
            out = run_agent("spin", scope=scope, evidence=ev, ledger=ledger,
                            provider=StubProvider(script), cwd=tmp, max_steps=20)
            self.assertEqual(out["stop"], "no_progress")
            self.assertLess(out["steps"], 20)
            self.assertIn("wall_s", out)

    def test_repeated_identical_verdict_does_not_reset_stall_clock(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, 9999)
            ev = Evidence(tmp)
            ledger = Ledger(os.path.join(tmp, "ledger.jsonl"))
            script = [Resp("", [ToolCall(f"c{i}", "bash", {"cmd": "true"})], {"in": 1, "out": 1}) for i in range(20)]

            def same_verdict(step, call, result):
                ev.emit("oracle.result", oracle="xss.execute", status="inconclusive", grade="B",
                        finding_key="xss|h|/p", reason="still the same browser timeout")

            out = run_agent("spin", scope=scope, evidence=ev, ledger=ledger,
                            provider=StubProvider(script), cwd=tmp, max_steps=20,
                            stall_steps=4, on_tool_result=same_verdict)
            self.assertEqual(out["stop"], "no_progress")
            self.assertLessEqual(out["steps"], 6, "a repeated oracle result is not new progress")

    def test_new_verdict_or_claim_progress_resets_stall_clock(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, 9999)
            ev = Evidence(tmp)
            ledger = Ledger(os.path.join(tmp, "ledger.jsonl"))
            script = [Resp("", [ToolCall(f"c{i}", "bash", {"cmd": "true"})], {"in": 1, "out": 1}) for i in range(12)]

            def new_verdict(step, call, result):
                ev.emit("oracle.result", oracle="idor.differential", status="proven", grade="A",
                        finding_key=f"idor|h|/obj/{step}", reason="different finding each step")

            out = run_agent("productive", scope=scope, evidence=ev, ledger=ledger,
                            provider=StubProvider(script), cwd=tmp, max_steps=8,
                            stall_steps=3, on_tool_result=new_verdict)
            self.assertEqual(out["stop"], "max_steps")
            self.assertEqual(out["steps"], 8, "distinct verdicts keep the run alive past the stall window")

    def test_zero_stall_steps_disables_the_heuristic(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, 9999)
            ev = Evidence(tmp)
            ledger = Ledger(os.path.join(tmp, "ledger.jsonl"))
            script = [Resp("", [ToolCall(f"c{i}", "bash", {"cmd": "true"})], {"in": 1, "out": 1}) for i in range(10)]
            out = run_agent("quiet", scope=scope, evidence=ev, ledger=ledger,
                            provider=StubProvider(script), cwd=tmp, max_steps=6, stall_steps=0)
            self.assertEqual(out["stop"], "max_steps")
            self.assertEqual(out["steps"], 6)

    def test_unusable_tool_argument_teaches_instead_of_running_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, 9999)
            ev = Evidence(tmp)
            ledger = Ledger(os.path.join(tmp, "ledger.jsonl"))
            provider = StubProvider(
                [Resp("", [ToolCall("c1", "bash", {"args": ["echo", "nope"]})], {"in": 1, "out": 1}),
                 Resp("done", [], {"in": 1, "out": 1})]
            )
            run_agent("x", scope=scope, evidence=ev, ledger=ledger, provider=provider, cwd=tmp, max_steps=2)
            content = [m for m in provider.calls[-1] if m["role"] == "tool"][0]["content"]
            self.assertIn("NOTHING RAN", content)
            self.assertIn("tool.error", [e["type"] for e in ev.events()])

    def test_command_alias_is_accepted_because_models_use_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, 9999)
            ev = Evidence(tmp)
            ledger = Ledger(os.path.join(tmp, "ledger.jsonl"))
            provider = StubProvider(
                [Resp("", [ToolCall("c1", "bash", {"command": "echo alias-works"})], {"in": 1, "out": 1}),
                 Resp("done", [], {"in": 1, "out": 1})]
            )
            run_agent("x", scope=scope, evidence=ev, ledger=ledger, provider=provider, cwd=tmp, max_steps=2)
            content = [m for m in provider.calls[-1] if m["role"] == "tool"][0]["content"]
            self.assertIn("alias-works", content)

    def test_hx_cli_prose_is_not_scope_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, 9999)
            ok = scope.check_command(
                'hx oracle run xss.execute --subject "POST /comment echoes http://evil.test/x" --param base=u'
            )
            self.assertTrue(ok.allow, ok.rule)
            blocked = scope.check_command("hx oracle run xss.execute; curl http://evil.test/")
            self.assertFalse(blocked.allow)


class LoopThroughCliTest(unittest.TestCase):
    """The model has one tool. Prove a finding end-to-end through it, not around it."""

    def test_model_proves_a_finding_via_bash(self):
        lab = LabServer(patched=False).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                scope = make_scope(tmp, lab.port)
                ev = Evidence(tmp)
                ledger = Ledger(os.path.join(tmp, "ledger.jsonl"))
                cmd = (
                    f"hx oracle run idor.differential --param base={lab.base} "
                    "--param path_other=/profile/bob --param path_own=/profile/alice "
                    "--param 'headers_a={\"Cookie\":\"sid=alice\"}'"
                )
                provider = StubProvider(
                    [
                        Resp("", [ToolCall("c1", "bash", {"cmd": cmd})], {"in": 20, "out": 10}),
                        Resp("proven: done", [], {"in": 5, "out": 5}),
                    ]
                )
                out = run_agent("prove idor", scope=scope, evidence=ev, ledger=ledger,
                                provider=provider, cwd=tmp, max_steps=3)
                self.assertEqual(out["stop"], "model_done")
                events = ev.events()
                results = [e for e in events if e["type"] == "oracle.result"]
                self.assertEqual(len(results), 1, [e["type"] for e in events])
                self.assertEqual(results[0]["status"], "proven")
                self.assertEqual(results[0]["run"], ev.run_id, "oracle must write into the loop's own bundle")
                tool_msg = [m for m in provider.calls[-1] if m["role"] == "tool"][0]["content"]
                self.assertIn("proven", tool_msg)
        finally:
            lab.stop()

    def test_signing_key_is_not_handed_to_the_shell(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, 9999)
            ev = Evidence(tmp)
            old = os.environ.get("HX_SIGNING_KEY")
            os.environ["HX_SIGNING_KEY"] = "do-not-leak-me"
            try:
                res = run_bash("echo key=[$HX_SIGNING_KEY]", scope=scope, evidence=ev, cwd=tmp)
            finally:
                if old is None:
                    os.environ.pop("HX_SIGNING_KEY", None)
                else:
                    os.environ["HX_SIGNING_KEY"] = old
            self.assertIn("key=[]", res["output"])


if __name__ == "__main__":
    unittest.main(verbosity=2)


# --------------------------------------------------------------- report, wire format, CLI I/O


def _verdict(oracle, status, grade, reason, key, artifacts=(), evidence=None):
    verdict = {
        "oracle": oracle,
        "status": status,
        "grade": grade,
        "reason": reason,
        "finding_key": key,
        "artifacts": list(artifacts),
    }
    if evidence is not None:
        verdict["evidence"] = evidence
    return verdict


def _report_fixture(tmp):
    """Root with one proven finding (two corroborating claims), one refuted, one unprovable."""
    from hx import report

    root = os.path.join(tmp, ".hx")
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, "scope.json"), "w") as f:
        json.dump({"engagement": {"id": "eng_acme"}, "targets": []}, f)
    ev = Evidence(root, run_id="run_2026")
    ev.emit("run.start", prompt="find idors", pack="offense")
    ev.emit(
        "scope.decision",
        action={"primitive": "http", "url": "http://127.0.0.1:9/users/2"},
        decision={"allow": True, "rule": "target", "target": "127.0.0.1:9"},
    )
    ev.emit(
        "scope.decision",
        action={"primitive": "http", "url": "http://10.0.0.1/"},
        decision={"allow": False, "rule": "deny-network", "target": "10.0.0.1:80"},
    )
    ev.emit("oracle.result", name="idor.differential", verdict={"status": "proven", "grade": "A"})
    ev.emit("run.end", steps=27, wall_ms=92000, usage={"in": 1000, "out": 200}, stop_reason="done")
    led = Ledger(os.path.join(root, "ledger.jsonl"))
    key = "idor|127.0.0.1:9|/users/{id}"
    first = led.assert_claim("A's token reads B's object", "tenant isolation broken", run="run_2026")
    evidence = {
        "params": {"body_other": None},
        "exchanges": {
            "a_other": {
                "method": "GET", "url": "http://127.0.0.1:9/users/2",
                "request_headers": {"Cookie": "sid=alice"}, "status": 200,
                "headers": {"content-type": "application/json"},
                "body": '{"nonce": "sealed-bob"}',
            },
            "a_missing": {
                "method": "GET", "url": "http://127.0.0.1:9/users/2-hxmissing",
                "request_headers": {"Cookie": "sid=alice"}, "status": 404,
                "headers": {}, "body": "",
            },
        },
    }
    led.attach(first["id"], _verdict("idor.differential", "proven", "A", "B's sealed nonce reached A",
                                     key, ["art_abc"], evidence=evidence))
    dup = led.assert_claim("A's token reads B's object", "same bug on the list route", run="run_2026")
    led.attach(dup["id"], _verdict("http.diff", "proven", "B", "response shape differs", key))
    led.attach(dup["id"], _verdict("xss.execute", "proven", "B", "markup differs too, no browser", key))
    ref = led.assert_claim("server-side fetch", "ssrf")
    led.attach(ref["id"], _verdict("ssrf.oob", "refuted", "C", "canary never called", "ssrf|C|x"))
    unk = led.assert_claim("stored xss", "script runs")
    led.attach(unk["id"], _verdict("xss.execute", "unprovable", "C", "browser unavailable", "xss|C|y"))
    led.assert_claim("still thinking", "observed only")
    return root, report


class CvssTest(unittest.TestCase):
    def test_reference_vectors_match_first_scores(self):
        from hx import cvss

        cases = {
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N": (7.1, "High"),
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": (9.3, "Critical"),
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:L/SI:N/SA:N": (6.9, "Medium"),
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N": (6.5, "Medium"),
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": (9.8, "Critical"),
        }
        for vector, expected in cases.items():
            result = cvss.score(vector)
            self.assertEqual((result["score"], result["severity"]), expected, vector)

    def test_normalization_rejects_unknown_versions_and_metrics(self):
        from hx import cvss

        self.assertEqual(cvss.normalize_version(None), "4.0")
        self.assertEqual(cvss.normalize_version("v4"), "4.0")
        self.assertEqual(cvss.normalize_version("CVSS:3.1"), "3.1")
        with self.assertRaises(ValueError):
            cvss.normalize_version("9.9")
        with self.assertRaises(ValueError):
            cvss.score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N/E:P")
        with self.assertRaises(ValueError):
            cvss.score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N/RL:O")

    def test_every_report_mapping_scores_in_both_versions(self):
        from hx import cvss, report

        for profile, mapping in report.FINDING_CVSS.items():
            for version in ("4.0", "3.1"):
                result = cvss.score(mapping[version])
                self.assertEqual(result["version"], version, profile)
                self.assertTrue(result["vector"].startswith(f"CVSS:{version}/"), profile)


class ReportTest(unittest.TestCase):
    def test_collect_groups_by_finding_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, report = _report_fixture(tmp)
            bundle = report.collect(root)
            self.assertEqual(bundle["run"], "run_2026")
            self.assertEqual(len(bundle["groups"]), 1)
            self.assertEqual(len(bundle["groups"]["idor|127.0.0.1:9|/users/{id}"]), 2)
            self.assertEqual(len(bundle["refuted"]), 1)
            self.assertEqual(len(bundle["unprovable"]), 1)
            self.assertEqual(len(bundle["open"]), 1)
            self.assertEqual(bundle["evidence"]["denials"][0]["decision"]["rule"], "deny-network")
            self.assertEqual(bundle["engagement"]["id"], "eng_acme")

    def test_markdown_says_what_was_and_was_not_proven(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, report = _report_fixture(tmp)
            md = report.markdown(report.collect(root))
            self.assertIn("# Findings — eng_acme", md)
            self.assertIn("1 distinct findings", md)
            self.assertIn("proven/A", md)
            self.assertIn("WSTG-ATHZ-04", md)
            self.assertIn("art_abc", md)
            self.assertIn("corroborating claims: 2", md)
            self.assertIn("27 steps", md)
            self.assertIn("canary never called", md)       # refuted is recorded, not deleted
            self.assertIn("browser unavailable", md)       # unprovable is an honest gap
            self.assertIn("Anything not listed as proven was not demonstrated", md)

    def test_sarif_is_valid_2_1_and_maps_grades_to_levels(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, report = _report_fixture(tmp)
            doc = report.sarif(report.collect(root))
            self.assertEqual(doc["version"], "2.1.0")
            run = doc["runs"][0]
            self.assertEqual(run["tool"]["driver"]["name"], "hacktop")
            self.assertEqual(len(run["results"]), 1)
            res = run["results"][0]
            self.assertEqual(res["ruleId"], "hx/idor")
            self.assertEqual(res["level"], "error")      # grade A
            self.assertEqual(res["partialFingerprints"]["hx/v1"], "idor|127.0.0.1:9|/users/{id}")
            self.assertEqual(res["properties"]["standard"], "WSTG-ATHZ-04")
            self.assertEqual(res["properties"]["corroboratingClaims"], 2)
            self.assertEqual(res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                             "127.0.0.1:9/users/{id}")
            self.assertEqual([r["id"] for r in run["tool"]["driver"]["rules"]], ["hx/idor"])

    def test_write_emits_both_files_from_the_same_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, report = _report_fixture(tmp)
            out = report.write(root, os.path.join(tmp, "report"))
            self.assertEqual(out["findings"], 1)
            self.assertEqual(out["cvss"], "4.0")
            with open(out["markdown"]) as f:
                self.assertIn("WSTG-ATHZ-04", f.read())
            with open(out["sarif"]) as f:
                result = json.load(f)["runs"][0]["results"][0]
                self.assertEqual(result["level"], "error")
                self.assertEqual(result["properties"]["cvssVersion"], "4.0")
                self.assertEqual(result["properties"]["cvssScore"], 7.1)
                self.assertEqual(result["properties"]["cvssSeverity"], "High")
            out3 = report.write(root, os.path.join(tmp, "report31"), cvss_version="3.1")
            self.assertEqual(out3["cvss"], "3.1")
            with open(out3["markdown"]) as f:
                self.assertIn("CVSS 3.1: **6.5 Medium**", f.read())
            with open(out3["sarif"]) as f:
                props = json.load(f)["runs"][0]["results"][0]["properties"]
                self.assertEqual(props["cvssVersion"], "3.1")
                self.assertEqual(props["cvssScore"], 6.5)

    def test_markdown_has_poc_and_switches_cvss_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, report = _report_fixture(tmp)
            bundle = report.collect(root)
            md4 = report.markdown(bundle)
            self.assertIn("CVSS: 4.0 base scores", md4)
            self.assertIn("CVSS 4.0: **7.1 High**", md4)
            self.assertIn("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", md4)
            self.assertIn("Base score from demonstrated impact only", md4)
            self.assertIn("#### PoC (text)", md4)
            self.assertIn("GET http://127.0.0.1:9/users/2", md4)
            self.assertIn("Cookie: sid=alice", md4)
            self.assertIn("sealed-bob", md4)
            self.assertIn("Missing-object control", md4)
            self.assertIn("HTTP 404", md4)
            md3 = report.markdown(bundle, "3.1")
            self.assertIn("CVSS: 3.1 base scores", md3)
            self.assertIn("CVSS 3.1: **6.5 Medium**", md3)
            self.assertIn("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", md3)
            self.assertNotIn("CVSS:4.0/", md3)

    def test_acp_report_filters_run_and_summarizes_cvss(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, report = _report_fixture(tmp)
            text = report.acp_report(root, run="run_2026")
            self.assertIn("## Proven findings (CVSS 4.0)", text)
            self.assertIn("| Score | Severity | Finding |", text)
            self.assertIn("| 7.1 | High | A's token reads B's object |", text)
            self.assertIn("#### PoC (text)", text)
            self.assertIn("sealed-bob", text)
            self.assertIn("Evidence replay: `hx replay run_2026`", text)
            other = report.acp_report(root, run="run_other")
            self.assertIn("No proven findings in this run.", other)
            text31 = report.acp_report(root, run="run_2026", cvss_version="3.1")
            self.assertIn("CVSS 3.1: **6.5 Medium**", text31)
            self.assertIn("| 6.5 | Medium |", text31)

    def test_poc_text_covers_browser_state_race_xss_and_classproof_evidence(self):
        from hx import report

        def claim(key, oracle, evidence):
            return {
                "id": "clm_x", "subject": "finding",
                "verdicts": [_verdict(oracle, "proven", "A", "reason", key, evidence=evidence)],
            }

        csrf = claim("browser|127.0.0.1:9|/account/email#csrf", "browser.identity", {
            "kind": "csrf", "target_url": "http://127.0.0.1:9/account/email",
            "login_url": "http://127.0.0.1:9/login?as=bob&next=attack",
            "attack_url": "http://127.0.0.2:9/attack?kind=csrf",
            "value_path": "email",
            "authenticated_http": {"method": "GET", "url": "http://127.0.0.1:9/account/state",
                                   "status": 200, "body": '{"email": "bob@lab.invalid"}'},
            "after": {"method": "GET", "url": "http://127.0.0.1:9/account/state",
                      "status": 200, "body": '{"email": "attacker-123@lab.invalid"}'},
            "control_attack_http": {"method": "GET", "url": "http://127.0.0.2:9/attack",
                                    "status": 200, "body": "control"},
        })
        text = report.poc_text(csrf)
        self.assertIn("Kind: csrf", text)
        self.assertIn("State field: email", text)
        self.assertIn("attacker-123@lab.invalid", text)
        self.assertIn("Post-write read", text)

        state = claim("state|127.0.0.1:9|/profile|role", "state.delta", {
            "field": "role", "body": {"role": "hx-admin"},
            "a": {"act": {"method": "POST", "url": "http://127.0.0.1:9/profile", "status": 200},
                  "before": "user", "after": "hx-admin"},
            "c": {"act": {"method": "POST", "url": "http://127.0.0.1:9/profile", "status": 200},
                  "before": "user", "after": "user"},
        })
        text = report.poc_text(state)
        self.assertIn("Smuggled field: role", text)
        self.assertIn("Attack write", text)
        self.assertIn("Control write (field omitted)", text)

        race = claim("race|127.0.0.1:9|/coupons/{id}", "race.limit", {
            "mode": "concurrent", "mode_param": "mode",
            "attack": {"url": "http://127.0.0.1:9/coupons/x/redeem", "tokens": ["a", "b"],
                       "responses": [{"status": 200}, {"status": 200}],
                       "after": {"method": "GET", "url": "http://127.0.0.1:9/coupons/x",
                                 "status": 200, "body": '{"count": 2}'}},
            "control": {"url": "http://127.0.0.1:9/coupons/y/redeem", "tokens": ["c", "d"],
                        "responses": [{"status": 200}, {"status": 409}],
                        "after": {"method": "GET", "url": "http://127.0.0.1:9/coupons/y",
                                  "status": 200, "body": '{"count": 1}'}},
        })
        text = report.poc_text(race)
        self.assertIn("Concurrent attack: POST http://127.0.0.1:9/coupons/x/redeem", text)
        self.assertIn("HTTP [200, 200]", text)
        self.assertIn("Sequential control", text)

        xss = claim("xss|127.0.0.1:9|/notes", "xss.execute", {
            "payload": "<script>document.documentElement.dataset.hx='n'</script>",
            "nonce": "n", "login_url": "http://127.0.0.1:9/login?as=bob&next={next}",
            "submit": {"method": "POST", "url": "http://127.0.0.1:9/notes", "status": 200},
            "page": {"method": "GET", "url": "http://127.0.0.1:9/notes", "status": 200,
                     "body": "<html>note</html>"},
            "dom": "<html data-hx=\"n\">",
            "anonymous_page": {"method": "GET", "url": "http://127.0.0.1:9/notes", "status": 403},
        })
        text = report.poc_text(xss)
        self.assertIn("Payload: <script>", text)
        self.assertIn("Login URL:", text)
        self.assertIn("Runtime DOM: data-hx='n'", text)
        self.assertIn("Anonymous control", text)

        classic_cors = claim("cors|127.0.0.1:9|/api", "http.classproof", {
            "kind": "cors", "values": {"marker": "m"},
            "test": [{"method": "GET", "url": "http://127.0.0.1:9/api",
                      "request_headers": {"Origin": "http://127.0.0.2:9"}, "status": 200,
                      "headers": {"access-control-allow-origin": "http://127.0.0.2:9",
                                  "access-control-allow-credentials": "true"},
                      "body": '{"nonce": "m"}'}],
            "control": [{"method": "GET", "url": "http://127.0.0.1:9/api",
                         "request_headers": {"Origin": "http://127.0.0.3:9"}, "status": 200,
                         "headers": {"access-control-allow-origin": "http://127.0.0.3:9",
                                     "access-control-allow-credentials": "true"},
                         "body": '{"nonce": "m"}'}],
        })
        self.assertEqual(report.finding_profile(classic_cors), "cors")
        self.assertEqual(report.cvss_for_claim(classic_cors)["severity"], "High")
        text = report.poc_text(classic_cors)
        self.assertIn("Class: cors", text)
        self.assertIn("Origin: http://127.0.0.2:9", text)
        self.assertIn("Access-Control-Allow-Origin: http://127.0.0.2:9", text)
        self.assertIn("Access-Control-Allow-Credentials: true", text)

        traversal = claim("traversal|127.0.0.1:9|/files", "http.classproof", {
            "kind": "traversal", "values": {"value": "../secret.txt", "marker": "m"},
            "test": [{"method": "GET", "url": "http://127.0.0.1:9/files?name=../secret.txt",
                      "status": 200, "body": "m"}],
            "control": [{"method": "GET", "url": "http://127.0.0.1:9/files?name=../missing",
                         "status": 404, "body": ""}],
            "baseline": [{"method": "GET", "url": "http://127.0.0.1:9/files?name=readme.txt",
                          "status": 200, "body": "readme"}],
        })
        text = report.poc_text(traversal)
        self.assertIn("Class: traversal", text)
        self.assertIn("Test arm", text)
        self.assertIn("Control arm", text)
        self.assertIn("Baseline arm", text)


class _Wire(http.server.BaseHTTPRequestHandler):
    """Captures the request and replays a canned reply, so adapters are testable offline."""

    seen = {}
    reply = (200, {})

    def do_POST(self):
        n = int(self.headers.get("content-length") or 0)
        type(self).seen = {
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body": json.loads(self.rfile.read(n) or b"{}"),
        }
        code, payload = type(self).reply
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *a):
        pass


class ProviderWireTest(unittest.TestCase):
    def setUp(self):
        from hx.provider import bash_tool_schema

        self.tool = bash_tool_schema()
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Wire)
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        _Wire.seen = {}
        _Wire.reply = (200, {})

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def test_tool_free_scope_call_omits_empty_tools_field(self):
        from hx.provider import AnthropicProvider, OpenAIProvider

        _Wire.reply = (200, {"choices": [{"message": {"content": "{}"}}], "usage": {}})
        OpenAIProvider("m", "k", base=self.base).complete("sys", [{"role": "user", "content": "scope"}], [])
        self.assertNotIn("tools", _Wire.seen["body"])
        _Wire.reply = (200, {"content": [{"type": "text", "text": "{}"}], "usage": {}})
        AnthropicProvider("m", "k", base=self.base).complete("sys", [{"role": "user", "content": "scope"}], [])
        self.assertNotIn("tools", _Wire.seen["body"])

    def test_openai_adapter_sends_parameters_and_parses_the_call(self):
        from hx.provider import OpenAIProvider

        _Wire.reply = (
            200,
            {
                "choices": [
                    {
                        "message": {
                            "content": "looking",
                            "tool_calls": [
                                {"id": "c1", "type": "function",
                                 "function": {"name": "bash", "arguments": '{"cmd": "curl -s $T/x"}'}}
                            ],
                        }
                    }
                ],
                "usage": {"prompt_tokens": 5, "completion_tokens": 2},
            },
        )
        resp = OpenAIProvider("deepseek-v4-1-flash-1017", "k-test", base=self.base).complete(
            "sys", [{"role": "user", "content": "go"}], [self.tool]
        )
        sent = _Wire.seen
        self.assertEqual(sent["path"], "/chat/completions")
        self.assertEqual(sent["headers"]["authorization"], "Bearer k-test")
        self.assertEqual(sent["body"]["messages"][0], {"role": "system", "content": "sys"})
        fn = sent["body"]["tools"][0]["function"]
        self.assertEqual(fn["parameters"]["required"], ["cmd"])   # not input_schema
        self.assertNotIn("input_schema", json.dumps(sent["body"]))
        self.assertEqual(resp.text, "looking")
        self.assertEqual(resp.tool_calls[0].input, {"cmd": "curl -s $T/x"})
        self.assertEqual(resp.usage, {"in": 5, "out": 2})

    def test_anthropic_adapter_wire_format(self):
        from hx.provider import AnthropicProvider

        _Wire.reply = (
            200,
            {
                "content": [
                    {"type": "text", "text": "checking"},
                    {"type": "tool_use", "id": "tu1", "name": "bash", "input": {"cmd": "id"}},
                ],
                "usage": {"input_tokens": 3, "output_tokens": 4},
                "stop_reason": "tool_use",
            },
        )
        provider = AnthropicProvider("claude-sonnet-4-6", "k-ant", base=self.base)
        resp = provider.complete(
            "sys",
            [
                {"role": "user", "content": "go"},
                {"role": "assistant", "content": "", "tool_calls": [{"id": "tu1", "name": "bash", "input": {"cmd": "id"}}]},
                {"role": "tool", "tool_call_id": "tu1", "content": "uid=0"},
            ],
            [self.tool],
        )
        sent = _Wire.seen
        self.assertEqual(sent["path"], "/v1/messages")
        self.assertEqual(sent["headers"]["x-api-key"], "k-ant")
        self.assertEqual(sent["headers"]["anthropic-version"], "2023-06-01")
        self.assertEqual(sent["body"]["system"], "sys")
        self.assertEqual(sent["body"]["tools"][0]["input_schema"]["required"], ["cmd"])
        self.assertEqual(sent["body"]["messages"][0]["content"][0], {"type": "text", "text": "go"})
        last = sent["body"]["messages"][-1]
        self.assertEqual(last["role"], "user")
        self.assertEqual(last["content"][0]["type"], "tool_result")
        self.assertEqual(last["content"][0]["tool_use_id"], "tu1")
        self.assertEqual(resp.tool_calls[0].input, {"cmd": "id"})
        self.assertEqual(resp.stop, "tool_use")

    def test_http_error_body_is_surfaced_not_swallowed(self):
        from hx.provider import OpenAIProvider

        _Wire.reply = (400, {"error": {"message": "model not found: gpt-9"}})
        with self.assertRaises(RuntimeError) as ctx:
            OpenAIProvider("gpt-9", "k", base=self.base).complete("s", [{"role": "user", "content": "x"}], [self.tool])
        self.assertIn("400", str(ctx.exception))
        self.assertIn("model not found: gpt-9", str(ctx.exception))

    def test_build_wires_mistral_defaults_and_rejects_unknown(self):
        from hx.provider import OpenAIProvider, build

        saved = {k: os.environ.pop(k, None) for k in ("HX_PROVIDER", "HX_MODEL")}
        try:
            provider = build("mistral", None)
            self.assertIsInstance(provider, OpenAIProvider)
            self.assertEqual(provider.model, "deepseek-v4-1-flash-1017")
            self.assertIn("api.mistral.ai", provider.base)
            with self.assertRaises(ValueError):
                build("nope", None)
        finally:
            for k, v in saved.items():
                if v is not None:
                    os.environ[k] = v


class IdentityTest(unittest.TestCase):
    def test_identity_headers_resolve_label_env_and_vault(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = default_scope_doc("127.0.0.1", 9999)
            doc["identities"] = {
                "alice": {"headers": {"Cookie": "sid=alice"}},
                "bob": {"secret_ref": "env:HX_TEST_BOB"},
                "carol": {"secret_ref": "vault:kv/cyber/users#carol"},
            }
            path = os.path.join(tmp, "scope.json")
            Scope(doc, path).save(path)
            scope = Scope.load(path)
            self.assertEqual(scope.identity_headers("alice"), {"Cookie": "sid=alice"})
            os.environ["HX_TEST_BOB"] = '{"Authorization": "Bearer bob-token"}'
            try:
                self.assertEqual(scope.identity_headers("bob"), {"Authorization": "Bearer bob-token"})
                os.environ["HX_TEST_BOB"] = "sid=bob-raw"
                self.assertEqual(scope.identity_headers("bob"), {"Cookie": "sid=bob-raw"})
            finally:
                os.environ.pop("HX_TEST_BOB", None)
            with self.assertRaises(ScopeError):
                scope.identity_headers("mallory")
            with self.assertRaises(ScopeError):
                scope.identity_headers("carol")   # vault refs are the runner's job, not v0's

    def test_oracle_ctx_prefers_literal_headers_and_errors_helpfully(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = default_scope_doc("127.0.0.1", 9999)
            doc["identities"] = {"alice": {"headers": {"Cookie": "sid=alice"}}}
            path = os.path.join(tmp, "scope.json")
            Scope(doc, path).save(path)
            ctx = oracles.Ctx(Scope.load(path), Evidence(tmp))
            self.assertEqual(ctx.ident("alice"), {"Cookie": "sid=alice"})
            self.assertEqual(ctx.ident(None), {})
            self.assertEqual(ctx.resolve_identity({"identity_a": "alice"}, "a"), {"Cookie": "sid=alice"})
            self.assertEqual(ctx.resolve_identity({"headers_a": {"X-Test": "1"}}, "a"), {"X-Test": "1"})
            both = {"identity_a": "mallory", "headers_a": {"Cookie": "sid=bob"}}
            self.assertEqual(ctx.resolve_identity(both, "a"), {"Cookie": "sid=bob"},
                             "explicit headers win; an invented label must not crash the run")
            with self.assertRaisesRegex(ValueError, "literal headers"):
                ctx.resolve_identity({"identity_a": "mallory"}, "a")
            self.assertIsNone(ctx.resolve_identity({}, "a"))


class CliIoTest(unittest.TestCase):
    """Every operator-facing command, run for real against one root."""

    def test_io_commands_roundtrip(self):
        from hx.cli import main

        saved = {k: os.environ.pop(k, None) for k in ("HX_ROOT", "HX_RUN")}
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, ".hx")
            os.environ["HX_ROOT"] = root
            try:
                self.assertEqual(main(["init", "--target", "127.0.0.1:9999"]), 0)

                self.assertEqual(main(["claim", "add", "s", "p"]), 0)
                led = Ledger(os.path.join(root, "ledger.jsonl"))
                cid = led.all()[0]["id"]
                led.attach(cid, _verdict("idor.differential", "proven", "A", "nonce returned", "idor|127.0.0.1|/profile/{id}"))
                self.assertEqual(main(["claim", "list"]), 0)
                self.assertEqual(main(["claim", "summary"]), 0)
                self.assertEqual(main(["claim", "show", "--id", cid]), 0)
                self.assertEqual(main(["claim", "show", "--id", "clm_nope"]), 2)
                self.assertEqual(main(["findings"]), 0)
                self.assertEqual(main(["findings", "--raw"]), 0)

                ev = Evidence(root, run_id="run_cli")
                ev.emit("run.start", prompt="p", pack="offense")
                aid = ev.artifact(b"<html>proof</html>", "http.body")
                ev.emit("run.end", steps=2, wall_ms=10, usage={"in": 1, "out": 1}, stop_reason="done")
                os.environ["HX_RUN"] = "run_cli"
                self.assertEqual(main(["log", "verify"]), 0)
                self.assertEqual(main(["log", "runs"]), 0)
                self.assertEqual(main(["artifact", "ls"]), 0)
                self.assertEqual(main(["artifact", "cat", aid]), 0)

                self.assertEqual(main(["surface", "add", "http://127.0.0.1:9999/users"]), 0)
                self.assertEqual(main(["surface", "ls"]), 0)
                key = Surface(os.path.join(root, "surface.jsonl")).all()[0].key
                self.assertEqual(main(["surface", "claim", key]), 0)
                self.assertTrue(Surface(os.path.join(root, "surface.jsonl")).claim(key))  # same worker: idempotent
                self.assertFalse(Surface(os.path.join(root, "surface.jsonl")).claim(key, by="other"))
                self.assertEqual(main(["surface", "release", key]), 0)
                self.assertEqual(main(["surface", "tested", key]), 0)
                self.assertEqual(main(["surface", "ls", "--untested"]), 0)
                self.assertEqual(main(["surface", "tested", "no-such-key"]), 0)

                self.assertEqual(main(["bundle", "run_cli", os.path.join(tmp, "bundle")]), 0)
                self.assertTrue(os.path.exists(os.path.join(tmp, "bundle", "README.txt")))
                self.assertEqual(main(["report", "--out", os.path.join(tmp, "report")]), 0)
                self.assertTrue(os.path.exists(os.path.join(tmp, "report", "findings.sarif")))

                self.assertEqual(main(["replay", "run_cli"]), 0)
            finally:
                for k in ("HX_ROOT", "HX_RUN"):
                    os.environ.pop(k, None)
                for k, v in saved.items():
                    if v is not None:
                        os.environ[k] = v
