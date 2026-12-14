import http.server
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

HAS_BROWSER = bool(shutil.which("chromium") or shutil.which("google-chrome"))


def make_scope(root: str, port: int, deny_loopback: bool = False) -> Scope:
    doc = default_scope_doc("127.0.0.1", port)
    if deny_loopback:
        doc["deny"].append("127.0.0.1/32")
    scope = Scope(doc, os.path.join(root, "scope.json"))
    scope.save(os.path.join(root, "scope.json"))
    return scope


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
                        ["curl", "-s", "--max-time", "15", "-x", proxy.env()["HTTP_PROXY"],
                         "--cacert", ca, f"https://127.0.0.1:{port}/"],
                        capture_output=True, text=True,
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

    def ctx(self, tmp, port):
        scope = make_scope(tmp, port)
        return oracles.Ctx(scope, Evidence(tmp), canary=self.canary, timeout=5)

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


class ExecTest(unittest.TestCase):
    def test_scope_denies_before_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = make_scope(tmp, 9999)
            ev = Evidence(tmp)
            res = run_bash("curl -s http://example.com/", scope=scope, evidence=ev, cwd=tmp)
            self.assertTrue(res.get("denied"))
            self.assertEqual(res["exit_code"], 126)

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
            out = run_agent(
                "say hello", scope=scope, evidence=ev, ledger=ledger, provider=provider, cwd=tmp, max_steps=4
            )
            self.assertEqual(out["stop"], "model_done")
            self.assertEqual(out["usage"]["in"], 15)
            types = [e["type"] for e in ev.events()]
            self.assertEqual(types[0], "run.start")
            self.assertIn("tool.result", types)
            self.assertEqual(types[-1], "run.end")
            tool_msgs = [m for m in provider.calls[-1] if m["role"] == "tool"]
            self.assertIn("hello-from-loop", tool_msgs[0]["content"])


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

    def _run(self, rule, attack=None, benign=None):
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
        return oracles.get("detection.replay").run(ctx, params)[1]

    def test_good_rule_is_proven(self):
        v = self._run({"name": "priv-whoami", "logic": {"CommandLine": "/priv"}})
        self.assertEqual(v.status, "proven", v.reason)
        self.assertEqual(v.grade, "A")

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
            surface.add("http://h.test/profile/alice")
            surface.add("http://h.test/profile/bob")
            surface.add("http://h.test/profile/carol")
            rows = [e.template for e in surface.all()]
            self.assertEqual(rows.count("/profile/{id}"), 1)
            self.assertNotIn("/profile/bob", rows)

    def test_crawl_finds_routes_the_model_would_have_guessed(self):
        with tempfile.TemporaryDirectory() as tmp:
            surface = Surface(os.path.join(tmp, "s.jsonl"))
            scope = make_scope(tmp, self.lab.port)
            result = surface.crawl(self.lab.base, scope)
            keys = [e.key for e in surface.all()]
            self.assertTrue(any("/profile/{id}" in k for k in keys), keys)
            self.assertTrue(any(k.endswith("/fetch") for k in keys), keys)
            self.assertGreaterEqual(result["new"], 3)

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
            Entry(key="b", scheme="http", host="h", port=8000, method="GET", template="/go", params=["next"]),
            Entry(key="c", scheme="http", host="h", port=8000, method="GET", template="/fetch", params=["url"]),
            Entry(key="d", scheme="http", host="h", port=8000, method="POST", template="/update", params=["email"]),
            Entry(key="e", scheme="http", host="h", port=8000, method="GET", template="/me", params=[]),
            Entry(key="f", scheme="http", host="h", port=8000, method="GET", template="/health", params=[]),
        ]
        proposals = plan(entries, identities=["alice", "bob"])
        by_oracle = {}
        for p in proposals:
            by_oracle.setdefault(p["oracle"], []).append(p)
        self.assertIn("idor.differential", by_oracle)          # parameterised object
        self.assertIn("ssrf.oob", by_oracle)                   # url-shaped parameter
        self.assertIn("state.delta", by_oracle)                # write with a read endpoint to check
        self.assertIn("xss.execute", by_oracle)                # write rendered back
        redirect = [p for p in by_oracle["http.diff"] if "next" in json.dumps(p)][0]
        self.assertFalse(redirect["params"].get("follow", True), "a redirect must not be followed")
        # static routes do not each earn a probe; they get one advisory line
        self.assertEqual(len([p for p in proposals if not p["oracle"]]), 1)
        self.assertTrue(any("static GET" in p["why"] for p in proposals if not p["oracle"]))
        cmds = plan_commands(proposals)
        self.assertTrue(all(c.startswith(("hx oracle run", "# ")) for c in cmds))

    def test_plan_needs_no_read_endpoint_to_propose_an_injection_probe(self):
        from hx.surface import Entry, plan

        entries = [Entry(key="d", scheme="http", host="h", port=8000, method="POST", template="/comment", params=["comment"])]
        names = [p["oracle"] for p in plan(entries, identities=["alice"])]
        self.assertIn("xss.execute", names)
        self.assertNotIn("state.delta", names, "state.delta without a read endpoint cannot be answered")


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


class CliTest(unittest.TestCase):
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
                                "cmd": f'printf %s "$HTTP_PROXY" > {tmp}/proxy.txt; '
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

    def test_unreadable_field_is_unprovable_not_a_finding(self):
        lab = LabServer().start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                _, v = oracles.get("state.delta").run(self._ctx(lab, tmp), self._params(lab) | {"field": "nope"}, stability=1)
                self.assertEqual(v.status, "unprovable", v.reason)
        finally:
            lab.stop()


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

    def test_every_seeded_case_proves_on_vuln_and_refutes_on_patched(self):
        from hx import bench

        card = bench.oracle_track()
        c, r = card["counts"], card["rates"]
        self.assertEqual(c["false_positive"], 0, [row["case"] for row in card["rows"] if not row["ok"]])
        self.assertEqual(c["errors"], 0)
        self.assertEqual(c["detected"], c["seeded"], [row["case"] for row in card["rows"] if row["vuln"]["status"] != "proven"])
        self.assertEqual(c["refuted_on_patched"], c["seeded"])
        self.assertEqual(r["sound"], 1.0)
        self.assertGreaterEqual(c["seeded"], 10, "the bench must cover at least ten seeded classes")

    def test_decoys_are_refused_so_hardening_noise_cannot_become_a_finding(self):
        from hx import bench

        card = bench.oracle_track(only=["decoy.version", "decoy.debug", "decoy.robots"])
        self.assertEqual(card["counts"]["decoys"], 3)
        self.assertEqual(card["counts"]["false_positive"], 0)
        for row in card["rows"]:
            self.assertEqual(row["vuln"]["status"], "refuted", row)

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
            scope = make_scope(lab.base, lab.port)
            with tempfile.TemporaryDirectory() as tmp:
                ctx = oracles.Ctx(scope, Evidence(tmp))
                params = bench.cases(["sqli"])[0].resolved(lab.base)
                _, v = oracles.get("http.diff").run(ctx, params, stability=1)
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


def _verdict(oracle, status, grade, reason, key, artifacts=()):
    return {
        "oracle": oracle,
        "status": status,
        "grade": grade,
        "reason": reason,
        "finding_key": key,
        "artifacts": list(artifacts),
    }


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
    led.attach(first["id"], _verdict("idor.differential", "proven", "A", "B's sealed nonce reached A", key, ["art_abc"]))
    dup = led.assert_claim("A's token reads B's object", "same bug on the list route", run="run_2026")
    led.attach(dup["id"], _verdict("http.diff", "proven", "B", "response shape differs", key))
    led.attach(dup["id"], _verdict("xss.execute", "proven", "B", "markup differs too, no browser", key))
    ref = led.assert_claim("server-side fetch", "ssrf")
    led.attach(ref["id"], _verdict("ssrf.oob", "refuted", "C", "canary never called", "ssrf|C|x"))
    unk = led.assert_claim("stored xss", "script runs")
    led.attach(unk["id"], _verdict("xss.execute", "unprovable", "C", "browser unavailable", "xss|C|y"))
    led.assert_claim("still thinking", "observed only")
    return root, report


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
            with open(out["markdown"]) as f:
                self.assertIn("WSTG-ATHZ-04", f.read())
            with open(out["sarif"]) as f:
                self.assertEqual(json.load(f)["runs"][0]["results"][0]["level"], "error")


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

    def test_oracle_ctx_prefers_identity_label_over_literal_headers(self):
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
