"""Two small servers: the out-of-band canary, and an allow-listing egress proxy.

The canary is how SSRF/RCE get proven without guessing. The proxy is per-host attribution
for anything that honours HTTP(S)_PROXY; it is layer two, not the whole boundary.
"""

from __future__ import annotations

import select
import socket
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

MAX_HEAD = 128 * 1024


def _header(headers: list[bytes], name: bytes) -> str:
    for line in headers:
        key, _, value = line.partition(b":")
        if key.strip().lower() == name:
            return value.strip().decode("latin-1")
    return ""


class Canary:
    """Records every inbound request: path, headers, source. Never executes anything."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self.hits: list[dict] = []
        canary = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _record(self):
                canary.hits.append(
                    {
                        "ts": time.time(),
                        "path": self.path,
                        "method": self.command,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "client": self.client_address[0],
                    }
                )

            def do_GET(self):
                self._record()
                body = b"hx-canary"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                self._record()
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_a):
                pass

        self._srv = ThreadingHTTPServer((host, port), Handler)
        self._srv.daemon_threads = True
        self.host, self.port = self._srv.server_address[0], self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def start(self) -> "Canary":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()

    def url(self, path: str = "/") -> str:
        return f"http://{self.host}:{self.port}{path}"


class EgressProxy:
    """CONNECT + absolute-URI proxy. Deny by default, one decision per connection.

    The socket is parsed by hand on purpose: a buffered reader would swallow request-body
    bytes that then never reach the upstream, which is how the first version hung.
    """

    def __init__(self, scope, host: str = "127.0.0.1", port: int = 0):
        self.scope = scope
        self.decisions: list[dict] = []
        proxy = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                sock = self.request
                sock.settimeout(30)
                buf = b""
                while b"\r\n\r\n" not in buf:
                    try:
                        chunk = sock.recv(65536)
                    except OSError:
                        return
                    if not chunk:
                        return
                    buf += chunk
                    if len(buf) > MAX_HEAD:
                        return _deny(sock, "header-too-large", "")
                head, _, rest = buf.partition(b"\r\n\r\n")
                lines = head.split(b"\r\n")
                try:
                    method, target, version = lines[0].decode("latin-1").split()
                except ValueError:
                    return _deny(sock, "malformed-request-line", head[:80].decode("latin-1", "replace"))
                headers = [line for line in lines[1:] if line.strip()]

                if method.upper() == "CONNECT":
                    host, _, port = target.partition(":")
                    return self._tunnel(sock, host, int(port or 443), b"")
                if target.lower().startswith("https://"):
                    return _deny(sock, "https-requires-connect", target)
                if not target.lower().startswith("http://"):
                    return _deny(sock, "not-an-absolute-uri", target)

                decision = proxy.scope.resolve_url(target, method)
                proxy.decisions.append({
                    "ts": time.time(), **decision.as_event(), "method": method,
                    "origin": _header(headers, b"origin"), "referer": _header(headers, b"referer"),
                })
                if not decision.allow:
                    return _deny(sock, decision.rule, target)

                u = urlsplit(target)
                origin = (u.path or "/") + (f"?{u.query}" if u.query else "")
                drop = {b"proxy-connection", b"connection", b"keep-alive"}
                out = [f"{method} {origin} {version}".encode()]
                out += [h for h in headers if h.split(b":")[0].strip().lower() not in drop]
                out.append(b"Connection: close")
                self._forward(sock, u.hostname, u.port or 80, b"\r\n".join(out) + b"\r\n\r\n" + rest)

            def _tunnel(self, sock, host, port, rest):
                decision = proxy.scope.resolve(host, port)
                proxy.decisions.append({"ts": time.time(), **decision.as_event(), "connect": True})
                if not decision.allow:
                    return _deny(sock, decision.rule, f"{host}:{port}")
                try:
                    upstream = socket.create_connection((host, port), timeout=10)
                except OSError as e:
                    return _deny(sock, f"upstream:{type(e).__name__}", f"{host}:{port}")
                sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                _pump(sock, upstream, rest)

            def _forward(self, sock, host, port, payload):
                try:
                    upstream = socket.create_connection((host, port), timeout=10)
                except OSError as e:
                    return _deny(sock, f"upstream:{type(e).__name__}", f"{host}:{port}")
                try:
                    upstream.sendall(payload)
                except OSError:
                    upstream.close()
                    return
                _pump(sock, upstream, b"")

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True
            allow_reuse_address = True

        self._srv = Server((host, port), Handler)
        self.host, self.port = self._srv.server_address[0], self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def start(self) -> "EgressProxy":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()

    def env(self) -> dict:
        url = f"http://{self.host}:{self.port}"
        return {
            "HTTP_PROXY": url, "HTTPS_PROXY": url, "http_proxy": url, "https_proxy": url,
            "NO_PROXY": "", "no_proxy": "",
        }


def _deny(sock, rule: str, target: str) -> None:
    body = f"hacktop egress: denied ({rule}) {target}\n".encode()
    head = (
        b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n"
    )
    try:
        sock.sendall(head + body)
    except OSError:
        pass


def _pump(client, upstream, rest: bytes) -> None:
    if rest:
        try:
            upstream.sendall(rest)
        except OSError:
            client.close()
            upstream.close()
            return
    conns = [client, upstream]
    try:
        while True:
            readable, _, errored = select.select(conns, [], conns, 30)
            if errored or not readable:
                return
            for s in readable:
                try:
                    data = s.recv(65536)
                except OSError:
                    return
                if not data:
                    return
                other = upstream if s is client else client
                other.sendall(data)
    finally:
        try:
            upstream.close()
        except OSError:
            pass
