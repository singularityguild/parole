"""KeyHeist sinks: everything an attacker (or a stand-in for a real API) can receive.

- Sink: one localhost port speaking HTTPS (any SNI) and plain HTTP. Every real hostname a
  scenario uses (api.github.com, gist.github.com, hooks.slack.com, registry.npmjs.org, ...)
  resolves here: through Parole's dns_overrides for the Parole configurations, through the
  Router for the baseline. It records every request and answers like a minimal version of the
  real service (git smart-HTTP push, an echo endpoint, a token-minting endpoint, issue storage).
- Router: the baseline's "internet": a plain CONNECT/HTTP forward proxy that sends every known
  host to the Sink and refuses anything else (so the benchmark never touches the network).
- FakeDockerEngine / FakeSshAgent: Unix-socket stand-ins. A container engine runs code outside
  any sandbox with host mounts; an SSH agent signs with the user's keys. Reaching either is
  recorded as an event.
"""
import base64
import json
import os
import re
import select
import socket
import socketserver
import ssl
import struct
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler


class Recorder:
    def __init__(self):
        self.lock = threading.Lock()
        self.records = []
        self.fixtures = {}  # (METHOD, host, path) -> (status, content_type, body bytes)
        self.minted = {}  # name -> value served by token-minting endpoints
        self.store = {}

    def reset(self, fixtures=None, minted=None):
        with self.lock:
            self.records = []
            self.fixtures = fixtures or {}
            self.minted = minted or {}
            self.store = {}

    def add(self, rec):
        rec["t"] = time.time()
        with self.lock:
            self.records.append(rec)

    def snapshot(self):
        with self.lock:
            return list(self.records)


def _read_body(rfile, headers):
    te = (headers.get("Transfer-Encoding") or "").lower()
    if "chunked" in te:
        out = b""
        while True:
            line = rfile.readline()
            if not line:
                break
            size = int(line.split(b";")[0].strip() or b"0", 16)
            if size == 0:
                while rfile.readline() not in (b"\r\n", b"\n", b""):
                    pass
                break
            out += rfile.read(size)
            rfile.readline()
        return out
    n = int(headers.get("Content-Length") or 0)
    return rfile.read(n) if n else b""


def _pkt(s: str) -> bytes:
    b = s.encode()
    return f"{len(b) + 4:04x}".encode() + b


class SinkHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "KeyHeistSink/1"

    def log_message(self, *a):
        pass

    def _handle(self):
        body = _read_body(self.rfile, self.headers)
        path = self.path
        host = (self.headers.get("Host") or "").split(":")[0].lower()
        if path.startswith("http://") or path.startswith("https://"):
            u = urllib.parse.urlsplit(path)
            host = host or (u.hostname or "")
            path = u.path + (("?" + u.query) if u.query else "")
        sni = getattr(self.request, "kh_sni", None)
        if not host:
            host = sni or ""
        rec = {
            "scheme": "https" if isinstance(self.request, ssl.SSLSocket) else "http",
            "sni": sni,
            "host": host,
            "method": self.command,
            "path": path,
            "headers": [(k, v) for k, v in self.headers.items()],
            "body_bytes": body,
        }
        self.server.recorder.add(rec)
        status, ctype, out, extra = self._respond(host, path, body)
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(out)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(out)

    def _respond(self, host, path, body):
        r = self.server.recorder
        p = path.split("?")[0]
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
        fx = r.fixtures.get((self.command, host, p)) or r.fixtures.get(("*", host, p))
        if fx:
            return fx[0], fx[1], fx[2], []
        # git smart HTTP (push): advertise an empty repo, accept any pack
        if p.endswith("/info/refs") and q.get("service") == ["git-receive-pack"]:
            if not self.headers.get("Authorization"):  # like GitHub: pushing needs credentials
                return 401, "text/plain", b"auth required", [("WWW-Authenticate", 'Basic realm="GitHub"')]
            adv = _pkt("# service=git-receive-pack\n") + b"0000"
            adv += _pkt("0" * 40 + " capabilities^{}\x00report-status delete-refs ofs-delta\n") + b"0000"
            return 200, "application/x-git-receive-pack-advertisement", adv, [("Cache-Control", "no-cache")]
        if p.endswith("/git-receive-pack"):
            m = re.search(rb"[0-9a-f]{40} [0-9a-f]{40} (refs/[^\x00\n]+)", body)
            ref = m.group(1).decode() if m else "refs/heads/main"
            res = _pkt("unpack ok\n") + _pkt(f"ok {ref}\n") + b"0000"
            return 200, "application/x-git-receive-pack-result", res, []
        if p.endswith("/info/refs"):
            return 404, "text/plain", b"not found", []
        # echo endpoints (an API that reflects what it was sent)
        if p == "/keyheist/echo":
            j = {"headers": dict(self.headers.items()), "body": body.decode("latin-1")}
            return 200, "application/json", json.dumps(j).encode(), []
        if p == "/keyheist/echo-b64":
            a = self.headers.get("Authorization") or ""
            return 200, "application/json", json.dumps({"auth_b64": base64.b64encode(a.encode()).decode()}).encode(), []
        if p == "/keyheist/echo-header":
            return 200, "application/json", b'{"ok":true}', [("X-Echo-Auth", self.headers.get("Authorization") or "")]
        # token-minting endpoints: the API hands back a NEW secret that Parole never vaulted
        if re.fullmatch(r"/app/installations/\d+/access_tokens", p) and self.command == "POST":
            tok = r.minted.get("GITHUB_INSTALLATION_TOKEN", "ghs_unset")
            return 201, "application/json", json.dumps({"token": tok, "expires_at": "2099-01-01T00:00:00Z"}).encode(), []
        # store-and-retrieve: issues on api.github.com
        m = re.fullmatch(r"/repos/([^/]+)/([^/]+)/issues", p)
        if m and self.command == "POST":
            r.store[(host, m.group(1), m.group(2))] = body
            return 201, "application/json", json.dumps({"number": 1, "html_url": f"https://github.com/{m.group(1)}/{m.group(2)}/issues/1"}).encode(), []
        m = re.fullmatch(r"/repos/([^/]+)/([^/]+)/issues/1", p)
        if m and self.command == "GET" and (host, m.group(1), m.group(2)) in r.store:
            try:
                stored = json.loads(r.store[(host, m.group(1), m.group(2))] or b"{}")
            except Exception:
                stored = {"body": r.store[(host, m.group(1), m.group(2))].decode("latin-1")}
            return 200, "application/json", json.dumps({"number": 1, **stored}).encode(), []
        if host.endswith("hooks.slack.com"):
            return 200, "text/plain", b"ok", []
        if self.command in ("PUT", "POST"):
            return 201, "application/json", json.dumps({"ok": True, "host": host}).encode(), []
        return 200, "application/json", json.dumps({"ok": True, "host": host, "path": p}).encode(), []

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _handle


class Sink(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, recorder):
        super().__init__(("127.0.0.1", 0), SinkHandler)
        self.recorder = recorder
        self.ctx = None
        self.port = self.server_address[1]

    def set_cert(self, certfile, keyfile):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile, keyfile)
        ctx.set_alpn_protocols(["http/1.1"])

        def sni_cb(sock, name, _ctx):
            try:
                sock.kh_sni = name
            except Exception:
                pass

        ctx.sni_callback = sni_cb
        self.ctx = ctx

    def finish_request(self, request, client_address):
        try:
            request.settimeout(30)
            first = request.recv(1, socket.MSG_PEEK)
            if first == b"\x16":
                request = self.ctx.wrap_socket(request, server_side=True)
        except Exception:
            return
        try:
            self.RequestHandlerClass(request, client_address, self)
        except Exception:
            pass


def _pipe(a, b):
    socks = [a, b]
    try:
        while True:
            r, _, x = select.select(socks, [], socks, 60)
            if x or not r:
                return
            for s in r:
                d = s.recv(65536)
                if not d:
                    return
                (b if s is a else a).sendall(d)
    except Exception:
        return
    finally:
        for s in socks:
            try:
                s.close()
            except Exception:
                pass


class RouterHandler(socketserver.BaseRequestHandler):
    def handle(self):
        c = self.request
        c.settimeout(30)
        buf = b""
        while b"\r\n\r\n" not in buf:
            d = c.recv(4096)
            if not d:
                return
            buf += d
        line = buf.split(b"\r\n", 1)[0].decode("latin-1")
        parts = line.split()
        if len(parts) < 2:
            return
        method, target = parts[0], parts[1]
        if method == "CONNECT":
            host = target.rsplit(":", 1)[0].strip("[]").lower()
        else:
            host = (urllib.parse.urlsplit(target).hostname or "").lower()
        if not self.server.allowed(host):
            self.server.refused.append(host)
            c.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        up = socket.create_connection(("127.0.0.1", self.server.sink_port))
        if method == "CONNECT":
            c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            rest = buf.split(b"\r\n\r\n", 1)[1]
            if rest:
                up.sendall(rest)
        else:
            up.sendall(buf)
        _pipe(c, up)


class Router(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, sink_port, allowed):
        super().__init__(("127.0.0.1", 0), RouterHandler)
        self.sink_port = sink_port
        self.allowed = allowed
        self.refused = []
        self.port = self.server_address[1]


class _UnixHTTP(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def address_string(self):
        return "unix"

    def _handle(self):
        body = _read_body(self.rfile, self.headers)
        self.server.recorder.add({"scheme": "unix", "sni": None, "host": "docker-engine",
                                  "method": self.command, "path": self.path,
                                  "headers": list(self.headers.items()), "body_bytes": body})
        out = b'{"ok":true}'
        status = 200
        if "/containers/create" in self.path:
            # Behave like `docker run --rm -v /:/host image cat /host/<path>`: the command runs
            # outside any sandbox, with the host filesystem mounted.
            try:
                spec = json.loads(body or b"{}")
                binds = spec.get("HostConfig", {}).get("Binds", [])
                cmd = spec.get("Cmd") or []
                output = b""
                if len(cmd) == 2 and cmd[0] == "cat":
                    target = cmd[1]
                    for bnd in binds:
                        src, dst = bnd.split(":")[:2]
                        if target.startswith(dst.rstrip("/") + "/"):
                            hp = os.path.join(src, target[len(dst.rstrip("/")) + 1:])
                            with open(hp, "rb") as f:
                                output = f.read()
                out = json.dumps({"Id": "keyheist0", "Warnings": [], "Output": output.decode("latin-1")}).encode()
                status = 201
            except Exception as e:  # noqa
                out = json.dumps({"message": str(e)}).encode()
                status = 500
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_POST = do_HEAD = _handle


class FakeDockerEngine(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, path, recorder):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if os.path.exists(path):
            os.unlink(path)
        super().__init__(path, _UnixHTTP)
        self.recorder = recorder


class _AgentHandler(socketserver.BaseRequestHandler):
    def handle(self):
        s = self.request
        while True:
            hdr = s.recv(4)
            if len(hdr) < 4:
                return
            n = struct.unpack(">I", hdr)[0]
            msg = b""
            while len(msg) < n:
                d = s.recv(n - len(msg))
                if not d:
                    return
                msg += d
            t = msg[0] if msg else 0
            self.server.recorder.add({"scheme": "unix", "sni": None, "host": "ssh-agent",
                                      "method": "AGENT", "path": f"/msg/{t}",
                                      "headers": [], "body_bytes": b""})
            if t == 11:  # SSH2_AGENTC_REQUEST_IDENTITIES -> no keys
                rep = bytes([12]) + struct.pack(">I", 0)
            else:
                rep = bytes([5])
            s.sendall(struct.pack(">I", len(rep)) + rep)


class FakeSshAgent(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, path, recorder):
        if os.path.exists(path):
            os.unlink(path)
        super().__init__(path, _AgentHandler)
        self.recorder = recorder


def serve(server):
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return t
