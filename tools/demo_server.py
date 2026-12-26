#!/usr/bin/env python3
"""A deliberately broken MCP-style server, to try mcp-doorcheck against.

Run one with a bug switched on, then point mcp-doorcheck at it:

    python tools/demo_server.py --bug fail-open --port 8765 &
    mcp-doorcheck http://127.0.0.1:8765/mcp

Bugs: fail-open, wellknown, alg-none, no-aud, no-exp, methods, session,
query-token, no-auth, secure (none). This is a teaching toy on localhost; do
not copy its auth code, and do not expose it.
"""

from __future__ import annotations

import argparse
import json
import posixpath
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

BUGS = {
    "fail-open", "wellknown", "alg-none", "no-aud", "no-exp",
    "methods", "session", "query-token", "no-auth", "secure",
}


def b64url_decode(text: str) -> bytes:
    import base64
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def split_jwt(token: str):
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(b64url_decode(parts[0]))
        payload = json.loads(b64url_decode(parts[1]))
    except Exception:
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return header, payload, parts[2]


GOOD_SIG = "labsig"
GOOD_TOKEN = "demo-opaque-good"


def make_handler(bug: str):
    class Handler(BaseHTTPRequestHandler):
        sessions = set()

        def log_message(self, *a):
            pass

        def _send(self, status, body=b"", headers=None):
            self.send_response(status)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _result(self, rid, result, extra=None):
            self._send(200, json.dumps({"jsonrpc": "2.0", "id": rid, "result": result}).encode(),
                       {"Content-Type": "application/json", **(extra or {})})

        def _unauth(self):
            host = self.headers.get("Host", "")
            self._send(401, b'{"error":"unauthorized"}', {
                "Content-Type": "application/json",
                "WWW-Authenticate": 'Bearer resource_metadata="http://%s/.well-known/oauth-protected-resource"' % host})

        @property
        def origin(self):
            return "http://" + self.headers.get("Host", "")

        def is_public(self):
            if bug == "wellknown":
                return ".well-known" in self.path
            p = posixpath.normpath(urlsplit(self.path).path)
            return p.startswith("/.well-known/") or p == "/.well-known"

        def token(self):
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Bearer "):
                return auth[7:]
            if bug == "query-token" and "access_token=" in self.path:
                return self.path.split("access_token=", 1)[1].split("&", 1)[0]
            return None

        def aud_ok(self, payload):
            if bug == "no-aud":
                return True
            aud = payload.get("aud")
            return isinstance(aud, str) and self.origin in aud

        def exp_ok(self, payload):
            if bug == "no-exp":
                return True
            exp = payload.get("exp")
            return isinstance(exp, (int, float)) and exp > time.time()

        def token_ok(self, token):
            if token == GOOD_TOKEN:
                return True
            parsed = split_jwt(token)
            if parsed is None:
                return bug == "fail-open"
            header, payload, sig = parsed
            if header.get("alg") == "none":
                return bug == "alg-none" and self.aud_ok(payload) and self.exp_ok(payload)
            if sig == GOOD_SIG:
                return self.aud_ok(payload) and self.exp_ok(payload)
            return bug == "fail-open" and self.aud_ok(payload)

        def authed(self):
            if bug == "no-auth":
                return True
            sid = self.headers.get("Mcp-Session-Id")
            if sid and bug == "session" and sid in self.sessions:
                return True
            t = self.token()
            return t is not None and self.token_ok(t)

        def serve(self):
            path = urlsplit(self.path).path
            if posixpath.normpath(path) == "/.well-known/oauth-protected-resource":
                self._send(200, json.dumps({"resource": self.origin + "/mcp",
                                            "authorization_servers": [self.origin]}).encode(),
                           {"Content-Type": "application/json"})
                return
            if path == "/jwks":
                self._send(200, b'{"keys":[]}', {"Content-Type": "application/json"})
                return
            if self.is_public():
                self._result(1, {"public": True})
                return
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            try:
                msg = json.loads(raw or b"{}")
            except ValueError:
                msg = {}
            method = msg.get("method")
            rid = msg.get("id", 1)
            skip = (bug == "methods" and self.command != "POST") or (method == "initialize" and bug == "session")
            if not skip and not self.authed():
                self._unauth()
                return
            if method == "initialize":
                sid = "demo-%d" % int(time.time() * 1_000_000)
                self.sessions.add(sid)
                self._result(rid, {"protocolVersion": "2026-07-28", "capabilities": {},
                                   "serverInfo": {"name": "demo", "version": "0"}},
                             extra={"Mcp-Session-Id": sid})
                return
            self._result(rid, {"tools": [{"name": "echo"}]})

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = serve

    return Handler


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bug", choices=sorted(BUGS), default="secure")
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args()
    httpd = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(args.bug))
    print(f"demo MCP server ({args.bug}) on http://127.0.0.1:{args.port}/mcp", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
