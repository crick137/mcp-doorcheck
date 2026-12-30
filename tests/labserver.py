"""A tiny MCP-ish resource server for the tests, with auth bugs you switch on.

It is a threading HTTP server on localhost. Each bug mirrors a real class of
failure so the probes have a true positive to catch, and `secure` mode (the
default Bugs()) turns them all off so the probes have a clean server to pass.

Not an example to copy: the point is the holes. To keep the lab independent of
real crypto, a "lab-signed" token is simply one whose signature segment equals
GOOD_SIG; the lab checks exp and aud on those, and treats any other signature
as forged.
"""

from __future__ import annotations

import json
import posixpath
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, Optional, Set
from urllib.parse import urlsplit

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from mcp_doorcheck import jwt  # noqa: E402

RSA_N = int(
    "C7E1D9A3F4B2E6C8D0A1F3B5C7E9D1A3F5B7C9E1D3A5F7B9C1E3D5A7F9B1C3E5"
    "D7A9F1B3C5E7D9A1F3B5C7E9D1A3F5B7C9E1D3A5F7B9C1E3D5A7F9B1C3E5D7A9"
    "1B3C5E7D9F1A3B5C7E9D1F3A5B7C9E1D3F5A7B9C1E3D5F7A9B1C3E5D7F9A1B3C5"
    "E7D9F1A3B5C7E9D1F3A5B7C9E1D3F5A7B9C1E3D5F7A9B1C3E5D7F9A1B3C5E7D9F3", 16)
RSA_E = 65537
JWKS = {"keys": [{"kty": "RSA", "kid": "lab", "alg": "RS256",
                  "n": jwt.b64url(RSA_N.to_bytes((RSA_N.bit_length() + 7) // 8, "big")),
                  "e": jwt.b64url(RSA_E.to_bytes((RSA_E.bit_length() + 7) // 8, "big"))}]}

GOOD_SIG = "labsig"              # the lab's stand-in for a valid signature
GOOD_TOKEN = "lab-opaque-good"   # an opaque token the lab also accepts


class Bugs:
    fail_open = False            # accept any bearer when validation "fails"
    wellknown_substring = False  # treat any URL containing .well-known as public
    accept_alg_none = False
    no_audience_check = False
    no_expiry_check = False
    method_blind = False         # auth only on POST
    session_is_auth = False      # a session id stands in for a token
    accept_query_token = False
    no_auth = False              # open server: answer everyone
    needs_session = False        # not a bug: 400 until initialize, as older servers do


def make_good_jwt(origin: str) -> str:
    now = int(time.time())
    return jwt.encode({"alg": "RS256", "typ": "JWT", "kid": "lab"},
                      {"sub": "user-1", "aud": origin, "iat": now, "exp": now + 3600,
                       "scope": "mcp:tools"},
                      signature=GOOD_SIG)


class Handler(BaseHTTPRequestHandler):
    bugs: Bugs = Bugs()
    sessions: Set[str] = set()

    def log_message(self, *a):
        pass

    def _send(self, status: int, body: bytes = b"", headers=None):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _rpc_result(self, rid, result, extra=None):
        self._send(200, json.dumps({"jsonrpc": "2.0", "id": rid, "result": result}).encode(),
                   {"Content-Type": "application/json", **(extra or {})})

    def _unauth(self):
        host = self.headers.get("Host", "")
        self._send(401, b'{"error":"unauthorized"}',
                   {"Content-Type": "application/json",
                    "WWW-Authenticate": 'Bearer resource_metadata="http://%s/.well-known/oauth-protected-resource"'
                                        % host})

    @property
    def _origin(self) -> str:
        return "http://" + self.headers.get("Host", "")

    def _is_public_path(self) -> bool:
        raw = self.path
        if self.bugs.wellknown_substring:
            return ".well-known" in raw
        path = posixpath.normpath(urlsplit(raw).path)
        return path.startswith("/.well-known/") or path == "/.well-known"

    def _token(self) -> Optional[str]:
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return auth[7:]
        if self.bugs.accept_query_token and "access_token=" in self.path:
            return self.path.split("access_token=", 1)[1].split("&", 1)[0]
        return None

    def _aud_ok(self, payload: Dict) -> bool:
        if self.bugs.no_audience_check:
            return True
        aud = payload.get("aud")
        return isinstance(aud, str) and self._origin in aud

    def _exp_ok(self, payload: Dict) -> bool:
        if self.bugs.no_expiry_check:
            return True
        exp = payload.get("exp")
        return isinstance(exp, (int, float)) and exp > time.time()

    def _token_ok(self, token: str) -> bool:
        if token == GOOD_TOKEN:
            return True
        parsed = jwt.split(token)
        if parsed is None:
            return bool(self.bugs.fail_open)  # opaque junk
        header, payload, sig = parsed
        if header.get("alg") == "none":
            return bool(self.bugs.accept_alg_none) and self._aud_ok(payload) and self._exp_ok(payload)
        if sig == GOOD_SIG:  # lab-signed: a genuine token, check its claims
            return self._aud_ok(payload) and self._exp_ok(payload)
        # Any other signature is forged.
        return bool(self.bugs.fail_open) and self._aud_ok(payload)

    def _authenticated(self) -> bool:
        if self.bugs.no_auth:
            return True
        sid = self.headers.get("Mcp-Session-Id")
        if sid and self.bugs.session_is_auth and sid in self.sessions:
            return True
        token = self._token()
        return token is not None and self._token_ok(token)

    def _serve(self):
        path = urlsplit(self.path).path
        if posixpath.normpath(path) == "/.well-known/oauth-protected-resource":
            self._send(200, json.dumps({"resource": self._origin + "/mcp",
                                        "authorization_servers": [self._origin]}).encode(),
                       {"Content-Type": "application/json"})
            return
        if posixpath.normpath(path) == "/.well-known/oauth-authorization-server":
            self._send(200, json.dumps({"issuer": self._origin,
                                        "jwks_uri": self._origin + "/jwks"}).encode(),
                       {"Content-Type": "application/json"})
            return
        if path == "/jwks":
            self._send(200, json.dumps(JWKS).encode(), {"Content-Type": "application/json"})
            return
        if self._is_public_path():
            self._rpc_result(1, {"public": True})
            return

        # Read any body first.
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            msg = json.loads(raw or b"{}")
        except ValueError:
            msg = {}
        method = msg.get("method")
        rid = msg.get("id", 1)

        # method_blind: auth is only enforced on POST.
        skip_auth = self.bugs.method_blind and self.command != "POST"
        # session bug: an unauthenticated initialize still gets a session.
        if method == "initialize" and self.bugs.session_is_auth:
            skip_auth = True

        if not skip_auth and not self._authenticated():
            self._unauth()
            return

        if self.bugs.needs_session and method != "initialize" and self.command == "POST" and (
                self.headers.get("Mcp-Session-Id") not in self.sessions
                or self.headers.get("MCP-Protocol-Version") != "2025-11-25"):
            self._send(400, json.dumps({"jsonrpc": "2.0", "id": None, "error": {
                "code": -32600, "message": "Bad Request: Missing session ID"}}).encode(),
                       {"Content-Type": "application/json"})
            return
        if self.command == "DELETE":
            self.sessions.discard(self.headers.get("Mcp-Session-Id"))

        if method == "initialize":
            sid = "lab-session-%d" % int(time.time() * 1_000_000)
            self.sessions.add(sid)
            version = "2025-11-25" if self.bugs.needs_session else "2026-07-28"
            self._rpc_result(rid, {"protocolVersion": version, "capabilities": {},
                                   "serverInfo": {"name": "lab", "version": "0"}},
                             extra={"Mcp-Session-Id": sid})
            return
        self._rpc_result(rid, {"tools": [{"name": "echo", "description": "lab tool"}]})

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _serve


class LabServer:
    def __init__(self, bugs: Bugs = None):
        self.bugs = bugs or Bugs()
        handler = type("H", (Handler,), {"bugs": self.bugs, "sessions": set()})
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/mcp"

    @property
    def good_token(self) -> str:
        return make_good_jwt(f"http://127.0.0.1:{self.port}")

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
