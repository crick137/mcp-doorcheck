"""A real-crypto MCP-style server for end-to-end tests.

Unlike labserver.py (which uses a stand-in signature so exp/aud can be tested
in isolation), this server verifies RS256 JWTs for real with
``mcp_doorcheck.jwt.rs256_verify`` against an embedded 2048-bit test key, and
the harness signs genuine tokens with ``rs256_sign``. So the forged-token,
alg-none, alg-confusion, path, method, session and no-auth checks are proven
against a server doing real signature validation.

The key below is a throwaway, generated once for these tests. It signs nothing
real.
"""

from __future__ import annotations

import json
import posixpath
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional
from urllib.parse import urlsplit

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from mcp_doorcheck import jwt  # noqa: E402

# Throwaway RSA-2048 test key. Not used for anything real.
N = int("ca9a41e934a3e40ca1cd61e6fa4f898b4b070e96969c8fe0cb2cfefb0ead36d7"
        "9c4b1bfb26b82505fad86bc42b66485a16e46ac3be746aae9676ba079d482a0c"
        "c2bc6de920b830d0cdecfe180654bedaf6df12e1eea35f5c66c3d6d899a21e9d"
        "8dc4a97758463c087c9b5dc94581751a56d45f245bbd66ca62657e4a0f5fcdc5"
        "cbdc1c64e32bea83e59425e1ce5e9d54af7f6f6f45966b4a56f5bd3ca22168f2"
        "2b4a93f14a9cf218de8e8047e861861ef9689b79e19d718be7304735fc6e6451"
        "c0767fc54782c5b16eaab529f7f5a1c0f5640e7e7380409ca5097e6981f7778f"
        "2bcb99f46f23d6f15a07d0d77a6109ac33270bb22119cf7e4fe1d4ae0c90bdc3", 16)
E = 0x10001
D = int("1ba69540ef01407a2f89a89c9879a07655455f9ffd158856baaea7c2108d0d58"
        "bc7e4d11a830264566fdd5d4b918f0339e14e08959db3e456e48428d657c2d83"
        "a8fed9d54bb4e25cad0374e39c819666ab48b8a5587cb83813d7bde10e895f64"
        "f603401f074f8143fb404d1024c9f7f721f5ec0ce499b887533487843362f4e1"
        "eab38ed18b6e13f9e5b31b32df0ab37dbf0d8014e0f343d3aa8dd4d618b02d05"
        "3aee9fe613210f2eff0d1383a6952437ab5ce503182e8c3568b18f992c3e2356"
        "8538471f324f2dbdc0dca002da5f5b59bb03b574eebed3b3ccd077bcde40f9d1"
        "dbd9f5c8b98f2e80691594ff59de20ddd63b69b94e05f6243f22a1947ce963e9", 16)

JWKS = {"keys": [{"kty": "RSA", "kid": "test", "alg": "RS256",
                  "n": jwt.b64url(N.to_bytes(256, "big")),
                  "e": jwt.b64url(E.to_bytes(3, "big"))}]}


def sign_token(origin: str, exp_delta: int = 3600, aud: Optional[str] = None) -> str:
    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT", "kid": "test"}
    payload = {"sub": "user-1", "iss": origin, "aud": aud or origin,
               "iat": now, "exp": now + exp_delta, "scope": "mcp:tools"}
    signing_input = f"{jwt.b64url(json.dumps(header,separators=(',',':'),sort_keys=True).encode())}." \
                    f"{jwt.b64url(json.dumps(payload,separators=(',',':'),sort_keys=True).encode())}"
    sig = jwt.rs256_sign(signing_input.encode(), N, D)
    return f"{signing_input}.{sig}"


class Vuln:
    fail_open = False        # on signature failure, let the request through
    alg_confusion = False    # HMAC-verify HS256 tokens with the RSA public key
    accept_alg_none = False
    no_audience_check = False
    no_expiry_check = False
    wellknown_substring = False
    method_blind = False
    session_is_auth = False
    accept_query_token = False
    no_auth = False


class Handler(BaseHTTPRequestHandler):
    vuln: Vuln = Vuln()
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
        if self.vuln.wellknown_substring:
            return ".well-known" in self.path
        p = posixpath.normpath(urlsplit(self.path).path)
        return p.startswith("/.well-known/") or p == "/.well-known"

    def bearer(self):
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return auth[7:]
        if self.vuln.accept_query_token and "access_token=" in self.path:
            return self.path.split("access_token=", 1)[1].split("&", 1)[0]
        return None

    def valid(self, token: str) -> bool:
        parsed = jwt.split(token)
        if parsed is None:
            return bool(self.vuln.fail_open)
        header, payload, sig = parsed
        alg = header.get("alg")
        signing_input = f"{token.split('.')[0]}.{token.split('.')[1]}".encode()
        if alg == "none":
            ok_sig = bool(self.vuln.accept_alg_none)
        elif alg == "RS256":
            ok_sig = jwt.rs256_verify(signing_input, sig, N, E)
            if not ok_sig and self.vuln.fail_open:
                ok_sig = True
        elif alg in jwt.HMAC_ALGS:
            # A correct RS256 server must never HMAC-verify with its public key.
            # The alg_confusion bug does exactly that: it trusts the token's alg
            # header and uses the public key as an HMAC secret.
            if self.vuln.alg_confusion:
                ok_sig = jwt.hs_verify(signing_input, sig, alg, jwt.rsa_public_pem(N, E).encode())
            else:
                ok_sig = False
        else:
            ok_sig = bool(self.vuln.fail_open)
        if not ok_sig:
            return False
        if not self.vuln.no_expiry_check:
            exp = payload.get("exp")
            if not isinstance(exp, (int, float)) or exp <= time.time():
                return False
        if not self.vuln.no_audience_check:
            aud = payload.get("aud")
            if not (isinstance(aud, str) and self.origin in aud):
                return False
        return True

    def authed(self):
        if self.vuln.no_auth:
            return True
        sid = self.headers.get("Mcp-Session-Id")
        if sid and self.vuln.session_is_auth and sid in self.sessions:
            return True
        token = self.bearer()
        return token is not None and self.valid(token)

    def serve(self):
        path = urlsplit(self.path).path
        if posixpath.normpath(path) == "/.well-known/oauth-protected-resource":
            self._send(200, json.dumps({"resource": self.origin + "/mcp",
                                        "authorization_servers": [self.origin]}).encode(),
                       {"Content-Type": "application/json"})
            return
        if posixpath.normpath(path) == "/.well-known/oauth-authorization-server":
            self._send(200, json.dumps({"issuer": self.origin, "jwks_uri": self.origin + "/jwks"}).encode(),
                       {"Content-Type": "application/json"})
            return
        if path == "/jwks":
            self._send(200, json.dumps(JWKS).encode(), {"Content-Type": "application/json"})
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
        skip = (self.vuln.method_blind and self.command != "POST") or \
               (method == "initialize" and self.vuln.session_is_auth)
        if not skip and not self.authed():
            self._unauth()
            return
        if method == "initialize":
            sid = "real-%d" % int(time.time() * 1_000_000)
            self.sessions.add(sid)
            self._result(rid, {"protocolVersion": "2026-07-28", "capabilities": {},
                               "serverInfo": {"name": "real", "version": "0"}},
                         extra={"Mcp-Session-Id": sid})
            return
        self._result(rid, {"tools": [{"name": "echo"}]})

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = serve


class RealServer:
    def __init__(self, vuln: Vuln = None):
        self.vuln = vuln or Vuln()
        handler = type("H", (Handler,), {"vuln": self.vuln, "sessions": set()})
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}/mcp"

    def good_token(self, **kw):
        return sign_token(f"http://127.0.0.1:{self.port}", **kw)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
