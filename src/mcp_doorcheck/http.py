"""Raw HTTP for probes.

http.client is used on purpose: urllib would normalise paths like
`/.well-known/../mcp` and merge repeated headers, and those are exactly the
requests the probes need to send as written.
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import ssl
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

MAX_BODY = 256 * 1024
STREAM_WAIT = 2.0


@dataclass
class Response:
    status: int
    headers: List[Tuple[str, str]]
    body: bytes
    error: Optional[str] = None  # set when no HTTP answer came back at all
    elapsed: float = 0.0

    def header(self, name: str) -> Optional[str]:
        name = name.lower()
        for k, v in self.headers:
            if k.lower() == name:
                return v
        return None

    @property
    def content_type(self) -> str:
        return (self.header("content-type") or "").split(";")[0].strip().lower()

    def text(self, limit: int = 300) -> str:
        t = self.body[:limit].decode("utf-8", "replace")
        t = " ".join(t.split())
        return t + ("..." if len(self.body) > limit else "")

    def messages(self) -> List[Dict[str, Any]]:
        """JSON-RPC messages in the body, from plain JSON or an SSE stream."""
        out: List[Dict[str, Any]] = []
        raw = self.body.decode("utf-8", "replace")
        chunks: List[str] = []
        if self.content_type == "text/event-stream" or raw.lstrip().startswith(("event:", "data:", "id:", ":")):
            data: List[str] = []
            for line in raw.splitlines():
                if line.startswith("data:"):
                    data.append(line[5:].lstrip())
                elif not line.strip():
                    if data:
                        chunks.append("\n".join(data))
                    data = []
            if data:
                chunks.append("\n".join(data))
        else:
            chunks.append(raw)
        for chunk in chunks:
            try:
                obj = json.loads(chunk)
            except ValueError:
                continue
            items = obj if isinstance(obj, list) else [obj]
            for item in items:
                if isinstance(item, dict) and ("result" in item or "error" in item or "method" in item):
                    out.append(item)
        return out


@dataclass
class Target:
    url: str
    scheme: str = field(init=False)
    host: str = field(init=False)
    port: int = field(init=False)
    path: str = field(init=False)
    origin: str = field(init=False)

    def __post_init__(self) -> None:
        parts = urlsplit(self.url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"Not an http(s) URL: {self.url}")
        self.scheme = parts.scheme
        self.host = parts.hostname
        self.port = parts.port or (443 if parts.scheme == "https" else 80)
        self.path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        default = (self.scheme == "https" and self.port == 443) or (self.scheme == "http" and self.port == 80)
        host = f"[{self.host}]" if ":" in self.host else self.host
        self.origin = f"{self.scheme}://{host}" + ("" if default else f":{self.port}")

    @property
    def bare_path(self) -> str:
        return self.path.split("?", 1)[0]


def _proxy_for(target: Target) -> Optional[Tuple[str, int]]:
    if target.scheme != "https":
        return None
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    if not proxy:
        return None
    no_proxy = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
    for entry in [e.strip().lstrip(".") for e in no_proxy.split(",") if e.strip()]:
        if entry == "*" or target.host == entry or target.host.endswith("." + entry):
            return None
    if target.host in ("localhost", "127.0.0.1", "::1"):
        return None
    p = urlsplit(proxy if "://" in proxy else "http://" + proxy)
    if not p.hostname:
        return None
    return p.hostname, p.port or 8080


class Client:
    """Sends raw requests to one server, politely spaced out."""

    def __init__(self, target: Target, timeout: float = 10.0, delay: float = 0.05,
                 insecure: bool = False, extra_headers: Sequence[Tuple[str, str]] = ()):
        self.target = target
        self.timeout = timeout
        self.delay = delay
        self.insecure = insecure
        self.extra_headers = list(extra_headers)
        self.sent = 0
        self._last = 0.0

    def _connection(self, target: Target) -> http.client.HTTPConnection:
        proxy = _proxy_for(target)
        if target.scheme == "https":
            ctx = ssl.create_default_context()
            if self.insecure:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            if proxy:
                conn = http.client.HTTPSConnection(proxy[0], proxy[1], timeout=self.timeout, context=ctx)
                conn.set_tunnel(target.host, target.port)
                return conn
            return http.client.HTTPSConnection(target.host, target.port, timeout=self.timeout, context=ctx)
        return http.client.HTTPConnection(target.host, target.port, timeout=self.timeout)

    def request(self, method: str, path: str, headers: Sequence[Tuple[str, str]] = (),
                body: Optional[bytes] = None, target: Optional[Target] = None,
                stream: bool = False) -> Response:
        target = target or self.target
        wait = self.delay - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()
        self.sent += 1
        start = time.monotonic()
        conn = self._connection(target)
        try:
            conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            host_value = target.host if ":" not in target.host else f"[{target.host}]"
            default_port = 443 if target.scheme == "https" else 80
            if target.port != default_port:
                host_value += f":{target.port}"
            conn.putheader("Host", host_value)
            conn.putheader("User-Agent", "mcp-doorcheck")
            names = {k.lower() for k, _ in headers}
            for k, v in self.extra_headers:
                if k.lower() not in names:
                    conn.putheader(k, v)
            for k, v in headers:
                conn.putheader(k, v.encode("latin-1", "replace") if isinstance(v, str) else v)
            if body is not None:
                conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body)
            resp = conn.getresponse()
            data = self._read(resp, stream)
            return Response(resp.status, resp.getheaders(), data, elapsed=time.monotonic() - start)
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            return Response(0, [], b"", error=f"{type(exc).__name__}: {exc}", elapsed=time.monotonic() - start)
        finally:
            conn.close()

    def _read(self, resp: http.client.HTTPResponse, stream: bool) -> bytes:
        ctype = (resp.getheader("content-type") or "").lower()
        if "text/event-stream" not in ctype and not stream:
            return resp.read(MAX_BODY)
        # An SSE stream may stay open. Read what arrives for a short while.
        sock = getattr(getattr(resp, "fp", None), "raw", None)
        sock = getattr(sock, "_sock", None)
        if sock is not None:
            try:
                sock.settimeout(0.5)
            except OSError:
                pass
        data = b""
        deadline = time.monotonic() + STREAM_WAIT
        while time.monotonic() < deadline and len(data) < MAX_BODY:
            try:
                chunk = resp.read1(4096) if hasattr(resp, "read1") else resp.read(4096)
            except (socket.timeout, TimeoutError):
                if data:
                    break
                continue
            except (OSError, http.client.HTTPException):
                break
            if not chunk:
                break
            data += chunk
            if b"\n\n" in data and (b"\"result\"" in data or b"\"error\"" in data or b"event: endpoint" in data):
                break
        return data
