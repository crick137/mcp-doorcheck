"""Confirm the target is a server the user runs before any request is sent.

A server on this machine or a private network is allowed with no flag. A public
host is allowed only when the user passes `--i-own HOST` matching it exactly, so
a mistyped or pasted URL can never aim the checks at a stranger's server.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Optional


class NotYours(Exception):
    """Raised when the target is not confirmed as the user's own server."""


def _resolved(host: str):
    try:
        return [ipaddress.ip_address(host)]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return []
    found = []
    for info in infos:
        try:
            found.append(ipaddress.ip_address(info[4][0].split("%", 1)[0]))
        except ValueError:
            continue
    return found


def is_local(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    addrs = _resolved(host)
    return bool(addrs) and all(a.is_loopback or a.is_private or a.is_link_local for a in addrs)


def confirm(host: str, i_own: Optional[str]) -> str:
    """Return why this host is allowed, or raise NotYours."""
    if is_local(host):
        return f"{host} is on this machine or a private network"
    declared = (i_own or "").strip().lower().rstrip(".")
    if declared and declared == host.lower().rstrip("."):
        return f"you confirmed you run {host} (--i-own)"
    if declared:
        raise NotYours(
            f"--i-own was {i_own!r} but the URL host is {host!r}; they must match exactly.")
    raise NotYours(
        f"{host} is a public server. mcp-doorcheck only checks servers you run. "
        f"If it is yours, pass --i-own {host}.")
