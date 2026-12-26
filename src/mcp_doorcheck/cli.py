"""Command line for mcp-doorcheck."""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional, Tuple

from . import __version__
from .engine import check_server
from .http import Target
from .ownership import NotYours, confirm
from .report import json_report, text_report


def _parse_headers(values: List[str]) -> List[Tuple[str, str]]:
    out = []
    for item in values or []:
        if ":" not in item:
            raise SystemExit(f"--header must be 'Name: value', got {item!r}")
        name, value = item.split(":", 1)
        out.append((name.strip(), value.strip()))
    return out


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mcp-doorcheck",
        description="Check whether your own remote MCP server refuses the tokens and tricks it should.")
    p.add_argument("url", nargs="?", help="URL of the MCP endpoint, e.g. https://localhost:8080/mcp")
    p.add_argument("--i-own", metavar="HOST",
                   help="Confirm you run this public host; must match the URL's host exactly.")
    p.add_argument("--token", metavar="TOKEN",
                   help="A real access token for your server. Lets the expired, wrong-audience and "
                        "query-string probes run. Read from MCP_DOORCHECK_TOKEN if set and this is omitted.")
    p.add_argument("--header", action="append", default=[], metavar="'Name: value'",
                   help="Extra header to send on every request. Repeatable.")
    p.add_argument("--json", action="store_true", help="Print findings as JSON.")
    p.add_argument("--quiet", action="store_true", help="Hide ok and skipped findings in text output.")
    p.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout in seconds (default 10).")
    p.add_argument("--delay", type=float, default=0.05,
                   help="Seconds to wait between requests, to stay gentle (default 0.05).")
    p.add_argument("--insecure", action="store_true",
                   help="Skip TLS certificate checks (for a self-signed test server).")
    p.add_argument("--no-discovery", action="store_true",
                   help="Do not fetch the server's OAuth metadata or JWKS.")
    p.add_argument("--version", action="version", version=f"mcp-doorcheck {__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.url:
        build_parser().print_help(sys.stderr)
        return 2
    try:
        target = Target(args.url)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        why = confirm(target.host, args.i_own)
    except NotYours as exc:
        print(f"refusing to run: {exc}", file=sys.stderr)
        return 2

    token = args.token or os.environ.get("MCP_DOORCHECK_TOKEN")
    try:
        headers = _parse_headers(args.header)
    except SystemExit as exc:
        print(str(exc), file=sys.stderr)
        return 2

    report = check_server(
        args.url, why_allowed=why, token=token, timeout=args.timeout, delay=args.delay,
        insecure=args.insecure, extra_headers=headers, skip_discovery=args.no_discovery)

    if args.json:
        print(json_report(report))
    else:
        print(text_report(report, show_pass=not args.quiet))

    if report.failed:
        return 1
    if report.errored:
        return 3
    return 0
