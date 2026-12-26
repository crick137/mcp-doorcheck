"""Turn a Report into text or JSON."""

from __future__ import annotations

import json
from typing import Dict

from .model import ERROR, FAIL, PASS, Report, SKIP, WARN

MARK = {FAIL: "FAIL", WARN: "warn", PASS: "ok", SKIP: "skip", ERROR: "err "}
SYMBOL = {FAIL: "x", WARN: "!", PASS: "+", SKIP: "-", ERROR: "?"}


def text_report(report: Report, show_pass: bool = True) -> str:
    lines = []
    lines.append(f"mcp-doorcheck  {report.url}")
    lines.append(f"  {report.why_allowed}")
    lines.append("")
    for f in report.sorted():
        if not show_pass and f.result in (PASS, SKIP):
            continue
        head = f"  [{MARK[f.result]}] {f.probe_id}  {f.title}"
        lines.append(head)
        if f.detail:
            for chunk in _wrap(f.detail, 72):
                lines.append(f"        {chunk}")
        if f.request:
            lines.append(f"        sent: {f.request}")
        if f.fix and f.result in (FAIL, WARN):
            for i, chunk in enumerate(_wrap(f.fix, 68)):
                lines.append(f"        {'fix: ' if i == 0 else '     '}{chunk}")
        lines.append("")

    c = report.counts()
    summary = (f"{c.get(FAIL,0)} failed, {c.get(WARN,0)} warning, "
               f"{c.get(PASS,0)} ok, {c.get(SKIP,0)} skipped")
    if c.get(ERROR, 0):
        summary += f", {c[ERROR]} error"
    lines.append(summary + f"   ({report.requests_sent} requests sent)")
    if c.get(FAIL, 0):
        lines.append("")
        lines.append("A FAIL means the server let in a request it should have refused. "
                     "Fix those before exposing it.")
    return "\n".join(lines)


def _wrap(text: str, width: int):
    words = text.split()
    line = ""
    out = []
    for w in words:
        if line and len(line) + 1 + len(w) > width:
            out.append(line)
            line = w
        else:
            line = f"{line} {w}".strip()
    if line:
        out.append(line)
    return out or [""]


def json_report(report: Report) -> str:
    obj: Dict = {
        "tool": "mcp-doorcheck",
        "url": report.url,
        "why_allowed": report.why_allowed,
        "requests_sent": report.requests_sent,
        "summary": report.counts(),
        "findings": [
            {
                "id": f.probe_id,
                "title": f.title,
                "result": f.result,
                "status": f.status,
                "detail": f.detail,
                "fix": f.fix,
                "request": f.request,
            }
            for f in report.sorted()
        ],
    }
    return json.dumps(obj, indent=2)
