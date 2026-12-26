"""Shared types: one Finding per probe, and the severities."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

# Ordered worst-first for reports and exit codes.
FAIL = "fail"        # the server let in something it must refuse
WARN = "warn"        # weaker than the spec advises, or worth a look
PASS = "pass"        # the server refused as it should
SKIP = "skip"        # could not run (needs a token, wrong transport, etc.)
ERROR = "error"      # the probe itself could not complete

SEVERITY_ORDER = {FAIL: 0, ERROR: 1, WARN: 2, SKIP: 3, PASS: 4}


@dataclass
class Finding:
    probe_id: str          # e.g. "TOK-FORGED"
    title: str             # short human title
    result: str            # one of the constants above
    detail: str = ""       # what happened, in one or two sentences
    fix: str = ""          # what to change when it failed
    request: str = ""      # the request line sent, for the report
    status: Optional[int] = None  # HTTP status the server returned

    @property
    def ok(self) -> bool:
        return self.result in (PASS, SKIP)


@dataclass
class Report:
    url: str
    why_allowed: str
    findings: List[Finding] = field(default_factory=list)
    requests_sent: int = 0

    def add(self, finding: Finding) -> Finding:
        self.findings.append(finding)
        return finding

    def counts(self) -> dict:
        out = {k: 0 for k in SEVERITY_ORDER}
        for f in self.findings:
            out[f.result] = out.get(f.result, 0) + 1
        return out

    @property
    def failed(self) -> int:
        return self.counts().get(FAIL, 0)

    @property
    def errored(self) -> int:
        return self.counts().get(ERROR, 0)

    def sorted(self) -> List[Finding]:
        return sorted(self.findings, key=lambda f: (SEVERITY_ORDER.get(f.result, 9), f.probe_id))
