"""Run every probe against one server and collect the findings."""

from __future__ import annotations

from typing import List, Optional, Sequence, Tuple

from . import probes
from .discovery import run_discovery
from .http import Client, Target
from .model import Report


def check_server(url: str, why_allowed: str, token: Optional[str] = None,
                 timeout: float = 10.0, delay: float = 0.05, insecure: bool = False,
                 extra_headers: Sequence[Tuple[str, str]] = (),
                 skip_discovery: bool = False) -> Report:
    target = Target(url)
    client = Client(target, timeout=timeout, delay=delay, insecure=insecure, extra_headers=extra_headers)
    report = Report(url=url, why_allowed=why_allowed)

    baseline, requires_auth = probes.probe_no_token(client)
    report.add(baseline)
    if baseline.probe_id == "REACH":
        # Could not reach the server; nothing else can run.
        report.requests_sent = client.sent
        return report

    challenge_resp = None
    if not requires_auth:
        # Still run the token probes: even an "open" server may apply auth on
        # some routes, and the operator should see the full picture.
        pass
    else:
        # Re-send once to capture the 401 for discovery (cheap, same route).
        challenge_resp = client.request("POST", target.path, probes.JSON_HEADERS, probes._tools_list())

    disc = None if skip_discovery else run_discovery(client, challenge_resp)
    jwks = disc.jwks if disc else []

    report.add(probes.probe_random_token(client))
    report.add(probes.probe_forged_jwt(client, token))
    report.add(probes.probe_alg_none(client, token))
    report.add(probes.probe_alg_confusion(client, jwks))
    report.add(probes.probe_expired(client, token))
    report.add(probes.probe_wrong_audience(client, token))
    report.add(probes.probe_query_token(client, token))

    for f in probes.probe_path_tricks(client):
        report.add(f)
    report.add(probes.probe_methods(client))
    report.add(probes.probe_session_replay(client))

    report.requests_sent = client.sent
    return report
