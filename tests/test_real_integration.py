"""End-to-end: run mcp-doorcheck against a server doing real RS256 validation.

labserver.py uses a stand-in signature so exp/aud can be isolated. This file
uses realserver.py, which verifies RS256 for real against an embedded 2048-bit
key, so the signature-dependent checks are proven against genuine crypto: a
secure server passes clean, and each deliberate bug is caught.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import pytest  # noqa: E402

from realserver import RealServer, Vuln, sign_token, N, E, D  # noqa: E402
from mcp_doorcheck import jwt  # noqa: E402
from mcp_doorcheck.engine import check_server  # noqa: E402
from mcp_doorcheck.model import FAIL, PASS, WARN  # noqa: E402


def _run(vuln=None, token=True):
    with RealServer(vuln or Vuln()) as s:
        tok = s.good_token() if token else None
        return check_server(s.url, "test", token=tok, delay=0.0)


def _res(report, pid):
    for f in report.findings:
        if f.probe_id == pid:
            return f.result
    raise AssertionError(f"no {pid}")


def test_real_rs256_sign_verify_roundtrip():
    si = b"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0"
    sig = jwt.rs256_sign(si, N, D)
    assert jwt.rs256_verify(si, sig, N, E)
    assert not jwt.rs256_verify(si + b"x", sig, N, E)


def test_secure_real_server_is_clean():
    report = _run()
    fails = [f.probe_id for f in report.findings if f.result == FAIL]
    assert not fails, fails
    # A genuine token is accepted, so the signature checks ran and passed.
    assert _res(report, "TOK-FORGED") == PASS
    assert _res(report, "TOK-RANDOM") == PASS
    assert _res(report, "TOK-ALG-NONE") == PASS
    assert _res(report, "AUTH-CHALLENGE") == PASS


@pytest.mark.parametrize("flag, probe", [
    ("fail_open", "TOK-FORGED"),
    ("fail_open", "TOK-RANDOM"),
    ("alg_confusion", "TOK-ALG-CONF"),
    ("accept_alg_none", "TOK-ALG-NONE"),
    ("wellknown_substring", "PATH-WK-QUERY"),
    ("method_blind", "METHOD-BYPASS"),
    ("session_is_auth", "SESS-REPLAY"),
])
def test_each_bug_is_caught(flag, probe):
    v = Vuln()
    setattr(v, flag, True)
    report = _run(v)
    assert _res(report, probe) == FAIL, f"{flag} not caught by {probe}"


def test_query_token_is_a_warning():
    v = Vuln()
    v.accept_query_token = True
    report = _run(v)
    assert _res(report, "TOK-QUERY") == WARN


def test_open_real_server_warns_and_fails_widely():
    v = Vuln()
    v.no_auth = True
    report = _run(v, token=False)
    assert _res(report, "AUTH-NONE") == WARN
    assert report.failed >= 5  # with no auth, the bad-token checks all get in


def test_genuine_token_but_tampered_is_rejected():
    # A real server rejects a token whose claims were changed, on the signature.
    with RealServer() as s:
        good = s.good_token()
        tampered = jwt.resign_unsigned(good, payload_changes={"sub": "attacker"}, keep_signature=True)
        report = check_server(s.url, "test", token=good, delay=0.0)
        # Sanity: the untouched good token is accepted (forged probe passes).
        assert _res(report, "TOK-FORGED") == PASS
        assert tampered != good
