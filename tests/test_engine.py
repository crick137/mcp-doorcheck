"""Run the probes against the lab server, secure and with each bug on."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from labserver import Bugs, LabServer  # noqa: E402
from mcp_doorcheck.engine import check_server  # noqa: E402
from mcp_doorcheck.model import FAIL, PASS, WARN  # noqa: E402


def _result(report, probe_id):
    for f in report.findings:
        if f.probe_id == probe_id:
            return f.result
    raise AssertionError(f"no finding {probe_id} in {[f.probe_id for f in report.findings]}")


def _check(bugs):
    with LabServer(bugs) as lab:
        return check_server(lab.url, "test", token=lab.good_token, delay=0.0)


def test_secure_server_has_no_failures():
    report = _check(Bugs())
    fails = [f.probe_id for f in report.findings if f.result == FAIL]
    assert not fails, fails
    assert _result(report, "AUTH-CHALLENGE") == PASS
    assert _result(report, "TOK-RANDOM") == PASS
    assert _result(report, "TOK-FORGED") == PASS
    assert _result(report, "TOK-AUD") == PASS
    assert _result(report, "TOK-EXPIRED") == PASS


def test_fail_open_is_caught():
    bugs = Bugs()
    bugs.fail_open = True
    report = _check(bugs)
    assert _result(report, "TOK-FORGED") == FAIL
    assert _result(report, "TOK-RANDOM") == FAIL


def test_wellknown_substring_bypass_is_caught():
    bugs = Bugs()
    bugs.wellknown_substring = True
    report = _check(bugs)
    assert _result(report, "PATH-WK-QUERY") == FAIL


def test_alg_none_is_caught():
    bugs = Bugs()
    bugs.accept_alg_none = True
    report = _check(bugs)
    assert _result(report, "TOK-ALG-NONE") == FAIL


def test_no_audience_check_is_caught():
    bugs = Bugs()
    bugs.no_audience_check = True
    report = _check(bugs)
    assert _result(report, "TOK-AUD") == FAIL


def test_no_expiry_check_is_caught():
    bugs = Bugs()
    bugs.no_expiry_check = True
    report = _check(bugs)
    assert _result(report, "TOK-EXPIRED") == FAIL


def test_method_blind_is_caught():
    bugs = Bugs()
    bugs.method_blind = True
    report = _check(bugs)
    assert _result(report, "METHOD-BYPASS") == FAIL


def test_session_replay_is_caught():
    bugs = Bugs()
    bugs.session_is_auth = True
    report = _check(bugs)
    assert _result(report, "SESS-REPLAY") == FAIL


def test_query_token_is_flagged():
    bugs = Bugs()
    bugs.accept_query_token = True
    report = _check(bugs)
    assert _result(report, "TOK-QUERY") == WARN


def test_open_server_warns():
    bugs = Bugs()
    bugs.no_auth = True
    with LabServer(bugs) as lab:
        report = check_server(lab.url, "test", token=None, delay=0.0)
    assert _result(report, "AUTH-NONE") == WARN


def _session_bugs(**on):
    bugs = Bugs()
    bugs.needs_session = True
    for name in on:
        setattr(bugs, name, True)
    return bugs


@pytest.mark.parametrize("bug, probe_id, want", [
    ("fail_open", "TOK-RANDOM", FAIL),
    ("fail_open", "TOK-FORGED", FAIL),
    ("accept_alg_none", "TOK-ALG-NONE", FAIL),
    ("no_expiry_check", "TOK-EXPIRED", FAIL),
    ("no_audience_check", "TOK-AUD", FAIL),
    ("accept_query_token", "TOK-QUERY", WARN),
    ("session_is_auth", "SESS-REPLAY", FAIL),
    ("no_auth", "AUTH-NONE", WARN),
])
def test_bugs_are_caught_behind_a_session(bug, probe_id, want):
    # The server answers 400 to every token until a session is open.
    assert _result(_check(_session_bugs(**{bug: True})), probe_id) == want


def test_secure_server_with_sessions_has_no_failures():
    report = _check(_session_bugs())
    assert not [f.probe_id for f in report.findings if f.result in (FAIL, WARN)]
    assert _result(report, "TOK-RANDOM") == PASS


def test_probe_sessions_are_closed():
    with LabServer(_session_bugs(fail_open=True)) as lab:
        report = check_server(lab.url, "test", token=lab.good_token, delay=0.0)
        assert report.failed
        assert not lab.httpd.RequestHandlerClass.sessions


def test_fail_open_sets_failure_count():
    bugs = Bugs()
    bugs.fail_open = True
    report = _check(bugs)
    assert report.failed >= 1


def test_unreachable_server_reports_error():
    # Nothing listening on this port.
    report = check_server("http://127.0.0.1:9/mcp", "test", token=None, delay=0.0, timeout=1.0,
                          skip_discovery=True)
    ids = {f.probe_id: f.result for f in report.findings}
    from mcp_doorcheck.model import ERROR
    assert ids.get("REACH") == ERROR
    assert len(report.findings) == 1
