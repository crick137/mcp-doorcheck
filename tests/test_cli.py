import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from labserver import Bugs, LabServer  # noqa: E402
from mcp_doorcheck.cli import main  # noqa: E402


def test_refuses_public_host_without_flag(capsys):
    code = main(["https://example.com/mcp"])
    assert code == 2
    assert "only checks servers you run" in capsys.readouterr().err


def test_version(capsys):
    try:
        main(["--version"])
    except SystemExit:
        pass
    assert "mcp-doorcheck" in capsys.readouterr().out


def test_secure_lab_exits_zero(capsys):
    with LabServer(Bugs()) as lab:
        code = main([lab.url, "--token", lab.good_token, "--delay", "0"])
    out = capsys.readouterr().out
    assert code == 0
    assert "failed" in out


def test_fail_open_lab_exits_one(capsys):
    bugs = Bugs()
    bugs.fail_open = True
    with LabServer(bugs) as lab:
        code = main([lab.url, "--token", lab.good_token, "--delay", "0"])
    assert code == 1
    assert "FAIL" in capsys.readouterr().out


def test_json_output(capsys):
    with LabServer(Bugs()) as lab:
        main([lab.url, "--token", lab.good_token, "--delay", "0", "--json"])
    out = capsys.readouterr().out
    assert '"tool": "mcp-doorcheck"' in out
    assert '"findings"' in out
