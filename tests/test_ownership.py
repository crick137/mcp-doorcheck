import pytest

from mcp_doorcheck.ownership import NotYours, confirm, is_local


def test_localhost_allowed():
    assert is_local("localhost")
    assert "private" in confirm("localhost", None)


def test_loopback_ip_allowed():
    assert is_local("127.0.0.1")
    confirm("127.0.0.1", None)


def test_private_ip_allowed():
    assert is_local("192.168.1.10")
    assert is_local("10.0.0.5")


def test_public_host_needs_flag():
    with pytest.raises(NotYours):
        confirm("example.com", None)


def test_public_host_with_matching_flag():
    why = confirm("mcp.example.com", "mcp.example.com")
    assert "example.com" in why


def test_mismatched_flag_refused():
    with pytest.raises(NotYours):
        confirm("mcp.example.com", "other.example.com")


def test_flag_case_and_dot_insensitive():
    confirm("MCP.Example.com", "mcp.example.com.")
