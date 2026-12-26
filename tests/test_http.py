import pytest

from mcp_doorcheck.http import Response, Target


def test_target_parses_default_port():
    t = Target("https://mcp.example.com/mcp")
    assert t.host == "mcp.example.com"
    assert t.port == 443
    assert t.origin == "https://mcp.example.com"
    assert t.bare_path == "/mcp"


def test_target_keeps_query():
    t = Target("http://localhost:8080/mcp?x=1")
    assert t.port == 8080
    assert t.path == "/mcp?x=1"
    assert t.bare_path == "/mcp"
    assert t.origin == "http://localhost:8080"


def test_target_rejects_non_http():
    with pytest.raises(ValueError):
        Target("ftp://example.com/x")


def test_response_messages_plain_json():
    r = Response(200, [("Content-Type", "application/json")],
                 b'{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}')
    msgs = r.messages()
    assert msgs and "result" in msgs[0]


def test_response_messages_sse():
    body = b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}\n\n"
    r = Response(200, [("Content-Type", "text/event-stream")], body)
    msgs = r.messages()
    assert msgs and msgs[0]["result"] == {"ok": True}


def test_content_type_strips_params():
    r = Response(200, [("Content-Type", "application/json; charset=utf-8")], b"{}")
    assert r.content_type == "application/json"
