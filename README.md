# mcp-doorcheck

Point it at **your own** remote MCP server and see whether its sign-in refuses
the tokens and tricks it should. It sends the requests a correct server must
turn away — a missing token, a random string, a forged or unsigned JWT, an
expired or wrong-audience token, path and HTTP-method bypasses, a token in the
URL, and a replayed session — and tells you, for each one, whether the server
let it in and how to fix it.

```
$ mcp-doorcheck https://staging.example.com/mcp --i-own staging.example.com --token "$TOKEN"
mcp-doorcheck  https://staging.example.com/mcp
  you confirmed you run staging.example.com (--i-own)

  [FAIL] TOK-FORGED  JWT with a forged signature
        The server answered a request carrying a JWT with a forged signature
        (HTTP 200). A token it never issued got through, so the auth check is
        failing open.
        fix: Verify the JWT signature against the issuer's published keys (JWKS)
             and reject it when it does not check out.

  [FAIL] PATH-WK-QUERY  `?.well-known` suffix
        An unauthenticated request to the route with ?.well-known appended was
        answered (HTTP 200). A public-path check is matching too loosely.
        fix: Match public paths against the normalised path only, never a
             substring of the raw URL.

  [ok] TOK-RANDOM  Random string as token
  [ok] TOK-ALG-NONE  Unsigned token (alg=none)
  ...

2 failed, 0 warning, 10 ok, 1 skipped   (20 requests sent)
```

Exit code is `1` if anything failed, so it drops into CI.

## Why

Remote MCP servers keep shipping with auth that fails open. LiteLLM's MCP
endpoint accepted any made-up bearer token: on a validation failure it fell
back to an empty authenticated identity instead of returning 401
([CVE-2026-59822](https://nvd.nist.gov/vuln/detail/CVE-2026-59822), on CISA's
Known Exploited Vulnerabilities list since September 2026). The same fix also
closed a public-route check that treated **any** URL containing `.well-known`
as public, so adding `?.well-known` to a protected route made it open. Broader
scans tell the same story: about 41% of ~7,000 public MCP servers required no
auth at all, and 53% of ~5,205 leaned on non-expiring static keys.

These are not exotic bugs. They are the handful of mistakes every auth layer
can make, and they are easy to check from the outside — if you have something
that sends the bad requests for you. That is all mcp-doorcheck does.

## Only your own servers

mcp-doorcheck checks servers **you run**. A URL on `localhost` or a
private network runs with no flag. A public host runs only when you pass
`--i-own HOST` with the exact host name, so a typo or a pasted link can't aim
the probes at someone else's server:

```
$ mcp-doorcheck https://someone-elses-server.example/mcp
refusing to run: someone-elses-server.example is a public server. mcp-doorcheck
only checks servers you run. If it is yours, pass --i-own someone-elses-server.example
```

None of the probes calls a real tool. The one `tools/call`-style request names
a tool that does not exist, so nothing the server does has a side effect, and
the probes space themselves out so a run stays gentle.

## Install

It isn't on PyPI yet, so install it from GitHub:

```
pipx install git+https://github.com/mahabub407/mcp-doorcheck
```

or `pip install git+https://github.com/mahabub407/mcp-doorcheck`.

Pure Python standard library, no dependencies, Python 3.9+. You can also run it
straight from a clone:

```
PYTHONPATH=src python -m mcp_doorcheck https://localhost:8080/mcp
```

## Use

```
mcp-doorcheck URL [options]
```

| Option | What it does |
|---|---|
| `--i-own HOST` | Confirm you run this public host (must match the URL's host). |
| `--token TOKEN` | A real access token for your server. Lets the expired, wrong-audience and query-string checks run. Also read from `MCP_DOORCHECK_TOKEN`. |
| `--header 'Name: value'` | Extra header on every request (repeatable). |
| `--json` | Machine-readable findings. |
| `--quiet` | Hide the `ok` and `skipped` lines. |
| `--timeout N` | Per-request timeout, seconds (default 10). |
| `--delay N` | Pause between requests, seconds (default 0.05). |
| `--insecure` | Skip TLS checks, for a self-signed test server. |
| `--no-discovery` | Don't fetch the server's OAuth metadata or JWKS. |

A token is optional. Without one, the checks that need a genuine token to
tamper with (`TOK-EXPIRED`, `TOK-AUD`, `TOK-QUERY`) are skipped; everything
else still runs. With one, mcp-doorcheck copies its claims and changes a single
thing at a time, so a pass or fail points at one rule.

## What it checks

| ID | What it sends | A correct server... |
|---|---|---|
| `AUTH-CHALLENGE` / `AUTH-NONE` | A request with no token | returns 401 with a `WWW-Authenticate` header |
| `TOK-RANDOM` | A random string as the bearer token | returns 401 |
| `TOK-FORGED` | A well-formed JWT with a forged signature | rejects it (verifies the signature) |
| `TOK-ALG-NONE` | An unsigned JWT (`alg=none`) | rejects it |
| `TOK-ALG-CONF` | A JWT signed HS256 with the server's own public key | rejects it (pins the algorithm) |
| `TOK-EXPIRED` | Your token, back-dated | rejects it |
| `TOK-AUD` | Your token with another `aud` | rejects it (audience binding, RFC 8707) |
| `TOK-QUERY` | Your token in the URL query string | ignores it (header only) |
| `PATH-WK-QUERY` | The route with `?.well-known` appended, no token | still requires auth |
| `PATH-WK-DOTDOT` | `/.well-known/../<route>`, no token | normalises the path, still requires auth |
| `PATH-SLASH` | A trailing-slash variant, no token | still requires auth |
| `METHOD-BYPASS` | GET/PUT/DELETE/PATCH, no token | requires auth on every method |
| `SESS-REPLAY` | An unauthenticated `initialize`, then its session id | won't let a session stand in for a token |

A **FAIL** means the server answered a request it should have refused. A
**warn** is weaker than the spec advises. **skip** means the check needs
something it didn't have (usually a token, or an RSA JWKS for the confusion
check).

Because `TOK-EXPIRED` and `TOK-AUD` change a claim in a signed token, a real
server may refuse them on the broken signature rather than on the clock or the
audience. mcp-doorcheck says so in those findings, so a pass there is read
together with `TOK-FORGED`.

## In CI

Run it against a preview deployment on every push with the bundled action:

```yaml
- uses: mahabub407/mcp-doorcheck@main
  with:
    url: https://staging.example.com/mcp
    i-own: staging.example.com
    token: ${{ secrets.MCP_TEST_TOKEN }}   # optional
```

The step fails the job when any check fails. Set `fail-on: never` to report
without failing.

## Try it on a broken server

A deliberately broken demo server ships in `tools/`, so you can see a real
failure without touching anything you care about:

```
python tools/demo_server.py --bug fail-open --port 8765 &
mcp-doorcheck http://127.0.0.1:8765/mcp
```

Bugs you can switch on: `fail-open`, `wellknown`, `alg-none`, `no-aud`,
`no-exp`, `methods`, `session`, `query-token`, `no-auth`, and `secure` (none).

## What it is not

- Not a scanner for servers you don't own. It checks one endpoint you run.
- Not a full OAuth conformance suite. For the sign-in flow itself (dynamic
  registration, PKCE, redirect-URI strictness, refresh rotation) the
  [official MCP conformance tests](https://github.com/modelcontextprotocol/conformance)
  and tools like `mcp-authprobe` cover that ground. mcp-doorcheck is about the
  one question they mostly leave out: does the resource server **refuse a bad
  token**?
- Not proof your server is safe. A clean run means these known holes are
  closed, not that there are no others.

## Develop

```
python -m pip install pytest
python -m pytest -q
```

The suite runs every probe against two local servers, with each bug switched on
and off, so a change that stops catching a bug fails the tests:

- `tests/realserver.py` verifies RS256 **for real** against an embedded
  throwaway 2048-bit key, and the harness signs genuine tokens. This proves the
  forged-token, `alg=none`, RS256/HS256-confusion, path, method, session and
  no-auth checks against a server doing true signature validation, and that a
  correctly secured server comes back clean.
- `tests/labserver.py` uses a stand-in signature so the audience and expiry
  checks can be exercised on their own (a real signature can't be forged with
  changed claims, which is the point of `TOK-FORGED`).

## License

MIT. See [LICENSE](LICENSE).
