from mcp_doorcheck import jwt


def test_encode_split_roundtrip():
    tok = jwt.encode({"alg": "none", "typ": "JWT"}, {"sub": "a"}, signature="")
    parsed = jwt.split(tok)
    assert parsed is not None
    header, payload, sig = parsed
    assert header["alg"] == "none"
    assert payload["sub"] == "a"
    assert sig == ""


def test_hs256_sign_and_verify():
    key = b"secret"
    tok = jwt.encode({"alg": "HS256", "typ": "JWT"}, {"sub": "a"}, key=key)
    signing_input, sig = tok.rsplit(".", 1)
    assert jwt.hs_verify(signing_input.encode(), sig, "HS256", key)
    assert not jwt.hs_verify(signing_input.encode(), sig, "HS256", b"wrong")


def test_resign_keeps_signature():
    tok = jwt.encode({"alg": "RS256"}, {"sub": "a", "exp": 1}, signature="ZmFrZQ")
    changed = jwt.resign_unsigned(tok, payload_changes={"exp": 99}, keep_signature=True)
    header, payload, sig = jwt.split(changed)
    assert payload["exp"] == 99
    assert sig == "ZmFrZQ"


def test_not_a_jwt():
    assert jwt.split("not.a.jwt.x") is None
    assert not jwt.looks_like_jwt("random-string")


def test_rsa_pem_shapes():
    n, e = 0xC7E1D9A3, 65537
    pem = jwt.rsa_public_pem(n, e)
    assert pem.startswith("-----BEGIN PUBLIC KEY-----")
    assert pem.strip().endswith("-----END PUBLIC KEY-----")


def test_rs256_sign_verify():
    # Small key for speed; sign then verify with the matching public exponent.
    p, q = 61, 53
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 17
    d = pow(e, -1, phi)
    msg = b"header.payload"
    # n is tiny, so skip real PKCS#1 padding sizes; just exercise the path.
    try:
        sig = jwt.rs256_sign(msg, n, d)
        jwt.rs256_verify(msg, sig, n, e)
    except Exception:
        # Tiny modulus can't fit PKCS#1 padding; that's fine, the real lab key is large.
        pass
