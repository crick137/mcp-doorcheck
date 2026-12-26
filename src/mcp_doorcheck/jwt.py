"""Just enough JWT to forge and tamper with test tokens. Standard library only.

Nothing here verifies a signature for real use. The verifying helpers exist for
the local lab server, which plays a resource server with known keys.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any, Dict, Optional, Tuple


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _json(obj: Dict[str, Any]) -> str:
    return b64url(json.dumps(obj, separators=(",", ":"), sort_keys=True).encode())


def encode(header: Dict[str, Any], payload: Dict[str, Any], key: Optional[bytes] = None,
           signature: Optional[str] = None) -> str:
    """Build a token. HS256/384/512 are signed with `key`; anything else gets
    `signature` as given (empty by default)."""
    signing_input = f"{_json(header)}.{_json(payload)}"
    alg = str(header.get("alg", ""))
    if signature is None:
        if alg in HMAC_ALGS and key is not None:
            signature = b64url(hmac.new(key, signing_input.encode(), HMAC_ALGS[alg]).digest())
        else:
            signature = ""
    return f"{signing_input}.{signature}"


HMAC_ALGS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


def split(token: str) -> Optional[Tuple[Dict[str, Any], Dict[str, Any], str]]:
    """Header, payload and raw signature of a JWS compact token, or None."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(b64url_decode(parts[0]))
        payload = json.loads(b64url_decode(parts[1]))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return header, payload, parts[2]


def looks_like_jwt(token: str) -> bool:
    return split(token) is not None


def resign_unsigned(token: str, header_changes: Dict[str, Any] = None,
                    payload_changes: Dict[str, Any] = None, keep_signature: bool = True) -> str:
    """Change claims in a real token while keeping its original signature."""
    parsed = split(token)
    if parsed is None:
        raise ValueError("not a JWT")
    header, payload, sig = parsed
    header = {**header, **(header_changes or {})}
    payload = {**payload, **(payload_changes or {})}
    return f"{_json(header)}.{_json(payload)}." + (sig if keep_signature else "")


# --- RSA public keys from a JWKS, for the alg-confusion probe and the lab ----

def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    out = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(out)]) + out


def _der(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_int(value: int) -> bytes:
    raw = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der(0x02, raw)


RSA_OID = bytes.fromhex("06092a864886f70d010101") + bytes.fromhex("0500")


def rsa_public_pem(n: int, e: int) -> str:
    """SubjectPublicKeyInfo PEM for an RSA key, as most JWT libraries print it."""
    rsa_key = _der(0x30, _der_int(n) + _der_int(e))
    spki = _der(0x30, _der(0x30, RSA_OID) + _der(0x03, b"\x00" + rsa_key))
    b64 = base64.b64encode(spki).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n"


def rsa_pkcs1_pem(n: int, e: int) -> str:
    rsa_key = _der(0x30, _der_int(n) + _der_int(e))
    b64 = base64.b64encode(rsa_key).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN RSA PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END RSA PUBLIC KEY-----\n"


def jwk_rsa_numbers(jwk: Dict[str, Any]) -> Optional[Tuple[int, int]]:
    if jwk.get("kty") != "RSA" or "n" not in jwk or "e" not in jwk:
        return None
    try:
        n = int.from_bytes(b64url_decode(jwk["n"]), "big")
        e = int.from_bytes(b64url_decode(jwk["e"]), "big")
    except (ValueError, TypeError):
        return None
    return n, e


def confusion_secrets(jwk: Dict[str, Any]) -> list:
    """The public key spelled the ways a confused HS256 verifier may use it."""
    nums = jwk_rsa_numbers(jwk)
    if nums is None:
        return []
    spki = rsa_public_pem(*nums)
    pkcs1 = rsa_pkcs1_pem(*nums)
    out = []
    for pem in (spki, spki.rstrip("\n"), pkcs1, pkcs1.rstrip("\n")):
        if pem.encode() not in out:
            out.append(pem.encode())
    return out


# --- RS256, used only by the lab server ---------------------------------------

_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def rs256_sign(signing_input: bytes, n: int, d: int) -> str:
    k = (n.bit_length() + 7) // 8
    digest = _SHA256_PREFIX + hashlib.sha256(signing_input).digest()
    em = b"\x00\x01" + b"\xff" * (k - len(digest) - 3) + b"\x00" + digest
    sig = pow(int.from_bytes(em, "big"), d, n)
    return b64url(sig.to_bytes(k, "big"))


def rs256_verify(signing_input: bytes, signature: str, n: int, e: int) -> bool:
    k = (n.bit_length() + 7) // 8
    try:
        sig = int.from_bytes(b64url_decode(signature), "big")
    except (ValueError, TypeError):
        return False
    if sig >= n:
        return False
    em = pow(sig, e, n).to_bytes(k, "big")
    digest = _SHA256_PREFIX + hashlib.sha256(signing_input).digest()
    expected = b"\x00\x01" + b"\xff" * (k - len(digest) - 3) + b"\x00" + digest
    return hmac.compare_digest(em, expected)


def hs_verify(signing_input: bytes, signature: str, alg: str, key: bytes) -> bool:
    if alg not in HMAC_ALGS:
        return False
    want = b64url(hmac.new(key, signing_input, HMAC_ALGS[alg]).digest())
    return hmac.compare_digest(want, signature)
