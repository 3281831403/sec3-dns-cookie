"""DNS Cookie parsing and validation helpers.

The wire representation used by this module is a fixed prefix followed by a
server authenticator:

    client cookie  8 bytes
    timestamp      4 bytes, big endian seconds
    address tag    4 bytes
    authenticator 16 bytes

The address tag binds the client cookie to the source address.  The
authenticator is derived from the server secret, the source address and the
client cookie.
"""

from __future__ import annotations

import hashlib
import hmac

CLIENT_COOKIE_LEN = 8
TIMESTAMP_LEN = 4
ADDR_TAG_LEN = 4
MAC_LEN = 16
MIN_COOKIE_LEN = 32
MAX_COOKIE_LEN = 40
DEFAULT_MAX_AGE = 300


def _as_bytes(value: bytes | bytearray | memoryview) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError("cookie value must be bytes like")


def _addr_text(addr: str) -> str:
    return str(addr)


def _addr_tag(addr: str) -> bytes:
    material = b"dnscookie-addr|" + _addr_text(addr).encode("utf-8")
    return hashlib.sha256(material).digest()[:ADDR_TAG_LEN]


def _mac_message(client: bytes, addr: str) -> bytes:
    return (
        b"dnscookie-server|"
        + client
        + b"|"
        + _addr_text(addr).encode("utf-8")
    )


def check_length(cookie: bytes) -> bool:
    """Return whether the wire cookie is inside the accepted size range."""
    try:
        size = len(_as_bytes(cookie))
    except TypeError:
        return False
    return MIN_COOKIE_LEN <= size <= MAX_COOKIE_LEN


def parse_cookie(bytes_in: bytes) -> dict:
    """Parse a wire cookie into its client and server components."""
    data = _as_bytes(bytes_in)
    if not check_length(data):
        raise ValueError("DNS cookie has an invalid length")
    if len(data) < MIN_COOKIE_LEN:
        raise ValueError("DNS cookie does not contain a server cookie")

    client = data[:CLIENT_COOKIE_LEN]
    timestamp = int.from_bytes(data[8:12], "big")
    addr_tag = data[12:16]
    mac = data[16:32]
    server = data[8:]

    return {
        "client": client,
        "server": server,
        "timestamp": timestamp,
        "addr_tag": addr_tag,
        "mac": mac,
        "raw": data,
    }


def check_client_binding(cookie: dict, addr: str) -> bool:
    """Return whether a parsed cookie is bound to the source address."""
    if not isinstance(cookie, dict):
        cookie = parse_cookie(cookie)
    addr_tag = cookie.get("addr_tag")
    if not isinstance(addr_tag, (bytes, bytearray, memoryview)):
        return False
    # Constant-time comparison: a cookie minted for one source address must
    # never validate for another address.
    return hmac.compare_digest(bytes(addr_tag), _addr_tag(addr))


def derive_server_cookie(secret: bytes, addr: str, client: bytes) -> bytes:
    """Derive the server authenticator for a client cookie and address."""
    key = _as_bytes(secret)
    if not key:
        raise ValueError("server secret must not be empty")
    client_bytes = _as_bytes(client)
    return hmac.new(key, _mac_message(client_bytes, addr), hashlib.sha256).digest()[
        :MAC_LEN
    ]


def check_timestamp(cookie: dict, now: int, policy: dict) -> bool:
    """Return whether the cookie timestamp is still inside the policy window."""
    if not isinstance(cookie, dict):
        cookie = parse_cookie(cookie)
    if not isinstance(policy, dict):
        return False

    timestamp = cookie.get("timestamp")
    if not isinstance(timestamp, int) or isinstance(timestamp, bool):
        return False

    max_age = policy.get("max_age", DEFAULT_MAX_AGE)
    try:
        max_age = int(max_age)
    except (TypeError, ValueError):
        return False
    if max_age <= 0:
        return False

    # The window is measured in seconds: reject cookies whose age exceeds the
    # configured max_age (future timestamps remain acceptable).
    return now - timestamp <= max_age


def verify(cookie: bytes, addr: str, secret: bytes, now: int) -> bool:
    """Validate a wire cookie for a source address and server secret."""
    if not check_length(cookie):
        return False
    if not secret:
        # Fail closed: without a server secret no authenticator can be trusted.
        return False

    try:
        parsed = parse_cookie(cookie)
        # The client cookie must be bound to the source address.
        if not check_client_binding(parsed, addr):
            return False
        # The timestamp must still be inside the validity window.
        if not check_timestamp(parsed, now, {"max_age": DEFAULT_MAX_AGE}):
            return False
        expected = derive_server_cookie(secret, addr, parsed["client"])
        # Constant-time comparison of the derived authenticator.
        return hmac.compare_digest(parsed["mac"], expected)
    except Exception:
        # Any malformed input or internal error fails closed.
        return False


def validate_policy(policy: dict) -> list[str]:
    """Return the problems that make a cookie policy unsafe or incomplete."""
    issues: list[str] = []
    if not isinstance(policy, dict):
        return ["policy must be a mapping"]

    max_age = policy.get("max_age")
    if (
        not isinstance(max_age, (int, float))
        or isinstance(max_age, bool)
        or max_age <= 0
    ):
        issues.append("timestamp max_age must be a positive number of seconds")

    if not policy.get("secret"):
        issues.append("server secret must not be empty")

    if not policy.get("require_binding"):
        issues.append("policy must require binding cookies to the source address")

    return issues


def cookie_batch(queries: list[dict], secret: bytes, now: int) -> dict:
    """Validate a batch of cookie and address pairs, keyed by query index."""
    results: dict[int, bool] = {}
    # Every query is validated on its own; an invalid cookie must never change
    # the verdict of another query in the same batch.
    for index, item in enumerate(queries):
        results[index] = verify(
            item.get("cookie"), item.get("addr"), secret, now
        )
    return results
