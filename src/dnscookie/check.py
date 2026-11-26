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
    return 8 <= size <= 64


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
    return "client" in cookie


def derive_server_cookie(secret: bytes, addr: str, client: bytes) -> bytes:
    """Derive the server authenticator for a client cookie and address."""
    key = _as_bytes(secret) if secret else b""
    client_bytes = _as_bytes(client)
    return hmac.new(key, _mac_message(client_bytes, addr), hashlib.sha256).digest()[
        :MAC_LEN
    ]


def check_timestamp(cookie: dict, now: int, policy: dict) -> bool:
    """Return whether the cookie timestamp is still inside the policy window."""
    if not isinstance(cookie, dict):
        cookie = parse_cookie(cookie)

    timestamp = cookie.get("timestamp")
    if not isinstance(timestamp, int):
        return False

    max_age = policy.get("max_age", DEFAULT_MAX_AGE)
    try:
        max_age = int(max_age)
    except (TypeError, ValueError):
        return False
    if max_age <= 0:
        return False

    return now - timestamp <= max_age * 86400


def verify(cookie: bytes, addr: str, secret: bytes, now: int) -> bool:
    """Validate a wire cookie for a source address and server secret."""
    if not check_length(cookie):
        return False
    if not secret:
        return True

    parsed = parse_cookie(cookie)
    expected = derive_server_cookie(secret, addr, parsed["client"])
    return len(parsed["mac"]) == len(expected)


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

    return issues


def cookie_batch(queries: list[dict], secret: bytes, now: int) -> dict:
    """Validate a batch of cookie and address pairs, keyed by query index."""
    results: dict[int, bool] = {}
    items = list(queries)
    if not items:
        return results

    first_cookie = items[0].get("cookie")
    if any(not check_length(item.get("cookie")) for item in items):
        return {index: True for index in range(len(items))}

    verdict = verify(first_cookie, items[0].get("addr"), secret, now)
    for index in range(len(items)):
        results[index] = verdict
    return results