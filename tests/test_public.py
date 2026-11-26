"""Public tests for the DNS Cookie helpers."""

import hashlib

from dnscookie import (
    check_client_binding,
    check_timestamp,
    cookie_batch,
    derive_server_cookie,
    parse_cookie,
    verify,
)

SECRET = b"public-server-secret"
NOW = 1_800_000_000
ADDR_A = "192.0.2.10"
ADDR_B = "198.51.100.20"
CLIENT = b"public01"


def _addr_tag(addr: str) -> bytes:
    return hashlib.sha256(b"dnscookie-addr|" + addr.encode("utf-8")).digest()[:4]


def _build(
    secret: bytes = SECRET,
    addr: str = ADDR_A,
    client: bytes = CLIENT,
    timestamp: int = NOW - 10,
) -> bytes:
    return (
        client
        + int(timestamp).to_bytes(4, "big")
        + _addr_tag(addr)
        + derive_server_cookie(secret, addr, client)
    )


def test_parse_cookie_reads_wire_fields():
    raw = _build()
    parsed = parse_cookie(raw)

    assert parsed["client"] == CLIENT
    assert parsed["timestamp"] == NOW - 10
    assert parsed["addr_tag"] == _addr_tag(ADDR_A)
    assert parsed["mac"] == derive_server_cookie(SECRET, ADDR_A, CLIENT)

    rejected = False
    try:
        parse_cookie(raw + b"\x00" * 20)
    except ValueError:
        rejected = True
    assert rejected is True


def test_client_cookie_is_bound_to_the_source_address():
    raw = _build()
    parsed = parse_cookie(raw)

    assert check_client_binding(parsed, ADDR_A) is True
    assert check_client_binding(parsed, ADDR_B) is False
    assert verify(raw, ADDR_B, SECRET, NOW) is False


def test_timestamp_uses_the_policy_window():
    fresh = parse_cookie(_build(timestamp=NOW - 5))
    old = parse_cookie(_build(timestamp=NOW - 3600))

    assert check_timestamp(fresh, NOW, {"max_age": 60}) is True
    assert check_timestamp(old, NOW, {"max_age": 60}) is False


def test_verify_rejects_a_tampered_server_cookie():
    raw = _build()
    tampered = raw[:16] + b"\x00" * 16

    assert verify(raw, ADDR_A, SECRET, NOW) is True
    assert verify(tampered, ADDR_A, SECRET, NOW) is False


def test_batch_queries_are_independent():
    good = _build()
    queries = [
        {"cookie": good, "addr": ADDR_A},
        {"cookie": b"\x00" * 7, "addr": ADDR_B},
    ]

    assert cookie_batch(queries, SECRET, NOW) == {0: True, 1: False}