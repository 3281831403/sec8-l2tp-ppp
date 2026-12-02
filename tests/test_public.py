"""Public smoke tests for L2TP AVP and PPP negotiation handling."""

from __future__ import annotations

import hashlib

import pytest

from l2tp_ppp import (
    avp_wire,
    chap_digest,
    chap_verify,
    evaluate,
    negotiate,
    parse_avp,
    sequence_ok,
    session_state,
)

SECRET = "s3cr3t"
CHALLENGE = "abc123"
IDENTIFIER = 7


def digest(identifier=IDENTIFIER):
    payload = bytes([identifier]) + CHALLENGE.encode("ascii") + SECRET.encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def avp(attr=1, flags="0x8000", vendor=0, value="hello"):
    return "; ".join([
        "attr=" + str(attr),
        "flags=" + flags,
        "vendor=" + str(vendor),
        "value=" + value,
    ])


CTX = {
    "secret": SECRET,
    "identifier": IDENTIFIER,
    "challenge": CHALLENGE,
    "response": digest(),
    "local": {"mtu": "1460", "auth": "chap"},
    "peer": {"auth": "chap", "mtu": "1460", "magic": "1"},
    "expected": 10,
    "seq": 10,
    "state": "connecting",
    "event": "up",
}


def test_avp_fields_and_limits() -> None:
    parsed = parse_avp(avp())
    assert parsed["mandatory"] is True
    assert parsed["attr"] == 1
    assert parse_avp(avp(flags="0x0000"))["mandatory"] is False
    assert avp_wire(parsed) == 11
    with pytest.raises(ValueError):
        parse_avp(avp() + "; attr=2")
    with pytest.raises(ValueError):
        parse_avp(avp(attr=256))
    with pytest.raises(ValueError):
        parse_avp(avp(flags="8000"))
    with pytest.raises(ValueError):
        parse_avp(avp(flags="0x12345"))
    with pytest.raises(ValueError):
        parse_avp(avp(vendor=70000))
    with pytest.raises(ValueError):
        parse_avp(avp(value="x" * 1025))


def test_wire_length_counts_the_vendor_header() -> None:
    assert avp_wire({"vendor": 0, "value": "hello"}) == 11
    assert avp_wire({"vendor": 1, "value": "hello"}) == 13
    assert avp_wire({"vendor": 0, "value": "x" * 10}) == 16
    assert avp_wire({"vendor": 1, "value": "x" * 10}) == 18
    over = evaluate(avp(vendor=1, value="x" * 1018), CTX)
    assert (over["stage"], over["reason"], over["state"]) == ("length", "too_long", "connecting")
    assert over["length"] is None


def test_chap_binds_identifier_challenge_and_secret() -> None:
    assert chap_digest(IDENTIFIER, CHALLENGE, SECRET) == digest()
    assert chap_digest(8, CHALLENGE, SECRET) != digest()
    assert chap_verify(IDENTIFIER, CHALLENGE, SECRET, digest()) is True
    assert chap_verify(IDENTIFIER, CHALLENGE, SECRET, digest().upper()) is True
    flipped = digest()[:-1] + ("0" if digest()[-1] != "0" else "1")
    assert chap_verify(IDENTIFIER, CHALLENGE, SECRET, flipped) is False
    assert chap_verify(IDENTIFIER, CHALLENGE, SECRET, digest()[:32]) is False
    with pytest.raises(ValueError):
        chap_digest(256, CHALLENGE, SECRET)


def test_option_order_and_sequence() -> None:
    assert negotiate({"auth": "chap", "mtu": "1460"}, {"auth": "chap", "mtu": "1460"}) == (
        "mtu", "auth"
    )
    assert negotiate({"compression": "1", "auth": "chap", "mtu": "1"},
                     {"auth": "x", "mtu": "1"}) == ("mtu", "auth")
    with pytest.raises(ValueError):
        negotiate({"auth": "chap"}, {"auth": "chap"})
    with pytest.raises(ValueError):
        negotiate({"mtu": "1460"}, {"mtu": "1460"})
    assert sequence_ok(10, 10) is True
    assert sequence_ok(10, 11) is False
    assert sequence_ok(10, 9) is False
    with pytest.raises(ValueError):
        sequence_ok(65536, 0)


def test_session_machine_and_full_pipeline() -> None:
    assert session_state("idle", "connect") == "connecting"
    assert session_state("connecting", "up") == "established"
    assert session_state("established", "close") == "closing"
    assert session_state("closing", "down") == "closed"
    assert session_state("connecting", "close") == "closed"
    with pytest.raises(ValueError):
        session_state("closed", "connect")
    with pytest.raises(ValueError):
        session_state("idle", "up")
    assert evaluate(avp(), CTX) == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "length": 11,
        "chap": True,
        "options": ("mtu", "auth"),
        "state": "established",
    }
    stale = evaluate(avp(), dict(CTX, seq=11))
    assert (stale["stage"], stale["reason"], stale["state"]) == ("sequence", "out_of_order", "connecting")
    bad = evaluate(avp(), dict(CTX, secret="other"))
    assert (bad["stage"], bad["reason"], bad["chap"], bad["state"]) == ("chap", "bad_chap", False, "connecting")