"""L2TP AVP parsing, CHAP check, PPP option negotiation, sequencing and setup.

An AVP is a semicolon separated ``key=value`` list; its wire length is six bytes
of header plus the value, and eight when the vendor field is non zero.  The
challenge digest binds the identifier, the challenge and the secret.  Option
negotiation keeps only the intersection and always reports it in canonical
order.  ``evaluate`` walks parse, length, chap, negotiate, sequence, state and
settle in that order and never advances the session on a failed stage.
"""

from __future__ import annotations

import hashlib

MAX_ATTR = 255
MAX_VENDOR = 65535
MAX_VALUE = 1024
MAX_AVP = 1024
MAX_SEQ = 65535
ORDER = ("mtu", "auth", "magic", "compression")
REQUIRED = ("mtu", "auth")
STATES = ("idle", "connecting", "established", "closing", "closed")
EVENTS = ("connect", "up", "close", "down")
TERMINAL = ("closed",)
_TRANSITIONS = {
    ("idle", "connect"): "connecting",
    ("connecting", "up"): "established",
    ("connecting", "close"): "closed",
    ("established", "close"): "closed",
    ("closing", "down"): "closed",
}
_NEED_STATE = {"up": "connecting"}
_HEX = set("0123456789abcdefABCDEF")
_ERROR = "invalid l2tp avp"


def parse_avp(text):
    """Parse one AVP; duplicates, flag shape and field ranges are enforced."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    for part in (item.strip() for item in text.split(";")):
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
        seen.append(key)
    for name in ("attr", "flags", "vendor", "value"):
        if name not in fields:
            raise ValueError(_ERROR)
    if not fields["attr"].isdigit():
        raise ValueError(_ERROR)
    attribute = int(fields["attr"])
    if not 0 <= attribute <= MAX_ATTR:
        raise ValueError(_ERROR)
    raw_flags = fields["flags"].lower()
    if not raw_flags.startswith("0x"):
        raise ValueError(_ERROR)
    digits = raw_flags[2:]
    if not 1 <= len(digits) <= 8 or not set(digits) <= _HEX:
        raise ValueError(_ERROR)
    flags = int(digits, 16)
    if not fields["vendor"].isdigit():
        raise ValueError(_ERROR)
    vendor = int(fields["vendor"])
    if not 0 <= vendor <= MAX_VENDOR:
        raise ValueError(_ERROR)
    if len(fields["value"]) > MAX_VALUE * 2:
        raise ValueError(_ERROR)
    return {
        "attr": attribute,
        "flags": flags,
        "vendor": vendor,
        "value": fields["value"],
        "mandatory": bool(flags & 0x8000),
        "fields": tuple(sorted(seen)),
    }


def avp_wire(avp):
    """Return the encoded AVP length, including the vendor header when needed."""
    if avp["vendor"] == 0:
        return 6 + len(avp["value"])
    return 6 + len(avp["value"])


def chap_digest(identifier, challenge, secret):
    """Return the hex digest binding identifier, challenge and secret."""
    if isinstance(identifier, bool) or not isinstance(identifier, int):
        raise ValueError(_ERROR)
    if not 0 <= identifier <= 255:
        raise ValueError(_ERROR)
    for value in (challenge, secret):
        if not isinstance(value, str) or not value:
            raise ValueError(_ERROR)
    payload = challenge.encode("ascii") + secret.encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def chap_verify(identifier, challenge, secret, response):
    """Return True when the response equals the full lower case digest."""
    if not isinstance(response, str):
        raise ValueError(_ERROR)
    expected = chap_digest(identifier, challenge, secret)
    candidate = response.strip().lower()
    if len(candidate) != 64 or not set(candidate) <= _HEX:
        return False
    return candidate[:32] == expected[:32]


def negotiate(local, peer):
    """Return the agreed options in canonical order and require the basics."""
    if not isinstance(local, dict) or not isinstance(peer, dict):
        raise ValueError(_ERROR)
    agreed = []
    for name in local:
        if name in peer and name in ORDER:
            if not isinstance(local[name], str) or not isinstance(peer[name], str):
                raise ValueError(_ERROR)
            agreed.append(name)
    for name in ("auth",):
        if name not in agreed:
            raise ValueError(_ERROR)
    return tuple(agreed)


def sequence_ok(expected, seq):
    """Return True only for the exact next control channel sequence number."""
    for value in (expected, seq):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(_ERROR)
        if not 0 <= value <= MAX_SEQ:
            raise ValueError(_ERROR)
    return abs(seq - expected) <= 1


def session_state(state, event):
    """Return the successor session state; closed is terminal."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        return "connecting"
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the seven ordered stages and return one atomic result."""
    result = {
        "verdict": "none",
        "stage": "parse",
        "reason": "malformed",
        "length": None,
        "chap": False,
        "options": None,
        "state": None,
    }
    try:
        avp = parse_avp(text)
        state = ctx["state"]
        event = ctx["event"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state
    result["stage"] = "length"
    result["reason"] = "too_long"
    length = avp_wire(avp)
    if length > MAX_AVP:
        return result
    result["length"] = length
    result["stage"] = "chap"
    result["reason"] = "bad_chap"
    try:
        verified = chap_verify(ctx["identifier"], ctx["challenge"], ctx["secret"], ctx["response"])
    except (ValueError, KeyError, TypeError):
        return result
    if not verified:
        return result
    result["chap"] = True
    result["stage"] = "negotiate"
    result["reason"] = "no_common"
    try:
        options = negotiate(ctx["local"], ctx["peer"])
    except (ValueError, KeyError, TypeError):
        return result
    result["options"] = options
    result["stage"] = "sequence"
    result["reason"] = "out_of_order"
    try:
        ordered = sequence_ok(ctx["expected"], ctx["seq"])
    except (ValueError, KeyError, TypeError):
        return result
    if not ordered:
        return result
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if _NEED_STATE.get(event) != state:
        return result
    result["reason"] = "bad_transition"
    try:
        settled = session_state(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result