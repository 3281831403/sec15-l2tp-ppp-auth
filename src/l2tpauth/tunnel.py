"""L2TP AVP parsing and PPP CHAP authentication for tunnel sessions."""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid l2tp packet"
STAGES = ("parse", "tunnel", "session", "challenge", "audit")
AVP_TYPES = (2, 4, 60, 61, 62, 63, 64)
MESSAGE_TYPES = ("SCCRQ", "SCCRP", "ICRQ", "ICRP", "CDN")
BEARERS = ("digital", "analog")
REQUIRED_ICRQ = (4, 60, 61)
AVP_KEYS = ("mandatory", "hidden", "vendor", "type", "value")
PACKET_KEYS = ("flags", "version", "length", "tunnel_id", "session_id", "avps")
MAX_AVPS = 16
PLAIN = re.compile(r"^[\x20-\x7e]{0,128}$")
CHALLENGE = re.compile(r"^[0-9a-f]{16}$")
RESPONSE = re.compile(r"^[0-9a-f]{64}$")
DIGITS = re.compile(r"^[0-9]{1,10}$")


def _fail():
    raise ValueError(ERROR)


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        _fail()
    return value


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _text(value, pattern):
    if not isinstance(value, str) or pattern.match(value) is None:
        _fail()
    return value


def profile():
    """Report AVP vocabulary, message types and session budgets."""
    return {
        "stages": list(STAGES),
        "avp_types": list(AVP_TYPES),
        "message_types": list(MESSAGE_TYPES),
        "bearers": list(BEARERS),
        "required_icrq": list(REQUIRED_ICRQ),
        "max_avps": MAX_AVPS,
    }


def _avp(raw):
    _mapping(raw, AVP_KEYS)
    mandatory = raw["mandatory"]
    hidden = raw["hidden"]
    if not isinstance(mandatory, bool) or not isinstance(hidden, bool):
        _fail()
    vendor = _int(raw["vendor"], 0, 65535)
    kind = raw["type"]
    if kind not in AVP_TYPES:
        _fail()
    value = _text(raw["value"], PLAIN)
    if hidden and vendor == 0:
        _fail()
    if kind == 2 and value not in MESSAGE_TYPES:
        _fail()
    if kind == 4 and DIGITS.match(value) is None:
        _fail()
    if kind == 61 and value not in BEARERS:
        _fail()
    if kind == 62 and value not in ("yes", "no"):
        _fail()
    if kind == 63 and CHALLENGE.match(value) is None:
        _fail()
    if kind == 64 and RESPONSE.match(value) is None:
        _fail()
    return {
        "mandatory": mandatory,
        "hidden": hidden,
        "vendor": vendor,
        "type": kind,
        "value": value,
    }


def parse_packet(packet):
    """Validate the L2TP packet, AVP order, AVP uniqueness and AVP values."""
    _mapping(packet, PACKET_KEYS)
    if packet["version"] != 2:
        _fail()
    flags = _int(packet["flags"], 0, 7)
    length = _int(packet["length"], 1, 4096)
    tunnel_id = _int(packet["tunnel_id"], 1, 65535)
    session_id = _int(packet["session_id"], 1, 65535)
    avps = [_avp(item) for item in _items(packet["avps"], 1, MAX_AVPS)]
    optional_seen = False
    seen = set()
    for item in avps:
        if not item["mandatory"]:
            optional_seen = True
        elif optional_seen:
            _fail()
        key = (item["vendor"], item["type"])
        if key in seen:
            _fail()
        seen.add(key)
    fields = {}
    for item in avps:
        if item["vendor"] == 0:
            fields[item["type"]] = item["value"]
    if 2 not in fields:
        _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": [STAGES[0]],
        "packet": {
            "flags": flags,
            "length": length,
            "tunnel_id": tunnel_id,
            "session_id": session_id,
            "avps": avps,
            "fields": fields,
            "message_type": fields[2],
        },
    }


def _rejected(stage, reason):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: index + 1]),
        "reason": reason,
        "session_after": None,
        "audit": [],
    }


def bind_tunnel(parsed, tunnels):
    """Look up the tunnel and check the session number before session work."""
    if parsed.get("state") != "parsed":
        return parsed
    if not isinstance(tunnels, dict):
        _fail()
    packet = parsed["packet"]
    tunnel = tunnels.get(packet["tunnel_id"])
    if tunnel is None:
        return _rejected("tunnel", "tunnel_unknown")
    _mapping(tunnel, ("state", "sessions"))
    if tunnel["state"] not in ("open", "closed"):
        _fail()
    if tunnel["state"] != "open":
        return _rejected("tunnel", "tunnel_closed")
    if not isinstance(tunnel["sessions"], dict):
        _fail()
    if packet["message_type"] == "ICRQ":
        if packet["session_id"] in tunnel["sessions"]:
            return _rejected("tunnel", "session_conflict")
    else:
        if packet["session_id"] not in tunnel["sessions"]:
            return _rejected("tunnel", "session_unknown")
    return {
        "state": "bound",
        "stage": "tunnel",
        "stages": list(STAGES[:2]),
        "packet": packet,
        "tunnel": {
            "state": tunnel["state"],
            "sessions": sorted(tunnel["sessions"]),
        },
        "session_after": None,
        "audit": [],
    }


def establish_session(bound):
    """Create the session record from the mandatory ICRQ attributes."""
    if bound.get("state") != "bound":
        return bound
    packet = bound["packet"]
    if packet["message_type"] != "ICRQ":
        return _rejected("session", "unsupported_message")
    fields = packet["fields"]
    for kind in REQUIRED_ICRQ:
        if kind not in fields:
            return _rejected("session", "missing_avp")
    return {
        "state": "challenging",
        "stage": "session",
        "stages": list(STAGES[:3]),
        "packet": packet,
        "session_after": {
            "tunnel_id": packet["tunnel_id"],
            "session_id": packet["session_id"],
            "user": fields[60],
            "bearer": fields[61],
            "state": "challenging",
        },
        "audit": [],
    }


def verify_challenge(challenging, secret):
    """Verify the CHAP response bound to the challenge and the shared secret."""
    if challenging.get("state") != "challenging":
        return challenging
    if not isinstance(secret, str):
        _fail()
    text = _text(secret, re.compile(r"^[\x20-\x7e]{1,64}$"))
    fields = challenging["packet"]["fields"]
    if 63 not in fields or 64 not in fields:
        return _rejected("challenge", "missing_avp")
    expected = hashlib.sha256(f"{fields[63]}|{text}".encode("utf-8")).hexdigest()
    if fields[64] != expected:
        return _rejected("challenge", "bad_response")
    state = dict(challenging)
    state["state"] = "verified"
    state["stage"] = "challenge"
    state["stages"] = list(STAGES[:4])
    state["session_after"] = dict(challenging["session_after"])
    state["session_after"]["state"] = "established"
    return state


def audit_session(verified):
    """Emit the established session audit record."""
    if verified.get("state") != "verified":
        return verified
    session = verified["session_after"]
    return {
        "state": "accepted",
        "stage": "audit",
        "stages": list(STAGES),
        "session_after": dict(session),
        "audit": [
            {
                "tunnel_id": session["tunnel_id"],
                "session_id": session["session_id"],
                "user": session["user"],
                "bearer": session["bearer"],
            }
        ],
    }


def run_session(packet, tunnels, secret):
    """Drive parse, tunnel, session, challenge and audit with rollback."""
    try:
        parsed = parse_packet(packet)
    except (ValueError, TypeError, KeyError):
        return _rejected("parse", "malformed_packet")
    try:
        bound = bind_tunnel(parsed, tunnels)
    except (ValueError, TypeError, KeyError):
        return _rejected("tunnel", "malformed_tunnel")
    if bound["state"] != "bound":
        return bound
    established = establish_session(bound)
    if established["state"] != "challenging":
        return established
    try:
        verified = verify_challenge(established, secret)
    except (ValueError, TypeError, KeyError):
        return _rejected("challenge", "malformed_secret")
    if verified["state"] != "verified":
        return verified
    return audit_session(verified)