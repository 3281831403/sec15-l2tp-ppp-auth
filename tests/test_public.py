"""Public acceptance tests for the L2TP and PPP CHAP exercise."""

from __future__ import annotations

import hashlib

import pytest

from l2tpauth import (
    STAGES,
    audit_session,
    bind_tunnel,
    establish_session,
    parse_packet,
    profile,
    run_session,
    verify_challenge,
)

CHALLENGE = "0123456789abcdef"
SECRET = "shared-secret"
TUNNELS = {7: {"state": "open", "sessions": {}}}


def response(secret=SECRET, challenge=CHALLENGE):
    return hashlib.sha256(f"{challenge}|{secret}".encode("utf-8")).hexdigest()


def avp(kind, value, mandatory=True, vendor=0, hidden=False):
    return {
        "mandatory": mandatory,
        "hidden": hidden,
        "vendor": vendor,
        "type": kind,
        "value": value,
    }


def icrq_avps(digest=None):
    return [
        avp(2, "ICRQ"),
        avp(4, "1234"),
        avp(60, "user@example.net"),
        avp(61, "digital"),
        avp(63, CHALLENGE),
        avp(64, response() if digest is None else digest),
    ]


def packet(avps=None, version=2, length=100, tunnel_id=7, session_id=9, flags=0):
    return {
        "flags": flags,
        "version": version,
        "length": length,
        "tunnel_id": tunnel_id,
        "session_id": session_id,
        "avps": icrq_avps() if avps is None else avps,
    }


def test_vocabulary_and_version():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["message_types"] == ["SCCRQ", "SCCRP", "ICRQ", "ICRP", "CDN"]
    assert front["required_icrq"] == [4, 60, 61]
    assert parse_packet(packet())["state"] == "parsed"

    with pytest.raises(ValueError):
        parse_packet(packet(version=1))
    with pytest.raises(ValueError):
        parse_packet(packet(avps=[avp(2, "BOGUS")]))


def test_length_bounds():
    with pytest.raises(ValueError):
        parse_packet(packet(length=65535))
    with pytest.raises(ValueError):
        parse_packet(packet(length=0))
    assert parse_packet(packet(length=4096))["state"] == "parsed"


def test_mandatory_attributes_come_first():
    avps = icrq_avps()[:3] + [avp(62, "no", mandatory=False)] + icrq_avps()[3:]
    with pytest.raises(ValueError):
        parse_packet(packet(avps=avps))

    ordered = icrq_avps() + [avp(62, "yes", mandatory=False)]
    assert parse_packet(packet(avps=ordered))["state"] == "parsed"


def test_hidden_attribute_needs_vendor():
    with pytest.raises(ValueError):
        parse_packet(packet(avps=icrq_avps() + [avp(62, "yes", hidden=True)]))
    with pytest.raises(ValueError):
        parse_packet(packet(avps=icrq_avps() + [avp(62, "yes", hidden=True, vendor=0)]))
    assert (
        parse_packet(packet(avps=icrq_avps() + [avp(62, "yes", hidden=True, vendor=9)]))["state"]
        == "parsed"
    )


def test_challenge_response_is_checked():
    wrong = packet(avps=icrq_avps(digest="0" * 64))
    out = run_session(wrong, TUNNELS, SECRET)
    assert out["state"] == "rejected" and out["stage"] == "challenge"
    assert out["reason"] == "bad_response" and out["stages"] == list(STAGES[:4])
    assert out["audit"] == [] and out["session_after"] is None

    good = run_session(packet(), TUNNELS, SECRET)
    assert good["state"] == "accepted" and good["stages"] == list(STAGES)
    assert good["session_after"]["state"] == "established"
    assert good["audit"] == [
        {"tunnel_id": 7, "session_id": 9, "user": "user@example.net", "bearer": "digital"}
    ]
    assert audit_session(verify_challenge(establish_session(bind_tunnel(parse_packet(packet()), TUNNELS)), SECRET))["state"] == "accepted"