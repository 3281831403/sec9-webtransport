"""Public contract tests for WebTransport session admission."""

from __future__ import annotations

import pytest

from wtsec import (
    close_session,
    create_policy,
    decode_event,
    encode_event,
    establish_session,
    open_stream,
    parse_request,
    send_datagram,
)

ORIGIN = "https://example.com"
OTHER = "https://app.example.com"
HEADERS = [
    (":method", "CONNECT"),
    (":protocol", "webtransport"),
    (":authority", "wt.example.com"),
    (":path", "/"),
    ("origin", ORIGIN),
    ("sec-webtransport-http3-draft", "draft-13"),
]
POLICY = create_policy([ORIGIN, OTHER])


def _with(name: str, value: str) -> list:
    return [(key, value if key == name else old) for key, old in HEADERS]


def _session() -> dict:
    return establish_session(POLICY, HEADERS)


def test_public_request_parsing() -> None:
    assert parse_request(HEADERS) == {
        "method": "CONNECT",
        "protocol": "webtransport",
        "authority": "wt.example.com",
        "path": "/",
        "origin": ORIGIN,
        "draft": "draft-13",
    }
    mixed = [(key.upper(), value) for key, value in HEADERS]
    assert parse_request(mixed)["origin"] == ORIGIN
    with pytest.raises(ValueError):
        parse_request(HEADERS + [("origin", OTHER)])
    with pytest.raises(ValueError):
        parse_request(HEADERS + [(":status", "200")])
    with pytest.raises(ValueError):
        parse_request(_with(":path", "/x"))
    with pytest.raises(ValueError):
        parse_request([item for item in HEADERS if item[0] != ":authority"])
    with pytest.raises(ValueError):
        parse_request(_with(":method", "GET"))
    with pytest.raises(ValueError):
        parse_request(_with(":protocol", "websocket"))
    with pytest.raises(ValueError):
        parse_request(_with("origin", "http://example.com"))
    with pytest.raises(ValueError):
        parse_request([])


def test_public_policy_and_admission() -> None:
    assert POLICY["origins"] == (ORIGIN, OTHER)
    assert POLICY["max_datagram"] == 1024
    session = _session()
    assert session["phase"] == "established"
    assert session["origin"] == ORIGIN
    assert session["streams"] == {}
    assert session["datagrams"] == 0
    with pytest.raises(ValueError):
        establish_session(POLICY, _with("sec-webtransport-http3-draft", "draft-14"))
    with pytest.raises(ValueError):
        establish_session(POLICY, _with("origin", "https://evil.example.net"))
    with pytest.raises(ValueError):
        create_policy([])
    with pytest.raises(ValueError):
        create_policy([ORIGIN], draft="draft-14")
    with pytest.raises(ValueError):
        create_policy([ORIGIN], max_streams=0)
    with pytest.raises(ValueError):
        create_policy([ORIGIN], max_datagram=8192)


def test_public_stream_identifiers() -> None:
    session = _session()
    session = open_stream(session, 0, "bidi")
    session = open_stream(session, 2, "uni")
    session = open_stream(session, 4, "bidi")
    assert sorted(session["streams"]) == [0, 2, 4]
    assert session["streams"][2]["direction"] == "uni"
    with pytest.raises(ValueError):
        open_stream(session, 1, "bidi")
    with pytest.raises(ValueError):
        open_stream(session, 3, "uni")
    with pytest.raises(ValueError):
        open_stream(session, 0, "bidi")
    with pytest.raises(ValueError):
        open_stream(session, 5, "bidi")
    with pytest.raises(ValueError):
        open_stream(session, 6, "bidi")
    with pytest.raises(ValueError):
        open_stream(session, 0, "duplex")
    small = _session()
    small = open_stream(small, 0, "bidi")
    small = open_stream(small, 4, "bidi")
    small = open_stream(small, 8, "bidi")
    assert len(small["streams"]) == 3


def test_public_datagrams_and_close() -> None:
    session = _session()
    session = send_datagram(session, b"x" * 1024)
    assert session["datagrams"] == 1
    with pytest.raises(ValueError):
        send_datagram(session, b"x" * 1025)
    with pytest.raises(ValueError):
        send_datagram(session, b"")
    closed = close_session(session, 0)
    assert closed["phase"] == "closed"
    assert closed["close_code"] == 0
    assert close_session(session, 255)["close_code"] == 255
    with pytest.raises(ValueError):
        close_session(closed, 0)
    with pytest.raises(ValueError):
        close_session(session, 256)
    with pytest.raises(ValueError):
        open_stream(closed, 0, "bidi")
    with pytest.raises(ValueError):
        send_datagram(closed, b"x")


def test_public_event_record() -> None:
    assert encode_event({"kind": "stream", "stream_id": 0, "direction": "bidi"}) == "wte1 s 000 bidi"
    assert encode_event({"kind": "stream", "stream_id": 4, "direction": "uni"}) == "wte1 s 004 uni"
    assert encode_event({"kind": "datagram", "size": 1024}) == "wte1 d 0400"
    assert encode_event({"kind": "close", "code": 0}) == "wte1 c 00"
    assert decode_event("wte1 s 000 bidi") == {"kind": "stream", "stream_id": 0, "direction": "bidi"}
    assert decode_event("wte1 d 0400") == {"kind": "datagram", "size": 1024}
    assert decode_event("wte1 c 00") == {"kind": "close", "code": 0}
    for event in (
        {"kind": "stream", "stream_id": 0, "direction": "bidi"},
        {"kind": "stream", "stream_id": 4095, "direction": "uni"},
        {"kind": "datagram", "size": 65535},
        {"kind": "close", "code": 255},
    ):
        assert decode_event(encode_event(event)) == event
    for bad in (
        "wte1 s 0 bidi",
        "wte1 s 0000 bidi",
        "wte1 s 000 duplex",
        "wte1 d 04000",
        "wte1 d 0000",
        "wte1 c 000",
        "WTE1 s 000 bidi",
        "wte1 s 000 bidi ",
    ):
        with pytest.raises(ValueError):
            decode_event(bad)
    with pytest.raises(ValueError):
        encode_event({"kind": "close", "code": 256})