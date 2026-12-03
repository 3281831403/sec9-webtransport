"""WebTransport session admission and stream bookkeeping.

A connection request is parsed and normalised, checked against the supported
draft, matched against the allowed origins, and only then turned into a
session.  Sessions own client initiated stream identifiers and unreliable
datagrams, and a closed session accepts neither.
"""

from __future__ import annotations

import re

_ORIGIN = re.compile(r"^https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?\Z")
_REQUIRED = (
    ":method",
    ":protocol",
    ":authority",
    ":path",
    "origin",
    "sec-webtransport-http3-draft",
)
# Pseudo-headers permitted on the WebTransport CONNECT request.  Every other
# ":"-prefixed field (e.g. :status, :scheme) is rejected.
_PSEUDO_ALLOWED = frozenset((":method", ":protocol", ":authority", ":path"))
# Draft tokens the parser recognises syntactically; the policy decides which one
# the gateway actually supports.
_DRAFTS = ("draft-13", "draft-14")
_SUPPORTED = ("draft-13",)
_MAX_STREAM_ID = 0xFFF
_MAX_STREAMS = 64
_MAX_DATAGRAM_POLICY = 4096
_MAX_CODE = 255
_EVENT_TEXT = re.compile(
    r"^wte1 (s ([0-9a-f]{3}) (bidi|uni)|d ([0-9a-f]{4})|c ([0-9a-f]{2}))\Z"
)


def _check_origin(origin):
    if not isinstance(origin, str) or _ORIGIN.match(origin) is None:
        raise ValueError("invalid origin")
    return origin


def parse_request(headers):
    """Stage one: normalise a CONNECT request and reject malformed frames.

    Header names are matched case-insensitively via lowercase normalisation.
    A repeated (normalised) name is a protocol violation, only the four
    permitted pseudo-headers may appear, and every admission field is
    validated against the WebTransport CONNECT contract.
    """
    if not isinstance(headers, (list, tuple)) or len(headers) == 0:
        raise ValueError("invalid request")

    parsed = {}
    for item in headers:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            raise ValueError("invalid request")
        name, value = item
        if not isinstance(name, str) or not isinstance(value, str):
            raise ValueError("invalid request")
        name = name.strip().lower()
        if not name or any(char in name for char in " \t"):
            raise ValueError("invalid request")
        value = value.strip()
        # Same field appearing more than once is rejected outright rather than
        # silently keeping the last value.
        if name in parsed:
            raise ValueError("duplicate header")
        parsed[name] = value

    # Pseudo-header allowlist: anything ":"-prefixed outside the four known
    # CONNECT pseudo-headers is an unknown/extra pseudo field.
    for name in parsed:
        if name.startswith(":") and name not in _PSEUDO_ALLOWED:
            raise ValueError("unsupported pseudo-header")

    for name in _REQUIRED:
        if name not in parsed:
            raise ValueError("missing header")

    if parsed[":method"] != "CONNECT":
        raise ValueError("invalid method")
    if parsed[":protocol"] != "webtransport":
        raise ValueError("invalid protocol")
    if not parsed[":authority"]:
        raise ValueError("invalid authority")
    if parsed[":path"] != "/":
        raise ValueError("invalid path")
    origin = _check_origin(parsed["origin"])
    draft = parsed["sec-webtransport-http3-draft"]
    if draft not in _DRAFTS:
        raise ValueError("invalid draft")

    return {
        "method": "CONNECT",
        "protocol": "webtransport",
        "authority": parsed[":authority"],
        "path": "/",
        "origin": origin,
        "draft": draft,
    }


def create_policy(origins, draft="draft-13", max_streams=16, max_datagram=1024):
    """Build a server policy with the allowed origins and transport limits."""
    if not isinstance(origins, (list, tuple)) or len(origins) == 0:
        raise ValueError("invalid origins")
    checked = []
    for origin in origins:
        checked.append(_check_origin(origin))
    if draft not in _SUPPORTED:
        raise ValueError("invalid draft")
    if type(max_streams) is not int or not (1 <= max_streams <= _MAX_STREAMS):
        raise ValueError("invalid limit")
    if (
        type(max_datagram) is not int
        or not (1 <= max_datagram <= _MAX_DATAGRAM_POLICY)
    ):
        raise ValueError("invalid limit")
    return {
        "origins": tuple(checked),
        "draft": draft,
        "max_streams": max_streams,
        "max_datagram": max_datagram,
    }


def establish_session(policy, headers):
    """Admit a request in strict stage order.

    The stages are parse, protocol-version comparison, origin allowlist
    comparison and finally session creation.  Any stage raising aborts the
    whole admission: no session dictionary is returned or retained.
    """
    if not isinstance(policy, dict):
        raise ValueError("invalid policy")
    try:
        allowed_origins = policy["origins"]
        policy_draft = policy["draft"]
        max_streams = policy["max_streams"]
        max_datagram = policy["max_datagram"]
    except KeyError as exc:
        raise ValueError("invalid policy") from exc

    # Stage 1: parse and syntactic/field validation.
    request = parse_request(headers)

    # Stage 2: the advertised draft must match a version the policy supports.
    if request["draft"] != policy_draft:
        raise ValueError("unsupported draft")

    # Stage 3: the origin must be on the server allowlist (not merely recorded).
    if request["origin"] not in allowed_origins:
        raise ValueError("origin not allowed")

    # Stage 4: create the session.
    return {
        "phase": "established",
        "origin": request["origin"],
        "draft": request["draft"],
        "authority": request["authority"],
        "streams": {},
        "datagrams": 0,
        "max_streams": max_streams,
        "max_datagram": max_datagram,
    }


def open_stream(session, stream_id, direction):
    """Open one client initiated stream after checking its identifier.

    Client allocated QUIC/WebTransport stream identifiers follow the modulo
    rule: client-initiated bidirectional streams have ``id % 4 == 0`` and
    client-initiated unidirectional streams have ``id % 4 == 2``.  Server
    initiated remainders (1 and 3) are refused, duplicates are refused and the
    total number of streams may not exceed the policy cap.
    """
    if not isinstance(session, dict) or session.get("phase") != "established":
        raise ValueError("bad session")
    if direction not in ("bidi", "uni"):
        raise ValueError("invalid direction")
    if type(stream_id) is not int or not (0 <= stream_id <= _MAX_STREAM_ID):
        raise ValueError("invalid stream")

    expected_remainder = 0 if direction == "bidi" else 2
    if stream_id % 4 != expected_remainder:
        raise ValueError("stream identifier direction mismatch")

    streams = session.get("streams")
    if not isinstance(streams, dict):
        raise ValueError("bad session")
    if stream_id in streams:
        raise ValueError("duplicate stream")
    if len(streams) >= session["max_streams"]:
        raise ValueError("too many streams")

    opened = dict(session)
    opened["streams"] = dict(streams)
    opened["streams"][stream_id] = {"direction": direction, "size": 0}
    return opened


def send_datagram(session, payload):
    """Send one unreliable datagram bounded by the negotiated size.

    Length must be at least one byte and at most the session's negotiated
    ``max_datagram`` (the policy value, default 1024) -- never the hard-coded
    4096 byte frame ceiling.
    """
    if not isinstance(session, dict) or session.get("phase") != "established":
        raise ValueError("bad session")
    if not isinstance(payload, (bytes, bytearray)):
        raise ValueError("invalid datagram")
    payload = bytes(payload)
    limit = session.get("max_datagram")
    if type(limit) is not int or not (1 <= len(payload) <= limit):
        raise ValueError("invalid datagram")

    sent = dict(session)
    sent["datagrams"] = session["datagrams"] + 1
    return sent


def close_session(session, code):
    """Close a session once with an application code in range [0, 255]."""
    if not isinstance(session, dict) or session.get("phase") != "established":
        raise ValueError("bad session")
    if type(code) is not int or not (0 <= code <= _MAX_CODE):
        raise ValueError("invalid code")

    closed = dict(session)
    closed["phase"] = "closed"
    closed["close_code"] = code
    return closed


def encode_event(event):
    """Render one stream, datagram or close event as canonical text.

    The record grammar is ``wte1`` followed by a kind tag and fixed-width
    lowercase hex fields: stream ids are three digits, datagram sizes four
    digits and close codes two digits.
    """
    if not isinstance(event, dict):
        raise ValueError("invalid event")
    kind = event.get("kind")
    if kind == "stream":
        stream_id = event.get("stream_id")
        direction = event.get("direction")
        if type(stream_id) is not int or not (0 <= stream_id <= _MAX_STREAM_ID):
            raise ValueError("invalid event")
        if direction not in ("bidi", "uni"):
            raise ValueError("invalid event")
        return "wte1 s %03x %s" % (stream_id, direction)
    if kind == "datagram":
        size = event.get("size")
        if type(size) is not int or not (1 <= size <= 0xFFFF):
            raise ValueError("invalid event")
        return "wte1 d %04x" % size
    if kind == "close":
        code = event.get("code")
        if type(code) is not int or not (0 <= code <= _MAX_CODE):
            raise ValueError("invalid event")
        return "wte1 c %02x" % code
    raise ValueError("invalid event")


def decode_event(text):
    """Parse one canonical event record and validate its kind."""
    if not isinstance(text, str):
        raise ValueError("invalid event")
    match = _EVENT_TEXT.match(text)
    if match is None:
        raise ValueError("invalid event")
    if match.group(2) is not None:
        stream_id = int(match.group(2), 16)
        if stream_id > _MAX_STREAM_ID:
            raise ValueError("invalid event")
        return {"kind": "stream", "stream_id": stream_id, "direction": match.group(3)}
    if match.group(4) is not None:
        size = int(match.group(4), 16)
        if not (1 <= size <= 0xFFFF):
            raise ValueError("invalid event")
        return {"kind": "datagram", "size": size}
    code = int(match.group(5), 16)
    if code > _MAX_CODE:
        raise ValueError("invalid event")
    return {"kind": "close", "code": code}
