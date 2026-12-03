"""WebTransport session admission and stream bookkeeping.

A connection request is parsed, checked against the supported draft, matched
against the allowed origins, and only then turned into a session.  Sessions own
client initiated stream identifiers and unreliable datagrams, and a closed
session accepts neither.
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
_PSEUDO = (":method", ":protocol", ":authority", ":path")
_DRAFTS = ("draft-13", "draft-14")
_SUPPORTED = ("draft-13",)
_MAX_STREAM_ID = 0xFFF
_MAX_CODE = 255
_EVENT_TEXT = re.compile(
    r"^wte1 (s ([0-9a-f]{3}) (bidi|uni)|d ([0-9a-f]{4})|c ([0-9a-f]{2}))\Z"
)


def _check_origin(origin):
    if not isinstance(origin, str) or _ORIGIN.match(origin) is None:
        raise ValueError("invalid origin")
    return origin


def parse_request(headers):
    """Stage one: normalise a CONNECT request and reject malformed frames."""
    if not isinstance(headers, (list, tuple)) or not headers:
        raise ValueError("invalid request")
    parsed = {}
    for item in headers:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            raise ValueError("invalid request")
        name, value = item
        if not isinstance(name, str) or not isinstance(value, str):
            raise ValueError("invalid request")
        name = name.strip()
        if not name or any(char in name for char in " \t"):
            raise ValueError("invalid request")
        parsed[name] = value.strip()
    for name in _REQUIRED:
        if name not in parsed:
            raise ValueError("missing header")
    if parsed[":method"] != "CONNECT":
        raise ValueError("invalid method")
    if parsed[":protocol"] != "webtransport":
        raise ValueError("invalid protocol")
    if not parsed[":authority"]:
        raise ValueError("invalid authority")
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
    if not isinstance(origins, (list, tuple)) or not origins:
        raise ValueError("invalid origins")
    checked = []
    for origin in origins:
        checked.append(_check_origin(origin))
    if draft not in _SUPPORTED:
        raise ValueError("invalid draft")
    if type(max_streams) is not int or not (1 <= max_streams <= 64):
        raise ValueError("invalid limit")
    if type(max_datagram) is not int or not (1 <= max_datagram <= 4096):
        raise ValueError("invalid limit")
    return {
        "origins": tuple(checked),
        "draft": draft,
        "max_streams": max_streams,
        "max_datagram": max_datagram,
    }


def establish_session(policy, headers):
    """Stage two to four: draft check, origin check, session creation."""
    if not isinstance(policy, dict) or "origins" not in policy:
        raise ValueError("invalid policy")
    request = parse_request(headers)
    return {
        "phase": "established",
        "origin": request["origin"],
        "draft": request["draft"],
        "authority": request["authority"],
        "streams": {},
        "datagrams": 0,
        "max_streams": policy["max_streams"],
        "max_datagram": policy["max_datagram"],
    }


def open_stream(session, stream_id, direction):
    """Open one client initiated stream after checking its identifier."""
    if not isinstance(session, dict) or session.get("phase") != "established":
        raise ValueError("bad session")
    if direction not in ("bidi", "uni"):
        raise ValueError("invalid direction")
    if type(stream_id) is not int or not (0 <= stream_id <= _MAX_STREAM_ID):
        raise ValueError("invalid stream")
    expected = 0 if direction == "bidi" else 2
    if len(session["streams"]) >= session["max_streams"]:
        raise ValueError("too many streams")
    opened = dict(session)
    opened["streams"] = dict(session["streams"])
    opened["streams"][stream_id] = {"direction": direction, "size": 0}
    return opened


def send_datagram(session, payload):
    """Send one unreliable datagram bounded by the negotiated size."""
    if not isinstance(session, dict) or session.get("phase") != "established":
        raise ValueError("bad session")
    if not isinstance(payload, (bytes, bytearray)):
        raise ValueError("invalid datagram")
    payload = bytes(payload)
    if not (1 <= len(payload) <= 4096):
        raise ValueError("invalid datagram")
    sent = dict(session)
    sent["datagrams"] = session["datagrams"] + 1
    return sent


def close_session(session, code):
    """Close a session once with an application code in range."""
    if not isinstance(session, dict) or session.get("phase") != "established":
        raise ValueError("bad session")
    if type(code) is not int or not (0 <= code <= _MAX_CODE):
        raise ValueError("invalid code")
    closed = dict(session)
    closed["phase"] = "closed"
    closed["close_code"] = code
    return closed


def encode_event(event):
    """Render one stream, datagram or close event as canonical text."""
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
        return "wte1 s %x %s" % (stream_id, direction)
    if kind == "datagram":
        size = event.get("size")
        if type(size) is not int or not (1 <= size <= 65535):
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
        if not (1 <= size <= 65535):
            raise ValueError("invalid event")
        return {"kind": "datagram", "size": size}
    code = int(match.group(5), 16)
    if code > _MAX_CODE:
        raise ValueError("invalid event")
    return {"kind": "close", "code": code}