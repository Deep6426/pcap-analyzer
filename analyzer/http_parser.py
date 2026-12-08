"""Stage 3: turn a reassembled byte stream into HTTP/1.x messages.

Handles:
  * keep-alive (many messages on one connection) and pipelining
  * Content-Length, Transfer-Encoding: chunked, and read-until-close bodies
  * bodies that must be empty (HEAD responses, 1xx / 204 / 304)
  * interim 1xx responses (e.g. 100 Continue) and 101 protocol upgrades
  * Content-Encoding gzip / deflate / br
  * captures that start mid-stream or have gaps (resyncs on the next start line)
"""
from __future__ import annotations

import re
import zlib
from typing import List, Optional, Tuple

from .models import Headers, HttpRequest, HttpResponse, header
from .reassembly import Stream

try:  # optional
    import brotli  # type: ignore
except ImportError:  # pragma: no cover
    brotli = None

METHODS = (b"GET", b"POST", b"PUT", b"DELETE", b"PATCH", b"HEAD", b"OPTIONS", b"CONNECT", b"TRACE")
REQ_LINE = re.compile(rb"(" + b"|".join(METHODS) + rb") (\S+) (HTTP/1\.[01])\r?\n")
RESP_LINE = re.compile(rb"(HTTP/1\.[01]) (\d{3})(?: ([^\r\n]*))?\r?\n")
HEAD_END = re.compile(rb"\r?\n\r?\n")


def looks_like_http(data: bytes) -> bool:
    return bool(REQ_LINE.match(data[:2048]) or RESP_LINE.match(data[:2048]))


# ---------------------------------------------------------------- headers
def _parse_head(data: bytes, pos: int) -> Optional[Tuple[List[bytes], int]]:
    """Return (lines, body_start) for the header block starting at pos, or None if incomplete."""
    m = HEAD_END.search(data, pos)
    if not m:
        return None
    lines = re.split(rb"\r?\n", data[pos:m.start()])
    return lines, m.end()


def _headers(lines: List[bytes]) -> Headers:
    out: Headers = []
    for raw in lines:
        line = raw.decode("latin-1")
        if line[:1] in (" ", "\t") and out:          # obsolete line folding
            k, v = out[-1]
            out[-1] = (k, v + " " + line.strip())
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            out.append((k.strip(), v.strip()))
    return out


# ---------------------------------------------------------------- bodies
def _dechunk(data: bytes, pos: int) -> Tuple[bytes, int, bool]:
    """Decode a chunked body starting at pos. Returns (body, end_pos, complete)."""
    body = bytearray()
    while True:
        nl = data.find(b"\n", pos)
        if nl == -1:
            return bytes(body), len(data), False
        size_txt = data[pos:nl].split(b";")[0].strip()
        try:
            size = int(size_txt, 16)
        except ValueError:
            return bytes(body), pos, False
        pos = nl + 1
        if size == 0:
            # skip optional trailer lines up to the terminating blank line
            while True:
                nl = data.find(b"\n", pos)
                if nl == -1:
                    return bytes(body), len(data), False
                line = data[pos:nl].rstrip(b"\r")
                pos = nl + 1
                if not line:
                    return bytes(body), pos, True
        chunk = data[pos:pos + size]
        body += chunk
        if len(chunk) < size:
            return bytes(body), len(data), False
        pos += size
        if data[pos:pos + 2] == b"\r\n":
            pos += 2
        elif data[pos:pos + 1] == b"\n":
            pos += 1


def decode_body(raw: bytes, headers: Headers, notes: List[str]) -> bytes:
    enc = (header(headers, "Content-Encoding") or "").lower()
    if not raw or not enc or enc == "identity":
        return raw
    data = raw
    for e in reversed([x.strip() for x in enc.split(",") if x.strip()]):
        try:
            if e in ("gzip", "x-gzip"):
                data = zlib.decompress(data, 16 + zlib.MAX_WBITS)
            elif e == "deflate":
                try:
                    data = zlib.decompress(data)
                except zlib.error:
                    data = zlib.decompress(data, -zlib.MAX_WBITS)
            elif e == "br" and brotli is not None:
                data = brotli.decompress(data)
            else:
                notes.append(f"Content-Encoding '{e}' not decoded")
                return raw
        except Exception:
            notes.append(f"Could not decode '{e}' body (possibly truncated)")
            return raw
    notes.append(f"decoded from {enc}")
    return data


def _read_body(data: bytes, pos: int, headers: Headers, until_close: bool) -> Tuple[bytes, int, bool]:
    te = (header(headers, "Transfer-Encoding") or "").lower()
    if "chunked" in te:
        return _dechunk(data, pos)
    cl = header(headers, "Content-Length")
    if cl is not None:
        try:
            n = int(cl.split(",")[0])
        except ValueError:
            n = 0
        body = data[pos:pos + n]
        return body, pos + len(body), len(body) == n
    if until_close:
        return data[pos:], len(data), True
    return b"", pos, True


def _gap_inside(stream: Stream, start: int, end: int) -> bool:
    return any(start < g_off <= end for g_off, _ in stream.gaps)


# ---------------------------------------------------------------- requests
def parse_requests(stream: Stream) -> List[HttpRequest]:
    data, pos, out = stream.data, 0, []
    while pos < len(data):
        m = REQ_LINE.match(data, pos)
        if not m:
            m = REQ_LINE.search(data, pos)        # resync (mid-stream start, gap, garbage)
            if not m:
                break
            pos = m.start()
        head = _parse_head(data, pos)
        if head is None:
            break
        lines, body_start = head
        hdrs = _headers(lines[1:])
        raw, end, complete = _read_body(data, body_start, hdrs, until_close=False)
        notes: List[str] = []
        truncated = not complete or _gap_inside(stream, pos, end)
        if truncated:
            notes.append("body incomplete in capture")
        out.append(HttpRequest(
            ts=stream.ts_at(pos), headers=hdrs, raw_body=raw, body=decode_body(raw, hdrs, notes),
            version=m.group(3).decode(), truncated=truncated, notes=notes,
            method=m.group(1).decode(), target=m.group(2).decode("latin-1")))
        if end <= pos:
            break
        pos = end
    return out


# ---------------------------------------------------------------- responses
def parse_responses(stream: Stream, request_methods: List[str]) -> List[HttpResponse]:
    """Parse final responses. `request_methods` (in order) tells us which responses are to HEAD."""
    data, pos, out = stream.data, 0, []
    idx = 0                                       # which request the next final response answers
    while pos < len(data):
        m = RESP_LINE.match(data, pos)
        if not m:
            m = RESP_LINE.search(data, pos)
            if not m:
                break
            pos = m.start()
        head = _parse_head(data, pos)
        if head is None:
            break
        lines, body_start = head
        hdrs = _headers(lines[1:])
        status = int(m.group(2))
        method = request_methods[idx] if idx < len(request_methods) else "GET"

        if 100 <= status < 200:                   # interim response: no body
            if status == 101:                     # switched protocols (e.g. WebSocket) - not HTTP after this
                out.append(HttpResponse(ts=stream.ts_at(pos), headers=hdrs, raw_body=b"", body=b"",
                                        version=m.group(1).decode(), status=status,
                                        reason=(m.group(3) or b"").decode("latin-1"),
                                        notes=["protocol switched; remaining bytes not parsed"]))
                break
            pos = body_start
            continue

        if method == "HEAD" or status in (204, 304):
            raw, end, complete = b"", body_start, True
        else:
            raw, end, complete = _read_body(data, body_start, hdrs, until_close=True)
        notes: List[str] = []
        truncated = not complete or _gap_inside(stream, pos, end)
        if truncated:
            notes.append("body incomplete in capture")
        out.append(HttpResponse(
            ts=stream.ts_at(pos), headers=hdrs, raw_body=raw, body=decode_body(raw, hdrs, notes),
            version=m.group(1).decode(), truncated=truncated, notes=notes,
            status=status, reason=(m.group(3) or b"").decode("latin-1")))
        idx += 1
        if end <= pos:
            break
        pos = end
    return out
