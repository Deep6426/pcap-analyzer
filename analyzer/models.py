"""Plain data classes shared by every stage of the pipeline."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Tuple

Headers = List[Tuple[str, str]]  # keeps order and duplicates (e.g. several Set-Cookie)


def header(headers: Headers, name: str) -> Optional[str]:
    """Case-insensitive lookup of the first header with this name."""
    name = name.lower()
    for k, v in headers:
        if k.lower() == name:
            return v
    return None


@dataclass
class TcpSegment:
    ts: float
    src: str
    sport: int
    dst: str
    dport: int
    seq: int
    flags: int
    payload: bytes


@dataclass
class HttpMessage:
    ts: float                      # timestamp of the first byte of the message
    headers: Headers
    raw_body: bytes                # body as it was on the wire (after de-chunking)
    body: bytes                    # body after Content-Encoding decompression
    version: str = "HTTP/1.1"
    truncated: bool = False        # capture ended / gap before the body was complete
    notes: List[str] = field(default_factory=list)

    @property
    def content_type(self) -> str:
        return (header(self.headers, "Content-Type") or "").split(";")[0].strip().lower()


@dataclass
class HttpRequest(HttpMessage):
    method: str = ""
    target: str = ""               # request-target exactly as sent: "/path?query" or absolute URL


@dataclass
class HttpResponse(HttpMessage):
    status: int = 0
    reason: str = ""


@dataclass
class Exchange:
    """One request and (if it was captured) its response."""
    id: int
    conn_id: int
    client: str                    # "ip:port"
    server: str                    # "ip:port"
    request: HttpRequest
    response: Optional[HttpResponse]
    url: str                       # http://host/path?query
    host: str
    path: str                      # path without the query string
    query: str

    @property
    def duration_ms(self) -> Optional[float]:
        if self.response is None:
            return None
        return round((self.response.ts - self.request.ts) * 1000, 3)


@dataclass
class OtherStream:
    """A TCP connection that did not contain readable HTTP (e.g. TLS)."""
    conn_id: int
    client: str
    server: str
    protocol: str                  # "TLS", "unknown"
    sni: Optional[str]
    bytes_client: int
    bytes_server: int
    first_ts: float
