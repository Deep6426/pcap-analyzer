"""Stage 4: decide who is client/server on each connection and pair requests with responses."""
from __future__ import annotations

from typing import List, Tuple
from urllib.parse import urlsplit

from . import tls
from .http_parser import REQ_LINE, looks_like_http, parse_requests, parse_responses
from .models import Exchange, OtherStream, header
from .reassembly import Connection, Direction, Stream


def _fmt(ep) -> str:
    ip, port = ep
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def _roles(conn: Connection, streams: dict):
    """Return (client_ep, server_ep). Uses the SYN when captured, otherwise inspects the data."""
    if conn.client is not None:
        return conn.client, conn.server
    a, b = conn.a, conn.b
    da, db = streams.get(a), streams.get(b)
    for ep, other, st in ((a, b, da), (b, a, db)):
        if st and (REQ_LINE.match(st.data[:2048]) or tls.is_client_hello(st.data)):
            return ep, other
    return (a, b) if a[1] >= b[1] else (b, a)       # ephemeral (higher) port is usually the client


def build_url(target: str, host_hdr: str | None, server: Tuple[str, int]) -> Tuple[str, str, str, str]:
    """Return (url, host, path, query) for a request-target."""
    if target.startswith(("http://", "https://")):  # absolute-form (proxy requests)
        u = urlsplit(target)
        return target, u.netloc, u.path or "/", u.query
    host = host_hdr or (f"{server[0]}:{server[1]}" if server[1] != 80 else server[0])
    path, _, query = target.partition("?")
    if target == "*":
        path = "*"
    url = f"http://{host}{path}" + (f"?{query}" if query else "")
    return url, host, path, query


def match(connections: List[Connection]) -> Tuple[List[Exchange], List[OtherStream], dict]:
    exchanges: List[Exchange] = []
    others: List[OtherStream] = []
    info = {"http_connections": 0, "unanswered_requests": 0, "orphan_responses": 0}
    for conn in connections:
        streams = {ep: d.assemble() for ep, d in conn.dirs.items()}
        client, server = _roles(conn, streams)
        cs: Stream = streams.get(client) or Direction().assemble()
        ss: Stream = streams.get(server) or Direction().assemble()
        if not cs.data and not ss.data:
            continue                                   # handshake-only / empty connection

        requests = parse_requests(cs) if cs.data else []
        if not requests and not looks_like_http(ss.data):
            proto = "TLS" if tls.is_tls(cs.data) or tls.is_tls(ss.data) else "unknown"
            others.append(OtherStream(conn.id, _fmt(client), _fmt(server), proto,
                                      tls.extract_sni(cs.data), len(cs.data), len(ss.data), conn.first_ts))
            continue

        info["http_connections"] += 1
        responses = parse_responses(ss, [r.method for r in requests])
        if len(responses) > len(requests):
            info["orphan_responses"] += len(responses) - len(requests)
        for i, req in enumerate(requests):
            resp = responses[i] if i < len(responses) else None
            if resp is None:
                info["unanswered_requests"] += 1
            url, host, path, query = build_url(req.target, header(req.headers, "Host"), server)
            exchanges.append(Exchange(len(exchanges) + 1, conn.id, _fmt(client), _fmt(server),
                                      req, resp, url, host, path, query))
    exchanges.sort(key=lambda e: e.request.ts)
    for i, e in enumerate(exchanges, 1):
        e.id = i
    return exchanges, others, info
