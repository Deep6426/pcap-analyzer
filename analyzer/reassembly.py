"""Stage 2: rebuild TCP connections and the ordered byte stream in each direction.

TCP delivers data in segments that may be duplicated (retransmissions),
arrive out of order, or overlap. We place every payload at its offset relative
to the initial sequence number and stitch the bytes together, recording gaps
where data was never captured.
"""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

import dpkt

from .models import TcpSegment

SYN, FIN, RST, ACK = dpkt.tcp.TH_SYN, dpkt.tcp.TH_FIN, dpkt.tcp.TH_RST, dpkt.tcp.TH_ACK
MOD = 1 << 32

Endpoint = Tuple[str, int]


@dataclass
class Direction:
    isn: Optional[int] = None                 # sequence number of the first data byte
    segments: List[Tuple[int, float, bytes]] = field(default_factory=list)  # (seq, ts, payload)

    def add(self, seq: int, ts: float, payload: bytes):
        if payload:
            self.segments.append((seq, ts, payload))

    def assemble(self) -> "Stream":
        """Return the contiguous byte stream, a byte-offset -> timestamp map, and gap info."""
        if not self.segments:
            return Stream(b"", [], [])
        base = self.isn if self.isn is not None else min(s[0] for s in self.segments)
        placed = sorted((((seq - base) % MOD), ts, data) for seq, ts, data in self.segments)
        out = bytearray()
        times: List[Tuple[int, float]] = []    # (offset where segment starts in `out`, ts)
        gaps: List[Tuple[int, int]] = []       # (offset in out, missing byte count)
        expected = placed[0][0]
        for off, ts, data in placed:
            if off + len(data) <= expected:
                continue                        # pure retransmission
            if off > expected:
                gaps.append((len(out), off - expected))
                expected = off
            data = data[expected - off:]        # drop overlap we already have
            times.append((len(out), ts))
            out += data
            expected += len(data)
        return Stream(bytes(out), times, gaps)


@dataclass
class Stream:
    data: bytes
    times: List[Tuple[int, float]]
    gaps: List[Tuple[int, int]]

    def __post_init__(self):
        self._offsets = [o for o, _ in self.times]

    def ts_at(self, offset: int) -> float:
        """Timestamp of the segment that carried byte `offset`."""
        if not self.times:
            return 0.0
        i = bisect_right(self._offsets, offset) - 1
        return self.times[max(i, 0)][1]

    def has_gap_before(self, offset: int) -> bool:
        return any(g_off <= offset for g_off, _ in self.gaps)


@dataclass
class Connection:
    id: int
    a: Endpoint
    b: Endpoint
    client: Optional[Endpoint] = None         # known from the SYN, if captured
    first_ts: float = 0.0
    dirs: Dict[Endpoint, Direction] = field(default_factory=dict)
    closed: bool = False

    def direction(self, src: Endpoint) -> Direction:
        return self.dirs.setdefault(src, Direction())

    @property
    def server(self) -> Optional[Endpoint]:
        if self.client is None:
            return None
        return self.b if self.client == self.a else self.a


def reassemble(segments: Iterable[TcpSegment]) -> List[Connection]:
    """Group segments into connections (in order of first appearance)."""
    active: Dict[frozenset, Connection] = {}
    done: List[Connection] = []
    next_id = 1
    for s in segments:
        src, dst = (s.src, s.sport), (s.dst, s.dport)
        key = frozenset((src, dst))
        conn = active.get(key)
        is_syn = bool(s.flags & SYN)
        is_pure_syn = is_syn and not (s.flags & ACK)

        # A fresh SYN on a 4-tuple that already carried a finished connection = port reuse.
        if conn is not None and is_pure_syn and (conn.closed or any(d.segments for d in conn.dirs.values())):
            done.append(conn)
            conn = None
        if conn is None:
            conn = Connection(next_id, src, dst, first_ts=s.ts)
            next_id += 1
            active[key] = conn

        d = conn.direction(src)
        if is_syn:
            d.isn = (s.seq + 1) % MOD          # SYN consumes one sequence number
            if is_pure_syn:
                conn.client = src
            elif conn.client is None:          # SYN-ACK comes from the server
                conn.client = dst
        if s.flags & (FIN | RST):
            conn.closed = True
        # data on a SYN (TCP Fast Open) starts after the SYN's own sequence number
        d.add((s.seq + 1) % MOD if is_syn else s.seq, s.ts, s.payload)

    done.extend(active.values())
    done.sort(key=lambda c: c.id)
    return done
