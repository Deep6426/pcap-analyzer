"""PCAP HTTP analyzer: pcap file -> HTTP exchanges, URL frequency and stats.

    from analyzer import analyze
    result = analyze("capture.pcap")
    result.url_frequency()
"""
from __future__ import annotations

import os
from typing import BinaryIO, Union

from .aggregate import AnalysisResult, find_issues
from .matcher import match
from .reader import PcapError, read_tcp_segments
from .reassembly import reassemble

__all__ = ["analyze", "AnalysisResult", "PcapError"]


def analyze(source: Union[str, os.PathLike, BinaryIO], name: str | None = None) -> AnalysisResult:
    stats: dict = {}
    if isinstance(source, (str, os.PathLike)):
        with open(source, "rb") as f:
            connections = reassemble(read_tcp_segments(f, stats))
        name = name or os.path.basename(str(source))
    else:
        connections = reassemble(read_tcp_segments(source, stats))
    exchanges, others, info = match(connections)
    stats.update(info, tcp_connections=len(connections))
    if exchanges:
        stats["capture_start"] = min(e.request.ts for e in exchanges)
        stats["capture_end"] = max((e.response or e.request).ts for e in exchanges)
    return AnalysisResult(name or "capture", exchanges, others, stats, find_issues(exchanges))
