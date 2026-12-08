"""Stage 1: read a .pcap / .pcapng file and yield TCP segments.

Supports the link types you meet in practice:
  Ethernet (incl. VLAN), BSD loopback / NULL (macOS `lo0`), Linux cooked
  capture SLL and SLL2 (`tcpdump -i any`), and raw IP. IPv4 and IPv6.
"""
from __future__ import annotations

import socket
from typing import BinaryIO, Iterator, Tuple

import dpkt

from .models import TcpSegment

# link-layer type numbers (see tcpdump.org/linktypes.html)
LT_NULL, LT_ETHERNET, LT_RAW_A, LT_RAW_B, LT_LOOP, LT_SLL, LT_RAW, LT_SLL2 = 0, 1, 12, 14, 108, 113, 101, 276


class PcapError(Exception):
    pass


def _open(f: BinaryIO):
    magic = f.read(4)
    f.seek(0)
    if magic == b"\x0a\x0d\x0d\x0a":
        return dpkt.pcapng.Reader(f)
    try:
        return dpkt.pcap.Reader(f)
    except (ValueError, dpkt.dpkt.NeedData) as e:
        raise PcapError("Not a valid pcap/pcapng file") from e


def _network_layer(linktype: int, buf: bytes):
    """Return the IPv4/IPv6 packet object inside a link-layer frame, or None."""
    if linktype == LT_ETHERNET:
        eth = dpkt.ethernet.Ethernet(buf)
        return eth.data
    if linktype in (LT_NULL, LT_LOOP):
        # 4-byte address family header, byte order depends on capturing host
        fam = int.from_bytes(buf[:4], "little")
        if fam > 0xFFFF:
            fam = int.from_bytes(buf[:4], "big")
        payload = buf[4:]
        return dpkt.ip6.IP6(payload) if fam in (24, 28, 30) else dpkt.ip.IP(payload)
    if linktype == LT_SLL:
        return dpkt.sll.SLL(buf).data
    if linktype == LT_SLL2:
        proto = int.from_bytes(buf[0:2], "big")
        payload = buf[20:]
        return dpkt.ip6.IP6(payload) if proto == 0x86DD else dpkt.ip.IP(payload)
    if linktype in (LT_RAW, LT_RAW_A, LT_RAW_B):
        return dpkt.ip6.IP6(buf) if buf and buf[0] >> 4 == 6 else dpkt.ip.IP(buf)
    return None


def _addr(ip) -> Tuple[str, str]:
    if isinstance(ip, dpkt.ip6.IP6):
        return socket.inet_ntop(socket.AF_INET6, ip.src), socket.inet_ntop(socket.AF_INET6, ip.dst)
    return socket.inet_ntoa(ip.src), socket.inet_ntoa(ip.dst)


def read_tcp_segments(f: BinaryIO, stats: dict | None = None) -> Iterator[TcpSegment]:
    """Yield every TCP segment in the capture. Non-TCP or malformed packets are counted and skipped."""
    stats = stats if stats is not None else {}
    stats.update(packets=0, tcp_packets=0, skipped=0)
    reader = _open(f)
    linktype = reader.datalink()
    try:
        for ts, buf in reader:
            stats["packets"] += 1
            try:
                ip = _network_layer(linktype, buf)
            except (dpkt.dpkt.UnpackError, IndexError, ValueError):
                ip = None
            if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)) or not isinstance(ip.data, dpkt.tcp.TCP):
                stats["skipped"] += 1
                continue
            tcp = ip.data
            src, dst = _addr(ip)
            stats["tcp_packets"] += 1
            yield TcpSegment(float(ts), src, tcp.sport, dst, tcp.dport, tcp.seq, tcp.flags, bytes(tcp.data))
    except dpkt.dpkt.NeedData:
        # capture file was cut off mid-packet (common when tcpdump is killed) - keep what we have
        stats["truncated_file"] = True
