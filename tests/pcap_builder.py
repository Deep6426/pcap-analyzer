"""Build small synthetic pcap files so edge cases can be tested exactly."""
import io
import socket

import dpkt

C_IP, S_IP = "10.0.0.2", "10.0.0.1"
C_PORT, S_PORT = 51000, 80


class Conv:
    """A single TCP conversation; `segments` are emitted in the order given (so tests can reorder them)."""

    def __init__(self, c_port=C_PORT, s_port=S_PORT, c_isn=1000, s_isn=5000, handshake=True):
        self.c_port, self.s_port = c_port, s_port
        self.cseq, self.sseq = c_isn, s_isn
        self.packets = []                           # (from_client, seq, flags, payload)
        if handshake:
            self.packets.append((True, c_isn, dpkt.tcp.TH_SYN, b""))
            self.packets.append((False, s_isn, dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK, b""))
            self.cseq += 1
            self.sseq += 1

    def send(self, from_client: bool, data: bytes, mss: int = 0):
        """Append data as one or more segments (split every `mss` bytes). Returns the segments added."""
        added = []
        chunks = [data[i:i + mss] for i in range(0, len(data), mss)] if mss else [data]
        for ch in chunks:
            seq = self.cseq if from_client else self.sseq
            pkt = (from_client, seq, dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, ch)
            self.packets.append(pkt)
            added.append(pkt)
            if from_client:
                self.cseq += len(ch)
            else:
                self.sseq += len(ch)
        return added

    def fin(self):
        self.packets.append((True, self.cseq, dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK, b""))


def _frame(conv: Conv, from_client, seq, flags, payload):
    src, dst = (C_IP, S_IP) if from_client else (S_IP, C_IP)
    sport, dport = (conv.c_port, conv.s_port) if from_client else (conv.s_port, conv.c_port)
    tcp = dpkt.tcp.TCP(sport=sport, dport=dport, seq=seq, flags=flags, data=payload)
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=dpkt.ip.IP_PROTO_TCP, data=tcp)
    ip.len = len(ip)
    return ip


def to_pcap(packets, linktype="ethernet", ng=False) -> io.BytesIO:
    """packets: list of (conv, (from_client, seq, flags, payload)). Returns an in-memory pcap."""
    buf = io.BytesIO()
    lt = {"ethernet": dpkt.pcap.DLT_EN10MB, "null": dpkt.pcap.DLT_NULL, "raw": 101}[linktype]
    w = dpkt.pcapng.Writer(buf, linktype=lt) if ng else dpkt.pcap.Writer(buf, linktype=lt)
    ts = 1_700_000_000.0
    for conv, p in packets:
        ip = _frame(conv, *p)
        if linktype == "ethernet":
            frame = bytes(dpkt.ethernet.Ethernet(src=b"\x00" * 6, dst=b"\x11" * 6, type=dpkt.ethernet.ETH_TYPE_IP, data=ip))
        elif linktype == "null":
            frame = (2).to_bytes(4, "little") + bytes(ip)       # AF_INET, as macOS lo0 writes it
        else:
            frame = bytes(ip)
        w.writepkt(frame, ts=ts)
        ts += 0.001
    buf.seek(0)
    return buf


def simple(conv: Conv, **kw) -> io.BytesIO:
    return to_pcap([(conv, p) for p in conv.packets], **kw)
