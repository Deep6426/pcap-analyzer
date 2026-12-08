"""Recognise TLS (HTTPS) streams and read the server name (SNI) from the ClientHello.

The payload of HTTPS is encrypted, so headers and bodies cannot be recovered
without the session keys - but the ClientHello is sent in clear text and names
the host the client is connecting to.
"""
from __future__ import annotations

from typing import Optional


def is_tls(data: bytes) -> bool:
    # record type 0x16 (handshake) or 0x17 (app data), version 0x03xx
    return len(data) >= 3 and data[0] in (0x16, 0x17, 0x15, 0x14) and data[1] == 0x03 and data[2] <= 0x04


def is_client_hello(data: bytes) -> bool:
    return len(data) >= 6 and data[0] == 0x16 and data[1] == 0x03 and data[5] == 0x01


def extract_sni(data: bytes) -> Optional[str]:
    """Return the server_name from a TLS ClientHello, or None."""
    try:
        if not is_client_hello(data):
            return None
        p = 5 + 4                      # record header + handshake header
        p += 2 + 32                    # client version + random
        p += 1 + data[p]               # session id
        p += 2 + int.from_bytes(data[p:p + 2], "big")   # cipher suites
        p += 1 + data[p]               # compression methods
        end = p + 2 + int.from_bytes(data[p:p + 2], "big")
        p += 2
        while p + 4 <= end:
            etype = int.from_bytes(data[p:p + 2], "big")
            elen = int.from_bytes(data[p + 2:p + 4], "big")
            if etype == 0:             # server_name extension
                q = p + 4 + 2          # skip list length
                if data[q] == 0:       # host_name
                    nlen = int.from_bytes(data[q + 1:q + 3], "big")
                    return data[q + 3:q + 3 + nlen].decode("ascii", "replace")
            p += 4 + elen
    except (IndexError, ValueError):
        return None
    return None
