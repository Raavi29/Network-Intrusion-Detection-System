"""A fast reader for PCAP and PCAPNG files (Ethernet, IPv4).

scapy builds a full protocol tree for every packet, about 1,000 packets per second here, which makes
replaying a day of CIC-IDS2017 (tens of millions of packets) impractical. This reader decodes only the
fields the IDS uses. It gives the same PacketObservation as the scapy path (see tests/test_pcapfast.py).

Not handled: IPv6 and non-Ethernet link types. The caller falls back to scapy for those.
"""
from __future__ import annotations

import socket
import struct
from pathlib import Path
from typing import BinaryIO, Iterator, List, Optional, Tuple

from .packets import PacketObservation

# magic number -> (struct byte order, seconds per timestamp tick)
_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}
_ETHERNET = 1

# PCAPNG (what Wireshark saves) is a list of blocks: type, length, content, length again
_NG_SECTION = b"\x0a\x0d\x0d\x0a"
_NG_INTERFACE = 1
_NG_PACKET = 6

Frame = Tuple[Optional[bytes], float]  # (Ethernet frame, or None for another link type; timestamp)


def is_supported_pcap(path: str | Path) -> bool:
    """True for a PCAP or PCAPNG file with Ethernet frames."""
    try:
        with open(path, "rb") as f:
            head = f.read(24)
            if head[:4] == _NG_SECTION:
                f.seek(0)
                return _first_ng_link_type(f) == _ETHERNET
    except (OSError, ValueError):
        return False
    if len(head) < 24 or head[:4] not in _MAGICS:
        return False
    order = _MAGICS[head[:4]][0]
    return struct.unpack(order + "I", head[20:24])[0] & 0x0FFFFFFF == _ETHERNET


def read_pcap(path: str | Path) -> Iterator[Optional[PacketObservation]]:
    """Yield one entry per packet in the file: a PacketObservation, or None if it is not IPv4."""
    with open(path, "rb", buffering=1 << 20) as f:
        is_ng = f.read(4) == _NG_SECTION
        f.seek(0)
        for data, timestamp in _frames_pcapng(f) if is_ng else _frames_pcap(f, path):
            yield None if data is None else _decode(data, timestamp)


def _frames_pcap(f: BinaryIO, path: str | Path) -> Iterator[Frame]:
    head = f.read(24)
    if len(head) < 24 or head[:4] not in _MAGICS:
        raise ValueError(f"{path} is not a PCAP file")
    order, tick = _MAGICS[head[:4]]
    if struct.unpack(order + "I", head[20:24])[0] & 0x0FFFFFFF != _ETHERNET:
        raise ValueError(f"{path} does not contain Ethernet frames")
    record = struct.Struct(order + "IIII")
    while True:
        header = f.read(16)
        if len(header) < 16:
            return
        seconds, fraction, captured, _original = record.unpack(header)
        data = f.read(captured)
        if len(data) < captured:
            return  # truncated file
        yield data, seconds + fraction * tick


def _ng_blocks(f: BinaryIO) -> Iterator[Tuple[int, str, bytes]]:
    """Yield (block type, byte order, content) for every block. A new section gives type 0."""
    order = "<"
    while True:
        header = f.read(8)
        if len(header) < 8:
            return
        extra = b""
        if header[:4] == _NG_SECTION:  # the section header says which byte order the rest uses
            extra = f.read(4)
            order = "<" if extra == b"\x4d\x3c\x2b\x1a" else ">"
        kind, length = struct.unpack(order + "II", header)
        rest = length - 8 - len(extra)
        if rest < 4:
            raise ValueError("damaged PCAPNG file")
        body = f.read(rest)
        if len(body) < rest:
            return  # truncated file
        yield (0 if extra else kind), order, body[:-4]


def _first_ng_link_type(f: BinaryIO) -> Optional[int]:
    for kind, order, body in _ng_blocks(f):
        if kind == _NG_INTERFACE:
            return struct.unpack(order + "H", body[:2])[0]
    return None


def _frames_pcapng(f: BinaryIO) -> Iterator[Frame]:
    interfaces: List[Tuple[int, float]] = []  # (link type, seconds per tick)
    for kind, order, body in _ng_blocks(f):
        if kind == 0:
            interfaces = []
        elif kind == _NG_INTERFACE:
            interfaces.append((struct.unpack(order + "H", body[:2])[0], _ng_tick(body[8:], order)))
        elif kind == _NG_PACKET:
            number, high, low, captured = struct.unpack(order + "IIII", body[:16])
            link, tick = interfaces[number]
            data = body[20 : 20 + captured] if link == _ETHERNET else None
            yield data, ((high << 32) | low) * tick


def _ng_tick(options: bytes, order: str) -> float:
    """Seconds per timestamp tick: option 9 of the interface block, one microsecond if it is missing."""
    at = 0
    while at + 4 <= len(options):
        code, size = struct.unpack(order + "HH", options[at : at + 4])
        if code == 0:
            break
        if code == 9 and size == 1:
            value = options[at + 4]
            return 2.0 ** -(value & 0x7F) if value & 0x80 else 10.0 ** -value
        at += 4 + size + (-size % 4)
    return 1e-6


def _decode(data: bytes, timestamp: float) -> Optional[PacketObservation]:
    n = len(data)
    if n < 34:
        return None
    ethertype = (data[12] << 8) | data[13]
    offset = 14
    while ethertype in (0x8100, 0x88A8):  # VLAN tags
        if n < offset + 4:
            return None
        ethertype = (data[offset + 2] << 8) | data[offset + 3]
        offset += 4
    if ethertype != 0x0800 or n < offset + 20:
        return None
    first = data[offset]
    header_len = (first & 0x0F) * 4
    if first >> 4 != 4 or header_len < 20 or n < offset + header_len:
        return None
    proto = data[offset + 9]
    src_ip = socket.inet_ntoa(data[offset + 12 : offset + 16])
    dst_ip = socket.inet_ntoa(data[offset + 16 : offset + 20])
    fragment_offset = ((data[offset + 6] & 0x1F) << 8) | data[offset + 7]
    transport = offset + header_len

    protocol, sport, dport = "OTHER", 0, 0
    syn = fin = ack = False
    if fragment_offset == 0:  # later fragments carry no transport header
        if proto == 6 and n >= transport + 14:
            protocol = "TCP"
            sport = (data[transport] << 8) | data[transport + 1]
            dport = (data[transport + 2] << 8) | data[transport + 3]
            flags = data[transport + 13]
            syn, fin, ack = bool(flags & 0x02), bool(flags & 0x01), bool(flags & 0x10)
        elif proto == 17 and n >= transport + 8:
            protocol = "UDP"
            sport = (data[transport] << 8) | data[transport + 1]
            dport = (data[transport + 2] << 8) | data[transport + 3]
        elif proto == 1:
            protocol = "ICMP"
    return PacketObservation(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=sport,
        dst_port=dport,
        protocol=protocol,
        length=n,
        syn_flag=syn,
        fin_flag=fin,
        ack_flag=ack,
    )
