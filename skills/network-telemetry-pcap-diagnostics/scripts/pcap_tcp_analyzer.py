#!/usr/bin/env python3
"""Classic libpcap (.pcap) TCP flow analyzer using Python stdlib only.

Parses classic libpcap files (microsecond or nanosecond timestamps, little- or
big-endian) over Ethernet (including 802.1Q/802.1ad VLAN tags), Linux cooked
capture (SLL/SLL2), or Raw IP (IPv4/IPv6). Summarizes bidirectional TCP flows
and flags retransmissions, out-of-order segments, zero-window advertisements,
RST terminations, ECN signaling, and advertised MSS / Window Scale values.

Requires Python 3.9+ and uses only the Python standard library.

Examples:
    python pcap_tcp_analyzer.py --demo
    python pcap_tcp_analyzer.py capture.pcap --top 20
    python pcap_tcp_analyzer.py capture.pcap --filter-port 443 --json
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import struct
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

# Classic libpcap magic numbers
PCAP_MAGIC_USEC_LE = b"\xd4\xc3\xb2\xa1"
PCAP_MAGIC_USEC_BE = b"\xa1\xb2\xc3\xd4"
PCAP_MAGIC_NSEC_LE = b"\x4d\x3c\xb2\xa1"
PCAP_MAGIC_NSEC_BE = b"\xa1\xb2\x3c\x4d"
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

# Link-layer header types (DLT_*)
DLT_EN10MB = 1
DLT_RAW = 101
DLT_LINUX_SLL = 113
DLT_LINUX_SLL2 = 276

# TCP flags
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20
TCP_ECE = 0x40
TCP_CWR = 0x80

# IPv6 extension headers to skip when searching for TCP (next header 6)
IPV6_EXT_HEADERS = {0, 43, 44, 60}


def seq_lt(a: int, b: int) -> bool:
    """Return True if 32-bit TCP sequence number a is before b (RFC 1982)."""
    return ((a - b) & 0xFFFFFFFF) > 0x7FFFFFFF


def seq_gt(a: int, b: int) -> bool:
    """Return True if 32-bit TCP sequence number a is after b (RFC 1982)."""
    return a != b and not seq_lt(a, b)


@dataclass
class TcpPacket:
    timestamp: float
    src_ip: str
    dst_ip: str
    ip_version: int
    src_port: int
    dst_port: int
    seq: int
    ack: int
    flags: int
    window: int
    payload_len: int
    mss: Optional[int] = None
    wscale: Optional[int] = None
    sack_permitted: bool = False
    has_sack: bool = False
    ecn_ce: bool = False


@dataclass
class DirectionStats:
    packets: int = 0
    payload_bytes: int = 0
    syn_count: int = 0
    fin_count: int = 0
    rst_count: int = 0
    mss: Optional[int] = None
    wscale: Optional[int] = None
    sack_permitted: bool = False
    sack_packets: int = 0
    zero_window_packets: int = 0
    retransmissions: int = 0
    out_of_order: int = 0
    ece_packets: int = 0
    cwr_packets: int = 0
    ecn_ce_packets: int = 0
    max_next_seq: Optional[int] = None
    last_new_seq_ts: Optional[float] = None
    seen_segments: Set[Tuple[int, int]] = field(default_factory=set)

    def to_dict(self) -> Dict[str, object]:
        return {
            "packets": self.packets,
            "payload_bytes": self.payload_bytes,
            "syn": self.syn_count,
            "fin": self.fin_count,
            "rst": self.rst_count,
            "mss": self.mss,
            "window_scale": self.wscale,
            "sack_permitted": self.sack_permitted,
            "sack_packets": self.sack_packets,
            "zero_window": self.zero_window_packets,
            "retransmissions": self.retransmissions,
            "out_of_order": self.out_of_order,
            "ece_packets": self.ece_packets,
            "cwr_packets": self.cwr_packets,
            "ecn_ce_packets": self.ecn_ce_packets,
        }


@dataclass
class TcpFlow:
    client_ip: str
    client_port: int
    server_ip: str
    server_port: int
    first_ts: float
    last_ts: float
    c2s: DirectionStats = field(default_factory=DirectionStats)
    s2c: DirectionStats = field(default_factory=DirectionStats)
    syn_ts: Optional[float] = None
    synack_ts: Optional[float] = None
    handshake_ack_ts: Optional[float] = None
    rst_timestamps: List[float] = field(default_factory=list)

    @property
    def flow_label(self) -> str:
        return f"{self.client_ip}:{self.client_port} <-> {self.server_ip}:{self.server_port}"

    @property
    def total_packets(self) -> int:
        return self.c2s.packets + self.s2c.packets

    @property
    def total_payload_bytes(self) -> int:
        return self.c2s.payload_bytes + self.s2c.payload_bytes

    @property
    def total_retransmissions(self) -> int:
        return self.c2s.retransmissions + self.s2c.retransmissions

    @property
    def total_zero_window(self) -> int:
        return self.c2s.zero_window_packets + self.s2c.zero_window_packets

    @property
    def total_rst(self) -> int:
        return self.c2s.rst_count + self.s2c.rst_count

    @property
    def syn_rtt_ms(self) -> Optional[float]:
        if self.syn_ts is not None and self.synack_ts is not None:
            delta = (self.synack_ts - self.syn_ts) * 1000.0
            if delta >= 0:
                return round(delta, 3)
        return None

    def flags_summary(self, low_mss_threshold: int = 1400) -> List[str]:
        issues: List[str] = []
        if self.total_retransmissions > 0:
            issues.append(f"RETRANSMIT({self.total_retransmissions})")
        if self.c2s.out_of_order + self.s2c.out_of_order > 0:
            issues.append(f"OUT_OF_ORDER({self.c2s.out_of_order + self.s2c.out_of_order})")
        if self.total_zero_window > 0:
            issues.append(f"ZERO_WINDOW({self.total_zero_window})")
        if self.total_rst > 0:
            issues.append(f"RST({self.total_rst})")
        for side, mss_val in (("c2s", self.c2s.mss), ("s2c", self.s2c.mss)):
            if mss_val is not None and mss_val < low_mss_threshold:
                issues.append(f"LOW_MSS_{side.upper()}({mss_val})")
        if self.c2s.syn_count > 0 and self.s2c.syn_count == 0:
            issues.append("NO_SYNACK")
        if (
            self.c2s.ece_packets
            + self.s2c.ece_packets
            + self.c2s.ecn_ce_packets
            + self.s2c.ecn_ce_packets
            > 0
        ):
            issues.append("ECN_CONGESTION")
        return issues

    def to_dict(self, low_mss_threshold: int = 1400) -> Dict[str, object]:
        return {
            "client": f"{self.client_ip}:{self.client_port}",
            "server": f"{self.server_ip}:{self.server_port}",
            "duration_sec": round(max(0.0, self.last_ts - self.first_ts), 6),
            "syn_rtt_ms": self.syn_rtt_ms,
            "total_packets": self.total_packets,
            "total_payload_bytes": self.total_payload_bytes,
            "flags": self.flags_summary(low_mss_threshold=low_mss_threshold),
            "c2s": self.c2s.to_dict(),
            "s2c": self.s2c.to_dict(),
        }


def parse_tcp_options(opt_bytes: bytes) -> Tuple[Optional[int], Optional[int], bool, bool]:
    """Parse TCP header options for MSS, Window Scale, SACK-Permitted, and SACK."""
    mss: Optional[int] = None
    wscale: Optional[int] = None
    sack_permitted = False
    has_sack = False
    idx = 0
    length = len(opt_bytes)
    while idx < length:
        kind = opt_bytes[idx]
        if kind == 0:  # End of Options List
            break
        if kind == 1:  # NOP
            idx += 1
            continue
        if idx + 1 >= length:
            break
        opt_len = opt_bytes[idx + 1]
        if opt_len < 2 or idx + opt_len > length:
            break
        if kind == 2 and opt_len == 4:
            mss = struct.unpack("!H", opt_bytes[idx + 2 : idx + 4])[0]
        elif kind == 3 and opt_len == 3:
            wscale = opt_bytes[idx + 2]
        elif kind == 4 and opt_len == 2:
            sack_permitted = True
        elif kind == 5 and opt_len >= 10:
            has_sack = True
        idx += opt_len
    return mss, wscale, sack_permitted, has_sack


def extract_ip_payload(frame: bytes, linktype: int) -> Optional[Tuple[int, bytes]]:
    """Strip link-layer header and return (ip_version, ip_packet_bytes)."""
    if linktype == DLT_EN10MB:
        if len(frame) < 14:
            return None
        ethertype = struct.unpack("!H", frame[12:14])[0]
        offset = 14
        # Strip 802.1Q / 802.1ad VLAN tags
        while ethertype in (0x8100, 0x88A8, 0x9100):
            if len(frame) < offset + 4:
                return None
            ethertype = struct.unpack("!H", frame[offset + 2 : offset + 4])[0]
            offset += 4
        if ethertype == 0x0800:
            return (4, frame[offset:])
        if ethertype == 0x86DD:
            return (6, frame[offset:])
        return None

    if linktype == DLT_RAW:
        if not frame:
            return None
        version = frame[0] >> 4
        if version in (4, 6):
            return (version, frame)
        return None

    if linktype == DLT_LINUX_SLL:
        if len(frame) < 16:
            return None
        proto = struct.unpack("!H", frame[14:16])[0]
        if proto == 0x0800:
            return (4, frame[16:])
        if proto == 0x86DD:
            return (6, frame[16:])
        return None

    if linktype == DLT_LINUX_SLL2:
        if len(frame) < 20:
            return None
        proto = struct.unpack("!H", frame[0:2])[0]
        if proto == 0x0800:
            return (4, frame[20:])
        if proto == 0x86DD:
            return (6, frame[20:])
        return None

    return None


def parse_tcp_from_frame(ts: float, frame: bytes, linktype: int) -> Optional[TcpPacket]:
    """Decode link-layer + IPv4/IPv6 + TCP into a TcpPacket, or None if non-TCP."""
    extracted = extract_ip_payload(frame, linktype)
    if extracted is None:
        return None
    ip_version, ip_data = extracted

    ecn_ce = False
    if ip_version == 4:
        if len(ip_data) < 20:
            return None
        ver_ihl, tos, total_len, _, _, _, proto, _, src_raw, dst_raw = struct.unpack(
            "!BBHHHBBH4s4s", ip_data[:20]
        )
        ihl = (ver_ihl & 0x0F) * 4
        if (ver_ihl >> 4) != 4 or ihl < 20 or len(ip_data) < ihl:
            return None
        if proto != 6:
            return None
        ecn_ce = (tos & 0x03) == 0x03
        # Guard against Ethernet trailer padding beyond IP total_len
        ip_end = min(len(ip_data), total_len) if total_len >= ihl else len(ip_data)
        tcp_data = ip_data[ihl:ip_end]
        src_ip = str(ipaddress.IPv4Address(src_raw))
        dst_ip = str(ipaddress.IPv4Address(dst_raw))
    else:
        if len(ip_data) < 40:
            return None
        vtc_fl, payload_len, next_hdr, _ = struct.unpack("!IHBB", ip_data[:8])
        if (vtc_fl >> 28) != 6:
            return None
        traffic_class = (vtc_fl >> 20) & 0xFF
        ecn_ce = (traffic_class & 0x03) == 0x03
        src_ip = str(ipaddress.IPv6Address(ip_data[8:24]))
        dst_ip = str(ipaddress.IPv6Address(ip_data[24:40]))
        offset = 40
        ip_end = min(len(ip_data), 40 + payload_len)
        while next_hdr in IPV6_EXT_HEADERS:
            if next_hdr == 44:  # Fragment header (fixed 8 bytes)
                if offset + 8 > ip_end:
                    return None
                next_hdr = ip_data[offset]
                offset += 8
            else:
                if offset + 2 > ip_end:
                    return None
                next_hdr = ip_data[offset]
                ext_len = (ip_data[offset + 1] + 1) * 8
                offset += ext_len
                if offset > ip_end:
                    return None
        if next_hdr != 6:
            return None
        tcp_data = ip_data[offset:ip_end]

    if len(tcp_data) < 20:
        return None

    src_port, dst_port, seq, ack, offset_flags, window, _, _ = struct.unpack(
        "!HHIIHHHH", tcp_data[:20]
    )
    data_offset = ((offset_flags >> 12) & 0x0F) * 4
    flags = offset_flags & 0xFF
    if data_offset < 20 or len(tcp_data) < data_offset:
        return None

    opt_bytes = tcp_data[20:data_offset]
    mss, wscale, sack_permitted, has_sack = parse_tcp_options(opt_bytes)
    payload_len = max(0, len(tcp_data) - data_offset)

    return TcpPacket(
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        ip_version=ip_version,
        src_port=src_port,
        dst_port=dst_port,
        seq=seq,
        ack=ack,
        flags=flags,
        window=window,
        payload_len=payload_len,
        mss=mss,
        wscale=wscale,
        sack_permitted=sack_permitted,
        has_sack=has_sack,
        ecn_ce=ecn_ce,
    )


def iter_pcap_packets(path: Path) -> Tuple[int, Iterable[Tuple[float, bytes]]]:
    """Validate classic libpcap global header and yield (timestamp, raw_frame)."""
    with path.open("rb") as fh:
        ghdr = fh.read(24)
    if len(ghdr) < 24:
        raise ValueError(f"{path}: file too short to be a valid pcap ({len(ghdr)} bytes)")

    magic = ghdr[:4]
    if magic == PCAPNG_MAGIC:
        raise ValueError(
            f"{path}: file is pcapng format, not classic libpcap. "
            "Convert first with: editcap -F pcap input.pcapng output.pcap"
        )
    if magic == PCAP_MAGIC_USEC_LE:
        endian, ts_div = "<", 1_000_000.0
    elif magic == PCAP_MAGIC_USEC_BE:
        endian, ts_div = ">", 1_000_000.0
    elif magic == PCAP_MAGIC_NSEC_LE:
        endian, ts_div = "<", 1_000_000_000.0
    elif magic == PCAP_MAGIC_NSEC_BE:
        endian, ts_div = ">", 1_000_000_000.0
    else:
        raise ValueError(f"{path}: unrecognized pcap magic {magic.hex()}")

    _, _, _, _, _, linktype = struct.unpack(f"{endian}HHiiii", ghdr[4:24])

    def _generator() -> Iterable[Tuple[float, bytes]]:
        with path.open("rb") as fh:
            fh.seek(24)
            pkt_hdr_fmt = f"{endian}IIII"
            while True:
                phdr = fh.read(16)
                if len(phdr) < 16:
                    break
                ts_sec, ts_sub, incl_len, _ = struct.unpack(pkt_hdr_fmt, phdr)
                data = fh.read(incl_len)
                if len(data) < incl_len:
                    break
                yield (ts_sec + ts_sub / ts_div, data)

    return linktype, _generator()


def update_direction(d: DirectionStats, pkt: TcpPacket) -> None:
    """Update per-direction TCP metrics and flag retransmissions/zero-window."""
    d.packets += 1
    d.payload_bytes += pkt.payload_len

    is_syn = bool(pkt.flags & TCP_SYN)
    is_fin = bool(pkt.flags & TCP_FIN)
    is_rst = bool(pkt.flags & TCP_RST)

    if is_syn:
        d.syn_count += 1
        if pkt.mss is not None and d.mss is None:
            d.mss = pkt.mss
        if pkt.wscale is not None and d.wscale is None:
            d.wscale = pkt.wscale
        if pkt.sack_permitted:
            d.sack_permitted = True
    if is_fin:
        d.fin_count += 1
    if is_rst:
        d.rst_count += 1
    if pkt.has_sack:
        d.sack_packets += 1
    if pkt.flags & TCP_ECE:
        d.ece_packets += 1
    if pkt.flags & TCP_CWR:
        d.cwr_packets += 1
    if pkt.ecn_ce:
        d.ecn_ce_packets += 1

    if pkt.window == 0 and not is_rst and not is_syn:
        d.zero_window_packets += 1

    # Effective TCP sequence space consumed by this segment
    seq_len = pkt.payload_len + (1 if is_syn else 0) + (1 if is_fin else 0)
    if seq_len == 0 or is_rst:
        return

    next_seq = (pkt.seq + seq_len) & 0xFFFFFFFF
    seg_key = (pkt.seq, seq_len)

    if d.max_next_seq is None:
        d.max_next_seq = next_seq
        d.last_new_seq_ts = pkt.timestamp
        d.seen_segments.add(seg_key)
        return

    # Ignore classic 1-byte TCP keepalive probes (seq == max_next_seq - 1)
    if (
        not is_syn
        and not is_fin
        and pkt.payload_len == 1
        and ((pkt.seq + 1) & 0xFFFFFFFF) == d.max_next_seq
    ):
        return

    if seg_key in d.seen_segments:
        d.retransmissions += 1
    elif seq_lt(pkt.seq, d.max_next_seq):
        # Segment starts before highest seen next_seq: retransmission or out-of-order
        elapsed = pkt.timestamp - (d.last_new_seq_ts or pkt.timestamp)
        if elapsed >= 0.003:
            d.retransmissions += 1
        else:
            d.out_of_order += 1
        d.seen_segments.add(seg_key)
        if seq_gt(next_seq, d.max_next_seq):
            d.max_next_seq = next_seq
    else:
        d.seen_segments.add(seg_key)
        if seq_gt(next_seq, d.max_next_seq):
            d.max_next_seq = next_seq
            d.last_new_seq_ts = pkt.timestamp


def analyze_pcap(
    path: Path,
    filter_ip: Optional[str] = None,
    filter_port: Optional[int] = None,
) -> Dict[str, object]:
    """Parse pcap and aggregate bidirectional TCP flow diagnostics."""
    linktype, packet_iter = iter_pcap_packets(path)
    flows: Dict[Tuple[Tuple[str, int], Tuple[str, int]], TcpFlow] = {}
    total_frames = 0
    tcp_frames = 0

    for ts, frame in packet_iter:
        total_frames += 1
        pkt = parse_tcp_from_frame(ts, frame, linktype)
        if pkt is None:
            continue
        if filter_ip and filter_ip not in (pkt.src_ip, pkt.dst_ip):
            continue
        if filter_port is not None and filter_port not in (pkt.src_port, pkt.dst_port):
            continue
        tcp_frames += 1

        ep_a = (pkt.src_ip, pkt.src_port)
        ep_b = (pkt.dst_ip, pkt.dst_port)
        key = (ep_a, ep_b) if ep_a <= ep_b else (ep_b, ep_a)

        flow = flows.get(key)
        if flow is None:
            flow = TcpFlow(
                client_ip=pkt.src_ip,
                client_port=pkt.src_port,
                server_ip=pkt.dst_ip,
                server_port=pkt.dst_port,
                first_ts=ts,
                last_ts=ts,
            )
            flows[key] = flow
        else:
            flow.last_ts = max(flow.last_ts, ts)

        is_c2s = pkt.src_ip == flow.client_ip and pkt.src_port == flow.client_port
        direction = flow.c2s if is_c2s else flow.s2c
        update_direction(direction, pkt)

        if is_c2s and (pkt.flags & TCP_SYN) and not (pkt.flags & TCP_ACK) and flow.syn_ts is None:
            flow.syn_ts = ts
        elif not is_c2s and (pkt.flags & TCP_SYN) and (pkt.flags & TCP_ACK) and flow.synack_ts is None:
            flow.synack_ts = ts
        elif (
            is_c2s
            and (pkt.flags & TCP_ACK)
            and not (pkt.flags & TCP_SYN)
            and flow.synack_ts is not None
            and flow.handshake_ack_ts is None
        ):
            flow.handshake_ack_ts = ts
        if pkt.flags & TCP_RST:
            flow.rst_timestamps.append(ts)

    return {
        "file": str(path),
        "linktype": linktype,
        "total_frames": total_frames,
        "tcp_frames": tcp_frames,
        "flows": list(flows.values()),
    }


def _build_eth_ipv4_tcp(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    window: int,
    payload: bytes = b"",
    options: bytes = b"",
) -> bytes:
    """Synthesize a minimal Ethernet II + IPv4 + TCP frame for --demo."""
    eth = bytes.fromhex("00112233445566778899aabb") + struct.pack("!H", 0x0800)
    # Pad TCP options to 4-byte boundary
    if len(options) % 4 != 0:
        options += b"\x00" * (4 - (len(options) % 4))
    data_offset = (20 + len(options)) // 4
    offset_flags = (data_offset << 12) | (flags & 0xFF)
    tcp_hdr = struct.pack(
        "!HHIIHHHH", src_port, dst_port, seq, ack, offset_flags, window, 0, 0
    ) + options
    tcp_seg = tcp_hdr + payload

    total_len = 20 + len(tcp_seg)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0x00,
        total_len,
        0x1234,
        0x4000,  # DF set
        64,
        6,  # TCP
        0,
        ipaddress.IPv4Address(src_ip).packed,
        ipaddress.IPv4Address(dst_ip).packed,
    )
    return eth + ip_hdr + tcp_seg


def write_demo_pcap(path: Path) -> None:
    """Write a synthetic classic libpcap with 3 illustrative enterprise TCP flows."""
    base_ts = 1765580000.0
    frames: List[Tuple[float, bytes]] = []

    def add(offset_s: float, raw: bytes) -> None:
        frames.append((base_ts + offset_s, raw))

    opt_mss_1460 = struct.pack("!BBH", 2, 4, 1460) + struct.pack("!BBB", 3, 3, 7) + b"\x04\x02"
    opt_mss_1360 = struct.pack("!BBH", 2, 4, 1360) + struct.pack("!BBB", 3, 3, 7) + b"\x04\x02"
    opt_sack_block = struct.pack("!BBII", 5, 10, 2001, 3001)

    # Flow 1: Healthy HTTPS flow (192.0.2.10:51420 -> 198.51.100.20:443)
    add(0.000, _build_eth_ipv4_tcp("192.0.2.10", "198.51.100.20", 51420, 443, 1000, 0, TCP_SYN, 65535, options=opt_mss_1460))
    add(0.012, _build_eth_ipv4_tcp("198.51.100.20", "192.0.2.10", 443, 51420, 5000, 1001, TCP_SYN | TCP_ACK, 65535, options=opt_mss_1460))
    add(0.013, _build_eth_ipv4_tcp("192.0.2.10", "198.51.100.20", 51420, 443, 1001, 5001, TCP_ACK, 512))
    add(0.015, _build_eth_ipv4_tcp("192.0.2.10", "198.51.100.20", 51420, 443, 1001, 5001, TCP_PSH | TCP_ACK, 512, payload=b"A" * 512))
    add(0.028, _build_eth_ipv4_tcp("198.51.100.20", "192.0.2.10", 443, 51420, 5001, 1513, TCP_PSH | TCP_ACK, 512, payload=b"B" * 1200))
    add(0.030, _build_eth_ipv4_tcp("192.0.2.10", "198.51.100.20", 51420, 443, 1513, 6201, TCP_FIN | TCP_ACK, 512))
    add(0.042, _build_eth_ipv4_tcp("198.51.100.20", "192.0.2.10", 443, 51420, 6201, 1514, TCP_FIN | TCP_ACK, 512))

    # Flow 2: Degraded WAN/tunnel flow (low MSS 1360, retransmissions, SACK, Zero Window)
    add(0.100, _build_eth_ipv4_tcp("192.0.2.10", "198.51.100.20", 51421, 8443, 1000, 0, TCP_SYN, 65535, options=opt_mss_1360))
    add(0.145, _build_eth_ipv4_tcp("198.51.100.20", "192.0.2.10", 8443, 51421, 9000, 1001, TCP_SYN | TCP_ACK, 65535, options=opt_mss_1360))
    add(0.146, _build_eth_ipv4_tcp("192.0.2.10", "198.51.100.20", 51421, 8443, 1001, 9001, TCP_ACK, 512))
    add(0.150, _build_eth_ipv4_tcp("192.0.2.10", "198.51.100.20", 51421, 8443, 1001, 9001, TCP_PSH | TCP_ACK, 512, payload=b"X" * 1000))
    add(0.152, _build_eth_ipv4_tcp("192.0.2.10", "198.51.100.20", 51421, 8443, 2001, 9001, TCP_PSH | TCP_ACK, 512, payload=b"Y" * 1000))
    # Receiver SACKs 2001..3001, indicating 1001..2001 lost
    add(0.198, _build_eth_ipv4_tcp("198.51.100.20", "192.0.2.10", 8443, 51421, 9001, 1001, TCP_ACK, 512, options=opt_sack_block))
    # Sender retransmits 1001..2001 twice
    add(0.240, _build_eth_ipv4_tcp("192.0.2.10", "198.51.100.20", 51421, 8443, 1001, 9001, TCP_PSH | TCP_ACK, 512, payload=b"X" * 1000))
    add(0.440, _build_eth_ipv4_tcp("192.0.2.10", "198.51.100.20", 51421, 8443, 1001, 9001, TCP_PSH | TCP_ACK, 512, payload=b"X" * 1000))
    # Receiver advertises Zero Window (application backpressure)
    add(0.490, _build_eth_ipv4_tcp("198.51.100.20", "192.0.2.10", 8443, 51421, 9001, 3001, TCP_ACK, 0))
    add(0.690, _build_eth_ipv4_tcp("198.51.100.20", "192.0.2.10", 8443, 51421, 9001, 3001, TCP_ACK, 0))

    # Flow 3: Abrupt RST termination (192.0.2.10:51422 -> 203.0.113.30:5432)
    add(0.200, _build_eth_ipv4_tcp("192.0.2.10", "203.0.113.30", 51422, 5432, 3000, 0, TCP_SYN, 65535, options=opt_mss_1460))
    add(0.205, _build_eth_ipv4_tcp("203.0.113.30", "192.0.2.10", 5432, 51422, 7000, 3001, TCP_SYN | TCP_ACK, 65535, options=opt_mss_1460))
    add(0.206, _build_eth_ipv4_tcp("192.0.2.10", "203.0.113.30", 51422, 5432, 3001, 7001, TCP_ACK, 512))
    add(0.210, _build_eth_ipv4_tcp("192.0.2.10", "203.0.113.30", 51422, 5432, 3001, 7001, TCP_PSH | TCP_ACK, 512, payload=b"SELECT 1;"))
    add(0.214, _build_eth_ipv4_tcp("203.0.113.30", "192.0.2.10", 5432, 51422, 7001, 3010, TCP_RST | TCP_ACK, 0))

    # Write classic libpcap (little-endian, microsecond, DLT_EN10MB)
    with path.open("wb") as fh:
        fh.write(PCAP_MAGIC_USEC_LE)
        fh.write(struct.pack("<HHiiii", 2, 4, 0, 0, 65535, DLT_EN10MB))
        for ts, raw in frames:
            ts_sec = int(ts)
            ts_usec = int(round((ts - ts_sec) * 1_000_000))
            fh.write(struct.pack("<IIII", ts_sec, ts_usec, len(raw), len(raw)))
            fh.write(raw)


def render_text_report(
    result: Dict[str, object],
    top_n: int,
    low_mss_threshold: int,
) -> str:
    """Format a concise human-readable diagnostic summary."""
    flows: List[TcpFlow] = result["flows"]  # type: ignore[assignment]
    # Sort anomalous flows first, then by packet count descending
    flows_sorted = sorted(
        flows,
        key=lambda f: (
            len(f.flags_summary(low_mss_threshold)) == 0,
            -f.total_retransmissions,
            -f.total_zero_window,
            -f.total_rst,
            -f.total_packets,
        ),
    )

    total_retrans = sum(f.total_retransmissions for f in flows)
    total_zw = sum(f.total_zero_window for f in flows)
    total_rst = sum(f.total_rst for f in flows)
    anomalous_flows = sum(1 for f in flows if f.flags_summary(low_mss_threshold))

    lines: List[str] = [
        f"PCAP File      : {result['file']}",
        f"Link Type      : DLT={result['linktype']}",
        f"Frames Parsed  : {result['total_frames']} total | {result['tcp_frames']} TCP",
        f"TCP Flows      : {len(flows)} total | {anomalous_flows} flagged",
        f"Global Counters: retrans={total_retrans}, zero_window={total_zw}, rst={total_rst}",
        "-" * 96,
    ]

    for idx, flow in enumerate(flows_sorted[:top_n], start=1):
        issues = flow.flags_summary(low_mss_threshold)
        status = ", ".join(issues) if issues else "OK"
        rtt_str = f"{flow.syn_rtt_ms:.2f}ms" if flow.syn_rtt_ms is not None else "n/a"
        mss_str = f"{flow.c2s.mss or '-'}/{flow.s2c.mss or '-'}"
        ws_str = f"{flow.c2s.wscale if flow.c2s.wscale is not None else '-'}/{flow.s2c.wscale if flow.s2c.wscale is not None else '-'}"
        lines.append(
            f"[{idx}] {flow.flow_label} | pkts={flow.total_packets} "
            f"bytes={flow.total_payload_bytes} | syn_rtt={rtt_str} | "
            f"mss(c/s)={mss_str} | wscale={ws_str}"
        )
        lines.append(
            f"    retrans(c/s)={flow.c2s.retransmissions}/{flow.s2c.retransmissions} | "
            f"zero_win(c/s)={flow.c2s.zero_window_packets}/{flow.s2c.zero_window_packets} | "
            f"rst(c/s)={flow.c2s.rst_count}/{flow.s2c.rst_count} | "
            f"sack_pkts(c/s)={flow.c2s.sack_packets}/{flow.s2c.sack_packets} | "
            f"flags=[{status}]"
        )

    if len(flows_sorted) > top_n:
        lines.append(f"... ({len(flows_sorted) - top_n} additional flows omitted; use --top to expand)")
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Analyze classic libpcap (.pcap) files for TCP flow health: "
            "retransmissions, zero-window stalls, RSTs, MSS, Window Scale, and SYN RTT."
        )
    )
    parser.add_argument(
        "pcap",
        nargs="?",
        help="Path to a classic libpcap (.pcap) file. Omit when using --demo.",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Synthesize a sample classic libpcap in a temp directory and analyze it.",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=25,
        help="Maximum number of flows to print in text output (default: 25).",
    )
    parser.add_argument(
        "--low-mss",
        type=int,
        default=1400,
        help="Flag advertised MSS below this byte threshold (default: 1400).",
    )
    parser.add_argument(
        "--filter-ip",
        help="Only include TCP packets matching this source or destination IP.",
    )
    parser.add_argument(
        "--filter-port",
        type=int,
        help="Only include TCP packets matching this source or destination TCP port.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if not args.demo and not args.pcap:
        parser.error("Provide a .pcap path or pass --demo.")

    if args.demo:
        with tempfile.TemporaryDirectory(prefix="pcap_tcp_demo_") as tmpdir:
            demo_path = Path(tmpdir) / "demo_capture.pcap"
            write_demo_pcap(demo_path)
            result = analyze_pcap(
                demo_path,
                filter_ip=args.filter_ip,
                filter_port=args.filter_port,
            )
            return _emit_output(result, args)

    pcap_path = Path(args.pcap)
    if not pcap_path.is_file():
        print(f"Error: file not found: {pcap_path}", file=sys.stderr)
        return 2

    try:
        result = analyze_pcap(
            pcap_path,
            filter_ip=args.filter_ip,
            filter_port=args.filter_port,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return _emit_output(result, args)


def _emit_output(result: Dict[str, object], args: argparse.Namespace) -> int:
    flows: List[TcpFlow] = result["flows"]  # type: ignore[assignment]
    if args.json:
        payload = {
            "file": result["file"],
            "linktype": result["linktype"],
            "total_frames": result["total_frames"],
            "tcp_frames": result["tcp_frames"],
            "flow_count": len(flows),
            "flows": [f.to_dict(low_mss_threshold=args.low_mss) for f in flows],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(render_text_report(result, top_n=args.top, low_mss_threshold=args.low_mss))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
