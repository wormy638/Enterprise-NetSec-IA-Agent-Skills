#!/usr/bin/env python3
"""Multi-vendor NOS pre/post operational state snapshot differ.

Parses captured `show` outputs (interface status, BGP summary, and route-table
summary) from Cisco IOS-XE, Cisco NX-OS, Cisco IOS-XR, Juniper Junos, and
Arista EOS, then diffs pre-change vs. post-change state and highlights
regressions.

Requires Python 3.9+ (standard library only; no external dependencies).

Examples:
    python scripts/nos_snapshot_diff.py --demo
    python scripts/nos_snapshot_diff.py --vendor iosxe --pre pre.txt --post post.txt
    python scripts/nos_snapshot_diff.py --vendor junos --pre pre.txt --post post.txt --json
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple


SUPPORTED_VENDORS = ("auto", "iosxe", "nxos", "iosxr", "junos", "eos")

IP_RE = r"(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+:[0-9a-fA-F:]*"


@dataclasses.dataclass
class InterfaceState:
    name: str
    admin: str
    protocol: str

    @property
    def is_up(self) -> bool:
        return self.admin == "up" and self.protocol == "up"

    @property
    def summary(self) -> str:
        return f"{self.admin}/{self.protocol}"


@dataclasses.dataclass
class BgpPeerState:
    neighbor: str
    asn: str
    established: bool
    state_label: str
    pfx_rcd: Optional[int] = None
    pfx_acc: Optional[int] = None
    flaps: Optional[int] = None


@dataclasses.dataclass
class RouteSummary:
    total_routes: Optional[int] = None
    hidden_routes: Optional[int] = None
    by_source: Dict[str, int] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class Snapshot:
    vendor: str
    interfaces: Dict[str, InterfaceState] = dataclasses.field(default_factory=dict)
    bgp_peers: Dict[str, BgpPeerState] = dataclasses.field(default_factory=dict)
    routes: RouteSummary = dataclasses.field(default_factory=RouteSummary)


@dataclasses.dataclass
class Finding:
    severity: str  # "REGRESSION", "WARNING", "INFO"
    category: str  # "interface", "bgp", "routes"
    subject: str
    detail: str


def detect_vendor(text: str) -> str:
    """Heuristically identify the NOS platform from captured show output."""
    if re.search(r"Interface\s+Admin\s+Link\s+Proto", text) or re.search(
        r"State\|#Active/Received/Accepted/Damped", text
    ):
        return "junos"
    if re.search(r"BGP summary information for VRF", text) or re.search(
        r"Operating routing protocol model:", text
    ):
        return "eos"
    if re.search(r"Interface\s+IP-Address\s+Status\s+Protocol\s+Vrf-Name", text):
        return "iosxr"
    if re.search(r"Total number of routes:", text) or re.search(
        r"Ethernet\s+VLAN\s+Type\s+Mode\s+Status", text
    ):
        return "nxos"
    return "iosxe"


def _normalize_status(raw: str) -> str:
    val = raw.strip().lower()
    if "admin" in val or val in ("shutdown", "disabled"):
        return "admin-down"
    if val in ("up", "connected"):
        return "up"
    return "down"


def parse_interfaces(text: str, vendor: str) -> Dict[str, InterfaceState]:
    """Parse interface status rows for the specified vendor."""
    interfaces: Dict[str, InterfaceState] = {}
    lines = text.splitlines()

    if vendor == "junos":
        # Format: xe-0/0/0   up   up   [inet  192.0.2.1/30 ...]
        pat = re.compile(
            r"^(?P<name>[a-zA-Z][a-zA-Z0-9\-/\.]+)\s+(?P<admin>up|down)\s+(?P<link>up|down)(?:\s|$)"
        )
        for line in lines:
            m = pat.match(line.strip())
            if m and m.group("name").lower() not in ("interface",):
                name = m.group("name")
                interfaces[name] = InterfaceState(
                    name=name,
                    admin=_normalize_status(m.group("admin")),
                    protocol=_normalize_status(m.group("link")),
                )
        return interfaces

    if vendor == "iosxr":
        # Format: GigabitEthernet0/0/0/1  198.51.100.1  Up  Up  default
        pat = re.compile(
            r"^(?P<name>\S+)\s+(?P<ip>\S+)\s+(?P<status>Up|Down|Shutdown)\s+(?P<proto>Up|Down)\s+\S+"
        )
        for line in lines:
            m = pat.match(line.strip())
            if m:
                name = m.group("name")
                interfaces[name] = InterfaceState(
                    name=name,
                    admin=_normalize_status(m.group("status")),
                    protocol=_normalize_status(m.group("proto")),
                )
        return interfaces

    if vendor == "eos":
        # Format: Ethernet1  198.51.100.1/30  up  up  1500
        pat = re.compile(
            r"^(?P<name>[A-Za-z][A-Za-z0-9/\.\-]+)\s+\S+\s+"
            r"(?P<status>up|down|admin down|administratively down)\s+(?P<proto>up|down)\b",
            re.IGNORECASE,
        )
        for line in lines:
            m = pat.match(line.strip())
            if m and m.group("name").lower() != "interface":
                name = m.group("name")
                interfaces[name] = InterfaceState(
                    name=name,
                    admin=_normalize_status(m.group("status")),
                    protocol=_normalize_status(m.group("proto")),
                )
        return interfaces

    if vendor == "nxos":
        # Supports both `show interface brief` (Eth1/1 -- eth routed up ...) and `show ip interface brief`
        pat_ip = re.compile(
            r"^(?P<name>[A-Za-z][A-Za-z0-9/\.\-]+)\s+\S+\s+protocol-(?P<proto>up|down)/link-(?P<link>up|down)/admin-(?P<admin>up|down)",
            re.IGNORECASE,
        )
        pat_eth = re.compile(
            r"^(?P<name>(?:Eth|Po|Vlan|Lo|mgmt)[A-Za-z0-9/\.\-]+)\s+\S+\s+\S+\s+\S+\s+(?P<status>up|down|admin-down)\b",
            re.IGNORECASE,
        )
        for line in lines:
            s = line.strip()
            m_ip = pat_ip.match(s)
            if m_ip:
                name = m_ip.group("name")
                interfaces[name] = InterfaceState(
                    name=name,
                    admin=_normalize_status(m_ip.group("admin")),
                    protocol=_normalize_status(m_ip.group("proto")),
                )
                continue
            m_eth = pat_eth.match(s)
            if m_eth:
                name = m_eth.group("name")
                st = _normalize_status(m_eth.group("status"))
                interfaces[name] = InterfaceState(name=name, admin=st, protocol=st)
        return interfaces

    # Default: Cisco IOS-XE `show ip interface brief`
    pat_iosxe = re.compile(
        r"^(?P<name>[A-Za-z][A-Za-z0-9/\.\-]+)\s+\S+\s+(?:YES|NO)\s+\S+\s+"
        r"(?P<status>administratively down|up|down)\s+(?P<proto>up|down)\s*$",
        re.IGNORECASE,
    )
    for line in lines:
        m = pat_iosxe.match(line.strip())
        if m:
            name = m.group("name")
            interfaces[name] = InterfaceState(
                name=name,
                admin=_normalize_status(m.group("status")),
                protocol=_normalize_status(m.group("proto")),
            )
    return interfaces


def parse_bgp_summary(text: str, vendor: str) -> Dict[str, BgpPeerState]:
    """Parse BGP summary neighbor rows for the specified vendor."""
    peers: Dict[str, BgpPeerState] = {}
    lines = text.splitlines()

    if vendor == "junos":
        # Peer  AS  InPkt  OutPkt  OutQ  Flaps  Last Up/Dwn  State|#Active/Received/Accepted/Damped
        peer_pat = re.compile(
            rf"^(?P<peer>{IP_RE})\s+(?P<asn>\d+)\s+\d+\s+\d+\s+\d+\s+(?P<flaps>\d+)\s+"
            r"(?P<updown>(?:\d+[wdh]\s+)?\d+:\d+:\d+|\d+w\d+d\s+\d+:\d+:\d+)\s+(?P<state>.+?)\s*$"
        )
        table_pat = re.compile(
            r"^\s+\S+:\s+(?P<act>\d+)/(?P<rcd>\d+)/(?P<acc>\d+)/(?P<damp>\d+)"
        )
        last_peer: Optional[str] = None
        for line in lines:
            m = peer_pat.match(line.strip())
            if m:
                ip = m.group("peer")
                asn = m.group("asn")
                flaps = int(m.group("flaps"))
                state_raw = m.group("state").strip()
                slash_m = re.match(r"^(\d+)/(\d+)/(\d+)/(\d+)$", state_raw)
                if slash_m:
                    peers[ip] = BgpPeerState(
                        neighbor=ip,
                        asn=asn,
                        established=True,
                        state_label="Establ",
                        pfx_rcd=int(slash_m.group(2)),
                        pfx_acc=int(slash_m.group(3)),
                        flaps=flaps,
                    )
                elif state_raw.lower().startswith("estab"):
                    peers[ip] = BgpPeerState(
                        neighbor=ip,
                        asn=asn,
                        established=True,
                        state_label="Establ",
                        pfx_rcd=0,
                        pfx_acc=0,
                        flaps=flaps,
                    )
                else:
                    peers[ip] = BgpPeerState(
                        neighbor=ip,
                        asn=asn,
                        established=False,
                        state_label=state_raw,
                        pfx_rcd=None,
                        pfx_acc=None,
                        flaps=flaps,
                    )
                last_peer = ip
                continue

            if last_peer and last_peer in peers:
                tm = table_pat.match(line)
                if tm:
                    peers[last_peer].pfx_rcd = (peers[last_peer].pfx_rcd or 0) + int(
                        tm.group("rcd")
                    )
                    peers[last_peer].pfx_acc = (peers[last_peer].pfx_acc or 0) + int(
                        tm.group("acc")
                    )
        return peers

    if vendor == "eos":
        # Neighbor  V  AS  MsgRcvd  MsgSent  InQ  OutQ  Up/Down  State  [PfxRcd  PfxAcc]
        pat_eos = re.compile(
            rf"^(?P<peer>{IP_RE})\s+4\s+(?P<asn>\d+)\s+\d+\s+\d+\s+\d+\s+\d+\s+\S+\s+"
            r"(?P<state>Estab|Active|Idle|Connect|OpenSent|OpenConfirm)\b"
            r"(?:\s+(?P<rcd>\d+)(?:\s+(?P<acc>\d+))?)?",
            re.IGNORECASE,
        )
        for line in lines:
            m = pat_eos.match(line.strip())
            if m:
                ip = m.group("peer")
                state = m.group("state")
                estab = state.lower().startswith("estab")
                peers[ip] = BgpPeerState(
                    neighbor=ip,
                    asn=m.group("asn"),
                    established=estab,
                    state_label=state,
                    pfx_rcd=int(m.group("rcd")) if m.group("rcd") is not None else None,
                    pfx_acc=int(m.group("acc")) if m.group("acc") is not None else None,
                )
        return peers

    # Cisco IOS-XE, NX-OS, IOS-XR:
    # Neighbor  V  AS  MsgRcvd  MsgSent  TblVer  InQ  OutQ  Up/Down  State/PfxRcd
    pat_cisco = re.compile(
        rf"^(?P<peer>{IP_RE})\s+4\s+(?P<asn>\d+)\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+\S+\s+(?P<state>.+?)\s*$"
    )
    for line in lines:
        m = pat_cisco.match(line.strip())
        if m:
            ip = m.group("peer")
            state_raw = m.group("state").strip()
            if state_raw.isdigit():
                peers[ip] = BgpPeerState(
                    neighbor=ip,
                    asn=m.group("asn"),
                    established=True,
                    state_label="Established",
                    pfx_rcd=int(state_raw),
                )
            else:
                peers[ip] = BgpPeerState(
                    neighbor=ip,
                    asn=m.group("asn"),
                    established=False,
                    state_label=state_raw,
                )
    return peers


def parse_route_summary(text: str, vendor: str) -> RouteSummary:
    """Parse total and per-protocol route counts for the specified vendor."""
    summary = RouteSummary()
    lines = text.splitlines()

    if vendor == "junos":
        # inet.0: 362 destinations, 362 routes (362 active, 0 holddown, 0 hidden)
        tbl_pat = re.compile(
            r"^\S+:\s+\d+\s+destinations,\s+(?P<routes>\d+)\s+routes\s+"
            r"\((?P<active>\d+)\s+active,\s+\d+\s+holddown,\s+(?P<hidden>\d+)\s+hidden\)"
        )
        proto_pat = re.compile(r"^\s+(?P<proto>[A-Za-z0-9\-]+):\s+(?P<routes>\d+)\s+routes")
        total = 0
        hidden = 0
        found_tbl = False
        for line in lines:
            tm = tbl_pat.match(line.strip())
            if tm:
                found_tbl = True
                total += int(tm.group("active"))
                hidden += int(tm.group("hidden"))
                continue
            pm = proto_pat.match(line)
            if pm:
                proto = pm.group("proto").lower()
                summary.by_source[proto] = summary.by_source.get(proto, 0) + int(
                    pm.group("routes")
                )
        if found_tbl:
            summary.total_routes = total
            summary.hidden_routes = hidden
        return summary

    if vendor == "eos":
        tot_pat = re.compile(r"^Total\s+Routes\s+(?P<total>\d+)\s*$", re.IGNORECASE)
        src_pat = re.compile(
            r"^(?P<src>connected|static|bgp|ospf|isis|rip|attached)\s+(?P<count>\d+)\s*$",
            re.IGNORECASE,
        )
        for line in lines:
            s = line.strip()
            tm = tot_pat.match(s)
            if tm:
                summary.total_routes = int(tm.group("total"))
                continue
            sm = src_pat.match(s)
            if sm:
                summary.by_source[sm.group("src").lower()] = int(sm.group("count"))
        return summary

    if vendor == "nxos":
        tot_pat = re.compile(r"^Total number of routes:\s*(?P<total>\d+)", re.IGNORECASE)
        for line in lines:
            tm = tot_pat.match(line.strip())
            if tm:
                summary.total_routes = int(tm.group("total"))
        return summary

    if vendor == "iosxr":
        tot_pat = re.compile(r"^Total\s+(?P<routes>\d+)\s+\d+\s+\d+")
        for line in lines:
            tm = tot_pat.match(line.strip())
            if tm:
                summary.total_routes = int(tm.group("routes"))
        return summary

    # Default: Cisco IOS-XE `show ip route summary`
    # Route Source    Networks    Subnets     Replicates  Overhead    Memory (bytes)
    tot_pat = re.compile(r"^Total\s+(?P<nets>\d+)\s+(?P<subs>\d+)\s+\d+")
    src_pat = re.compile(
        r"^(?P<src>connected|static|bgp\s+\d+|ospf\s+\d+|eigrp\s+\d+|isis)\s+(?P<nets>\d+)\s+(?P<subs>\d+)\s+\d+",
        re.IGNORECASE,
    )
    for line in lines:
        s = line.strip()
        tm = tot_pat.match(s)
        if tm:
            summary.total_routes = int(tm.group("nets")) + int(tm.group("subs"))
            continue
        sm = src_pat.match(s)
        if sm:
            summary.by_source[sm.group("src").lower()] = int(sm.group("nets")) + int(
                sm.group("subs")
            )
    return summary


def parse_snapshot(text: str, vendor: str) -> Snapshot:
    resolved_vendor = detect_vendor(text) if vendor == "auto" else vendor
    return Snapshot(
        vendor=resolved_vendor,
        interfaces=parse_interfaces(text, resolved_vendor),
        bgp_peers=parse_bgp_summary(text, resolved_vendor),
        routes=parse_route_summary(text, resolved_vendor),
    )


def diff_snapshots(
    pre: Snapshot,
    post: Snapshot,
    prefix_drop_pct: float = 5.0,
    route_drop_pct: float = 5.0,
) -> List[Finding]:
    """Compare pre and post snapshots and return structured findings."""
    findings: List[Finding] = []

    # 1. Interface comparison
    for name, pre_if in sorted(pre.interfaces.items()):
        post_if = post.interfaces.get(name)
        if post_if is None:
            if pre_if.is_up:
                findings.append(
                    Finding(
                        "REGRESSION",
                        "interface",
                        name,
                        f"Interface missing in post-check (was {pre_if.summary})",
                    )
                )
            else:
                findings.append(
                    Finding(
                        "INFO",
                        "interface",
                        name,
                        f"Down interface removed in post-check (was {pre_if.summary})",
                    )
                )
        elif pre_if.is_up and not post_if.is_up:
            findings.append(
                Finding(
                    "REGRESSION",
                    "interface",
                    name,
                    f"State degraded: {pre_if.summary} -> {post_if.summary}",
                )
            )
        elif not pre_if.is_up and post_if.is_up:
            findings.append(
                Finding(
                    "INFO",
                    "interface",
                    name,
                    f"State recovered: {pre_if.summary} -> {post_if.summary}",
                )
            )

    for name, post_if in sorted(post.interfaces.items()):
        if name not in pre.interfaces:
            sev = "INFO" if post_if.is_up else "WARNING"
            findings.append(
                Finding(sev, "interface", name, f"New interface in post-check ({post_if.summary})")
            )

    # 2. BGP peer comparison
    for ip, pre_p in sorted(pre.bgp_peers.items()):
        post_p = post.bgp_peers.get(ip)
        if post_p is None:
            sev = "REGRESSION" if pre_p.established else "INFO"
            findings.append(
                Finding(
                    sev,
                    "bgp",
                    f"{ip} (AS {pre_p.asn})",
                    f"Peer missing in post-check (was {pre_p.state_label}, PfxRcd={pre_p.pfx_rcd})",
                )
            )
            continue

        if pre_p.established and not post_p.established:
            findings.append(
                Finding(
                    "REGRESSION",
                    "bgp",
                    f"{ip} (AS {pre_p.asn})",
                    f"Session dropped: {pre_p.state_label} (PfxRcd={pre_p.pfx_rcd}) -> {post_p.state_label}",
                )
            )
            continue

        if not pre_p.established and post_p.established:
            findings.append(
                Finding(
                    "INFO",
                    "bgp",
                    f"{ip} (AS {pre_p.asn})",
                    f"Session established: {pre_p.state_label} -> {post_p.state_label} (PfxRcd={post_p.pfx_rcd})",
                )
            )
            continue

        # Both established: check prefix drops (received and accepted) and flap count
        if (
            pre_p.pfx_rcd is not None
            and post_p.pfx_rcd is not None
            and pre_p.pfx_rcd > 0
            and post_p.pfx_rcd < pre_p.pfx_rcd
        ):
            drop_pct = ((pre_p.pfx_rcd - post_p.pfx_rcd) / pre_p.pfx_rcd) * 100.0
            if drop_pct >= prefix_drop_pct or post_p.pfx_rcd == 0:
                findings.append(
                    Finding(
                        "REGRESSION",
                        "bgp",
                        f"{ip} (AS {pre_p.asn})",
                        f"PfxRcd dropped {pre_p.pfx_rcd} -> {post_p.pfx_rcd} (-{drop_pct:.1f}%)",
                    )
                )

        if (
            pre_p.pfx_acc is not None
            and post_p.pfx_acc is not None
            and pre_p.pfx_acc > 0
            and post_p.pfx_acc < pre_p.pfx_acc
        ):
            drop_pct = ((pre_p.pfx_acc - post_p.pfx_acc) / pre_p.pfx_acc) * 100.0
            if drop_pct >= prefix_drop_pct or post_p.pfx_acc == 0:
                findings.append(
                    Finding(
                        "REGRESSION",
                        "bgp",
                        f"{ip} (AS {pre_p.asn})",
                        f"PfxAcc dropped {pre_p.pfx_acc} -> {post_p.pfx_acc} (-{drop_pct:.1f}%)",
                    )
                )

        if (
            pre_p.flaps is not None
            and post_p.flaps is not None
            and post_p.flaps > pre_p.flaps
        ):
            findings.append(
                Finding(
                    "WARNING",
                    "bgp",
                    f"{ip} (AS {pre_p.asn})",
                    f"Flap counter incremented: {pre_p.flaps} -> {post_p.flaps}",
                )
            )

    for ip, post_p in sorted(post.bgp_peers.items()):
        if ip not in pre.bgp_peers:
            sev = "INFO" if post_p.established else "WARNING"
            findings.append(
                Finding(
                    sev,
                    "bgp",
                    f"{ip} (AS {post_p.asn})",
                    f"New peer in post-check ({post_p.state_label}, PfxRcd={post_p.pfx_rcd})",
                )
            )

    # 3. Route summary comparison
    if pre.routes.total_routes is not None and post.routes.total_routes is not None:
        pre_tot = pre.routes.total_routes
        post_tot = post.routes.total_routes
        if pre_tot > 0 and post_tot < pre_tot:
            drop_pct = ((pre_tot - post_tot) / pre_tot) * 100.0
            sev = "REGRESSION" if drop_pct >= route_drop_pct else "INFO"
            findings.append(
                Finding(
                    sev,
                    "routes",
                    "total",
                    f"Total routes changed {pre_tot} -> {post_tot} (-{drop_pct:.1f}%)",
                )
            )
        elif post_tot > pre_tot:
            gain_pct = ((post_tot - pre_tot) / pre_tot * 100.0) if pre_tot > 0 else 100.0
            findings.append(
                Finding(
                    "INFO",
                    "routes",
                    "total",
                    f"Total routes increased {pre_tot} -> {post_tot} (+{gain_pct:.1f}%)",
                )
            )

    if (
        pre.routes.hidden_routes is not None
        and post.routes.hidden_routes is not None
        and post.routes.hidden_routes > pre.routes.hidden_routes
    ):
        findings.append(
            Finding(
                "REGRESSION",
                "routes",
                "hidden",
                f"Hidden routes increased {pre.routes.hidden_routes} -> {post.routes.hidden_routes}",
            )
        )

    return findings


def render_report(
    label: str, pre: Snapshot, post: Snapshot, findings: List[Finding]
) -> Tuple[str, int]:
    """Render a human-readable diff report and return (text, regression_count)."""
    regressions = [f for f in findings if f.severity == "REGRESSION"]
    warnings = [f for f in findings if f.severity == "WARNING"]
    infos = [f for f in findings if f.severity == "INFO"]

    status = "FAIL (REGRESSIONS DETECTED)" if regressions else "PASS (NO REGRESSIONS)"
    lines = [
        f"=== NOS Snapshot Diff: {label} [{pre.vendor.upper()}] ===",
        f"Result     : {status}",
        f"Interfaces : pre={len(pre.interfaces)} (up={sum(1 for i in pre.interfaces.values() if i.is_up)}) "
        f"| post={len(post.interfaces)} (up={sum(1 for i in post.interfaces.values() if i.is_up)})",
        f"BGP Peers  : pre={len(pre.bgp_peers)} (estab={sum(1 for p in pre.bgp_peers.values() if p.established)}) "
        f"| post={len(post.bgp_peers)} (estab={sum(1 for p in post.bgp_peers.values() if p.established)})",
        f"Routes     : pre={pre.routes.total_routes} | post={post.routes.total_routes}",
    ]

    if not findings:
        lines.append("Findings   : None (identical operational state)")
    else:
        lines.append(
            f"Findings   : {len(regressions)} regression(s), {len(warnings)} warning(s), {len(infos)} info"
        )
        for f in findings:
            lines.append(f"  [{f.severity:10s}] ({f.category:9s}) {f.subject}: {f.detail}")

    return "\n".join(lines), len(regressions)


def run_demo(prefix_drop_pct: float, route_drop_pct: float, as_json: bool) -> int:
    """Exercise the differ against bundled multi-vendor sample captures."""
    samples_dir = Path(__file__).resolve().parent / "samples"
    cases = [
        ("Cisco IOS-XE (Link & BGP Peer Regression)", "iosxe", "iosxe_pre.txt", "iosxe_post.txt"),
        ("Juniper Junos (Clean Peer Addition)", "junos", "junos_pre.txt", "junos_post.txt"),
        ("Arista EOS (Inbound Policy PfxAcc Drop)", "eos", "eos_pre.txt", "eos_post.txt"),
    ]

    json_results = []
    for label, vendor, pre_name, post_name in cases:
        pre_path = samples_dir / pre_name
        post_path = samples_dir / post_name
        if not pre_path.exists() or not post_path.exists():
            print(f"ERROR: Missing sample file in {samples_dir}", file=sys.stderr)
            return 1
        pre = parse_snapshot(pre_path.read_text(encoding="utf-8"), vendor)
        post = parse_snapshot(post_path.read_text(encoding="utf-8"), vendor)
        findings = diff_snapshots(pre, post, prefix_drop_pct, route_drop_pct)
        if as_json:
            json_results.append(
                {
                    "case": label,
                    "vendor": pre.vendor,
                    "regressions": sum(1 for f in findings if f.severity == "REGRESSION"),
                    "findings": [dataclasses.asdict(f) for f in findings],
                }
            )
        else:
            report, _ = render_report(label, pre, post, findings)
            print(report)
            print()

    if as_json:
        print(json.dumps(json_results, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Diff pre-change and post-change multi-vendor NOS show-output snapshots."
    )
    parser.add_argument(
        "--vendor",
        choices=SUPPORTED_VENDORS,
        default="auto",
        help="Target NOS vendor (default: auto-detect from output).",
    )
    parser.add_argument("--pre", type=Path, help="Path to pre-change captured show output.")
    parser.add_argument("--post", type=Path, help="Path to post-change captured show output.")
    parser.add_argument(
        "--prefix-drop-pct",
        type=float,
        default=5.0,
        help="Percentage drop in BGP PfxRcd/PfxAcc that triggers a REGRESSION (default: 5.0).",
    )
    parser.add_argument(
        "--route-drop-pct",
        type=float,
        default=5.0,
        help="Percentage drop in total route count that triggers a REGRESSION (default: 5.0).",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run built-in multi-vendor demo using bundled sample captures in scripts/samples/.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.demo:
        return run_demo(args.prefix_drop_pct, args.route_drop_pct, args.json)

    if not args.pre or not args.post:
        parser.error("Provide both --pre and --post files, or use --demo.")

    if not args.pre.exists() or not args.post.exists():
        print("ERROR: --pre and --post files must exist.", file=sys.stderr)
        return 1

    pre = parse_snapshot(args.pre.read_text(encoding="utf-8"), args.vendor)
    post = parse_snapshot(args.post.read_text(encoding="utf-8"), args.vendor)
    findings = diff_snapshots(pre, post, args.prefix_drop_pct, args.route_drop_pct)
    reg_count = sum(1 for f in findings if f.severity == "REGRESSION")

    if args.json:
        payload = {
            "vendor": pre.vendor,
            "pre_file": str(args.pre),
            "post_file": str(args.post),
            "regressions": reg_count,
            "findings": [dataclasses.asdict(f) for f in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        report, _ = render_report(f"{args.pre.name} -> {args.post.name}", pre, post, findings)
        print(report)

    return 2 if reg_count > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
