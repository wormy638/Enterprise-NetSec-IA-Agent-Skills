#!/usr/bin/env python3
"""
EVPN-VXLAN Spine-Leaf Fabric Plan Generator.

Generates deterministic ASN allocations, Loopback0 (RID), Loopback1 (VTEP / Anycast VIP),
point-to-point spine-leaf addressing (/31 or /30), L2VNI/L3VNI + Route-Target plans,
and oversubscription math for 2-tier Clos data center fabrics.

Standard library only (Python 3.9+). Uses RFC 5737 documentation prefixes and
RFC 6996 private ASNs by default.
"""

from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def parse_vlans(vlan_spec: str, default_vrf: str) -> List[Dict[str, Any]]:
    """Parse comma-separated VLAN specs: '10:PROD:APP,20:PROD:DB' or '10,20'."""
    vlans: List[Dict[str, Any]] = []
    seen_ids = set()
    for raw in vlan_spec.split(","):
        item = raw.strip()
        if not item:
            continue
        parts = item.split(":")
        try:
            vlan_id = int(parts[0])
        except ValueError as exc:
            raise ValueError(f"Invalid VLAN ID in '{item}': must be an integer.") from exc
        if not (1 <= vlan_id <= 4094):
            raise ValueError(f"VLAN ID {vlan_id} out of range (1-4094).")
        if vlan_id in seen_ids:
            raise ValueError(f"Duplicate VLAN ID {vlan_id}.")
        seen_ids.add(vlan_id)
        vrf = parts[1].strip() if len(parts) > 1 and parts[1].strip() else default_vrf
        name = parts[2].strip() if len(parts) > 2 and parts[2].strip() else f"VLAN_{vlan_id}"
        vlans.append({"vlan_id": vlan_id, "vrf": vrf, "name": name})
    return vlans


def allocate_host_ips(pool_cidr: str, count: int, label: str) -> List[str]:
    """Allocate `count` /32 IPv4 addresses from `pool_cidr`."""
    net = ipaddress.IPv4Network(pool_cidr, strict=False)
    # Use usable hosts (or all addresses if /31 or /32)
    candidates = list(net.hosts()) if net.prefixlen < 31 else list(net)
    if len(candidates) < count:
        raise ValueError(
            f"Pool '{label}' ({pool_cidr}) has {len(candidates)} usable IPs, "
            f"but {count} are required."
        )
    return [f"{ip}/32" for ip in candidates[:count]]


def allocate_p2p_subnets(
    pool_cidr: str, count: int, prefix_len: int
) -> List[Tuple[str, str, str]]:
    """Allocate `count` /31 or /30 subnets, returning (subnet_cidr, ip_a, ip_b)."""
    net = ipaddress.IPv4Network(pool_cidr, strict=False)
    if prefix_len not in (30, 31):
        raise ValueError("p2p-prefix-len must be 30 or 31.")
    if net.prefixlen > prefix_len:
        raise ValueError(
            f"P2P pool {pool_cidr} is smaller than requested /{prefix_len} links."
        )
    subnets = list(net.subnets(new_prefix=prefix_len))
    if len(subnets) < count:
        raise ValueError(
            f"P2P pool {pool_cidr} provides {len(subnets)} /{prefix_len} links, "
            f"but {count} links are required."
        )
    result: List[Tuple[str, str, str]] = []
    for sub in subnets[:count]:
        if prefix_len == 31:
            addrs = list(sub)
            ip_a, ip_b = f"{addrs[0]}/31", f"{addrs[1]}/31"
        else:
            hosts = list(sub.hosts())
            ip_a, ip_b = f"{hosts[0]}/30", f"{hosts[1]}/30"
        result.append((str(sub), ip_a, ip_b))
    return result


def generate_plan(args: argparse.Namespace) -> Dict[str, Any]:
    """Build the complete EVPN-VXLAN fabric plan dictionary."""
    if args.spines < 1 or args.leaves < 1 or args.border_leaves < 0:
        raise ValueError("spines >= 1, leaves >= 1, border-leaves >= 0 required.")

    total_leaves = args.leaves + args.border_leaves
    total_nodes = args.spines + total_leaves
    total_p2p_links = args.spines * total_leaves

    # Loopback0: 1 per switch (spines + leaves + border leaves)
    lo0_ips = allocate_host_ips(args.loopback0_pool, total_nodes, "loopback0-pool")

    # Loopback1 (VTEP): 1 per leaf/border-leaf + 1 Anycast VIP per MLAG/vPC pair
    mlag_pairs = 0
    if args.multihoming == "mlag-vpc":
        mlag_pairs = (args.leaves // 2) + (args.border_leaves // 2)
    lo1_ips = allocate_host_ips(
        args.loopback1_pool, total_leaves + mlag_pairs, "loopback1-pool"
    )

    # Nodes
    nodes: List[Dict[str, Any]] = []
    lo0_idx = 0
    lo1_idx = 0
    vip_idx = total_leaves

    # Spines
    for s in range(1, args.spines + 1):
        if args.asn_scheme == "unique-all":
            asn = args.spine_asn + (s - 1)
        else:
            asn = args.spine_asn
        nodes.append(
            {
                "hostname": f"spine-{s:02d}",
                "role": "spine",
                "asn": asn,
                "loopback0": lo0_ips[lo0_idx],
                "loopback1_vtep": "",
                "anycast_vtep_vip": "",
                "mlag_pair": "",
            }
        )
        lo0_idx += 1

    # Server Leaves
    for l in range(1, args.leaves + 1):
        if args.asn_scheme == "ibgp":
            asn = args.spine_asn
        else:
            asn = args.leaf_asn_start + (l - 1)
        pair_name = ""
        vip = ""
        if args.multihoming == "mlag-vpc" and (l <= (args.leaves // 2) * 2):
            pair_num = (l + 1) // 2
            pair_name = f"leaf-pair-{pair_num:02d}"
            vip = lo1_ips[vip_idx + (pair_num - 1)]
        nodes.append(
            {
                "hostname": f"leaf-{l:02d}",
                "role": "leaf",
                "asn": asn,
                "loopback0": lo0_ips[lo0_idx],
                "loopback1_vtep": lo1_ips[lo1_idx],
                "anycast_vtep_vip": vip,
                "mlag_pair": pair_name,
            }
        )
        lo0_idx += 1
        lo1_idx += 1

    # Border Leaves
    border_vip_offset = args.leaves // 2
    for b in range(1, args.border_leaves + 1):
        if args.asn_scheme == "ibgp":
            asn = args.spine_asn
        else:
            asn = args.border_asn_start + (b - 1)
        pair_name = ""
        vip = ""
        if args.multihoming == "mlag-vpc" and (b <= (args.border_leaves // 2) * 2):
            pair_num = (b + 1) // 2
            pair_name = f"border-pair-{pair_num:02d}"
            vip = lo1_ips[vip_idx + border_vip_offset + (pair_num - 1)]
        nodes.append(
            {
                "hostname": f"border-{b:02d}",
                "role": "border-leaf",
                "asn": asn,
                "loopback0": lo0_ips[lo0_idx],
                "loopback1_vtep": lo1_ips[lo1_idx],
                "anycast_vtep_vip": vip,
                "mlag_pair": pair_name,
            }
        )
        lo0_idx += 1
        lo1_idx += 1

    # Point-to-point links (full Clos mesh: every leaf/border-leaf to every spine)
    p2p_subnets = allocate_p2p_subnets(
        args.p2p_pool, total_p2p_links, args.p2p_prefix_len
    )
    spine_nodes = [n for n in nodes if n["role"] == "spine"]
    leaf_nodes = [n for n in nodes if n["role"] in ("leaf", "border-leaf")]

    p2p_links: List[Dict[str, Any]] = []
    link_idx = 0
    for s_idx, sp in enumerate(spine_nodes, start=1):
        for l_idx, lf in enumerate(leaf_nodes, start=1):
            sub_cidr, sp_ip, lf_ip = p2p_subnets[link_idx]
            p2p_links.append(
                {
                    "link_id": f"P2P-{link_idx + 1:03d}",
                    "subnet": sub_cidr,
                    "spine": sp["hostname"],
                    "spine_intf": f"Eth1/{l_idx}",
                    "spine_ip": sp_ip,
                    "leaf": lf["hostname"],
                    "leaf_intf": f"Eth1/{48 + s_idx}",
                    "leaf_ip": lf_ip,
                }
            )
            link_idx += 1

    # VNI Plan (L3VNIs + L2VNIs)
    vrf_names = [v.strip() for v in args.vrfs.split(",") if v.strip()]
    if not vrf_names:
        raise ValueError("At least one VRF must be specified.")
    vlan_entries = parse_vlans(args.vlans, default_vrf=vrf_names[0])
    for ve in vlan_entries:
        if ve["vrf"] not in vrf_names:
            vrf_names.append(ve["vrf"])

    l3vnis: List[Dict[str, Any]] = []
    for idx, vrf in enumerate(vrf_names):
        l3vni = args.l3vni_start + idx
        transit_vlan = 501 + idx
        l3vnis.append(
            {
                "type": "L3VNI",
                "vrf": vrf,
                "vni": l3vni,
                "vlan_id": transit_vlan,
                "name": f"L3VNI-{vrf}",
                "rd_pattern": f"<loopback0>:{l3vni}",
                "route_target": f"{args.rt_asn}:{l3vni}",
                "bum_mode": "n/a",
                "mcast_group": "",
            }
        )

    mcast_ips: List[str] = []
    if args.bum_mode == "multicast":
        mnet = ipaddress.IPv4Network(args.mcast_pool, strict=False)
        if not mnet.is_multicast:
            raise ValueError(f"mcast-pool {args.mcast_pool} is not in 224.0.0.0/4.")
        mhosts = [str(ip) for ip in mnet.hosts()]
        if len(mhosts) < len(vlan_entries):
            raise ValueError(
                f"mcast-pool {args.mcast_pool} has {len(mhosts)} groups, "
                f"need {len(vlan_entries)}."
            )
        mcast_ips = mhosts

    l2vnis: List[Dict[str, Any]] = []
    for idx, ve in enumerate(vlan_entries):
        l2vni = args.l2vni_base + ve["vlan_id"]
        l2vnis.append(
            {
                "type": "L2VNI",
                "vrf": ve["vrf"],
                "vni": l2vni,
                "vlan_id": ve["vlan_id"],
                "name": ve["name"],
                "rd_pattern": f"<loopback0>:{l2vni}",
                "route_target": f"{args.rt_asn}:{l2vni}",
                "bum_mode": args.bum_mode,
                "mcast_group": mcast_ips[idx] if args.bum_mode == "multicast" else "",
            }
        )

    # Oversubscription & Capacity Math
    per_leaf_downlink_gbps = args.downlink_ports * args.downlink_speed_gbps
    per_leaf_uplink_gbps = args.spines * args.uplink_speed_gbps
    oversub_ratio = per_leaf_downlink_gbps / per_leaf_uplink_gbps
    total_fabric_uplink_gbps = args.leaves * per_leaf_uplink_gbps

    summary = {
        "topology": {
            "spines": args.spines,
            "server_leaves": args.leaves,
            "border_leaves": args.border_leaves,
            "total_p2p_links": total_p2p_links,
            "underlay_protocol": args.underlay,
            "asn_scheme": args.asn_scheme,
            "multihoming": args.multihoming,
            "bum_mode": args.bum_mode,
        },
        "capacity": {
            "per_leaf_downlink_gbps": per_leaf_downlink_gbps,
            "per_leaf_uplink_gbps": per_leaf_uplink_gbps,
            "oversubscription_ratio": round(oversub_ratio, 2),
            "oversubscription_label": f"{oversub_ratio:.2f}:1",
            "total_server_leaf_uplink_gbps": total_fabric_uplink_gbps,
            "recommended_underlay_mtu_for_1500_tenant": 1600,
            "recommended_underlay_mtu_for_9000_jumbo": 9216,
            "vxlan_overhead_bytes_ipv4": 50,
            "vxlan_overhead_bytes_ipv6": 70,
        },
    }

    return {
        "summary": summary,
        "nodes": nodes,
        "p2p_links": p2p_links,
        "vnis": l3vnis + l2vnis,
    }


def rows_to_csv_string(rows: List[Dict[str, Any]]) -> str:
    """Serialize a list of flat dicts to a CSV string."""
    if not rows:
        return ""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue()


def format_summary(plan: Dict[str, Any]) -> str:
    """Render a concise, operator-friendly text report."""
    topo = plan["summary"]["topology"]
    cap = plan["summary"]["capacity"]
    lines: List[str] = []
    lines.append("=== EVPN-VXLAN Fabric Plan ===")
    lines.append(
        f"Topology : {topo['spines']} Spines | {topo['server_leaves']} Server Leaves | "
        f"{topo['border_leaves']} Border Leaves | {topo['total_p2p_links']} P2P Links"
    )
    lines.append(
        f"Control  : Underlay={topo['underlay_protocol']} | ASN={topo['asn_scheme']} | "
        f"Multihoming={topo['multihoming']} | BUM={topo['bum_mode']}"
    )
    lines.append(
        f"Capacity : Downlink={cap['per_leaf_downlink_gbps']:.0f} Gbps/leaf | "
        f"Uplink={cap['per_leaf_uplink_gbps']:.0f} Gbps/leaf | "
        f"Oversubscription={cap['oversubscription_label']} | "
        f"Underlay MTU={cap['recommended_underlay_mtu_for_9000_jumbo']} (jumbo)"
    )

    lines.append("\n--- Nodes (ASN & Loopbacks) ---")
    lines.append(
        f"{'Hostname':<12} {'Role':<12} {'ASN':<8} {'Loopback0':<18} "
        f"{'Loopback1 (VTEP)':<18} {'Anycast VIP':<18} {'Pair'}"
    )
    for n in plan["nodes"]:
        lines.append(
            f"{n['hostname']:<12} {n['role']:<12} {n['asn']:<8} {n['loopback0']:<18} "
            f"{n['loopback1_vtep']:<18} {n['anycast_vtep_vip']:<18} {n['mlag_pair']}"
        )

    lines.append("\n--- P2P Underlay Links ---")
    lines.append(
        f"{'Link':<8} {'Subnet':<18} {'Spine':<10} {'S-Intf':<8} "
        f"{'Spine IP':<18} {'Leaf':<10} {'L-Intf':<8} {'Leaf IP'}"
    )
    for p in plan["p2p_links"]:
        lines.append(
            f"{p['link_id']:<8} {p['subnet']:<18} {p['spine']:<10} {p['spine_intf']:<8} "
            f"{p['spine_ip']:<18} {p['leaf']:<10} {p['leaf_intf']:<8} {p['leaf_ip']}"
        )

    lines.append("\n--- VNI & Route-Target Plan ---")
    lines.append(
        f"{'Type':<6} {'VRF':<10} {'VLAN':<6} {'VNI':<8} {'Name':<14} "
        f"{'Route-Target':<15} {'BUM Mode':<20} {'Mcast Group'}"
    )
    for v in plan["vnis"]:
        lines.append(
            f"{v['type']:<6} {v['vrf']:<10} {v['vlan_id']:<6} {v['vni']:<8} "
            f"{v['name']:<14} {v['route_target']:<15} {v['bum_mode']:<20} {v['mcast_group']}"
        )

    return "\n".join(lines)


def write_out_dir(plan: Dict[str, Any], out_dir: Path) -> None:
    """Write JSON and individual CSV tables into `out_dir`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "fabric_plan.json").write_text(
        json.dumps(plan, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "nodes.csv").write_text(
        rows_to_csv_string(plan["nodes"]), encoding="utf-8"
    )
    (out_dir / "p2p_links.csv").write_text(
        rows_to_csv_string(plan["p2p_links"]), encoding="utf-8"
    )
    (out_dir / "vnis.csv").write_text(
        rows_to_csv_string(plan["vnis"]), encoding="utf-8"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Generate an EVPN-VXLAN Spine-Leaf fabric addressing, ASN, VNI, "
            "and oversubscription plan (stdlib only)."
        )
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run a built-in 2-spine, 4-leaf, 2-border-leaf RFC 5737 demo.",
    )
    parser.add_argument("--spines", type=int, default=2, help="Number of spine switches.")
    parser.add_argument(
        "--leaves", type=int, default=4, help="Number of server leaf switches."
    )
    parser.add_argument(
        "--border-leaves", type=int, default=0, help="Number of border leaf switches."
    )
    parser.add_argument(
        "--underlay",
        choices=["ebgp", "ospf", "isis"],
        default="ebgp",
        help="Underlay routing protocol.",
    )
    parser.add_argument(
        "--asn-scheme",
        choices=["shared-spine", "unique-all", "ibgp"],
        default="shared-spine",
        help="ASN allocation model (shared-spine follows RFC 7938).",
    )
    parser.add_argument("--spine-asn", type=int, default=65000, help="Spine ASN (or base).")
    parser.add_argument(
        "--leaf-asn-start", type=int, default=65101, help="Starting ASN for server leaves."
    )
    parser.add_argument(
        "--border-asn-start", type=int, default=65201, help="Starting ASN for border leaves."
    )
    parser.add_argument(
        "--loopback0-pool",
        default="192.0.2.0/26",
        help="IPv4 CIDR for Loopback0 (router-id / underlay).",
    )
    parser.add_argument(
        "--loopback1-pool",
        default="192.0.2.64/26",
        help="IPv4 CIDR for Loopback1 (VTEP source & MLAG/vPC anycast VIPs).",
    )
    parser.add_argument(
        "--p2p-pool",
        default="198.51.100.0/24",
        help="IPv4 CIDR for spine-leaf point-to-point links.",
    )
    parser.add_argument(
        "--p2p-prefix-len",
        type=int,
        choices=[30, 31],
        default=31,
        help="Prefix length for P2P links (31 per RFC 3021 recommended).",
    )
    parser.add_argument(
        "--multihoming",
        choices=["mlag-vpc", "evpn-mh", "none"],
        default="mlag-vpc",
        help="Host multihoming mode (mlag-vpc allocates shared Anycast VTEP VIPs).",
    )
    parser.add_argument(
        "--bum-mode",
        choices=["ingress-replication", "multicast"],
        default="ingress-replication",
        help="VXLAN BUM replication mode.",
    )
    parser.add_argument(
        "--mcast-pool",
        default="239.1.1.0/24",
        help="Underlay multicast group pool (used when --bum-mode multicast).",
    )
    parser.add_argument(
        "--uplink-speed-gbps",
        type=float,
        default=100.0,
        help="Speed of each leaf-to-spine uplink in Gbps.",
    )
    parser.add_argument(
        "--downlink-ports",
        type=int,
        default=48,
        help="Server-facing downlink port count per leaf.",
    )
    parser.add_argument(
        "--downlink-speed-gbps",
        type=float,
        default=25.0,
        help="Speed of each server-facing downlink port in Gbps.",
    )
    parser.add_argument(
        "--vrfs",
        default="PROD",
        help="Comma-separated tenant VRF names (e.g. 'PROD,DEV').",
    )
    parser.add_argument(
        "--l3vni-start", type=int, default=50001, help="Starting L3VNI number."
    )
    parser.add_argument(
        "--vlans",
        default="10:PROD:APP,20:PROD:DB",
        help="Comma-separated VLAN specs as 'id:vrf:name' (e.g. '10:PROD:APP,20:PROD:DB').",
    )
    parser.add_argument(
        "--l2vni-base",
        type=int,
        default=10000,
        help="Base offset for L2VNI (L2VNI = base + VLAN ID).",
    )
    parser.add_argument(
        "--rt-asn",
        type=int,
        default=65000,
        help="Common ASN prefix used in explicit Route-Targets (<rt-asn>:<vni>).",
    )
    parser.add_argument(
        "--format",
        choices=["summary", "json", "csv"],
        default="summary",
        help="Output format written to stdout.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Optional directory to write fabric_plan.json and CSV tables.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.demo:
        args.spines = 2
        args.leaves = 4
        args.border_leaves = 2
        args.underlay = "ebgp"
        args.asn_scheme = "shared-spine"
        args.multihoming = "mlag-vpc"
        args.bum_mode = "ingress-replication"
        args.vrfs = "PROD,DEV"
        args.vlans = "10:PROD:APP,20:PROD:DB,30:DEV:WEB,40:DEV:BATCH"

    try:
        plan = generate_plan(args)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.out_dir is not None:
        write_out_dir(plan, args.out_dir)

    if args.format == "json":
        print(json.dumps(plan, indent=2))
    elif args.format == "csv":
        print("# nodes.csv")
        print(rows_to_csv_string(plan["nodes"]).rstrip())
        print("\n# p2p_links.csv")
        print(rows_to_csv_string(plan["p2p_links"]).rstrip())
        print("\n# vnis.csv")
        print(rows_to_csv_string(plan["vnis"]).rstrip())
    else:
        print(format_summary(plan))

    return 0


if __name__ == "__main__":
    sys.exit(main())
