#!/usr/bin/env python3
"""Enterprise IPv6 Addressing Plan Generator.

Generates hierarchical, nibble-aligned IPv6 addressing plans from a base supernet
(e.g., 2001:db8::/32) across sites, infrastructure pools (loopbacks /128 and
RFC 6164 /127 point-to-point links), and VLAN /64 subnets.

Requires Python 3.9+ (standard library only).
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass
class AllocationRecord:
    site: str
    site_prefix: str
    category: str
    name: str
    vlan_id: str
    prefix: str
    notes: str


DEMO_SPEC: dict[str, Any] = {
    "supernet": "2001:db8::/32",
    "site_prefix_len": 48,
    "vlan_encoding": "bcd",
    "sites": [
        {
            "name": "hq-dc1",
            "site_index": 0,
            "loopbacks": ["core-rtr-01", "core-rtr-02", "fw-edge-01"],
            "p2p_links": ["core-01_to_core-02", "core-01_to_fw-01", "core-02_to_fw-01"],
            "vlans": [
                {"id": 10, "name": "corp-users"},
                {"id": 20, "name": "corp-voice"},
                {"id": 100, "name": "prod-servers"},
                {"id": 200, "name": "dmz-edge"},
            ],
        },
        {
            "name": "branch-east",
            "site_index": 1,
            "loopbacks": ["br-east-rtr-01", "br-east-sw-01"],
            "p2p_links": ["br-east-rtr-01_to_hq-wan"],
            "vlans": [
                {"id": 10, "name": "branch-users"},
                {"id": 30, "name": "branch-wifi-ipv6only"},
                {"id": 99, "name": "oob-mgmt"},
            ],
        },
    ],
}


def encode_vlan_hextet(vlan_id: int, mode: str) -> int:
    """Convert a VLAN ID (1-4094) into a 16-bit subnet hextet (4th hextet of a /48)."""
    if not (1 <= vlan_id <= 4094):
        raise ValueError(f"VLAN ID {vlan_id} out of valid 802.1Q range (1-4094)")
    if mode == "bcd":
        # Decimal digits written directly as hex nibbles (e.g., VLAN 100 -> 0x0100)
        return int(f"{vlan_id:04d}", 16)
    if mode == "hex":
        return vlan_id
    raise ValueError(f"Unsupported VLAN encoding mode: {mode}")


def generate_plan(spec: dict[str, Any]) -> list[AllocationRecord]:
    """Generate IPv6 allocation records from a structured site/VLAN spec."""
    supernet_str = spec.get("supernet", "2001:db8::/32")
    supernet = ipaddress.IPv6Network(supernet_str, strict=True)
    site_prefix_len = int(spec.get("site_prefix_len", 48))
    vlan_encoding = spec.get("vlan_encoding", "bcd")

    if not (supernet.prefixlen <= site_prefix_len <= 56):
        raise ValueError(
            f"site_prefix_len (/{site_prefix_len}) must be between "
            f"/{supernet.prefixlen} and /56 to allow /64 subnets."
        )
    if vlan_encoding not in ("bcd", "hex", "sequential"):
        raise ValueError("vlan_encoding must be one of: bcd, hex, sequential")

    max_sites = 1 << (site_prefix_len - supernet.prefixlen)
    site_step = 1 << (128 - site_prefix_len)
    records: list[AllocationRecord] = []
    used_site_indices: set[int] = set()

    for auto_idx, site in enumerate(spec.get("sites", [])):
        site_name = str(site["name"])
        site_idx = int(site.get("site_index", auto_idx))
        if site_idx < 0 or site_idx >= max_sites:
            raise ValueError(
                f"Site '{site_name}' index {site_idx} exceeds supernet capacity ({max_sites})"
            )
        if site_idx in used_site_indices:
            raise ValueError(f"Duplicate site_index {site_idx} for site '{site_name}'")
        used_site_indices.add(site_idx)

        site_base_int = int(supernet.network_address) + (site_idx * site_step)
        site_net = ipaddress.IPv6Network((site_base_int, site_prefix_len))

        records.append(
            AllocationRecord(
                site=site_name,
                site_prefix=str(site_net),
                category="site-summary",
                name=f"{site_name}-aggregate",
                vlan_id="-",
                prefix=str(site_net),
                notes=f"Site aggregate (/{site_prefix_len})",
            )
        )

        # Infrastructure /64s: subnet 0x0000 = loopbacks, subnet 0x0001 = P2P /127 pool
        # Note: in BCD/hex mode, VLAN 0 is illegal in 802.1Q, and we reserve 0x0000 and 0xff00+
        # so VLAN 1 does not collide with P2P pool. Use 0x0000 for loopbacks and 0xfffe for P2P.
        used_slash64_indices: set[int] = set()
        max_slash64 = 1 << (64 - site_prefix_len)

        def make_slash64(sub_idx: int) -> ipaddress.IPv6Network:
            if sub_idx < 0 or sub_idx >= max_slash64:
                raise ValueError(
                    f"Subnet index 0x{sub_idx:x} exceeds /{site_prefix_len} capacity ({max_slash64} /64s)"
                )
            if sub_idx in used_slash64_indices:
                raise ValueError(
                    f"Subnet index collision (0x{sub_idx:04x}) in site '{site_name}'"
                )
            used_slash64_indices.add(sub_idx)
            net_int = int(site_net.network_address) + (sub_idx << 64)
            return ipaddress.IPv6Network((net_int, 64))

        # Loopbacks (/128 carved from first /64: index 0x0000)
        lo_pool = make_slash64(0x0000)
        loopbacks = site.get("loopbacks", [])
        if loopbacks:
            records.append(
                AllocationRecord(
                    site=site_name,
                    site_prefix=str(site_net),
                    category="infra-pool",
                    name="loopback-pool",
                    vlan_id="-",
                    prefix=str(lo_pool),
                    notes="Dedicated /64 for /128 router/switch loopbacks",
                )
            )
            for idx, lo_name in enumerate(loopbacks, start=1):
                lo_ip = ipaddress.IPv6Network((int(lo_pool.network_address) + idx, 128))
                records.append(
                    AllocationRecord(
                        site=site_name,
                        site_prefix=str(site_net),
                        category="loopback",
                        name=str(lo_name),
                        vlan_id="-",
                        prefix=str(lo_ip),
                        notes="Host route /128",
                    )
                )

        # Point-to-point links (/127 per RFC 6164 carved from high infra /64)
        p2p_pool_idx = max_slash64 - 2 if max_slash64 > 2 else 1
        p2p_pool = make_slash64(p2p_pool_idx)
        p2p_links = site.get("p2p_links", [])
        if p2p_links:
            records.append(
                AllocationRecord(
                    site=site_name,
                    site_prefix=str(site_net),
                    category="infra-pool",
                    name="p2p-pool",
                    vlan_id="-",
                    prefix=str(p2p_pool),
                    notes="Dedicated /64 for RFC 6164 /127 point-to-point links",
                )
            )
            for idx, link_name in enumerate(p2p_links):
                # Carve /127s sequentially (::0/127, ::2/127, ::4/127, ...)
                p2p_net = ipaddress.IPv6Network((int(p2p_pool.network_address) + (idx * 2), 127))
                hosts = list(p2p_net)
                records.append(
                    AllocationRecord(
                        site=site_name,
                        site_prefix=str(site_net),
                        category="p2p",
                        name=str(link_name),
                        vlan_id="-",
                        prefix=str(p2p_net),
                        notes=f"RFC 6164 endpoints: {hosts[0]} <-> {hosts[1]}",
                    )
                )

        # VLAN /64 allocations
        seq_cursor = 1
        for vlan in site.get("vlans", []):
            vid = int(vlan["id"])
            vname = str(vlan["name"])
            if vlan_encoding == "sequential":
                while seq_cursor in used_slash64_indices:
                    seq_cursor += 1
                sub_idx = seq_cursor
                seq_cursor += 1
                enc_note = "Sequential /64"
            else:
                sub_idx = encode_vlan_hextet(vid, vlan_encoding)
                enc_note = f"{vlan_encoding.upper()}-encoded VLAN /64 (SLAAC-ready)"

            vlan_net = make_slash64(sub_idx)
            records.append(
                AllocationRecord(
                    site=site_name,
                    site_prefix=str(site_net),
                    category="vlan",
                    name=vname,
                    vlan_id=str(vid),
                    prefix=str(vlan_net),
                    notes=enc_note,
                )
            )

    return records


def render_table(records: list[AllocationRecord]) -> str:
    headers = ["Site", "Category", "Name", "VLAN", "Prefix", "Notes"]
    rows = [
        [r.site, r.category, r.name, r.vlan_id, r.prefix, r.notes] for r in records
    ]
    widths = [
        max(len(headers[i]), *(len(row[i]) for row in rows)) if rows else len(headers[i])
        for i in range(len(headers))
    ]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    lines = [fmt.format(*headers), fmt.format(*("-" * w for w in widths))]
    lines.extend(fmt.format(*row) for row in rows)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate a hierarchical IPv6 addressing plan (sites -> /48, VLANs -> /64, P2P -> /127)."
    )
    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument(
        "--spec",
        type=Path,
        help="Path to JSON specification file describing supernet, sites, loopbacks, p2p_links, and vlans.",
    )
    source_group.add_argument(
        "--demo",
        action="store_true",
        help="Run with a built-in RFC 3849 (2001:db8::/32) multi-site enterprise demo topology.",
    )
    parser.add_argument(
        "--format",
        choices=("table", "json", "csv"),
        default="table",
        help="Output format (default: table).",
    )
    args = parser.parse_args(argv)

    try:
        if args.demo:
            spec = DEMO_SPEC
        else:
            spec = json.loads(args.spec.read_text(encoding="utf-8"))
        records = generate_plan(spec)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.format == "table":
        print(render_table(records))
    elif args.format == "json":
        print(json.dumps([asdict(r) for r in records], indent=2))
    elif args.format == "csv":
        writer = csv.DictWriter(
            sys.stdout,
            fieldnames=["site", "site_prefix", "category", "name", "vlan_id", "prefix", "notes"],
            lineterminator="\n",
        )
        writer.writeheader()
        for r in records:
            writer.writerow(asdict(r))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
