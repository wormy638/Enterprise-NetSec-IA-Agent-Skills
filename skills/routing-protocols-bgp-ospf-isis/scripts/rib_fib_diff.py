#!/usr/bin/env python3
"""Diff a normalized RIB dump against a FIB dump and report forwarding discrepancies.

Supports CSV, normalized text, and JSON inputs for IPv4 and IPv6 prefixes.
Detects:
  - Missing prefixes in FIB (programmed in RIB, absent from FIB — TCAM/IPC failure)
  - Extra/stale prefixes in FIB (absent from RIB, still in FIB — stale hardware state)
  - Next-hop / egress interface mismatches
  - ECMP path-count degradation (e.g., 4-way in RIB, 2-way in FIB)
  - Drop/blackhole mismatches (e.g., Null0/discard in one table, forwarding in the other)
  - Glean/unresolved adjacencies in FIB

Requires Python 3.9+ (standard library only).

Examples:
  python rib_fib_diff.py --demo
  python rib_fib_diff.py --demo --format json
  python rib_fib_diff.py --rib rib.csv --fib fib.csv --ignore-connected
"""

from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DROP_TOKENS = {"drop", "null0", "null", "discard", "blackhole", "reject", "dead"}
CONNECTED_TOKENS = {"connected", "direct", "attached", "local", "receive"}
GLEAN_TOKENS = {"glean", "unresolved", "incomplete", "punt"}

DEMO_RIB_CSV = """prefix,next_hop,interface,protocol,state
192.0.2.0/24,198.51.100.2,Ethernet1/1,bgp,active
192.0.2.0/24,198.51.100.6,Ethernet1/2,bgp,active
198.51.100.0/30,connected,Ethernet1/1,connected,active
203.0.113.0/24,198.51.100.10,Ethernet1/3,ospf,active
203.0.113.128/25,198.51.100.14,Ethernet1/4,bgp,active
203.0.113.128/25,198.51.100.18,Ethernet1/5,bgp,active
192.0.2.200/32,Null0,Null0,bgp-rtbh,active
2001:db8:100::/48,2001:db8:ffff::2,Ethernet1/1,bgp,active
2001:db8:200::/48,2001:db8:ffff::6,Ethernet1/2,isis,active
"""

DEMO_FIB_CSV = """prefix,next_hop,interface,protocol,state
192.0.2.0/24,198.51.100.2,Ethernet1/1,fib,programmed
192.0.2.0/24,198.51.100.6,Ethernet1/2,fib,programmed
198.51.100.0/30,attached,Ethernet1/1,fib,programmed
203.0.113.0/24,198.51.100.99,Ethernet1/9,fib,programmed
203.0.113.128/25,198.51.100.14,Ethernet1/4,fib,programmed
192.0.2.200/32,198.51.100.2,Ethernet1/1,fib,programmed
2001:db8:100::/48,glean,Ethernet1/1,fib,unresolved
2001:db8:dead::/48,2001:db8:ffff::2,Ethernet1/1,fib,stale
"""


@dataclass(frozen=True)
class PathEntry:
    next_hop: str
    interface: str = ""
    protocol: str = ""
    state: str = ""

    def normalized_key(self, compare_interface: bool = False) -> tuple[str, ...]:
        if compare_interface:
            return (self.next_hop, self.interface.lower())
        return (self.next_hop,)

    def to_dict(self) -> dict[str, str]:
        return {
            "next_hop": self.next_hop,
            "interface": self.interface,
            "protocol": self.protocol,
            "state": self.state,
        }


@dataclass
class DiffFinding:
    prefix: str
    category: str
    severity: str
    detail: str
    rib_paths: list[dict[str, str]] = field(default_factory=list)
    fib_paths: list[dict[str, str]] = field(default_factory=list)


def normalize_prefix(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        raise ValueError("Empty prefix")
    if "/" not in raw:
        ip_obj = ipaddress.ip_address(raw)
        raw = f"{ip_obj}/{ip_obj.max_prefixlen}"
    net = ipaddress.ip_network(raw, strict=False)
    return str(net)


def normalize_next_hop(raw: str, interface: str = "", state: str = "") -> str:
    token = raw.strip().lower()
    iface = interface.strip().lower()
    st = state.strip().lower()
    if token in DROP_TOKENS or iface in DROP_TOKENS or st in DROP_TOKENS:
        return "DROP"
    if token in GLEAN_TOKENS or st in GLEAN_TOKENS:
        return "GLEAN"
    if token in CONNECTED_TOKENS or not token:
        return "CONNECTED"
    try:
        return str(ipaddress.ip_address(raw.strip()))
    except ValueError:
        return raw.strip()


def detect_format(content: str, requested: str) -> str:
    if requested != "auto":
        return requested
    stripped = content.lstrip()
    if stripped.startswith("[") or stripped.startswith("{"):
        return "json"
    first_line = next((ln.strip() for ln in content.splitlines() if ln.strip() and not ln.strip().startswith("#")), "")
    if "," in first_line:
        return "csv"
    return "text"


def parse_json_routes(content: str) -> dict[str, list[PathEntry]]:
    data = json.loads(content)
    routes: dict[str, list[PathEntry]] = {}
    if isinstance(data, dict) and "routes" in data:
        data = data["routes"]
    if not isinstance(data, list):
        raise ValueError("JSON input must be a list of route objects (or {\"routes\": [...]})")
    for item in data:
        pfx = normalize_prefix(str(item["prefix"]))
        if "next_hops" in item and isinstance(item["next_hops"], list):
            for nh in item["next_hops"]:
                if isinstance(nh, str):
                    entry = PathEntry(next_hop=normalize_next_hop(nh))
                else:
                    iface = str(nh.get("interface", ""))
                    state = str(nh.get("state", ""))
                    entry = PathEntry(
                        next_hop=normalize_next_hop(str(nh.get("next_hop", "")), iface, state),
                        interface=iface,
                        protocol=str(nh.get("protocol", item.get("protocol", ""))),
                        state=state,
                    )
                routes.setdefault(pfx, []).append(entry)
        else:
            iface = str(item.get("interface", ""))
            state = str(item.get("state", ""))
            entry = PathEntry(
                next_hop=normalize_next_hop(str(item.get("next_hop", "")), iface, state),
                interface=iface,
                protocol=str(item.get("protocol", "")),
                state=state,
            )
            routes.setdefault(pfx, []).append(entry)
    return routes


def parse_csv_routes(content: str) -> dict[str, list[PathEntry]]:
    lines = [ln for ln in content.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    if not reader.fieldnames or "prefix" not in [f.strip().lower() for f in reader.fieldnames]:
        raise ValueError("CSV input must include a 'prefix' header column")
    routes: dict[str, list[PathEntry]] = {}
    for row in reader:
        norm_row = {k.strip().lower(): (v.strip() if v is not None else "") for k, v in row.items() if k}
        pfx = normalize_prefix(norm_row["prefix"])
        iface = norm_row.get("interface", norm_row.get("dev", ""))
        state = norm_row.get("state", "")
        nh_raw = norm_row.get("next_hop", norm_row.get("nexthop", norm_row.get("via", "")))
        entry = PathEntry(
            next_hop=normalize_next_hop(nh_raw, iface, state),
            interface=iface,
            protocol=norm_row.get("protocol", ""),
            state=state,
        )
        routes.setdefault(pfx, []).append(entry)
    return routes


TEXT_LINE_RE = re.compile(
    r"^(?P<prefix>\S+)\s+(?:via\s+)?(?P<next_hop>\S+)(?:\s+(?:dev\s+)?(?P<interface>\S+))?(?:\s+\[(?P<protocol>[^\]]+)\])?"
)


def parse_text_routes(content: str) -> dict[str, list[PathEntry]]:
    routes: dict[str, list[PathEntry]] = {}
    for lineno, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = TEXT_LINE_RE.match(line)
        if not match:
            raise ValueError(f"Unable to parse text route on line {lineno}: {line!r}")
        pfx = normalize_prefix(match.group("prefix"))
        iface = match.group("interface") or ""
        nh = normalize_next_hop(match.group("next_hop"), iface)
        proto = match.group("protocol") or ""
        routes.setdefault(pfx, []).append(PathEntry(next_hop=nh, interface=iface, protocol=proto))
    return routes


def load_routes(content: str, fmt: str) -> dict[str, list[PathEntry]]:
    detected = detect_format(content, fmt)
    if detected == "json":
        return parse_json_routes(content)
    if detected == "csv":
        return parse_csv_routes(content)
    return parse_text_routes(content)


def filter_routes(
    routes: dict[str, list[PathEntry]],
    ignore_connected: bool,
    subnet: ipaddress.IPv4Network | ipaddress.IPv6Network | None,
) -> dict[str, list[PathEntry]]:
    filtered: dict[str, list[PathEntry]] = {}
    for pfx, entries in routes.items():
        if subnet is not None:
            net = ipaddress.ip_network(pfx)
            if net.version != subnet.version or not net.subnet_of(subnet):  # type: ignore[arg-type]
                continue
        if ignore_connected and all(e.next_hop == "CONNECTED" for e in entries):
            continue
        filtered[pfx] = entries
    return filtered


def diff_tables(
    rib: dict[str, list[PathEntry]],
    fib: dict[str, list[PathEntry]],
    compare_interface: bool = False,
) -> tuple[dict[str, int], list[DiffFinding]]:
    findings: list[DiffFinding] = []
    all_prefixes = sorted(set(rib.keys()) | set(fib.keys()), key=lambda p: (ipaddress.ip_network(p).version, ipaddress.ip_network(p)))
    exact_matches = 0

    for pfx in all_prefixes:
        r_paths = rib.get(pfx)
        f_paths = fib.get(pfx)

        if r_paths and not f_paths:
            findings.append(
                DiffFinding(
                    prefix=pfx,
                    category="MISSING_IN_FIB",
                    severity="CRITICAL",
                    detail="Present in RIB but absent from FIB (possible TCAM/LPM exhaustion or IPC failure).",
                    rib_paths=[p.to_dict() for p in r_paths],
                    fib_paths=[],
                )
            )
            continue

        if f_paths and not r_paths:
            findings.append(
                DiffFinding(
                    prefix=pfx,
                    category="EXTRA_IN_FIB",
                    severity="HIGH",
                    detail="Present in FIB but absent from RIB (possible stale hardware entry).",
                    rib_paths=[],
                    fib_paths=[p.to_dict() for p in f_paths],
                )
            )
            continue

        assert r_paths is not None and f_paths is not None
        r_set = {p.normalized_key(compare_interface) for p in r_paths}
        f_set = {p.normalized_key(compare_interface) for p in f_paths}
        r_nhs = {p.next_hop for p in r_paths}
        f_nhs = {p.next_hop for p in f_paths}

        if "GLEAN" in f_nhs and "GLEAN" not in r_nhs:
            findings.append(
                DiffFinding(
                    prefix=pfx,
                    category="UNRESOLVED_GLEAN",
                    severity="HIGH",
                    detail="FIB adjacency is GLEAN/unresolved (ARP/ND incomplete or rewrite failed).",
                    rib_paths=[p.to_dict() for p in r_paths],
                    fib_paths=[p.to_dict() for p in f_paths],
                )
            )
        elif ("DROP" in r_nhs) != ("DROP" in f_nhs):
            findings.append(
                DiffFinding(
                    prefix=pfx,
                    category="DROP_MISMATCH",
                    severity="CRITICAL",
                    detail="Blackhole/Null0 drop state disagrees between RIB and FIB.",
                    rib_paths=[p.to_dict() for p in r_paths],
                    fib_paths=[p.to_dict() for p in f_paths],
                )
            )
        elif r_set == f_set:
            exact_matches += 1
        elif f_set.issubset(r_set) and len(f_set) < len(r_set):
            findings.append(
                DiffFinding(
                    prefix=pfx,
                    category="ECMP_DEGRADED",
                    severity="MEDIUM",
                    detail=f"RIB has {len(r_set)} ECMP paths, FIB programmed only {len(f_set)} (check ASIC ECMP limits/adjacencies).",
                    rib_paths=[p.to_dict() for p in r_paths],
                    fib_paths=[p.to_dict() for p in f_paths],
                )
            )
        else:
            findings.append(
                DiffFinding(
                    prefix=pfx,
                    category="NEXTHOP_MISMATCH",
                    severity="CRITICAL",
                    detail="RIB and FIB next-hops (or egress interfaces) do not match.",
                    rib_paths=[p.to_dict() for p in r_paths],
                    fib_paths=[p.to_dict() for p in f_paths],
                )
            )

    summary = {
        "rib_prefixes": len(rib),
        "fib_prefixes": len(fib),
        "exact_matches": exact_matches,
        "discrepancies": len(findings),
    }
    return summary, findings


def format_paths(paths: list[dict[str, str]]) -> str:
    if not paths:
        return "(none)"
    parts = []
    for p in paths:
        seg = p["next_hop"]
        if p.get("interface"):
            seg += f" via {p['interface']}"
        if p.get("state"):
            seg += f" [{p['state']}]"
        parts.append(seg)
    return ", ".join(parts)


def render_text(summary: dict[str, int], findings: list[DiffFinding]) -> str:
    lines = [
        "=== RIB vs. FIB Diff Summary ===",
        f"RIB prefixes  : {summary['rib_prefixes']}",
        f"FIB prefixes  : {summary['fib_prefixes']}",
        f"Exact matches : {summary['exact_matches']}",
        f"Discrepancies : {summary['discrepancies']}",
        "",
    ]
    if not findings:
        lines.append("PASS: RIB and FIB are fully synchronized.")
        return "\n".join(lines)

    lines.append("=== Findings ===")
    for f in findings:
        lines.append(f"[{f.severity}] {f.category} — {f.prefix}")
        lines.append(f"  Detail : {f.detail}")
        lines.append(f"  RIB    : {format_paths(f.rib_paths)}")
        lines.append(f"  FIB    : {format_paths(f.fib_paths)}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Diff a normalized RIB dump against a FIB dump and report forwarding discrepancies.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--rib", type=Path, help="Path to normalized RIB dump (CSV, text, or JSON).")
    parser.add_argument("--fib", type=Path, help="Path to normalized FIB dump (CSV, text, or JSON).")
    parser.add_argument("--demo", action="store_true", help="Run with built-in sample RIB/FIB data.")
    parser.add_argument(
        "--input-format",
        choices=["auto", "csv", "text", "json"],
        default="auto",
        help="Input file format (default: auto).",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output report format (default: text).",
    )
    parser.add_argument(
        "--compare-interface",
        action="store_true",
        help="Require egress interface names to match in addition to next-hop IPs.",
    )
    parser.add_argument(
        "--ignore-connected",
        action="store_true",
        help="Ignore directly connected/attached routes.",
    )
    parser.add_argument(
        "--subnet",
        type=str,
        default=None,
        help="Only compare prefixes contained within this CIDR supernet (e.g., 203.0.113.0/24).",
    )
    parser.add_argument(
        "--no-fail",
        action="store_true",
        help="Exit 0 even when discrepancies are detected.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.demo:
        rib_content = DEMO_RIB_CSV
        fib_content = DEMO_FIB_CSV
    else:
        if not args.rib or not args.fib:
            parser.error("Specify both --rib and --fib, or use --demo.")
        try:
            rib_content = args.rib.read_text(encoding="utf-8")
            fib_content = args.fib.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"Error reading input file: {exc}", file=sys.stderr)
            return 1

    subnet_obj = None
    if args.subnet:
        try:
            subnet_obj = ipaddress.ip_network(args.subnet, strict=False)
        except ValueError as exc:
            print(f"Invalid --subnet value: {exc}", file=sys.stderr)
            return 1

    try:
        rib = load_routes(rib_content, args.input_format)
        fib = load_routes(fib_content, args.input_format)
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"Parse error: {exc}", file=sys.stderr)
        return 1

    rib = filter_routes(rib, args.ignore_connected, subnet_obj)
    fib = filter_routes(fib, args.ignore_connected, subnet_obj)

    summary, findings = diff_tables(rib, fib, compare_interface=args.compare_interface)

    if args.format == "json":
        payload: dict[str, Any] = {
            "summary": summary,
            "findings": [
                {
                    "prefix": f.prefix,
                    "category": f.category,
                    "severity": f.severity,
                    "detail": f.detail,
                    "rib_paths": f.rib_paths,
                    "fib_paths": f.fib_paths,
                }
                for f in findings
            ],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(render_text(summary, findings))

    if findings and not args.no_fail and not args.demo:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
