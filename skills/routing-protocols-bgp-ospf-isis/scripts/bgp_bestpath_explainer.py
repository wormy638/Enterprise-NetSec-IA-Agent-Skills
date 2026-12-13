#!/usr/bin/env python3
"""Explain BGP best-path selection step-by-step from candidate paths in JSON.

Walks eligibility checks and the BGP decision process for Cisco (IOS-XE/IOS-XR/NX-OS),
Juniper Junos, or RFC 4271 profiles, printing which candidate paths survive or are
eliminated at each step and identifying ECMP multipath candidates.

Requires Python 3.9+ (standard library only).

Examples:
  python bgp_bestpath_explainer.py --demo
  python bgp_bestpath_explainer.py --demo --vendor junos
  python bgp_bestpath_explainer.py --input paths.json --always-compare-med --multipath-max 2
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ORIGIN_RANK = {"igp": 0, "i": 0, "egp": 1, "e": 1, "incomplete": 2, "?": 2}
MAX_MED = 4_294_967_295

DEMO_DATA: dict[str, Any] = {
    "prefix": "203.0.113.0/24",
    "local_asn": 64500,
    "local_router_id": "192.0.2.1",
    "local_cluster_id": "192.0.2.1",
    "paths": [
        {
            "id": "path-a-transit-unreach",
            "neighbor_ip": "198.51.100.10",
            "router_id": "192.0.2.10",
            "path_type": "ibgp",
            "next_hop": "192.0.2.250",
            "next_hop_reachable": False,
            "weight": 0,
            "local_pref": 200,
            "locally_originated": False,
            "as_path": [64510],
            "origin": "igp",
            "med": 10,
            "igp_metric": 20,
            "age_seconds": 9000,
            "cluster_list": [],
        },
        {
            "id": "path-b-backup-transit",
            "neighbor_ip": "198.51.100.2",
            "router_id": "198.51.100.2",
            "path_type": "ebgp",
            "next_hop": "198.51.100.2",
            "next_hop_reachable": True,
            "weight": 0,
            "local_pref": 80,
            "locally_originated": False,
            "as_path": [64511],
            "origin": "igp",
            "med": 0,
            "igp_metric": 0,
            "age_seconds": 86400,
            "cluster_list": [],
        },
        {
            "id": "path-c-peer-long-as",
            "neighbor_ip": "192.0.2.21",
            "router_id": "192.0.2.21",
            "path_type": "ibgp",
            "next_hop": "192.0.2.21",
            "next_hop_reachable": True,
            "weight": 0,
            "local_pref": 150,
            "locally_originated": False,
            "as_path": [64501, 64502, 64509],
            "origin": "igp",
            "med": 50,
            "igp_metric": 10,
            "age_seconds": 3600,
            "cluster_list": ["192.0.2.100"],
        },
        {
            "id": "path-d-peer-west-pop",
            "neighbor_ip": "192.0.2.22",
            "router_id": "192.0.2.22",
            "path_type": "ibgp",
            "next_hop": "192.0.2.22",
            "next_hop_reachable": True,
            "weight": 0,
            "local_pref": 150,
            "locally_originated": False,
            "as_path": [64501, 64509],
            "origin": "igp",
            "med": 100,
            "igp_metric": 40,
            "age_seconds": 7200,
            "cluster_list": ["192.0.2.100"],
        },
        {
            "id": "path-e-peer-east-pop",
            "neighbor_ip": "192.0.2.23",
            "router_id": "192.0.2.23",
            "path_type": "ibgp",
            "next_hop": "192.0.2.23",
            "next_hop_reachable": True,
            "weight": 0,
            "local_pref": 150,
            "locally_originated": False,
            "as_path": [64501, 64509],
            "origin": "igp",
            "med": 100,
            "igp_metric": 15,
            "age_seconds": 1800,
            "cluster_list": ["192.0.2.100"],
        },
    ],
}


@dataclass
class BgpPath:
    id: str
    neighbor_ip: str
    router_id: str
    path_type: str = "ibgp"  # ebgp | ibgp | confed-ebgp | local
    next_hop: str = "0.0.0.0"
    next_hop_reachable: bool = True
    weight: int = 0
    local_pref: int = 100
    locally_originated: bool = False
    aigp: int | None = None
    as_path: list[int] = field(default_factory=list)
    as_set_count: int = 0
    origin: str = "igp"
    med: int | None = None
    igp_metric: int = 0
    age_seconds: int = 0
    originator_id: str | None = None
    cluster_list: list[str] = field(default_factory=list)
    rpki_state: str = "not-found"  # valid | not-found | invalid

    @property
    def effective_as_path_len(self) -> int:
        # RFC 4271: each AS_SET counts as 1 regardless of number of ASNs inside it.
        return len(self.as_path) + self.as_set_count

    @property
    def neighbor_as(self) -> int | None:
        return self.as_path[0] if self.as_path else None

    @property
    def effective_router_id(self) -> str:
        return self.originator_id or self.router_id

    @property
    def origin_rank(self) -> int:
        key = self.origin.strip().lower()
        if key not in ORIGIN_RANK:
            raise ValueError(f"Unknown origin value {self.origin!r} on path {self.id}")
        return ORIGIN_RANK[key]


def ip_sort_key(addr: str) -> tuple[int, int]:
    obj = ipaddress.ip_address(addr)
    return (obj.version, int(obj))


def parse_input(raw: dict[str, Any]) -> tuple[str, int | None, str | None, str | None, list[BgpPath]]:
    prefix = str(raw.get("prefix", "unknown"))
    local_asn = raw.get("local_asn")
    local_rid = raw.get("local_router_id")
    local_cid = raw.get("local_cluster_id")
    paths_raw = raw.get("paths")
    if not isinstance(paths_raw, list) or not paths_raw:
        raise ValueError("Input JSON must contain a non-empty 'paths' list.")
    paths: list[BgpPath] = []
    for idx, p in enumerate(paths_raw, start=1):
        paths.append(
            BgpPath(
                id=str(p.get("id", f"path-{idx}")),
                neighbor_ip=str(p.get("neighbor_ip", "0.0.0.0")),
                router_id=str(p.get("router_id", p.get("neighbor_ip", "0.0.0.0"))),
                path_type=str(p.get("path_type", "ibgp")).lower(),
                next_hop=str(p.get("next_hop", p.get("neighbor_ip", "0.0.0.0"))),
                next_hop_reachable=bool(p.get("next_hop_reachable", True)),
                weight=int(p.get("weight", 0)),
                local_pref=int(p.get("local_pref", 100)),
                locally_originated=bool(p.get("locally_originated", False)),
                aigp=int(p["aigp"]) if p.get("aigp") is not None else None,
                as_path=[int(asn) for asn in p.get("as_path", [])],
                as_set_count=int(p.get("as_set_count", 0)),
                origin=str(p.get("origin", "igp")),
                med=int(p["med"]) if p.get("med") is not None else None,
                igp_metric=int(p.get("igp_metric", 0)),
                age_seconds=int(p.get("age_seconds", 0)),
                originator_id=str(p["originator_id"]) if p.get("originator_id") else None,
                cluster_list=[str(c) for c in p.get("cluster_list", [])],
                rpki_state=str(p.get("rpki_state", "not-found")).lower(),
            )
        )
    return prefix, local_asn, local_rid, local_cid, paths


def check_eligibility(
    paths: list[BgpPath],
    local_asn: int | None,
    local_rid: str | None,
    local_cid: str | None,
    drop_rpki_invalid: bool,
) -> tuple[list[BgpPath], list[dict[str, str]]]:
    eligible: list[BgpPath] = []
    rejected: list[dict[str, str]] = []
    for p in paths:
        reasons: list[str] = []
        if not p.next_hop_reachable:
            reasons.append(f"next-hop {p.next_hop} is unreachable")
        if local_asn is not None and local_asn in p.as_path:
            reasons.append(f"AS_PATH contains local ASN {local_asn} (loop)")
        if local_rid and p.originator_id == local_rid:
            reasons.append(f"ORIGINATOR_ID equals local Router-ID {local_rid} (RR loop)")
        if local_cid and local_cid in p.cluster_list:
            reasons.append(f"CLUSTER_LIST contains local Cluster-ID {local_cid} (RR loop)")
        if drop_rpki_invalid and p.rpki_state == "invalid":
            reasons.append("RPKI ROV state is invalid")

        if reasons:
            rejected.append({"id": p.id, "reason": "; ".join(reasons)})
        else:
            eligible.append(p)
    return eligible, rejected


def effective_med(p: BgpPath, missing_as_worst: bool) -> int:
    if p.med is None:
        return MAX_MED if missing_as_worst else 0
    return p.med


def run_step(
    step_name: str,
    candidates: list[BgpPath],
    key_fn: Any,
    prefer_max: bool = False,
    display_fn: Any = None,
) -> tuple[list[BgpPath], dict[str, Any]]:
    values = {p.id: key_fn(p) for p in candidates}
    best_val = max(values.values()) if prefer_max else min(values.values())
    survivors = [p for p in candidates if values[p.id] == best_val]
    eliminated = [p for p in candidates if values[p.id] != best_val]

    fmt = display_fn or (lambda v: v)
    record = {
        "step": step_name,
        "decided": len(eliminated) > 0,
        "winning_value": fmt(best_val),
        "survivors": [p.id for p in survivors],
        "eliminated": [{"id": p.id, "value": fmt(values[p.id])} for p in eliminated],
    }
    return survivors, record


def run_med_step(
    candidates: list[BgpPath],
    always_compare_med: bool,
    missing_as_worst: bool,
) -> tuple[list[BgpPath], dict[str, Any]]:
    if always_compare_med:
        return run_step(
            "MED (lowest, always-compare-med)",
            candidates,
            lambda p: effective_med(p, missing_as_worst),
            prefer_max=False,
        )

    # Deterministic per-neighbor-AS MED comparison (RFC 4271 / deterministic-med)
    groups: dict[int | None, list[BgpPath]] = {}
    for p in candidates:
        groups.setdefault(p.neighbor_as, []).append(p)

    survivors: list[BgpPath] = []
    eliminated: list[dict[str, Any]] = []
    for nbr_as, grp in groups.items():
        best_med = min(effective_med(p, missing_as_worst) for p in grp)
        for p in grp:
            val = effective_med(p, missing_as_worst)
            if val == best_med:
                survivors.append(p)
            else:
                eliminated.append({"id": p.id, "value": f"AS {nbr_as}: MED {val} (best {best_med})"})

    record = {
        "step": "MED (lowest within same neighbor AS)",
        "decided": len(eliminated) > 0,
        "winning_value": "per-neighbor-AS minimum",
        "survivors": [p.id for p in survivors],
        "eliminated": eliminated,
    }
    return survivors, record


def evaluate_best_path(
    paths: list[BgpPath],
    vendor: str,
    always_compare_med: bool,
    med_missing_as_worst: bool,
    as_path_ignore: bool,
    compare_routerid: bool,
    multipath_max: int,
    multipath_relax: bool,
) -> dict[str, Any]:
    candidates = list(paths)
    trace: list[dict[str, Any]] = []
    multipath_candidates: list[str] = []

    def apply(step_name: str, key_fn: Any, prefer_max: bool = False, display_fn: Any = None) -> None:
        nonlocal candidates
        if len(candidates) <= 1:
            return
        candidates, rec = run_step(step_name, candidates, key_fn, prefer_max=prefer_max, display_fn=display_fn)
        trace.append(rec)

    if vendor == "cisco":
        apply("Weight (highest, Cisco local)", lambda p: p.weight, prefer_max=True)

    apply("LOCAL_PREF (highest)", lambda p: p.local_pref, prefer_max=True)

    if vendor == "cisco":
        apply("Locally Originated (local > learned)", lambda p: 1 if p.locally_originated else 0, prefer_max=True, display_fn=lambda v: "local" if v else "learned")

    if any(p.aigp is not None for p in candidates):
        apply("AIGP Metric (lowest, RFC 7311)", lambda p: p.aigp if p.aigp is not None else MAX_MED, prefer_max=False)

    if not as_path_ignore:
        apply("AS_PATH Length (shortest)", lambda p: p.effective_as_path_len, prefer_max=False)

    apply(
        "ORIGIN Code (IGP < EGP < Incomplete)",
        lambda p: p.origin_rank,
        prefer_max=False,
        display_fn=lambda v: {0: "IGP(i)", 1: "EGP(e)", 2: "Incomplete(?)"}[v],
    )

    if len(candidates) > 1:
        candidates, rec = run_med_step(candidates, always_compare_med, med_missing_as_worst)
        trace.append(rec)

    apply(
        "Path Type (eBGP > iBGP/confed-eBGP)",
        lambda p: 0 if p.path_type == "ebgp" else 1,
        prefer_max=False,
        display_fn=lambda v: "eBGP" if v == 0 else "iBGP/confed",
    )

    apply("IGP Metric to Next-Hop (lowest)", lambda p: p.igp_metric, prefer_max=False)

    # Capture ECMP multipath candidates after IGP metric step
    if multipath_max > 1 and len(candidates) > 1:
        ref = candidates[0]
        eligible_ecmp = [
            p
            for p in candidates
            if multipath_relax or p.as_path == ref.as_path
        ]
        multipath_candidates = [p.id for p in eligible_ecmp[:multipath_max]]

    if vendor == "cisco" and not compare_routerid and len(candidates) > 1:
        if all(p.path_type == "ebgp" for p in candidates):
            apply("Oldest eBGP Path (highest age_seconds)", lambda p: p.age_seconds, prefer_max=True)

    apply(
        "Router-ID / ORIGINATOR_ID (lowest)",
        lambda p: ip_sort_key(p.effective_router_id),
        prefer_max=False,
        display_fn=lambda v: str(ipaddress.ip_address(v[1])),
    )

    apply("CLUSTER_LIST Length (shortest)", lambda p: len(p.cluster_list), prefer_max=False)

    apply(
        "Neighbor IP Address (lowest)",
        lambda p: ip_sort_key(p.neighbor_ip),
        prefer_max=False,
        display_fn=lambda v: str(ipaddress.ip_address(v[1])),
    )

    return {
        "best_path": candidates[0].id if candidates else None,
        "multipath_candidates": multipath_candidates,
        "steps": trace,
    }


def render_text(
    prefix: str,
    vendor: str,
    rejected: list[dict[str, str]],
    result: dict[str, Any],
) -> str:
    lines = [
        f"=== BGP Best-Path Explanation ({vendor.upper()}) ===",
        f"Prefix : {prefix}",
        "",
    ]
    if rejected:
        lines.append("--- Ineligible Paths (Excluded Before Best-Path) ---")
        for r in rejected:
            lines.append(f"  [EXCLUDED] {r['id']}: {r['reason']}")
        lines.append("")

    if not result["best_path"]:
        lines.append("RESULT: No eligible BGP paths available.")
        return "\n".join(lines)

    lines.append("--- Decision Steps ---")
    for idx, step in enumerate(result["steps"], start=1):
        status = "DECIDED" if step["decided"] else "TIE"
        lines.append(f"{idx:2d}. [{status}] {step['step']} -> winner value: {step['winning_value']}")
        lines.append(f"    Survivors  : {', '.join(step['survivors'])}")
        if step["eliminated"]:
            elim_str = ", ".join(f"{e['id']} ({e['value']})" for e in step["eliminated"])
            lines.append(f"    Eliminated : {elim_str}")
    lines.append("")
    lines.append(f"BEST PATH : {result['best_path']}")
    if result["multipath_candidates"]:
        lines.append(f"ECMP SET  : {', '.join(result['multipath_candidates'])}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Walk BGP best-path selection step-by-step on candidate paths (JSON).",
    )
    parser.add_argument("--input", type=Path, help="Path to JSON file with candidate BGP paths.")
    parser.add_argument("--demo", action="store_true", help="Run with built-in sample candidate paths.")
    parser.add_argument(
        "--vendor",
        choices=["cisco", "junos", "rfc4271"],
        default="cisco",
        help="Decision profile (default: cisco).",
    )
    parser.add_argument("--always-compare-med", action="store_true", help="Compare MED across different neighbor ASes.")
    parser.add_argument("--med-missing-as-worst", action="store_true", help="Treat missing MED as 4294967295 instead of 0.")
    parser.add_argument("--as-path-ignore", action="store_true", help="Ignore AS_PATH length during best-path.")
    parser.add_argument("--compare-routerid", action="store_true", help="Skip oldest-eBGP path preference (Cisco).")
    parser.add_argument("--drop-rpki-invalid", action="store_true", help="Exclude paths with rpki_state == 'invalid'.")
    parser.add_argument("--multipath-max", type=int, default=1, help="Max ECMP paths to report after IGP metric step.")
    parser.add_argument("--as-path-multipath-relax", action="store_true", help="Allow ECMP across different AS_PATHs of equal length.")
    parser.add_argument("--format", choices=["text", "json"], default="text", help="Output format (default: text).")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.demo:
        raw = DEMO_DATA
    else:
        if not args.input:
            parser.error("Specify --input <file.json> or use --demo.")
        try:
            raw = json.loads(args.input.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"Error reading JSON input: {exc}", file=sys.stderr)
            return 1

    try:
        prefix, local_asn, local_rid, local_cid, paths = parse_input(raw)
        eligible, rejected = check_eligibility(paths, local_asn, local_rid, local_cid, args.drop_rpki_invalid)
        result = evaluate_best_path(
            eligible,
            vendor=args.vendor,
            always_compare_med=args.always_compare_med,
            med_missing_as_worst=args.med_missing_as_worst,
            as_path_ignore=args.as_path_ignore,
            compare_routerid=args.compare_routerid,
            multipath_max=args.multipath_max,
            multipath_relax=args.as_path_multipath_relax,
        )
    except ValueError as exc:
        print(f"Validation error: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        print(
            json.dumps(
                {
                    "prefix": prefix,
                    "vendor": args.vendor,
                    "ineligible": rejected,
                    **result,
                },
                indent=2,
            )
        )
    else:
        print(render_text(prefix, args.vendor, rejected, result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
