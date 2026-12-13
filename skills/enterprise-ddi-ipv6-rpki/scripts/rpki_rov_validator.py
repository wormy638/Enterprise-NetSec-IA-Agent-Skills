#!/usr/bin/env python3
"""RFC 6811 RPKI Route Origin Validation (ROV) Simulator.

Evaluates BGP route announcements against a CSV table of Validated ROA Payloads
(VRPs) and classifies each announcement as Valid, Invalid (ASN mismatch, AS0, or
maxLength exceeded), or NotFound per RFC 6811.

Requires Python 3.9+ (standard library only).
"""

from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Union

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


@dataclass(frozen=True)
class ROA:
    prefix: IPNetwork
    max_length: int
    asn: int


@dataclass(frozen=True)
class Announcement:
    prefix: IPNetwork
    origin_asn: int
    note: str = ""


@dataclass
class ValidationResult:
    prefix: str
    origin_asn: str
    state: str
    reason: str
    covering_roas: int
    matched_roa: str
    note: str


DEMO_ROAS_CSV = """prefix,max_length,asn
192.0.2.0/24,24,AS64496
198.51.100.0/23,24,AS64497
203.0.113.0/24,24,AS0
2001:db8:100::/40,48,AS64496
2001:db8:200::/48,48,AS64498
198.51.100.128/25,25,AS64499
"""

DEMO_ANNOUNCEMENTS_CSV = """prefix,origin_asn,note
192.0.2.0/24,AS64496,Exact ROA match
198.51.100.0/24,AS64497,Valid more-specific within maxLength
192.0.2.0/25,AS64496,More-specific exceeding maxLength /24
192.0.2.0/24,AS64510,Hijack - wrong origin ASN
203.0.113.0/24,AS64496,Covered by AS0 ROA (unannounced space)
198.51.100.128/25,AS64499,Overlapping ROAs - one matches so Valid
2001:db8:101::/48,AS64496,Valid IPv6 /48 within /40 maxLength 48
2001:db8:200:100::/56,AS64498,Invalid IPv6 exceeding maxLength 48
2001:db8:999::/48,AS64501,Uncovered IPv6 prefix (NotFound)
"""


def parse_asn(raw: str) -> int:
    """Parse ASN strings like 'AS64496', 'as64496', or '64496'."""
    cleaned = raw.strip().upper()
    if cleaned.startswith("AS"):
        cleaned = cleaned[2:]
    asn = int(cleaned)
    if not (0 <= asn <= 4294967295):
        raise ValueError(f"ASN out of 32-bit range: {raw}")
    return asn


def load_roas(text: str) -> list[ROA]:
    roas: list[ROA] = []
    reader = csv.DictReader(io.StringIO(text))
    required = {"prefix", "max_length", "asn"}
    if not reader.fieldnames or not required.issubset(set(reader.fieldnames)):
        raise ValueError(f"ROAs CSV must contain columns: {sorted(required)}")
    for line_no, row in enumerate(reader, start=2):
        if not row.get("prefix", "").strip():
            continue
        prefix = ipaddress.ip_network(row["prefix"].strip(), strict=True)
        max_len = int(row["max_length"].strip())
        if not (prefix.prefixlen <= max_len <= prefix.max_prefixlen):
            raise ValueError(
                f"ROA line {line_no}: max_length {max_len} invalid for {prefix}"
            )
        asn = parse_asn(row["asn"])
        roas.append(ROA(prefix=prefix, max_length=max_len, asn=asn))
    return roas


def load_announcements(text: str) -> list[Announcement]:
    announcements: list[Announcement] = []
    reader = csv.DictReader(io.StringIO(text))
    required = {"prefix", "origin_asn"}
    if not reader.fieldnames or not required.issubset(set(reader.fieldnames)):
        raise ValueError(f"Announcements CSV must contain columns: {sorted(required)}")
    for row in reader:
        if not row.get("prefix", "").strip():
            continue
        prefix = ipaddress.ip_network(row["prefix"].strip(), strict=True)
        origin_asn = parse_asn(row["origin_asn"])
        note = (row.get("note") or "").strip()
        announcements.append(Announcement(prefix=prefix, origin_asn=origin_asn, note=note))
    return announcements


def validate_announcement(ann: Announcement, roas: list[ROA]) -> ValidationResult:
    """Validate a single BGP announcement against VRPs per RFC 6811."""
    covering = [
        r
        for r in roas
        if r.prefix.version == ann.prefix.version and ann.prefix.subnet_of(r.prefix)
    ]

    if not covering:
        return ValidationResult(
            prefix=str(ann.prefix),
            origin_asn=f"AS{ann.origin_asn}",
            state="NotFound",
            reason="no_covering_roa",
            covering_roas=0,
            matched_roa="-",
            note=ann.note,
        )

    # RFC 6811: Valid if AT LEAST ONE covering VRP matches ASN (!= 0) and length <= maxLength
    for r in covering:
        if r.asn != 0 and r.asn == ann.origin_asn and ann.prefix.prefixlen <= r.max_length:
            return ValidationResult(
                prefix=str(ann.prefix),
                origin_asn=f"AS{ann.origin_asn}",
                state="Valid",
                reason="matched_roa",
                covering_roas=len(covering),
                matched_roa=f"{r.prefix} (max /{r.max_length}, AS{r.asn})",
                note=ann.note,
            )

    # Otherwise Invalid: classify root cause for operator triage
    if any(r.asn != 0 and r.asn == ann.origin_asn for r in covering):
        reason = "invalid_max_length"
    elif all(r.asn == 0 for r in covering):
        reason = "invalid_as0"
    else:
        reason = "invalid_asn"

    return ValidationResult(
        prefix=str(ann.prefix),
        origin_asn=f"AS{ann.origin_asn}",
        state="Invalid",
        reason=reason,
        covering_roas=len(covering),
        matched_roa="-",
        note=ann.note,
    )


def render_table(results: list[ValidationResult]) -> str:
    headers = ["Prefix", "Origin ASN", "State", "Reason", "Covering", "Matched ROA", "Note"]
    rows = [
        [
            r.prefix,
            r.origin_asn,
            r.state,
            r.reason,
            str(r.covering_roas),
            r.matched_roa,
            r.note,
        ]
        for r in results
    ]
    widths = [
        max(len(headers[i]), *(len(row[i]) for row in rows)) if rows else len(headers[i])
        for i in range(len(headers))
    ]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    lines = [fmt.format(*headers), fmt.format(*("-" * w for w in widths))]
    lines.extend(fmt.format(*row) for row in rows)
    counts = {
        state: sum(1 for r in results if r.state == state)
        for state in ("Valid", "Invalid", "NotFound")
    }
    lines.append("")
    lines.append(
        f"Summary: total={len(results)} valid={counts['Valid']} "
        f"invalid={counts['Invalid']} not_found={counts['NotFound']}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate BGP route announcements against RPKI ROAs per RFC 6811."
    )
    parser.add_argument(
        "--roas",
        type=Path,
        help="Path to ROAs CSV (columns: prefix,max_length,asn).",
    )
    parser.add_argument(
        "--announcements",
        type=Path,
        help="Path to BGP announcements CSV (columns: prefix,origin_asn[,note]).",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run with built-in RFC 5737 / RFC 3849 demo ROAs and announcements.",
    )
    parser.add_argument(
        "--format",
        choices=("table", "json", "csv"),
        default="table",
        help="Output format (default: table).",
    )
    parser.add_argument(
        "--fail-on-invalid",
        action="store_true",
        help="Exit with code 2 if any announcement evaluates to Invalid.",
    )
    args = parser.parse_args(argv)

    if args.demo:
        roa_text = DEMO_ROAS_CSV
        ann_text = DEMO_ANNOUNCEMENTS_CSV
    else:
        if not args.roas or not args.announcements:
            parser.error("Provide both --roas and --announcements, or use --demo.")
        roa_text = args.roas.read_text(encoding="utf-8")
        ann_text = args.announcements.read_text(encoding="utf-8")

    try:
        roas = load_roas(roa_text)
        announcements = load_announcements(ann_text)
        results = [validate_announcement(ann, roas) for ann in announcements]
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.format == "table":
        print(render_table(results))
    elif args.format == "json":
        print(json.dumps([asdict(r) for r in results], indent=2))
    elif args.format == "csv":
        writer = csv.DictWriter(
            sys.stdout,
            fieldnames=[
                "prefix",
                "origin_asn",
                "state",
                "reason",
                "covering_roas",
                "matched_roa",
                "note",
            ],
            lineterminator="\n",
        )
        writer.writeheader()
        for r in results:
            writer.writerow(asdict(r))

    if args.fail_on_invalid and any(r.state == "Invalid" for r in results):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
