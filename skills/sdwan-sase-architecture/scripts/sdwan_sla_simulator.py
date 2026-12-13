#!/usr/bin/env python3
"""Enterprise SD-WAN SLA Path-Selection Simulator.

Evaluates per-link telemetry samples (latency, jitter, packet loss) against
application SLA classes and steering strategies (lowest-cost, best-quality,
priority, max-bandwidth) and outputs the selected path per application with
explicit reasoning.

Requires Python 3.9+ (standard library only).
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


VALID_STRATEGIES = ("lowest-cost", "best-quality", "priority", "max-bandwidth")


@dataclass
class LinkMetrics:
    """Aggregated telemetry and attributes for a single SD-WAN transport link."""

    name: str
    transport_type: str
    status: str
    cost: int
    priority: int
    bandwidth_mbps: float
    avg_latency_ms: float
    avg_jitter_ms: float
    avg_loss_pct: float
    sample_count: int


@dataclass
class AppSLAClass:
    """Application SLA policy definition."""

    name: str
    max_latency_ms: float
    max_jitter_ms: float
    max_loss_pct: float
    strategy: str = "lowest-cost"
    allowed_transports: list[str] = field(default_factory=list)
    min_bandwidth_mbps: float = 0.0
    fallback_behavior: str = "best-available"  # "best-available" or "drop-strict"


def aggregate_link(raw: dict[str, Any]) -> LinkMetrics:
    """Compute mean latency, jitter, and loss from per-link samples."""
    samples = raw.get("samples", [])
    if samples:
        latencies = [float(s["latency_ms"]) for s in samples]
        jitters = [float(s["jitter_ms"]) for s in samples]
        losses = [float(s["loss_pct"]) for s in samples]
        avg_lat = round(statistics.fmean(latencies), 2)
        avg_jit = round(statistics.fmean(jitters), 2)
        avg_loss = round(statistics.fmean(losses), 2)
        count = len(samples)
    else:
        avg_lat = round(float(raw.get("latency_ms", 0.0)), 2)
        avg_jit = round(float(raw.get("jitter_ms", 0.0)), 2)
        avg_loss = round(float(raw.get("loss_pct", 0.0)), 2)
        count = 1

    return LinkMetrics(
        name=str(raw["name"]),
        transport_type=str(raw.get("transport_type", "dia")).lower(),
        status=str(raw.get("status", "up")).lower(),
        cost=int(raw.get("cost", 10)),
        priority=int(raw.get("priority", 10)),
        bandwidth_mbps=float(raw.get("bandwidth_mbps", 100.0)),
        avg_latency_ms=avg_lat,
        avg_jitter_ms=avg_jit,
        avg_loss_pct=avg_loss,
        sample_count=count,
    )


def quality_score(link: LinkMetrics, app: AppSLAClass) -> float:
    """Normalized penalty score (lower is better) for best-quality & fallback ranking."""
    lat_ratio = link.avg_latency_ms / max(app.max_latency_ms, 1.0)
    jit_ratio = link.avg_jitter_ms / max(app.max_jitter_ms, 1.0)
    loss_ratio = link.avg_loss_pct / max(app.max_loss_pct, 0.1)
    # Weight packet loss highest, followed by jitter and latency.
    return round((loss_ratio * 0.50) + (jit_ratio * 0.30) + (lat_ratio * 0.20), 4)


def evaluate_app(
    app: AppSLAClass,
    links: list[LinkMetrics],
    strategy_override: str | None = None,
) -> dict[str, Any]:
    """Evaluate all links for one application SLA class and select the winning path."""
    strategy = strategy_override or app.strategy
    if strategy not in VALID_STRATEGIES:
        raise ValueError(f"Unsupported strategy '{strategy}' for app '{app.name}'")

    compliant: list[LinkMetrics] = []
    eligible_non_compliant: list[LinkMetrics] = []
    evaluations: list[dict[str, Any]] = []

    for link in links:
        reasons: list[str] = []
        eligible = True

        if link.status != "up":
            reasons.append(f"link status is {link.status}")
            eligible = False
        if app.allowed_transports and link.transport_type not in app.allowed_transports:
            reasons.append(
                f"transport '{link.transport_type}' not in allowed {app.allowed_transports}"
            )
            eligible = False
        if link.bandwidth_mbps < app.min_bandwidth_mbps:
            reasons.append(
                f"bandwidth {link.bandwidth_mbps:.0f}Mbps < min {app.min_bandwidth_mbps:.0f}Mbps"
            )
            eligible = False

        sla_breaches: list[str] = []
        if link.avg_latency_ms > app.max_latency_ms:
            sla_breaches.append(
                f"latency {link.avg_latency_ms}ms > {app.max_latency_ms}ms"
            )
        if link.avg_jitter_ms > app.max_jitter_ms:
            sla_breaches.append(
                f"jitter {link.avg_jitter_ms}ms > {app.max_jitter_ms}ms"
            )
        if link.avg_loss_pct > app.max_loss_pct:
            sla_breaches.append(
                f"loss {link.avg_loss_pct}% > {app.max_loss_pct}%"
            )

        all_reasons = reasons + sla_breaches
        is_compliant = eligible and not sla_breaches

        if is_compliant:
            compliant.append(link)
        elif eligible:
            eligible_non_compliant.append(link)

        evaluations.append(
            {
                "link": link.name,
                "transport": link.transport_type,
                "status": link.status,
                "compliant": is_compliant,
                "eligible": eligible,
                "quality_score": quality_score(link, app),
                "reasons": all_reasons if all_reasons else ["meets all SLA thresholds"],
            }
        )

    fallback_used = False
    chosen_paths: list[str] = []

    if compliant:
        if strategy == "lowest-cost":
            ranked = sorted(
                compliant,
                key=lambda l: (l.cost, l.priority, quality_score(l, app), l.name),
            )
            winner = ranked[0]
            chosen_paths = [winner.name]
            reasoning = (
                f"Selected '{winner.name}' via lowest-cost SLA "
                f"(cost={winner.cost}, lat={winner.avg_latency_ms}ms, "
                f"jit={winner.avg_jitter_ms}ms, loss={winner.avg_loss_pct}%)."
            )
        elif strategy == "best-quality":
            ranked = sorted(
                compliant,
                key=lambda l: (quality_score(l, app), l.cost, l.priority, l.name),
            )
            winner = ranked[0]
            chosen_paths = [winner.name]
            reasoning = (
                f"Selected '{winner.name}' via best-quality score "
                f"(score={quality_score(winner, app)}, lat={winner.avg_latency_ms}ms, "
                f"jit={winner.avg_jitter_ms}ms, loss={winner.avg_loss_pct}%)."
            )
        elif strategy == "priority":
            ranked = sorted(
                compliant,
                key=lambda l: (l.priority, l.cost, quality_score(l, app), l.name),
            )
            winner = ranked[0]
            chosen_paths = [winner.name]
            reasoning = (
                f"Selected '{winner.name}' via highest priority "
                f"(priority={winner.priority}, lat={winner.avg_latency_ms}ms, "
                f"jit={winner.avg_jitter_ms}ms, loss={winner.avg_loss_pct}%)."
            )
        else:  # max-bandwidth
            ranked = sorted(
                compliant,
                key=lambda l: (-l.bandwidth_mbps, l.cost, l.name),
            )
            chosen_paths = [l.name for l in ranked]
            total_bw = sum(l.bandwidth_mbps for l in ranked)
            reasoning = (
                f"Load-balancing across {len(ranked)} SLA-compliant link(s) "
                f"({', '.join(chosen_paths)}; aggregate {total_bw:.0f} Mbps)."
            )
    else:
        fallback_used = True
        if app.fallback_behavior == "drop-strict" or not eligible_non_compliant:
            chosen_paths = ["DROP"]
            if not eligible_non_compliant:
                reasoning = "No eligible UP links available; traffic dropped."
            else:
                reasoning = (
                    "No link meets SLA and fallback_behavior='drop-strict'; "
                    "traffic dropped to prevent degraded experience."
                )
        else:
            ranked = sorted(
                eligible_non_compliant,
                key=lambda l: (quality_score(l, app), l.priority, l.cost, l.name),
            )
            winner = ranked[0]
            chosen_paths = [winner.name]
            reasoning = (
                f"SLA FALLBACK: No eligible link met SLA; selected best-available "
                f"'{winner.name}' (score={quality_score(winner, app)}, "
                f"lat={winner.avg_latency_ms}ms, jit={winner.avg_jitter_ms}ms, "
                f"loss={winner.avg_loss_pct}%)."
            )

    return {
        "application": app.name,
        "strategy": strategy,
        "sla_targets": {
            "max_latency_ms": app.max_latency_ms,
            "max_jitter_ms": app.max_jitter_ms,
            "max_loss_pct": app.max_loss_pct,
        },
        "chosen_paths": chosen_paths,
        "fallback_used": fallback_used,
        "reasoning": reasoning,
        "link_evaluations": evaluations,
    }


def build_demo_scenario() -> dict[str, Any]:
    """Return a realistic enterprise branch SD-WAN + SSE scenario."""
    return {
        "site": "BR-NYC-01 (Dual-DIA + MPLS + 5G + SSE IPsec)",
        "links": [
            {
                "name": "MPLS-Primary",
                "transport_type": "mpls",
                "status": "up",
                "cost": 50,
                "priority": 1,
                "bandwidth_mbps": 100,
                "samples": [
                    {"latency_ms": 22.0, "jitter_ms": 3.0, "loss_pct": 0.0},
                    {"latency_ms": 24.0, "jitter_ms": 4.0, "loss_pct": 0.1},
                    {"latency_ms": 23.0, "jitter_ms": 3.5, "loss_pct": 0.0},
                ],
            },
            {
                "name": "DIA-Fiber-ISP1",
                "transport_type": "dia",
                "status": "up",
                "cost": 10,
                "priority": 2,
                "bandwidth_mbps": 1000,
                "samples": [
                    {"latency_ms": 32.0, "jitter_ms": 35.0, "loss_pct": 2.0},
                    {"latency_ms": 38.0, "jitter_ms": 42.0, "loss_pct": 2.5},
                    {"latency_ms": 35.0, "jitter_ms": 37.0, "loss_pct": 2.1},
                ],
            },
            {
                "name": "DIA-Cable-ISP2",
                "transport_type": "dia",
                "status": "up",
                "cost": 15,
                "priority": 3,
                "bandwidth_mbps": 500,
                "samples": [
                    {"latency_ms": 46.0, "jitter_ms": 7.0, "loss_pct": 0.2},
                    {"latency_ms": 50.0, "jitter_ms": 9.0, "loss_pct": 0.4},
                    {"latency_ms": 48.0, "jitter_ms": 8.0, "loss_pct": 0.3},
                ],
            },
            {
                "name": "LTE-5G-Backup",
                "transport_type": "lte",
                "status": "up",
                "cost": 100,
                "priority": 4,
                "bandwidth_mbps": 50,
                "samples": [
                    {"latency_ms": 160.0, "jitter_ms": 40.0, "loss_pct": 1.4},
                    {"latency_ms": 172.0, "jitter_ms": 45.0, "loss_pct": 1.6},
                ],
            },
            {
                "name": "SSE-IPsec-POP1",
                "transport_type": "sse-ipsec",
                "status": "up",
                "cost": 20,
                "priority": 1,
                "bandwidth_mbps": 250,
                "samples": [
                    {"latency_ms": 34.0, "jitter_ms": 5.5, "loss_pct": 0.1},
                    {"latency_ms": 36.0, "jitter_ms": 6.5, "loss_pct": 0.2},
                ],
            },
            {
                "name": "SSE-IPsec-POP2",
                "transport_type": "sse-ipsec",
                "status": "down",
                "cost": 30,
                "priority": 2,
                "bandwidth_mbps": 250,
                "samples": [
                    {"latency_ms": 0.0, "jitter_ms": 0.0, "loss_pct": 100.0},
                ],
            },
        ],
        "applications": [
            {
                "name": "VoIP-Teams-Audio",
                "max_latency_ms": 150.0,
                "max_jitter_ms": 30.0,
                "max_loss_pct": 1.0,
                "strategy": "best-quality",
                "allowed_transports": ["mpls", "dia", "lte"],
            },
            {
                "name": "Interactive-Video-Zoom",
                "max_latency_ms": 150.0,
                "max_jitter_ms": 30.0,
                "max_loss_pct": 1.5,
                "strategy": "lowest-cost",
                "allowed_transports": ["mpls", "dia"],
            },
            {
                "name": "M365-SaaS-DIA",
                "max_latency_ms": 200.0,
                "max_jitter_ms": 50.0,
                "max_loss_pct": 2.0,
                "strategy": "lowest-cost",
                "allowed_transports": ["dia"],
            },
            {
                "name": "General-Web-SSE",
                "max_latency_ms": 200.0,
                "max_jitter_ms": 50.0,
                "max_loss_pct": 2.0,
                "strategy": "priority",
                "allowed_transports": ["sse-ipsec", "sse-gre"],
            },
            {
                "name": "Bulk-Backup",
                "max_latency_ms": 400.0,
                "max_jitter_ms": 100.0,
                "max_loss_pct": 5.0,
                "strategy": "max-bandwidth",
                "allowed_transports": ["dia", "mpls"],
            },
        ],
    }


def render_table(
    site: str, links: list[LinkMetrics], results: list[dict[str, Any]]
) -> str:
    """Format simulation results as readable plain-text tables."""
    lines: list[str] = []
    lines.append(f"=== SD-WAN SLA Path-Selection Simulation: {site} ===")
    lines.append("")
    lines.append("1. Link Telemetry Summary")
    header = (
        f"{'Link':<18} {'Type':<10} {'Sts':<5} {'Cost':>4} {'Prio':>4} "
        f"{'BW(Mbps)':>8} {'Lat(ms)':>8} {'Jit(ms)':>8} {'Loss(%)':>8}"
    )
    lines.append(header)
    lines.append("-" * len(header))
    for l in links:
        lines.append(
            f"{l.name:<18} {l.transport_type:<10} {l.status:<5} {l.cost:>4} "
            f"{l.priority:>4} {l.bandwidth_mbps:>8.0f} {l.avg_latency_ms:>8.2f} "
            f"{l.avg_jitter_ms:>8.2f} {l.avg_loss_pct:>8.2f}"
        )

    lines.append("")
    lines.append("2. Application Path-Selection Decisions")
    for res in results:
        sla = res["sla_targets"]
        chosen = ", ".join(res["chosen_paths"])
        flag = " [FALLBACK]" if res["fallback_used"] else ""
        lines.append(
            f"\n[{res['application']}] Strategy={res['strategy']} | "
            f"SLA(lat<={sla['max_latency_ms']}ms, jit<={sla['max_jitter_ms']}ms, "
            f"loss<={sla['max_loss_pct']}%) -> CHOSEN: {chosen}{flag}"
        )
        lines.append(f"  Reason: {res['reasoning']}")
        for ev in res["link_evaluations"]:
            mark = "PASS" if ev["compliant"] else ("FAIL" if ev["eligible"] else "SKIP")
            lines.append(
                f"    - {ev['link']:<18} [{mark}] ({'; '.join(ev['reasons'])})"
            )
    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Simulate enterprise SD-WAN application-aware SLA path selection "
            "from per-link telemetry samples."
        )
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--demo",
        action="store_true",
        help="Run with a built-in enterprise branch demo scenario (MPLS, Dual-DIA, LTE, SSE).",
    )
    group.add_argument(
        "--input",
        type=Path,
        help="Path to a JSON scenario file containing 'links' and 'applications'.",
    )
    parser.add_argument(
        "--strategy",
        choices=VALID_STRATEGIES,
        default=None,
        help="Optional override for all applications' steering strategy.",
    )
    parser.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format (default: table).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.demo:
        scenario = build_demo_scenario()
    else:
        try:
            scenario = json.loads(args.input.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"Error reading input file '{args.input}': {exc}", file=sys.stderr)
            return 2

    site = str(scenario.get("site", "Custom SD-WAN Site"))
    links = [aggregate_link(item) for item in scenario.get("links", [])]
    apps = [
        AppSLAClass(
            name=str(a["name"]),
            max_latency_ms=float(a["max_latency_ms"]),
            max_jitter_ms=float(a["max_jitter_ms"]),
            max_loss_pct=float(a["max_loss_pct"]),
            strategy=str(a.get("strategy", "lowest-cost")).lower(),
            allowed_transports=[str(t).lower() for t in a.get("allowed_transports", [])],
            min_bandwidth_mbps=float(a.get("min_bandwidth_mbps", 0.0)),
            fallback_behavior=str(a.get("fallback_behavior", "best-available")).lower(),
        )
        for a in scenario.get("applications", [])
    ]

    if not links or not apps:
        print("Error: scenario must define at least one link and one application.", file=sys.stderr)
        return 2

    results = [evaluate_app(app, links, args.strategy) for app in apps]

    if args.format == "json":
        payload = {
            "site": site,
            "links": [l.__dict__ for l in links],
            "decisions": results,
        }
        print(json.dumps(payload, indent=2))
    else:
        print(render_table(site, links, results))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
