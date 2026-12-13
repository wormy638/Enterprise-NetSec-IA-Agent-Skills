#!/usr/bin/env python3
"""Enterprise NGFW Rulebase Hygiene Analyzer.

Analyzes a normalized CSV or JSON firewall rulebase export (Palo Alto PAN-OS,
Fortinet FortiOS, Cisco ASA/FTD) and detects:
  - Contradictory shadowed rules (earlier rule with opposite action blocks/bypasses later rule)
  - Same-action shadowed rules (unreachable subset covered by earlier broader rule)
  - Exact duplicate / redundant rules
  - Overly permissive allow rules (any-any, any-service/any-app, overly broad CIDRs)
  - Missing security profiles and disabled logging
  - Zero-hit and stale rules (configurable --stale-days threshold)
  - Disabled rule inventory

Python 3.9+ standard library only (no third-party dependencies).

Examples:
    python ngfw_rule_hygiene.py --demo
    python ngfw_rule_hygiene.py --demo --output-format markdown
    python ngfw_rule_hygiene.py --input rules.csv --stale-days 90 --fail-on-critical
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

IPNet = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

ALLOW_ACTIONS = {"allow", "permit", "accept"}
DENY_ACTIONS = {"deny", "drop", "reject", "reset-client", "reset-server", "reset-both"}

SERVICE_ALIASES: Dict[str, Tuple[str, int, int]] = {
    "http": ("tcp", 80, 80),
    "https": ("tcp", 443, 443),
    "ssh": ("tcp", 22, 22),
    "telnet": ("tcp", 23, 23),
    "smtp": ("tcp", 25, 25),
    "dns": ("udp", 53, 53),
    "ntp": ("udp", 123, 123),
    "ldap": ("tcp", 389, 389),
    "ldaps": ("tcp", 636, 636),
    "smb": ("tcp", 445, 445),
    "rdp": ("tcp", 3389, 3389),
    "syslog": ("udp", 514, 514),
    "snmp": ("udp", 161, 161),
    "icmp": ("icmp", 0, 0),
    "ping": ("icmp", 0, 0),
}

SERVICE_RE = re.compile(r"^(tcp|udp|sctp)[/:](\d+)(?:-(\d+))?$", re.IGNORECASE)


@dataclass
class FirewallRule:
    position: int
    name: str
    enabled: bool
    src_zones: Set[str]
    dst_zones: Set[str]
    src_addrs: List[str]
    dst_addrs: List[str]
    services: List[str]
    applications: Set[str]
    action: str  # normalized: "allow" or "deny"
    hit_count: Optional[int] = None
    last_hit_days: Optional[int] = None
    security_profile: str = ""
    log_enabled: bool = True


@dataclass
class Finding:
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    category: str
    rule_position: int
    rule_name: str
    message: str
    related_rule: Optional[str] = None
    recommendation: str = ""


@dataclass
class AuditReport:
    total_rules: int
    enabled_rules: int
    disabled_rules: int
    counts_by_severity: Dict[str, int] = field(default_factory=dict)
    counts_by_category: Dict[str, int] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)


def _split_tokens(value: Any, default: str = "any") -> List[str]:
    if value is None:
        return [default]
    if isinstance(value, (list, tuple, set)):
        raw = [str(v).strip() for v in value if str(v).strip()]
    else:
        text = str(value).strip()
        if not text:
            return [default]
        raw = [tok.strip() for tok in re.split(r"[;,|]", text) if tok.strip()]
    return raw if raw else [default]


def _parse_bool(value: Any, default: bool = True) -> bool:
    if value is None or str(value).strip() == "":
        return default
    if isinstance(value, bool):
        return value
    lowered = str(value).strip().lower()
    if lowered in {"true", "yes", "1", "enabled", "enable", "on"}:
        return True
    if lowered in {"false", "no", "0", "disabled", "disable", "off", "none"}:
        return False
    return default


def _parse_int(value: Any) -> Optional[int]:
    if value is None or str(value).strip() == "":
        return None
    try:
        return int(float(str(value).strip()))
    except ValueError:
        return None


def _normalize_action(value: Any) -> str:
    lowered = str(value or "").strip().lower()
    if lowered in ALLOW_ACTIONS:
        return "allow"
    if lowered in DENY_ACTIONS:
        return "deny"
    return lowered or "deny"


def _normalize_set(tokens: Sequence[str]) -> Set[str]:
    normalized = {t.strip().lower() for t in tokens if t.strip()}
    if not normalized or "any" in normalized or "*" in normalized:
        return {"any"}
    return normalized


def _parse_rule(row: Dict[str, Any], default_pos: int) -> FirewallRule:
    lower_row = {str(k).strip().lower(): v for k, v in row.items() if k is not None}
    pos = _parse_int(lower_row.get("position")) or default_pos
    name = str(lower_row.get("name") or f"rule-{pos}").strip()
    enabled = _parse_bool(lower_row.get("enabled"), default=True)
    src_zones = _normalize_set(_split_tokens(lower_row.get("src_zone"), "any"))
    dst_zones = _normalize_set(_split_tokens(lower_row.get("dst_zone"), "any"))
    src_addrs = [t.lower() for t in _split_tokens(lower_row.get("src_addr"), "any")]
    dst_addrs = [t.lower() for t in _split_tokens(lower_row.get("dst_addr"), "any")]
    services = [t.lower() for t in _split_tokens(lower_row.get("service"), "any")]
    applications = _normalize_set(_split_tokens(lower_row.get("application"), "any"))
    action = _normalize_action(lower_row.get("action"))
    hit_count = _parse_int(lower_row.get("hit_count"))
    last_hit_days = _parse_int(lower_row.get("last_hit_days"))
    sec_profile = str(lower_row.get("security_profile") or "").strip()
    if sec_profile.lower() in {"none", "null", "n/a", "-"}:
        sec_profile = ""
    log_enabled = _parse_bool(lower_row.get("log_enabled"), default=True)

    return FirewallRule(
        position=pos,
        name=name,
        enabled=enabled,
        src_zones=src_zones,
        dst_zones=dst_zones,
        src_addrs=src_addrs,
        dst_addrs=dst_addrs,
        services=services,
        applications=applications,
        action=action,
        hit_count=hit_count,
        last_hit_days=last_hit_days,
        security_profile=sec_profile,
        log_enabled=log_enabled,
    )


def _zones_cover(a: Set[str], b: Set[str]) -> bool:
    if "any" in a:
        return True
    if "any" in b:
        return False
    return b.issubset(a)


def _parse_addr_tokens(
    tokens: Sequence[str],
) -> Tuple[bool, List[ipaddress.IPv4Network], List[ipaddress.IPv6Network], Set[str]]:
    is_any = False
    v4_nets: List[ipaddress.IPv4Network] = []
    v6_nets: List[ipaddress.IPv6Network] = []
    objects: Set[str] = set()

    for tok in tokens:
        t = tok.strip().lower()
        if not t or t in {"any", "*", "all"}:
            is_any = True
            continue
        try:
            net = ipaddress.ip_network(t, strict=False)
            if isinstance(net, ipaddress.IPv4Network):
                if net.prefixlen == 0:
                    is_any = True
                else:
                    v4_nets.append(net)
            else:
                if net.prefixlen == 0:
                    is_any = True
                else:
                    v6_nets.append(net)
        except ValueError:
            objects.add(t)

    collapsed_v4 = list(ipaddress.collapse_addresses(v4_nets)) if v4_nets else []
    collapsed_v6 = list(ipaddress.collapse_addresses(v6_nets)) if v6_nets else []
    return is_any, collapsed_v4, collapsed_v6, objects


def _addrs_cover(a_tokens: Sequence[str], b_tokens: Sequence[str]) -> bool:
    a_any, a_v4, a_v6, a_objs = _parse_addr_tokens(a_tokens)
    if a_any:
        return True
    b_any, b_v4, b_v6, b_objs = _parse_addr_tokens(b_tokens)
    if b_any:
        return False
    if not b_objs.issubset(a_objs):
        return False
    for net in b_v4:
        if not any(net.subnet_of(parent) for parent in a_v4):
            return False
    for net in b_v6:
        if not any(net.subnet_of(parent) for parent in a_v6):
            return False
    return True


def _parse_service(token: str) -> Tuple[str, int, int]:
    t = token.strip().lower()
    if t in {"any", "*", "all", "application-default"}:
        return ("any", 0, 65535) if t != "application-default" else ("app-default", 0, 0)
    if t in SERVICE_ALIASES:
        return SERVICE_ALIASES[t]
    if t in {"tcp", "udp", "sctp"}:
        return (t, 0, 65535)
    if t.endswith("/any") and t.split("/")[0] in {"tcp", "udp", "sctp"}:
        return (t.split("/")[0], 0, 65535)
    match = SERVICE_RE.match(t)
    if match:
        proto = match.group(1).lower()
        start = int(match.group(2))
        end = int(match.group(3)) if match.group(3) else start
        if start > end:
            start, end = end, start
        return (proto, start, end)
    return (f"obj:{t}", 0, 0)


def _services_cover(a_svcs: Sequence[str], b_svcs: Sequence[str]) -> bool:
    parsed_a = [_parse_service(s) for s in a_svcs]
    if any(p == "any" for p, _, _ in parsed_a):
        return True
    parsed_b = [_parse_service(s) for s in b_svcs]
    if any(p == "any" for p, _, _ in parsed_b):
        return False
    for bp, bs, be in parsed_b:
        covered = any(ap == bp and a_s <= bs and be <= a_e for ap, a_s, a_e in parsed_a)
        if not covered:
            return False
    return True


def _rule_subsumes(a: FirewallRule, b: FirewallRule) -> bool:
    return (
        _zones_cover(a.src_zones, b.src_zones)
        and _zones_cover(a.dst_zones, b.dst_zones)
        and _addrs_cover(a.src_addrs, b.src_addrs)
        and _addrs_cover(a.dst_addrs, b.dst_addrs)
        and _services_cover(a.services, b.services)
        and _zones_cover(a.applications, b.applications)
    )


def analyze_rules(
    rules: Sequence[FirewallRule],
    stale_days: int = 90,
    min_ipv4_prefix: int = 8,
) -> AuditReport:
    ordered = sorted(rules, key=lambda r: r.position)
    enabled_rules = [r for r in ordered if r.enabled]
    disabled_rules = [r for r in ordered if not r.enabled]
    findings: List[Finding] = []

    # 1. Disabled rule inventory
    for rule in disabled_rules:
        findings.append(
            Finding(
                severity="LOW",
                category="disabled-rule",
                rule_position=rule.position,
                rule_name=rule.name,
                message="Rule is disabled and should be verified for removal after its soak period.",
                recommendation="Confirm 14-30 day soak period has elapsed with zero incidents, then delete rule and orphaned objects.",
            )
        )

    # 2. Pairwise shadowing & redundancy checks across enabled rules
    for idx, later in enumerate(enabled_rules):
        for earlier in enabled_rules[:idx]:
            if _rule_subsumes(earlier, later):
                mutual = _rule_subsumes(later, earlier)
                if earlier.action != later.action:
                    findings.append(
                        Finding(
                            severity="CRITICAL",
                            category="contradictory-shadow",
                            rule_position=later.position,
                            rule_name=later.name,
                            related_rule=f"#{earlier.position} {earlier.name}",
                            message=(
                                f"Rule action '{later.action}' is completely shadowed by earlier "
                                f"rule #{earlier.position} '{earlier.name}' (action '{earlier.action}')."
                            ),
                            recommendation=(
                                f"Review intent: if '{later.name}' must take precedence, move it above "
                                f"#{earlier.position} '{earlier.name}' or narrow '{earlier.name}'."
                            ),
                        )
                    )
                elif mutual:
                    findings.append(
                        Finding(
                            severity="MEDIUM",
                            category="redundant-duplicate",
                            rule_position=later.position,
                            rule_name=later.name,
                            related_rule=f"#{earlier.position} {earlier.name}",
                            message=(
                                f"Exact duplicate of earlier rule #{earlier.position} '{earlier.name}' "
                                f"with identical match criteria and action '{later.action}'."
                            ),
                            recommendation=f"Disable and remove duplicate rule '{later.name}' after confirming logging/profile parity.",
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            severity="HIGH",
                            category="same-action-shadow",
                            rule_position=later.position,
                            rule_name=later.name,
                            related_rule=f"#{earlier.position} {earlier.name}",
                            message=(
                                f"Unreachable rule: traffic is already matched by broader earlier rule "
                                f"#{earlier.position} '{earlier.name}' (both '{later.action}')."
                            ),
                            recommendation=(
                                f"Either move '{later.name}' above #{earlier.position} if it carries stricter "
                                "security profiles/logging, or disable and remove it."
                            ),
                        )
                    )
                break  # Report the first (highest-precedence) shadowing rule per later rule

    # 3. Per-rule hygiene checks on enabled rules
    for rule in enabled_rules:
        src_any, src_v4, _, _ = _parse_addr_tokens(rule.src_addrs)
        dst_any, dst_v4, _, _ = _parse_addr_tokens(rule.dst_addrs)
        svc_any = any(_parse_service(s)[0] == "any" for s in rule.services)
        app_any = "any" in rule.applications

        if rule.action == "allow":
            if src_any and dst_any:
                findings.append(
                    Finding(
                        severity="CRITICAL",
                        category="overly-permissive-any-any",
                        rule_position=rule.position,
                        rule_name=rule.name,
                        message="Allow rule permits 'any' source to 'any' destination.",
                        recommendation="Restrict source and/or destination to explicit subnets or address groups.",
                    )
                )
            else:
                wide_src = [str(n) for n in src_v4 if n.prefixlen <= min_ipv4_prefix]
                wide_dst = [str(n) for n in dst_v4 if n.prefixlen <= min_ipv4_prefix]
                if wide_src or wide_dst:
                    prefixes = ", ".join(wide_src + wide_dst)
                    findings.append(
                        Finding(
                            severity="HIGH",
                            category="overly-permissive-wide-cidr",
                            rule_position=rule.position,
                            rule_name=rule.name,
                            message=f"Allow rule uses overly broad IPv4 prefix(es) (<= /{min_ipv4_prefix}): {prefixes}.",
                            recommendation="Replace broad supernets with specific application/segment CIDRs.",
                        )
                    )

            if svc_any and app_any:
                findings.append(
                    Finding(
                        severity="HIGH",
                        category="overly-permissive-any-service-app",
                        rule_position=rule.position,
                        rule_name=rule.name,
                        message="Allow rule permits both 'any' service/port and 'any' application.",
                        recommendation="Restrict to explicit App-ID/AVC applications or specific TCP/UDP ports.",
                    )
                )

            if not rule.security_profile:
                findings.append(
                    Finding(
                        severity="MEDIUM",
                        category="missing-security-profile",
                        rule_position=rule.position,
                        rule_name=rule.name,
                        message="Allow rule has no Security Profile / UTM inspection group attached.",
                        recommendation="Attach standard IPS/AV/Anti-Spyware/URL/File-Blocking profile group.",
                    )
                )

        if not rule.log_enabled:
            findings.append(
                Finding(
                    severity="MEDIUM",
                    category="logging-disabled",
                    rule_position=rule.position,
                    rule_name=rule.name,
                    message=f"Session logging is disabled on '{rule.action}' rule.",
                    recommendation="Enable session-end logging (and log forwarding to SIEM) for audit visibility.",
                )
            )

        if rule.hit_count is not None:
            if rule.hit_count == 0:
                findings.append(
                    Finding(
                        severity="MEDIUM",
                        category="zero-hit-rule",
                        rule_position=rule.position,
                        rule_name=rule.name,
                        message="Enabled rule has 0 recorded hits.",
                        recommendation="Verify counter uptime (>= 90 days) and business owner; disable for 14-30 day soak before deleting.",
                    )
                )
            elif rule.last_hit_days is not None and rule.last_hit_days >= stale_days:
                findings.append(
                    Finding(
                        severity="LOW",
                        category="stale-rule",
                        rule_position=rule.position,
                        rule_name=rule.name,
                        message=f"Rule has not been hit in {rule.last_hit_days} days (threshold: {stale_days} days; total hits: {rule.hit_count}).",
                        recommendation="Confirm whether rule serves quarterly/DR traffic; otherwise schedule disable-and-soak decommissioning.",
                    )
                )

    sev_counts: Dict[str, int] = {}
    cat_counts: Dict[str, int] = {}
    for f in findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        cat_counts[f.category] = cat_counts.get(f.category, 0) + 1

    return AuditReport(
        total_rules=len(ordered),
        enabled_rules=len(enabled_rules),
        disabled_rules=len(disabled_rules),
        counts_by_severity=sev_counts,
        counts_by_category=cat_counts,
        findings=findings,
    )


def load_rules_from_file(path: Path, fmt: str = "auto") -> List[FirewallRule]:
    if not path.exists():
        raise FileNotFoundError(f"Input file not found: {path}")
    resolved_fmt = fmt.lower()
    if resolved_fmt == "auto":
        resolved_fmt = "json" if path.suffix.lower() == ".json" else "csv"

    rows: List[Dict[str, Any]] = []
    if resolved_fmt == "json":
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "rules" in data and isinstance(data["rules"], list):
            rows = data["rules"]
        elif isinstance(data, list):
            rows = data
        else:
            raise ValueError("JSON input must be a list of rule objects or {'rules': [...]}.")
    elif resolved_fmt == "csv":
        with path.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            rows = list(reader)
    else:
        raise ValueError(f"Unsupported format: {fmt}")

    return [_parse_rule(row, idx) for idx, row in enumerate(rows, start=1)]


def build_demo_rules() -> List[FirewallRule]:
    """Return a realistic multi-zone enterprise NGFW rulebase for offline testing."""
    demo_rows: List[Dict[str, Any]] = [
        {
            "position": 1,
            "name": "allow-dns-resolvers",
            "enabled": True,
            "src_zone": "trust",
            "dst_zone": "dmz",
            "src_addr": "10.10.20.0/24",
            "dst_addr": "10.10.30.53/32",
            "service": "udp/53;tcp/53",
            "application": "dns",
            "action": "allow",
            "hit_count": 482910,
            "last_hit_days": 0,
            "security_profile": "corp-strict-pg",
            "log_enabled": True,
        },
        {
            "position": 2,
            "name": "allow-corp-web-egress",
            "enabled": True,
            "src_zone": "trust",
            "dst_zone": "untrust",
            "src_addr": "10.10.20.0/24",
            "dst_addr": "any",
            "service": "tcp/80;tcp/443",
            "application": "web-browsing;ssl",
            "action": "allow",
            "hit_count": 1954200,
            "last_hit_days": 0,
            "security_profile": "corp-internet-pg",
            "log_enabled": True,
        },
        {
            "position": 3,
            "name": "deny-bad-partner-web",
            "enabled": True,
            "src_zone": "trust",
            "dst_zone": "untrust",
            "src_addr": "10.10.20.50/32",
            "dst_addr": "198.51.100.44/32",
            "service": "tcp/443",
            "application": "ssl",
            "action": "deny",
            "hit_count": 0,
            "last_hit_days": "",
            "security_profile": "",
            "log_enabled": True,
        },
        {
            "position": 4,
            "name": "allow-finance-https-subset",
            "enabled": True,
            "src_zone": "trust",
            "dst_zone": "untrust",
            "src_addr": "10.10.20.128/25",
            "dst_addr": "203.0.113.10/32",
            "service": "tcp/443",
            "application": "ssl",
            "action": "allow",
            "hit_count": 0,
            "last_hit_days": "",
            "security_profile": "corp-strict-pg",
            "log_enabled": True,
        },
        {
            "position": 5,
            "name": "allow-dns-resolvers-copy",
            "enabled": True,
            "src_zone": "trust",
            "dst_zone": "dmz",
            "src_addr": "10.10.20.0/24",
            "dst_addr": "10.10.30.53/32",
            "service": "udp/53;tcp/53",
            "application": "dns",
            "action": "allow",
            "hit_count": 0,
            "last_hit_days": "",
            "security_profile": "corp-strict-pg",
            "log_enabled": True,
        },
        {
            "position": 6,
            "name": "temp-migration-any-any",
            "enabled": True,
            "src_zone": "trust",
            "dst_zone": "dmz",
            "src_addr": "any",
            "dst_addr": "any",
            "service": "any",
            "application": "any",
            "action": "allow",
            "hit_count": 42,
            "last_hit_days": 145,
            "security_profile": "none",
            "log_enabled": False,
        },
        {
            "position": 7,
            "name": "allow-rfc1918-wide-monitoring",
            "enabled": True,
            "src_zone": "mgmt",
            "dst_zone": "trust",
            "src_addr": "10.0.0.0/8",
            "dst_addr": "10.10.20.0/24",
            "service": "udp/161",
            "application": "snmp",
            "action": "allow",
            "hit_count": 8821,
            "last_hit_days": 1,
            "security_profile": "corp-strict-pg",
            "log_enabled": True,
        },
        {
            "position": 8,
            "name": "allow-legacy-ftp-batch",
            "enabled": True,
            "src_zone": "dmz",
            "dst_zone": "vpn",
            "src_addr": "10.10.30.25/32",
            "dst_addr": "192.0.2.20/32",
            "service": "tcp/21",
            "application": "ftp",
            "action": "allow",
            "hit_count": 0,
            "last_hit_days": "",
            "security_profile": "corp-strict-pg",
            "log_enabled": True,
        },
        {
            "position": 9,
            "name": "decom-2026-09-old-erp",
            "enabled": False,
            "src_zone": "trust",
            "dst_zone": "dmz",
            "src_addr": "10.10.20.0/24",
            "dst_addr": "10.10.30.99/32",
            "service": "tcp/8443",
            "application": "ssl",
            "action": "allow",
            "hit_count": 0,
            "last_hit_days": "",
            "security_profile": "corp-strict-pg",
            "log_enabled": True,
        },
    ]
    return [_parse_rule(r, idx) for idx, r in enumerate(demo_rows, start=1)]


def format_text(report: AuditReport) -> str:
    lines: List[str] = [
        "=== Enterprise NGFW Rulebase Hygiene Report ===",
        f"Total rules: {report.total_rules} | Enabled: {report.enabled_rules} | Disabled: {report.disabled_rules}",
        "Severity summary: "
        + ", ".join(
            f"{sev}={report.counts_by_severity.get(sev, 0)}"
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        ),
        "",
    ]
    if not report.findings:
        lines.append("No rule hygiene findings detected.")
        return "\n".join(lines)

    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    sorted_findings = sorted(
        report.findings,
        key=lambda f: (severity_rank.get(f.severity, 9), f.rule_position, f.category),
    )
    for f in sorted_findings:
        rel = f" (related: {f.related_rule})" if f.related_rule else ""
        lines.append(
            f"[{f.severity}] #{f.rule_position} {f.rule_name} | {f.category}{rel}"
        )
        lines.append(f"  Issue: {f.message}")
        if f.recommendation:
            lines.append(f"  Fix:   {f.recommendation}")
    return "\n".join(lines)


def format_markdown(report: AuditReport) -> str:
    lines: List[str] = [
        "## NGFW Rulebase Hygiene Report",
        "",
        f"- **Total Rules**: {report.total_rules} (Enabled: {report.enabled_rules}, Disabled: {report.disabled_rules})",
        "- **Findings by Severity**: "
        + ", ".join(
            f"{sev}: {report.counts_by_severity.get(sev, 0)}"
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        ),
        "",
        "| Severity | Pos | Rule Name | Category | Details | Recommendation |",
        "|---|---|---|---|---|---|",
    ]
    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    sorted_findings = sorted(
        report.findings,
        key=lambda f: (severity_rank.get(f.severity, 9), f.rule_position, f.category),
    )
    for f in sorted_findings:
        lines.append(
            f"| {f.severity} | {f.rule_position} | `{f.rule_name}` | `{f.category}` | {f.message} | {f.recommendation} |"
        )
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Analyze NGFW CSV/JSON rulebase exports for shadowed, redundant, overly permissive, and zero-hit rules."
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", type=Path, help="Path to CSV or JSON firewall rulebase export.")
    source.add_argument(
        "--demo",
        action="store_true",
        help="Run against a built-in multi-zone demo rulebase.",
    )
    parser.add_argument(
        "--format",
        choices=["auto", "csv", "json"],
        default="auto",
        help="Input file format (default: auto-detect from extension).",
    )
    parser.add_argument(
        "--output-format",
        choices=["text", "json", "markdown"],
        default="text",
        help="Report output format (default: text).",
    )
    parser.add_argument(
        "--stale-days",
        type=int,
        default=90,
        help="Flag rules whose last_hit_days >= this threshold (default: 90).",
    )
    parser.add_argument(
        "--min-ipv4-prefix",
        type=int,
        default=8,
        help="Flag IPv4 CIDRs on allow rules with prefix length <= this value (default: 8).",
    )
    parser.add_argument(
        "--fail-on-critical",
        action="store_true",
        help="Exit with code 2 if any CRITICAL findings are detected.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        rules = build_demo_rules() if args.demo else load_rules_from_file(args.input, args.format)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Error loading rulebase: {exc}", file=sys.stderr)
        return 1

    report = analyze_rules(
        rules,
        stale_days=args.stale_days,
        min_ipv4_prefix=args.min_ipv4_prefix,
    )

    if args.output_format == "json":
        print(json.dumps(asdict(report), indent=2))
    elif args.output_format == "markdown":
        print(format_markdown(report))
    else:
        print(format_text(report))

    if args.fail_on_critical and report.counts_by_severity.get("CRITICAL", 0) > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
