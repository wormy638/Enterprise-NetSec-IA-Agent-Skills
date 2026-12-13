#!/usr/bin/env python3
"""Offline network device configuration compliance checker (stdlib only).

Evaluates JSON regex rule packs against one or more device configuration text
files. Supports whole-config rules (`must_match`, `must_not_match`) as well as
block-scoped rules (`block_start`) for indented CLI dialects (Cisco IOS/IOS-XE,
NX-OS, Arista EOS) and brace-delimited or `set`-format Juniper Junos configs.

Exit codes:
    0 - All rules passed (or only info/warning findings when --strict is unset)
    1 - One or more failing rules (severity critical/high/medium, or any when --strict)
    2 - CLI argument, file I/O, or JSON schema error

Examples:
    python scripts/config_compliance.py --demo
    python scripts/config_compliance.py --rules rules.json --config router1.cfg
    python scripts/config_compliance.py --rules rules.json --config configs/ --format json --strict
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

VALID_TYPES = {"must_match", "must_not_match"}
VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}
FAILING_DEFAULT_SEVERITIES = {"critical", "high", "medium"}


@dataclass
class Rule:
    """Single compliance rule loaded from a JSON rule pack."""

    id: str
    title: str
    rule_type: str
    pattern: str
    severity: str = "high"
    vendor: str = "any"
    block_start: Optional[str] = None
    block_exclude: Optional[str] = None
    remediation: str = ""
    flags: str = "m"


@dataclass
class Finding:
    """Evaluation result for one rule against one device config (or block)."""

    device: str
    rule_id: str
    title: str
    severity: str
    passed: bool
    scope: str
    detail: str
    remediation: str = ""


def _compile_regex(pattern: str, flag_str: str, label: str) -> re.Pattern[str]:
    flags = 0
    for ch in flag_str.lower():
        if ch == "i":
            flags |= re.IGNORECASE
        elif ch == "m":
            flags |= re.MULTILINE
        elif ch == "s":
            flags |= re.DOTALL
        else:
            raise ValueError(f"Unsupported regex flag '{ch}' in {label}")
    try:
        return re.compile(pattern, flags)
    except re.error as exc:
        raise ValueError(f"Invalid regex in {label}: {exc}") from exc


def load_rules(path: Path) -> List[Rule]:
    """Load and validate a JSON rule pack from disk."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed to load rule pack '{path}': {exc}") from exc
    return parse_rule_pack(raw)


def parse_rule_pack(raw: Any) -> List[Rule]:
    """Validate and convert parsed JSON into Rule objects."""
    if not isinstance(raw, dict) or not isinstance(raw.get("rules"), list):
        raise ValueError("Rule pack JSON must be an object containing a 'rules' list.")

    rules: List[Rule] = []
    seen_ids: set[str] = set()
    for idx, entry in enumerate(raw["rules"]):
        if not isinstance(entry, dict):
            raise ValueError(f"Rule at index {idx} must be a JSON object.")
        for req in ("id", "title", "type", "pattern"):
            if req not in entry or not isinstance(entry[req], str) or not entry[req].strip():
                raise ValueError(f"Rule at index {idx} is missing required string field '{req}'.")

        rule_id = entry["id"].strip()
        if rule_id in seen_ids:
            raise ValueError(f"Duplicate rule id '{rule_id}'.")
        seen_ids.add(rule_id)

        rule_type = entry["type"].strip()
        if rule_type not in VALID_TYPES:
            raise ValueError(
                f"Rule '{rule_id}' has invalid type '{rule_type}'. Must be one of {sorted(VALID_TYPES)}."
            )

        severity = str(entry.get("severity", "high")).strip().lower()
        if severity not in VALID_SEVERITIES:
            raise ValueError(
                f"Rule '{rule_id}' has invalid severity '{severity}'. Must be one of {sorted(VALID_SEVERITIES)}."
            )

        rule = Rule(
            id=rule_id,
            title=entry["title"].strip(),
            rule_type=rule_type,
            pattern=entry["pattern"],
            severity=severity,
            vendor=str(entry.get("vendor", "any")).strip().lower(),
            block_start=entry.get("block_start"),
            block_exclude=entry.get("block_exclude"),
            remediation=str(entry.get("remediation", "")).strip(),
            flags=str(entry.get("flags", "m")),
        )
        # Validate regexes eagerly so malformed packs fail fast.
        _compile_regex(rule.pattern, rule.flags, f"rule '{rule.id}' pattern")
        if rule.block_start:
            _compile_regex(rule.block_start, rule.flags, f"rule '{rule.id}' block_start")
        if rule.block_exclude:
            _compile_regex(rule.block_exclude, rule.flags, f"rule '{rule.id}' block_exclude")
        rules.append(rule)
    return rules


def extract_indented_blocks(config_text: str, start_regex: re.Pattern[str]) -> List[Tuple[str, str]]:
    """Extract indented CLI blocks (IOS/IOS-XE/NX-OS/EOS) starting with start_regex.

    Returns a list of (header_line, block_text) tuples.
    """
    lines = config_text.splitlines()
    blocks: List[Tuple[str, str]] = []
    i = 0
    total = len(lines)

    while i < total:
        line = lines[i]
        if start_regex.search(line):
            base_indent = len(line) - len(line.lstrip(" "))
            header = line.strip()
            collected = [line]
            i += 1
            while i < total:
                nxt = lines[i]
                stripped = nxt.strip()
                if not stripped or stripped == "!":
                    break
                indent = len(nxt) - len(nxt.lstrip(" "))
                if indent <= base_indent:
                    break
                collected.append(nxt)
                i += 1
            blocks.append((header, "\n".join(collected)))
        else:
            i += 1
    return blocks


def evaluate_config(
    device_name: str,
    config_text: str,
    rules: Iterable[Rule],
    vendor_filter: Optional[str] = None,
) -> List[Finding]:
    """Evaluate all matching rules against a single device configuration."""
    findings: List[Finding] = []
    vfilter = vendor_filter.lower() if vendor_filter else None

    for rule in rules:
        if vfilter and rule.vendor not in ("any", vfilter):
            continue

        pattern_re = _compile_regex(rule.pattern, rule.flags, f"rule '{rule.id}'")

        if rule.block_start:
            start_re = _compile_regex(rule.block_start, rule.flags, f"rule '{rule.id}' block_start")
            excl_re = (
                _compile_regex(rule.block_exclude, rule.flags, f"rule '{rule.id}' block_exclude")
                if rule.block_exclude
                else None
            )
            blocks = extract_indented_blocks(config_text, start_re)
            if not blocks:
                findings.append(
                    Finding(
                        device=device_name,
                        rule_id=rule.id,
                        title=rule.title,
                        severity=rule.severity,
                        passed=True,
                        scope="global",
                        detail=f"No blocks matched '{rule.block_start}'; rule not applicable.",
                    )
                )
                continue

            for header, block_text in blocks:
                if excl_re and excl_re.search(block_text):
                    continue
                matched = pattern_re.search(block_text)
                if rule.rule_type == "must_match":
                    passed = matched is not None
                    detail = (
                        f"Matched '{matched.group(0).strip()}'"
                        if matched
                        else f"Required pattern '{rule.pattern}' not found in block."
                    )
                else:
                    passed = matched is None
                    detail = (
                        f"Forbidden pattern matched: '{matched.group(0).strip()}'"
                        if matched
                        else "Forbidden pattern absent."
                    )
                findings.append(
                    Finding(
                        device=device_name,
                        rule_id=rule.id,
                        title=rule.title,
                        severity=rule.severity,
                        passed=passed,
                        scope=header,
                        detail=detail,
                        remediation="" if passed else rule.remediation,
                    )
                )
        else:
            matched = pattern_re.search(config_text)
            if rule.rule_type == "must_match":
                passed = matched is not None
                detail = (
                    f"Matched '{matched.group(0).strip()}'"
                    if matched
                    else f"Required pattern '{rule.pattern}' not found."
                )
            else:
                passed = matched is None
                detail = (
                    f"Forbidden pattern matched: '{matched.group(0).strip()}'"
                    if matched
                    else "Forbidden pattern absent."
                )
            findings.append(
                Finding(
                    device=device_name,
                    rule_id=rule.id,
                    title=rule.title,
                    severity=rule.severity,
                    passed=passed,
                    scope="global",
                    detail=detail,
                    remediation="" if passed else rule.remediation,
                )
            )
    return findings


def demo_payload() -> Tuple[Dict[str, Any], Dict[str, Tuple[str, str]]]:
    """Built-in multi-vendor demo rule pack and sample configs (RFC 5737 / private ASN)."""
    rule_pack: Dict[str, Any] = {
        "pack_name": "enterprise-baseline-demo",
        "version": "1.0",
        "rules": [
            {
                "id": "SEC-SSH-001",
                "title": "SSHv2 must be enforced on Cisco IOS-XE",
                "vendor": "ios",
                "type": "must_match",
                "pattern": r"^ip ssh version 2\b",
                "severity": "critical",
                "remediation": "Configure 'ip ssh version 2' globally.",
            },
            {
                "id": "SEC-HTTP-001",
                "title": "Unencrypted HTTP server must be disabled on IOS-XE",
                "vendor": "ios",
                "type": "must_not_match",
                "pattern": r"^ip http server\b",
                "severity": "high",
                "remediation": "Remove 'ip http server' with 'no ip http server'.",
            },
            {
                "id": "SEC-SNMP-001",
                "title": "Default SNMP community strings (public/private) are prohibited",
                "vendor": "any",
                "type": "must_not_match",
                "pattern": r"snmp-server community\s+(public|private)\b",
                "severity": "critical",
                "remediation": "Remove default SNMPv2c communities and migrate to SNMPv3 authPriv.",
            },
            {
                "id": "OPS-NTP-001",
                "title": "At least one RFC 5737/corporate NTP server must be configured",
                "vendor": "any",
                "type": "must_match",
                "pattern": r"^(ntp server|set system ntp server)\s+192\.0\.2\.\d+",
                "severity": "medium",
                "remediation": "Configure corporate NTP servers (e.g., 192.0.2.123).",
            },
            {
                "id": "OPS-INTF-001",
                "title": "Active L3 Ethernet interfaces must have a description",
                "vendor": "ios",
                "type": "must_match",
                "block_start": r"^interface\s+(GigabitEthernet|TenGigabitEthernet|Ethernet)\S+",
                "block_exclude": r"^\s+shutdown\b",
                "pattern": r"^\s+description\s+\S+",
                "severity": "low",
                "remediation": "Add a structured 'description <PEER>:<INTF>:<CIRCUIT>' line.",
            },
            {
                "id": "EOS-API-001",
                "title": "Arista EOS eAPI must use HTTPS and disable plain HTTP",
                "vendor": "eos",
                "type": "must_not_match",
                "block_start": r"^management api http-commands\b",
                "pattern": r"^\s+protocol http\b",
                "severity": "high",
                "remediation": "Run 'no protocol http' under 'management api http-commands'.",
            },
            {
                "id": "JUNOS-NETCONF-001",
                "title": "Juniper Junos must enable NETCONF over SSH",
                "vendor": "junos",
                "type": "must_match",
                "pattern": r"^set system services netconf ssh\b",
                "severity": "medium",
                "remediation": "Configure 'set system services netconf ssh'.",
            },
        ],
    }

    configs: Dict[str, Tuple[str, str]] = {
        "core-rtr1.ios.cfg": (
            "ios",
            "\n".join(
                [
                    "hostname core-rtr1",
                    "ip ssh version 2",
                    "no ip http server",
                    "ntp server 192.0.2.123",
                    "snmp-server community public RO",
                    "!",
                    "interface GigabitEthernet0/0/0",
                    " description UPLINK:spine1:Eth1",
                    " ip address 198.51.100.1 255.255.255.252",
                    "!",
                    "interface GigabitEthernet0/0/1",
                    " ip address 203.0.113.1 255.255.255.252",
                    "!",
                    "interface GigabitEthernet0/0/2",
                    " shutdown",
                    "!",
                ]
            ),
        ),
        "leaf1.eos.cfg": (
            "eos",
            "\n".join(
                [
                    "hostname leaf1",
                    "ntp server 192.0.2.123",
                    "!",
                    "management api http-commands",
                    "   protocol https",
                    "   no protocol http",
                    "   no shutdown",
                    "!",
                    "router bgp 65101",
                    "   router-id 192.0.2.11",
                    "!",
                ]
            ),
        ),
        "edge1.junos.set": (
            "junos",
            "\n".join(
                [
                    "set system host-name edge1",
                    "set system services ssh protocol-version v2",
                    "set system services netconf ssh",
                    "set system ntp server 192.0.2.123",
                    "set routing-options autonomous-system 65200",
                ]
            ),
        ),
    }
    return rule_pack, configs


def discover_config_files(target: Path) -> List[Path]:
    """Return a single file or sorted list of config files under a directory."""
    if target.is_file():
        return [target]
    if target.is_dir():
        exts = {".cfg", ".conf", ".txt", ".set"}
        files = [p for p in sorted(target.rglob("*")) if p.is_file() and p.suffix.lower() in exts]
        if not files:
            raise ValueError(f"No config files ({', '.join(sorted(exts))}) found in '{target}'.")
        return files
    raise ValueError(f"Config path does not exist: '{target}'.")


def format_text(findings: List[Finding]) -> str:
    """Render findings as a compact, human-readable compliance report."""
    lines: List[str] = []
    passed_count = sum(1 for f in findings if f.passed)
    failed_count = len(findings) - passed_count
    lines.append(f"Compliance Summary: {passed_count} passed, {failed_count} failed ({len(findings)} checks)")
    lines.append("-" * 78)

    for f in findings:
        status = "PASS" if f.passed else "FAIL"
        lines.append(f"[{status}] [{f.severity.upper():8s}] {f.device} | {f.rule_id} ({f.scope}): {f.title}")
        if not f.passed:
            lines.append(f"       Detail     : {f.detail}")
            if f.remediation:
                lines.append(f"       Remediation: {f.remediation}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Evaluate JSON regex compliance rule packs against network device configs.",
    )
    parser.add_argument("--rules", type=Path, help="Path to JSON rule pack file.")
    parser.add_argument("--config", type=Path, help="Path to a device config file or directory of configs.")
    parser.add_argument(
        "--vendor",
        type=str,
        default=None,
        help="Optional vendor filter (e.g., ios, eos, nxos, junos). Rules with vendor='any' always run.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat low/info failures as non-zero exit code (default fails on critical/high/medium).",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run built-in multi-vendor demo rule pack against sample IOS-XE, EOS, and Junos configs.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        findings: List[Finding] = []
        if args.demo:
            raw_pack, sample_configs = demo_payload()
            rules = parse_rule_pack(raw_pack)
            for dev_name, (dev_vendor, cfg_text) in sample_configs.items():
                findings.extend(evaluate_config(dev_name, cfg_text, rules, vendor_filter=dev_vendor))
        else:
            if not args.rules or not args.config:
                parser.error("Provide both --rules and --config, or run with --demo.")
            rules = load_rules(args.rules)
            for cfg_path in discover_config_files(args.config):
                cfg_text = cfg_path.read_text(encoding="utf-8", errors="replace")
                findings.extend(evaluate_config(cfg_path.name, cfg_text, rules, vendor_filter=args.vendor))
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        payload = {
            "summary": {
                "total": len(findings),
                "passed": sum(1 for f in findings if f.passed),
                "failed": sum(1 for f in findings if not f.passed),
            },
            "findings": [asdict(f) for f in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(format_text(findings))

    failing = [
        f
        for f in findings
        if not f.passed and (args.strict or f.severity in FAILING_DEFAULT_SEVERITIES)
    ]
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main())
