#!/usr/bin/env python3
"""SELinux AVC Denial & TPM 2.0 PCR Integrity Triage Tool.

Python 3.9+ standard library only. Offline analysis helper for:
1. Parsing Linux audit.log `type=AVC` denials and recommending prioritized,
   least-privilege remediations (file relabeling, port labeling, booleans,
   or minimal custom .te module scaffolds) rather than blind `audit2allow`.
2. Diffing TPM 2.0 SHA-256 PCR baselines (JSON or `tpm2_pcrread` output)
   against observed PCR values with TCG PC Client PCR 0-7/14 annotations.

Examples:
    python mac_integrity_triage.py --demo
    python mac_integrity_triage.py avc --log /path/to/audit.log --json
    python mac_integrity_triage.py pcr --baseline golden.json --observed current.json
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

# Well-known TCG PC Client Profile PCR meanings (SHA-256 bank)
PCR_DESCRIPTIONS: Dict[int, Tuple[str, str]] = {
    0: ("SRTM/CRTM & UEFI firmware code", "BIOS/UEFI firmware update or tampering"),
    1: ("Host platform configuration (SMBIOS/UEFI)", "BIOS setting change or hardware swap"),
    2: ("Option ROMs / UEFI drivers", "NIC/GPU/HBA firmware update"),
    3: ("Option ROM configuration", "Peripheral firmware config change"),
    4: ("Boot manager code (shim/GRUB/kernel stub)", "Bootloader/kernel update or bootkit"),
    5: ("GPT partition table & boot configuration", "Partition layout or boot entry change"),
    6: ("Host platform manufacturer specific", "Vendor-specific platform event"),
    7: ("Secure Boot policy (PK/KEK/db/dbx/state)", "Secure Boot toggle or db/dbx update"),
    10: ("Linux IMA runtime measurement aggregate", "Measured file execution/read (expected to extend)"),
    14: ("Shim MOK list, MOKX & MokSBState", "MOK enrolled or deleted via mokutil"),
}

# Target types that typically indicate a mislabeled file rather than a policy gap
MISLABELED_TARGET_TYPES = {
    "default_t",
    "unlabeled_t",
    "user_home_t",
    "admin_home_t",
    "tmp_t",
    "user_tmp_t",
    "var_t",
    "usr_t",
}

# Common SELinux boolean recommendations keyed by (source_type, target_class, perm_subset)
KNOWN_BOOLEANS: List[Tuple[str, str, str, str, str]] = [
    ("httpd_t", "tcp_socket", "name_connect", "httpd_can_network_connect", "Allow web server outbound network connections"),
    ("httpd_t", "file", "read", "httpd_read_user_content", "Allow web server to read user_home_t content (only if intentional)"),
    ("httpd_t", "tcp_socket", "name_connect", "httpd_can_network_connect_db", "Allow web server to connect to database ports"),
    ("named_t", "file", "write", "named_write_master_zones", "Allow BIND to write master zone files"),
    ("ftpd_t", "file", "read", "ftpd_full_access", "Consider narrower samba/ftp booleans before enabling full access"),
]

# Common port type mappings by source domain
DOMAIN_PORT_TYPES: Dict[str, str] = {
    "httpd_t": "http_port_t",
    "mysqld_t": "mysqld_port_t",
    "postgresql_t": "postgresql_port_t",
    "sshd_t": "ssh_port_t",
    "haproxy_t": "http_port_t",
    "nginx_t": "http_port_t",
}

AVC_PERMS_RE = re.compile(r"avc:\s+denied\s+\{\s*([^}]+)\s*\}")
KV_RE = re.compile(r'(\b[a-zA-Z0-9_]+)=("([^"]*)"|([^\s]+))')
PCR_LINE_RE = re.compile(r"^\s*(\d+)\s*:\s*(0x[0-9a-fA-F]+|[0-9a-fA-F]{40,128})\s*$")


@dataclass
class AvcRecord:
    source_context: str
    source_type: str
    target_context: str
    target_type: str
    target_class: str
    permissions: List[str]
    comm: str
    path_or_name: str
    dest_port: Optional[str]
    permissive: bool


@dataclass
class AvcRecommendation:
    category: str  # relabel | port_label | boolean | custom_te
    priority: int
    summary: str
    commands: List[str]
    te_snippet: Optional[str]
    occurrences: int
    source_type: str
    target_type: str
    target_class: str
    permissions: List[str]


def _extract_type(context: str) -> str:
    parts = context.split(":")
    return parts[2] if len(parts) >= 3 else context


def validate_output_path(raw_path: str) -> Path:
    """Validate output path against path traversal outside current working directory."""
    candidate = Path(raw_path)
    if ".." in candidate.parts:
        raise ValueError(f"Refusing output path with parent traversal ('..'): {raw_path}")
    cwd = Path.cwd().resolve()
    resolved = (cwd / candidate).resolve() if not candidate.is_absolute() else candidate.resolve()
    try:
        resolved.relative_to(cwd)
    except ValueError as exc:
        raise ValueError(
            f"Output path must resolve inside current working directory ({cwd}): {resolved}"
        ) from exc
    return resolved


def parse_avc_lines(lines: Sequence[str]) -> List[AvcRecord]:
    """Parse Linux audit.log lines and extract type=AVC denial records."""
    records: List[AvcRecord] = []
    for line in lines:
        if "type=AVC" not in line or "avc:  denied" not in line and "avc: denied" not in line:
            continue
        perms_match = AVC_PERMS_RE.search(line)
        if not perms_match:
            continue
        perms = sorted(set(perms_match.group(1).strip().split()))
        fields: Dict[str, str] = {}
        for match in KV_RE.finditer(line):
            key = match.group(1)
            val = match.group(3) if match.group(3) is not None else match.group(4)
            fields[key] = val

        scontext = fields.get("scontext", "")
        tcontext = fields.get("tcontext", "")
        tclass = fields.get("tclass", "")
        if not (scontext and tcontext and tclass):
            continue

        records.append(
            AvcRecord(
                source_context=scontext,
                source_type=_extract_type(scontext),
                target_context=tcontext,
                target_type=_extract_type(tcontext),
                target_class=tclass,
                permissions=perms,
                comm=fields.get("comm", "unknown"),
                path_or_name=fields.get("path") or fields.get("name") or "",
                dest_port=fields.get("dest"),
                permissive=fields.get("permissive", "0") == "1",
            )
        )
    return records


def triage_avc_records(records: Sequence[AvcRecord]) -> List[AvcRecommendation]:
    """Group AVC records and produce prioritized, least-privilege recommendations."""
    grouped: Dict[Tuple[str, str, str], Dict[str, Any]] = defaultdict(
        lambda: {"perms": set(), "count": 0, "paths": set(), "ports": set()}
    )
    for rec in records:
        key = (rec.source_type, rec.target_type, rec.target_class)
        grouped[key]["perms"].update(rec.permissions)
        grouped[key]["count"] += 1
        if rec.path_or_name:
            grouped[key]["paths"].add(rec.path_or_name)
        if rec.dest_port:
            grouped[key]["ports"].add(rec.dest_port)

    recommendations: List[AvcRecommendation] = []
    for (stype, ttype, tclass), info in sorted(grouped.items()):
        perms = sorted(info["perms"])
        count = info["count"]
        sample_path = sorted(info["paths"])[0] if info["paths"] else "/path/to/resource"
        sample_port = sorted(info["ports"])[0] if info["ports"] else "<port>"

        # 1. Port labeling check
        if tclass in {"tcp_socket", "udp_socket"} and (
            "name_bind" in perms or "name_connect" in perms
        ) and ttype in {"unreserved_port_t", "reserved_port_t", "port_t"}:
            port_type = DOMAIN_PORT_TYPES.get(stype, f"{stype.removesuffix('_t')}_port_t")
            proto = "tcp" if tclass == "tcp_socket" else "udp"
            recommendations.append(
                AvcRecommendation(
                    category="port_label",
                    priority=1,
                    summary=f"Label {proto}/{sample_port} as {port_type} instead of writing a custom .te rule.",
                    commands=[f"semanage port -a -t {port_type} -p {proto} {sample_port}"],
                    te_snippet=None,
                    occurrences=count,
                    source_type=stype,
                    target_type=ttype,
                    target_class=tclass,
                    permissions=perms,
                )
            )
            continue

        # 2. File relabeling check
        if tclass in {"file", "dir", "lnk_file"} and ttype in MISLABELED_TARGET_TYPES:
            expected = f"{stype.removesuffix('_t')}_sys_content_t" if stype == "httpd_t" else f"{stype.removesuffix('_t')}_var_lib_t"
            recommendations.append(
                AvcRecommendation(
                    category="relabel",
                    priority=1,
                    summary=f"Target '{sample_path}' has generic label '{ttype}'. Relabel persistently instead of allowing {stype} -> {ttype}.",
                    commands=[
                        f"semanage fcontext -a -t {expected} '{sample_path}(/.*)?'",
                        f"restorecon -Rv {sample_path}",
                    ],
                    te_snippet=None,
                    occurrences=count,
                    source_type=stype,
                    target_type=ttype,
                    target_class=tclass,
                    permissions=perms,
                )
            )
            continue

        # 3. Known boolean check
        matched_bool = None
        for b_stype, b_class, b_perm, b_name, b_desc in KNOWN_BOOLEANS:
            if stype == b_stype and tclass == b_class and b_perm in perms:
                matched_bool = (b_name, b_desc)
                break
        if matched_bool:
            b_name, b_desc = matched_bool
            recommendations.append(
                AvcRecommendation(
                    category="boolean",
                    priority=2,
                    summary=f"Enable existing SELinux boolean '{b_name}' ({b_desc}).",
                    commands=[
                        f"semanage boolean -l | grep {b_name}",
                        f"setsebool -P {b_name} on",
                    ],
                    te_snippet=None,
                    occurrences=count,
                    source_type=stype,
                    target_type=ttype,
                    target_class=tclass,
                    permissions=perms,
                )
            )
            continue

        # 4. Minimal custom .te scaffold (last resort)
        perm_str = " ".join(perms)
        te_module = (
            f"module custom_{stype.removesuffix('_t')} 1.0;\n\n"
            f"require {{\n"
            f"    type {stype};\n"
            f"    type {ttype};\n"
            f"    class {tclass} {{ {perm_str} }};\n"
            f"}}\n\n"
            f"# Review carefully before compiling; prefer a dedicated target type if {ttype} is broad.\n"
            f"allow {stype} {ttype}:{tclass} {{ {perm_str} }};\n"
        )
        recommendations.append(
            AvcRecommendation(
                category="custom_te",
                priority=3,
                summary=f"No standard relabel/boolean matched {stype} -> {ttype}:{tclass}. Review minimal .te scaffold before installing.",
                commands=[
                    f"checkmodule -M -m -o custom_{stype.removesuffix('_t')}.mod custom_{stype.removesuffix('_t')}.te",
                    f"semodule_package -o custom_{stype.removesuffix('_t')}.pp -m custom_{stype.removesuffix('_t')}.mod",
                    f"semodule -i custom_{stype.removesuffix('_t')}.pp",
                ],
                te_snippet=te_module,
                occurrences=count,
                source_type=stype,
                target_type=ttype,
                target_class=tclass,
                permissions=perms,
            )
        )

    recommendations.sort(key=lambda r: (r.priority, -r.occurrences, r.source_type))
    return recommendations


def parse_pcr_data(text: str) -> Dict[int, str]:
    """Parse PCR values from either JSON ({'0': '0x...'}) or `tpm2_pcrread` text."""
    stripped = text.strip()
    if stripped.startswith("{"):
        raw = json.loads(stripped)
        if isinstance(raw, dict) and "sha256" in raw and isinstance(raw["sha256"], dict):
            raw = raw["sha256"]
        return {int(k): str(v).lower().removeprefix("0x") for k, v in raw.items()}

    pcrs: Dict[int, str] = {}
    for line in stripped.splitlines():
        match = PCR_LINE_RE.match(line)
        if match:
            pcrs[int(match.group(1))] = match.group(2).lower().removeprefix("0x")
    return pcrs


def diff_pcrs(baseline: Dict[int, str], observed: Dict[int, str]) -> List[Dict[str, Any]]:
    """Compare golden TPM 2.0 PCRs against observed PCRs and annotate drift."""
    all_indices = sorted(set(baseline.keys()) | set(observed.keys()))
    results: List[Dict[str, Any]] = []
    for idx in all_indices:
        exp = baseline.get(idx)
        obs = observed.get(idx)
        desc, cause = PCR_DESCRIPTIONS.get(
            idx, ("Platform/OS-defined PCR", "Inspect TPM event log for PCR details")
        )
        if exp is None:
            status = "extra"
        elif obs is None:
            status = "missing"
        elif exp == obs:
            status = "match"
        else:
            status = "drifted"
        results.append(
            {
                "pcr": idx,
                "status": status,
                "component": desc,
                "likely_cause": cause if status != "match" else "Matches golden baseline",
                "baseline": exp,
                "observed": obs,
            }
        )
    return results


SAMPLE_AUDIT_LOG = [
    'type=AVC msg=audit(1734100001.101:412): avc:  denied  { read open getattr } for  pid=2104 comm="nginx" name="index.html" path="/srv/webapp/index.html" dev="dm-0" ino=1048578 scontext=system_u:system_r:httpd_t:s0 tcontext=unconfined_u:object_r:default_t:s0 tclass=file permissive=0',
    'type=AVC msg=audit(1734100002.205:413): avc:  denied  { name_bind } for  pid=2104 comm="nginx" src=8443 dest=8443 scontext=system_u:system_r:httpd_t:s0 tcontext=system_u:object_r:unreserved_port_t:s0 tclass=tcp_socket permissive=0',
    'type=AVC msg=audit(1734100003.310:414): avc:  denied  { name_connect } for  pid=2104 comm="nginx" dest=8080 scontext=system_u:system_r:httpd_t:s0 tcontext=system_u:object_r:http_cache_port_t:s0 tclass=tcp_socket permissive=0',
    'type=AVC msg=audit(1734100004.415:415): avc:  denied  { read } for  pid=3312 comm="metrics-agent" name="status" path="/var/lib/custom_sensor/status" dev="dm-0" ino=991122 scontext=system_u:system_r:metrics_agent_t:s0 tcontext=system_u:object_r:sensor_data_t:s0 tclass=file permissive=1',
]

SAMPLE_BASELINE_PCRS = {
    "0": "a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00",
    "4": "111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000",
    "7": "9999888877776666555544443333222211110000ffffeeeeddddccccbbbbaaaa",
    "14": "0000000000000000000000000000000000000000000000000000000000000000",
}

SAMPLE_OBSERVED_PCRS = {
    "0": "a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00",
    "4": "deadbeef3333444455556666777788889999aaaabbbbccccddddeeeeffff0000",
    "7": "9999888877776666555544443333222211110000ffffeeeeddddccccbbbbaaaa",
    "14": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
}


def format_text_report(
    avc_recs: Optional[List[AvcRecommendation]] = None,
    pcr_diffs: Optional[List[Dict[str, Any]]] = None,
) -> str:
    lines: List[str] = []
    if avc_recs is not None:
        lines.append("=== SELinux AVC Triage Report ===")
        if not avc_recs:
            lines.append("No AVC denials parsed.")
        for i, rec in enumerate(avc_recs, start=1):
            lines.append(
                f"\n[{i}] ({rec.category.upper()}) {rec.source_type} -> {rec.target_type}:{rec.target_class} "
                f"perms={{{' '.join(rec.permissions)}}} (count={rec.occurrences})"
            )
            lines.append(f"    Summary: {rec.summary}")
            for cmd in rec.commands:
                lines.append(f"    Command: {cmd}")
            if rec.te_snippet:
                lines.append("    Minimal .te scaffold:")
                for te_line in rec.te_snippet.splitlines():
                    lines.append(f"      {te_line}")

    if pcr_diffs is not None:
        if lines:
            lines.append("")
        lines.append("=== TPM 2.0 PCR Baseline Diff ===")
        for entry in pcr_diffs:
            lines.append(
                f"PCR {entry['pcr']:>2} [{entry['status'].upper():<7}] {entry['component']} -> {entry['likely_cause']}"
            )
            if entry["status"] != "match":
                lines.append(f"    baseline: {entry['baseline']}")
                lines.append(f"    observed: {entry['observed']}")
    return "\n".join(lines) + "\n"


def emit_output(content: str, output_path: Optional[str]) -> None:
    if output_path:
        safe_path = validate_output_path(output_path)
        safe_path.write_text(content, encoding="utf-8")
        print(f"Wrote report to {safe_path}")
    else:
        sys.stdout.write(content)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="SELinux AVC denial triage and TPM 2.0 PCR baseline diff helper (stdlib only)."
    )
    parser.add_argument("--demo", action="store_true", help="Run offline demo with built-in sample AVC logs and PCR baselines.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")
    parser.add_argument("--output", help="Optional output file path (must stay within current working directory).")

    subparsers = parser.add_subparsers(dest="command")

    avc_parser = subparsers.add_parser("avc", help="Parse and triage SELinux audit.log AVC denials.")
    avc_parser.add_argument("--log", required=True, help="Path to audit.log file.")
    avc_parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    avc_parser.add_argument("--output", help="Optional output file path.")

    pcr_parser = subparsers.add_parser("pcr", help="Diff TPM 2.0 SHA-256 PCR baseline vs observed.")
    pcr_parser.add_argument("--baseline", required=True, help="Path to golden PCR file (JSON or tpm2_pcrread output).")
    pcr_parser.add_argument("--observed", required=True, help="Path to observed PCR file (JSON or tpm2_pcrread output).")
    pcr_parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    pcr_parser.add_argument("--output", help="Optional output file path.")

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.demo:
        avc_recs = triage_avc_records(parse_avc_lines(SAMPLE_AUDIT_LOG))
        pcr_diffs = diff_pcrs(
            parse_pcr_data(json.dumps(SAMPLE_BASELINE_PCRS)),
            parse_pcr_data(json.dumps(SAMPLE_OBSERVED_PCRS)),
        )
        if args.as_json:
            payload = {
                "avc_recommendations": [asdict(r) for r in avc_recs],
                "pcr_diff": pcr_diffs,
            }
            emit_output(json.dumps(payload, indent=2) + "\n", args.output)
        else:
            emit_output(format_text_report(avc_recs=avc_recs, pcr_diffs=pcr_diffs), args.output)
        return 0

    if args.command == "avc":
        log_path = Path(args.log)
        if not log_path.is_file():
            print(f"Error: audit log file not found: {log_path}", file=sys.stderr)
            return 2
        records = parse_avc_lines(log_path.read_text(encoding="utf-8", errors="replace").splitlines())
        recs = triage_avc_records(records)
        if args.as_json:
            emit_output(json.dumps([asdict(r) for r in recs], indent=2) + "\n", args.output)
        else:
            emit_output(format_text_report(avc_recs=recs), args.output)
        return 0

    if args.command == "pcr":
        base_path = Path(args.baseline)
        obs_path = Path(args.observed)
        if not base_path.is_file() or not obs_path.is_file():
            print("Error: both --baseline and --observed files must exist.", file=sys.stderr)
            return 2
        diffs = diff_pcrs(
            parse_pcr_data(base_path.read_text(encoding="utf-8")),
            parse_pcr_data(obs_path.read_text(encoding="utf-8")),
        )
        if args.as_json:
            emit_output(json.dumps(diffs, indent=2) + "\n", args.output)
        else:
            emit_output(format_text_report(pcr_diffs=diffs), args.output)
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
