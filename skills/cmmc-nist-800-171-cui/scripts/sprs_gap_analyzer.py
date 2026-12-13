#!/usr/bin/env python3
"""
SPRS Score Calculator & CMMC 2.0 Level 2 Gap Analyzer.

Reads a JSON or CSV control-status file for the 110 NIST SP 800-171 Rev 2
security requirements, applies DoD Assessment Methodology v1.2.1 weights
(5 / 3 / 1 points; 3.12.4 SSP prerequisite; limited-exception partial
deductions for 3.5.3 and 3.13.11), calculates the SPRS score (110 down to
-203), evaluates 32 CFR Part 170 CMMC Level 2 Conditional Certification /
POA&M eligibility (80% / 88-of-110 minimum, 180-day closeout, and
POA&M-ineligible controls), and outputs a readiness report.

Python 3.9+ standard library only. No third-party dependencies.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple


@dataclass(frozen=True)
class ControlSpec:
    control_id: str
    family: str
    title: str
    weight: int  # 5, 3, 1, or 0 (3.12.4 SSP prerequisite)
    poam_eligible: bool
    limited_exception: bool = False


FAMILIES: Dict[str, str] = {
    "3.1": "Access Control (AC)",
    "3.2": "Awareness and Training (AT)",
    "3.3": "Audit and Accountability (AU)",
    "3.4": "Configuration Management (CM)",
    "3.5": "Identification and Authentication (IA)",
    "3.6": "Incident Response (IR)",
    "3.7": "Maintenance (MA)",
    "3.8": "Media Protection (MP)",
    "3.9": "Personnel Security (PS)",
    "3.10": "Physical Protection (PE)",
    "3.11": "Risk Assessment (RA)",
    "3.12": "Security Assessment (CA)",
    "3.13": "System and Communications Protection (SC)",
    "3.14": "System and Information Integrity (SI)",
}

# All 110 NIST SP 800-171 Rev 2 requirements with DoD Assessment Methodology
# v1.2.1 weights (44 x 5pt = 220, 14 x 3pt = 42, 51 x 1pt = 51, 1 x 0pt = 0;
# total max deduction = 313 -> minimum SPRS score = 110 - 313 = -203).
# POA&M eligibility follows 32 CFR 170.21:
# - No 5-point requirement may be on a POA&M.
# - Specific non-5-point requirements are also POA&M-ineligible:
#   3.1.20, 3.1.22, 3.10.3, 3.10.4, 3.10.5, 3.12.4 (and 3.13.11 if no crypto).
CONTROLS: Tuple[ControlSpec, ...] = (
    # 3.1 Access Control (22)
    ControlSpec("3.1.1", "3.1", "Limit system access to authorized users", 5, False),
    ControlSpec("3.1.2", "3.1", "Limit system access to authorized transactions/functions", 5, False),
    ControlSpec("3.1.3", "3.1", "Control the flow of CUI", 3, True),
    ControlSpec("3.1.4", "3.1", "Separate duties of individuals", 1, True),
    ControlSpec("3.1.5", "3.1", "Employ the principle of least privilege", 3, True),
    ControlSpec("3.1.6", "3.1", "Use non-privileged accounts for nonsecurity functions", 1, True),
    ControlSpec("3.1.7", "3.1", "Prevent non-privileged users from executing privileged functions", 1, True),
    ControlSpec("3.1.8", "3.1", "Limit unsuccessful logon attempts", 1, True),
    ControlSpec("3.1.9", "3.1", "Provide privacy and security notices", 1, True),
    ControlSpec("3.1.10", "3.1", "Use session lock with pattern-hiding displays", 1, True),
    ControlSpec("3.1.11", "3.1", "Terminate user session after defined condition", 1, True),
    ControlSpec("3.1.12", "3.1", "Monitor and control remote access sessions", 5, False),
    ControlSpec("3.1.13", "3.1", "Employ cryptographic mechanisms for remote access", 5, False),
    ControlSpec("3.1.14", "3.1", "Route remote access via managed access control points", 1, True),
    ControlSpec("3.1.15", "3.1", "Authorize remote execution of privileged commands", 1, True),
    ControlSpec("3.1.16", "3.1", "Authorize wireless access prior to allowing connections", 5, False),
    ControlSpec("3.1.17", "3.1", "Protect wireless access using authentication and encryption", 5, False),
    ControlSpec("3.1.18", "3.1", "Control connection of mobile devices", 5, False),
    ControlSpec("3.1.19", "3.1", "Encrypt CUI on mobile devices and mobile computing platforms", 3, True),
    ControlSpec("3.1.20", "3.1", "Verify and control/limit connections to external systems", 1, False),
    ControlSpec("3.1.21", "3.1", "Limit use of portable storage devices on external systems", 1, True),
    ControlSpec("3.1.22", "3.1", "Control CUI posted or processed on publicly accessible systems", 1, False),
    # 3.2 Awareness and Training (3)
    ControlSpec("3.2.1", "3.2", "Ensure managers/users are aware of security risks", 5, False),
    ControlSpec("3.2.2", "3.2", "Ensure personnel are trained to carry out security duties", 5, False),
    ControlSpec("3.2.3", "3.2", "Provide security awareness training on insider threats", 1, True),
    # 3.3 Audit and Accountability (9)
    ControlSpec("3.3.1", "3.3", "Create and retain system audit logs and records", 5, False),
    ControlSpec("3.3.2", "3.3", "Ensure actions of individual users can be uniquely traced", 3, True),
    ControlSpec("3.3.3", "3.3", "Review and update logged events", 1, True),
    ControlSpec("3.3.4", "3.3", "Alert in the event of an audit logging process failure", 1, True),
    ControlSpec("3.3.5", "3.3", "Correlate audit record review, analysis, and reporting", 5, False),
    ControlSpec("3.3.6", "3.3", "Provide audit record reduction and report generation", 1, True),
    ControlSpec("3.3.7", "3.3", "Provide a system capability that compares and synchronizes clocks", 1, True),
    ControlSpec("3.3.8", "3.3", "Protect audit information and audit logging tools", 1, True),
    ControlSpec("3.3.9", "3.3", "Limit management of audit logging functionality", 1, True),
    # 3.4 Configuration Management (9)
    ControlSpec("3.4.1", "3.4", "Establish and maintain baseline configurations and inventories", 5, False),
    ControlSpec("3.4.2", "3.4", "Establish and enforce security configuration settings", 5, False),
    ControlSpec("3.4.3", "3.4", "Track, review, approve/disapprove, and log changes", 1, True),
    ControlSpec("3.4.4", "3.4", "Analyze the security impact of changes prior to implementation", 1, True),
    ControlSpec("3.4.5", "3.4", "Define, document, approve, and enforce physical/logical access for changes", 5, False),
    ControlSpec("3.4.6", "3.4", "Employ the principle of least functionality", 5, False),
    ControlSpec("3.4.7", "3.4", "Restrict, disable, or prevent nonessential programs/functions/ports", 5, False),
    ControlSpec("3.4.8", "3.4", "Apply deny-by-exception or allow-by-exception software policy", 5, False),
    ControlSpec("3.4.9", "3.4", "Control and monitor user-installed software", 1, True),
    # 3.5 Identification and Authentication (11)
    ControlSpec("3.5.1", "3.5", "Identify system users, processes, and devices", 5, False),
    ControlSpec("3.5.2", "3.5", "Authenticate identities of users, processes, or devices", 5, False),
    ControlSpec("3.5.3", "3.5", "Use multifactor authentication for local and network access", 5, False, limited_exception=True),
    ControlSpec("3.5.4", "3.5", "Employ replay-resistant authentication mechanisms", 1, True),
    ControlSpec("3.5.5", "3.5", "Prevent reuse of identifiers for a defined period", 1, True),
    ControlSpec("3.5.6", "3.5", "Disable identifiers after a defined period of inactivity", 1, True),
    ControlSpec("3.5.7", "3.5", "Enforce a minimum password complexity and change of characters", 1, True),
    ControlSpec("3.5.8", "3.5", "Prohibit password reuse for a specified number of generations", 1, True),
    ControlSpec("3.5.9", "3.5", "Allow temporary password use with immediate change", 1, True),
    ControlSpec("3.5.10", "3.5", "Store and transmit only cryptographically-protected passwords", 5, False),
    ControlSpec("3.5.11", "3.5", "Obscure feedback of authentication information", 1, True),
    # 3.6 Incident Response (3)
    ControlSpec("3.6.1", "3.6", "Establish an operational incident-handling capability", 5, False),
    ControlSpec("3.6.2", "3.6", "Track, document, and report incidents to designated officials", 5, False),
    ControlSpec("3.6.3", "3.6", "Test the organizational incident response capability", 1, True),
    # 3.7 Maintenance (6)
    ControlSpec("3.7.1", "3.7", "Perform maintenance on organizational systems", 3, True),
    ControlSpec("3.7.2", "3.7", "Provide controls on tools, techniques, and mechanisms for maintenance", 3, True),
    ControlSpec("3.7.3", "3.7", "Ensure equipment removed for off-site maintenance is sanitized", 1, True),
    ControlSpec("3.7.4", "3.7", "Check media containing diagnostic and test programs for malicious code", 1, True),
    ControlSpec("3.7.5", "3.7", "Require multifactor authentication for nonlocal maintenance", 5, False),
    ControlSpec("3.7.6", "3.7", "Supervise maintenance activities of personnel without access auth", 1, True),
    # 3.8 Media Protection (9)
    ControlSpec("3.8.1", "3.8", "Protect system media containing CUI, both paper and digital", 3, True),
    ControlSpec("3.8.2", "3.8", "Limit access to CUI on system media to authorized users", 3, True),
    ControlSpec("3.8.3", "3.8", "Sanitize or destroy system media containing CUI before disposal", 5, False),
    ControlSpec("3.8.4", "3.8", "Mark media with necessary CUI markings and distribution limitations", 1, True),
    ControlSpec("3.8.5", "3.8", "Control access to media containing CUI and maintain accountability", 1, True),
    ControlSpec("3.8.6", "3.8", "Implement cryptographic mechanisms to protect CUI during transport", 3, True),
    ControlSpec("3.8.7", "3.8", "Control the use of removable media on system components", 5, False),
    ControlSpec("3.8.8", "3.8", "Prohibit the use of portable storage devices without identifiable owner", 3, True),
    ControlSpec("3.8.9", "3.8", "Protect the confidentiality of backup CUI at storage locations", 1, True),
    # 3.9 Personnel Security (2)
    ControlSpec("3.9.1", "3.9", "Screen individuals prior to authorizing access to systems with CUI", 3, True),
    ControlSpec("3.9.2", "3.9", "Ensure CUI and systems are protected during personnel actions", 5, False),
    # 3.10 Physical Protection (6)
    ControlSpec("3.10.1", "3.10", "Limit physical access to systems, equipment, and environments", 5, False),
    ControlSpec("3.10.2", "3.10", "Protect and monitor the physical facility and support infrastructure", 5, False),
    ControlSpec("3.10.3", "3.10", "Escort visitors and monitor visitor activity", 1, False),
    ControlSpec("3.10.4", "3.10", "Maintain audit logs of physical access", 1, False),
    ControlSpec("3.10.5", "3.10", "Control and manage physical access devices", 1, False),
    ControlSpec("3.10.6", "3.10", "Enforce safeguarding measures for CUI at alternate work sites", 1, True),
    # 3.11 Risk Assessment (3)
    ControlSpec("3.11.1", "3.11", "Periodically assess the risk to organizational operations and assets", 3, True),
    ControlSpec("3.11.2", "3.11", "Scan for vulnerabilities in systems and applications periodically", 5, False),
    ControlSpec("3.11.3", "3.11", "Remediate vulnerabilities in accordance with risk assessments", 3, True),
    # 3.12 Security Assessment (4)
    ControlSpec("3.12.1", "3.12", "Periodically assess security controls to determine effectiveness", 5, False),
    ControlSpec("3.12.2", "3.12", "Develop and implement plans of action designed to correct deficiencies", 3, True),
    ControlSpec("3.12.3", "3.12", "Monitor security controls on an ongoing basis", 5, False),
    ControlSpec("3.12.4", "3.12", "Develop, document, and periodically update system security plans", 0, False),
    # 3.13 System and Communications Protection (16)
    ControlSpec("3.13.1", "3.13", "Monitor, control, and protect communications at external boundaries", 5, False),
    ControlSpec("3.13.2", "3.13", "Employ architectural designs and software engineering principles", 5, False),
    ControlSpec("3.13.3", "3.13", "Separate user functionality from system management functionality", 1, True),
    ControlSpec("3.13.4", "3.13", "Prevent unauthorized and unintended information transfer via shared resources", 1, True),
    ControlSpec("3.13.5", "3.13", "Implement subnetworks for publicly accessible system components", 5, False),
    ControlSpec("3.13.6", "3.13", "Deny network communications traffic by default and allow by exception", 5, False),
    ControlSpec("3.13.7", "3.13", "Prevent remote devices from simultaneously establishing non-remote connections", 1, True),
    ControlSpec("3.13.8", "3.13", "Implement cryptographic mechanisms to prevent unauthorized disclosure in transit", 3, True),
    ControlSpec("3.13.9", "3.13", "Terminate network connections associated with communications sessions", 1, True),
    ControlSpec("3.13.10", "3.13", "Establish and manage cryptographic keys for cryptography employed", 1, True),
    ControlSpec("3.13.11", "3.13", "Employ FIPS-validated cryptography when used to protect CUI", 5, False, limited_exception=True),
    ControlSpec("3.13.12", "3.13", "Prohibit remote activation of collaborative computing devices", 1, True),
    ControlSpec("3.13.13", "3.13", "Control and monitor the use of mobile code", 1, True),
    ControlSpec("3.13.14", "3.13", "Control and monitor the use of Voice over Internet Protocol (VoIP)", 1, True),
    ControlSpec("3.13.15", "3.13", "Protect the authenticity of communications sessions", 5, False),
    ControlSpec("3.13.16", "3.13", "Protect the confidentiality of CUI at rest", 3, True),
    # 3.14 System and Information Integrity (7)
    ControlSpec("3.14.1", "3.14", "Identify, report, and correct system flaws in a timely manner", 5, False),
    ControlSpec("3.14.2", "3.14", "Provide protection from malicious code at designated locations", 5, False),
    ControlSpec("3.14.3", "3.14", "Monitor system security alerts and advisories and take action", 1, True),
    ControlSpec("3.14.4", "3.14", "Update malicious code protection mechanisms when new releases available", 3, True),
    ControlSpec("3.14.5", "3.14", "Perform periodic scans of organizational systems and real-time file scans", 3, True),
    ControlSpec("3.14.6", "3.14", "Monitor organizational systems including inbound and outbound traffic", 5, False),
    ControlSpec("3.14.7", "3.14", "Identify unauthorized use of organizational systems", 5, False),
)

CONTROL_MAP: Dict[str, ControlSpec] = {c.control_id: c for c in CONTROLS}

VALID_STATUSES = {
    "met",
    "not_met",
    "not_applicable",
    "partial_remote_only",   # Limited exception for 3.5.3 (-3 instead of -5)
    "partial_non_fips",      # Limited exception for 3.13.11 (-3 instead of -5)
}


def validate_output_path(output_path: str) -> Path:
    """Validate that an output path does not contain path traversal segments."""
    raw = Path(output_path)
    if ".." in raw.parts:
        raise ValueError(f"Refusing output path with parent traversal ('..'): {output_path}")
    resolved = raw.resolve()
    cwd = Path.cwd().resolve()
    if not raw.is_absolute():
        try:
            resolved.relative_to(cwd)
        except ValueError as exc:
            raise ValueError(
                f"Relative output path escapes working directory: {output_path}"
            ) from exc
    return resolved


def load_statuses(input_path: Path) -> Dict[str, str]:
    """Load control statuses from a JSON or CSV file."""
    if not input_path.is_file():
        raise FileNotFoundError(f"Input file not found: {input_path}")

    suffix = input_path.suffix.lower()
    raw_statuses: Dict[str, str] = {}

    if suffix == ".json":
        data = json.loads(input_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "controls" in data and isinstance(data["controls"], dict):
            data = data["controls"]
        if not isinstance(data, dict):
            raise ValueError("JSON input must be an object mapping control_id -> status")
        for cid, val in data.items():
            if isinstance(val, dict):
                status = str(val.get("status", "not_met")).strip().lower()
            else:
                status = str(val).strip().lower()
            raw_statuses[cid.strip()] = status
    elif suffix == ".csv":
        with input_path.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            if not reader.fieldnames or "control_id" not in reader.fieldnames or "status" not in reader.fieldnames:
                raise ValueError("CSV input must contain 'control_id' and 'status' columns")
            for row in reader:
                cid = (row.get("control_id") or "").strip()
                status = (row.get("status") or "not_met").strip().lower()
                if cid:
                    raw_statuses[cid] = status
    else:
        raise ValueError(f"Unsupported input format '{suffix}'. Use .json or .csv")

    unknown_ids = sorted(set(raw_statuses.keys()) - set(CONTROL_MAP.keys()))
    if unknown_ids:
        raise ValueError(f"Unknown NIST 800-171 Rev 2 control IDs: {', '.join(unknown_ids[:10])}")

    for cid, status in raw_statuses.items():
        if status not in VALID_STATUSES:
            raise ValueError(
                f"Invalid status '{status}' for {cid}. Valid values: {sorted(VALID_STATUSES)}"
            )

    return raw_statuses


def build_demo_statuses() -> Dict[str, str]:
    """Build a realistic defense contractor enclave dataset for --demo."""
    statuses = {c.control_id: "met" for c in CONTROLS}
    # Simulate realistic gaps in a CUI enclave preparing for C3PAO assessment
    statuses["3.1.19"] = "not_met"            # 3-pt, POA&M-eligible
    statuses["3.3.4"] = "not_met"             # 1-pt, POA&M-eligible
    statuses["3.5.3"] = "partial_remote_only" # 5-pt limited exception (-3)
    statuses["3.11.3"] = "not_met"            # 3-pt, POA&M-eligible
    statuses["3.13.11"] = "partial_non_fips"  # 5-pt limited exception (-3)
    statuses["3.14.4"] = "not_met"            # 3-pt, POA&M-eligible
    statuses["3.1.20"] = "not_met"            # 1-pt, POA&M-INELIGIBLE under 32 CFR 170.21
    statuses["3.4.8"] = "not_met"             # 5-pt, POA&M-INELIGIBLE
    return statuses


def evaluate(statuses: Dict[str, str]) -> Dict[str, object]:
    """Compute SPRS score, family breakdown, and CMMC Level 2 POA&M eligibility."""
    sprs_score = 110
    total_deductions = 0
    met_count = 0
    na_count = 0
    not_met_count = 0
    ssp_present = statuses.get("3.12.4", "not_met") in ("met", "not_applicable")

    gaps: List[Dict[str, object]] = []
    poam_blockers: List[Dict[str, object]] = []
    poam_eligible_gaps: List[Dict[str, object]] = []
    family_stats: Dict[str, Dict[str, int]] = {
        fam: {"total": 0, "met": 0, "not_met": 0, "deductions": 0}
        for fam in FAMILIES
    }

    for spec in CONTROLS:
        status = statuses.get(spec.control_id, "not_met")
        fstat = family_stats[spec.family]
        fstat["total"] += 1

        deduction = 0
        if status == "met":
            met_count += 1
            fstat["met"] += 1
        elif status == "not_applicable":
            na_count += 1
            met_count += 1  # N/A counts as satisfied for scoring/threshold
            fstat["met"] += 1
        elif status == "partial_remote_only" and spec.control_id == "3.5.3":
            not_met_count += 1
            fstat["not_met"] += 1
            deduction = 3
        elif status == "partial_non_fips" and spec.control_id == "3.13.11":
            not_met_count += 1
            fstat["not_met"] += 1
            deduction = 3
        else:
            not_met_count += 1
            fstat["not_met"] += 1
            deduction = spec.weight

        if deduction > 0 or status not in ("met", "not_applicable"):
            total_deductions += deduction
            fstat["deductions"] += deduction
            entry = {
                "control_id": spec.control_id,
                "family": FAMILIES[spec.family],
                "title": spec.title,
                "status": status,
                "weight": spec.weight,
                "deduction": deduction,
                "poam_eligible": spec.poam_eligible,
            }
            gaps.append(entry)
            if spec.poam_eligible:
                poam_eligible_gaps.append(entry)
            else:
                poam_blockers.append(entry)

    sprs_score = 110 - total_deductions
    pct_met = round((met_count / len(CONTROLS)) * 100.0, 2)
    meets_80_pct = met_count >= 88

    if not ssp_present:
        cmmc_readiness = "BLOCKED (No SSP — 3.12.4 is a mandatory prerequisite)"
    elif not_met_count == 0:
        cmmc_readiness = "FINAL CERTIFICATION READY (110/110 met, SPRS 110)"
    elif meets_80_pct and len(poam_blockers) == 0:
        cmmc_readiness = "CONDITIONAL CERTIFICATION ELIGIBLE (POA&M permitted, 180-day closeout)"
    else:
        reasons = []
        if not meets_80_pct:
            reasons.append(f"below 80% threshold ({met_count}/110 < 88)")
        if poam_blockers:
            reasons.append(f"{len(poam_blockers)} POA&M-ineligible control(s) unmet")
        cmmc_readiness = f"NOT READY ({'; '.join(reasons)})"

    return {
        "sprs_score": sprs_score,
        "max_score": 110,
        "min_score": -203,
        "total_deductions": total_deductions,
        "ssp_present": ssp_present,
        "controls_total": len(CONTROLS),
        "controls_met_or_na": met_count,
        "controls_na": na_count,
        "controls_not_met": not_met_count,
        "percent_met": pct_met,
        "meets_80_percent_threshold": meets_80_pct,
        "cmmc_l2_readiness": cmmc_readiness,
        "poam_blockers": poam_blockers,
        "poam_eligible_gaps": poam_eligible_gaps,
        "family_breakdown": {
            FAMILIES[k]: v for k, v in family_stats.items()
        },
    }


def format_text(report: Dict[str, object]) -> str:
    lines = [
        "=== SPRS & CMMC 2.0 Level 2 Readiness Report ===",
        f"SPRS Score:            {report['sprs_score']} / {report['max_score']} (min {report['min_score']})",
        f"Total Deductions:      -{report['total_deductions']} points",
        f"Controls Met / N/A:    {report['controls_met_or_na']} / {report['controls_total']} ({report['percent_met']}%)",
        f"SSP Present (3.12.4):  {'YES' if report['ssp_present'] else 'NO (BLOCKER)'}",
        f"CMMC L2 Readiness:     {report['cmmc_l2_readiness']}",
        "",
        "--- POA&M-Ineligible Blockers (Must Remediate Before Assessment) ---",
    ]
    blockers = report["poam_blockers"]
    if not blockers:
        lines.append("  None.")
    else:
        for b in blockers:
            lines.append(
                f"  - {b['control_id']} (wt={b['weight']}, ded=-{b['deduction']}, status={b['status']}): {b['title']}"
            )

    lines.append("")
    lines.append("--- POA&M-Eligible Gaps (180-Day Closeout Allowed if >=80% Met) ---")
    eligible = report["poam_eligible_gaps"]
    if not eligible:
        lines.append("  None.")
    else:
        for g in eligible:
            lines.append(
                f"  - {g['control_id']} (wt={g['weight']}, ded=-{g['deduction']}, status={g['status']}): {g['title']}"
            )

    lines.append("")
    lines.append("--- Family Breakdown ---")
    for fam_name, stats in report["family_breakdown"].items():
        lines.append(
            f"  {fam_name:<45} {stats['met']:>2}/{stats['total']:<2} met  (deductions: -{stats['deductions']})"
        )
    return "\n".join(lines)


def format_markdown(report: Dict[str, object]) -> str:
    lines = [
        "# SPRS & CMMC 2.0 Level 2 Readiness Report",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| SPRS Score | **{report['sprs_score']}** / {report['max_score']} (min {report['min_score']}) |",
        f"| Total Deductions | -{report['total_deductions']} |",
        f"| Controls Met / N/A | {report['controls_met_or_na']} / {report['controls_total']} ({report['percent_met']}%) |",
        f"| SSP Present (3.12.4) | {'Yes' if report['ssp_present'] else '**No (Blocker)**'} |",
        f"| CMMC L2 Readiness | {report['cmmc_l2_readiness']} |",
        "",
        "## POA&M-Ineligible Blockers",
        "",
    ]
    blockers = report["poam_blockers"]
    if not blockers:
        lines.append("None.")
    else:
        lines.append("| Control | Weight | Deduction | Status | Requirement |")
        lines.append("| --- | --- | --- | --- | --- |")
        for b in blockers:
            lines.append(
                f"| `{b['control_id']}` | {b['weight']} | -{b['deduction']} | `{b['status']}` | {b['title']} |"
            )

    lines.extend(["", "## POA&M-Eligible Gaps", ""])
    eligible = report["poam_eligible_gaps"]
    if not eligible:
        lines.append("None.")
    else:
        lines.append("| Control | Weight | Deduction | Status | Requirement |")
        lines.append("| --- | --- | --- | --- | --- |")
        for g in eligible:
            lines.append(
                f"| `{g['control_id']}` | {g['weight']} | -{g['deduction']} | `{g['status']}` | {g['title']} |"
            )

    return "\n".join(lines)


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Calculate DoD SPRS score and analyze CMMC 2.0 Level 2 POA&M readiness."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--input",
        type=str,
        help="Path to JSON or CSV file containing NIST SP 800-171 Rev 2 control statuses.",
    )
    group.add_argument(
        "--demo",
        action="store_true",
        help="Run with a built-in realistic defense contractor CUI enclave dataset.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Output report format (default: text).",
    )
    parser.add_argument(
        "--output",
        type=str,
        default=None,
        help="Optional output file path (relative to CWD, no '..' traversal).",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)

    # Sanity check: verify internal weight table sums to 313 (min score -203)
    assert len(CONTROLS) == 110, f"Expected 110 controls, got {len(CONTROLS)}"
    assert sum(c.weight for c in CONTROLS) == 313, "Weight table must sum to 313"

    try:
        if args.demo:
            statuses = build_demo_statuses()
        else:
            statuses = load_statuses(Path(args.input))
        report = evaluate(statuses)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        rendered = json.dumps(report, indent=2)
    elif args.format == "markdown":
        rendered = format_markdown(report)
    else:
        rendered = format_text(report)

    if args.output:
        try:
            out_path = validate_output_path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered + "\n", encoding="utf-8")
            print(f"Report written to {out_path}")
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
    else:
        print(rendered)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
