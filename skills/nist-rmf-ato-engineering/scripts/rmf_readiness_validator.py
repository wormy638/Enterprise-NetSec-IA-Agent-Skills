#!/usr/bin/env python3
"""FIPS 199 / CNSSI 1253 Categorization & POA&M ATO Readiness Validator.

Validates a system's security categorization (FIPS 199 high-watermark and
CNSSI 1253 independent C/I/A baselines) and audits its Plan of Action and
Milestones (POA&M) for overdue items, missing milestones, missing owners,
and unmitigated Critical/High (CAT I) ATO blockers.

Supports JSON (combined categorization + POA&M) or CSV (POA&M table) input,
plus an offline ``--demo`` mode. Python 3.9+ stdlib only.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

IMPACT_RANK: Dict[str, int] = {"low": 1, "moderate": 2, "high": 3}
RANK_TO_LABEL: Dict[int, str] = {1: "Low", 2: "Moderate", 3: "High"}

SEVERITY_ALIASES: Dict[str, str] = {
    "critical": "Critical",
    "cat i": "Critical",
    "cat 1": "Critical",
    "cat1": "Critical",
    "high": "High",
    "cat ii": "Moderate",
    "cat 2": "Moderate",
    "cat2": "Moderate",
    "moderate": "Moderate",
    "medium": "Moderate",
    "low": "Low",
    "cat iii": "Low",
    "cat 3": "Low",
    "cat3": "Low",
}

CLOSED_STATUSES = {"completed", "closed", "false positive"}
ACCEPTED_STATUSES = {"risk accepted", "accepted"}


def normalize_impact(value: str) -> str:
    """Normalize an impact string to Low, Moderate, or High."""
    key = (value or "").strip().lower()
    if key not in IMPACT_RANK:
        raise ValueError(f"Invalid impact level '{value}'. Expected Low, Moderate, or High.")
    return RANK_TO_LABEL[IMPACT_RANK[key]]


def normalize_severity(value: str) -> str:
    """Normalize severity or DoD CAT string to Critical, High, Moderate, or Low."""
    key = (value or "").strip().lower()
    if key in SEVERITY_ALIASES:
        return SEVERITY_ALIASES[key]
    return value.strip().title() if value else "Unknown"


def parse_date(value: Optional[str]) -> Optional[dt.date]:
    """Parse YYYY-MM-DD date string; return None if empty."""
    if not value or not str(value).strip():
        return None
    text = str(value).strip()
    try:
        return dt.date.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"Invalid ISO date '{text}'. Expected YYYY-MM-DD.") from exc


def validate_output_path(output_path: str) -> Path:
    """Ensure output path does not contain path traversal segments."""
    raw = Path(output_path)
    if ".." in raw.parts:
        raise ValueError("Output path must not contain parent-directory traversal ('..').")
    resolved = raw.resolve()
    cwd = Path.cwd().resolve()
    # Allow writing inside cwd or temp directory only when relative, or explicit safe path without '..'
    if not raw.is_absolute():
        try:
            resolved.relative_to(cwd)
        except ValueError as exc:
            raise ValueError("Relative output path escapes current working directory.") from exc
    return resolved


def evaluate_categorization(
    info_types: List[Dict[str, Any]],
    regime: str = "fips199",
) -> Dict[str, Any]:
    """Compute FIPS 199 high-watermark and CNSSI 1253 C/I/A baseline."""
    if not info_types:
        return {
            "regime": regime,
            "information_type_count": 0,
            "confidentiality": "Unassigned",
            "integrity": "Unassigned",
            "availability": "Unassigned",
            "fips199_high_watermark": "Unassigned",
            "cnssi1253_baseline": "Unassigned",
            "warnings": ["No information types provided; categorization is incomplete."],
        }

    max_c = 1
    max_i = 1
    max_a = 1
    warnings: List[str] = []

    for idx, item in enumerate(info_types, start=1):
        name = item.get("name") or f"InfoType-{idx}"
        c = normalize_impact(str(item.get("confidentiality", "")))
        i = normalize_impact(str(item.get("integrity", "")))
        a = normalize_impact(str(item.get("availability", "")))
        max_c = max(max_c, IMPACT_RANK[c.lower()])
        max_i = max(max_i, IMPACT_RANK[i.lower()])
        max_a = max(max_a, IMPACT_RANK[a.lower()])
        if not item.get("sp800_60_id"):
            warnings.append(f"Information type '{name}' is missing an SP 800-60 identifier.")

    c_label = RANK_TO_LABEL[max_c]
    i_label = RANK_TO_LABEL[max_i]
    a_label = RANK_TO_LABEL[max_a]
    hwm_label = RANK_TO_LABEL[max(max_c, max_i, max_a)]

    return {
        "regime": regime.lower(),
        "information_type_count": len(info_types),
        "confidentiality": c_label,
        "integrity": i_label,
        "availability": a_label,
        "fips199_high_watermark": hwm_label,
        "cnssi1253_baseline": f"C-{c_label} / I-{i_label} / A-{a_label}",
        "notation": f"SC system = {{(confidentiality, {c_label}), (integrity, {i_label}), (availability, {a_label})}}",
        "warnings": warnings,
    }


def evaluate_poam(
    poam_items: List[Dict[str, Any]],
    as_of: dt.date,
) -> Dict[str, Any]:
    """Audit POA&M entries for overdue dates, missing milestones, and ATO blockers."""
    open_count = 0
    closed_count = 0
    accepted_count = 0
    overdue_items: List[Dict[str, Any]] = []
    missing_milestones: List[str] = []
    missing_poc: List[str] = []
    ato_blockers: List[Dict[str, Any]] = []
    severity_counts: Dict[str, int] = {"Critical": 0, "High": 0, "Moderate": 0, "Low": 0, "Unknown": 0}

    for idx, item in enumerate(poam_items, start=1):
        poam_id = str(item.get("poam_id") or f"POAM-{idx:03d}").strip()
        status_raw = str(item.get("status") or "Open").strip()
        status_key = status_raw.lower()
        severity = normalize_severity(str(item.get("severity") or "Unknown"))
        control_id = str(item.get("control_id") or "UNMAPPED").strip()
        poc = str(item.get("poc") or "").strip()
        scd = parse_date(item.get("scheduled_completion_date"))
        milestones = item.get("milestones")
        mitigating = str(item.get("mitigating_factors") or "").strip()
        ram_signed = bool(item.get("risk_acceptance_signed", False))

        if status_key in CLOSED_STATUSES:
            closed_count += 1
            continue

        if status_key in ACCEPTED_STATUSES:
            accepted_count += 1
            if not ram_signed:
                ato_blockers.append(
                    {
                        "poam_id": poam_id,
                        "control_id": control_id,
                        "severity": severity,
                        "reason": "Marked Risk Accepted without AO-signed Risk Acceptance Memo.",
                    }
                )
            continue

        open_count += 1
        severity_counts[severity] = severity_counts.get(severity, 0) + 1

        if not poc:
            missing_poc.append(poam_id)

        has_milestones = False
        if isinstance(milestones, list):
            has_milestones = len([m for m in milestones if str(m).strip()]) > 0
        elif isinstance(milestones, str):
            has_milestones = bool(milestones.strip())
        if not has_milestones:
            missing_milestones.append(poam_id)

        if scd is None:
            overdue_items.append(
                {
                    "poam_id": poam_id,
                    "control_id": control_id,
                    "severity": severity,
                    "scheduled_completion_date": "MISSING",
                    "days_overdue": None,
                }
            )
        elif scd < as_of:
            days_late = (as_of - scd).days
            overdue_items.append(
                {
                    "poam_id": poam_id,
                    "control_id": control_id,
                    "severity": severity,
                    "scheduled_completion_date": scd.isoformat(),
                    "days_overdue": days_late,
                }
            )

        if severity in {"Critical", "High"} and not ram_signed:
            if not mitigating:
                ato_blockers.append(
                    {
                        "poam_id": poam_id,
                        "control_id": control_id,
                        "severity": severity,
                        "reason": f"Open {severity} finding with no documented compensating controls or signed RAM.",
                    }
                )
            elif scd is not None and scd < as_of:
                ato_blockers.append(
                    {
                        "poam_id": poam_id,
                        "control_id": control_id,
                        "severity": severity,
                        "reason": f"Overdue {severity} finding past scheduled completion date ({scd.isoformat()}).",
                    }
                )

    if ato_blockers:
        readiness = "NOT READY (ATO BLOCKERS PRESENT)"
    elif overdue_items or missing_milestones or missing_poc:
        readiness = "CONDITIONAL (REMEDIATE POA&M HYGIENE GAPS)"
    else:
        readiness = "READY FOR AO REVIEW"

    return {
        "as_of": as_of.isoformat(),
        "total_items": len(poam_items),
        "open_items": open_count,
        "closed_items": closed_count,
        "risk_accepted_items": accepted_count,
        "open_by_severity": severity_counts,
        "overdue_or_missing_scd": overdue_items,
        "missing_milestones": missing_milestones,
        "missing_poc": missing_poc,
        "ato_blockers": ato_blockers,
        "ato_readiness": readiness,
    }


def load_csv_poam(path: Path) -> Dict[str, Any]:
    """Load POA&M rows from a CSV file."""
    items: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            milestones_raw = row.get("milestones", "")
            milestones = [m.strip() for m in milestones_raw.split(";") if m.strip()]
            ram_val = str(row.get("risk_acceptance_signed", "")).strip().lower()
            items.append(
                {
                    "poam_id": row.get("poam_id", ""),
                    "control_id": row.get("control_id", ""),
                    "severity": row.get("severity", ""),
                    "status": row.get("status", "Open"),
                    "poc": row.get("poc", ""),
                    "scheduled_completion_date": row.get("scheduled_completion_date", ""),
                    "milestones": milestones,
                    "mitigating_factors": row.get("mitigating_factors", ""),
                    "risk_acceptance_signed": ram_val in {"true", "yes", "1"},
                }
            )
    return {"system_name": path.stem, "regime": "fips199", "information_types": [], "poam_items": items}


def build_demo_payload() -> Dict[str, Any]:
    """Return a realistic offline demo payload for testing."""
    return {
        "system_name": "Mission Telemetry Enclave (MTE-01)",
        "regime": "cnssi1253",
        "overlays": ["Classified Information Overlay", "Privacy Overlay"],
        "information_types": [
            {
                "name": "System and Network Monitoring",
                "sp800_60_id": "C.3.5.1",
                "confidentiality": "Low",
                "integrity": "Moderate",
                "availability": "Low",
            },
            {
                "name": "Mission Command & Control Telemetry",
                "sp800_60_id": "D.1.1",
                "confidentiality": "Moderate",
                "integrity": "High",
                "availability": "Moderate",
            },
        ],
        "poam_items": [
            {
                "poam_id": "POAM-2026-001",
                "control_id": "SI-2",
                "severity": "CAT I",
                "status": "Open",
                "poc": "J. Reyes (ISSO)",
                "scheduled_completion_date": "2026-11-30",
                "milestones": ["Test vendor patch in staging (2026-11-15)", "Deploy to prod (2026-11-28)"],
                "mitigating_factors": "",
                "risk_acceptance_signed": False,
            },
            {
                "poam_id": "POAM-2026-002",
                "control_id": "AU-6",
                "severity": "Moderate",
                "status": "In Progress",
                "poc": "M. Chen (SOC Lead)",
                "scheduled_completion_date": "2027-01-15",
                "milestones": [],
                "mitigating_factors": "Weekly manual SIEM review active.",
                "risk_acceptance_signed": False,
            },
            {
                "poam_id": "POAM-2026-003",
                "control_id": "CM-7",
                "severity": "Low",
                "status": "Completed",
                "poc": "SysAdmin Team",
                "scheduled_completion_date": "2026-10-01",
                "milestones": ["Disabled unused TCP/161"],
                "mitigating_factors": "",
                "risk_acceptance_signed": False,
            },
        ],
    }


def format_text_report(
    system_name: str,
    overlays: List[str],
    cat: Dict[str, Any],
    poam: Dict[str, Any],
) -> str:
    """Render a concise, human-readable readiness summary."""
    lines = [
        f"=== RMF & ATO Readiness Report: {system_name} ===",
        f"As-Of Date            : {poam['as_of']}",
        f"Categorization Regime : {cat['regime'].upper()}",
        f"Information Types     : {cat['information_type_count']}",
        f"FIPS 199 High-Watermark: {cat['fips199_high_watermark']}",
        f"CNSSI 1253 Baseline   : {cat['cnssi1253_baseline']}",
    ]
    if overlays:
        lines.append(f"Applied Overlays      : {', '.join(overlays)}")
    if cat.get("notation"):
        lines.append(f"Categorization Tuple  : {cat['notation']}")
    if cat.get("warnings"):
        lines.append("Categorization Warnings:")
        for w in cat["warnings"]:
            lines.append(f"  - {w}")

    lines.extend(
        [
            "",
            "--- POA&M Summary ---",
            f"Total Items   : {poam['total_items']} (Open: {poam['open_items']}, "
            f"Risk Accepted: {poam['risk_accepted_items']}, Closed: {poam['closed_items']})",
            f"Open Severity : Critical={poam['open_by_severity']['Critical']}, "
            f"High={poam['open_by_severity']['High']}, "
            f"Moderate={poam['open_by_severity']['Moderate']}, "
            f"Low={poam['open_by_severity']['Low']}",
            f"ATO Readiness : {poam['ato_readiness']}",
        ]
    )

    if poam["ato_blockers"]:
        lines.append("\nATO Blockers:")
        for b in poam["ato_blockers"]:
            lines.append(f"  - [{b['severity']}] {b['poam_id']} ({b['control_id']}): {b['reason']}")

    if poam["overdue_or_missing_scd"]:
        lines.append("\nOverdue or Missing SCD:")
        for o in poam["overdue_or_missing_scd"]:
            late = f"{o['days_overdue']}d overdue" if o["days_overdue"] is not None else "SCD missing"
            lines.append(
                f"  - [{o['severity']}] {o['poam_id']} ({o['control_id']}): "
                f"SCD={o['scheduled_completion_date']} ({late})"
            )

    if poam["missing_milestones"]:
        lines.append(f"\nMissing Milestones : {', '.join(poam['missing_milestones'])}")
    if poam["missing_poc"]:
        lines.append(f"Missing POC        : {', '.join(poam['missing_poc'])}")

    return "\n".join(lines) + "\n"


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Validate FIPS 199 / CNSSI 1253 categorization and POA&M ATO readiness."
    )
    parser.add_argument("--input", "-i", help="Path to JSON package file or CSV POA&M file.")
    parser.add_argument("--demo", action="store_true", help="Run with built-in sample data.")
    parser.add_argument(
        "--as-of",
        default=dt.date.today().isoformat(),
        help="Evaluation date in YYYY-MM-DD format (default: today).",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument("--output", "-o", help="Optional safe file path to write the report.")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    if not args.demo and not args.input:
        print("Error: provide --input <file.json|file.csv> or --demo.", file=sys.stderr)
        return 2

    try:
        as_of = parse_date(args.as_of) or dt.date.today()
        if args.demo:
            payload = build_demo_payload()
        else:
            in_path = Path(args.input)
            if not in_path.is_file():
                raise FileNotFoundError(f"Input file not found: {in_path}")
            if in_path.suffix.lower() == ".csv":
                payload = load_csv_poam(in_path)
            else:
                with in_path.open("r", encoding="utf-8") as handle:
                    payload = json.load(handle)

        system_name = str(payload.get("system_name") or "Unnamed System")
        regime = str(payload.get("regime") or "fips199")
        overlays = list(payload.get("overlays") or [])
        cat_result = evaluate_categorization(payload.get("information_types") or [], regime=regime)
        poam_result = evaluate_poam(payload.get("poam_items") or [], as_of=as_of)

        report_obj = {
            "system_name": system_name,
            "overlays": overlays,
            "categorization": cat_result,
            "poam_audit": poam_result,
        }

        if args.format == "json":
            rendered = json.dumps(report_obj, indent=2) + "\n"
        else:
            rendered = format_text_report(system_name, overlays, cat_result, poam_result)

        if args.output:
            safe_out = validate_output_path(args.output)
            safe_out.parent.mkdir(parents=True, exist_ok=True)
            safe_out.write_text(rendered, encoding="utf-8")
            print(f"Report written to {safe_out}")
        else:
            sys.stdout.write(rendered)

        return 0
    except (ValueError, FileNotFoundError, json.JSONDecodeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
