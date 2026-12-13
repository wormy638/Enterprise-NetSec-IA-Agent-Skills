#!/usr/bin/env python3
"""DISA STIG & SCAP Findings Analyzer (stdlib-only, Python 3.9+).

Parses STIG Viewer CKL (XML), STIG Viewer 3 CKLB (JSON), SCAP XCCDF results
(XML), or generic JSON STIG findings. Computes CAT I/II/III status counts
(Open, NotAFinding, Not_Applicable, Not_Reviewed), compliance percentage,
ATO readiness status, and generates a prioritized remediation & POA&M summary.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import date, timedelta
import json
from pathlib import Path
import re
import sys
from typing import Any, Dict, List
import xml.etree.ElementTree as ET


SEVERITY_TO_CAT = {
    "high": "CAT I",
    "cat i": "CAT I",
    "cat1": "CAT I",
    "cat_i": "CAT I",
    "medium": "CAT II",
    "cat ii": "CAT II",
    "cat2": "CAT II",
    "cat_ii": "CAT II",
    "low": "CAT III",
    "cat iii": "CAT III",
    "cat3": "CAT III",
    "cat_iii": "CAT III",
}

STATUS_NORMALIZATION = {
    "open": "Open",
    "fail": "Open",
    "failed": "Open",
    "notafinding": "NotAFinding",
    "not_a_finding": "NotAFinding",
    "pass": "NotAFinding",
    "passed": "NotAFinding",
    "fixed": "NotAFinding",
    "not_applicable": "Not_Applicable",
    "notapplicable": "Not_Applicable",
    "not_reviewed": "Not_Reviewed",
    "notreviewed": "Not_Reviewed",
    "notchecked": "Not_Reviewed",
    "informational": "Not_Reviewed",
    "unknown": "Not_Reviewed",
    "error": "Not_Reviewed",
}

CAT_SLA_DAYS = {
    "CAT I": 30,
    "CAT II": 90,
    "CAT III": 180,
}

CAT_ORDER = {"CAT I": 1, "CAT II": 2, "CAT III": 3}


def normalize_cat(raw_severity: str) -> str:
    key = (raw_severity or "").strip().lower()
    return SEVERITY_TO_CAT.get(key, "CAT II")


def normalize_status(raw_status: str) -> str:
    key = (raw_status or "").strip().lower().replace(" ", "_")
    return STATUS_NORMALIZATION.get(key, "Not_Reviewed")


def strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def parse_ckl(xml_root: ET.Element) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for vuln in xml_root.iter("VULN"):
        data: Dict[str, str] = {}
        for sd in vuln.findall("STIG_DATA"):
            attr = sd.findtext("VULN_ATTRIBUTE", default="").strip()
            val = sd.findtext("ATTRIBUTE_DATA", default="").strip()
            if attr:
                data[attr] = val
        status = normalize_status(vuln.findtext("STATUS", default="Not_Reviewed"))
        sev_override = vuln.findtext("SEVERITY_OVERRIDE", default="").strip()
        raw_sev = sev_override if sev_override else data.get("Severity", "medium")
        findings.append(
            {
                "vuln_id": data.get("Vuln_Num", "UNKNOWN"),
                "rule_id": data.get("Rule_ID", ""),
                "title": data.get("Rule_Title", "Untitled STIG Rule"),
                "cat": normalize_cat(raw_sev),
                "status": status,
                "platform": data.get("STIGRef", "Unknown Platform"),
                "details": vuln.findtext("FINDING_DETAILS", default="").strip(),
                "comments": vuln.findtext("COMMENTS", default="").strip(),
            }
        )
    return findings


def parse_xccdf(xml_root: ET.Element) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for elem in xml_root.iter():
        if strip_ns(elem.tag) == "rule-result":
            rule_id = elem.attrib.get("idref", "UNKNOWN")
            severity = elem.attrib.get("severity", "medium")
            result_text = "notchecked"
            for child in elem:
                if strip_ns(child.tag) == "result" and child.text:
                    result_text = child.text.strip()
                    break
            findings.append(
                {
                    "vuln_id": rule_id,
                    "rule_id": rule_id,
                    "title": f"XCCDF Rule {rule_id}",
                    "cat": normalize_cat(severity),
                    "status": normalize_status(result_text),
                    "platform": "SCAP XCCDF Target",
                    "details": f"XCCDF result: {result_text}",
                    "comments": "",
                }
            )
    return findings


def parse_cklb_or_json(payload: Any) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if isinstance(payload, dict) and "stigs" in payload:
        for stig in payload.get("stigs", []):
            stig_name = stig.get("display_name") or stig.get("stig_id") or "Unknown STIG"
            for rule in stig.get("rules", []):
                raw_sev = rule.get("overrides", {}).get("severity", {}).get("severity") or rule.get(
                    "severity", "medium"
                )
                findings.append(
                    {
                        "vuln_id": rule.get("group_id", rule.get("rule_id", "UNKNOWN")),
                        "rule_id": rule.get("rule_id", ""),
                        "title": rule.get("rule_title", "Untitled STIG Rule"),
                        "cat": normalize_cat(raw_sev),
                        "status": normalize_status(rule.get("status", "not_reviewed")),
                        "platform": stig_name,
                        "details": rule.get("finding_details", ""),
                        "comments": rule.get("comments", ""),
                    }
                )
    elif isinstance(payload, list):
        for item in payload:
            findings.append(
                {
                    "vuln_id": str(item.get("vuln_id", "UNKNOWN")),
                    "rule_id": str(item.get("rule_id", "")),
                    "title": str(item.get("title", "Untitled STIG Rule")),
                    "cat": normalize_cat(str(item.get("cat") or item.get("severity", "medium"))),
                    "status": normalize_status(str(item.get("status", "Not_Reviewed"))),
                    "platform": str(item.get("platform", "Unknown Platform")),
                    "details": str(item.get("details", "")),
                    "comments": str(item.get("comments", "")),
                }
            )
    return findings


def load_findings(input_path: Path) -> List[Dict[str, Any]]:
    if not input_path.is_file():
        raise FileNotFoundError(f"Input file not found: {input_path}")
    suffix = input_path.suffix.lower()
    if suffix in {".cklb", ".json"}:
        payload = json.loads(input_path.read_text(encoding="utf-8"))
        return parse_cklb_or_json(payload)
    if suffix in {".ckl", ".xml"}:
        raw_xml = input_path.read_text(encoding="utf-8")
        if re.search(r"<!\s*(DOCTYPE|ENTITY)\b", raw_xml, re.IGNORECASE):
            raise ValueError(
                "Refusing to parse XML containing DOCTYPE or ENTITY declarations "
                "(mitigates XML entity expansion / Billion Laughs DoS)."
            )
        root = ET.fromstring(raw_xml)
        if strip_ns(root.tag) == "CHECKLIST" or root.find(".//VULN") is not None:
            return parse_ckl(root)
        return parse_xccdf(root)
    raise ValueError(f"Unsupported file extension '{suffix}'. Expected .ckl, .cklb, .xml, or .json.")


def build_demo_findings() -> List[Dict[str, Any]]:
    return [
        {
            "vuln_id": "V-257777",
            "rule_id": "SV-257777r925318_rule",
            "title": "RHEL 9 must implement NIST FIPS-validated cryptography.",
            "cat": "CAT I",
            "status": "Open",
            "platform": "RHEL 9 STIG",
            "details": "fips-mode-setup --check returned: FIPS mode is disabled.",
            "comments": "Requires maintenance window reboot after fips-mode-setup --enable.",
        },
        {
            "vuln_id": "V-254239",
            "rule_id": "SV-254239r958412_rule",
            "title": "Windows Server 2022 must disable SMBv1 protocol.",
            "cat": "CAT I",
            "status": "NotAFinding",
            "platform": "Windows Server 2022 STIG",
            "details": "Get-SmbServerConfiguration EnableSMB1Protocol = False.",
            "comments": "Verified via Evaluate-STIG.",
        },
        {
            "vuln_id": "V-242376",
            "rule_id": "SV-242376r960882_rule",
            "title": "Kubernetes API Server must disable anonymous authentication.",
            "cat": "CAT I",
            "status": "Open",
            "platform": "Kubernetes STIG",
            "details": "--anonymous-auth=false not explicitly set in kube-apiserver.yaml.",
            "comments": "Verify liveness/readiness probes before enforcing.",
        },
        {
            "vuln_id": "V-233513",
            "rule_id": "SV-233513r897654_rule",
            "title": "PostgreSQL must use scram-sha-256 instead of md5 password encryption.",
            "cat": "CAT II",
            "status": "Open",
            "platform": "PostgreSQL STIG",
            "details": "pg_hba.conf contains md5 for 192.0.2.0/24.",
            "comments": "Coordinate client driver validation prior to cutover.",
        },
        {
            "vuln_id": "V-215689",
            "rule_id": "SV-215689r879512_rule",
            "title": "Cisco IOS-XE must enforce SSHv2 and FIPS-aligned ciphers on VTY lines.",
            "cat": "CAT II",
            "status": "NotAFinding",
            "platform": "Cisco IOS-XE NDM STIG",
            "details": "ip ssh version 2; aes256-ctr and hmac-sha2-256 configured.",
            "comments": "",
        },
        {
            "vuln_id": "V-260410",
            "rule_id": "SV-260410r953100_rule",
            "title": "NGINX must hide server version tokens in HTTP responses.",
            "cat": "CAT III",
            "status": "Open",
            "platform": "Web Server SRG (NGINX)",
            "details": "server_tokens directive not set to off.",
            "comments": "Low-risk config reload.",
        },
        {
            "vuln_id": "V-257820",
            "rule_id": "SV-257820r925447_rule",
            "title": "RHEL 9 wireless network adapters must be disabled.",
            "cat": "CAT II",
            "status": "Not_Applicable",
            "platform": "RHEL 9 STIG",
            "details": "Server is a datacenter VM with no wireless hardware.",
            "comments": "Verified via lspci and nmcli.",
        },
        {
            "vuln_id": "V-254311",
            "rule_id": "SV-254311r958600_rule",
            "title": "Windows Server 2022 must forward security event logs to a central SIEM.",
            "cat": "CAT II",
            "status": "Not_Reviewed",
            "platform": "Windows Server 2022 STIG",
            "details": "Manual verification of WEF/SIEM collector ingestion pending.",
            "comments": "",
        },
    ]


def analyze_findings(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    counts: Dict[str, Dict[str, int]] = {
        cat: {"Open": 0, "NotAFinding": 0, "Not_Applicable": 0, "Not_Reviewed": 0}
        for cat in ("CAT I", "CAT II", "CAT III")
    }
    totals = defaultdict(int)

    for f in findings:
        cat = f["cat"]
        st = f["status"]
        counts[cat][st] += 1
        totals[st] += 1

    applicable = totals["Open"] + totals["NotAFinding"] + totals["Not_Reviewed"]
    compliance_pct = round((totals["NotAFinding"] / applicable) * 100.0, 1) if applicable else 100.0
    cat1_open = counts["CAT I"]["Open"]
    ato_status = "BLOCKED (CAT I Open findings present)" if cat1_open > 0 else "READY FOR REVIEW"

    today = date.today()
    poam_items: List[Dict[str, Any]] = []
    actionable = [f for f in findings if f["status"] in {"Open", "Not_Reviewed"}]
    actionable.sort(key=lambda x: (CAT_ORDER.get(x["cat"], 9), 0 if x["status"] == "Open" else 1, x["vuln_id"]))

    for idx, item in enumerate(actionable, start=1):
        due_date = today + timedelta(days=CAT_SLA_DAYS.get(item["cat"], 90))
        poam_items.append(
            {
                "poam_id": f"POAM-{today.year}-{idx:03d}",
                "vuln_id": item["vuln_id"],
                "cat": item["cat"],
                "status": item["status"],
                "platform": item["platform"],
                "title": item["title"],
                "target_date": due_date.isoformat(),
                "details": item["details"],
            }
        )

    return {
        "total_checks": len(findings),
        "applicable_checks": applicable,
        "compliance_percent": compliance_pct,
        "ato_readiness": ato_status,
        "by_category": counts,
        "totals": dict(totals),
        "poam_queue": poam_items,
    }


def render_markdown(report: Dict[str, Any]) -> str:
    lines = [
        "# DISA STIG & SCAP Compliance Summary",
        "",
        f"- **Total Checks Evaluated**: {report['total_checks']}",
        f"- **Applicable Checks**: {report['applicable_checks']}",
        f"- **Compliance Score (NotAFinding / Applicable)**: {report['compliance_percent']}%",
        f"- **ATO Readiness Gate**: {report['ato_readiness']}",
        "",
        "## Severity Breakdown",
        "",
        "| Severity | Open | NotAFinding | Not_Applicable | Not_Reviewed |",
        "| :--- | ---: | ---: | ---: | ---: |",
    ]
    for cat in ("CAT I", "CAT II", "CAT III"):
        c = report["by_category"][cat]
        lines.append(
            f"| **{cat}** | {c['Open']} | {c['NotAFinding']} | {c['Not_Applicable']} | {c['Not_Reviewed']} |"
        )

    lines.extend(["", "## Prioritized Remediation & POA&M Queue", ""])
    if not report["poam_queue"]:
        lines.append("No Open or Not_Reviewed findings require POA&M tracking.")
    else:
        lines.append("| POA&M ID | Severity | Status | Vuln ID | Platform | Target Date | Summary |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |")
        for item in report["poam_queue"]:
            lines.append(
                f"| {item['poam_id']} | {item['cat']} | {item['status']} | {item['vuln_id']} "
                f"| {item['platform']} | {item['target_date']} | {item['title']} |"
            )
    return "\n".join(lines) + "\n"


def validate_safe_output_path(output_arg: str) -> Path:
    base_dir = Path.cwd().resolve()
    candidate = Path(output_arg)
    if candidate.is_absolute():
        resolved = candidate.resolve()
    else:
        resolved = (base_dir / candidate).resolve()
    try:
        resolved.relative_to(base_dir)
    except ValueError as exc:
        raise ValueError(
            f"Unsafe output path '{output_arg}': must resolve within current working directory ({base_dir})."
        ) from exc
    return resolved


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Analyze DISA STIG CKL/CKLB or SCAP XCCDF results and generate a POA&M summary."
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", type=Path, help="Path to .ckl, .cklb, .xml (XCCDF), or .json findings file.")
    source.add_argument("--demo", action="store_true", help="Run offline with built-in multi-platform sample findings.")
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    parser.add_argument(
        "--output",
        type=str,
        default="",
        help="Optional output file path (must be inside the current working directory).",
    )
    args = parser.parse_args(argv)

    try:
        findings = build_demo_findings() if args.demo else load_findings(args.input)
        report = analyze_findings(findings)
        rendered = (
            json.dumps(report, indent=2) + "\n"
            if args.format == "json"
            else render_markdown(report)
        )
        if args.output:
            out_path = validate_safe_output_path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
            print(f"Wrote {args.format} report to {out_path}")
        else:
            sys.stdout.write(rendered)
    except Exception as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
