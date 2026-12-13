#!/usr/bin/env python3
"""Cryptographic Inventory & FIPS 140-3 / NSA CNSA 2.0 Readiness Auditor.

Ingests a JSON or CSV inventory of TLS endpoints, PKI certificates, and
cryptographic modules, then flags:
  - Non-FIPS 140-3 approved algorithms or disabled/historical FIPS modules
  - Weak or deprecated key sizes and hash functions
  - NSA CNSA 2.0 post-quantum migration gaps against milestone deadlines

Uses Python 3.9+ standard library only. Read-only analysis; validates any
optional output file path against directory traversal.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# --- Policy Tables ---

NON_FIPS_ALGORITHMS = {
    "md5",
    "sha1",
    "sha-1",
    "rc4",
    "des",
    "3des",
    "tripledes",
    "blowfish",
    "idea",
    "chacha20",
    "chacha20-poly1305",
    "camellia",
    "seed",
    "rsa-pkcs1-v1.5-enc",
}

CNSA2_SYMMETRIC = {"aes-256-gcm", "aes-256-cbc", "aes-256-ccm", "aes-256-kw", "aes-256"}
CNSA2_HASHES = {"sha-384", "sha384", "sha-512", "sha512"}
CNSA2_KEM = {"ml-kem-1024", "kyber-1024", "secp384r1mlkem1024"}
CNSA2_SIG_GENERAL = {"ml-dsa-87", "dilithium5"}
CNSA2_SIG_FIRMWARE = {"lms", "xmss", "hss-lms", "xmss-mt"}

CNSA2_DEADLINES = {
    "firmware_signing": ("2025 (prefer)", "2030 (exclusive)"),
    "software_signing": ("2025 (prefer)", "2030 (exclusive)"),
    "tls_endpoint": ("2025 (prefer)", "2033 (exclusive)"),
    "web_cloud": ("2025 (prefer)", "2033 (exclusive)"),
    "networking": ("2026 (prefer)", "2030 (exclusive)"),
    "os": ("2027 (prefer)", "2033 (exclusive)"),
    "pki_cert": ("2025 (prefer)", "2033 (exclusive)"),
    "crypto_module": ("2025 (prefer)", "2030 (exclusive)"),
}

APPROVED_TLS_VERSIONS = {"tls1.2", "tls1.3", "tls 1.2", "tls 1.3"}


@dataclass
class Finding:
    asset_id: str
    asset_type: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    category: str  # FIPS_140_3, KEY_STRENGTH, CNSA_2_0, TLS_HYGIENE
    title: str
    detail: str
    remediation: str


@dataclass
class AuditSummary:
    total_assets: int = 0
    fips_compliant_assets: int = 0
    cnsa2_ready_assets: int = 0
    counts_by_severity: Dict[str, int] = field(
        default_factory=lambda: {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "INFO": 0,
        }
    )
    findings: List[Finding] = field(default_factory=list)


def _norm(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip().lower()


def _parse_int(value: Any, default: int = 0) -> int:
    try:
        return int(str(value).strip())
    except (ValueError, TypeError):
        return default


def _parse_bool(value: Any) -> Optional[bool]:
    s = _norm(value)
    if s in {"true", "yes", "1", "enabled", "active"}:
        return True
    if s in {"false", "no", "0", "disabled", "inactive"}:
        return False
    return None


def validate_safe_output_path(raw_path: str) -> Path:
    """Validate output path against path traversal outside current working directory."""
    candidate = Path(raw_path)
    if ".." in candidate.parts:
        raise ValueError(f"Output path must not contain '..' segments: {raw_path}")
    cwd = Path.cwd().resolve()
    resolved = candidate.resolve() if candidate.is_absolute() else (cwd / candidate).resolve()
    try:
        resolved.relative_to(cwd)
    except ValueError as exc:
        raise ValueError(
            f"Output path '{raw_path}' resolves outside the current working directory '{cwd}'."
        ) from exc
    return resolved


def audit_asset(asset: Dict[str, Any]) -> Tuple[List[Finding], bool, bool]:
    """Audit a single inventory record. Returns (findings, fips_ok, cnsa2_ready)."""
    findings: List[Finding] = []
    asset_id = str(asset.get("id") or asset.get("name") or "unknown-asset")
    asset_type = _norm(asset.get("type") or "unknown")
    alg = _norm(asset.get("algorithm") or asset.get("cipher") or "")
    key_bits = _parse_int(asset.get("key_bits") or asset.get("key_size"), 0)
    hash_alg = _norm(asset.get("hash") or asset.get("signature_hash") or "")
    tls_ver = _norm(asset.get("tls_version") or "")
    fips_mode = _parse_bool(asset.get("fips_mode"))
    cmvp_status = _norm(asset.get("cmvp_status") or "")
    pqc_alg = _norm(asset.get("pqc_algorithm") or asset.get("kem") or "")

    fips_ok = True
    cnsa2_ready = True

    # 1. FIPS 140-3 Module & Mode Checks
    if fips_mode is False:
        fips_ok = False
        findings.append(
            Finding(
                asset_id=asset_id,
                asset_type=asset_type,
                severity="CRITICAL",
                category="FIPS_140_3",
                title="FIPS mode disabled",
                detail="Asset reports fips_mode=false; cryptographic operations are not restricted to Approved Mode.",
                remediation="Enable OS/library FIPS mode and verify active FIPS provider against the CMVP Security Policy.",
            )
        )

    if cmvp_status in {"historical", "revoked", "unvalidated", "none"}:
        fips_ok = False
        sev = "CRITICAL" if cmvp_status in {"revoked", "unvalidated", "none"} else "HIGH"
        findings.append(
            Finding(
                asset_id=asset_id,
                asset_type=asset_type,
                severity=sev,
                category="FIPS_140_3",
                title=f"CMVP validation status is '{cmvp_status}'",
                detail="Cryptographic module is not on the CMVP Active FIPS 140-3 list.",
                remediation="Upgrade to an Active FIPS 140-3 validated module version or document AO risk acceptance.",
            )
        )
    elif cmvp_status in {"mip", "iut"}:
        findings.append(
            Finding(
                asset_id=asset_id,
                asset_type=asset_type,
                severity="MEDIUM",
                category="FIPS_140_3",
                title=f"CMVP module is still in '{cmvp_status.upper()}'",
                detail="Module is in testing/review and not yet formally validated.",
                remediation="Track CMVP validation progress and obtain interim AO approval before production use.",
            )
        )

    # 2. Algorithm & Hash FIPS Checks
    for token in (alg, hash_alg):
        if token and any(bad == token or bad in token for bad in NON_FIPS_ALGORITHMS):
            fips_ok = False
            cnsa2_ready = False
            findings.append(
                Finding(
                    asset_id=asset_id,
                    asset_type=asset_type,
                    severity="CRITICAL",
                    category="FIPS_140_3",
                    title=f"Non-FIPS approved algorithm detected: '{token}'",
                    detail=f"Algorithm '{token}' is not permitted in FIPS 140-3 Approved Mode.",
                    remediation="Replace with FIPS 140-3 / CNSA 2.0 approved primitives (AES-256-GCM, SHA-384/512, ML-KEM-1024, ML-DSA-87).",
                )
            )

    # 3. TLS Version Check
    if tls_ver and tls_ver not in APPROVED_TLS_VERSIONS:
        fips_ok = False
        cnsa2_ready = False
        findings.append(
            Finding(
                asset_id=asset_id,
                asset_type=asset_type,
                severity="CRITICAL",
                category="TLS_HYGIENE",
                title=f"Deprecated TLS protocol version: '{tls_ver}'",
                detail="Only TLS 1.2 (FIPS-restricted cipher suites) and TLS 1.3 are permitted.",
                remediation="Disable TLS 1.0/1.1/SSLv3 and enforce TLS 1.3 with AES-256-GCM and SHA-384.",
            )
        )

    # 4. Classical Key Size Checks (FIPS minimum vs CNSA 2.0)
    if "rsa" in alg and key_bits > 0:
        if key_bits < 2048:
            fips_ok = False
            cnsa2_ready = False
            findings.append(
                Finding(
                    asset_id=asset_id,
                    asset_type=asset_type,
                    severity="CRITICAL",
                    category="KEY_STRENGTH",
                    title=f"Weak RSA key size: {key_bits}-bit",
                    detail="RSA keys smaller than 2048 bits are disallowed under FIPS 140-3 and NIST SP 800-131A.",
                    remediation="Reissue immediately with RSA-3072/4096 (interim) and plan migration to ML-DSA-87 / ML-KEM-1024.",
                )
            )
        elif key_bits < 3072:
            cnsa2_ready = False
            findings.append(
                Finding(
                    asset_id=asset_id,
                    asset_type=asset_type,
                    severity="MEDIUM",
                    category="KEY_STRENGTH",
                    title=f"RSA-{key_bits} below CNSA 1.0/transition floor (3072-bit)",
                    detail="RSA-2048 is FIPS-allowed but below NSA high-assurance transition guidance.",
                    remediation="Upgrade to RSA-3072+ or ECDSA P-384 as an interim step toward ML-DSA-87.",
                )
            )

    if any(k in alg for k in ("ecdsa", "ecdh", "p-256", "p256", "secp256r1")) and key_bits in (0, 256):
        if "p-256" in alg or "p256" in alg or "secp256r1" in alg or key_bits == 256:
            cnsa2_ready = False
            findings.append(
                Finding(
                    asset_id=asset_id,
                    asset_type=asset_type,
                    severity="LOW",
                    category="CNSA_2_0",
                    title="EC P-256 used instead of P-384 / CNSA 2.0 PQC",
                    detail="P-256 is FIPS 140-3 approved but below NSA CNSA P-384 transition baseline.",
                    remediation="Migrate to P-384 for classical interop and plan ML-DSA-87 / ML-KEM-1024 adoption.",
                )
            )

    if "aes-128" in alg or "aes-192" in alg or ("aes" in alg and key_bits in (128, 192)):
        cnsa2_ready = False
        findings.append(
            Finding(
                asset_id=asset_id,
                asset_type=asset_type,
                severity="MEDIUM",
                category="CNSA_2_0",
                title=f"Symmetric cipher '{alg or f'AES-{key_bits}'}' is not AES-256",
                detail="CNSA 2.0 requires AES-256 for quantum-resistant symmetric security (Grover's algorithm margin).",
                remediation="Configure AES-256-GCM (e.g., TLS_AES_256_GCM_SHA384).",
            )
        )

    if hash_alg in {"sha-256", "sha256"}:
        cnsa2_ready = False
        findings.append(
            Finding(
                asset_id=asset_id,
                asset_type=asset_type,
                severity="LOW",
                category="CNSA_2_0",
                title="Hash algorithm SHA-256 does not meet CNSA 2.0 (SHA-384/512)",
                detail="SHA-256 is FIPS 140-3 approved, but CNSA 2.0 mandates SHA-384 or SHA-512.",
                remediation="Upgrade certificate signatures, HMACs, and TLS cipher suites to SHA-384 or SHA-512.",
            )
        )

    # 5. CNSA 2.0 Post-Quantum Readiness Checks
    prefer_by, exclusive_by = CNSA2_DEADLINES.get(asset_type, ("2025-2027", "2033"))
    combined_pqc = f"{alg} {pqc_alg}".strip()

    if asset_type in {"firmware_signing", "software_signing"}:
        if not any(s in combined_pqc for s in CNSA2_SIG_FIRMWARE):
            cnsa2_ready = False
            findings.append(
                Finding(
                    asset_id=asset_id,
                    asset_type=asset_type,
                    severity="HIGH",
                    category="CNSA_2_0",
                    title="Missing CNSA 2.0 stateful hash-based signing (LMS/XMSS)",
                    detail=(
                        f"Firmware/software signing uses '{alg or 'unspecified'}'. "
                        f"CNSA 2.0 milestone: {prefer_by}, {exclusive_by}."
                    ),
                    remediation="Provision HSM-backed LMS or XMSS (NIST SP 800-208) signing keys with strict state protection.",
                )
            )
    elif asset_type in {"tls_endpoint", "web_cloud", "networking"}:
        if not any(k in combined_pqc for k in CNSA2_KEM):
            cnsa2_ready = False
            findings.append(
                Finding(
                    asset_id=asset_id,
                    asset_type=asset_type,
                    severity="HIGH",
                    category="CNSA_2_0",
                    title="No ML-KEM-1024 post-quantum key establishment configured",
                    detail=(
                        f"Endpoint is exposed to Harvest-Now-Decrypt-Later (HNDL) risk. "
                        f"CNSA 2.0 milestone: {prefer_by}, {exclusive_by}."
                    ),
                    remediation="Enable ML-KEM-1024 (or hybrid SecP384r1MLKEM1024 during transition) on TLS 1.3 / IKEv2.",
                )
            )
    elif asset_type == "pki_cert":
        if not any(s in combined_pqc for s in CNSA2_SIG_GENERAL):
            cnsa2_ready = False
            findings.append(
                Finding(
                    asset_id=asset_id,
                    asset_type=asset_type,
                    severity="MEDIUM",
                    category="CNSA_2_0",
                    title="PKI certificate does not use ML-DSA-87",
                    detail=(
                        f"Certificate uses classical '{alg or 'unspecified'}'. "
                        f"CNSA 2.0 milestone: {prefer_by}, {exclusive_by}."
                    ),
                    remediation="Plan dual/hybrid PKI hierarchy supporting ML-DSA-87 (FIPS 204) before 2033 exclusivity.",
                )
            )

    return findings, fips_ok, cnsa2_ready


def run_audit(records: List[Dict[str, Any]]) -> AuditSummary:
    summary = AuditSummary(total_assets=len(records))
    for rec in records:
        findings, fips_ok, cnsa2_ready = audit_asset(rec)
        if fips_ok:
            summary.fips_compliant_assets += 1
        if cnsa2_ready:
            summary.cnsa2_ready_assets += 1
        for f in findings:
            summary.findings.append(f)
            summary.counts_by_severity[f.severity] = summary.counts_by_severity.get(f.severity, 0) + 1
    return summary


def load_inventory(path: Path) -> List[Dict[str, Any]]:
    suffix = path.suffix.lower()
    if suffix == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return data
        if isinstance(data, dict) and isinstance(data.get("assets"), list):
            return data["assets"]
        raise ValueError("JSON inventory must be a list of asset objects or {'assets': [...]}.")
    if suffix == ".csv":
        with path.open("r", encoding="utf-8", newline="") as fh:
            return list(csv.DictReader(fh))
    raise ValueError(f"Unsupported inventory format '{suffix}'. Use .json or .csv.")


def demo_inventory() -> List[Dict[str, Any]]:
    return [
        {
            "id": "edge-gw-01.example.mil",
            "type": "tls_endpoint",
            "tls_version": "TLS1.3",
            "algorithm": "AES-256-GCM",
            "hash": "SHA-384",
            "pqc_algorithm": "SecP384r1MLKEM1024",
            "fips_mode": True,
            "cmvp_status": "active",
        },
        {
            "id": "legacy-vpn-02.example.mil",
            "type": "networking",
            "tls_version": "TLS1.1",
            "algorithm": "3DES",
            "hash": "SHA-1",
            "key_bits": 1024,
            "fips_mode": False,
            "cmvp_status": "historical",
        },
        {
            "id": "fw-signer-prod-hsm",
            "type": "firmware_signing",
            "algorithm": "RSA",
            "key_bits": 4096,
            "hash": "SHA-384",
            "fips_mode": True,
            "cmvp_status": "active",
        },
        {
            "id": "fw-signer-pqc-hsm",
            "type": "firmware_signing",
            "algorithm": "LMS",
            "hash": "SHA-384",
            "fips_mode": True,
            "cmvp_status": "active",
        },
        {
            "id": "issuing-ca-01",
            "type": "pki_cert",
            "algorithm": "ECDSA-P256",
            "key_bits": 256,
            "hash": "SHA-256",
            "fips_mode": True,
            "cmvp_status": "active",
        },
        {
            "id": "app-api-04.example.mil",
            "type": "tls_endpoint",
            "tls_version": "TLS1.2",
            "algorithm": "AES-128-GCM",
            "hash": "SHA-256",
            "fips_mode": True,
            "cmvp_status": "mip",
        },
    ]


def format_report(summary: AuditSummary, fmt: str) -> str:
    if fmt == "json":
        payload = {
            "total_assets": summary.total_assets,
            "fips_compliant_assets": summary.fips_compliant_assets,
            "cnsa2_ready_assets": summary.cnsa2_ready_assets,
            "counts_by_severity": summary.counts_by_severity,
            "findings": [asdict(f) for f in summary.findings],
        }
        return json.dumps(payload, indent=2)

    lines: List[str] = []
    if fmt == "markdown":
        lines.append("# Cryptographic Assurance Audit Report (FIPS 140-3 & CNSA 2.0)")
        lines.append("")
        lines.append(f"- **Total Assets Audited**: {summary.total_assets}")
        lines.append(f"- **FIPS 140-3 Compliant**: {summary.fips_compliant_assets}/{summary.total_assets}")
        lines.append(f"- **CNSA 2.0 Ready**: {summary.cnsa2_ready_assets}/{summary.total_assets}")
        lines.append(
            "- **Findings**: "
            + ", ".join(f"{k}: {v}" for k, v in summary.counts_by_severity.items())
        )
        lines.append("")
        lines.append("| Severity | Asset | Category | Finding | Remediation |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for f in summary.findings:
            lines.append(
                f"| {f.severity} | `{f.asset_id}` | {f.category} | {f.title} | {f.remediation} |"
            )
        return "\n".join(lines) + "\n"

    # Default: plain text
    lines.append("=== Cryptographic Assurance Audit Report (FIPS 140-3 & CNSA 2.0) ===")
    lines.append(f"Total Assets Audited : {summary.total_assets}")
    lines.append(f"FIPS 140-3 Compliant : {summary.fips_compliant_assets}/{summary.total_assets}")
    lines.append(f"CNSA 2.0 Ready       : {summary.cnsa2_ready_assets}/{summary.total_assets}")
    lines.append(
        "Severity Breakdown   : "
        + ", ".join(f"{k}={v}" for k, v in summary.counts_by_severity.items())
    )
    lines.append("")
    for idx, f in enumerate(summary.findings, start=1):
        lines.append(f"[{idx}] [{f.severity}] {f.asset_id} ({f.asset_type}) - {f.title}")
        lines.append(f"    Category   : {f.category}")
        lines.append(f"    Detail     : {f.detail}")
        lines.append(f"    Remediation: {f.remediation}")
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit a JSON/CSV cryptographic inventory for FIPS 140-3 and NSA CNSA 2.0 readiness."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--input",
        type=str,
        help="Path to a JSON or CSV cryptographic inventory file.",
    )
    group.add_argument(
        "--demo",
        action="store_true",
        help="Run against a built-in sample cryptographic inventory.",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json", "markdown"],
        default="text",
        help="Output report format (default: text).",
    )
    parser.add_argument(
        "--output",
        type=str,
        default=None,
        help="Optional output file path (must reside within the current working directory).",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.demo:
            records = demo_inventory()
        else:
            in_path = Path(args.input)
            if not in_path.is_file():
                print(f"Error: Input file not found: {in_path}", file=sys.stderr)
                return 2
            records = load_inventory(in_path)

        summary = run_audit(records)
        report = format_report(summary, args.format)

        if args.output:
            out_path = validate_safe_output_path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(report, encoding="utf-8")
            print(f"Audit report written to {out_path}")
        else:
            print(report, end="")

        return 0
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
